const crypto = require("crypto");
const { config } = require("./config");
const { getCollections } = require("./db");

class QuotaError extends Error {
    constructor(statusCode, message, code = "QUOTA_EXCEEDED", quota = null) {
        super(message);
        this.statusCode = statusCode;
        this.code = code;
        this.quota = quota;
    }
}

function computeQuotaSummary(user, now = new Date()) {
    const limit = config.freeScanLimit;
    const used = Math.max(0, Number(user?.scansUsed) || 0);
    const activeReserved = Array.isArray(user?.activeReservations)
        ? user.activeReservations.filter(entry => entry && new Date(entry.expiresAt) > now).length
        : 0;
    const remaining = Math.max(0, limit - used - activeReserved);

    return {
        limit,
        used,
        activeReserved,
        remaining,
        exhausted: remaining <= 0
    };
}

async function reserveScanSlot(userId, scanType) {
    const { users } = await getCollections();
    const now = new Date();
    const limit = config.freeScanLimit;

    // Purge any stale reservations left behind by crashed or timed-out processes
    await users.updateOne(
        { _id: userId },
        { $pull: { activeReservations: { expiresAt: { $lte: now } } } }
    );

    const token = crypto.randomUUID();
    const expiresAt = new Date(now.getTime() + config.scanTimeoutMs + 30_000);

    const updatedUser = await users.findOneAndUpdate(
        {
            _id: userId,
            $expr: {
                $lt: [
                    {
                        $add: [
                            { $ifNull: ["$scansUsed", 0] },
                            { $size: { $ifNull: ["$activeReservations", []] } }
                        ]
                    },
                    limit
                ]
            }
        },
        {
            $push: {
                activeReservations: {
                    token,
                    scanType,
                    createdAt: now,
                    expiresAt
                }
            },
            $set: { updatedAt: now }
        },
        { returnDocument: "after" }
    );

    if (!updatedUser) {
        const current = await users.findOne({ _id: userId });
        const quota = computeQuotaSummary(current, now);
        if (quota.used >= limit) {
            throw new QuotaError(
                403,
                `Free scan limit reached (${limit}/${limit} successful scans used on this Google account).`,
                "QUOTA_EXCEEDED",
                quota
            );
        }
        throw new QuotaError(
            409,
            "Your remaining scan slot is currently reserved by an in-progress scan. Please wait for it to complete.",
            "QUOTA_RESERVED",
            quota
        );
    }

    return {
        token,
        user: updatedUser,
        quota: computeQuotaSummary(updatedUser, now)
    };
}

async function commitScanReservation(userId, token) {
    const { users } = await getCollections();
    const now = new Date();
    const limit = config.freeScanLimit;

    let updatedUser = await users.findOneAndUpdate(
        {
            _id: userId,
            "activeReservations.token": token
        },
        {
            $inc: { scansUsed: 1 },
            $pull: { activeReservations: { token } },
            $set: { updatedAt: now }
        },
        { returnDocument: "after" }
    );

    if (!updatedUser) {
        updatedUser = await users.findOneAndUpdate(
            {
                _id: userId,
                $expr: { $lt: [{ $ifNull: ["$scansUsed", 0] }, limit] }
            },
            {
                $inc: { scansUsed: 1 },
                $set: { updatedAt: now }
            },
            { returnDocument: "after" }
        );
    }

    return updatedUser ? computeQuotaSummary(updatedUser, now) : null;
}

async function releaseScanReservation(userId, token) {
    const { users } = await getCollections();
    await users.updateOne(
        { _id: userId },
        {
            $pull: { activeReservations: { token } },
            $set: { updatedAt: new Date() }
        }
    );
}

async function runQuotaProtectedScan({ user, scanType, execute }) {
    const reservation = await reserveScanSlot(user._id, scanType);
    let committed = false;

    try {
        const outcome = await execute();
        const quota = await commitScanReservation(user._id, reservation.token);
        committed = true;
        return {
            ...outcome,
            quota: quota || computeQuotaSummary({ ...reservation.user, scansUsed: (reservation.user.scansUsed || 0) + 1 })
        };
    } finally {
        if (!committed) {
            await releaseScanReservation(user._id, reservation.token).catch(err => {
                console.error("Failed to release scan quota reservation:", err.message);
            });
        }
    }
}

module.exports = {
    QuotaError,
    computeQuotaSummary,
    reserveScanSlot,
    commitScanReservation,
    releaseScanReservation,
    runQuotaProtectedScan
};
