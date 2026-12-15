const fs = require("fs").promises;
const crypto = require("crypto");
const { config } = require("./config");
const { getCollections } = require("./db");
const { extractTrivyMetrics, toScanSummary } = require("./scoring");

const MAX_STORED_VULNS = 1500;

function normalizeUserId(userId) {
    if (!userId) return null;
    const str = String(userId).trim();
    return str || null;
}

function stripInternalFields(doc) {
    if (!doc) return null;
    const { _id, userId, ...rest } = doc;
    return rest;
}

function compactRecordForStorage(record, userId) {
    const ownerId = normalizeUserId(userId);
    if (!ownerId) {
        throw new Error("Cannot save scan record without an authenticated userId.");
    }

    const vulns = Array.isArray(record.vulnerabilities) ? record.vulnerabilities : [];
    const truncated = vulns.length > MAX_STORED_VULNS;

    return {
        id: record.id || crypto.randomUUID(),
        userId: ownerId,
        scanType: record.scanType || "repo",
        target: record.target || "Unknown",
        createdAt: record.createdAt || new Date().toISOString(),
        durationMs: Number(record.durationMs) || 0,
        status: record.status || "Completed",
        trivyVersion: record.trivyVersion || null,
        securityScore: record.securityScore ?? null,
        grade: record.grade || null,
        summary: record.summary || {},
        vulnerabilitiesTruncated: truncated,
        vulnerabilities: truncated ? vulns.slice(0, MAX_STORED_VULNS) : vulns,
        secrets: Array.isArray(record.secrets) ? record.secrets : [],
        websiteDetails: record.websiteDetails || null,
        dependencyDetails: record.dependencyDetails || null
    };
}

async function saveScanRecord(record, userId) {
    const { scans } = await getCollections();
    const compacted = compactRecordForStorage(record, userId);

    await scans.insertOne(compacted);

    // Keep stored history bounded per user without touching lifetime quota counters
    const overflow = await scans
        .find({ userId: compacted.userId }, { projection: { _id: 1 } })
        .sort({ createdAt: -1 })
        .skip(config.historyLimit)
        .toArray();

    if (overflow.length > 0) {
        await scans.deleteMany({
            userId: compacted.userId,
            _id: { $in: overflow.map(item => item._id) }
        });
    }

    return stripInternalFields(compacted);
}

async function readAllScans(userId) {
    const ownerId = normalizeUserId(userId);
    if (!ownerId) return [];

    const { scans } = await getCollections();
    const docs = await scans
        .find({ userId: ownerId })
        .sort({ createdAt: -1 })
        .limit(config.historyLimit)
        .toArray();

    return docs.map(stripInternalFields);
}

async function listScanSummaries(userId) {
    const ownerId = normalizeUserId(userId);
    if (!ownerId) return [];

    const { scans } = await getCollections();
    const docs = await scans
        .find(
            { userId: ownerId },
            {
                projection: {
                    _id: 0,
                    id: 1,
                    scanType: 1,
                    target: 1,
                    createdAt: 1,
                    durationMs: 1,
                    status: 1,
                    securityScore: 1,
                    grade: 1,
                    summary: 1
                }
            }
        )
        .sort({ createdAt: -1 })
        .limit(config.historyLimit)
        .toArray();

    return docs.map(toScanSummary);
}

async function getScanById(id, userId) {
    const ownerId = normalizeUserId(userId);
    if (!id || !ownerId) return null;

    const { scans } = await getCollections();
    const doc = await scans.findOne({ id: String(id), userId: ownerId });
    return stripInternalFields(doc);
}

async function deleteScanById(id, userId) {
    const ownerId = normalizeUserId(userId);
    if (!id || !ownerId) return false;

    const { scans } = await getCollections();
    const result = await scans.deleteOne({ id: String(id), userId: ownerId });
    return (result?.deletedCount || 0) > 0;
}

async function clearScans(userId) {
    const ownerId = normalizeUserId(userId);
    if (!ownerId) return;

    const { scans } = await getCollections();
    await scans.deleteMany({ userId: ownerId });
}

async function loadArchivedSampleReport() {
    try {
        const raw = await fs.readFile(config.sampleReportPath, "utf8");
        const parsed = JSON.parse(raw);
        const extracted = extractTrivyMetrics(parsed, {
            target: parsed.ArtifactName || "Archived Sample Report",
            scanType: "sample-artifact",
            durationMs: 0
        });
        return {
            id: "archived-sample-report",
            sampleArtifact: true,
            createdAt: parsed.CreatedAt || null,
            status: "Archived Sample",
            ...extracted
        };
    } catch (err) {
        if (err.code === "ENOENT") return null;
        throw err;
    }
}

module.exports = {
    compactRecordForStorage,
    readAllScans,
    saveScanRecord,
    listScanSummaries,
    getScanById,
    deleteScanById,
    clearScans,
    loadArchivedSampleReport
};
