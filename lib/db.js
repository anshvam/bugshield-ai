const { MongoClient } = require("mongodb");
const { config } = require("./config");

class DatabaseError extends Error {
    constructor(statusCode, message) {
        super(message);
        this.statusCode = statusCode;
    }
}

const CONNECT_RETRY_COOLDOWN_MS = 10_000;
const HEALTH_PING_TIMEOUT_MS = 2_000;

let client = null;
let dbInstance = null;
let connectPromise = null;
const indexedDatabases = new WeakSet();
let testDbAdapter = null;
let lastConnectFailureAt = 0;

function resolveDbName(uri) {
    if (config.mongodbDbName) return config.mongodbDbName;
    if (!uri || typeof uri !== "string") return "bugshield_ai";

    const withoutScheme = uri.replace(/^mongodb(?:\+srv)?:\/\//i, "");
    const queryIdx = withoutScheme.indexOf("?");
    const withoutQuery = queryIdx >= 0 ? withoutScheme.slice(0, queryIdx) : withoutScheme;
    const atIdx = withoutQuery.lastIndexOf("@");
    const hostAndPath = atIdx >= 0 ? withoutQuery.slice(atIdx + 1) : withoutQuery;
    const slashIdx = hostAndPath.indexOf("/");

    if (slashIdx >= 0) {
        const segment = hostAndPath.slice(slashIdx + 1).split("/")[0].trim();
        if (segment) {
            try {
                return decodeURIComponent(segment);
            } catch {
                return segment;
            }
        }
    }
    return "bugshield_ai";
}

function sanitizeMongoError(err) {
    const raw = String(err?.message || err || "Unknown MongoDB error");
    const withoutUri = raw.replace(/mongodb(?:\+srv)?:\/\/[^\s"'`]+/gi, "mongodb://[redacted]");
    const withoutAuth = withoutUri.replace(/[A-Za-z0-9._~%-]+:[^@\s"'`]+@[^\s"'`]+/g, "[redacted-host]");
    const name = err?.name && err.name !== "Error" ? `${err.name}: ` : "";
    const code = err?.code ? ` (code=${err.code})` : "";
    return `${name}${withoutAuth}${code}`.slice(0, 300);
}

async function ensureIndexes(db) {
    if (indexedDatabases.has(db)) return;

    const users = db.collection("users");
    const sessions = db.collection("sessions");
    const scans = db.collection("scans");

    await Promise.all([
        users.createIndex({ googleId: 1 }, { unique: true }),
        users.createIndex({ email: 1 }),
        sessions.createIndex({ tokenHash: 1 }, { unique: true }),
        sessions.createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 }),
        scans.createIndex({ id: 1, userId: 1 }, { unique: true }),
        scans.createIndex({ userId: 1, createdAt: -1 })
    ]);

    indexedDatabases.add(db);
}

function isDbConfigured() {
    return Boolean(testDbAdapter || config.mongodbUri);
}

async function getDb() {
    if (testDbAdapter) {
        await ensureIndexes(testDbAdapter);
        return testDbAdapter;
    }
    if (!config.mongodbUri) {
        throw new DatabaseError(
            503,
            "MongoDB is not configured. Set MONGODB_URI to enable user accounts and private scan history."
        );
    }
    if (dbInstance) {
        return dbInstance;
    }
    if (!connectPromise) {
        connectPromise = (async () => {
            const nextClient = new MongoClient(config.mongodbUri, {
                serverSelectionTimeoutMS: 5000,
                connectTimeoutMS: 5000,
                socketTimeoutMS: 15000,
                maxPoolSize: 10
            });
            try {
                await nextClient.connect();
                const clearIfCurrent = () => {
                    if (client === nextClient) {
                        client = null;
                        dbInstance = null;
                    }
                };
                nextClient.on("close", clearIfCurrent);
                nextClient.on("topologyClosed", clearIfCurrent);

                const dbName = resolveDbName(config.mongodbUri);
                const db = nextClient.db(dbName);
                await ensureIndexes(db);
                client = nextClient;
                dbInstance = db;
                lastConnectFailureAt = 0;
                return db;
            } catch (err) {
                lastConnectFailureAt = Date.now();
                console.error("MongoDB connection failed:", sanitizeMongoError(err));
                await nextClient.close().catch(() => {});
                throw new DatabaseError(503, "Database service is temporarily unavailable.");
            } finally {
                connectPromise = null;
            }
        })();
    }
    return connectPromise;
}

async function getCollections() {
    const db = await getDb();
    return {
        users: db.collection("users"),
        sessions: db.collection("sessions"),
        scans: db.collection("scans")
    };
}

function getDbStatus() {
    return {
        configured: isDbConfigured(),
        connected: Boolean(testDbAdapter || dbInstance)
    };
}

async function pingDb(db, timeoutMs = HEALTH_PING_TIMEOUT_MS) {
    if (!db || typeof db.command !== "function") {
        return true;
    }
    let timer;
    try {
        await Promise.race([
            db.command({ ping: 1 }),
            new Promise((_, reject) => {
                timer = setTimeout(() => reject(new Error("MongoDB ping timed out")), timeoutMs);
                timer.unref?.();
            })
        ]);
        return true;
    } finally {
        clearTimeout(timer);
    }
}

async function checkDbStatus({ allowConnect = true } = {}) {
    if (testDbAdapter) {
        try {
            await pingDb(testDbAdapter);
            return { configured: true, connected: true };
        } catch (err) {
            console.error("MongoDB health ping failed:", sanitizeMongoError(err));
            return { configured: true, connected: false };
        }
    }

    if (!config.mongodbUri) {
        return { configured: false, connected: false };
    }

    if (dbInstance) {
        try {
            await pingDb(dbInstance);
            return { configured: true, connected: true };
        } catch (err) {
            console.error("MongoDB health ping failed:", sanitizeMongoError(err));
            return { configured: true, connected: false };
        }
    }

    if (!allowConnect || Date.now() - lastConnectFailureAt < CONNECT_RETRY_COOLDOWN_MS) {
        return { configured: true, connected: false };
    }

    try {
        await getDb();
        return { configured: true, connected: Boolean(dbInstance) };
    } catch {
        return { configured: true, connected: false };
    }
}

async function warmupDb() {
    if (!config.mongodbUri || testDbAdapter) return;
    try {
        await getDb();
        console.log(`Connected to MongoDB (database: ${resolveDbName(config.mongodbUri)}) and verified indexes.`);
    } catch (err) {
        console.warn("MongoDB startup warmup deferred:", sanitizeMongoError(err));
    }
}

async function closeDb() {
    dbInstance = null;
    connectPromise = null;
    lastConnectFailureAt = 0;
    if (client) {
        const activeClient = client;
        client = null;
        await activeClient.close().catch(() => {});
    }
}

function setTestDbAdapter(adapter) {
    testDbAdapter = adapter || null;
    lastConnectFailureAt = 0;
}

module.exports = {
    DatabaseError,
    resolveDbName,
    sanitizeMongoError,
    isDbConfigured,
    getDb,
    getCollections,
    getDbStatus,
    checkDbStatus,
    warmupDb,
    closeDb,
    setTestDbAdapter
};
