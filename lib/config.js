const path = require("path");
const dotenv = require("dotenv");

const ROOT_DIR = path.resolve(__dirname, "..");
dotenv.config({ path: path.join(ROOT_DIR, ".env"), quiet: true });

const PUBLIC_DIR = path.join(ROOT_DIR, "public");
const SAMPLE_REPORT_PATH = path.join(ROOT_DIR, "scan-result.json");

function parsePositiveInt(value, fallback) {
    const parsed = Number.parseInt(value, 10);
    return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

function resolveGoogleCallbackUrl() {
    const explicit = (process.env.GOOGLE_CALLBACK_URL || "").trim();
    if (explicit) return explicit;
    const renderUrl = (process.env.RENDER_EXTERNAL_URL || "").trim().replace(/\/+$/, "");
    return renderUrl ? `${renderUrl}/auth/google/callback` : "";
}

function isValidHttpUrl(value) {
    if (!value) return false;
    try {
        const parsed = new URL(value);
        return parsed.protocol === "http:" || parsed.protocol === "https:";
    } catch {
        return false;
    }
}

const config = {
    port: parsePositiveInt(process.env.PORT, 3000),
    nodeEnv: process.env.NODE_ENV || "development",
    rootDir: ROOT_DIR,
    publicDir: PUBLIC_DIR,
    sampleReportPath: SAMPLE_REPORT_PATH,
    googleClientId: (process.env.GOOGLE_CLIENT_ID || "").trim(),
    googleClientSecret: (process.env.GOOGLE_CLIENT_SECRET || "").trim(),
    googleCallbackUrl: resolveGoogleCallbackUrl(),
    sessionSecret: (process.env.SESSION_SECRET || "").trim(),
    mongodbUri: (process.env.MONGODB_URI || "").trim(),
    mongodbDbName: (process.env.MONGODB_DB_NAME || "").trim() || null,
    geminiApiKey: (process.env.GEMINI_API_KEY || "").trim(),
    geminiModel: (process.env.GEMINI_MODEL || "gemini-2.5-flash").trim(),
    virusTotalApiKey: (process.env.VIRUSTOTAL_API_KEY || "").trim(),
    freeScanLimit: parsePositiveInt(process.env.FREE_SCAN_LIMIT, 15),
    sessionTtlMs: 7 * 24 * 60 * 60 * 1000,
    oauthStateTtlMs: 10 * 60 * 1000,
    scanTimeoutMs: parsePositiveInt(process.env.SCAN_TIMEOUT_MS, 180_000),
    toolTimeoutMs: parsePositiveInt(process.env.TOOL_TIMEOUT_MS, 25_000),
    maxConcurrentScans: parsePositiveInt(process.env.MAX_CONCURRENT_SCANS, 2),
    maxTrivyBufferBytes: 32 * 1024 * 1024,
    maxJsonBodyBytes: 64 * 1024,
    maxUploadBodyBytes: 2 * 1024 * 1024,
    historyLimit: 200
};

function isGoogleOAuthConfigured() {
    return Boolean(
        config.googleClientId &&
        config.googleClientSecret &&
        isValidHttpUrl(config.googleCallbackUrl)
    );
}

function isSessionSecretConfigured() {
    return config.sessionSecret.length >= 16;
}

function isAuthConfigured() {
    return isGoogleOAuthConfigured() && isSessionSecretConfigured() && Boolean(config.mongodbUri);
}

function getIntegrationStatus() {
    return {
        googleOAuthConfigured: isGoogleOAuthConfigured(),
        sessionSecretConfigured: isSessionSecretConfigured(),
        mongodbConfigured: Boolean(config.mongodbUri),
        authReady: isAuthConfigured(),
        geminiConfigured: Boolean(config.geminiApiKey),
        geminiModel: config.geminiApiKey ? config.geminiModel : null,
        virusTotalConfigured: Boolean(config.virusTotalApiKey)
    };
}

module.exports = {
    config,
    isGoogleOAuthConfigured,
    isSessionSecretConfigured,
    isAuthConfigured,
    getIntegrationStatus
};
