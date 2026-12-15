const path = require("path");

const ROOT_DIR = path.resolve(__dirname, "..");
const PUBLIC_DIR = path.join(ROOT_DIR, "public");
const SAMPLE_REPORT_PATH = path.join(ROOT_DIR, "scan-result.json");

function parsePositiveInt(value, fallback) {
    const parsed = Number.parseInt(value, 10);
    return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

const config = {
    port: parsePositiveInt(process.env.PORT, 3000),
    rootDir: ROOT_DIR,
    publicDir: PUBLIC_DIR,
    sampleReportPath: SAMPLE_REPORT_PATH,
    dataDir: path.resolve(process.env.DATA_DIR || path.join(ROOT_DIR, "data")),
    geminiApiKey: (process.env.GEMINI_API_KEY || "").trim(),
    geminiModel: (process.env.GEMINI_MODEL || "gemini-2.5-flash").trim(),
    virusTotalApiKey: (process.env.VIRUSTOTAL_API_KEY || "").trim(),
    scanTimeoutMs: parsePositiveInt(process.env.SCAN_TIMEOUT_MS, 180_000),
    toolTimeoutMs: parsePositiveInt(process.env.TOOL_TIMEOUT_MS, 25_000),
    maxConcurrentScans: parsePositiveInt(process.env.MAX_CONCURRENT_SCANS, 2),
    maxTrivyBufferBytes: 32 * 1024 * 1024,
    maxJsonBodyBytes: 64 * 1024,
    maxUploadBodyBytes: 2 * 1024 * 1024,
    historyLimit: 100
};

function getIntegrationStatus() {
    return {
        geminiConfigured: Boolean(config.geminiApiKey),
        geminiModel: config.geminiConfigured ? config.geminiModel : null,
        virusTotalConfigured: Boolean(config.virusTotalApiKey)
    };
}

module.exports = {
    config,
    getIntegrationStatus
};
