const fs = require("fs").promises;
const path = require("path");
const crypto = require("crypto");
const { config } = require("./config");
const { extractTrivyMetrics, toScanSummary } = require("./scoring");

const HISTORY_FILE = path.join(config.dataDir, "scan-history.json");
const MAX_STORED_VULNS = 1500;

let writeChain = Promise.resolve();

async function ensureDataDir() {
    await fs.mkdir(config.dataDir, { recursive: true });
}

async function readAllScans() {
    try {
        const raw = await fs.readFile(HISTORY_FILE, "utf8");
        const parsed = JSON.parse(raw);
        return Array.isArray(parsed) ? parsed : [];
    } catch (err) {
        if (err.code === "ENOENT") {
            return [];
        }
        throw err;
    }
}

async function writeAllScans(records) {
    await ensureDataDir();
    const tmpFile = `${HISTORY_FILE}.${crypto.randomBytes(6).toString("hex")}.tmp`;
    await fs.writeFile(tmpFile, JSON.stringify(records, null, 2), "utf8");
    await fs.rename(tmpFile, HISTORY_FILE);
}

function enqueueWrite(task) {
    const next = writeChain.then(task, task);
    writeChain = next.catch(() => {});
    return next;
}

function compactRecordForStorage(record) {
    const vulns = Array.isArray(record.vulnerabilities) ? record.vulnerabilities : [];
    const truncated = vulns.length > MAX_STORED_VULNS;

    return {
        id: record.id || crypto.randomUUID(),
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

function saveScanRecord(record) {
    return enqueueWrite(async () => {
        const scans = await readAllScans();
        const compacted = compactRecordForStorage(record);
        const updated = [compacted, ...scans].slice(0, config.historyLimit);
        await writeAllScans(updated);
        return compacted;
    });
}

async function listScanSummaries() {
    const scans = await readAllScans();
    return scans
        .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt))
        .map(toScanSummary);
}

async function getScanById(id) {
    const scans = await readAllScans();
    return scans.find(item => item.id === id) || null;
}

function deleteScanById(id) {
    return enqueueWrite(async () => {
        const scans = await readAllScans();
        const filtered = scans.filter(item => item.id !== id);
        if (filtered.length === scans.length) {
            return false;
        }
        await writeAllScans(filtered);
        return true;
    });
}

function clearScans() {
    return enqueueWrite(async () => {
        await writeAllScans([]);
    });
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
    HISTORY_FILE,
    readAllScans,
    saveScanRecord,
    listScanSummaries,
    getScanById,
    deleteScanById,
    clearScans,
    loadArchivedSampleReport
};
