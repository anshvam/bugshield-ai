const http = require("http");
const { config, getIntegrationStatus } = require("./lib/config");
const {
    HttpRequestError,
    sendJson,
    sendError,
    readJsonBody,
    createRateLimiter,
    serveStaticFile
} = require("./lib/httpUtils");
const { validateGithubRepoUrl } = require("./lib/validators");
const { computeDashboardStats } = require("./lib/scoring");
const {
    readAllScans,
    listScanSummaries,
    getScanById,
    deleteScanById,
    clearScans,
    loadArchivedSampleReport
} = require("./lib/storage");
const {
    ScannerError,
    getActiveScanStats,
    checkTrivyAvailability,
    runTrivyRepoScan,
    runTrivyImageScan,
    runDependencyAnalysis,
    runSecretScan,
    runWebsiteSecurityCheck
} = require("./lib/scanners");
const {
    checkLinkSafety,
    reviewCodeSnippet,
    askSecurityAssistant
} = require("./lib/integrations");

// Rate limiters protect server & external APIs from abuse
const heavyScanLimiter = createRateLimiter({ windowMs: 5 * 60 * 1000, maxRequests: 20 });
const apiLimiter = createRateLimiter({ windowMs: 60 * 1000, maxRequests: 90 });

function enforceRateLimit(limiter, req, res) {
    const check = limiter(req);
    if (!check.allowed) {
        sendError(res, 429, "Rate limit exceeded. Please wait before sending more requests.", {
            retryAfterSec: check.retryAfterSec
        });
        return false;
    }
    return true;
}

function handleError(res, err) {
    if (err instanceof HttpRequestError || err instanceof ScannerError) {
        sendError(res, err.statusCode, err.message);
        return;
    }
    console.error("Unhandled request error:", err);
    sendError(res, 500, "Internal server error.");
}

async function handleApiRoute(req, res, parsedUrl) {
    const { pathname, searchParams } = parsedUrl;
    const method = req.method;

    // 1. Preserve original POST /scan endpoint contract
    if (pathname === "/scan" && method === "POST") {
        if (!enforceRateLimit(heavyScanLimiter, req, res)) return;

        const body = await readJsonBody(req, config.maxJsonBodyBytes);
        const validation = validateGithubRepoUrl(body.repoUrl);
        if (!validation.valid) {
            sendError(res, 400, validation.error);
            return;
        }

        console.log("Scanning repository:", validation.normalizedUrl);
        const result = await runTrivyRepoScan(validation.normalizedUrl, validation.repoName);

        sendJson(res, 200, result.rawStdout, {
            "X-BugShield-Scan-Id": result.record.id,
            "X-BugShield-Duration-Ms": String(result.record.durationMs),
            "X-BugShield-Score": String(result.record.securityScore)
        });
        return;
    }

    if (pathname === "/api/status" && method === "GET") {
        const [trivy, scans] = await Promise.all([checkTrivyAvailability(), listScanSummaries()]);
        sendJson(res, 200, {
            status: "ok",
            trivy,
            integrations: getIntegrationStatus(),
            concurrency: getActiveScanStats(),
            limits: {
                scanTimeoutMs: config.scanTimeoutMs,
                maxJsonBodyBytes: config.maxJsonBodyBytes,
                maxUploadBodyBytes: config.maxUploadBodyBytes
            },
            historyCount: scans.length
        });
        return;
    }

    if (pathname === "/api/dashboard" && method === "GET") {
        const days = Number.parseInt(searchParams.get("days") || "30", 10);
        const [scans, trivy] = await Promise.all([readAllScans(), checkTrivyAvailability()]);
        const dashboard = computeDashboardStats(scans, days);
        sendJson(res, 200, {
            ...dashboard,
            engine: {
                trivy,
                integrations: getIntegrationStatus(),
                concurrency: getActiveScanStats()
            }
        });
        return;
    }

    if (pathname === "/api/scans" && method === "GET") {
        const scans = await listScanSummaries();
        sendJson(res, 200, { scans });
        return;
    }

    if (pathname === "/api/scans" && method === "DELETE") {
        await clearScans();
        sendJson(res, 200, { cleared: true });
        return;
    }

    if (pathname.startsWith("/api/scans/")) {
        const scanId = decodeURIComponent(pathname.slice("/api/scans/".length));
        if (!scanId || scanId.includes("/")) {
            sendError(res, 400, "Invalid scan ID.");
            return;
        }

        if (method === "GET") {
            const scan = await getScanById(scanId);
            if (!scan) {
                sendError(res, 404, "Scan report not found.");
                return;
            }
            sendJson(res, 200, { scan });
            return;
        }

        if (method === "DELETE") {
            const deleted = await deleteScanById(scanId);
            if (!deleted) {
                sendError(res, 404, "Scan report not found.");
                return;
            }
            sendJson(res, 200, { deleted: true, id: scanId });
            return;
        }
    }

    if (pathname === "/api/sample-report" && method === "GET") {
        const sample = await loadArchivedSampleReport();
        if (!sample) {
            sendError(res, 404, "Sample report file (scan-result.json) was not found.");
            return;
        }
        sendJson(res, 200, { scan: sample });
        return;
    }

    if (pathname === "/api/scan/docker" && method === "POST") {
        if (!enforceRateLimit(heavyScanLimiter, req, res)) return;
        const body = await readJsonBody(req, config.maxJsonBodyBytes);
        console.log("Scanning Docker image:", body.image);
        const { record } = await runTrivyImageScan(body.image);
        sendJson(res, 200, { scan: record });
        return;
    }

    if (pathname === "/api/tools/website" && method === "POST") {
        if (!enforceRateLimit(apiLimiter, req, res)) return;
        const body = await readJsonBody(req, config.maxJsonBodyBytes);
        const { record } = await runWebsiteSecurityCheck(body.url);
        sendJson(res, 200, { scan: record });
        return;
    }

    if (pathname === "/api/tools/dependencies" && method === "POST") {
        if (!enforceRateLimit(heavyScanLimiter, req, res)) return;
        const body = await readJsonBody(req, config.maxUploadBodyBytes);
        const { record } = await runDependencyAnalysis(body.files);
        sendJson(res, 200, { scan: record });
        return;
    }

    if (pathname === "/api/tools/secrets" && method === "POST") {
        if (!enforceRateLimit(heavyScanLimiter, req, res)) return;
        const body = await readJsonBody(req, config.maxUploadBodyBytes);
        const { record } = await runSecretScan(body);
        sendJson(res, 200, { scan: record });
        return;
    }

    if (pathname === "/api/tools/code-review" && method === "POST") {
        if (!enforceRateLimit(apiLimiter, req, res)) return;
        const body = await readJsonBody(req, config.maxUploadBodyBytes);
        const outcome = await reviewCodeSnippet({ code: body.code, language: body.language });
        if (!outcome.ok) {
            sendError(res, outcome.statusCode, outcome.error);
            return;
        }
        sendJson(res, outcome.statusCode, outcome.result);
        return;
    }

    if (pathname === "/api/tools/link-check" && method === "POST") {
        if (!enforceRateLimit(apiLimiter, req, res)) return;
        const body = await readJsonBody(req, config.maxJsonBodyBytes);
        const outcome = await checkLinkSafety(body.url);
        if (!outcome.ok) {
            sendError(res, outcome.statusCode, outcome.error);
            return;
        }
        sendJson(res, outcome.statusCode, outcome.result);
        return;
    }

    if (pathname === "/api/ai/chat" && method === "POST") {
        if (!enforceRateLimit(apiLimiter, req, res)) return;
        const body = await readJsonBody(req, config.maxJsonBodyBytes);
        let scanRecord = null;
        if (typeof body.scanId === "string" && body.scanId.trim()) {
            scanRecord = await getScanById(body.scanId.trim());
        } else {
            const allScans = await readAllScans();
            if (allScans.length > 0) {
                scanRecord = allScans.sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt))[0];
            }
        }

        const outcome = await askSecurityAssistant({
            message: body.message,
            scanRecord,
            conversation: body.conversation
        });

        if (!outcome.ok) {
            sendError(res, outcome.statusCode, outcome.error, {
                configured: outcome.configured ?? false
            });
            return;
        }
        sendJson(res, outcome.statusCode, outcome);
        return;
    }

    sendError(res, 404, "Endpoint not found.");
}

const server = http.createServer(async (req, res) => {
    try {
        const parsedUrl = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
        const { pathname } = parsedUrl;

        if (pathname === "/scan" || pathname.startsWith("/api/")) {
            await handleApiRoute(req, res, parsedUrl);
            return;
        }

        if (req.method !== "GET" && req.method !== "HEAD") {
            sendError(res, 405, "Method not allowed.");
            return;
        }

        serveStaticFile(res, config.publicDir, pathname);
    } catch (err) {
        handleError(res, err);
    }
});

server.requestTimeout = config.scanTimeoutMs + 15_000;

server.listen(config.port, () => {
    console.log(`BugShield AI server running at http://localhost:${config.port}`);
});
