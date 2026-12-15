const http = require("http");
const { config, getIntegrationStatus } = require("./lib/config");
const {
    HttpRequestError,
    sendJson,
    sendError,
    readJsonBody,
    isTrustedSameOrigin,
    createRateLimiter,
    serveStaticFile
} = require("./lib/httpUtils");
const { DatabaseError, checkDbStatus, warmupDb, closeDb } = require("./lib/db");
const {
    resolveAuthenticatedSession,
    requireAuth,
    handleGoogleAuthStart,
    handleGoogleAuthCallback,
    handleLogout,
    handleGetAuthMe
} = require("./lib/auth");
const { QuotaError, runQuotaProtectedScan } = require("./lib/quota");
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
    validateDockerScanInput,
    validateDependencyInput,
    validateSecretScanInput,
    validateWebsiteScanInput,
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

function enforceTrustedOrigin(req, res) {
    if (!isTrustedSameOrigin(req)) {
        sendError(res, 403, "Cross-origin state-changing request rejected.");
        return false;
    }
    return true;
}

function assertQuotaAvailableFast(auth, res) {
    if (auth.quota.used >= auth.quota.limit) {
        sendError(
            res,
            403,
            `Free scan limit reached (${auth.quota.limit}/${auth.quota.limit} successful scans used on this Google account).`,
            { code: "QUOTA_EXCEEDED", quota: auth.quota }
        );
        return false;
    }
    return true;
}

function buildQuotaHeaders(quota) {
    if (!quota) return {};
    return {
        "X-BugShield-Quota-Limit": String(quota.limit),
        "X-BugShield-Quota-Used": String(quota.used),
        "X-BugShield-Quota-Remaining": String(quota.remaining)
    };
}

function handleError(res, err) {
    if (err instanceof QuotaError) {
        sendError(res, err.statusCode, err.message, {
            code: err.code,
            ...(err.quota ? { quota: err.quota } : {})
        });
        return;
    }
    if (err instanceof HttpRequestError || err instanceof ScannerError || err instanceof DatabaseError) {
        sendError(res, err.statusCode, err.message);
        return;
    }
    console.error("Unhandled request error:", err);
    sendError(res, 500, "Internal server error.");
}

async function handleApiRoute(req, res, parsedUrl) {
    const { pathname, searchParams } = parsedUrl;
    const method = req.method;

    // Health check endpoint (Docker / Render)
    if (pathname === "/healthz" && method === "GET") {
        const database = await checkDbStatus();
        sendJson(res, 200, { status: "ok", database });
        return;
    }

    // Google OAuth & session routes
    if (pathname === "/auth/google" && method === "GET") {
        await handleGoogleAuthStart(req, res, searchParams);
        return;
    }

    if (pathname === "/auth/google/callback" && method === "GET") {
        await handleGoogleAuthCallback(req, res, searchParams);
        return;
    }

    if (pathname === "/auth/logout" && method === "POST") {
        if (!enforceTrustedOrigin(req, res)) return;
        await handleLogout(req, res);
        return;
    }

    if (pathname === "/api/auth/me" && method === "GET") {
        await handleGetAuthMe(req, res);
        return;
    }

    // 1. Preserve original POST /scan endpoint contract (now authenticated & quota-enforced)
    if (pathname === "/scan" && method === "POST") {
        if (!enforceTrustedOrigin(req, res)) return;
        const auth = await requireAuth(req, res);
        if (!auth) return;
        if (!enforceRateLimit(heavyScanLimiter, req, res)) return;
        if (!assertQuotaAvailableFast(auth, res)) return;

        const body = await readJsonBody(req, config.maxJsonBodyBytes);
        const validation = validateGithubRepoUrl(body.repoUrl);
        if (!validation.valid) {
            sendError(res, 400, validation.error);
            return;
        }

        console.log("Scanning repository:", validation.normalizedUrl);
        const outcome = await runQuotaProtectedScan({
            user: auth.user,
            scanType: "repo",
            execute: () => runTrivyRepoScan(validation.normalizedUrl, validation.repoName, auth.user._id)
        });

        sendJson(res, 200, outcome.rawStdout, {
            "X-BugShield-Scan-Id": outcome.record.id,
            "X-BugShield-Duration-Ms": String(outcome.record.durationMs),
            "X-BugShield-Score": String(outcome.record.securityScore),
            ...buildQuotaHeaders(outcome.quota)
        });
        return;
    }

    if (pathname === "/api/status" && method === "GET") {
        let auth = null;
        try {
            auth = await resolveAuthenticatedSession(req);
        } catch (err) {
            console.warn("Status auth check warning:", err.message);
        }

        const [trivy, database, scans] = await Promise.all([
            checkTrivyAvailability(),
            checkDbStatus(),
            auth ? listScanSummaries(auth.user._id).catch(() => []) : Promise.resolve([])
        ]);

        sendJson(res, 200, {
            status: "ok",
            trivy,
            integrations: getIntegrationStatus(),
            database,
            concurrency: getActiveScanStats(),
            limits: {
                freeScanLimit: config.freeScanLimit,
                scanTimeoutMs: config.scanTimeoutMs,
                maxJsonBodyBytes: config.maxJsonBodyBytes,
                maxUploadBodyBytes: config.maxUploadBodyBytes
            },
            authenticated: Boolean(auth),
            user: auth ? auth.publicUser : null,
            quota: auth ? auth.quota : null,
            historyCount: scans.length
        });
        return;
    }

    if (pathname === "/api/dashboard" && method === "GET") {
        const days = Number.parseInt(searchParams.get("days") || "30", 10);
        let auth = null;
        try {
            auth = await resolveAuthenticatedSession(req);
        } catch (err) {
            console.warn("Dashboard auth check warning:", err.message);
        }

        const [scans, trivy, database] = await Promise.all([
            auth ? readAllScans(auth.user._id).catch(() => []) : Promise.resolve([]),
            checkTrivyAvailability(),
            checkDbStatus()
        ]);
        const dashboard = computeDashboardStats(scans, days);
        sendJson(res, 200, {
            ...dashboard,
            authenticated: Boolean(auth),
            quota: auth ? auth.quota : null,
            engine: {
                trivy,
                integrations: getIntegrationStatus(),
                database,
                concurrency: getActiveScanStats()
            }
        });
        return;
    }

    if (pathname === "/api/scans" && method === "GET") {
        const auth = await requireAuth(req, res);
        if (!auth) return;
        const scans = await listScanSummaries(auth.user._id);
        sendJson(res, 200, { scans });
        return;
    }

    if (pathname === "/api/scans" && method === "DELETE") {
        if (!enforceTrustedOrigin(req, res)) return;
        const auth = await requireAuth(req, res);
        if (!auth) return;
        await clearScans(auth.user._id);
        sendJson(res, 200, { cleared: true, quota: auth.quota });
        return;
    }

    if (pathname.startsWith("/api/scans/")) {
        const auth = await requireAuth(req, res);
        if (!auth) return;

        const scanId = decodeURIComponent(pathname.slice("/api/scans/".length));
        if (!scanId || scanId.includes("/")) {
            sendError(res, 400, "Invalid scan ID.");
            return;
        }

        if (method === "GET") {
            const scan = await getScanById(scanId, auth.user._id);
            if (!scan) {
                sendError(res, 404, "Scan report not found.");
                return;
            }
            sendJson(res, 200, { scan });
            return;
        }

        if (method === "DELETE") {
            if (!enforceTrustedOrigin(req, res)) return;
            const deleted = await deleteScanById(scanId, auth.user._id);
            if (!deleted) {
                sendError(res, 404, "Scan report not found.");
                return;
            }
            sendJson(res, 200, { deleted: true, id: scanId, quota: auth.quota });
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
        if (!enforceTrustedOrigin(req, res)) return;
        const auth = await requireAuth(req, res);
        if (!auth) return;
        if (!enforceRateLimit(heavyScanLimiter, req, res)) return;
        if (!assertQuotaAvailableFast(auth, res)) return;

        const body = await readJsonBody(req, config.maxJsonBodyBytes);
        const normalizedImage = validateDockerScanInput(body.image);
        console.log("Scanning Docker image:", normalizedImage);

        const outcome = await runQuotaProtectedScan({
            user: auth.user,
            scanType: "docker",
            execute: () => runTrivyImageScan(normalizedImage, auth.user._id)
        });
        sendJson(res, 200, { scan: outcome.record, quota: outcome.quota }, buildQuotaHeaders(outcome.quota));
        return;
    }

    if (pathname === "/api/tools/website" && method === "POST") {
        if (!enforceTrustedOrigin(req, res)) return;
        const auth = await requireAuth(req, res);
        if (!auth) return;
        if (!enforceRateLimit(apiLimiter, req, res)) return;
        if (!assertQuotaAvailableFast(auth, res)) return;

        const body = await readJsonBody(req, config.maxJsonBodyBytes);
        const validatedUrl = await validateWebsiteScanInput(body.url);

        const outcome = await runQuotaProtectedScan({
            user: auth.user,
            scanType: "website",
            execute: () => runWebsiteSecurityCheck(body.url, auth.user._id, validatedUrl)
        });
        sendJson(res, 200, { scan: outcome.record, quota: outcome.quota }, buildQuotaHeaders(outcome.quota));
        return;
    }

    if (pathname === "/api/tools/dependencies" && method === "POST") {
        if (!enforceTrustedOrigin(req, res)) return;
        const auth = await requireAuth(req, res);
        if (!auth) return;
        if (!enforceRateLimit(heavyScanLimiter, req, res)) return;
        if (!assertQuotaAvailableFast(auth, res)) return;

        const body = await readJsonBody(req, config.maxUploadBodyBytes);
        validateDependencyInput(body.files);

        const outcome = await runQuotaProtectedScan({
            user: auth.user,
            scanType: "dependency",
            execute: () => runDependencyAnalysis(body.files, auth.user._id)
        });
        sendJson(res, 200, { scan: outcome.record, quota: outcome.quota }, buildQuotaHeaders(outcome.quota));
        return;
    }

    if (pathname === "/api/tools/secrets" && method === "POST") {
        if (!enforceTrustedOrigin(req, res)) return;
        const auth = await requireAuth(req, res);
        if (!auth) return;
        if (!enforceRateLimit(heavyScanLimiter, req, res)) return;
        if (!assertQuotaAvailableFast(auth, res)) return;

        const body = await readJsonBody(req, config.maxUploadBodyBytes);
        validateSecretScanInput(body);

        const outcome = await runQuotaProtectedScan({
            user: auth.user,
            scanType: "secret",
            execute: () => runSecretScan(body, auth.user._id)
        });
        sendJson(res, 200, { scan: outcome.record, quota: outcome.quota }, buildQuotaHeaders(outcome.quota));
        return;
    }

    if (pathname === "/api/tools/code-review" && method === "POST") {
        if (!enforceTrustedOrigin(req, res)) return;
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
        if (!enforceTrustedOrigin(req, res)) return;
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
        if (!enforceTrustedOrigin(req, res)) return;
        const auth = await requireAuth(req, res);
        if (!auth) return;
        if (!enforceRateLimit(apiLimiter, req, res)) return;
        const body = await readJsonBody(req, config.maxJsonBodyBytes);
        let scanRecord = null;
        if (typeof body.scanId === "string" && body.scanId.trim()) {
            scanRecord = await getScanById(body.scanId.trim(), auth.user._id);
        } else {
            const allScans = await readAllScans(auth.user._id);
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

async function handleRequest(req, res) {
    try {
        const parsedUrl = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
        const { pathname } = parsedUrl;

        if (
            pathname === "/scan" ||
            pathname === "/healthz" ||
            pathname.startsWith("/api/") ||
            pathname.startsWith("/auth/")
        ) {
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
}

function createAppServer() {
    const server = http.createServer(handleRequest);
    server.requestTimeout = config.scanTimeoutMs + 15_000;
    return server;
}

if (require.main === module) {
    const server = createAppServer();
    warmupDb();

    server.listen(config.port, () => {
        console.log(`BugShield AI server running at http://localhost:${config.port}`);
    });

    const shutdown = () => {
        server.close(async () => {
            await closeDb();
            process.exit(0);
        });
    };
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
}

module.exports = {
    createAppServer,
    handleRequest
};
