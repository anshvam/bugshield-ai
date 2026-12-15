const { execFile, spawn } = require("child_process");
const fs = require("fs").promises;
const http = require("http");
const https = require("https");
const os = require("os");
const path = require("path");
const tls = require("tls");
const crypto = require("crypto");
const { config } = require("./config");
const {
    validateDockerImage,
    validatePublicHttpUrl,
    sanitizeDependencyFilename,
    sanitizeSecretFilename,
    maskSecretValue
} = require("./validators");
const { extractTrivyMetrics } = require("./scoring");
const { saveScanRecord } = require("./storage");

class ScannerError extends Error {
    constructor(statusCode, message) {
        super(message);
        this.statusCode = statusCode;
    }
}

let activeScans = 0;

function getActiveScanStats() {
    return {
        activeScans,
        maxConcurrentScans: config.maxConcurrentScans
    };
}

async function withScanSlot(fn) {
    if (activeScans >= config.maxConcurrentScans) {
        throw new ScannerError(
            429,
            `Scanner capacity reached (${activeScans}/${config.maxConcurrentScans} active scans). Please wait and try again.`
        );
    }
    activeScans += 1;
    try {
        return await fn();
    } finally {
        activeScans = Math.max(0, activeScans - 1);
    }
}

function killProcessTree(proc) {
    if (!proc || !proc.pid) return;
    try {
        proc.kill("SIGTERM");
    } catch {
        // ignore
    }
    if (process.platform === "win32") {
        execFile("taskkill", ["/pid", String(proc.pid), "/T", "/F"], () => {});
    } else {
        setTimeout(() => {
            try {
                proc.kill("SIGKILL");
            } catch {
                // ignore
            }
        }, 1500).unref();
    }
}

function execTrivy(args, timeoutMs = config.scanTimeoutMs) {
    return new Promise((resolve, reject) => {
        const proc = spawn("trivy", args, {
            stdio: ["ignore", "pipe", "pipe"],
            windowsHide: true
        });

        const stdoutChunks = [];
        const stderrChunks = [];
        let stdoutBytes = 0;
        let stderrBytes = 0;
        let settled = false;
        let timedOut = false;

        const finish = (err, stdoutStr) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            if (err) reject(err);
            else resolve(stdoutStr);
        };

        const timer = setTimeout(() => {
            timedOut = true;
            killProcessTree(proc);
            finish(new ScannerError(504, "Security scan timed out before completing."));
        }, timeoutMs);
        timer.unref();

        proc.stdout.on("data", chunk => {
            stdoutBytes += chunk.length;
            if (stdoutBytes > config.maxTrivyBufferBytes) {
                killProcessTree(proc);
                finish(new ScannerError(500, "Trivy scan output exceeded maximum buffer limit."));
                return;
            }
            stdoutChunks.push(chunk);
        });

        proc.stderr.on("data", chunk => {
            if (stderrBytes < 16_384) {
                stderrBytes += chunk.length;
                stderrChunks.push(chunk);
            }
        });

        proc.on("error", error => {
            if (error.code === "ENOENT") {
                finish(
                    new ScannerError(
                        503,
                        "Trivy scanner binary is not available on this host. Run via Docker or install Trivy v0.74+."
                    )
                );
                return;
            }
            finish(new ScannerError(500, "Trivy scan failed."));
        });

        proc.on("close", code => {
            if (settled || timedOut) return;
            const stdout = Buffer.concat(stdoutChunks).toString("utf8");
            const stderr = Buffer.concat(stderrChunks).toString("utf8");
            if (code !== 0) {
                console.error("Trivy stderr:", stderr.slice(0, 1000));
                finish(new ScannerError(500, "Trivy scan failed."));
                return;
            }
            finish(null, stdout);
        });
    });
}

let execTrivyImpl = execTrivy;
let websiteProbeImpl = null;

function setScannerOverridesForTesting(overrides = {}) {
    const safe = overrides && typeof overrides === "object" ? overrides : {};
    execTrivyImpl = typeof safe.execTrivyFn === "function" ? safe.execTrivyFn : execTrivy;
    websiteProbeImpl = typeof safe.websiteProbeFn === "function" ? safe.websiteProbeFn : null;
}

let cachedTrivyStatus = null;
let cachedTrivyCheckedAt = 0;

async function checkTrivyAvailability(forceRefresh = false) {
    const now = Date.now();
    if (!forceRefresh && cachedTrivyStatus && now - cachedTrivyCheckedAt < 30_000) {
        return cachedTrivyStatus;
    }

    const result = await new Promise(resolve => {
        execFile("trivy", ["--version"], { timeout: 5000 }, (err, stdout) => {
            if (err) {
                resolve({ available: false, version: null });
                return;
            }
            const match = String(stdout || "").match(/Version:\s*([^\s\r\n]+)/i);
            resolve({
                available: true,
                version: match ? match[1] : String(stdout || "").trim().split(/\r?\n/)[0] || "detected"
            });
        });
    });

    cachedTrivyStatus = result;
    cachedTrivyCheckedAt = now;
    return result;
}

async function runTrivyRepoScan(repoUrl, displayName, userId) {
    return withScanSlot(async () => {
        const startedAt = Date.now();
        const stdout = await execTrivyImpl(["repo", repoUrl, "--list-all-pkgs", "--format", "json"]);
        const durationMs = Date.now() - startedAt;

        let parsed;
        try {
            parsed = JSON.parse(stdout);
        } catch {
            throw new ScannerError(500, "Trivy returned malformed JSON output.");
        }

        const metrics = extractTrivyMetrics(parsed, {
            target: displayName || repoUrl,
            scanType: "repo",
            durationMs
        });

        const saved = await saveScanRecord(
            {
                id: crypto.randomUUID(),
                createdAt: new Date().toISOString(),
                status: "Completed",
                ...metrics
            },
            userId
        );

        return { rawStdout: stdout, parsed, record: saved };
    });
}

function validateDockerScanInput(rawImage) {
    const validation = validateDockerImage(rawImage);
    if (!validation.valid) {
        throw new ScannerError(400, validation.error);
    }
    return validation.normalizedImage;
}

async function runTrivyImageScan(rawImage, userId) {
    const normalizedImage = validateDockerScanInput(rawImage);

    return withScanSlot(async () => {
        const startedAt = Date.now();
        const stdout = await execTrivyImpl(["image", normalizedImage, "--list-all-pkgs", "--format", "json"]);
        const durationMs = Date.now() - startedAt;

        let parsed;
        try {
            parsed = JSON.parse(stdout);
        } catch {
            throw new ScannerError(500, "Trivy returned malformed JSON output.");
        }

        const metrics = extractTrivyMetrics(parsed, {
            target: normalizedImage,
            scanType: "docker",
            durationMs
        });

        const saved = await saveScanRecord(
            {
                id: crypto.randomUUID(),
                createdAt: new Date().toISOString(),
                status: "Completed",
                ...metrics
            },
            userId
        );

        return { record: saved };
    });
}

function parseManifestSummary(filename, content) {
    const declared = [];
    if (filename === "package.json") {
        try {
            const pkg = JSON.parse(content);
            for (const [section, entries] of [
                ["dependencies", pkg.dependencies],
                ["devDependencies", pkg.devDependencies]
            ]) {
                if (entries && typeof entries === "object") {
                    for (const [name, version] of Object.entries(entries)) {
                        declared.push({ name, version: String(version), scope: section });
                    }
                }
            }
        } catch {
            // Invalid JSON handled by caller notes
        }
    } else if (filename === "requirements.txt") {
        for (const line of content.split(/\r?\n/)) {
            const clean = line.split("#")[0].trim();
            if (!clean || clean.startsWith("-")) continue;
            const match = clean.match(/^([A-Za-z0-9_.-]+)\s*(.*)$/);
            if (match) {
                declared.push({ name: match[1], version: match[2] || "unspecified", scope: "requirements" });
            }
        }
    }
    return declared;
}

function validateDependencyInput(files) {
    if (!Array.isArray(files) || files.length === 0 || files.length > 10) {
        throw new ScannerError(400, "Provide between 1 and 10 supported dependency manifest or lockfiles.");
    }

    const sanitizedFiles = [];
    const declaredPackages = [];
    let hasLockfile = false;

    for (const file of files) {
        const safeName = sanitizeDependencyFilename(file?.name);
        if (!safeName) {
            throw new ScannerError(
                400,
                `Unsupported dependency file "${String(file?.name || "")}". Allowed: package.json, package-lock.json, yarn.lock, pnpm-lock.yaml, requirements.txt, Pipfile.lock, poetry.lock, Gemfile.lock, go.mod, Cargo.lock, composer.lock, pom.xml.`
            );
        }
        if (typeof file?.content !== "string" || !file.content.trim()) {
            throw new ScannerError(400, `File "${safeName}" is empty.`);
        }
        if (safeName !== "package.json") {
            hasLockfile = true;
        }
        declaredPackages.push(...parseManifestSummary(safeName, file.content));
        sanitizedFiles.push({ name: safeName, content: file.content });
    }

    return { sanitizedFiles, declaredPackages, hasLockfile };
}

async function runDependencyAnalysis(files, userId) {
    const { sanitizedFiles, declaredPackages, hasLockfile } = validateDependencyInput(files);

    return withScanSlot(async () => {
        const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "bugshield-deps-"));
        const startedAt = Date.now();
        try {
            for (const file of sanitizedFiles) {
                await fs.writeFile(path.join(tmpDir, file.name), file.content, "utf8");
            }

            const stdout = await execTrivyImpl(
                ["fs", tmpDir, "--scanners", "vuln", "--list-all-pkgs", "--format", "json"],
                Math.min(config.scanTimeoutMs, 90_000)
            );
            const durationMs = Date.now() - startedAt;

            let parsed;
            try {
                parsed = JSON.parse(stdout);
            } catch {
                throw new ScannerError(500, "Trivy returned malformed JSON output.");
            }

            const targetLabel = sanitizedFiles.map(f => f.name).join(", ");
            const metrics = extractTrivyMetrics(parsed, {
                target: `Dependency Upload (${targetLabel})`,
                scanType: "dependency",
                durationMs
            });

            if (metrics.summary.totalPackagesAnalyzed === null && declaredPackages.length > 0) {
                metrics.summary.totalPackagesAnalyzed = declaredPackages.length;
            }

            const note =
                !hasLockfile && sanitizedFiles.some(f => f.name === "package.json")
                    ? "Only package.json was uploaded without a lockfile (package-lock.json, yarn.lock, or pnpm-lock.yaml). Trivy resolves exact CVEs from lockfiles; upload your lockfile for full transitive CVE detection."
                    : null;

            const saved = await saveScanRecord(
                {
                    id: crypto.randomUUID(),
                    createdAt: new Date().toISOString(),
                    status: "Completed",
                    ...metrics,
                    dependencyDetails: {
                        files: sanitizedFiles.map(f => f.name),
                        declaredPackages: declaredPackages.slice(0, 300),
                        note
                    }
                },
                userId
            );

            return { record: saved };
        } finally {
            await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => {});
        }
    });
}

function validateSecretScanInput({ files, snippet, filename }) {
    const targets = [];

    if (Array.isArray(files) && files.length > 0) {
        if (files.length > 10) {
            throw new ScannerError(400, "Maximum 10 files per secret scan.");
        }
        for (const item of files) {
            if (typeof item?.content !== "string" || !item.content.trim()) continue;
            targets.push({
                name: sanitizeSecretFilename(item.name),
                content: item.content
            });
        }
    } else if (typeof snippet === "string" && snippet.trim()) {
        targets.push({
            name: sanitizeSecretFilename(filename || "pasted-snippet.txt"),
            content: snippet
        });
    }

    if (targets.length === 0) {
        throw new ScannerError(400, "Provide a code/config snippet or at least one non-empty file to scan.");
    }

    return targets;
}

async function runSecretScan(payload, userId) {
    const targets = validateSecretScanInput(payload || {});

    return withScanSlot(async () => {
        const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "bugshield-secrets-"));
        const startedAt = Date.now();
        try {
            // Avoid duplicate filename overwrites
            const usedNames = new Set();
            for (let i = 0; i < targets.length; i += 1) {
                let finalName = targets[i].name;
                if (usedNames.has(finalName)) {
                    finalName = `${i}-${finalName}`;
                }
                usedNames.add(finalName);
                await fs.writeFile(path.join(tmpDir, finalName), targets[i].content, "utf8");
            }

            const stdout = await execTrivyImpl(
                ["fs", tmpDir, "--scanners", "secret", "--format", "json"],
                Math.min(config.scanTimeoutMs, 60_000)
            );
            const durationMs = Date.now() - startedAt;

            let parsed;
            try {
                parsed = JSON.parse(stdout);
            } catch {
                throw new ScannerError(500, "Trivy returned malformed JSON output.");
            }

            const label = targets.map(t => t.name).join(", ");
            const metrics = extractTrivyMetrics(parsed, {
                target: `Secret Scan (${label})`,
                scanType: "secret",
                durationMs
            });

            // Double-ensure every match is masked and tempDir path is stripped
            metrics.secrets = metrics.secrets.map(secret => ({
                ...secret,
                Target: path.basename(String(secret.Target || "snippet")),
                Match: maskSecretValue(secret.Match)
            }));

            const saved = await saveScanRecord(
                {
                    id: crypto.randomUUID(),
                    createdAt: new Date().toISOString(),
                    status: "Completed",
                    ...metrics
                },
                userId
            );

            return { record: saved };
        } finally {
            await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => {});
        }
    });
}

function singleHttpRequest(urlObj, timeoutMs) {
    return new Promise((resolve, reject) => {
        const client = urlObj.protocol === "https:" ? https : http;
        const req = client.request(
            urlObj,
            {
                method: "GET",
                timeout: timeoutMs,
                headers: {
                    "User-Agent": "BugShield-AI-SecurityScanner/1.0",
                    Accept: "text/html,application/xhtml+xml,*/*;q=0.8"
                },
                rejectUnauthorized: true
            },
            res => {
                // Consume minimal response body cleanly without buffering large pages
                res.resume();
                resolve({
                    statusCode: res.statusCode,
                    headers: res.headers,
                    location: res.headers.location || null
                });
            }
        );

        req.on("timeout", () => {
            req.destroy(new ScannerError(504, `Timed out connecting to ${urlObj.hostname}.`));
        });

        req.on("error", err => {
            if (err instanceof ScannerError) {
                reject(err);
                return;
            }
            reject(new ScannerError(502, `Connection failed (${err.code || err.message}).`));
        });

        req.end();
    });
}

function inspectTlsCertificate(hostname, port = 443, timeoutMs = 10_000) {
    return new Promise(resolve => {
        let settled = false;
        const finish = payload => {
            if (settled) return;
            settled = true;
            resolve(payload);
        };

        const socket = tls.connect(
            {
                host: hostname,
                port,
                servername: hostname,
                rejectUnauthorized: false,
                timeout: timeoutMs
            },
            () => {
                try {
                    const cert = socket.getPeerCertificate(false);
                    const protocol = socket.getProtocol();
                    const cipher = socket.getCipher();
                    const authorized = socket.authorized;
                    const authError = socket.authorizationError || null;

                    let daysRemaining = null;
                    if (cert?.valid_to) {
                        const expiresAt = new Date(cert.valid_to).getTime();
                        if (Number.isFinite(expiresAt)) {
                            daysRemaining = Math.floor((expiresAt - Date.now()) / (24 * 60 * 60 * 1000));
                        }
                    }

                    socket.end();
                    finish({
                        available: Boolean(cert && Object.keys(cert).length > 0),
                        authorized,
                        authorizationError: authError ? String(authError) : null,
                        protocol: protocol || null,
                        cipher: cipher?.name || null,
                        subject: cert?.subject?.CN || null,
                        issuer: cert?.issuer?.O || cert?.issuer?.CN || null,
                        validFrom: cert?.valid_from || null,
                        validTo: cert?.valid_to || null,
                        daysRemaining
                    });
                } catch {
                    socket.destroy();
                    finish({ available: false, error: "Could not read peer certificate." });
                }
            }
        );

        socket.on("timeout", () => {
            socket.destroy();
            finish({ available: false, error: "TLS handshake timed out." });
        });

        socket.on("error", err => {
            finish({ available: false, error: err.code || err.message });
        });
    });
}

const EXPECTED_SECURITY_HEADERS = [
    {
        key: "strict-transport-security",
        label: "Strict-Transport-Security (HSTS)",
        severity: "HIGH",
        recommendation: "Enforce HTTPS via Strict-Transport-Security: max-age=31536000; includeSubDomains"
    },
    {
        key: "content-security-policy",
        label: "Content-Security-Policy (CSP)",
        severity: "HIGH",
        recommendation: "Define a strict Content-Security-Policy to mitigate XSS and injection attacks."
    },
    {
        key: "x-frame-options",
        label: "X-Frame-Options",
        severity: "MEDIUM",
        recommendation: "Set X-Frame-Options: DENY or SAMEORIGIN to prevent clickjacking."
    },
    {
        key: "x-content-type-options",
        label: "X-Content-Type-Options",
        severity: "MEDIUM",
        recommendation: "Set X-Content-Type-Options: nosniff to block MIME-type sniffing."
    },
    {
        key: "referrer-policy",
        label: "Referrer-Policy",
        severity: "LOW",
        recommendation: "Set Referrer-Policy: strict-origin-when-cross-origin or no-referrer."
    },
    {
        key: "permissions-policy",
        label: "Permissions-Policy",
        severity: "LOW",
        recommendation: "Restrict sensitive browser APIs using Permissions-Policy."
    },
    {
        key: "cross-origin-opener-policy",
        label: "Cross-Origin-Opener-Policy (COOP)",
        severity: "LOW",
        recommendation: "Set Cross-Origin-Opener-Policy: same-origin for process isolation."
    }
];

async function validateWebsiteScanInput(rawUrl) {
    const initial = await validatePublicHttpUrl(rawUrl, { checkDns: !websiteProbeImpl });
    if (!initial.valid) {
        throw new ScannerError(400, initial.error);
    }
    return initial.url;
}

async function runWebsiteSecurityCheck(rawUrl, userId, prevalidatedUrl = null) {
    const startedAt = Date.now();
    const initialUrl = prevalidatedUrl || (await validateWebsiteScanInput(rawUrl));

    let currentUrl = initialUrl;
    const redirectChain = [];
    let finalResponse = null;
    let tlsInfo = null;

    if (websiteProbeImpl) {
        const mocked = await websiteProbeImpl(initialUrl);
        finalResponse = mocked.response;
        currentUrl = mocked.finalUrl ? new URL(mocked.finalUrl) : initialUrl;
        tlsInfo = mocked.tls || null;
    } else {
        for (let hop = 0; hop < 5; hop += 1) {
            const response = await singleHttpRequest(currentUrl, config.toolTimeoutMs);
            const isRedirect =
                response.statusCode >= 300 && response.statusCode < 400 && Boolean(response.location);
            if (!isRedirect) {
                finalResponse = response;
                break;
            }

            const nextTarget = new URL(response.location, currentUrl).toString();
            const nextValidation = await validatePublicHttpUrl(nextTarget, { checkDns: true });
            if (!nextValidation.valid) {
                throw new ScannerError(400, `Redirect blocked: ${nextValidation.error}`);
            }
            redirectChain.push({
                from: currentUrl.toString(),
                to: nextValidation.url.toString(),
                statusCode: response.statusCode
            });
            currentUrl = nextValidation.url;
        }
    }

    if (!finalResponse) {
        throw new ScannerError(502, "Too many HTTP redirects.");
    }

    const usesHttps = currentUrl.protocol === "https:";
    if (!tlsInfo) {
        tlsInfo = usesHttps
            ? await inspectTlsCertificate(
                  currentUrl.hostname,
                  Number(currentUrl.port) || 443,
                  Math.min(config.toolTimeoutMs, 10_000)
              )
            : { available: false, reason: "Site responded over plain HTTP without HTTPS." };
    }

    const presentHeaders = [];
    const missingHeaders = [];
    const headerVulns = [];

    for (const spec of EXPECTED_SECURITY_HEADERS) {
        const value = finalResponse.headers[spec.key];
        if (value) {
            presentHeaders.push({
                header: spec.key,
                label: spec.label,
                value: Array.isArray(value) ? value.join(", ") : String(value)
            });
        } else {
            missingHeaders.push({
                header: spec.key,
                label: spec.label,
                severity: spec.severity,
                recommendation: spec.recommendation
            });
            headerVulns.push({
                Target: currentUrl.hostname,
                Severity: spec.severity,
                VulnerabilityID: `MISSING-${spec.key.toUpperCase()}`,
                PkgName: "HTTP Security Header",
                InstalledVersion: "Absent",
                FixedVersion: spec.recommendation,
                Title: `Missing ${spec.label}`
            });
        }
    }

    if (!usesHttps) {
        headerVulns.unshift({
            Target: currentUrl.hostname,
            Severity: "CRITICAL",
            VulnerabilityID: "INSECURE-HTTP",
            PkgName: "Transport Security",
            InstalledVersion: "HTTP",
            FixedVersion: "Redirect all traffic to HTTPS with TLS 1.2+",
            Title: "Site does not enforce HTTPS"
        });
    } else if (tlsInfo.available && !tlsInfo.authorized) {
        headerVulns.unshift({
            Target: currentUrl.hostname,
            Severity: "HIGH",
            VulnerabilityID: "INVALID-TLS-CERT",
            PkgName: "TLS Certificate",
            InstalledVersion: tlsInfo.authorizationError || "Untrusted",
            FixedVersion: "Install a valid CA-signed certificate",
            Title: "TLS certificate trust validation failed"
        });
    }

    const counts = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 };
    for (const item of headerVulns) {
        const key = item.Severity.toLowerCase();
        if (key in counts) counts[key] += 1;
    }

    const headerRatio = presentHeaders.length / EXPECTED_SECURITY_HEADERS.length;
    let score = Math.round(headerRatio * 60 + (usesHttps ? 25 : 0) + (tlsInfo.authorized ? 15 : 0));
    score = Math.max(0, Math.min(100, score));
    let grade = "F";
    if (score >= 95) grade = "A+";
    else if (score >= 85) grade = "A";
    else if (score >= 70) grade = "B";
    else if (score >= 55) grade = "C";
    else if (score >= 40) grade = "D";

    const durationMs = Date.now() - startedAt;
    const saved = await saveScanRecord(
        {
            id: crypto.randomUUID(),
            scanType: "website",
            target: currentUrl.toString(),
            createdAt: new Date().toISOString(),
            durationMs,
            status: "Completed",
            securityScore: score,
            grade,
            summary: {
                totalVulnerabilities: headerVulns.length,
                ...counts,
                secretsCount: 0,
                totalPackagesAnalyzed: null,
                vulnerableDependencies: 0,
                packageInventoryAvailable: false
            },
            vulnerabilities: headerVulns,
            secrets: [],
            websiteDetails: {
                requestedUrl: initialUrl.toString(),
                finalUrl: currentUrl.toString(),
                statusCode: finalResponse.statusCode,
                usesHttps,
                redirectChain,
                tls: tlsInfo,
                presentHeaders,
                missingHeaders,
                serverHeader: finalResponse.headers.server || null
            }
        },
        userId
    );

    return { record: saved };
}

module.exports = {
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
    runWebsiteSecurityCheck,
    setScannerOverridesForTesting
};
