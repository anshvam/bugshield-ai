import { icon } from "./icons.js";
import { renderPasswordStrengthView } from "./passwordTool.js";
import { renderScanReport } from "./reportView.js";
import {
    escapeHtml,
    formatDateTime,
    formatDuration,
    getGradeMeta,
    getScanTypeLabel,
    getSeverityBadge,
    renderSafeMarkdown,
    showToast
} from "./utils.js";

function renderStageProgress(container, percent, title, message) {
    container.innerHTML = `
        <div class="glass-card progress-card">
            <h3>${escapeHtml(title)}</h3>
            <p class="muted-subtext" style="margin-top: 6px;">${escapeHtml(message)}</p>
            <div class="progress-track">
                <div class="progress-fill" style="width: ${percent}%"></div>
            </div>
            <strong style="color: var(--accent-cyan); font-size: 18px;">${percent}%</strong>
        </div>
    `;
}

function startSimulatedStages(container, title, stages) {
    let idx = 0;
    renderStageProgress(container, 8, title, stages[0][1]);
    const timer = setInterval(() => {
        if (idx < stages.length) {
            const [pct, msg] = stages[idx];
            renderStageProgress(container, pct, title, msg);
            idx += 1;
        }
    }, 900);
    return () => clearInterval(timer);
}

// Compute client-side Trivy summary metrics if viewing raw /scan JSON directly
function normalizeTrivyClientPayload(data, targetFallback, durationMs, scanId) {
    const results = Array.isArray(data?.Results) ? data.Results : [];
    const vulnerabilities = [];
    const secrets = [];
    const pkgKeys = new Set();
    const vulnPkgKeys = new Set();
    let hasPkgs = false;
    const counts = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 };

    for (const item of results) {
        const tgt = item?.Target || targetFallback;
        if (Array.isArray(item?.Packages)) {
            hasPkgs = true;
            for (const p of item.Packages) {
                pkgKeys.add(`${tgt}::${p?.ID || `${p?.Name}@${p?.Version}`}`);
            }
        }
        if (Array.isArray(item?.Vulnerabilities)) {
            for (const v of item.Vulnerabilities) {
                const sev = String(v?.Severity || "UNKNOWN").toUpperCase();
                if (sev === "CRITICAL") counts.critical += 1;
                else if (sev === "HIGH") counts.high += 1;
                else if (sev === "MEDIUM") counts.medium += 1;
                else if (sev === "LOW") counts.low += 1;
                else counts.unknown += 1;
                vulnPkgKeys.add(`${tgt}::${v?.PkgID || `${v?.PkgName}@${v?.InstalledVersion}`}`);
                vulnerabilities.push({ ...v, Target: tgt, Severity: sev });
            }
        }
        if (Array.isArray(item?.Secrets)) {
            for (const s of item.Secrets) {
                secrets.push({ ...s, Target: tgt, Severity: String(s?.Severity || "HIGH").toUpperCase() });
            }
        }
    }

    const risk =
        counts.critical * 20 +
        counts.high * 10 +
        counts.medium * 4 +
        counts.low * 1 +
        secrets.length * 15;
    const score = Math.max(0, Math.min(100, Math.round(100 * Math.exp(-risk / 120))));
    let grade = "F";
    if (score >= 97) grade = "A+";
    else if (score >= 90) grade = "A";
    else if (score >= 80) grade = "B";
    else if (score >= 65) grade = "C";
    else if (score >= 50) grade = "D";

    return {
        id: scanId || "live-scan",
        scanType: "repo",
        target: data?.ArtifactName || targetFallback,
        createdAt: new Date().toISOString(),
        durationMs,
        trivyVersion: data?.Trivy?.Version || null,
        securityScore: score,
        grade,
        summary: {
            totalVulnerabilities: vulnerabilities.length,
            ...counts,
            secretsCount: secrets.length,
            totalPackagesAnalyzed: hasPkgs ? pkgKeys.size : null,
            vulnerableDependencies: vulnPkgKeys.size
        },
        vulnerabilities,
        secrets
    };
}

export function renderRepoScannerView(root, ctx) {
    root.innerHTML = `
        <div class="tool-page">
            <div class="glass-card tool-hero-card">
                <div class="tool-hero-head">
                    <span class="badge-pill badge-cyan">${icon("gitBranch", "icon", 14)} Trivy Repository Engine</span>
                    <h2>GitHub Repository Scanner</h2>
                    <p>Scan public GitHub repositories for dependency CVEs, OS package issues, and exposed secrets using Trivy.</p>
                </div>

                <form id="repoScanForm" class="form-inline-row">
                    <input type="text" id="repoUrl" class="input-control"
                        placeholder="https://github.com/username/repository"
                        value="${escapeHtml(ctx.pendingRepoUrl || "")}">
                    <button type="submit" id="scanButton" class="btn btn-primary">
                        ${icon("search", "icon", 16)} Scan Repository
                    </button>
                </form>

                <div class="capability-strip">
                    <span>${icon("checkCircle", "icon", 14)} Preserved POST /scan API</span>
                    <span>${icon("checkCircle", "icon", 14)} CVE &amp; Dependency Detection</span>
                    <span>${icon("checkCircle", "icon", 14)} Secret Scanning (Masked)</span>
                </div>
            </div>

            <section id="result"></section>
        </div>
    `;
    ctx.pendingRepoUrl = "";

    const form = document.getElementById("repoScanForm");
    const input = document.getElementById("repoUrl");
    const button = document.getElementById("scanButton");
    const result = document.getElementById("result");

    form.addEventListener("submit", async evt => {
        evt.preventDefault();
        const repoUrl = input.value.trim();

        if (!repoUrl || !repoUrl.startsWith("https://github.com/")) {
            result.innerHTML = `
                <div class="notice-banner notice-error">
                    ${icon("alertTriangle", "icon", 18)}
                    <span>Please enter a valid GitHub repository URL (e.g., https://github.com/owner/repo).</span>
                </div>
            `;
            return;
        }

        button.disabled = true;
        const stopStages = startSimulatedStages(result, "Scanning GitHub Repository...", [
            [18, "Validating repository URL and acquiring scanner slot..."],
            [36, "Cloning public repository via Trivy..."],
            [58, "Analyzing dependency manifests and lockfiles..."],
            [78, "Scanning for exposed secrets and credentials..."],
            [92, "Computing security score and compiling report..."]
        ]);

        const startedAt = Date.now();
        try {
            const response = await fetch("/scan", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ repoUrl })
            });

            const data = await response.json();
            stopStages();

            if (!response.ok) {
                result.innerHTML = `
                    <div class="notice-banner notice-error">
                        ${icon("alertTriangle", "icon", 18)}
                        <span>${escapeHtml(data.error || "Trivy scan failed.")}</span>
                    </div>
                `;
                return;
            }

            const scanId = response.headers.get("X-BugShield-Scan-Id");
            const durationHeader = Number(response.headers.get("X-BugShield-Duration-Ms"));
            const durationMs = Number.isFinite(durationHeader) && durationHeader > 0
                ? durationHeader
                : Date.now() - startedAt;

            const normalized = normalizeTrivyClientPayload(data, repoUrl, durationMs, scanId);
            await ctx.refreshState();

            const savedReport = scanId ? await ctx.fetchScanById(scanId) : null;
            renderScanReport(result, savedReport || normalized, {
                onAskAi: report => ctx.openAiWithScan(report.id)
            });
            showToast("Repository scan completed and saved to history.");
        } catch {
            stopStages();
            result.innerHTML = `
                <div class="notice-banner notice-error">
                    ${icon("alertTriangle", "icon", 18)}
                    <span>Network or server error occurred while scanning.</span>
                </div>
            `;
        } finally {
            button.disabled = false;
        }
    });
}

export function renderDockerScannerView(root, ctx) {
    root.innerHTML = `
        <div class="tool-page">
            <div class="glass-card tool-hero-card">
                <div class="tool-hero-head">
                    <span class="badge-pill badge-cyan">${icon("container", "icon", 14)} Container Security</span>
                    <h2>Docker Image Scanner</h2>
                    <p>Inspect container images with Trivy for OS package CVEs and language dependency vulnerabilities.</p>
                </div>

                <form id="dockerScanForm" class="form-inline-row">
                    <input type="text" id="dockerImageInput" class="input-control"
                        placeholder="e.g., alpine:3.18, nginx:1.25-alpine, node:22-bookworm-slim">
                    <button type="submit" id="dockerScanBtn" class="btn btn-primary">
                        ${icon("container", "icon", 16)} Scan Image
                    </button>
                </form>

                <div class="capability-strip">
                    <span>${icon("checkCircle", "icon", 14)} OS &amp; Library CVEs</span>
                    <span>${icon("checkCircle", "icon", 14)} Strict Image Reference Validation</span>
                    <span>${icon("checkCircle", "icon", 14)} Saved to Scan History</span>
                </div>
            </div>

            <section id="dockerResult"></section>
        </div>
    `;

    const form = document.getElementById("dockerScanForm");
    const input = document.getElementById("dockerImageInput");
    const btn = document.getElementById("dockerScanBtn");
    const result = document.getElementById("dockerResult");

    form.addEventListener("submit", async evt => {
        evt.preventDefault();
        const image = input.value.trim();
        if (!image) {
            result.innerHTML = `<div class="notice-banner notice-error">${icon("alertTriangle", "icon", 18)}<span>Enter a Docker image name and optional tag.</span></div>`;
            return;
        }

        btn.disabled = true;
        const stopStages = startSimulatedStages(result, `Scanning Image ${image}...`, [
            [20, "Pulling image metadata and layer manifest..."],
            [52, "Inspecting OS packages and binary dependencies..."],
            [82, "Matching CVEs against Trivy vulnerability database..."]
        ]);

        try {
            const res = await fetch("/api/scan/docker", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ image })
            });
            const data = await res.json();
            stopStages();

            if (!res.ok) {
                result.innerHTML = `<div class="notice-banner notice-error">${icon("alertTriangle", "icon", 18)}<span>${escapeHtml(data.error || "Docker scan failed.")}</span></div>`;
                return;
            }

            await ctx.refreshState();
            renderScanReport(result, data.scan, {
                onAskAi: report => ctx.openAiWithScan(report.id)
            });
            showToast("Docker image scan completed.");
        } catch {
            stopStages();
            result.innerHTML = `<div class="notice-banner notice-error">${icon("alertTriangle", "icon", 18)}<span>Failed to connect to Docker scan endpoint.</span></div>`;
        } finally {
            btn.disabled = false;
        }
    });
}

export function renderWebsiteSecurityView(root, ctx) {
    root.innerHTML = `
        <div class="tool-page">
            <div class="glass-card tool-hero-card">
                <div class="tool-hero-head">
                    <span class="badge-pill badge-cyan">${icon("globe", "icon", 14)} TLS &amp; Headers Audit</span>
                    <h2>Website Security Checker</h2>
                    <p>Analyze HTTPS enforcement, SSL/TLS certificate validity, cipher suite, and missing HTTP security headers.</p>
                </div>

                <form id="websiteForm" class="form-inline-row">
                    <input type="text" id="websiteUrlInput" class="input-control" placeholder="https://example.com">
                    <button type="submit" id="websiteScanBtn" class="btn btn-primary">
                        ${icon("globe", "icon", 16)} Audit Website
                    </button>
                </form>
            </div>

            <section id="websiteResult"></section>
        </div>
    `;

    const form = document.getElementById("websiteForm");
    const input = document.getElementById("websiteUrlInput");
    const btn = document.getElementById("websiteScanBtn");
    const result = document.getElementById("websiteResult");

    form.addEventListener("submit", async evt => {
        evt.preventDefault();
        const url = input.value.trim();
        if (!url) {
            result.innerHTML = `<div class="notice-banner notice-error">${icon("alertTriangle", "icon", 18)}<span>Enter a public domain or HTTPS URL.</span></div>`;
            return;
        }

        btn.disabled = true;
        renderStageProgress(result, 45, "Auditing Target Website...", "Inspecting TLS handshake, certificate chain, and response security headers...");

        try {
            const res = await fetch("/api/tools/website", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ url })
            });
            const data = await res.json();

            if (!res.ok) {
                result.innerHTML = `<div class="notice-banner notice-error">${icon("alertTriangle", "icon", 18)}<span>${escapeHtml(data.error || "Website audit failed.")}</span></div>`;
                return;
            }

            await ctx.refreshState();
            renderScanReport(result, data.scan, {
                onAskAi: report => ctx.openAiWithScan(report.id)
            });
            const tlsTab = result.querySelector('[data-tab="website"]');
            if (tlsTab) tlsTab.click();
            showToast("Website security check complete.");
        } catch {
            result.innerHTML = `<div class="notice-banner notice-error">${icon("alertTriangle", "icon", 18)}<span>Network error contacting website scanner API.</span></div>`;
        } finally {
            btn.disabled = false;
        }
    });
}

export function renderDependencyAnalyzerView(root, ctx) {
    let uploadedFiles = [];

    root.innerHTML = `
        <div class="tool-page">
            <div class="glass-card tool-hero-card">
                <div class="tool-hero-head">
                    <span class="badge-pill badge-cyan">${icon("packages", "icon", 14)} Supply Chain Analysis</span>
                    <h2>Dependency Analyzer</h2>
                    <p>Upload <code class="md-inline">package.json</code> alongside lockfiles (<code class="md-inline">package-lock.json</code>, <code class="md-inline">yarn.lock</code>, <code class="md-inline">pnpm-lock.yaml</code>, <code class="md-inline">requirements.txt</code>, <code class="md-inline">go.mod</code>, <code class="md-inline">Cargo.lock</code>) to detect vulnerable packages via Trivy.</p>
                </div>

                <label class="upload-dropzone" for="depFileInput">
                    ${icon("upload", "icon", 26)}
                    <strong>Click to select manifest or lockfiles</strong>
                    <span class="muted-subtext">Supports package.json, package-lock.json, yarn.lock, pnpm-lock.yaml, requirements.txt, go.mod, Cargo.lock, pom.xml</span>
                    <input type="file" id="depFileInput" multiple hidden>
                </label>

                <div id="depFileChips" class="file-chip-list"></div>

                <details style="margin-top: 4px;">
                    <summary style="cursor: pointer; color: var(--accent-teal); font-size: 13px;">Or paste manifest content directly</summary>
                    <div style="margin-top: 12px; display: flex; flex-direction: column; gap: 10px;">
                        <select id="depPasteFilename" class="select-control">
                            <option value="package-lock.json">package-lock.json</option>
                            <option value="package.json">package.json</option>
                            <option value="requirements.txt">requirements.txt</option>
                            <option value="go.mod">go.mod</option>
                        </select>
                        <textarea id="depPasteContent" class="textarea-control" placeholder="Paste manifest or lockfile content here..."></textarea>
                    </div>
                </details>

                <div>
                    <button type="button" id="depAnalyzeBtn" class="btn btn-primary">
                        ${icon("packages", "icon", 16)} Analyze Dependencies
                    </button>
                </div>
            </div>

            <section id="depResult"></section>
        </div>
    `;

    const fileInput = document.getElementById("depFileInput");
    const chipsEl = document.getElementById("depFileChips");
    const pasteName = document.getElementById("depPasteFilename");
    const pasteContent = document.getElementById("depPasteContent");
    const analyzeBtn = document.getElementById("depAnalyzeBtn");
    const result = document.getElementById("depResult");

    const renderChips = () => {
        chipsEl.innerHTML = uploadedFiles
            .map(
                (f, i) => `
            <span class="file-chip">
                ${escapeHtml(f.name)} (${Math.max(1, Math.round(f.content.length / 1024))} KB)
                <button type="button" class="icon-btn-inline" style="position: static; transform: none; padding: 0;" data-remove-idx="${i}" aria-label="Remove file">&times;</button>
            </span>
        `
            )
            .join("");

        chipsEl.querySelectorAll("[data-remove-idx]").forEach(btn => {
            btn.addEventListener("click", () => {
                uploadedFiles.splice(Number(btn.getAttribute("data-remove-idx")), 1);
                renderChips();
            });
        });
    };

    fileInput.addEventListener("change", async () => {
        const selected = Array.from(fileInput.files || []).slice(0, 10);
        const loaded = [];
        for (const file of selected) {
            const content = await file.text();
            loaded.push({ name: file.name, content });
        }
        uploadedFiles = loaded;
        renderChips();
    });

    analyzeBtn.addEventListener("click", async () => {
        const filesToSend = [...uploadedFiles];
        if (pasteContent.value.trim()) {
            filesToSend.push({ name: pasteName.value, content: pasteContent.value });
        }
        if (filesToSend.length === 0) {
            result.innerHTML = `<div class="notice-banner notice-error">${icon("alertTriangle", "icon", 18)}<span>Select at least one dependency file or paste manifest contents.</span></div>`;
            return;
        }

        analyzeBtn.disabled = true;
        renderStageProgress(result, 40, "Analyzing Dependency Tree...", "Running Trivy filesystem vulnerability analysis on uploaded manifests...");

        try {
            const res = await fetch("/api/tools/dependencies", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ files: filesToSend })
            });
            const data = await res.json();

            if (!res.ok) {
                result.innerHTML = `<div class="notice-banner notice-error">${icon("alertTriangle", "icon", 18)}<span>${escapeHtml(data.error || "Dependency analysis failed.")}</span></div>`;
                return;
            }

            await ctx.refreshState();
            renderScanReport(result, data.scan, {
                onAskAi: report => ctx.openAiWithScan(report.id)
            });
            showToast("Dependency analysis completed.");
        } catch {
            result.innerHTML = `<div class="notice-banner notice-error">${icon("alertTriangle", "icon", 18)}<span>Request failed while analyzing dependencies.</span></div>`;
        } finally {
            analyzeBtn.disabled = false;
        }
    });
}

export function renderSecretFinderView(root, ctx) {
    let secretFiles = [];

    root.innerHTML = `
        <div class="tool-page">
            <div class="glass-card tool-hero-card">
                <div class="tool-hero-head">
                    <span class="badge-pill badge-emerald">${icon("keyRound", "icon", 14)} Secret Detection • Masked Output</span>
                    <h2>Secret Finder</h2>
                    <p>Detect exposed API tokens, private keys, JWTs, and cloud credentials using Trivy secret scanning. Matched values are automatically masked.</p>
                </div>

                <div class="form-inline-row">
                    <input type="text" id="secretFilename" class="input-control" style="max-width: 260px;" value="config.env" placeholder="Filename context (e.g., .env, app.js)">
                    <label class="btn btn-secondary" for="secretFileInput">
                        ${icon("upload", "icon", 16)} Upload Text Files
                    </label>
                    <input type="file" id="secretFileInput" multiple hidden>
                </div>

                <div id="secretFileChips" class="file-chip-list"></div>

                <textarea id="secretSnippet" class="textarea-control" placeholder="Paste configuration, Terraform, JSON, or source code to scan for leaked credentials..."></textarea>

                <div>
                    <button type="button" id="secretScanBtn" class="btn btn-primary">
                        ${icon("keyRound", "icon", 16)} Scan for Secrets
                    </button>
                </div>
            </div>

            <section id="secretResult"></section>
        </div>
    `;

    const fileInput = document.getElementById("secretFileInput");
    const chipsEl = document.getElementById("secretFileChips");
    const snippetEl = document.getElementById("secretSnippet");
    const filenameEl = document.getElementById("secretFilename");
    const scanBtn = document.getElementById("secretScanBtn");
    const result = document.getElementById("secretResult");

    fileInput.addEventListener("change", async () => {
        const list = Array.from(fileInput.files || []).slice(0, 10);
        secretFiles = [];
        for (const f of list) {
            secretFiles.push({ name: f.name, content: await f.text() });
        }
        chipsEl.innerHTML = secretFiles
            .map(f => `<span class="file-chip">${escapeHtml(f.name)}</span>`)
            .join("");
    });

    scanBtn.addEventListener("click", async () => {
        const payload =
            secretFiles.length > 0
                ? { files: secretFiles }
                : { snippet: snippetEl.value, filename: filenameEl.value };

        if (secretFiles.length === 0 && !snippetEl.value.trim()) {
            result.innerHTML = `<div class="notice-banner notice-error">${icon("alertTriangle", "icon", 18)}<span>Paste text or upload a file to scan for exposed secrets.</span></div>`;
            return;
        }

        scanBtn.disabled = true;
        renderStageProgress(result, 45, "Scanning for Exposed Secrets...", "Running Trivy secret scanner and masking any detected credentials...");

        try {
            const res = await fetch("/api/tools/secrets", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(payload)
            });
            const data = await res.json();

            if (!res.ok) {
                result.innerHTML = `<div class="notice-banner notice-error">${icon("alertTriangle", "icon", 18)}<span>${escapeHtml(data.error || "Secret scan failed.")}</span></div>`;
                return;
            }

            await ctx.refreshState();
            renderScanReport(result, data.scan, {
                onAskAi: report => ctx.openAiWithScan(report.id)
            });
            const secretsTab = result.querySelector('[data-tab="secrets"]');
            if (secretsTab) secretsTab.click();
            showToast("Secret scan finished.");
        } catch {
            result.innerHTML = `<div class="notice-banner notice-error">${icon("alertTriangle", "icon", 18)}<span>Failed to connect to secret scanner API.</span></div>`;
        } finally {
            scanBtn.disabled = false;
        }
    });
}

export { renderPasswordStrengthView };

export function renderAiCodeReviewerView(root, ctx) {
    const geminiConfigured = Boolean(ctx.status?.integrations?.geminiConfigured);

    root.innerHTML = `
        <div class="tool-page">
            <div class="glass-card tool-hero-card">
                <div class="tool-hero-head">
                    <span class="badge-pill ${geminiConfigured ? "badge-emerald" : "badge-warn"}">
                        ${icon("code", "icon", 14)} Gemini AI: ${geminiConfigured ? "Connected" : "Not Configured"}
                    </span>
                    <h2>AI Code Reviewer</h2>
                    <p>Paste code snippets for static security pattern hints plus optional Gemini AI remediation guidance. AI suggestions are clearly separated from deterministic findings.</p>
                </div>

                <div class="form-inline-row" style="align-items: center;">
                    <select id="codeReviewLang" class="select-control">
                        <option value="javascript">JavaScript / Node.js</option>
                        <option value="python">Python / Django</option>
                        <option value="typescript">TypeScript</option>
                        <option value="go">Go</option>
                        <option value="java">Java</option>
                        <option value="sql">SQL</option>
                    </select>
                    <button type="button" id="codeReviewBtn" class="btn btn-primary">
                        ${icon("sparkles", "icon", 16)} Review Code Security
                    </button>
                </div>

                <textarea id="codeReviewInput" class="textarea-control" placeholder="Paste code snippet here for security review..."></textarea>
            </div>

            <section id="codeReviewResult"></section>
        </div>
    `;

    const langEl = document.getElementById("codeReviewLang");
    const codeEl = document.getElementById("codeReviewInput");
    const btn = document.getElementById("codeReviewBtn");
    const result = document.getElementById("codeReviewResult");

    btn.addEventListener("click", async () => {
        if (!codeEl.value.trim()) {
            result.innerHTML = `<div class="notice-banner notice-error">${icon("alertTriangle", "icon", 18)}<span>Paste a code snippet first.</span></div>`;
            return;
        }

        btn.disabled = true;
        renderStageProgress(result, 50, "Reviewing Code Snippet...", "Checking local static security patterns and AI review availability...");

        try {
            const res = await fetch("/api/tools/code-review", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ code: codeEl.value, language: langEl.value })
            });
            const data = await res.json();

            if (!res.ok) {
                result.innerHTML = `<div class="notice-banner notice-error">${icon("alertTriangle", "icon", 18)}<span>${escapeHtml(data.error || "Code review failed.")}</span></div>`;
                return;
            }

            const hints = data.staticHints || [];
            result.innerHTML = `
                <div class="tool-page">
                    <div class="notice-banner notice-info">
                        ${icon("alertTriangle", "icon", 18)}
                        <span>${escapeHtml(data.disclaimer)}</span>
                    </div>

                    <div class="glass-card panel-card">
                        <div class="section-header">
                            <div class="section-title-group">
                                <h3>AI-Generated Code Review</h3>
                                <p>Heuristic AI suggestions — verify manually before deploying</p>
                            </div>
                            <span class="badge-pill ${data.aiConfigured && data.aiReview ? "badge-cyan" : "badge-warn"}">
                                ${escapeHtml(data.aiStatus || "Not Configured")}
                            </span>
                        </div>
                        ${
                            data.aiReview
                                ? `<div class="ai-msg ai-msg-model" style="max-width: 100%;">${renderSafeMarkdown(data.aiReview)}</div>`
                                : `<div class="notice-banner notice-warning">${icon("alertTriangle", "icon", 17)}<span>${
                                      data.aiError
                                          ? escapeHtml(data.aiError)
                                          : "GEMINI_API_KEY is not configured. Add GEMINI_API_KEY in environment variables to enable AI code analysis."
                                  }</span></div>`
                        }
                    </div>

                    <div class="glass-card panel-card">
                        <div class="section-header">
                            <div class="section-title-group">
                                <h3>Static Pattern Hints (${hints.length})</h3>
                                <p>Deterministic regex hints — not verified Trivy CVE findings</p>
                            </div>
                            <span class="badge-pill badge-muted">Local Pattern Check</span>
                        </div>
                        ${
                            hints.length === 0
                                ? `<div class="clean-state">${icon("shieldCheck", "icon", 30)}<h4>No Common Risky Patterns Matched</h4><p>Static heuristics did not match common sinks like eval, innerHTML, or shell exec.</p></div>`
                                : `
                            <div class="table-container">
                                <table class="data-table">
                                    <thead>
                                        <tr>
                                            <th>Severity</th>
                                            <th>Line</th>
                                            <th>Finding</th>
                                            <th>Snippet</th>
                                            <th>Remediation</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        ${hints
                                            .map(
                                                h => `
                                            <tr>
                                                <td>${getSeverityBadge(h.severity)}</td>
                                                <td class="mono-text">L${h.line}</td>
                                                <td><strong>${escapeHtml(h.title)}</strong></td>
                                                <td class="mono-text muted-cell">${escapeHtml(h.snippet)}</td>
                                                <td class="muted-cell" style="white-space: normal; max-width: 320px;">${escapeHtml(h.remediation)}</td>
                                            </tr>
                                        `
                                            )
                                            .join("")}
                                    </tbody>
                                </table>
                            </div>
                        `
                        }
                    </div>
                </div>
            `;
        } catch {
            result.innerHTML = `<div class="notice-banner notice-error">${icon("alertTriangle", "icon", 18)}<span>Error reaching code review endpoint.</span></div>`;
        } finally {
            btn.disabled = false;
        }
    });
}

export function renderLinkCheckerView(root, ctx) {
    const vtConfigured = Boolean(ctx.status?.integrations?.virusTotalConfigured);

    root.innerHTML = `
        <div class="tool-page">
            <div class="glass-card tool-hero-card">
                <div class="tool-hero-head">
                    <span class="badge-pill ${vtConfigured ? "badge-emerald" : "badge-warn"}">
                        ${icon("link", "icon", 14)} VirusTotal Threat Intel: ${vtConfigured ? "Connected" : "Not Configured"}
                    </span>
                    <h2>Link Safety Checker</h2>
                    <p>Inspect URLs for suspicious phishing indicators and query VirusTotal threat intelligence when <code class="md-inline">VIRUSTOTAL_API_KEY</code> is configured.</p>
                </div>

                <form id="linkCheckForm" class="form-inline-row">
                    <input type="text" id="linkCheckInput" class="input-control" placeholder="https://example.com/login">
                    <button type="submit" id="linkCheckBtn" class="btn btn-primary">
                        ${icon("link", "icon", 16)} Inspect Link
                    </button>
                </form>
            </div>

            <section id="linkCheckResult"></section>
        </div>
    `;

    const form = document.getElementById("linkCheckForm");
    const input = document.getElementById("linkCheckInput");
    const btn = document.getElementById("linkCheckBtn");
    const result = document.getElementById("linkCheckResult");

    form.addEventListener("submit", async evt => {
        evt.preventDefault();
        const url = input.value.trim();
        if (!url) {
            result.innerHTML = `<div class="notice-banner notice-error">${icon("alertTriangle", "icon", 18)}<span>Enter a URL to inspect.</span></div>`;
            return;
        }

        btn.disabled = true;
        renderStageProgress(result, 45, "Checking URL Safety...", "Inspecting URL structure and querying threat-intelligence availability...");

        try {
            const res = await fetch("/api/tools/link-check", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ url })
            });
            const data = await res.json();

            if (!res.ok) {
                result.innerHTML = `<div class="notice-banner notice-error">${icon("alertTriangle", "icon", 18)}<span>${escapeHtml(data.error || "Link inspection failed.")}</span></div>`;
                return;
            }

            const verdictBadge =
                data.verdict === "malicious"
                    ? "badge-danger"
                    : data.verdict === "suspicious" || data.verdict === "unverified"
                      ? "badge-warn"
                      : "badge-emerald";

            const indicators = data.indicators || [];
            const stats = data.threatIntel?.stats || null;

            result.innerHTML = `
                <div class="tool-page">
                    <div class="glass-card panel-card">
                        <div class="section-header">
                            <div class="section-title-group">
                                <h3 style="word-break: break-all;">${escapeHtml(data.url)}</h3>
                                <p>Provider: ${escapeHtml(data.provider)} (${escapeHtml(data.statusLabel)})</p>
                            </div>
                            <span class="badge-pill ${verdictBadge}">${escapeHtml(data.verdictLabel)}</span>
                        </div>

                        ${
                            data.notice
                                ? `<div class="notice-banner notice-warning" style="margin-bottom: 14px;">${icon("alertTriangle", "icon", 18)}<span>${escapeHtml(data.notice)}</span></div>`
                                : ""
                        }

                        ${
                            stats
                                ? `
                            <div class="severity-summary-grid" style="grid-template-columns: repeat(4, minmax(0, 1fr)); margin-bottom: 16px;">
                                <div class="severity-stat critical"><span>Malicious</span><strong>${stats.malicious}</strong></div>
                                <div class="severity-stat high"><span>Suspicious</span><strong>${stats.suspicious}</strong></div>
                                <div class="severity-stat low"><span>Harmless</span><strong>${stats.harmless}</strong></div>
                                <div class="severity-stat medium"><span>Undetected</span><strong>${stats.undetected}</strong></div>
                            </div>
                        `
                                : ""
                        }

                        <h4 style="margin-bottom: 10px;">Suspicious URL Indicators (${indicators.length})</h4>
                        ${
                            indicators.length === 0
                                ? `<p class="muted-subtext">No structural red flags (IP host, Punycode, embedded @, shortener, or executable suffix) found in URL syntax.</p>`
                                : `
                            <div class="headers-audit-list">
                                ${indicators
                                    .map(
                                        ind => `
                                    <div class="header-audit-row missing">
                                        ${getSeverityBadge(ind.severity)}
                                        <div>
                                            <strong>${escapeHtml(ind.code)}</strong>
                                            <div class="muted-subtext">${escapeHtml(ind.detail)}</div>
                                        </div>
                                    </div>
                                `
                                    )
                                    .join("")}
                            </div>
                        `
                        }
                    </div>
                </div>
            `;
        } catch {
            result.innerHTML = `<div class="notice-banner notice-error">${icon("alertTriangle", "icon", 18)}<span>Network error while checking link safety.</span></div>`;
        } finally {
            btn.disabled = false;
        }
    });
}

export async function renderReportsView(root, ctx) {
    const scans = ctx.scans || [];
    let selectedReport = ctx.activeReport;

    if (!selectedReport && scans.length > 0) {
        selectedReport = await ctx.fetchScanById(scans[0].id);
        ctx.activeReport = selectedReport;
    }

    root.innerHTML = `
        <div class="tool-page">
            <div class="glass-card panel-card">
                <div class="section-header" style="margin-bottom: 0;">
                    <div class="section-title-group">
                        <h2>Security Reports</h2>
                        <p>Inspect full CVE details, exposed secrets, and export JSON artifacts</p>
                    </div>
                    <div class="form-inline-row" style="align-items: center;">
                        <select id="reportSelector" class="select-control" style="min-width: 260px;">
                            <option value="">-- Select Saved Scan --</option>
                            ${scans
                                .map(
                                    s =>
                                        `<option value="${escapeHtml(s.id)}" ${
                                            selectedReport?.id === s.id ? "selected" : ""
                                        }>${escapeHtml(s.target)} (${escapeHtml(getScanTypeLabel(s.scanType))})</option>`
                                )
                                .join("")}
                        </select>
                        <button type="button" id="loadSampleReportBtn" class="btn btn-secondary btn-sm">
                            ${icon("fileText", "icon", 15)} View Bundled Sample (scan-result.json)
                        </button>
                    </div>
                </div>
            </div>

            <div id="reportDisplayArea"></div>
        </div>
    `;

    const selector = document.getElementById("reportSelector");
    const sampleBtn = document.getElementById("loadSampleReportBtn");
    const displayArea = document.getElementById("reportDisplayArea");

    const showReport = report => {
        ctx.activeReport = report;
        renderScanReport(displayArea, report, {
            onAskAi: r => ctx.openAiWithScan(r.sampleArtifact ? "" : r.id)
        });
    };

    selector.addEventListener("change", async () => {
        const id = selector.value;
        if (!id) {
            showReport(null);
            return;
        }
        const loaded = await ctx.fetchScanById(id);
        showReport(loaded);
    });

    sampleBtn.addEventListener("click", async () => {
        try {
            const res = await fetch("/api/sample-report");
            const data = await res.json();
            if (!res.ok) {
                showToast(data.error || "Could not load sample report.", "error");
                return;
            }
            selector.value = "";
            showReport(data.scan);
        } catch {
            showToast("Failed to load bundled sample report.", "error");
        }
    });

    showReport(selectedReport);
}

export function renderHistoryView(root, ctx) {
    const scans = ctx.scans || [];

    root.innerHTML = `
        <div class="tool-page">
            <div class="glass-card panel-card">
                <div class="section-header">
                    <div class="section-title-group">
                        <h2>Scan History</h2>
                        <p>Persistent security audit records stored on the server (${scans.length} saved)</p>
                    </div>
                    <div class="form-inline-row" style="align-items: center;">
                        <input type="text" id="historySearch" class="input-control input-sm" style="width: 240px;" placeholder="Filter target or type...">
                        ${
                            scans.length > 0
                                ? `<button type="button" id="clearHistoryBtn" class="btn btn-danger btn-sm">${icon("trash", "icon", 15)} Clear History</button>`
                                : ""
                        }
                    </div>
                </div>

                <div class="table-container">
                    <table class="data-table">
                        <thead>
                            <tr>
                                <th>Target</th>
                                <th>Type</th>
                                <th>Date</th>
                                <th>Duration</th>
                                <th>Vulnerabilities</th>
                                <th>Score</th>
                                <th>Status</th>
                                <th>Actions</th>
                            </tr>
                        </thead>
                        <tbody id="historyTbody"></tbody>
                    </table>
                </div>
            </div>
        </div>
    `;

    const searchInput = document.getElementById("historySearch");
    const tbody = document.getElementById("historyTbody");
    const clearBtn = document.getElementById("clearHistoryBtn");

    const drawRows = () => {
        const q = searchInput.value.trim().toLowerCase();
        const list = q
            ? scans.filter(s => `${s.target} ${s.scanType}`.toLowerCase().includes(q))
            : scans;

        if (list.length === 0) {
            tbody.innerHTML = `<tr><td colspan="8" class="empty-table">No scans recorded yet. Run a scan from any tool to populate persistent history.</td></tr>`;
            return;
        }

        tbody.innerHTML = list
            .map(s => {
                const grade = getGradeMeta(s.securityScore, s.grade);
                return `
                <tr>
                    <td><strong>${escapeHtml(s.target)}</strong></td>
                    <td><span class="badge-pill badge-cyan">${escapeHtml(getScanTypeLabel(s.scanType))}</span></td>
                    <td class="muted-cell">${escapeHtml(formatDateTime(s.createdAt))}</td>
                    <td class="mono-text">${escapeHtml(formatDuration(s.durationMs))}</td>
                    <td>${s.summary?.totalVulnerabilities ?? 0} (${s.summary?.critical ?? 0}C / ${s.summary?.secretsCount ?? 0}S)</td>
                    <td><span class="badge-pill score-${grade.cls}">${s.securityScore ?? "—"} (${escapeHtml(grade.label)})</span></td>
                    <td><span class="badge-pill badge-emerald">${escapeHtml(s.status)}</span></td>
                    <td>
                        <div style="display: flex; gap: 6px;">
                            <button type="button" class="btn btn-secondary btn-sm" data-view-id="${escapeHtml(s.id)}">View Report</button>
                            <button type="button" class="btn btn-danger btn-sm" data-del-id="${escapeHtml(s.id)}" aria-label="Delete scan">${icon("trash", "icon", 14)}</button>
                        </div>
                    </td>
                </tr>
            `;
            })
            .join("");

        tbody.querySelectorAll("[data-view-id]").forEach(btn => {
            btn.addEventListener("click", () => ctx.openReportById(btn.getAttribute("data-view-id")));
        });

        tbody.querySelectorAll("[data-del-id]").forEach(btn => {
            btn.addEventListener("click", async () => {
                const id = btn.getAttribute("data-del-id");
                const res = await fetch(`/api/scans/${encodeURIComponent(id)}`, { method: "DELETE" });
                if (res.ok) {
                    await ctx.refreshState();
                    renderHistoryView(root, ctx);
                    showToast("Scan deleted from history.");
                }
            });
        });
    };

    searchInput.addEventListener("input", drawRows);
    if (clearBtn) {
        clearBtn.addEventListener("click", async () => {
            const res = await fetch("/api/scans", { method: "DELETE" });
            if (res.ok) {
                ctx.activeReport = null;
                await ctx.refreshState();
                renderHistoryView(root, ctx);
                showToast("All scan history cleared.");
            }
        });
    }

    drawRows();
}

export function renderSettingsView(root, ctx) {
    const status = ctx.status || {};
    const trivy = status.trivy || {};
    const integrations = status.integrations || {};
    const limits = status.limits || {};
    const conc = status.concurrency || {};

    root.innerHTML = `
        <div class="tool-page">
            <div class="glass-card panel-card">
                <div class="section-header">
                    <div class="section-title-group">
                        <h2>Platform Settings &amp; Integration Status</h2>
                        <p>Live server capabilities and environment configuration diagnostics (API keys are never exposed to the browser)</p>
                    </div>
                    <button type="button" id="refreshStatusBtn" class="btn btn-secondary btn-sm">
                        ${icon("refresh", "icon", 15)} Refresh Status
                    </button>
                </div>

                <div class="settings-grid">
                    <div class="sub-panel">
                        <h4>Security Engines &amp; APIs</h4>
                        <dl class="kv-list">
                            <div>
                                <dt>Trivy Scanner Binary</dt>
                                <dd><span class="badge-pill ${trivy.available ? "badge-emerald" : "badge-warn"}">${
                                    trivy.available ? `Available (${escapeHtml(trivy.version)})` : "Not Installed on Host"
                                }</span></dd>
                            </div>
                            <div>
                                <dt>GEMINI_API_KEY</dt>
                                <dd><span class="badge-pill ${integrations.geminiConfigured ? "badge-emerald" : "badge-warn"}">${
                                    integrations.geminiConfigured
                                        ? `Configured (${escapeHtml(integrations.geminiModel)})`
                                        : "Not Configured"
                                }</span></dd>
                            </div>
                            <div>
                                <dt>VIRUSTOTAL_API_KEY</dt>
                                <dd><span class="badge-pill ${integrations.virusTotalConfigured ? "badge-emerald" : "badge-warn"}">${
                                    integrations.virusTotalConfigured ? "Configured" : "Not Configured"
                                }</span></dd>
                            </div>
                        </dl>
                    </div>

                    <div class="sub-panel">
                        <h4>Runtime Protection &amp; Storage</h4>
                        <dl class="kv-list">
                            <div><dt>Active Concurrent Scans</dt><dd class="mono-text">${conc.activeScans ?? 0} / ${conc.maxConcurrentScans ?? 2}</dd></div>
                            <div><dt>Scan Timeout</dt><dd class="mono-text">${Math.round((limits.scanTimeoutMs || 180000) / 1000)}s</dd></div>
                            <div><dt>JSON Body Limit</dt><dd class="mono-text">${Math.round((limits.maxJsonBodyBytes || 65536) / 1024)} KB</dd></div>
                            <div><dt>Upload Body Limit</dt><dd class="mono-text">${Math.round((limits.maxUploadBodyBytes || 2097152) / (1024 * 1024))} MB</dd></div>
                            <div><dt>Saved History Entries</dt><dd class="mono-text">${status.historyCount ?? 0}</dd></div>
                        </dl>
                    </div>
                </div>
            </div>

            <div class="glass-card panel-card">
                <h3 style="margin-bottom: 8px;">Environment Variable Configuration</h3>
                <p class="muted-subtext" style="margin-bottom: 12px;">
                    Configure optional integrations safely using environment variables in Docker (<code class="md-inline">-e</code>) or your Render dashboard. Never commit keys to GitHub.
                </p>
                <pre class="md-code"><code>PORT=3000
GEMINI_API_KEY=your_google_gemini_api_key
VIRUSTOTAL_API_KEY=your_virustotal_api_key</code></pre>
            </div>
        </div>
    `;

    document.getElementById("refreshStatusBtn").addEventListener("click", async () => {
        await ctx.refreshState();
        renderSettingsView(root, ctx);
        showToast("Engine status refreshed.");
    });
}
