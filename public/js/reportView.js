import { icon } from "./icons.js";
import {
    downloadTextFile,
    escapeHtml,
    formatDateTime,
    formatDuration,
    getCveLink,
    getGradeMeta,
    getScanTypeLabel,
    getSeverityBadge
} from "./utils.js";

export function renderScanReport(container, report, { onAskAi } = {}) {
    if (!container) return;
    if (!report) {
        container.innerHTML = `
            <div class="glass-card empty-state-card">
                ${icon("fileText", "icon", 32)}
                <h3>No Report Selected</h3>
                <p>Run a scan or choose an entry from Scan History to view full vulnerability and secret details.</p>
            </div>
        `;
        return;
    }

    const summary = report.summary || {};
    const vulns = Array.isArray(report.vulnerabilities) ? report.vulnerabilities : [];
    const secrets = Array.isArray(report.secrets) ? report.secrets : [];
    const gradeMeta = getGradeMeta(report.securityScore, report.grade);
    const hasWebsite = Boolean(report.websiteDetails);
    const hasDeps = Boolean(report.dependencyDetails);

    container.innerHTML = `
        <div class="report-shell">
            ${
                report.sampleArtifact
                    ? `<div class="notice-banner notice-info">
                        ${icon("fileText", "icon", 18)}
                        <div>
                            <strong>Archived Sample Report (scan-result.json):</strong>
                            This is the static Trivy snapshot bundled with the repository and is kept separate from your live dashboard analytics.
                        </div>
                    </div>`
                    : ""
            }

            <div class="glass-card report-header-card">
                <div class="report-header-main">
                    <div class="report-meta-tags">
                        <span class="badge-pill badge-cyan">${escapeHtml(getScanTypeLabel(report.scanType))}</span>
                        <span class="badge-pill badge-muted">${icon("clock", "icon", 13)} ${escapeHtml(
                            formatDuration(report.durationMs)
                        )}</span>
                        <span class="badge-pill badge-muted">${escapeHtml(
                            formatDateTime(report.createdAt)
                        )}</span>
                    </div>
                    <h2 class="report-target-title">${escapeHtml(report.target)}</h2>
                    ${
                        report.trivyVersion
                            ? `<p class="muted-subtext">Engine: Trivy v${escapeHtml(report.trivyVersion)}</p>`
                            : ""
                    }
                </div>

                <div class="report-header-actions">
                    <div class="score-pill-box score-${gradeMeta.cls}">
                        <span class="score-pill-label">Security Score</span>
                        <div class="score-pill-value">
                            <strong>${report.securityScore ?? "—"}</strong>
                            <span class="grade-tag">${escapeHtml(gradeMeta.label)}</span>
                        </div>
                    </div>
                    <div class="report-btn-group">
                        ${
                            typeof onAskAi === "function"
                                ? `<button type="button" class="btn btn-primary btn-sm" id="reportAskAiBtn">
                                    ${icon("sparkles", "icon", 15)} Ask AI
                                   </button>`
                                : ""
                        }
                        <button type="button" class="btn btn-secondary btn-sm" id="reportExportBtn">
                            ${icon("download", "icon", 15)} Export JSON
                        </button>
                    </div>
                </div>
            </div>

            <div class="severity-summary-grid">
                <div class="severity-stat critical">
                    <span>Critical</span>
                    <strong>${summary.critical ?? 0}</strong>
                </div>
                <div class="severity-stat high">
                    <span>High</span>
                    <strong>${summary.high ?? 0}</strong>
                </div>
                <div class="severity-stat medium">
                    <span>Medium</span>
                    <strong>${summary.medium ?? 0}</strong>
                </div>
                <div class="severity-stat low">
                    <span>Low</span>
                    <strong>${summary.low ?? 0}</strong>
                </div>
                <div class="severity-stat secrets">
                    <span>Secrets</span>
                    <strong>${summary.secretsCount ?? secrets.length}</strong>
                </div>
            </div>

            ${
                report.dependencyDetails?.note
                    ? `<div class="notice-banner notice-warning">${icon("alertTriangle", "icon", 18)}<span>${escapeHtml(
                          report.dependencyDetails.note
                      )}</span></div>`
                    : ""
            }

            <div class="glass-card report-body-card">
                <div class="report-tabs" role="tablist">
                    <button type="button" class="tab-btn active" data-tab="vulns">
                        Vulnerabilities (${vulns.length})
                    </button>
                    <button type="button" class="tab-btn" data-tab="secrets">
                        Exposed Secrets (${secrets.length})
                    </button>
                    ${
                        hasWebsite
                            ? `<button type="button" class="tab-btn" data-tab="website">TLS & Security Headers</button>`
                            : ""
                    }
                    ${
                        hasDeps
                            ? `<button type="button" class="tab-btn" data-tab="deps">Declared Packages (${
                                  report.dependencyDetails.declaredPackages?.length || 0
                              })</button>`
                            : ""
                    }
                </div>

                <div id="reportTabContent" class="report-tab-content"></div>
            </div>
        </div>
    `;

    const exportBtn = container.querySelector("#reportExportBtn");
    if (exportBtn) {
        exportBtn.addEventListener("click", () => {
            const safeName = String(report.target || "report")
                .replace(/[^a-z0-9._-]+/gi, "-")
                .slice(0, 50);
            downloadTextFile(`bugshield-${safeName}.json`, JSON.stringify(report, null, 2));
        });
    }

    const askAiBtn = container.querySelector("#reportAskAiBtn");
    if (askAiBtn && typeof onAskAi === "function") {
        askAiBtn.addEventListener("click", () => onAskAi(report));
    }

    const tabContent = container.querySelector("#reportTabContent");
    const tabButtons = container.querySelectorAll(".tab-btn");

    const renderVulnsTab = () => {
        if (vulns.length === 0) {
            tabContent.innerHTML = `
                <div class="clean-state">
                    ${icon("shieldCheck", "icon", 34)}
                    <h4>No Vulnerabilities Detected</h4>
                    <p>No known CVEs or misconfigurations were reported in this scan.</p>
                </div>
            `;
            return;
        }

        tabContent.innerHTML = `
            <div class="table-toolbar">
                <div class="search-inline">
                    ${icon("search", "icon", 16)}
                    <input type="text" id="reportVulnSearch" class="input-control input-sm" placeholder="Filter by CVE, package, or target...">
                </div>
                <select id="reportSeverityFilter" class="select-control">
                    <option value="ALL">All Severities (${vulns.length})</option>
                    <option value="CRITICAL">Critical (${summary.critical ?? 0})</option>
                    <option value="HIGH">High (${summary.high ?? 0})</option>
                    <option value="MEDIUM">Medium (${summary.medium ?? 0})</option>
                    <option value="LOW">Low (${summary.low ?? 0})</option>
                </select>
            </div>
            ${
                report.vulnerabilitiesTruncated
                    ? `<p class="muted-subtext">Showing first ${vulns.length} vulnerabilities saved in history.</p>`
                    : ""
            }
            <div class="table-container">
                <table class="data-table">
                    <thead>
                        <tr>
                            <th>Severity</th>
                            <th>ID / CVE</th>
                            <th>Package</th>
                            <th>Installed</th>
                            <th>Fixed Version</th>
                            <th>Target</th>
                        </tr>
                    </thead>
                    <tbody id="reportVulnTbody"></tbody>
                </table>
            </div>
        `;

        const searchInput = tabContent.querySelector("#reportVulnSearch");
        const sevSelect = tabContent.querySelector("#reportSeverityFilter");
        const tbody = tabContent.querySelector("#reportVulnTbody");

        const updateRows = () => {
            const q = searchInput.value.trim().toLowerCase();
            const sev = sevSelect.value;
            const filtered = vulns.filter(v => {
                if (sev !== "ALL" && v.Severity !== sev) return false;
                if (!q) return true;
                return `${v.VulnerabilityID} ${v.PkgName} ${v.Target} ${v.Title || ""}`
                    .toLowerCase()
                    .includes(q);
            });

            if (filtered.length === 0) {
                tbody.innerHTML = `<tr><td colspan="6" class="empty-table">No vulnerabilities match the current filters.</td></tr>`;
                return;
            }

            tbody.innerHTML = filtered
                .slice(0, 300)
                .map(
                    v => `
                    <tr>
                        <td>${getSeverityBadge(v.Severity)}</td>
                        <td>${getCveLink(v.VulnerabilityID)}</td>
                        <td><strong>${escapeHtml(v.PkgName)}</strong></td>
                        <td class="mono-text">${escapeHtml(v.InstalledVersion)}</td>
                        <td class="mono-text">${escapeHtml(v.FixedVersion || "Not fixed")}</td>
                        <td class="muted-cell">${escapeHtml(v.Target)}</td>
                    </tr>
                `
                )
                .join("");
        };

        searchInput.addEventListener("input", updateRows);
        sevSelect.addEventListener("change", updateRows);
        updateRows();
    };

    const renderSecretsTab = () => {
        if (secrets.length === 0) {
            tabContent.innerHTML = `
                <div class="clean-state">
                    ${icon("shieldCheck", "icon", 34)}
                    <h4>No Exposed Secrets Found</h4>
                    <p>Trivy did not detect hardcoded tokens, private keys, or credentials.</p>
                </div>
            `;
            return;
        }

        tabContent.innerHTML = `
            <div class="notice-banner notice-info">
                ${icon("lock", "icon", 16)}
                <span>All detected credentials are masked to avoid exposing sensitive values.</span>
            </div>
            <div class="table-container">
                <table class="data-table">
                    <thead>
                        <tr>
                            <th>Severity</th>
                            <th>Rule / Category</th>
                            <th>File Target</th>
                            <th>Line</th>
                            <th>Masked Match</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${secrets
                            .map(
                                s => `
                            <tr>
                                <td>${getSeverityBadge(s.Severity)}</td>
                                <td>
                                    <strong>${escapeHtml(s.Title || s.RuleID)}</strong>
                                    <div class="muted-subtext">${escapeHtml(s.Category)}</div>
                                </td>
                                <td class="mono-text">${escapeHtml(s.Target)}</td>
                                <td class="mono-text">${escapeHtml(s.StartLine ?? "-")}</td>
                                <td class="mono-text masked-secret">${escapeHtml(s.Match)}</td>
                            </tr>
                        `
                            )
                            .join("")}
                    </tbody>
                </table>
            </div>
        `;
    };

    const renderWebsiteTab = () => {
        const w = report.websiteDetails;
        if (!w) return;
        const tls = w.tls || {};

        tabContent.innerHTML = `
            <div class="website-details-grid">
                <div class="sub-panel">
                    <h4>Transport & TLS Certificate</h4>
                    <dl class="kv-list">
                        <div><dt>Final URL</dt><dd class="mono-text">${escapeHtml(w.finalUrl)}</dd></div>
                        <div><dt>HTTP Status</dt><dd>${escapeHtml(w.statusCode)}</dd></div>
                        <div><dt>HTTPS Enforced</dt><dd>${w.usesHttps ? "Yes" : "No (Insecure HTTP)"}</dd></div>
                        <div><dt>TLS Protocol</dt><dd>${escapeHtml(tls.protocol || "N/A")}</dd></div>
                        <div><dt>Cipher Suite</dt><dd class="mono-text">${escapeHtml(tls.cipher || "N/A")}</dd></div>
                        <div><dt>Certificate Issuer</dt><dd>${escapeHtml(tls.issuer || "N/A")}</dd></div>
                        <div><dt>Certificate Subject</dt><dd>${escapeHtml(tls.subject || "N/A")}</dd></div>
                        <div><dt>Valid Until</dt><dd>${escapeHtml(tls.validTo || "N/A")} ${
                            typeof tls.daysRemaining === "number" ? `(${tls.daysRemaining}d left)` : ""
                        }</dd></div>
                        <div><dt>Chain Trusted</dt><dd>${
                            tls.available ? (tls.authorized ? "Trusted" : `Untrusted (${escapeHtml(tls.authorizationError)})`) : "Unavailable"
                        }</dd></div>
                    </dl>
                </div>

                <div class="sub-panel">
                    <h4>Security Headers Audit</h4>
                    <div class="headers-audit-list">
                        ${(w.presentHeaders || [])
                            .map(
                                h => `
                            <div class="header-audit-row ok">
                                ${icon("checkCircle", "icon", 16)}
                                <div>
                                    <strong>${escapeHtml(h.label)}</strong>
                                    <div class="mono-text muted-subtext">${escapeHtml(h.value)}</div>
                                </div>
                            </div>
                        `
                            )
                            .join("")}
                        ${(w.missingHeaders || [])
                            .map(
                                h => `
                            <div class="header-audit-row missing">
                                ${icon("alertTriangle", "icon", 16)}
                                <div>
                                    <strong>Missing: ${escapeHtml(h.label)}</strong>
                                    <div class="muted-subtext">${escapeHtml(h.recommendation)}</div>
                                </div>
                            </div>
                        `
                            )
                            .join("")}
                    </div>
                </div>
            </div>
        `;
    };

    const renderDepsTab = () => {
        const deps = report.dependencyDetails?.declaredPackages || [];
        if (deps.length === 0) {
            tabContent.innerHTML = `<div class="clean-state"><p>No manifest dependency declarations parsed.</p></div>`;
            return;
        }
        tabContent.innerHTML = `
            <div class="table-container">
                <table class="data-table">
                    <thead>
                        <tr>
                            <th>Package</th>
                            <th>Declared Version</th>
                            <th>Scope</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${deps
                            .map(
                                d => `
                            <tr>
                                <td><strong>${escapeHtml(d.name)}</strong></td>
                                <td class="mono-text">${escapeHtml(d.version)}</td>
                                <td><span class="badge-pill badge-muted">${escapeHtml(d.scope)}</span></td>
                            </tr>
                        `
                            )
                            .join("")}
                    </tbody>
                </table>
            </div>
        `;
    };

    tabButtons.forEach(btn => {
        btn.addEventListener("click", () => {
            tabButtons.forEach(b => b.classList.remove("active"));
            btn.classList.add("active");
            const tab = btn.getAttribute("data-tab");
            if (tab === "vulns") renderVulnsTab();
            else if (tab === "secrets") renderSecretsTab();
            else if (tab === "website") renderWebsiteTab();
            else if (tab === "deps") renderDepsTab();
        });
    });

    renderVulnsTab();
}
