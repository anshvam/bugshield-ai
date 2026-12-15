import { renderAiAssistantPanel } from "./js/assistant.js";
import { renderScoreTrendChart, renderVulnerabilityTrendChart } from "./js/charts.js";
import { icon } from "./js/icons.js";
import {
    renderAiCodeReviewerView,
    renderDependencyAnalyzerView,
    renderDockerScannerView,
    renderHistoryView,
    renderLinkCheckerView,
    renderPasswordStrengthView,
    renderRepoScannerView,
    renderReportsView,
    renderSecretFinderView,
    renderSettingsView,
    renderWebsiteSecurityView
} from "./js/tools.js";
import {
    escapeHtml,
    formatDateTime,
    formatDuration,
    getGradeMeta,
    getScanTypeLabel,
    showToast
} from "./js/utils.js";

const VIEW_TITLES = {
    dashboard: "Dashboard",
    "repo-scanner": "Repository Scanner",
    "docker-scanner": "Docker Scanner",
    "website-security": "Website Security",
    "dependency-analyzer": "Dependency Analyzer",
    "secret-finder": "Secret Finder",
    "password-strength": "Password Strength",
    "ai-code-reviewer": "AI Code Reviewer",
    "link-checker": "Link Checker",
    reports: "Security Reports",
    history: "Scan History",
    settings: "Settings"
};

const SCANNER_VIEWS = new Set([
    "repo-scanner",
    "docker-scanner",
    "website-security",
    "dependency-analyzer",
    "secret-finder"
]);

const AUTH_ERROR_MESSAGES = {
    oauth_not_configured: "Google OAuth or MongoDB is not configured on the server yet.",
    oauth_denied: "Google sign-in was cancelled.",
    invalid_oauth_state: "Your sign-in session expired. Please try signing in with Google again.",
    db_unavailable: "Database service is temporarily unavailable. Please try again shortly.",
    oauth_failed: "Google sign-in failed. Verify OAuth credentials and callback URL."
};

const TOOLKIT_CARDS = [
    {
        view: "repo-scanner",
        icon: "gitBranch",
        title: "Repository Scanner",
        desc: "Scan public GitHub repositories with Trivy for CVEs and exposed secrets.",
        tag: "Trivy Repo",
        requiresAuth: true
    },
    {
        view: "docker-scanner",
        icon: "container",
        title: "Docker Image Scanner",
        desc: "Analyze container images for OS package and runtime vulnerabilities.",
        tag: "Trivy Image",
        requiresAuth: true
    },
    {
        view: "website-security",
        icon: "globe",
        title: "Website Security Checker",
        desc: "Inspect HTTPS enforcement, SSL/TLS certificates, and missing security headers.",
        tag: "TLS & Headers",
        requiresAuth: true
    },
    {
        view: "dependency-analyzer",
        icon: "packages",
        title: "Dependency Analyzer",
        desc: "Upload package.json and lockfiles to identify vulnerable packages.",
        tag: "Manifest Scan",
        requiresAuth: true
    },
    {
        view: "secret-finder",
        icon: "keyRound",
        title: "Secret Finder",
        desc: "Detect leaked API keys, tokens, and private keys with automatic masking.",
        tag: "Secret Scan",
        requiresAuth: true
    },
    {
        view: "password-strength",
        icon: "lock",
        title: "Password Strength Checker",
        desc: "Evaluate password entropy and crack resistance 100% locally in browser.",
        tag: "Client-Side",
        requiresAuth: false
    },
    {
        view: "ai-code-reviewer",
        icon: "code",
        title: "AI Code Reviewer",
        desc: "Static pattern hints plus optional Gemini security review and fixes.",
        tag: "Static + AI",
        requiresAuth: false
    },
    {
        view: "link-checker",
        icon: "link",
        title: "Link Safety Checker",
        desc: "Detect URL phishing indicators and check VirusTotal when configured.",
        tag: "URL Threat Intel",
        requiresAuth: false
    }
];

const state = {
    currentView: "dashboard",
    rangeDays: 30,
    dashboard: null,
    status: null,
    authenticated: false,
    user: null,
    quota: null,
    scans: [],
    activeReport: null,
    pendingRepoUrl: "",
    aiSelectedScanId: "",
    aiMessages: []
};

function hydrateStaticIcons() {
    document.querySelectorAll("[data-icon]").forEach(el => {
        const name = el.getAttribute("data-icon");
        const size = el.closest(".ai-avatar") || el.closest(".auth-modal-icon") ? 18 : el.closest(".nav-lock-badge") ? 13 : 17;
        el.innerHTML = icon(name, "icon", size);
    });
}

async function fetchJsonSafe(url) {
    const res = await fetch(url);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return res.json();
}

async function refreshState() {
    try {
        const [authMe, dashboard, status] = await Promise.all([
            fetchJsonSafe("/api/auth/me"),
            fetchJsonSafe(`/api/dashboard?days=${state.rangeDays}`),
            fetchJsonSafe("/api/status")
        ]);

        state.authenticated = Boolean(authMe.authenticated);
        state.user = authMe.user || null;
        state.quota = authMe.quota || status.quota || null;
        state.dashboard = dashboard;
        state.status = status;

        if (state.authenticated) {
            const scansPayload = await fetchJsonSafe("/api/scans");
            state.scans = scansPayload.scans || [];
            if (!state.aiSelectedScanId && state.scans.length > 0) {
                state.aiSelectedScanId = state.scans[0].id;
            }
        } else {
            state.scans = [];
            if (state.activeReport && !state.activeReport.sampleArtifact) {
                state.activeReport = null;
            }
            state.aiSelectedScanId = "";
        }

        updateChromeIndicators();
    } catch (err) {
        console.error("Failed to refresh state:", err);
    }
}

async function fetchScanById(id) {
    if (!state.authenticated) return null;
    try {
        const res = await fetch(`/api/scans/${encodeURIComponent(id)}`);
        if (!res.ok) return null;
        const data = await res.json();
        return data.scan || null;
    } catch {
        return null;
    }
}

function getUserInitial(user) {
    const source = (user?.name || user?.email || "U").trim();
    return source ? source[0].toUpperCase() : "U";
}

function renderAvatarElement(avatarEl, user) {
    if (!avatarEl) return;
    const initial = getUserInitial(user);
    if (user?.picture) {
        const img = document.createElement("img");
        img.src = user.picture;
        img.alt = user.name || "Account avatar";
        img.className = "profile-avatar-img";
        img.referrerPolicy = "no-referrer";
        img.addEventListener("error", () => {
            avatarEl.textContent = initial;
        });
        avatarEl.replaceChildren(img);
    } else {
        avatarEl.textContent = initial;
    }
}

function updateAuthChrome() {
    const signInBtn = document.getElementById("topbarSignInBtn");
    const profileAnchor = document.getElementById("profileMenuAnchor");
    const quotaPill = document.getElementById("topbarQuotaPill");

    if (signInBtn) {
        signInBtn.hidden = state.authenticated;
        signInBtn.href = `/auth/google?returnTo=${encodeURIComponent(state.currentView || "dashboard")}`;
    }
    if (profileAnchor) {
        profileAnchor.hidden = !state.authenticated;
    }

    document.querySelectorAll("[data-auth-lock]").forEach(badge => {
        badge.hidden = state.authenticated;
    });

    if (state.authenticated && state.user) {
        const q = state.quota || { limit: 15, used: 0, remaining: 15 };
        const avatarEl = document.getElementById("profileAvatar");
        const nameEl = document.getElementById("profileDisplayName");
        const subEl = document.getElementById("profileSubline");
        const dropNameEl = document.getElementById("dropdownUserName");
        const dropEmailEl = document.getElementById("dropdownUserEmail");
        const dropQuotaEl = document.getElementById("dropdownQuotaText");

        renderAvatarElement(avatarEl, state.user);
        if (nameEl) nameEl.textContent = state.user.name || state.user.email;
        if (subEl) subEl.textContent = `${q.remaining} / ${q.limit} scans left`;
        if (dropNameEl) dropNameEl.textContent = state.user.name || "Google Account";
        if (dropEmailEl) dropEmailEl.textContent = state.user.email || "";
        if (dropQuotaEl) dropQuotaEl.textContent = `${q.remaining} of ${q.limit} free scans remaining`;

        if (quotaPill) {
            quotaPill.hidden = false;
            quotaPill.textContent = `${q.remaining} / ${q.limit} scans left`;
            quotaPill.className = `topbar-quota-pill ${
                q.remaining <= 0 ? "quota-empty" : q.remaining <= 3 ? "quota-warn" : ""
            }`;
        }
    } else if (quotaPill) {
        quotaPill.hidden = true;
    }
}

function updateChromeIndicators() {
    const trivy = state.status?.trivy;
    const geminiOn = Boolean(state.status?.integrations?.geminiConfigured);
    const db = state.status?.database;

    const trivyDot = document.getElementById("sidebarTrivyDot");
    const trivyText = document.getElementById("sidebarTrivyText");
    if (trivyDot && trivyText) {
        trivyDot.className = `status-dot ${trivy?.available ? "dot-online" : "dot-warn"}`;
        trivyText.textContent = trivy?.available ? `v${trivy.version}` : "Unavailable";
    }

    const aiDot = document.getElementById("sidebarAiDot");
    const aiText = document.getElementById("sidebarAiText");
    const topAiDot = document.getElementById("topbarAiDot");
    const drawerBadge = document.getElementById("aiDrawerStatusBadge");

    if (aiDot && aiText) {
        aiDot.className = `status-dot ${geminiOn ? "dot-online" : "dot-warn"}`;
        aiText.textContent = geminiOn ? "Connected" : "Not Set";
    }
    if (topAiDot) {
        topAiDot.className = `status-dot ${geminiOn ? "dot-online" : "dot-warn"}`;
    }
    if (drawerBadge) {
        drawerBadge.className = `badge-pill ${geminiOn ? "badge-emerald" : "badge-warn"}`;
        drawerBadge.textContent = geminiOn ? "Connected • Gemini" : "Not Configured";
    }

    const dbDot = document.getElementById("sidebarDbDot");
    const dbText = document.getElementById("sidebarDbText");
    if (dbDot && dbText) {
        dbDot.className = `status-dot ${db?.connected ? "dot-online" : db?.configured ? "dot-warn" : "dot-muted"}`;
        dbText.textContent = db?.connected ? "Connected" : db?.configured ? "Pending" : "Not Set";
    }

    updateAuthChrome();
    renderNotifications();
}

function openAuthModal({ title, message, returnTo } = {}) {
    const modal = document.getElementById("authModal");
    const backdrop = document.getElementById("authModalBackdrop");
    const titleEl = document.getElementById("authModalTitle");
    const msgEl = document.getElementById("authModalMessage");
    const linkEl = document.getElementById("authModalGoogleLink");
    const warnEl = document.getElementById("authModalConfigWarn");
    if (!modal || !backdrop) return;

    const targetView = returnTo || state.currentView || "dashboard";
    if (titleEl) {
        titleEl.textContent = title || "Sign in with Google to Scan";
    }
    if (msgEl) {
        msgEl.textContent =
            message ||
            "The BugShield AI dashboard is public, while running security scanners and saving private scan history requires a Google account.";
    }
    if (linkEl) {
        linkEl.href = `/auth/google?returnTo=${encodeURIComponent(targetView)}`;
    }
    if (warnEl) {
        const authReady = state.status?.integrations?.authReady;
        warnEl.hidden = authReady !== false;
    }

    modal.hidden = false;
    backdrop.hidden = false;
}

function closeAuthModal() {
    const modal = document.getElementById("authModal");
    const backdrop = document.getElementById("authModalBackdrop");
    const wasOpen = Boolean(modal && !modal.hidden);
    if (modal) modal.hidden = true;
    if (backdrop) backdrop.hidden = true;
    if (wasOpen && !state.authenticated && SCANNER_VIEWS.has(state.currentView)) {
        renderCurrentView();
    }
}

function renderNotifications() {
    const badge = document.getElementById("notifBadge");
    const countText = document.getElementById("notifCountText");
    const list = document.getElementById("notifList");
    if (!list) return;

    const items = [...(state.dashboard?.notifications || [])];
    if (state.status && !state.status.trivy?.available) {
        items.unshift({
            id: "trivy-missing",
            title: "Trivy Engine Unavailable on Host",
            message: "Install Trivy or run BugShield AI via Docker to execute repo, image, and secret scans.",
            view: "settings"
        });
    }

    if (badge) {
        badge.textContent = String(items.length);
        badge.hidden = items.length === 0;
    }
    if (countText) {
        countText.textContent = `${items.length} ${items.length === 1 ? "item" : "items"}`;
    }

    if (items.length === 0) {
        list.innerHTML = `<div style="padding: 18px; text-align: center; color: var(--text-muted); font-size: 12.5px;">${
            state.authenticated
                ? "No notifications yet. Run a scan to see security alerts."
                : "Sign in with Google to run scans and receive private security alerts."
        }</div>`;
        return;
    }

    list.innerHTML = items
        .map(
            item => `
        <button type="button" class="notif-item" data-notif-scan="${escapeHtml(item.scanId || "")}" data-notif-view="${escapeHtml(item.view || "")}">
            <strong>${escapeHtml(item.title)}</strong>
            <span>${escapeHtml(item.message)}</span>
        </button>
    `
        )
        .join("");

    list.querySelectorAll(".notif-item").forEach(btn => {
        btn.addEventListener("click", () => {
            document.getElementById("notifDropdown").hidden = true;
            const scanId = btn.getAttribute("data-notif-scan");
            const view = btn.getAttribute("data-notif-view");
            if (scanId) openReportById(scanId);
            else if (view) navigateTo(view);
        });
    });
}

function buildShieldIllustrationSvg() {
    return `
        <svg class="shield-graphic" viewBox="0 0 220 220" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
            <defs>
                <linearGradient id="shieldStroke" x1="30" y1="20" x2="190" y2="200" gradientUnits="userSpaceOnUse">
                    <stop offset="0%" stop-color="#00f5d4"/>
                    <stop offset="100%" stop-color="#10b981"/>
                </linearGradient>
                <linearGradient id="shieldFill" x1="40" y1="30" x2="180" y2="190" gradientUnits="userSpaceOnUse">
                    <stop offset="0%" stop-color="#00f5d4" stop-opacity="0.22"/>
                    <stop offset="100%" stop-color="#10b981" stop-opacity="0.06"/>
                </linearGradient>
            </defs>
            <circle cx="110" cy="110" r="96" stroke="#22d3ee" stroke-opacity="0.16" stroke-dasharray="5 6"/>
            <circle cx="110" cy="110" r="74" stroke="#10b981" stroke-opacity="0.22"/>
            <path d="M110 34L168 56V104C168 144.5 142.8 176.2 110 188C77.2 176.2 52 144.5 52 104V56L110 34Z" fill="url(#shieldFill)" stroke="url(#shieldStroke)" stroke-width="2.5"/>
            <path d="M110 54L150 69V103C150 131.5 132.4 154.4 110 164C87.6 154.4 70 131.5 70 103V69L110 54Z" stroke="#00f5d4" stroke-opacity="0.38" stroke-width="1.4"/>
            <path d="M92 109L105 122L131 94" stroke="#00f5d4" stroke-width="4.5" stroke-linecap="round" stroke-linejoin="round"/>
            <circle cx="176" cy="48" r="4" fill="#00f5d4"/>
            <circle cx="40" cy="156" r="3" fill="#10b981"/>
        </svg>
    `;
}

function renderScoreRing(score) {
    const val = typeof score === "number" ? Math.max(0, Math.min(100, score)) : 0;
    const radius = 27;
    const circ = 2 * Math.PI * radius;
    const offset = circ - (val / 100) * circ;
    const color =
        score === null || score === undefined
            ? "#334155"
            : val >= 85
              ? "#10b981"
              : val >= 65
                ? "#00f5d4"
                : val >= 50
                  ? "#fbbf24"
                  : "#ff4757";

    return `
        <svg class="score-ring-svg" viewBox="0 0 68 68" aria-hidden="true">
            <circle cx="34" cy="34" r="${radius}" fill="none" stroke="rgba(148,163,184,0.16)" stroke-width="6"/>
            <circle cx="34" cy="34" r="${radius}" fill="none" stroke="${color}" stroke-width="6"
                stroke-linecap="round" stroke-dasharray="${circ.toFixed(1)}" stroke-dashoffset="${offset.toFixed(1)}"
                transform="rotate(-90 34 34)"/>
        </svg>
    `;
}

function renderDashboardView(root) {
    const d = state.dashboard;
    const ov = d?.overview || null;
    const hasData = Boolean(state.authenticated && d?.hasData && ov);
    const gradeMeta = getGradeMeta(ov?.securityScore, ov?.grade);
    const firstName = state.user?.givenName || (state.user?.name || "").split(/\s+/)[0] || "";
    const quota = state.quota || { limit: 15, used: 0, remaining: 15 };

    let deltaMarkup = `<span class="delta-badge delta-flat">${
        state.authenticated ? "Run a scan for baseline" : "Sign in to track scans"
    }</span>`;
    if (hasData) {
        if (ov.scoreChangePercent !== null && ov.scoreChangePercent !== undefined) {
            const sign = ov.scoreChangePercent > 0 ? "+" : "";
            const cls = ov.scoreChangePercent > 0 ? "delta-up" : ov.scoreChangePercent < 0 ? "delta-down" : "delta-flat";
            deltaMarkup = `<span class="delta-badge ${cls}">${sign}${ov.scoreChangePercent}% vs previous scan</span>`;
        } else if (ov.scoreDeltaPoints !== null && ov.scoreDeltaPoints !== undefined) {
            const sign = ov.scoreDeltaPoints > 0 ? "+" : "";
            deltaMarkup = `<span class="delta-badge delta-flat">${sign}${ov.scoreDeltaPoints} pts vs previous</span>`;
        } else {
            deltaMarkup = `<span class="delta-badge delta-flat">Initial baseline scan</span>`;
        }
    }

    const heroTitle = state.authenticated
        ? firstName
            ? `Welcome back, ${escapeHtml(firstName)}`
            : "DevSecOps Command Center"
        : "BugShield AI Security Platform";

    const heroSubtitle = state.authenticated
        ? `Your private DevSecOps workspace • ${quota.remaining} of ${quota.limit} free scans remaining`
        : "Public DevSecOps dashboard • Sign in with Google to unlock 15 free scans";

    const heroDesc = state.authenticated
        ? "Scan GitHub repositories, container images, websites, dependencies, and secrets using Trivy."
        : "Explore security tools and sample Trivy reports openly, or sign in with Google to run scanners and save private scan history.";

    root.innerHTML = `
        <!-- Welcome Header Banner -->
        <section class="glass-card welcome-banner">
            <div class="welcome-copy">
                <span class="welcome-kicker">${icon("shieldCheck", "icon", 14)} DevSecOps Command Center</span>
                <h1>${heroTitle}</h1>
                <div class="welcome-subtitle">${escapeHtml(heroSubtitle)}</div>
                <p class="welcome-desc">${escapeHtml(heroDesc)}</p>
                <div class="welcome-actions">
                    <button type="button" class="btn btn-primary" id="heroStartRepoScan">
                        ${icon("gitBranch", "icon", 16)} Scan GitHub Repository
                    </button>
                    ${
                        state.authenticated
                            ? `<button type="button" class="btn btn-secondary" id="heroOpenAi">
                                ${icon("sparkles", "icon", 16)} BugShield AI Assistant
                               </button>`
                            : `<a href="/auth/google?returnTo=dashboard" class="btn btn-secondary">
                                ${icon("shieldCheck", "icon", 16)} Sign in with Google
                               </a>`
                    }
                </div>
            </div>
            <div class="welcome-illustration">
                ${buildShieldIllustrationSvg()}
            </div>
        </section>

        <!-- 4 Security Overview Cards -->
        <section aria-label="Security Overview">
            <div class="overview-grid">
                <article class="glass-card metric-card">
                    <div class="metric-card-top">
                        <span class="metric-label">Security Score</span>
                        <span class="metric-icon-box">${icon("shieldCheck", "icon", 17)}</span>
                    </div>
                    <div class="score-ring-row">
                        ${renderScoreRing(hasData ? ov?.securityScore : null)}
                        <div>
                            <div class="score-big">${hasData ? ov.securityScore : "—"}<span>/100</span></div>
                            <span class="badge-pill score-${gradeMeta.cls}" style="margin-top: 4px;">Grade: ${escapeHtml(
                                hasData ? gradeMeta.label : "N/A"
                            )}</span>
                        </div>
                    </div>
                    <div class="metric-subrow">
                        ${deltaMarkup}
                    </div>
                </article>

                <article class="glass-card metric-card">
                    <div class="metric-card-top">
                        <span class="metric-label">Total Vulnerabilities</span>
                        <span class="metric-icon-box">${icon("bug", "icon", 17)}</span>
                    </div>
                    <div class="metric-main-number">${hasData ? ov.totalVulnerabilities : "—"}</div>
                    <div class="vuln-mini-pills">
                        <div class="mini-pill crit"><strong>${hasData ? ov.critical : 0}</strong>Crit</div>
                        <div class="mini-pill high"><strong>${hasData ? ov.high : 0}</strong>High</div>
                        <div class="mini-pill med"><strong>${hasData ? ov.medium : 0}</strong>Med</div>
                        <div class="mini-pill low"><strong>${hasData ? ov.low : 0}</strong>Low</div>
                    </div>
                    <div class="metric-subrow">
                        <span>Secrets exposed: <strong>${hasData ? ov.secretsCount : 0}</strong></span>
                        <span>${hasData ? "Latest scan" : state.authenticated ? "No scans yet" : "Sign in to scan"}</span>
                    </div>
                </article>

                <article class="glass-card metric-card">
                    <div class="metric-card-top">
                        <span class="metric-label">Dependencies Checked</span>
                        <span class="metric-icon-box">${icon("packages", "icon", 17)}</span>
                    </div>
                    <div class="metric-main-number">${
                        hasData
                            ? ov.totalPackagesAnalyzed !== null
                                ? ov.totalPackagesAnalyzed
                                : ov.vulnerableDependencies
                            : "—"
                    }</div>
                    <div class="metric-subrow">
                        <span>${
                            hasData && ov.totalPackagesAnalyzed === null
                                ? "Affected packages (no full inventory)"
                                : "Total packages analyzed"
                        }</span>
                    </div>
                    <div class="metric-subrow">
                        <span>Vulnerable deps: <strong style="color: ${
                            (ov?.vulnerableDependencies || 0) > 0 ? "var(--high)" : "var(--accent-emerald)"
                        };">${hasData ? ov.vulnerableDependencies : 0}</strong></span>
                        <span class="muted-cell" style="max-width: 130px;">${escapeHtml(
                            hasData ? ov?.dependenciesTarget || "No manifest yet" : state.authenticated ? "No manifest yet" : "Private to account"
                        )}</span>
                    </div>
                </article>

                <article class="glass-card metric-card">
                    <div class="metric-card-top">
                        <span class="metric-label">Free Scan Quota</span>
                        <span class="metric-icon-box">${icon(state.authenticated ? "activity" : "clock", "icon", 17)}</span>
                    </div>
                    <div class="metric-main-number">${
                        state.authenticated
                            ? `${quota.remaining}<span style="font-size: 16px; color: var(--text-muted); font-weight: 500;"> / ${quota.limit}</span>`
                            : "15 Free"
                    }</div>
                    <div class="metric-subrow">
                        <span>${
                            state.authenticated
                                ? hasData
                                    ? `Last scan: ${escapeHtml(formatDateTime(ov.lastScan.createdAt))}`
                                    : `${quota.used} used • Shared across all scanners`
                                : "Per Google account across all scanners"
                        }</span>
                    </div>
                    <div class="metric-subrow">
                        <span class="muted-cell" style="max-width: 170px;">${escapeHtml(
                            hasData ? ov.lastScan.target : state.authenticated ? "Launch a scanner below" : "Sign in to start scanning"
                        )}</span>
                        ${
                            hasData
                                ? `<button type="button" class="btn btn-secondary btn-sm" id="viewLatestScanBtn">Report</button>`
                                : ""
                        }
                    </div>
                </article>
            </div>
        </section>

        <!-- 8 Interactive Security Toolkit Cards -->
        <section>
            <div class="section-header">
                <div class="section-title-group">
                    <h2>Security Toolkit</h2>
                    <p>Launch dedicated DevSecOps scanners and analysis utilities</p>
                </div>
            </div>
            <div class="toolkit-grid">
                ${TOOLKIT_CARDS.map(
                    t => {
                        const locked = t.requiresAuth && !state.authenticated;
                        return `
                    <button type="button" class="glass-card tool-card ${locked ? "tool-card-locked" : ""}" data-tool-view="${escapeHtml(t.view)}">
                        <div>
                            <div class="tool-card-head">
                                <span class="tool-icon">${icon(t.icon, "icon", 20)}</span>
                                <span class="badge-pill ${locked ? "badge-warn" : "badge-muted"}">${
                                    locked ? `${icon("lock", "icon", 11)} Login Required` : escapeHtml(t.tag)
                                }</span>
                            </div>
                            <h3 style="margin-top: 12px;">${escapeHtml(t.title)}</h3>
                            <p>${escapeHtml(t.desc)}</p>
                        </div>
                        <div class="tool-card-foot">
                            <span>${locked ? "Sign in to Scan" : "Open Tool"}</span>
                            ${icon("arrowRight", "icon", 15)}
                        </div>
                    </button>
                `;
                    }
                ).join("")}
            </div>
        </section>

        <!-- Security Analytics Charts -->
        <section>
            <div class="section-header">
                <div class="section-title-group">
                    <h2>Security Analytics</h2>
                    <p>${
                        state.authenticated
                            ? "Real historical telemetry from your completed scans"
                            : "Sign in with Google to track your private vulnerability and score trends"
                    }</p>
                </div>
                <div class="timeframe-pills" role="group" aria-label="Analytics timeframe">
                    ${[7, 30, 90]
                        .map(
                            days =>
                                `<button type="button" class="timeframe-btn ${
                                    state.rangeDays === days ? "active" : ""
                                }" data-days="${days}">${days}D</button>`
                        )
                        .join("")}
                </div>
            </div>

            <div class="analytics-grid">
                <div class="glass-card chart-card">
                    <div class="chart-card-head">
                        <h3>Security Score Trend</h3>
                        <div class="chart-legend">
                            <span class="legend-item"><span class="legend-swatch" style="background: #00f5d4;"></span>Score (0-100)</span>
                        </div>
                    </div>
                    <div id="scoreTrendChart"></div>
                </div>

                <div class="glass-card chart-card">
                    <div class="chart-card-head">
                        <h3>Vulnerability Trend</h3>
                        <div class="chart-legend">
                            <span class="legend-item"><span class="legend-swatch" style="background: #ff4757;"></span>Critical</span>
                            <span class="legend-item"><span class="legend-swatch" style="background: #ff8a00;"></span>High</span>
                            <span class="legend-item"><span class="legend-swatch" style="background: #fbbf24;"></span>Medium</span>
                            <span class="legend-item"><span class="legend-swatch" style="background: #10b981;"></span>Low</span>
                        </div>
                    </div>
                    <div id="vulnTrendChart"></div>
                </div>
            </div>
        </section>

        <!-- Recent Scans + AI Security Assistant -->
        <section class="dashboard-bottom-grid">
            <div class="glass-card panel-card">
                <div class="section-header">
                    <div class="section-title-group">
                        <h3>Recent Scans</h3>
                        <p>${
                            state.authenticated
                                ? "Your latest repository, container, website, and dependency scans"
                                : "Private scan history becomes available after signing in with Google"
                        }</p>
                    </div>
                    <button type="button" class="btn btn-secondary btn-sm" id="dashViewAllHistory">View All</button>
                </div>
                <div class="table-container">
                    <table class="data-table">
                        <thead>
                            <tr>
                                <th>Repository / Target</th>
                                <th>Scan Date</th>
                                <th>Vulns</th>
                                <th>Score</th>
                                <th>Status</th>
                                <th>Action</th>
                            </tr>
                        </thead>
                        <tbody id="recentScansTbody"></tbody>
                    </table>
                </div>
            </div>

            <div class="glass-card panel-card" id="dashboardAiPanel"></div>
        </section>
    `;

    document.getElementById("heroStartRepoScan").addEventListener("click", () => navigateTo("repo-scanner"));
    document.getElementById("heroOpenAi")?.addEventListener("click", () => openAiDrawer());

    const latestBtn = document.getElementById("viewLatestScanBtn");
    if (latestBtn && ov?.lastScan?.id) {
        latestBtn.addEventListener("click", () => openReportById(ov.lastScan.id));
    }

    document.querySelectorAll("[data-tool-view]").forEach(card => {
        card.addEventListener("click", () => navigateTo(card.getAttribute("data-tool-view")));
    });

    document.querySelectorAll(".timeframe-btn").forEach(btn => {
        btn.addEventListener("click", async () => {
            state.rangeDays = Number(btn.getAttribute("data-days")) || 30;
            await refreshState();
            if (state.currentView === "dashboard") {
                renderDashboardView(root);
            }
        });
    });

    document.getElementById("dashViewAllHistory").addEventListener("click", () => navigateTo("history"));

    // Charts
    const points = state.authenticated ? d?.analytics || [] : [];
    renderScoreTrendChart(document.getElementById("scoreTrendChart"), points, state.rangeDays);
    renderVulnerabilityTrendChart(document.getElementById("vulnTrendChart"), points, state.rangeDays);

    // Recent Scans table
    const recentTbody = document.getElementById("recentScansTbody");
    const recent = state.authenticated ? d?.recentScans || [] : [];
    if (!state.authenticated) {
        recentTbody.innerHTML = `<tr><td colspan="6" class="empty-table">Sign in with Google to run scanners and view your private scan history.</td></tr>`;
    } else if (recent.length === 0) {
        recentTbody.innerHTML = `<tr><td colspan="6" class="empty-table">No scans recorded yet. Run your first scan using the Repository or Docker scanner.</td></tr>`;
    } else {
        recentTbody.innerHTML = recent
            .map(s => {
                const gm = getGradeMeta(s.securityScore, s.grade);
                return `
                <tr>
                    <td>
                        <strong>${escapeHtml(s.target)}</strong>
                        <div class="muted-subtext">${escapeHtml(getScanTypeLabel(s.scanType))}</div>
                    </td>
                    <td class="muted-cell">${escapeHtml(formatDateTime(s.createdAt))}</td>
                    <td>${s.summary?.totalVulnerabilities ?? 0}</td>
                    <td><span class="badge-pill score-${gm.cls}">${s.securityScore ?? "—"}</span></td>
                    <td><span class="badge-pill badge-emerald">${escapeHtml(s.status)}</span></td>
                    <td><button type="button" class="btn btn-secondary btn-sm" data-recent-id="${escapeHtml(s.id)}">View Report</button></td>
                </tr>
            `;
            })
            .join("");

        recentTbody.querySelectorAll("[data-recent-id]").forEach(btn => {
            btn.addEventListener("click", () => openReportById(btn.getAttribute("data-recent-id")));
        });
    }

    // Embedded BugShield AI Assistant
    renderAiAssistantPanel(document.getElementById("dashboardAiPanel"), state, {
        onRequireAuth: returnTo => openAuthModal({
            title: "Sign in with Google to Use AI Assistant",
            message: "Sign in with your Google account to ask BugShield AI about your private scan findings.",
            returnTo
        })
    });
}

const toolContext = {
    get currentView() {
        return state.currentView;
    },
    get authenticated() {
        return state.authenticated;
    },
    get user() {
        return state.user;
    },
    get quota() {
        return state.quota;
    },
    get status() {
        return state.status;
    },
    get scans() {
        return state.scans;
    },
    get activeReport() {
        return state.activeReport;
    },
    set activeReport(val) {
        state.activeReport = val;
    },
    get pendingRepoUrl() {
        return state.pendingRepoUrl;
    },
    set pendingRepoUrl(val) {
        state.pendingRepoUrl = val;
    },
    refreshState,
    fetchScanById,
    openReportById,
    openAuthModal,
    navigateTo,
    openAiWithScan(scanId) {
        if (scanId) state.aiSelectedScanId = scanId;
        openAiDrawer();
    }
};

async function renderCurrentView() {
    const root = document.getElementById("appMain");
    const titleEl = document.getElementById("topbarPageTitle");
    if (!root) return;

    if (titleEl) {
        titleEl.textContent = VIEW_TITLES[state.currentView] || "Dashboard";
    }

    document.querySelectorAll(".nav-item[data-view]").forEach(btn => {
        btn.classList.toggle("active", btn.getAttribute("data-view") === state.currentView);
    });

    switch (state.currentView) {
        case "dashboard":
            renderDashboardView(root);
            break;
        case "repo-scanner":
            renderRepoScannerView(root, toolContext);
            break;
        case "docker-scanner":
            renderDockerScannerView(root, toolContext);
            break;
        case "website-security":
            renderWebsiteSecurityView(root, toolContext);
            break;
        case "dependency-analyzer":
            renderDependencyAnalyzerView(root, toolContext);
            break;
        case "secret-finder":
            renderSecretFinderView(root, toolContext);
            break;
        case "password-strength":
            renderPasswordStrengthView(root);
            break;
        case "ai-code-reviewer":
            renderAiCodeReviewerView(root, toolContext);
            break;
        case "link-checker":
            renderLinkCheckerView(root, toolContext);
            break;
        case "reports":
            await renderReportsView(root, toolContext);
            break;
        case "history":
            renderHistoryView(root, toolContext);
            break;
        case "settings":
            renderSettingsView(root, toolContext);
            break;
        default:
            renderDashboardView(root);
            break;
    }
}

function closeMobileSidebar() {
    document.getElementById("sidebar")?.classList.remove("open");
    const backdrop = document.getElementById("sidebarBackdrop");
    if (backdrop) backdrop.hidden = true;
}

function navigateTo(view) {
    if (!VIEW_TITLES[view]) view = "dashboard";

    if (SCANNER_VIEWS.has(view) && !state.authenticated) {
        closeMobileSidebar();
        openAuthModal({
            title: `Sign in to Open ${VIEW_TITLES[view]}`,
            message: `Sign in with Google to use ${VIEW_TITLES[view]}. Every Google account receives 15 free successful scans shared across all scanners.`,
            returnTo: view
        });
        return;
    }

    state.currentView = view;
    if (window.location.hash !== `#${view}`) {
        window.history.replaceState(null, "", `#${view}`);
    }
    updateAuthChrome();
    closeMobileSidebar();
    renderCurrentView();
    window.scrollTo({ top: 0, behavior: "smooth" });
}

async function openReportById(id) {
    if (!state.authenticated) {
        openAuthModal({
            title: "Sign in to View Saved Reports",
            message: "Saved scan reports are private to your Google account.",
            returnTo: "reports"
        });
        return;
    }
    const scan = await fetchScanById(id);
    if (!scan) {
        showToast("Could not load scan report.", "error");
        return;
    }
    state.activeReport = scan;
    navigateTo("reports");
}

function openAiDrawer() {
    const drawer = document.getElementById("aiDrawer");
    const backdrop = document.getElementById("aiDrawerBackdrop");
    const body = document.getElementById("aiDrawerBody");
    if (!drawer || !backdrop || !body) return;

    renderAiAssistantPanel(body, state, {
        showHeader: false,
        onRequireAuth: returnTo => {
            closeAiDrawer();
            openAuthModal({
                title: "Sign in with Google to Use AI Assistant",
                message: "Sign in with your Google account to chat with BugShield AI about your private scans.",
                returnTo
            });
        }
    });
    drawer.hidden = false;
    backdrop.hidden = false;
}

function closeAiDrawer() {
    const drawer = document.getElementById("aiDrawer");
    const backdrop = document.getElementById("aiDrawerBackdrop");
    if (drawer) drawer.hidden = true;
    if (backdrop) backdrop.hidden = true;
}

function setupGlobalChromeListeners() {
    // Sidebar navigation
    document.querySelectorAll("[data-view]").forEach(btn => {
        btn.addEventListener("click", () => navigateTo(btn.getAttribute("data-view")));
    });

    document.querySelectorAll("[data-nav]").forEach(link => {
        link.addEventListener("click", evt => {
            evt.preventDefault();
            navigateTo(link.getAttribute("data-nav"));
        });
    });

    // Mobile drawer
    const sidebar = document.getElementById("sidebar");
    const backdrop = document.getElementById("sidebarBackdrop");
    document.getElementById("sidebarToggleBtn")?.addEventListener("click", () => {
        sidebar?.classList.add("open");
        if (backdrop) backdrop.hidden = false;
    });
    document.getElementById("sidebarCloseBtn")?.addEventListener("click", closeMobileSidebar);
    backdrop?.addEventListener("click", closeMobileSidebar);

    // AI Drawer
    document.getElementById("aiDrawerToggleBtn")?.addEventListener("click", openAiDrawer);
    document.getElementById("aiDrawerCloseBtn")?.addEventListener("click", closeAiDrawer);
    document.getElementById("aiDrawerBackdrop")?.addEventListener("click", closeAiDrawer);

    // Auth Modal
    document.getElementById("authModalCloseBtn")?.addEventListener("click", closeAuthModal);
    document.getElementById("authModalCancelBtn")?.addEventListener("click", closeAuthModal);
    document.getElementById("authModalBackdrop")?.addEventListener("click", closeAuthModal);
    document.addEventListener("keydown", evt => {
        if (evt.key === "Escape") {
            closeAuthModal();
        }
    });

    // Notifications & Profile popovers
    const notifBtn = document.getElementById("notifBellBtn");
    const notifDrop = document.getElementById("notifDropdown");
    const profileBtn = document.getElementById("profileMenuBtn");
    const profileDrop = document.getElementById("profileDropdown");

    notifBtn?.addEventListener("click", e => {
        e.stopPropagation();
        if (profileDrop) profileDrop.hidden = true;
        if (notifDrop) notifDrop.hidden = !notifDrop.hidden;
    });

    profileBtn?.addEventListener("click", e => {
        e.stopPropagation();
        if (notifDrop) notifDrop.hidden = true;
        if (profileDrop) profileDrop.hidden = !profileDrop.hidden;
    });

    document.querySelectorAll("[data-jump]").forEach(btn => {
        btn.addEventListener("click", () => {
            if (profileDrop) profileDrop.hidden = true;
            navigateTo(btn.getAttribute("data-jump"));
        });
    });

    document.getElementById("logoutBtn")?.addEventListener("click", async () => {
        if (profileDrop) profileDrop.hidden = true;
        try {
            await fetch("/auth/logout", { method: "POST" });
        } catch {
            // proceed to refresh state regardless
        }
        state.aiMessages = [];
        state.activeReport = null;
        await refreshState();
        if (SCANNER_VIEWS.has(state.currentView)) {
            state.currentView = "dashboard";
            window.history.replaceState(null, "", "#dashboard");
        }
        await renderCurrentView();
        showToast("Signed out of BugShield AI.");
    });

    // Global Search
    const searchInput = document.getElementById("globalSearchInput");
    const searchResults = document.getElementById("globalSearchResults");
    if (searchInput && searchResults) {
        const updateSearch = () => {
            const q = searchInput.value.trim().toLowerCase();
            if (!q) {
                searchResults.hidden = true;
                return;
            }

            const matchedTools = TOOLKIT_CARDS.filter(
                t => t.title.toLowerCase().includes(q) || t.desc.toLowerCase().includes(q)
            ).slice(0, 4);

            const matchedScans = (state.authenticated ? state.scans : [])
                .filter(s => `${s.target} ${s.scanType}`.toLowerCase().includes(q))
                .slice(0, 5);

            const items = [
                ...matchedTools.map(
                    t => `
                    <button type="button" class="search-result-item" data-search-view="${escapeHtml(t.view)}">
                        <span>${escapeHtml(t.title)}</span>
                        <small>${t.requiresAuth && !state.authenticated ? "Login required" : "Tool"}</small>
                    </button>
                `
                ),
                ...matchedScans.map(
                    s => `
                    <button type="button" class="search-result-item" data-search-scan="${escapeHtml(s.id)}">
                        <span>${escapeHtml(s.target)}</span>
                        <small>Score ${s.securityScore ?? "—"}</small>
                    </button>
                `
                )
            ];

            searchResults.innerHTML =
                items.length > 0
                    ? items.join("")
                    : `<div style="padding: 14px; color: var(--text-muted); font-size: 12.5px;">No matching tools or scans.</div>`;
            searchResults.hidden = false;

            searchResults.querySelectorAll("[data-search-view]").forEach(btn => {
                btn.addEventListener("click", () => {
                    searchResults.hidden = true;
                    searchInput.value = "";
                    navigateTo(btn.getAttribute("data-search-view"));
                });
            });
            searchResults.querySelectorAll("[data-search-scan]").forEach(btn => {
                btn.addEventListener("click", () => {
                    searchResults.hidden = true;
                    searchInput.value = "";
                    openReportById(btn.getAttribute("data-search-scan"));
                });
            });
        };

        searchInput.addEventListener("input", updateSearch);
        searchInput.addEventListener("focus", updateSearch);
    }

    document.addEventListener("click", e => {
        if (notifDrop && !notifDrop.contains(e.target) && !notifBtn?.contains(e.target)) {
            notifDrop.hidden = true;
        }
        if (profileDrop && !profileDrop.contains(e.target) && !profileBtn?.contains(e.target)) {
            profileDrop.hidden = true;
        }
        if (searchResults && !searchResults.contains(e.target) && !searchInput?.contains(e.target)) {
            searchResults.hidden = true;
        }
    });
}

async function init() {
    hydrateStaticIcons();
    setupGlobalChromeListeners();

    const params = new URLSearchParams(window.location.search);
    const authError = params.get("authError");
    if (authError) {
        showToast(AUTH_ERROR_MESSAGES[authError] || "Authentication error.", "error");
        window.history.replaceState(null, "", `${window.location.pathname}${window.location.hash}`);
    }

    const hashView = window.location.hash.replace(/^#/, "");
    if (hashView && VIEW_TITLES[hashView]) {
        state.currentView = hashView;
    }

    await refreshState();
    await renderCurrentView();
}

init();
