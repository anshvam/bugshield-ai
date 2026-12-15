import { icon } from "./icons.js";
import { escapeHtml, renderSafeMarkdown } from "./utils.js";

const EXAMPLE_QUESTIONS = [
    "How do I fix this critical vulnerability?",
    "Explain CVE findings.",
    "Which dependency should I update first?",
    "How can I improve my security score?"
];

export function renderAiAssistantPanel(
    container,
    state,
    { onScanContextChange, onRequireAuth, showHeader = true } = {}
) {
    if (!container) return;

    const configured = Boolean(state.status?.integrations?.geminiConfigured);
    const authenticated = Boolean(state.authenticated);
    const scans = authenticated ? state.scans || [] : [];
    const selectedScanId = state.aiSelectedScanId ?? (scans[0]?.id || "");

    container.innerHTML = `
        <div class="ai-panel-card">
            ${
                showHeader
                    ? `
                <div class="section-header" style="margin-bottom: 4px;">
                    <div class="section-title-group">
                        <h3>${icon("sparkles", "icon", 17)} BugShield AI Assistant</h3>
                        <p>Remediation guidance grounded in your scan findings</p>
                    </div>
                    <span class="badge-pill ${configured ? "badge-emerald" : "badge-warn"}">
                        ${configured ? "Connected • Gemini" : "Not Configured"}
                    </span>
                </div>
            `
                    : ""
            }

            ${
                !authenticated
                    ? `
                <div class="notice-banner notice-info">
                    ${icon("lock", "icon", 17)}
                    <div style="display: flex; flex-direction: column; gap: 8px;">
                        <span><strong>Sign in Required:</strong> Sign in with Google to chat with BugShield AI using your private scan history.</span>
                        <div>
                            <a href="/auth/google?returnTo=${encodeURIComponent(state.currentView || "dashboard")}" class="btn btn-primary btn-sm">Sign in with Google</a>
                        </div>
                    </div>
                </div>
            `
                    : !configured
                      ? `
                <div class="notice-banner notice-warning">
                    ${icon("alertTriangle", "icon", 17)}
                    <div>
                        <strong>AI Assistant Not Configured:</strong>
                        Set <code class="md-inline">GEMINI_API_KEY</code> in your server or Render environment variables to enable live AI guidance.
                    </div>
                </div>
            `
                      : ""
            }

            <div class="form-inline-row" style="align-items: center;">
                <select class="select-control" data-role="aiScanSelect" style="width: 100%;" aria-label="Scan context for AI Assistant" ${
                    !authenticated ? "disabled" : ""
                }>
                    <option value="">General DevSecOps Mode (No Scan Attached)</option>
                    ${scans
                        .map(
                            s =>
                                `<option value="${escapeHtml(s.id)}" ${
                                    s.id === selectedScanId ? "selected" : ""
                                }>Context: ${escapeHtml(s.target)} (Score ${s.securityScore ?? "—"})</option>`
                        )
                        .join("")}
                </select>
            </div>

            <div class="ai-prompts-row">
                ${EXAMPLE_QUESTIONS.map(
                    q =>
                        `<button type="button" class="prompt-chip" data-prompt="${escapeHtml(q)}">${escapeHtml(
                            q
                        )}</button>`
                ).join("")}
            </div>

            <div class="ai-messages" data-role="aiMessages"></div>

            <form class="ai-input-form" data-role="aiForm">
                <input type="text" class="input-control input-sm" data-role="aiInput"
                    placeholder="${
                        !authenticated
                            ? "Sign in with Google to ask BugShield AI..."
                            : configured
                              ? "Ask about CVEs, upgrades, secrets, or fixes..."
                              : "Configure GEMINI_API_KEY to ask BugShield AI..."
                    }">
                <button type="submit" class="btn btn-primary btn-sm" data-role="aiSendBtn">
                    ${icon("send", "icon", 15)} Send
                </button>
            </form>
        </div>
    `;

    const scanSelect = container.querySelector('[data-role="aiScanSelect"]');
    const messagesEl = container.querySelector('[data-role="aiMessages"]');
    const form = container.querySelector('[data-role="aiForm"]');
    const input = container.querySelector('[data-role="aiInput"]');
    const sendBtn = container.querySelector('[data-role="aiSendBtn"]');

    const renderMessages = () => {
        const msgs = state.aiMessages || [];
        if (msgs.length === 0) {
            messagesEl.innerHTML = `
                <div class="ai-msg ai-msg-system">
                    ${
                        !authenticated
                            ? "Sign in with Google to analyze your private scan findings with BugShield AI."
                            : configured
                              ? "Select a scan context above or click one of the example questions to analyze your findings."
                              : "AI responses are disabled until GEMINI_API_KEY is configured on the server."
                    }
                </div>
            `;
            return;
        }

        messagesEl.innerHTML = msgs
            .map(m => {
                if (m.role === "user") {
                    return `<div class="ai-msg ai-msg-user">${escapeHtml(m.text)}</div>`;
                }
                if (m.role === "error") {
                    return `<div class="ai-msg notice-error">${escapeHtml(m.text)}</div>`;
                }
                return `<div class="ai-msg ai-msg-model">${renderSafeMarkdown(m.text)}</div>`;
            })
            .join("");
        messagesEl.scrollTop = messagesEl.scrollHeight;
    };

    const submitQuestion = async questionText => {
        if (!state.authenticated) {
            if (typeof onRequireAuth === "function") {
                onRequireAuth(state.currentView || "dashboard");
            }
            return;
        }

        const text = String(questionText || "").trim();
        if (!text) return;

        state.aiMessages.push({ role: "user", text });
        input.value = "";
        sendBtn.disabled = true;
        renderMessages();

        const pendingEl = document.createElement("div");
        pendingEl.className = "ai-msg ai-msg-system";
        pendingEl.textContent = "Analyzing security context...";
        messagesEl.appendChild(pendingEl);
        messagesEl.scrollTop = messagesEl.scrollHeight;

        try {
            const historyPayload = state.aiMessages
                .filter(m => m.role === "user" || m.role === "model")
                .slice(0, -1)
                .map(m => ({ role: m.role, text: m.text }));

            const res = await fetch("/api/ai/chat", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    message: text,
                    scanId: scanSelect.value || null,
                    conversation: historyPayload
                })
            });

            const data = await res.json();
            if (res.status === 401) {
                state.aiMessages.pop();
                if (typeof onRequireAuth === "function") {
                    onRequireAuth(state.currentView || "dashboard");
                }
                return;
            }
            if (!res.ok) {
                state.aiMessages.push({
                    role: "error",
                    text: data.error || "BugShield AI Assistant could not complete the request."
                });
            } else {
                state.aiMessages.push({
                    role: "model",
                    text: data.reply || "No response received."
                });
            }
        } catch {
            state.aiMessages.push({
                role: "error",
                text: "Network error reaching /api/ai/chat."
            });
        } finally {
            sendBtn.disabled = false;
            renderMessages();
        }
    };

    scanSelect.addEventListener("change", () => {
        state.aiSelectedScanId = scanSelect.value;
        if (typeof onScanContextChange === "function") {
            onScanContextChange(scanSelect.value);
        }
    });

    container.querySelectorAll(".prompt-chip").forEach(chip => {
        chip.addEventListener("click", () => {
            const prompt = chip.getAttribute("data-prompt");
            submitQuestion(prompt);
        });
    });

    form.addEventListener("submit", evt => {
        evt.preventDefault();
        submitQuestion(input.value);
    });

    renderMessages();
}
