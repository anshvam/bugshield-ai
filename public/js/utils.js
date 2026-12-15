export function escapeHtml(value) {
    return String(value ?? "-")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}

export function formatDuration(ms) {
    const numeric = Number(ms);
    if (!Number.isFinite(numeric) || numeric <= 0) return "—";
    if (numeric < 1000) return `${Math.round(numeric)} ms`;
    const seconds = numeric / 1000;
    if (seconds < 60) return `${seconds.toFixed(1)}s`;
    const mins = Math.floor(seconds / 60);
    const remSec = Math.round(seconds % 60);
    return `${mins}m ${remSec}s`;
}

export function formatDateTime(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "—";
    return d.toLocaleString(undefined, {
        month: "short",
        day: "numeric",
        year: "numeric",
        hour: "2-digit",
        minute: "2-digit"
    });
}

export function formatShortDate(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "—";
    return d.toLocaleDateString(undefined, { month: "short", day: "numeric" });
}

export function getSeverityBadge(severity) {
    const raw = String(severity || "UNKNOWN").toUpperCase();
    const safe = escapeHtml(raw);
    const cls = ["critical", "high", "medium", "low"].includes(raw.toLowerCase())
        ? raw.toLowerCase()
        : "unknown";
    return `<span class="severity-badge ${cls}">${safe}</span>`;
}

export function getGradeMeta(score, grade) {
    if (score === null || score === undefined) {
        return { cls: "neutral", label: "No Score" };
    }
    if (score >= 90) return { cls: "excellent", label: grade || "A" };
    if (score >= 75) return { cls: "good", label: grade || "B" };
    if (score >= 55) return { cls: "warn", label: grade || "C" };
    return { cls: "danger", label: grade || "F" };
}

export function getScanTypeLabel(scanType) {
    const labels = {
        repo: "GitHub Repo",
        docker: "Docker Image",
        website: "Website Security",
        dependency: "Dependencies",
        secret: "Secret Scan",
        "sample-artifact": "Sample Report"
    };
    return labels[scanType] || "Security Scan";
}

export function getCveLink(vulnId) {
    if (!vulnId || vulnId === "-") return "-";
    const safe = escapeHtml(vulnId);
    if (/^CVE-\d{4}-\d+$/i.test(vulnId)) {
        return `<a class="cve-link" href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(
            vulnId.toUpperCase()
        )}" target="_blank" rel="noopener noreferrer">${safe}</a>`;
    }
    if (/^GHSA-[a-z0-9-]+$/i.test(vulnId)) {
        return `<a class="cve-link" href="https://github.com/advisories/${encodeURIComponent(
            vulnId
        )}" target="_blank" rel="noopener noreferrer">${safe}</a>`;
    }
    return `<span class="mono-text">${safe}</span>`;
}

// Safe minimal markdown renderer (escapes all HTML first to prevent XSS)
export function renderSafeMarkdown(markdownText) {
    const text = String(markdownText || "");
    const codeBlocks = [];

    const withPlaceholders = text.replace(/```([\w-]*)\n([\s\S]*?)```/g, (_, lang, code) => {
        const idx = codeBlocks.length;
        codeBlocks.push(
            `<pre class="md-code"><code>${escapeHtml(code.trimEnd())}</code></pre>`
        );
        return `@@CODEBLOCK_${idx}@@`;
    });

    const lines = withPlaceholders.split(/\r?\n/);
    const htmlParts = [];
    let inList = false;

    const closeList = () => {
        if (inList) {
            htmlParts.push("</ul>");
            inList = false;
        }
    };

    const formatInline = line =>
        escapeHtml(line)
            .replace(/`([^`]+)`/g, '<code class="md-inline">$1</code>')
            .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");

    for (const rawLine of lines) {
        const line = rawLine.trim();
        const blockMatch = line.match(/^@@CODEBLOCK_(\d+)@@$/);
        if (blockMatch) {
            closeList();
            htmlParts.push(codeBlocks[Number(blockMatch[1])] || "");
            continue;
        }
        if (!line) {
            closeList();
            continue;
        }
        if (/^###\s+/.test(line)) {
            closeList();
            htmlParts.push(`<h4>${formatInline(line.replace(/^###\s+/, ""))}</h4>`);
            continue;
        }
        if (/^##?\s+/.test(line)) {
            closeList();
            htmlParts.push(`<h3>${formatInline(line.replace(/^##?\s+/, ""))}</h3>`);
            continue;
        }
        if (/^[-*]\s+/.test(line) || /^\d+\.\s+/.test(line)) {
            if (!inList) {
                htmlParts.push('<ul class="md-list">');
                inList = true;
            }
            const itemText = line.replace(/^(?:[-*]|\d+\.)\s+/, "");
            htmlParts.push(`<li>${formatInline(itemText)}</li>`);
            continue;
        }
        closeList();
        htmlParts.push(`<p>${formatInline(line)}</p>`);
    }

    closeList();
    return htmlParts.join("");
}

export function downloadTextFile(filename, content, mimeType = "application/json") {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function showToast(message, type = "info") {
    const container = document.getElementById("toastContainer");
    if (!container) return;
    const toast = document.createElement("div");
    toast.className = `toast toast-${type}`;
    toast.textContent = message;
    container.appendChild(toast);
    setTimeout(() => {
        toast.classList.add("toast-hide");
        setTimeout(() => toast.remove(), 250);
    }, 3400);
}
