import { escapeHtml, formatShortDate } from "./utils.js";

function renderEmptyChart(message) {
    return `
        <div class="chart-empty">
            <div class="chart-empty-grid"></div>
            <p>${escapeHtml(message)}</p>
        </div>
    `;
}

function attachChartTooltip(container, points, formatHtml) {
    const tooltip = container.querySelector(".chart-tooltip");
    const dots = container.querySelectorAll("[data-point-index]");
    if (!tooltip || dots.length === 0) return;

    dots.forEach(dot => {
        const idx = Number(dot.getAttribute("data-point-index"));
        const pt = points[idx];
        if (!pt) return;

        const show = () => {
            tooltip.innerHTML = formatHtml(pt);
            tooltip.hidden = false;
            const cx = Number(dot.getAttribute("data-cx")) || 50;
            tooltip.style.left = `${Math.min(82, Math.max(18, cx))}%`;
        };
        const hide = () => {
            tooltip.hidden = true;
        };
        dot.addEventListener("mouseenter", show);
        dot.addEventListener("focus", show);
        dot.addEventListener("mouseleave", hide);
        dot.addEventListener("blur", hide);
    });
}

export function renderScoreTrendChart(container, points, rangeDays) {
    if (!container) return;
    if (!points || points.length === 0) {
        container.innerHTML = renderEmptyChart(
            `No historical scan data recorded in the last ${rangeDays} days. Run a scan to chart your real security score.`
        );
        return;
    }

    const width = 560;
    const height = 220;
    const pad = { top: 20, right: 24, bottom: 34, left: 38 };
    const plotW = width - pad.left - pad.right;
    const plotH = height - pad.top - pad.bottom;

    const coords = points.map((pt, idx) => {
        const x =
            points.length === 1
                ? pad.left + plotW / 2
                : pad.left + (idx / (points.length - 1)) * plotW;
        const clampedScore = Math.max(0, Math.min(100, pt.securityScore));
        const y = pad.top + ((100 - clampedScore) / 100) * plotH;
        return { ...pt, x, y, xPct: (x / width) * 100 };
    });

    const linePath = coords
        .map((c, idx) => `${idx === 0 ? "M" : "L"} ${c.x.toFixed(1)} ${c.y.toFixed(1)}`)
        .join(" ");

    const areaPath =
        coords.length > 1
            ? `${linePath} L ${coords[coords.length - 1].x.toFixed(1)} ${(pad.top + plotH).toFixed(1)} L ${coords[0].x.toFixed(1)} ${(pad.top + plotH).toFixed(1)} Z`
            : "";

    const gridLines = [0, 25, 50, 75, 100]
        .map(val => {
            const y = pad.top + ((100 - val) / 100) * plotH;
            return `
                <line x1="${pad.left}" y1="${y}" x2="${width - pad.right}" y2="${y}" class="chart-grid-line"/>
                <text x="${pad.left - 8}" y="${y + 4}" text-anchor="end" class="chart-axis-text">${val}</text>
            `;
        })
        .join("");

    const labelStep = Math.max(1, Math.ceil(coords.length / 6));
    const xLabels = coords
        .filter((_, idx) => idx % labelStep === 0 || idx === coords.length - 1)
        .map(
            c =>
                `<text x="${c.x.toFixed(1)}" y="${height - 10}" text-anchor="middle" class="chart-axis-text">${escapeHtml(
                    formatShortDate(c.createdAt)
                )}</text>`
        )
        .join("");

    const dots = coords
        .map(
            (c, idx) => `
            <circle cx="${c.x.toFixed(1)}" cy="${c.y.toFixed(1)}" r="5"
                class="chart-dot score-dot" tabindex="0"
                data-point-index="${idx}" data-cx="${c.xPct.toFixed(1)}" />
        `
        )
        .join("");

    container.innerHTML = `
        <div class="chart-wrap">
            <div class="chart-tooltip" hidden></div>
            <svg viewBox="0 0 ${width} ${height}" class="chart-svg" role="img" aria-label="Security score trend chart">
                <defs>
                    <linearGradient id="scoreAreaGrad" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stop-color="#00f5d4" stop-opacity="0.32"/>
                        <stop offset="100%" stop-color="#00f5d4" stop-opacity="0"/>
                    </linearGradient>
                </defs>
                ${gridLines}
                ${areaPath ? `<path d="${areaPath}" fill="url(#scoreAreaGrad)"/>` : ""}
                ${coords.length > 1 ? `<path d="${linePath}" class="chart-line score-line"/>` : ""}
                ${xLabels}
                ${dots}
            </svg>
        </div>
    `;

    attachChartTooltip(container, coords, pt => `
        <strong>${escapeHtml(pt.target)}</strong>
        <div>Score: <span class="tt-accent">${pt.securityScore}/100</span></div>
        <div class="tt-muted">${escapeHtml(formatShortDate(pt.createdAt))}</div>
    `);
}

export function renderVulnerabilityTrendChart(container, points, rangeDays) {
    if (!container) return;
    if (!points || points.length === 0) {
        container.innerHTML = renderEmptyChart(
            `No vulnerability history found in the last ${rangeDays} days.`
        );
        return;
    }

    const width = 560;
    const height = 220;
    const pad = { top: 20, right: 24, bottom: 34, left: 38 };
    const plotW = width - pad.left - pad.right;
    const plotH = height - pad.top - pad.bottom;

    const maxVal = Math.max(
        4,
        ...points.map(p => Math.max(p.critical || 0, p.high || 0, p.medium || 0, p.low || 0))
    );

    const seriesDefs = [
        { key: "critical", label: "Critical", color: "#ff4757" },
        { key: "high", label: "High", color: "#ff8a00" },
        { key: "medium", label: "Medium", color: "#fbbf24" },
        { key: "low", label: "Low", color: "#10b981" }
    ];

    const gridSteps = [0, 0.25, 0.5, 0.75, 1];
    const gridLines = gridSteps
        .map(frac => {
            const val = Math.round(maxVal * frac);
            const y = pad.top + (1 - frac) * plotH;
            return `
                <line x1="${pad.left}" y1="${y}" x2="${width - pad.right}" y2="${y}" class="chart-grid-line"/>
                <text x="${pad.left - 8}" y="${y + 4}" text-anchor="end" class="chart-axis-text">${val}</text>
            `;
        })
        .join("");

    const coords = points.map((pt, idx) => {
        const x =
            points.length === 1
                ? pad.left + plotW / 2
                : pad.left + (idx / (points.length - 1)) * plotW;
        return { ...pt, x, xPct: (x / width) * 100 };
    });

    const linesSvg = seriesDefs
        .map(series => {
            if (coords.length < 2) return "";
            const d = coords
                .map((c, idx) => {
                    const v = c[series.key] || 0;
                    const y = pad.top + (1 - v / maxVal) * plotH;
                    return `${idx === 0 ? "M" : "L"} ${c.x.toFixed(1)} ${y.toFixed(1)}`;
                })
                .join(" ");
            return `<path d="${d}" fill="none" stroke="${series.color}" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>`;
        })
        .join("");

    const dotsSvg = coords
        .map((c, idx) =>
            seriesDefs
                .map(series => {
                    const v = c[series.key] || 0;
                    const y = pad.top + (1 - v / maxVal) * plotH;
                    return `<circle cx="${c.x.toFixed(1)}" cy="${y.toFixed(1)}" r="3.8" fill="${series.color}" stroke="#081022" stroke-width="1.5" class="chart-dot" tabindex="0" data-point-index="${idx}" data-cx="${c.xPct.toFixed(1)}"/>`;
                })
                .join("")
        )
        .join("");

    const labelStep = Math.max(1, Math.ceil(coords.length / 6));
    const xLabels = coords
        .filter((_, idx) => idx % labelStep === 0 || idx === coords.length - 1)
        .map(
            c =>
                `<text x="${c.x.toFixed(1)}" y="${height - 10}" text-anchor="middle" class="chart-axis-text">${escapeHtml(
                    formatShortDate(c.createdAt)
                )}</text>`
        )
        .join("");

    container.innerHTML = `
        <div class="chart-wrap">
            <div class="chart-tooltip" hidden></div>
            <svg viewBox="0 0 ${width} ${height}" class="chart-svg" role="img" aria-label="Vulnerability severity trend chart">
                ${gridLines}
                ${linesSvg}
                ${xLabels}
                ${dotsSvg}
            </svg>
        </div>
    `;

    attachChartTooltip(container, coords, pt => `
        <strong>${escapeHtml(pt.target)}</strong>
        <div>C: ${pt.critical} · H: ${pt.high} · M: ${pt.medium} · L: ${pt.low}</div>
        <div class="tt-muted">${escapeHtml(formatShortDate(pt.createdAt))}</div>
    `);
}
