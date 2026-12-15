const { maskSecretValue } = require("./validators");

function calculateSecurityScore({ critical = 0, high = 0, medium = 0, low = 0, secretsCount = 0 }) {
    const riskPoints = critical * 20 + high * 10 + medium * 4 + low * 1 + secretsCount * 15;
    const score = Math.max(0, Math.min(100, Math.round(100 * Math.exp(-riskPoints / 120))));

    let grade = "F";
    if (score >= 97) grade = "A+";
    else if (score >= 90) grade = "A";
    else if (score >= 80) grade = "B";
    else if (score >= 65) grade = "C";
    else if (score >= 50) grade = "D";

    return { score, grade, riskPoints };
}

function extractTrivyMetrics(trivyReport, { target = "Unknown", scanType = "repo", durationMs = 0 } = {}) {
    const results = Array.isArray(trivyReport?.Results) ? trivyReport.Results : [];
    const vulnerabilities = [];
    const secrets = [];
    const packageKeys = new Set();
    const vulnerablePkgKeys = new Set();
    let hasPackageInventory = false;

    const counts = {
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        unknown: 0
    };

    for (const item of results) {
        const resultTarget = item?.Target || target;

        if (Array.isArray(item?.Packages)) {
            hasPackageInventory = true;
            for (const pkg of item.Packages) {
                const key = `${resultTarget}::${pkg?.ID || `${pkg?.Name || "unknown"}@${pkg?.Version || ""}`}`;
                packageKeys.add(key);
            }
        }

        if (Array.isArray(item?.Vulnerabilities)) {
            for (const vuln of item.Vulnerabilities) {
                const severity = String(vuln?.Severity || "UNKNOWN").toUpperCase();
                if (severity === "CRITICAL") counts.critical += 1;
                else if (severity === "HIGH") counts.high += 1;
                else if (severity === "MEDIUM") counts.medium += 1;
                else if (severity === "LOW") counts.low += 1;
                else counts.unknown += 1;

                const pkgKey = `${resultTarget}::${vuln?.PkgID || `${vuln?.PkgName || "unknown"}@${vuln?.InstalledVersion || ""}`}`;
                vulnerablePkgKeys.add(pkgKey);

                vulnerabilities.push({
                    Target: resultTarget,
                    Severity: severity,
                    VulnerabilityID: vuln?.VulnerabilityID || "-",
                    PkgName: vuln?.PkgName || "-",
                    InstalledVersion: vuln?.InstalledVersion || "-",
                    FixedVersion: vuln?.FixedVersion || "",
                    Title: vuln?.Title || "",
                    PrimaryURL: vuln?.PrimaryURL || ""
                });
            }
        }

        if (Array.isArray(item?.Secrets)) {
            for (const secret of item.Secrets) {
                secrets.push({
                    Target: resultTarget,
                    RuleID: secret?.RuleID || "secret",
                    Category: secret?.Category || "Secret",
                    Severity: String(secret?.Severity || "HIGH").toUpperCase(),
                    Title: secret?.Title || "Exposed Secret",
                    StartLine: secret?.StartLine || null,
                    EndLine: secret?.EndLine || null,
                    Match: maskSecretValue(secret?.Match || "")
                });
            }
        }
    }

    const totalVulnerabilities = vulnerabilities.length;
    const secretsCount = secrets.length;
    const { score, grade } = calculateSecurityScore({
        critical: counts.critical,
        high: counts.high,
        medium: counts.medium,
        low: counts.low,
        secretsCount
    });

    return {
        scanType,
        target: trivyReport?.ArtifactName || target,
        trivyVersion: trivyReport?.Trivy?.Version || null,
        durationMs,
        securityScore: score,
        grade,
        summary: {
            totalVulnerabilities,
            critical: counts.critical,
            high: counts.high,
            medium: counts.medium,
            low: counts.low,
            unknown: counts.unknown,
            secretsCount,
            totalPackagesAnalyzed: hasPackageInventory ? packageKeys.size : null,
            vulnerableDependencies: vulnerablePkgKeys.size,
            packageInventoryAvailable: hasPackageInventory
        },
        vulnerabilities,
        secrets
    };
}

function toScanSummary(record) {
    return {
        id: record.id,
        scanType: record.scanType,
        target: record.target,
        createdAt: record.createdAt,
        durationMs: record.durationMs,
        status: record.status,
        securityScore: record.securityScore,
        grade: record.grade,
        summary: record.summary
    };
}

function computeDashboardStats(records, rangeDays = 30) {
    const validDays = [7, 30, 90].includes(Number(rangeDays)) ? Number(rangeDays) : 30;
    const sortedDesc = [...records].sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
    const latest = sortedDesc[0] || null;
    const previous = sortedDesc[1] || null;

    let scoreChangePercent = null;
    let scoreDeltaPoints = null;
    if (latest && previous && typeof latest.securityScore === "number" && typeof previous.securityScore === "number") {
        scoreDeltaPoints = latest.securityScore - previous.securityScore;
        if (previous.securityScore > 0) {
            scoreChangePercent = Number((((latest.securityScore - previous.securityScore) / previous.securityScore) * 100).toFixed(1));
        }
    }

    // Latest scan with dependency/package data for Card 3 if latest scan was e.g. a website check
    const latestPkgScan = sortedDesc.find(
        item => item.summary && (item.summary.packageInventoryAvailable || item.summary.vulnerableDependencies > 0)
    ) || latest;

    const cutoffMs = Date.now() - validDays * 24 * 60 * 60 * 1000;
    const analyticsPoints = sortedDesc
        .filter(item => new Date(item.createdAt).getTime() >= cutoffMs && typeof item.securityScore === "number")
        .reverse()
        .map(item => ({
            id: item.id,
            createdAt: item.createdAt,
            target: item.target,
            scanType: item.scanType,
            securityScore: item.securityScore,
            critical: item.summary?.critical || 0,
            high: item.summary?.high || 0,
            medium: item.summary?.medium || 0,
            low: item.summary?.low || 0,
            totalVulnerabilities: item.summary?.totalVulnerabilities || 0,
            secretsCount: item.summary?.secretsCount || 0
        }));

    const notifications = [];
    for (const scan of sortedDesc.slice(0, 5)) {
        const crit = scan.summary?.critical || 0;
        const secs = scan.summary?.secretsCount || 0;
        if (crit > 0 || secs > 0) {
            notifications.push({
                id: `alert-${scan.id}`,
                level: crit > 0 ? "critical" : "warning",
                title: `${scan.target}`,
                message: `Detected ${crit} critical vulnerabilities and ${secs} exposed secrets.`,
                createdAt: scan.createdAt,
                scanId: scan.id
            });
        } else {
            notifications.push({
                id: `ok-${scan.id}`,
                level: "info",
                title: `${scan.target}`,
                message: `Scan completed with score ${scan.securityScore}/100 (${scan.summary?.totalVulnerabilities || 0} vulnerabilities).`,
                createdAt: scan.createdAt,
                scanId: scan.id
            });
        }
    }

    return {
        hasData: sortedDesc.length > 0,
        totalScans: sortedDesc.length,
        rangeDays: validDays,
        overview: latest
            ? {
                  securityScore: latest.securityScore,
                  grade: latest.grade,
                  scoreChangePercent,
                  scoreDeltaPoints,
                  totalVulnerabilities: latest.summary?.totalVulnerabilities || 0,
                  critical: latest.summary?.critical || 0,
                  high: latest.summary?.high || 0,
                  medium: latest.summary?.medium || 0,
                  low: latest.summary?.low || 0,
                  secretsCount: latest.summary?.secretsCount || 0,
                  totalPackagesAnalyzed: latestPkgScan?.summary?.totalPackagesAnalyzed ?? null,
                  vulnerableDependencies: latestPkgScan?.summary?.vulnerableDependencies ?? 0,
                  dependenciesTarget: latestPkgScan?.target || null,
                  lastScan: {
                      id: latest.id,
                      target: latest.target,
                      scanType: latest.scanType,
                      durationMs: latest.durationMs,
                      createdAt: latest.createdAt,
                      status: latest.status
                  }
              }
            : null,
        analytics: analyticsPoints,
        recentScans: sortedDesc.slice(0, 10).map(toScanSummary),
        notifications
    };
}

module.exports = {
    calculateSecurityScore,
    extractTrivyMetrics,
    toScanSummary,
    computeDashboardStats
};
