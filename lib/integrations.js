const { config } = require("./config");
const { maskSecretValue } = require("./validators");

const URL_SHORTENERS = new Set([
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "cutt.ly"
]);

const SUSPICIOUS_EXTENSIONS = /\.(exe|scr|bat|cmd|vbs|ps1|msi|apk|dll|hta|jar)(\?|$)/i;

function analyzeUrlIndicators(rawUrl) {
    if (typeof rawUrl !== "string" || !rawUrl.trim()) {
        return { valid: false, error: "Please enter a URL to inspect." };
    }

    let candidate = rawUrl.trim();
    if (candidate.length > 800) {
        return { valid: false, error: "URL exceeds maximum length of 800 characters." };
    }
    if (!/^https?:\/\//i.test(candidate)) {
        candidate = `https://${candidate}`;
    }

    let parsed;
    try {
        parsed = new URL(candidate);
    } catch {
        return { valid: false, error: "Invalid URL syntax." };
    }

    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        return { valid: false, error: "Only HTTP and HTTPS URLs can be checked." };
    }

    const indicators = [];
    const host = parsed.hostname.toLowerCase();

    if (parsed.protocol === "http:") {
        indicators.push({
            severity: "MEDIUM",
            code: "NO_HTTPS",
            detail: "URL uses unencrypted HTTP instead of HTTPS."
        });
    }
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":")) {
        indicators.push({
            severity: "HIGH",
            code: "IP_HOST",
            detail: "URL targets a raw IP address instead of a domain name."
        });
    }
    if (host.includes("xn--")) {
        indicators.push({
            severity: "HIGH",
            code: "PUNYCODE_IDN",
            detail: "Hostname uses Punycode (xn--), which can mask homograph spoofing."
        });
    }
    if (parsed.username || parsed.password) {
        indicators.push({
            severity: "HIGH",
            code: "EMBEDDED_USERINFO",
            detail: "URL contains embedded username/password (@), a common phishing trick."
        });
    }
    if (parsed.port && !["80", "443"].includes(parsed.port)) {
        indicators.push({
            severity: "MEDIUM",
            code: "NON_STANDARD_PORT",
            detail: `Uses non-standard port :${parsed.port}.`
        });
    }
    if (host.split(".").length > 4) {
        indicators.push({
            severity: "LOW",
            code: "DEEP_SUBDOMAIN",
            detail: "Excessive subdomain nesting detected."
        });
    }
    if (URL_SHORTENERS.has(host)) {
        indicators.push({
            severity: "MEDIUM",
            code: "URL_SHORTENER",
            detail: "Domain is a URL shortener hiding the final destination."
        });
    }
    if (SUSPICIOUS_EXTENSIONS.test(parsed.pathname)) {
        indicators.push({
            severity: "HIGH",
            code: "EXECUTABLE_PATH",
            detail: "URL path points directly to an executable or script file."
        });
    }

    return { valid: true, normalizedUrl: parsed.toString(), indicators };
}

async function fetchWithTimeout(url, options, timeoutMs) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
        return await fetch(url, { ...options, signal: controller.signal });
    } finally {
        clearTimeout(timer);
    }
}

async function checkLinkSafety(rawUrl) {
    const local = analyzeUrlIndicators(rawUrl);
    if (!local.valid) {
        return { ok: false, statusCode: 400, error: local.error };
    }

    if (!config.virusTotalApiKey) {
        return {
            ok: true,
            statusCode: 200,
            result: {
                url: local.normalizedUrl,
                configured: false,
                provider: "VirusTotal",
                statusLabel: "Not Configured",
                verdict: "unverified",
                verdictLabel: "Unverified — Threat Intelligence Not Configured",
                indicators: local.indicators,
                threatIntel: null,
                notice:
                    "VIRUSTOTAL_API_KEY is not configured. BugShield AI never marks a URL as safe without verified threat-intelligence evidence."
            }
        };
    }

    try {
        const urlId = Buffer.from(local.normalizedUrl).toString("base64url");
        let vtRes = await fetchWithTimeout(
            `https://www.virustotal.com/api/v3/urls/${urlId}`,
            {
                method: "GET",
                headers: { "x-apikey": config.virusTotalApiKey }
            },
            config.toolTimeoutMs
        );

        let stats = null;
        let categories = {};
        let lastAnalysisDate = null;

        if (vtRes.status === 404) {
            const form = new URLSearchParams({ url: local.normalizedUrl });
            const submitRes = await fetchWithTimeout(
                "https://www.virustotal.com/api/v3/urls",
                {
                    method: "POST",
                    headers: {
                        "x-apikey": config.virusTotalApiKey,
                        "Content-Type": "application/x-www-form-urlencoded"
                    },
                    body: form.toString()
                },
                config.toolTimeoutMs
            );

            if (!submitRes.ok) {
                throw new Error(`VirusTotal submission failed (${submitRes.status})`);
            }

            const submitData = await submitRes.json();
            const analysisId = submitData?.data?.id;
            if (analysisId) {
                const analysisRes = await fetchWithTimeout(
                    `https://www.virustotal.com/api/v3/analyses/${encodeURIComponent(analysisId)}`,
                    {
                        method: "GET",
                        headers: { "x-apikey": config.virusTotalApiKey }
                    },
                    config.toolTimeoutMs
                );
                if (analysisRes.ok) {
                    const analysisJson = await analysisRes.json();
                    stats = analysisJson?.data?.attributes?.stats || null;
                }
            }
        } else if (vtRes.ok) {
            const data = await vtRes.json();
            const attrs = data?.data?.attributes || {};
            stats = attrs.last_analysis_stats || null;
            categories = attrs.categories || {};
            if (attrs.last_analysis_date) {
                lastAnalysisDate = new Date(attrs.last_analysis_date * 1000).toISOString();
            }
        } else {
            throw new Error(`VirusTotal returned status ${vtRes.status}`);
        }

        const malicious = Number(stats?.malicious || 0);
        const suspicious = Number(stats?.suspicious || 0);
        const harmless = Number(stats?.harmless || 0);
        const undetected = Number(stats?.undetected || 0);
        const totalEngines = malicious + suspicious + harmless + undetected;

        let verdict = "unverified";
        let verdictLabel = "Insufficient Evidence (Analysis Pending)";
        if (totalEngines > 0) {
            if (malicious > 0) {
                verdict = "malicious";
                verdictLabel = `Malicious (${malicious}/${totalEngines} engines flagged)`;
            } else if (suspicious > 0 || local.indicators.some(i => i.severity === "HIGH")) {
                verdict = "suspicious";
                verdictLabel = `Suspicious (${suspicious} engine flags, ${local.indicators.length} URL indicators)`;
            } else if (harmless > 0) {
                verdict = "clean";
                verdictLabel = `No Threats Detected (${harmless}/${totalEngines} engines clean)`;
            }
        }

        return {
            ok: true,
            statusCode: 200,
            result: {
                url: local.normalizedUrl,
                configured: true,
                provider: "VirusTotal",
                statusLabel: "Connected",
                verdict,
                verdictLabel,
                indicators: local.indicators,
                threatIntel: {
                    stats: { malicious, suspicious, harmless, undetected, totalEngines },
                    categories,
                    lastAnalysisDate
                }
            }
        };
    } catch (err) {
        return {
            ok: false,
            statusCode: 502,
            error: `VirusTotal lookup failed: ${err.message || "Network error"}`
        };
    }
}

const STATIC_CODE_RULES = [
    {
        id: "EXEC_EVAL",
        severity: "HIGH",
        title: "Dynamic code execution via eval() / Function()",
        regex: /\b(?:eval|new\s+Function)\s*\(/g,
        remediation: "Avoid eval() and Function(); use explicit JSON parsing or safe dispatch tables."
    },
    {
        id: "CMD_INJECTION",
        severity: "CRITICAL",
        title: "Potential OS command injection (shell execution)",
        regex: /\b(?:exec|execSync|os\.system|shell_exec|subprocess\.(?:run|Popen).*shell\s*=\s*True)\b/g,
        remediation: "Use execFile/spawn or subprocess with argument arrays and shell disabled."
    },
    {
        id: "DOM_XSS",
        severity: "HIGH",
        title: "Potential DOM XSS sink (innerHTML / dangerouslySetInnerHTML / document.write)",
        regex: /\b(?:innerHTML|outerHTML|document\.write|dangerouslySetInnerHTML)\b/g,
        remediation: "Prefer textContent or sanitize HTML with a strict sanitizer before insertion."
    },
    {
        id: "TLS_BYPASS",
        severity: "CRITICAL",
        title: "TLS certificate verification disabled",
        regex: /(?:rejectUnauthorized\s*:\s*false|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0)/g,
        remediation: "Keep certificate verification enabled to prevent Man-in-the-Middle attacks."
    },
    {
        id: "SQL_INTERPOLATION",
        severity: "HIGH",
        title: "Possible SQL string concatenation or template interpolation",
        regex: /(?:SELECT|INSERT|UPDATE|DELETE)\b[^;\n]*(?:\+\s*[a-zA-Z_]|`\s*[^`]*\$\{)/gi,
        remediation: "Use parameterized queries or prepared statements instead of string concatenation."
    },
    {
        id: "WEAK_CRYPTO",
        severity: "MEDIUM",
        title: "Weak hash algorithm (MD5 / SHA-1)",
        regex: /\b(?:createHash\s*\(\s*['"](?:md5|sha1)['"]\)|hashlib\.(?:md5|sha1)\b)/gi,
        remediation: "Use SHA-256/SHA-3 for integrity or Argon2id/bcrypt/scrypt for passwords."
    },
    {
        id: "HARDCODED_CREDENTIAL",
        severity: "HIGH",
        title: "Possible hardcoded credential or token assignment",
        regex: /\b(?:api[_-]?key|secret|password|passwd|access[_-]?token)\s*[:=]\s*['"][^'"]{8,}['"]/gi,
        remediation: "Move secrets to environment variables or a secret manager."
    }
];

function runStaticCodeHints(code) {
    const lines = code.split(/\r?\n/);
    const hints = [];

    for (let idx = 0; idx < lines.length; idx += 1) {
        const line = lines[idx];
        for (const rule of STATIC_CODE_RULES) {
            rule.regex.lastIndex = 0;
            const match = rule.regex.exec(line);
            if (match) {
                const snippet =
                    rule.id === "HARDCODED_CREDENTIAL" ? maskSecretValue(match[0]) : line.trim().slice(0, 120);
                hints.push({
                    source: "static-pattern-hint",
                    ruleId: rule.id,
                    severity: rule.severity,
                    title: rule.title,
                    line: idx + 1,
                    snippet,
                    remediation: rule.remediation
                });
            }
        }
    }
    return hints.slice(0, 40);
}

async function callGemini(systemInstruction, contents) {
    const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(
        config.geminiModel
    )}:generateContent`;

    const response = await fetchWithTimeout(
        endpoint,
        {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                "x-goog-api-key": config.geminiApiKey
            },
            body: JSON.stringify({
                systemInstruction: {
                    parts: [{ text: systemInstruction }]
                },
                contents,
                generationConfig: {
                    temperature: 0.2,
                    maxOutputTokens: 1600
                }
            })
        },
        config.toolTimeoutMs
    );

    if (!response.ok) {
        const errText = await response.text().catch(() => "");
        throw new Error(`Gemini API error (${response.status}): ${errText.slice(0, 200)}`);
    }

    const data = await response.json();
    const parts = data?.candidates?.[0]?.content?.parts || [];
    return parts.map(p => p.text || "").join("\n").trim();
}

async function reviewCodeSnippet({ code, language }) {
    if (typeof code !== "string" || !code.trim()) {
        return { ok: false, statusCode: 400, error: "Please paste a non-empty code snippet to review." };
    }
    if (code.length > 50_000) {
        return { ok: false, statusCode: 400, error: "Code snippet exceeds 50,000 character limit." };
    }

    const safeLanguage = typeof language === "string" ? language.trim().slice(0, 40) : "auto";
    const staticHints = runStaticCodeHints(code);

    if (!config.geminiApiKey) {
        return {
            ok: true,
            statusCode: 200,
            result: {
                language: safeLanguage,
                aiConfigured: false,
                aiStatus: "Not Configured",
                aiReview: null,
                staticHints,
                disclaimer:
                    "Static pattern hints are heuristic regex matches, not verified Trivy findings. Configure GEMINI_API_KEY to enable AI-assisted code review."
            }
        };
    }

    try {
        const prompt = `Review the following ${safeLanguage} snippet strictly for security vulnerabilities.\nRespond with concise Markdown covering:\n1. Summary risk level\n2. Identified security issues with line/pattern references\n3. Concrete remediation steps and fixed code snippet.\nDo not invent CVEs.\n\n\`\`\`${safeLanguage}\n${code}\n\`\`\``;
        const reply = await callGemini(
            "You are a senior application security engineer performing a defensive secure code review. Be accurate, practical, and explicit about any assumptions.",
            [{ role: "user", parts: [{ text: prompt }] }]
        );

        return {
            ok: true,
            statusCode: 200,
            result: {
                language: safeLanguage,
                aiConfigured: true,
                aiStatus: "Connected",
                aiGenerated: true,
                aiModel: config.geminiModel,
                aiReview: reply,
                staticHints,
                disclaimer:
                    "AI-generated suggestions are heuristic guidance and should be manually verified separately from deterministic Trivy findings."
            }
        };
    } catch (err) {
        return {
            ok: true,
            statusCode: 200,
            result: {
                language: safeLanguage,
                aiConfigured: true,
                aiStatus: "Error",
                aiError: err.message || "Gemini request failed",
                aiReview: null,
                staticHints,
                disclaimer:
                    "AI review request failed; static pattern hints below are local heuristic checks only."
            }
        };
    }
}

async function askSecurityAssistant({ message, scanRecord, conversation }) {
    if (typeof message !== "string" || !message.trim()) {
        return { ok: false, statusCode: 400, error: "Please enter a question for BugShield AI Assistant." };
    }
    if (message.length > 2000) {
        return { ok: false, statusCode: 400, error: "Message exceeds 2,000 character limit." };
    }

    if (!config.geminiApiKey) {
        return {
            ok: false,
            statusCode: 503,
            configured: false,
            error: "BugShield AI Assistant requires GEMINI_API_KEY to be configured in environment variables."
        };
    }

    const contextSummary = scanRecord
        ? {
              target: scanRecord.target,
              scanType: scanRecord.scanType,
              createdAt: scanRecord.createdAt,
              securityScore: scanRecord.securityScore,
              grade: scanRecord.grade,
              summary: scanRecord.summary,
              topVulnerabilities: (scanRecord.vulnerabilities || []).slice(0, 20).map(v => ({
                  severity: v.Severity,
                  id: v.VulnerabilityID,
                  package: v.PkgName,
                  installed: v.InstalledVersion,
                  fixed: v.FixedVersion || "Not fixed",
                  title: v.Title || ""
              })),
              secretsSummary: (scanRecord.secrets || []).slice(0, 10).map(s => ({
                  target: s.Target,
                  ruleId: s.RuleID,
                  category: s.Category,
                  severity: s.Severity,
                  line: s.StartLine
              }))
          }
        : null;

    const systemPrompt = [
        "You are BugShield AI Assistant, a senior DevSecOps security engineer.",
        "Base your answers strictly on the provided scan context below when referencing findings; never fabricate CVE IDs, package names, or scan results.",
        "If no scan context is available, give general, practical remediation advice and note that no scan is currently loaded.",
        contextSummary
            ? `Active Scan Context (JSON):\n${JSON.stringify(contextSummary)}`
            : "Active Scan Context: None (no scans recorded yet)."
    ].join("\n\n");

    const contents = [];
    if (Array.isArray(conversation)) {
        for (const turn of conversation.slice(-6)) {
            if (!turn || typeof turn.text !== "string") continue;
            const role = turn.role === "model" ? "model" : "user";
            contents.push({ role, parts: [{ text: turn.text.slice(0, 1500) }] });
        }
    }
    contents.push({ role: "user", parts: [{ text: message.trim() }] });

    try {
        const reply = await callGemini(systemPrompt, contents);
        return {
            ok: true,
            statusCode: 200,
            configured: true,
            model: config.geminiModel,
            groundedInScanId: scanRecord?.id || null,
            reply
        };
    } catch (err) {
        return {
            ok: false,
            statusCode: 502,
            configured: true,
            error: `AI Assistant request failed: ${err.message || "Unknown error"}`
        };
    }
}

module.exports = {
    analyzeUrlIndicators,
    checkLinkSafety,
    runStaticCodeHints,
    reviewCodeSnippet,
    askSecurityAssistant
};
