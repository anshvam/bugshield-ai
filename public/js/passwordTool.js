import { icon } from "./icons.js";
import { escapeHtml } from "./utils.js";

const COMMON_PASSWORDS = new Set([
    "password",
    "123456",
    "12345678",
    "123456789",
    "qwerty",
    "abc123",
    "password123",
    "admin",
    "letmein",
    "welcome",
    "iloveyou",
    "monkey",
    "dragon",
    "passw0rd",
    "qwerty123",
    "root",
    "toor",
    "changeme",
    "bugshield"
]);

function formatCrackTime(seconds) {
    if (!Number.isFinite(seconds) || seconds < 1) return "Instant (< 1 second)";
    if (seconds < 60) return `${Math.round(seconds)} seconds`;
    const mins = seconds / 60;
    if (mins < 60) return `${Math.round(mins)} minutes`;
    const hours = mins / 60;
    if (hours < 24) return `${Math.round(hours)} hours`;
    const days = hours / 24;
    if (days < 365) return `${Math.round(days)} days`;
    const years = days / 365;
    if (years < 1000) return `${Math.round(years)} years`;
    if (years < 1e6) return `${(years / 1000).toFixed(1)}k years`;
    if (years < 1e9) return `${(years / 1e6).toFixed(1)}M years`;
    return "Billions of years";
}

function evaluatePasswordLocally(password) {
    if (!password) {
        return {
            score: 0,
            label: "Enter a password",
            tone: "neutral",
            entropyBits: 0,
            offlineCrackTime: "—",
            onlineCrackTime: "—",
            checks: [],
            suggestions: ["Type or generate a password to evaluate entropy locally in your browser."]
        };
    }

    const hasLower = /[a-z]/.test(password);
    const hasUpper = /[A-Z]/.test(password);
    const hasDigit = /\d/.test(password);
    const hasSymbol = /[^A-Za-z0-9]/.test(password);
    const len = password.length;

    let poolSize = 0;
    if (hasLower) poolSize += 26;
    if (hasUpper) poolSize += 26;
    if (hasDigit) poolSize += 10;
    if (hasSymbol) poolSize += 32;

    const uniqueChars = new Set(password).size;
    let entropyBits = poolSize > 0 ? len * Math.log2(poolSize) : 0;

    const lowerPwd = password.toLowerCase();
    const isCommon = COMMON_PASSWORDS.has(lowerPwd);
    const hasRepeatedRun = /(.)\1{2,}/.test(password);
    const hasSequential = /(?:0123|1234|2345|3456|4567|5678|6789|abcd|bcde|cdef|qwer|asdf|zxcv)/i.test(
        password
    );

    if (isCommon) entropyBits = Math.min(entropyBits, 12);
    if (hasRepeatedRun) entropyBits *= 0.8;
    if (hasSequential) entropyBits *= 0.82;
    if (uniqueChars < Math.max(4, len * 0.4)) entropyBits *= 0.8;

    entropyBits = Math.max(0, Math.round(entropyBits));

    // Offline GPU cluster (~10^10 guesses/sec for fast unsalted/MD5) vs online rate-limited (~100/hr)
    const combinations = Math.pow(2, Math.min(entropyBits, 100));
    const offlineCrackTime = formatCrackTime(combinations / 1e10);
    const onlineCrackTime = formatCrackTime((combinations / 100) * 3600);

    let score = Math.min(100, Math.round((entropyBits / 90) * 100));
    if (isCommon) score = Math.min(score, 10);

    let label = "Very Weak";
    let tone = "critical";
    if (score >= 85) {
        label = "Very Strong";
        tone = "low";
    } else if (score >= 65) {
        label = "Strong";
        tone = "low";
    } else if (score >= 45) {
        label = "Moderate";
        tone = "medium";
    } else if (score >= 25) {
        label = "Weak";
        tone = "high";
    }

    const checks = [
        { label: "12+ characters", passed: len >= 12 },
        { label: "Uppercase & lowercase", passed: hasUpper && hasLower },
        { label: "Numbers included", passed: hasDigit },
        { label: "Special symbols", passed: hasSymbol },
        { label: "Not a common password", passed: !isCommon },
        { label: "No obvious sequences/repeats", passed: !hasRepeatedRun && !hasSequential }
    ];

    const suggestions = [];
    if (isCommon) suggestions.push("Avoid well-known breached passwords.");
    if (len < 12) suggestions.push("Increase length to at least 12–16 characters (passphrases work well).");
    if (!hasUpper || !hasLower) suggestions.push("Mix uppercase and lowercase letters.");
    if (!hasDigit) suggestions.push("Add unpredictable numbers.");
    if (!hasSymbol) suggestions.push("Include punctuation or special symbols.");
    if (hasRepeatedRun || hasSequential) suggestions.push("Remove keyboard walks or repeated characters.");
    if (suggestions.length === 0) {
        suggestions.push("Strong character diversity and length. Store uniquely in a password manager.");
    }

    return {
        score,
        label,
        tone,
        entropyBits,
        offlineCrackTime,
        onlineCrackTime,
        checks,
        suggestions
    };
}

function generateCryptoPassword(length = 18) {
    const charset = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*_-+=";
    const randomValues = new Uint32Array(length);
    crypto.getRandomValues(randomValues);
    let out = "";
    for (let i = 0; i < length; i += 1) {
        out += charset[randomValues[i] % charset.length];
    }
    return out;
}

export function renderPasswordStrengthView(root) {
    root.innerHTML = `
        <div class="tool-page">
            <div class="glass-card tool-hero-card">
                <div class="tool-hero-head">
                    <div>
                        <div class="badge-pill badge-emerald">${icon("lock", "icon", 14)} Client-Side Only • Zero Network Transmission</div>
                        <h2>Password Strength Checker</h2>
                        <p>Analyze password entropy, character diversity, and estimated brute-force resistance entirely inside your browser. Passwords are never transmitted or stored.</p>
                    </div>
                </div>

                <div class="password-input-row">
                    <div class="password-field-wrap">
                        <input type="password" id="pwdCheckInput" class="input-control" placeholder="Enter a password to evaluate locally..." autocomplete="off" spellcheck="false">
                        <button type="button" id="pwdToggleVisibility" class="icon-btn-inline" title="Show/Hide password" aria-label="Toggle password visibility">
                            ${icon("eye", "icon", 18)}
                        </button>
                    </div>
                    <button type="button" id="pwdGenerateBtn" class="btn btn-secondary">
                        ${icon("refresh", "icon", 16)} Generate Strong Password
                    </button>
                </div>

                <div id="pwdEvaluationOutput" class="pwd-output"></div>
            </div>
        </div>
    `;

    const input = document.getElementById("pwdCheckInput");
    const toggleBtn = document.getElementById("pwdToggleVisibility");
    const generateBtn = document.getElementById("pwdGenerateBtn");
    const output = document.getElementById("pwdEvaluationOutput");

    const update = () => {
        const res = evaluatePasswordLocally(input.value);
        output.innerHTML = `
            <div class="pwd-meter-header">
                <div>
                    <span class="muted-label">Strength Rating</span>
                    <strong class="pwd-rating tone-${res.tone}">${escapeHtml(res.label)}</strong>
                </div>
                <div class="pwd-entropy-pill">${res.entropyBits} bits of entropy</div>
            </div>
            <div class="progress-track">
                <div class="progress-fill tone-bg-${res.tone}" style="width: ${res.score}%"></div>
            </div>

            <div class="pwd-stats-grid">
                <div class="mini-stat">
                    <span>Offline Fast-Hash Estimate</span>
                    <strong>${escapeHtml(res.offlineCrackTime)}</strong>
                </div>
                <div class="mini-stat">
                    <span>Online Throttled Estimate</span>
                    <strong>${escapeHtml(res.onlineCrackTime)}</strong>
                </div>
                <div class="mini-stat">
                    <span>Character Length</span>
                    <strong>${input.value.length} chars</strong>
                </div>
            </div>

            ${
                res.checks.length > 0
                    ? `
                <div class="pwd-checks-grid">
                    ${res.checks
                        .map(
                            chk => `
                        <div class="pwd-check-item ${chk.passed ? "passed" : "failed"}">
                            ${icon(chk.passed ? "checkCircle" : "alertTriangle", "icon", 15)}
                            <span>${escapeHtml(chk.label)}</span>
                        </div>
                    `
                        )
                        .join("")}
                </div>
            `
                    : ""
            }

            <div class="pwd-suggestions">
                <h4>Recommendations</h4>
                <ul>
                    ${res.suggestions.map(s => `<li>${escapeHtml(s)}</li>`).join("")}
                </ul>
            </div>
        `;
    };

    input.addEventListener("input", update);
    toggleBtn.addEventListener("click", () => {
        const isPwd = input.type === "password";
        input.type = isPwd ? "text" : "password";
        toggleBtn.innerHTML = icon(isPwd ? "eyeOff" : "eye", "icon", 18);
    });
    generateBtn.addEventListener("click", () => {
        input.value = generateCryptoPassword(18);
        input.type = "text";
        toggleBtn.innerHTML = icon("eyeOff", "icon", 18);
        update();
    });

    update();
}
