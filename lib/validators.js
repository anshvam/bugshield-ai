const dns = require("dns").promises;
const net = require("net");
const path = require("path");

const ALLOWED_DEPENDENCY_FILES = new Set([
    "package.json",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "requirements.txt",
    "Pipfile.lock",
    "poetry.lock",
    "Gemfile.lock",
    "go.mod",
    "go.sum",
    "Cargo.lock",
    "composer.lock",
    "pom.xml"
]);

function validateGithubRepoUrl(rawUrl) {
    if (typeof rawUrl !== "string") {
        return { valid: false, error: "Please enter a valid GitHub repository URL." };
    }

    const trimmed = rawUrl.trim();
    if (!trimmed || trimmed.length > 300 || !trimmed.startsWith("https://github.com/")) {
        return { valid: false, error: "Please enter a valid GitHub repository URL." };
    }

    let parsed;
    try {
        parsed = new URL(trimmed);
    } catch {
        return { valid: false, error: "Please enter a valid GitHub repository URL." };
    }

    if (
        parsed.protocol !== "https:" ||
        parsed.hostname.toLowerCase() !== "github.com" ||
        parsed.username ||
        parsed.password ||
        parsed.search ||
        parsed.hash
    ) {
        return { valid: false, error: "Please enter a valid GitHub repository URL." };
    }

    const segments = parsed.pathname.split("/").filter(Boolean);
    if (segments.length < 2) {
        return { valid: false, error: "Please enter a valid GitHub repository URL (https://github.com/owner/repo)." };
    }

    const owner = segments[0];
    const repoRaw = segments[1].replace(/\.git$/i, "");
    const safeSegment = /^(?!-)[A-Za-z0-9_.-]+$/;

    if (!safeSegment.test(owner) || !safeSegment.test(repoRaw) || owner === "." || owner === ".." || repoRaw === "." || repoRaw === "..") {
        return { valid: false, error: "Please enter a valid GitHub repository URL." };
    }

    const normalizedUrl = `https://github.com/${owner}/${repoRaw}`;
    return {
        valid: true,
        normalizedUrl,
        repoName: `${owner}/${repoRaw}`
    };
}

function validateDockerImage(rawImage) {
    if (typeof rawImage !== "string") {
        return { valid: false, error: "Please enter a valid Docker image reference (e.g., alpine:3.18)." };
    }

    const trimmed = rawImage.trim();
    if (!trimmed || trimmed.length > 200) {
        return { valid: false, error: "Docker image name must be between 1 and 200 characters." };
    }

    // Disallow leading dashes (CLI option injection), whitespace, and shell metacharacters.
    const imagePattern =
        /^(?!-)[a-zA-Z0-9][a-zA-Z0-9._-]*(?::[0-9]{1,5})?(?:\/[a-zA-Z0-9._-]+)*(?::[a-zA-Z0-9_.-]+)?(?:@sha256:[a-fA-F0-9]{64})?$/;

    if (!imagePattern.test(trimmed) || trimmed.includes("..")) {
        return {
            valid: false,
            error: "Invalid Docker image format. Example: nginx:1.25-alpine or ghcr.io/owner/app:latest"
        };
    }

    return { valid: true, normalizedImage: trimmed };
}

function ipv4ToInt(ip) {
    return ip.split(".").reduce((acc, part) => ((acc << 8) + Number.parseInt(part, 10)) >>> 0, 0);
}

function isPrivateOrReservedIp(ip) {
    const family = net.isIP(ip);
    if (family === 4) {
        const n = ipv4ToInt(ip);
        const ranges = [
            [0x00000000, 0x00ffffff], // 0.0.0.0/8
            [0x0a000000, 0x0affffff], // 10.0.0.0/8
            [0x64400000, 0x647fffff], // 100.64.0.0/10 (CGNAT)
            [0x7f000000, 0x7fffffff], // 127.0.0.0/8 (loopback)
            [0xa9fe0000, 0xa9feffff], // 169.254.0.0/16 (link-local / cloud metadata)
            [0xac100000, 0xac1fffff], // 172.16.0.0/12
            [0xc0a80000, 0xc0a8ffff], // 192.168.0.0/16
            [0xe0000000, 0xffffffff]  // multicast / reserved
        ];
        return ranges.some(([start, end]) => n >= start && n <= end);
    }

    if (family === 6) {
        const lower = ip.toLowerCase();
        if (lower === "::" || lower === "::1") return true;
        if (lower.startsWith("fc") || lower.startsWith("fd")) return true; // unique local
        if (lower.startsWith("fe80")) return true; // link-local
        if (lower.startsWith("::ffff:")) {
            const mappedV4 = lower.slice(7);
            if (net.isIP(mappedV4) === 4) {
                return isPrivateOrReservedIp(mappedV4);
            }
        }
        return false;
    }

    return true;
}

async function validatePublicHttpUrl(rawUrl, { checkDns = true } = {}) {
    if (typeof rawUrl !== "string") {
        return { valid: false, error: "Please enter a valid HTTP or HTTPS URL." };
    }

    let candidate = rawUrl.trim();
    if (!candidate || candidate.length > 500) {
        return { valid: false, error: "Please enter a valid URL (max 500 characters)." };
    }

    if (!/^https?:\/\//i.test(candidate)) {
        candidate = `https://${candidate}`;
    }

    let parsed;
    try {
        parsed = new URL(candidate);
    } catch {
        return { valid: false, error: "Invalid URL format." };
    }

    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        return { valid: false, error: "Only HTTP and HTTPS protocols are supported." };
    }

    if (parsed.username || parsed.password) {
        return { valid: false, error: "URLs containing embedded credentials are rejected for security." };
    }

    const hostname = parsed.hostname.toLowerCase();
    if (!hostname || hostname === "localhost" || hostname.endsWith(".local") || hostname.endsWith(".internal")) {
        return { valid: false, error: "Local and internal network addresses cannot be scanned." };
    }

    if (net.isIP(hostname) && isPrivateOrReservedIp(hostname)) {
        return { valid: false, error: "Private or reserved IP addresses cannot be scanned." };
    }

    if (checkDns && !net.isIP(hostname)) {
        try {
            const addresses = await dns.lookup(hostname, { all: true });
            if (!addresses || addresses.length === 0) {
                return { valid: false, error: `Could not resolve hostname: ${hostname}` };
            }
            for (const entry of addresses) {
                if (isPrivateOrReservedIp(entry.address)) {
                    return { valid: false, error: "Target resolves to a private or reserved IP address and is blocked." };
                }
            }
        } catch {
            return { valid: false, error: `Could not resolve hostname: ${hostname}` };
        }
    }

    return { valid: true, url: parsed };
}

function maskSecretValue(value) {
    if (value == null) return "****";
    const str = String(value);
    if (!str) return "****";
    // Preserve Trivy's existing asterisk masking while ensuring unmasked tokens get masked
    if (/\*{4,}/.test(str) && str.length > 12) {
        return str.length > 140 ? `${str.slice(0, 120)}... [masked]` : str;
    }
    if (str.length <= 8) {
        return "********";
    }
    return `${str.slice(0, 4)}${"*".repeat(Math.min(16, str.length - 6))}${str.slice(-2)}`;
}

function sanitizeDependencyFilename(rawName) {
    if (typeof rawName !== "string") return null;
    const base = path.basename(rawName.trim());
    return ALLOWED_DEPENDENCY_FILES.has(base) ? base : null;
}

function sanitizeSecretFilename(rawName) {
    if (typeof rawName !== "string") return "snippet.txt";
    const base = path.basename(rawName.trim()).replace(/[^a-zA-Z0-9._-]/g, "_");
    if (!base || base === "." || base === "..") return "snippet.txt";
    return base.slice(0, 80);
}

module.exports = {
    ALLOWED_DEPENDENCY_FILES,
    validateGithubRepoUrl,
    validateDockerImage,
    validatePublicHttpUrl,
    isPrivateOrReservedIp,
    maskSecretValue,
    sanitizeDependencyFilename,
    sanitizeSecretFilename
};
