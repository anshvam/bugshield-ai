const fs = require("fs");
const path = require("path");

const MIME_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".mjs": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".ico": "image/x-icon"
};

const SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Content-Security-Policy":
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https://*.googleusercontent.com; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
};

function sendJson(res, statusCode, payload, extraHeaders = {}) {
    const body = typeof payload === "string" ? payload : JSON.stringify(payload);
    res.writeHead(statusCode, {
        ...SECURITY_HEADERS,
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        ...extraHeaders
    });
    res.end(body);
}

function sendError(res, statusCode, message, extra = {}) {
    sendJson(res, statusCode, { error: message, ...extra });
}

function sendRedirect(res, location, extraHeaders = {}) {
    res.writeHead(302, {
        ...SECURITY_HEADERS,
        "Cache-Control": "no-store",
        Location: location,
        ...extraHeaders
    });
    res.end();
}

class HttpRequestError extends Error {
    constructor(statusCode, message) {
        super(message);
        this.statusCode = statusCode;
    }
}

function readJsonBody(req, maxBytes) {
    return new Promise((resolve, reject) => {
        const contentLength = Number.parseInt(req.headers["content-length"] || "", 10);
        if (Number.isFinite(contentLength) && contentLength > maxBytes) {
            req.resume();
            reject(new HttpRequestError(413, `Request payload exceeds ${Math.round(maxBytes / 1024)} KB limit.`));
            return;
        }

        const chunks = [];
        let totalBytes = 0;
        let settled = false;

        req.on("data", chunk => {
            if (settled) return;
            totalBytes += chunk.length;
            if (totalBytes > maxBytes) {
                settled = true;
                req.destroy();
                reject(new HttpRequestError(413, `Request payload exceeds ${Math.round(maxBytes / 1024)} KB limit.`));
                return;
            }
            chunks.push(chunk);
        });

        req.on("end", () => {
            if (settled) return;
            settled = true;
            const raw = Buffer.concat(chunks).toString("utf8").trim();
            if (!raw) {
                resolve({});
                return;
            }
            try {
                const parsed = JSON.parse(raw);
                if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
                    reject(new HttpRequestError(400, "JSON request body must be an object."));
                    return;
                }
                resolve(parsed);
            } catch {
                reject(new HttpRequestError(400, "Invalid JSON payload."));
            }
        });

        req.on("error", err => {
            if (settled) return;
            settled = true;
            reject(new HttpRequestError(400, err.message || "Failed to read request body."));
        });
    });
}

function getClientIp(req) {
    const forwarded = req.headers["x-forwarded-for"];
    if (typeof forwarded === "string" && forwarded.trim()) {
        return forwarded.split(",")[0].trim();
    }
    return req.socket?.remoteAddress || "unknown";
}

function isHttpsRequest(req) {
    if (req.socket?.encrypted) return true;
    const proto = String(req.headers["x-forwarded-proto"] || "")
        .split(",")[0]
        .trim()
        .toLowerCase();
    return proto === "https";
}

function parseCookies(req) {
    const cookies = Object.create(null);
    const header = req.headers?.cookie;
    if (!header || typeof header !== "string") return cookies;

    for (const part of header.split(";")) {
        const idx = part.indexOf("=");
        if (idx <= 0) continue;
        const name = part.slice(0, idx).trim();
        const rawVal = part.slice(idx + 1).trim();
        if (!name) continue;
        try {
            cookies[name] = decodeURIComponent(rawVal);
        } catch {
            cookies[name] = rawVal;
        }
    }
    return cookies;
}

function serializeCookie(name, value, options = {}) {
    const segments = [`${name}=${encodeURIComponent(value)}`];
    segments.push(`Path=${options.path || "/"}`);
    if (Number.isFinite(options.maxAge)) {
        segments.push(`Max-Age=${Math.max(0, Math.floor(options.maxAge))}`);
    }
    if (options.expires instanceof Date) {
        segments.push(`Expires=${options.expires.toUTCString()}`);
    }
    if (options.httpOnly !== false) {
        segments.push("HttpOnly");
    }
    if (options.sameSite) {
        segments.push(`SameSite=${options.sameSite}`);
    }
    if (options.secure) {
        segments.push("Secure");
    }
    return segments.join("; ");
}

function appendSetCookie(res, cookieStr) {
    const existing = res.getHeader("Set-Cookie");
    if (!existing) {
        res.setHeader("Set-Cookie", [cookieStr]);
    } else if (Array.isArray(existing)) {
        res.setHeader("Set-Cookie", [...existing, cookieStr]);
    } else {
        res.setHeader("Set-Cookie", [String(existing), cookieStr]);
    }
}

function isTrustedSameOrigin(req) {
    const origin = req.headers.origin;
    if (!origin) return true; // Non-browser / curl / same-origin without Origin header
    if (origin === "null") return false;
    try {
        const originUrl = new URL(origin);
        const forwardedHost = String(req.headers["x-forwarded-host"] || "")
            .split(",")[0]
            .trim();
        const hostHeader = forwardedHost || req.headers.host;
        if (!hostHeader) return false;
        return originUrl.host.toLowerCase() === hostHeader.toLowerCase();
    } catch {
        return false;
    }
}

function createRateLimiter({ windowMs, maxRequests }) {
    const hits = new Map();

    const cleanupTimer = setInterval(() => {
        const now = Date.now();
        for (const [key, entry] of hits.entries()) {
            if (entry.resetAt <= now) {
                hits.delete(key);
            }
        }
    }, Math.max(30_000, windowMs));
    cleanupTimer.unref();

    return function checkRateLimit(req) {
        const key = getClientIp(req);
        const now = Date.now();
        let entry = hits.get(key);

        if (!entry || entry.resetAt <= now) {
            entry = { count: 0, resetAt: now + windowMs };
            hits.set(key, entry);
        }

        entry.count += 1;
        if (entry.count > maxRequests) {
            const retryAfterSec = Math.max(1, Math.ceil((entry.resetAt - now) / 1000));
            return { allowed: false, retryAfterSec };
        }
        return { allowed: true, remaining: maxRequests - entry.count };
    };
}

function serveStaticFile(res, publicDir, pathname) {
    let decodedPath;
    try {
        decodedPath = decodeURIComponent(pathname);
    } catch {
        res.writeHead(400, SECURITY_HEADERS);
        res.end("Bad Request");
        return;
    }

    const relativePath = decodedPath === "/" ? "index.html" : decodedPath.replace(/^\/+/, "");
    const resolvedPublic = path.resolve(publicDir);
    const resolvedFile = path.resolve(resolvedPublic, relativePath);

    if (
        resolvedFile !== resolvedPublic &&
        !resolvedFile.startsWith(resolvedPublic + path.sep)
    ) {
        res.writeHead(403, SECURITY_HEADERS);
        res.end("Forbidden");
        return;
    }

    fs.readFile(resolvedFile, (err, data) => {
        if (err) {
            if (err.code === "ENOENT" || err.code === "EISDIR") {
                res.writeHead(404, SECURITY_HEADERS);
                res.end("Not Found");
                return;
            }
            res.writeHead(500, SECURITY_HEADERS);
            res.end("Error loading asset");
            return;
        }

        const ext = path.extname(resolvedFile).toLowerCase();
        const contentType = MIME_TYPES[ext] || "application/octet-stream";
        res.writeHead(200, {
            ...SECURITY_HEADERS,
            "Content-Type": contentType
        });
        res.end(data);
    });
}

module.exports = {
    SECURITY_HEADERS,
    HttpRequestError,
    sendJson,
    sendError,
    sendRedirect,
    readJsonBody,
    getClientIp,
    isHttpsRequest,
    parseCookies,
    serializeCookie,
    appendSetCookie,
    isTrustedSameOrigin,
    createRateLimiter,
    serveStaticFile
};
