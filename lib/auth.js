const crypto = require("crypto");
const { config, isGoogleOAuthConfigured, isSessionSecretConfigured } = require("./config");
const { getCollections, isDbConfigured } = require("./db");
const { computeQuotaSummary } = require("./quota");
const {
    appendSetCookie,
    isHttpsRequest,
    parseCookies,
    sendError,
    sendJson,
    sendRedirect,
    serializeCookie
} = require("./httpUtils");

const SESSION_COOKIE_NAME = "bugshield_session";
const OAUTH_STATE_COOKIE_NAME = "bugshield_oauth_state";

const ALLOWED_RETURN_VIEWS = new Set([
    "dashboard",
    "repo-scanner",
    "docker-scanner",
    "website-security",
    "dependency-analyzer",
    "secret-finder",
    "password-strength",
    "ai-code-reviewer",
    "link-checker",
    "reports",
    "history",
    "settings"
]);

let oauthFetchImpl = (...args) => fetch(...args);

function setOAuthFetchForTesting(fn) {
    oauthFetchImpl = typeof fn === "function" ? fn : (...args) => fetch(...args);
}

function sanitizeReturnTo(raw) {
    if (typeof raw !== "string") return "dashboard";
    const cleaned = raw.trim().replace(/^\/?#?/, "");
    return ALLOWED_RETURN_VIEWS.has(cleaned) ? cleaned : "dashboard";
}

function signValue(payloadString) {
    const encoded = Buffer.from(payloadString, "utf8").toString("base64url");
    const sig = crypto
        .createHmac("sha256", config.sessionSecret)
        .update(encoded)
        .digest("base64url");
    return `${encoded}.${sig}`;
}

function verifySignedValue(token) {
    if (typeof token !== "string" || !isSessionSecretConfigured()) return null;
    const dotIdx = token.indexOf(".");
    if (dotIdx <= 0) return null;

    const encoded = token.slice(0, dotIdx);
    const providedSig = token.slice(dotIdx + 1);
    if (!encoded || !providedSig) return null;

    const expectedSig = crypto
        .createHmac("sha256", config.sessionSecret)
        .update(encoded)
        .digest("base64url");

    const providedBuf = Buffer.from(providedSig, "utf8");
    const expectedBuf = Buffer.from(expectedSig, "utf8");
    if (providedBuf.length !== expectedBuf.length) return null;
    if (!crypto.timingSafeEqual(providedBuf, expectedBuf)) return null;

    try {
        return Buffer.from(encoded, "base64url").toString("utf8");
    } catch {
        return null;
    }
}

function hashToken(rawToken) {
    return crypto.createHash("sha256").update(String(rawToken)).digest("hex");
}

function safeEqualStrings(a, b) {
    if (typeof a !== "string" || typeof b !== "string") return false;
    const bufA = Buffer.from(a, "utf8");
    const bufB = Buffer.from(b, "utf8");
    if (bufA.length !== bufB.length) return false;
    return crypto.timingSafeEqual(bufA, bufB);
}

function buildAppRedirectUrl({ view = "dashboard", authError = null } = {}) {
    const safeView = sanitizeReturnTo(view);
    const query = authError ? `?authError=${encodeURIComponent(authError)}` : "";
    return `/${query}#${safeView}`;
}

function setCookie(res, req, name, value, maxAgeSeconds) {
    const cookie = serializeCookie(name, value, {
        path: "/",
        maxAge: maxAgeSeconds,
        httpOnly: true,
        sameSite: "Lax",
        secure: isHttpsRequest(req)
    });
    appendSetCookie(res, cookie);
}

function clearCookie(res, req, name) {
    setCookie(res, req, name, "", 0);
}

function formatPublicUser(userDoc) {
    if (!userDoc) return null;
    return {
        id: String(userDoc._id),
        name: userDoc.name || userDoc.email || "Google User",
        givenName: userDoc.givenName || "",
        email: userDoc.email || "",
        picture: userDoc.picture || ""
    };
}

async function resolveAuthenticatedSession(req) {
    if (!isSessionSecretConfigured() || !isDbConfigured()) {
        return null;
    }

    const cookies = parseCookies(req);
    const signedSession = cookies[SESSION_COOKIE_NAME];
    if (!signedSession) return null;

    const rawToken = verifySignedValue(signedSession);
    if (!rawToken) return null;

    const { sessions, users } = await getCollections();
    const now = new Date();
    const tokenHash = hashToken(rawToken);
    const session = await sessions.findOne({ tokenHash });
    if (!session || new Date(session.expiresAt) <= now) {
        if (session) {
            sessions.deleteOne({ tokenHash }).catch(() => {});
        }
        return null;
    }

    const user = await users.findOne({ _id: session.userId });
    if (!user) return null;

    return {
        session,
        user,
        publicUser: formatPublicUser(user),
        quota: computeQuotaSummary(user, now)
    };
}

async function requireAuth(req, res) {
    const auth = await resolveAuthenticatedSession(req);
    if (!auth) {
        sendError(res, 401, "Authentication required. Please sign in with Google to run scans.", {
            code: "AUTH_REQUIRED"
        });
        return null;
    }
    return auth;
}

async function createSessionForUser(req, res, userDoc) {
    const { sessions } = await getCollections();
    const now = new Date();
    const rawToken = crypto.randomBytes(32).toString("base64url");
    const tokenHash = hashToken(rawToken);
    const expiresAt = new Date(now.getTime() + config.sessionTtlMs);

    await sessions.insertOne({
        tokenHash,
        userId: userDoc._id,
        createdAt: now,
        expiresAt
    });

    const signedCookieValue = signValue(rawToken);
    setCookie(res, req, SESSION_COOKIE_NAME, signedCookieValue, Math.floor(config.sessionTtlMs / 1000));
    return { rawToken, expiresAt };
}

async function handleGoogleAuthStart(req, res, searchParams) {
    const returnTo = sanitizeReturnTo(searchParams.get("returnTo") || "");

    if (!isGoogleOAuthConfigured() || !isSessionSecretConfigured() || !isDbConfigured()) {
        const missing = [];
        if (!isGoogleOAuthConfigured()) missing.push("GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET / GOOGLE_CALLBACK_URL");
        if (!isSessionSecretConfigured()) missing.push("SESSION_SECRET (min 16 chars)");
        if (!isDbConfigured()) missing.push("MONGODB_URI");

        if (String(req.headers.accept || "").includes("application/json")) {
            sendError(res, 503, `Google OAuth is not configured: missing ${missing.join(", ")}.`, {
                code: "OAUTH_NOT_CONFIGURED"
            });
            return;
        }
        sendRedirect(res, buildAppRedirectUrl({ view: returnTo, authError: "oauth_not_configured" }));
        return;
    }

    const state = crypto.randomBytes(24).toString("hex");
    const codeVerifier = crypto.randomBytes(32).toString("base64url");
    const codeChallenge = crypto.createHash("sha256").update(codeVerifier).digest("base64url");

    const statePayload = JSON.stringify({
        state,
        codeVerifier,
        returnTo,
        exp: Date.now() + config.oauthStateTtlMs
    });

    setCookie(
        res,
        req,
        OAUTH_STATE_COOKIE_NAME,
        signValue(statePayload),
        Math.floor(config.oauthStateTtlMs / 1000)
    );

    const authUrl = new URL("https://accounts.google.com/o/oauth2/v2/auth");
    authUrl.searchParams.set("client_id", config.googleClientId);
    authUrl.searchParams.set("redirect_uri", config.googleCallbackUrl);
    authUrl.searchParams.set("response_type", "code");
    authUrl.searchParams.set("scope", "openid email profile");
    authUrl.searchParams.set("state", state);
    authUrl.searchParams.set("code_challenge", codeChallenge);
    authUrl.searchParams.set("code_challenge_method", "S256");
    authUrl.searchParams.set("prompt", "select_account");

    sendRedirect(res, authUrl.toString());
}

async function fetchGoogleWithTimeout(url, options) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), config.toolTimeoutMs);
    try {
        return await oauthFetchImpl(url, { ...options, signal: controller.signal });
    } finally {
        clearTimeout(timer);
    }
}

async function handleGoogleAuthCallback(req, res, searchParams) {
    const cookies = parseCookies(req);
    const signedStateCookie = cookies[OAUTH_STATE_COOKIE_NAME];
    clearCookie(res, req, OAUTH_STATE_COOKIE_NAME);

    if (!isGoogleOAuthConfigured() || !isSessionSecretConfigured() || !isDbConfigured()) {
        sendRedirect(res, buildAppRedirectUrl({ authError: "oauth_not_configured" }));
        return;
    }

    let parsedStateData = null;
    const verifiedJson = verifySignedValue(signedStateCookie);
    if (verifiedJson) {
        try {
            parsedStateData = JSON.parse(verifiedJson);
        } catch {
            parsedStateData = null;
        }
    }

    const returnTo = sanitizeReturnTo(parsedStateData?.returnTo || "dashboard");
    const oauthError = searchParams.get("error");
    if (oauthError) {
        sendRedirect(res, buildAppRedirectUrl({ view: returnTo, authError: "oauth_denied" }));
        return;
    }

    const code = searchParams.get("code");
    const state = searchParams.get("state");
    if (
        !parsedStateData ||
        !parsedStateData.state ||
        !parsedStateData.codeVerifier ||
        !Number.isFinite(parsedStateData.exp) ||
        Date.now() > parsedStateData.exp ||
        !code ||
        !safeEqualStrings(String(state || ""), String(parsedStateData.state))
    ) {
        sendRedirect(res, buildAppRedirectUrl({ view: returnTo, authError: "invalid_oauth_state" }));
        return;
    }

    try {
        const tokenBody = new URLSearchParams({
            code,
            client_id: config.googleClientId,
            client_secret: config.googleClientSecret,
            redirect_uri: config.googleCallbackUrl,
            grant_type: "authorization_code",
            code_verifier: parsedStateData.codeVerifier
        });

        const tokenRes = await fetchGoogleWithTimeout("https://oauth2.googleapis.com/token", {
            method: "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            body: tokenBody.toString()
        });
        if (!tokenRes.ok) {
            throw new Error(`Google token exchange failed (${tokenRes.status})`);
        }
        const tokenJson = await tokenRes.json();
        const accessToken = tokenJson?.access_token;
        if (!accessToken) {
            throw new Error("Missing access_token from Google.");
        }

        const userInfoRes = await fetchGoogleWithTimeout("https://openidconnect.googleapis.com/v1/userinfo", {
            method: "GET",
            headers: { Authorization: `Bearer ${accessToken}` }
        });
        if (!userInfoRes.ok) {
            throw new Error(`Google userinfo request failed (${userInfoRes.status})`);
        }

        const profile = await userInfoRes.json();
        if (!profile?.sub || !profile?.email || profile.email_verified !== true) {
            throw new Error("Google account email could not be verified.");
        }

        const { users } = await getCollections();
        const now = new Date();
        const userDoc = await users.findOneAndUpdate(
            { googleId: String(profile.sub) },
            {
                $set: {
                    email: String(profile.email).trim().toLowerCase(),
                    name: String(profile.name || profile.email).trim(),
                    givenName: typeof profile.given_name === "string" ? profile.given_name.trim() : "",
                    picture: typeof profile.picture === "string" ? profile.picture.trim() : "",
                    lastLoginAt: now,
                    updatedAt: now
                },
                $setOnInsert: {
                    googleId: String(profile.sub),
                    scansUsed: 0,
                    activeReservations: [],
                    scanLimit: config.freeScanLimit,
                    createdAt: now
                }
            },
            { upsert: true, returnDocument: "after" }
        );

        await createSessionForUser(req, res, userDoc);
        sendRedirect(res, buildAppRedirectUrl({ view: returnTo }));
    } catch (err) {
        console.error("Google OAuth callback error:", err.message);
        const codeName = err?.statusCode === 503 ? "db_unavailable" : "oauth_failed";
        sendRedirect(res, buildAppRedirectUrl({ view: returnTo, authError: codeName }));
    }
}

async function handleLogout(req, res) {
    try {
        if (isSessionSecretConfigured() && isDbConfigured()) {
            const cookies = parseCookies(req);
            const signedSession = cookies[SESSION_COOKIE_NAME];
            const rawToken = verifySignedValue(signedSession);
            if (rawToken) {
                const { sessions } = await getCollections();
                await sessions.deleteOne({ tokenHash: hashToken(rawToken) });
            }
        }
    } catch (err) {
        console.warn("Logout session cleanup failed:", err.message);
    }

    clearCookie(res, req, SESSION_COOKIE_NAME);
    sendJson(res, 200, { loggedOut: true });
}

async function handleGetAuthMe(req, res) {
    let auth = null;
    try {
        auth = await resolveAuthenticatedSession(req);
    } catch (err) {
        console.warn("Session lookup unavailable:", err.message);
    }

    sendJson(res, 200, {
        authenticated: Boolean(auth),
        user: auth ? auth.publicUser : null,
        quota: auth ? auth.quota : null,
        oauthConfigured: isGoogleOAuthConfigured(),
        sessionSecretConfigured: isSessionSecretConfigured(),
        mongodbConfigured: isDbConfigured()
    });
}

module.exports = {
    SESSION_COOKIE_NAME,
    OAUTH_STATE_COOKIE_NAME,
    sanitizeReturnTo,
    signValue,
    verifySignedValue,
    hashToken,
    formatPublicUser,
    resolveAuthenticatedSession,
    requireAuth,
    createSessionForUser,
    handleGoogleAuthStart,
    handleGoogleAuthCallback,
    handleLogout,
    handleGetAuthMe,
    setOAuthFetchForTesting
};
