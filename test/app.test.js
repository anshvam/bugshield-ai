const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const { PassThrough } = require("node:stream");

const { config } = require("../lib/config");
const {
    setTestDbAdapter,
    resolveDbName,
    sanitizeMongoError,
    checkDbStatus
} = require("../lib/db");
const { setOAuthFetchForTesting } = require("../lib/auth");
const { setScannerOverridesForTesting } = require("../lib/scanners");
const { validateGithubRepoUrl, validateDockerImage, maskSecretValue } = require("../lib/validators");
const { calculateSecurityScore } = require("../lib/scoring");
const { handleRequest } = require("../server");
const { createInMemoryMongoDb } = require("./helpers/inMemoryMongo");

const SAMPLE_TRIVY_OUTPUT = JSON.stringify({
    SchemaVersion: 2,
    Trivy: { Version: "0.74.0" },
    ArtifactName: "https://github.com/example/demo",
    Results: [
        {
            Target: "package-lock.json",
            Packages: [{ ID: "lodash@4.17.20", Name: "lodash", Version: "4.17.20" }],
            Vulnerabilities: [
                {
                    VulnerabilityID: "CVE-2021-23337",
                    PkgName: "lodash",
                    PkgID: "lodash@4.17.20",
                    InstalledVersion: "4.17.20",
                    FixedVersion: "4.17.21",
                    Severity: "HIGH",
                    Title: "Command Injection in lodash"
                }
            ],
            Secrets: [
                {
                    RuleID: "generic-api-key",
                    Category: "Generic",
                    Severity: "HIGH",
                    Title: "Generic API Key",
                    StartLine: 3,
                    EndLine: 3,
                    Match: "sk_live_1234567890abcdef"
                }
            ]
        }
    ]
});

function extractCookieHeader(setCookieHeaders = []) {
    return setCookieHeaders
        .map(raw => raw.split(";")[0])
        .filter(pair => !pair.endsWith("="))
        .join("; ");
}

function dispatchRequest(urlPath, { method = "GET", headers = {}, body = undefined, remoteAddress = "127.0.0.1" } = {}) {
    return new Promise((resolve, reject) => {
        const req = new PassThrough();
        req.url = urlPath;
        req.method = method;
        req.socket = { remoteAddress, encrypted: false };
        req.headers = { host: "127.0.0.1:3000" };
        for (const [k, v] of Object.entries(headers)) {
            if (v !== undefined && v !== null) {
                req.headers[k.toLowerCase()] = String(v);
            }
        }

        const resHeaders = new Map();
        let statusCode = 200;
        const bodyChunks = [];

        const res = {
            setHeader(name, value) {
                resHeaders.set(name.toLowerCase(), value);
            },
            getHeader(name) {
                return resHeaders.get(name.toLowerCase());
            },
            writeHead(code, hdrs = {}) {
                statusCode = code;
                for (const [k, v] of Object.entries(hdrs)) {
                    resHeaders.set(k.toLowerCase(), v);
                }
            },
            end(chunk) {
                if (chunk !== undefined && chunk !== null) {
                    bodyChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
                }
                const rawBuffer = Buffer.concat(bodyChunks);
                const textVal = rawBuffer.toString("utf8");
                const headerApi = {
                    get(name) {
                        const val = resHeaders.get(name.toLowerCase());
                        if (Array.isArray(val)) return val.join(", ");
                        return val === undefined ? null : String(val);
                    },
                    getSetCookie() {
                        const val = resHeaders.get("set-cookie");
                        if (!val) return [];
                        return Array.isArray(val) ? val : [String(val)];
                    }
                };
                resolve({
                    status: statusCode,
                    headers: headerApi,
                    async text() {
                        return textVal;
                    },
                    async json() {
                        return JSON.parse(textVal);
                    }
                });
            }
        };

        Promise.resolve(handleRequest(req, res)).catch(reject);

        if (body !== undefined && body !== null) {
            req.end(typeof body === "string" ? body : Buffer.from(body));
        } else {
            req.end();
        }
    });
}

async function loginWithMockGoogle(profile, { returnTo = "dashboard", forwardedProto = null } = {}) {
    setOAuthFetchForTesting(async url => {
        if (String(url).includes("oauth2.googleapis.com/token")) {
            return new Response(JSON.stringify({ access_token: `mock-access-${profile.sub}` }), {
                status: 200,
                headers: { "Content-Type": "application/json" }
            });
        }
        if (String(url).includes("openidconnect.googleapis.com/v1/userinfo")) {
            return new Response(JSON.stringify(profile), {
                status: 200,
                headers: { "Content-Type": "application/json" }
            });
        }
        throw new Error(`Unexpected OAuth URL: ${url}`);
    });

    const startRes = await dispatchRequest(`/auth/google?returnTo=${encodeURIComponent(returnTo)}`);
    assert.equal(startRes.status, 302);

    const googleAuthLocation = new URL(startRes.headers.get("location"));
    assert.equal(googleAuthLocation.origin, "https://accounts.google.com");
    assert.equal(googleAuthLocation.searchParams.get("code_challenge_method"), "S256");

    const stateParam = googleAuthLocation.searchParams.get("state");
    const stateCookies = startRes.headers.getSetCookie();
    assert.ok(stateCookies.some(c => c.startsWith("bugshield_oauth_state=")));
    assert.ok(stateCookies.every(c => c.includes("HttpOnly") && c.includes("SameSite=Lax")));

    const callbackHeaders = {
        Cookie: extractCookieHeader(stateCookies)
    };
    if (forwardedProto) {
        callbackHeaders["X-Forwarded-Proto"] = forwardedProto;
    }

    const cbRes = await dispatchRequest(
        `/auth/google/callback?code=mock-code-${profile.sub}&state=${encodeURIComponent(stateParam)}`,
        { headers: callbackHeaders }
    );
    assert.equal(cbRes.status, 302);

    const sessionCookies = cbRes.headers.getSetCookie();
    const sessionCookieLine = sessionCookies.find(c => c.startsWith("bugshield_session="));
    assert.ok(sessionCookieLine, "Expected bugshield_session cookie to be set");
    assert.ok(sessionCookieLine.includes("HttpOnly"));
    assert.ok(sessionCookieLine.includes("SameSite=Lax"));
    if (forwardedProto === "https") {
        assert.ok(sessionCookieLine.includes("Secure"));
    }

    return {
        redirectLocation: cbRes.headers.get("location"),
        cookieHeader: extractCookieHeader([sessionCookieLine]),
        rawSetCookie: sessionCookieLine
    };
}

test.describe("BugShield AI Auth, Quota, Storage & Public Dashboard", () => {
    let db;
    let savedConfig;

    test.before(async () => {
        savedConfig = {
            googleClientId: config.googleClientId,
            googleClientSecret: config.googleClientSecret,
            googleCallbackUrl: config.googleCallbackUrl,
            sessionSecret: config.sessionSecret,
            freeScanLimit: config.freeScanLimit
        };

        config.googleClientId = "test-google-client-id";
        config.googleClientSecret = "test-google-client-secret";
        config.googleCallbackUrl = "http://127.0.0.1:3000/auth/google/callback";
        config.sessionSecret = "super-secret-session-signing-key-for-tests-1234";
        config.freeScanLimit = 15;
    });

    test.after(async () => {
        Object.assign(config, savedConfig);
        setTestDbAdapter(null);
        setOAuthFetchForTesting(null);
        setScannerOverridesForTesting(null);
    });

    test.beforeEach(() => {
        db = createInMemoryMongoDb();
        setTestDbAdapter(db);
        setScannerOverridesForTesting({
            execTrivyFn: async () => SAMPLE_TRIVY_OUTPUT,
            websiteProbeFn: async urlObj => ({
                finalUrl: urlObj.toString(),
                response: {
                    statusCode: 200,
                    headers: {
                        "strict-transport-security": "max-age=31536000",
                        "content-security-policy": "default-src 'self'",
                        "x-content-type-options": "nosniff"
                    }
                },
                tls: {
                    available: true,
                    authorized: true,
                    protocol: "TLSv1.3",
                    cipher: "TLS_AES_256_GCM_SHA384",
                    subject: urlObj.hostname,
                    issuer: "Test CA",
                    validTo: "2030-01-01T00:00:00Z",
                    daysRemaining: 1000
                }
            })
        });
    });

    test("1. Personal greetings removed from frontend files and dashboard loads publicly", async () => {
        const publicFiles = [
            "public/index.html",
            "public/script.js",
            "public/js/tools.js",
            "public/js/assistant.js"
        ];
        for (const rel of publicFiles) {
            const content = fs.readFileSync(path.join(__dirname, "..", rel), "utf8");
            assert.doesNotMatch(content, /shivam/i, `${rel} must not contain hardcoded personal name`);
            assert.doesNotMatch(content, /security lead/i, `${rel} must not contain hardcoded role`);
        }

        const scriptJs = fs.readFileSync(path.join(__dirname, "..", "public/script.js"), "utf8");
        assert.match(scriptJs, /SCANNER_VIEWS\s*=\s*new Set/);
        assert.match(scriptJs, /openAuthModal/);

        const htmlRes = await dispatchRequest("/");
        assert.equal(htmlRes.status, 200);
        const html = await htmlRes.text();
        assert.match(html, /BugShield AI/);
        assert.match(html, /Sign in with Google/);

        const traversalRes = await dispatchRequest("/..%2Fpackage.json");
        assert.equal(traversalRes.status, 403);

        const healthRes = await dispatchRequest("/healthz");
        assert.equal(healthRes.status, 200);

        const meRes = await dispatchRequest("/api/auth/me");
        assert.equal(meRes.status, 200);
        const me = await meRes.json();
        assert.equal(me.authenticated, false);
        assert.equal(me.user, null);

        const dashRes = await dispatchRequest("/api/dashboard");
        assert.equal(dashRes.status, 200);
        const dash = await dashRes.json();
        assert.equal(dash.authenticated, false);
        assert.equal(dash.hasData, false);
        assert.deepEqual(dash.recentScans, []);

        const sampleRes = await dispatchRequest("/api/sample-report");
        assert.equal(sampleRes.status, 200);
        const sample = await sampleRes.json();
        assert.equal(sample.scan.sampleArtifact, true);
    });

    test("2. Unauthenticated requests to all scanners, private scans, and AI chat return 401", async () => {
        const protectedRequests = [
            ["POST", "/scan", { repoUrl: "https://github.com/vercel/next.js" }],
            ["POST", "/api/scan/docker", { image: "alpine:3.18" }],
            ["POST", "/api/tools/website", { url: "https://example.com" }],
            ["POST", "/api/tools/dependencies", { files: [{ name: "package.json", content: '{"name":"x"}' }] }],
            ["POST", "/api/tools/secrets", { snippet: "token=abc123456789" }],
            ["GET", "/api/scans"],
            ["DELETE", "/api/scans"],
            ["GET", "/api/scans/some-id"],
            ["DELETE", "/api/scans/some-id"],
            ["POST", "/api/ai/chat", { message: "hello" }]
        ];

        for (const [method, endpoint, body] of protectedRequests) {
            const res = await dispatchRequest(endpoint, {
                method,
                headers: body ? { "Content-Type": "application/json" } : {},
                body: body ? JSON.stringify(body) : undefined
            });
            assert.equal(res.status, 401, `${method} ${endpoint} must require authentication`);
            const data = await res.json();
            assert.equal(data.code, "AUTH_REQUIRED");
        }
    });

    test("3. Google OAuth state validation, open-redirect prevention, HTTPS Secure cookie, and logout", async () => {
        const evilStart = await dispatchRequest("/auth/google?returnTo=https://evil.example");
        assert.equal(evilStart.status, 302);
        const stateCookie = extractCookieHeader(evilStart.headers.getSetCookie());

        const badCb = await dispatchRequest("/auth/google/callback?code=abc&state=wrong-state", {
            headers: { Cookie: stateCookie }
        });
        assert.equal(badCb.status, 302);
        assert.match(badCb.headers.get("location"), /authError=invalid_oauth_state/);

        const login = await loginWithMockGoogle(
            {
                sub: "google-user-101",
                email: "Alice@Example.com",
                email_verified: true,
                name: "Alice Security",
                given_name: "Alice",
                picture: "https://lh3.googleusercontent.com/a/alice"
            },
            { returnTo: "repo-scanner", forwardedProto: "https" }
        );
        assert.equal(login.redirectLocation, "/#repo-scanner");

        const meRes = await dispatchRequest("/api/auth/me", {
            headers: { Cookie: login.cookieHeader }
        });
        const me = await meRes.json();
        assert.equal(me.authenticated, true);
        assert.equal(me.user.email, "alice@example.com");
        assert.equal(me.quota.limit, 15);
        assert.equal(me.quota.remaining, 15);

        const evilLogout = await dispatchRequest("/auth/logout", {
            method: "POST",
            headers: {
                Cookie: login.cookieHeader,
                Origin: "https://evil.example"
            }
        });
        assert.equal(evilLogout.status, 403);

        const logoutRes = await dispatchRequest("/auth/logout", {
            method: "POST",
            headers: { Cookie: login.cookieHeader }
        });
        assert.equal(logoutRes.status, 200);

        const postLogoutMe = await dispatchRequest("/api/auth/me", {
            headers: { Cookie: login.cookieHeader }
        });
        assert.equal((await postLogoutMe.json()).authenticated, false);

        // Unverified email (email_verified !== true) must be rejected
        for (const badEmailVerified of [false, undefined, "true"]) {
            setOAuthFetchForTesting(async url => {
                if (String(url).includes("oauth2.googleapis.com/token")) {
                    return new Response(JSON.stringify({ access_token: "mock-access-unverified" }), {
                        status: 200,
                        headers: { "Content-Type": "application/json" }
                    });
                }
                if (String(url).includes("openidconnect.googleapis.com/v1/userinfo")) {
                    return new Response(
                        JSON.stringify({
                            sub: "google-unverified",
                            email: "unverified@example.com",
                            email_verified: badEmailVerified,
                            name: "Unverified"
                        }),
                        { status: 200, headers: { "Content-Type": "application/json" } }
                    );
                }
                throw new Error(`Unexpected OAuth URL: ${url}`);
            });

            const sRes = await dispatchRequest("/auth/google");
            const sLoc = new URL(sRes.headers.get("location"));
            const sState = sLoc.searchParams.get("state");
            const sCookie = extractCookieHeader(sRes.headers.getSetCookie());

            const badEmailCb = await dispatchRequest(
                `/auth/google/callback?code=mock-code&state=${encodeURIComponent(sState)}`,
                { headers: { Cookie: sCookie } }
            );
            assert.equal(badEmailCb.status, 302);
            assert.match(badEmailCb.headers.get("location"), /authError=oauth_failed/);
            assert.equal(badEmailCb.headers.getSetCookie().some(c => c.startsWith("bugshield_session=")), false);
        }

        // Expired session in MongoDB must be rejected
        const activeLogin = await loginWithMockGoogle({
            sub: "google-expiry-user",
            email: "expiry@example.com",
            email_verified: true,
            name: "Expiry Tester"
        });
        await db.collection("sessions").updateOne({}, { $set: { expiresAt: new Date(Date.now() - 1000) } });
        const expiredMe = await dispatchRequest("/api/auth/me", { headers: { Cookie: activeLogin.cookieHeader } });
        assert.equal((await expiredMe.json()).authenticated, false);
        const expiredScanAttempt = await dispatchRequest("/api/scans", { headers: { Cookie: activeLogin.cookieHeader } });
        assert.equal(expiredScanAttempt.status, 401);
    });

    test("4. Private MongoDB scan isolation across Google accounts & public dashboard isolation", async () => {
        const alice = await loginWithMockGoogle({
            sub: "google-alice",
            email: "alice@example.com",
            email_verified: true,
            name: "Alice",
            given_name: "Alice"
        });
        const bob = await loginWithMockGoogle({
            sub: "google-bob",
            email: "bob@example.com",
            email_verified: true,
            name: "Bob",
            given_name: "Bob"
        });

        const scanRes = await dispatchRequest("/scan", {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Cookie: alice.cookieHeader
            },
            body: JSON.stringify({ repoUrl: "https://github.com/example/demo" })
        });
        assert.equal(scanRes.status, 200);
        const aliceScanId = scanRes.headers.get("X-BugShield-Scan-Id");
        assert.ok(aliceScanId);
        assert.equal(scanRes.headers.get("X-BugShield-Quota-Used"), "1");
        assert.equal(scanRes.headers.get("X-BugShield-Quota-Remaining"), "14");
        const rawTrivyBody = await scanRes.json();
        assert.equal(rawTrivyBody.ArtifactName, "https://github.com/example/demo");

        // Public dashboard still shows NO private data
        const publicDash = await (await dispatchRequest("/api/dashboard")).json();
        assert.equal(publicDash.hasData, false);
        assert.equal(publicDash.totalScans, 0);

        // Alice sees 1 scan
        const aliceScans = await (await dispatchRequest("/api/scans", { headers: { Cookie: alice.cookieHeader } })).json();
        assert.equal(aliceScans.scans.length, 1);
        assert.equal(aliceScans.scans[0].id, aliceScanId);

        // Bob sees 0 scans and cannot read or delete Alice's scan
        const bobScans = await (await dispatchRequest("/api/scans", { headers: { Cookie: bob.cookieHeader } })).json();
        assert.equal(bobScans.scans.length, 0);

        const bobReadAlice = await dispatchRequest(`/api/scans/${aliceScanId}`, {
            headers: { Cookie: bob.cookieHeader }
        });
        assert.equal(bobReadAlice.status, 404);

        const bobDeleteAlice = await dispatchRequest(`/api/scans/${aliceScanId}`, {
            method: "DELETE",
            headers: { Cookie: bob.cookieHeader }
        });
        assert.equal(bobDeleteAlice.status, 404);

        // Bob cannot leak Alice's scan into AI Assistant context or getScanById using Bob's real userId
        const bobMe = await (await dispatchRequest("/api/auth/me", { headers: { Cookie: bob.cookieHeader } })).json();
        const { getScanById } = require("../lib/storage");
        assert.equal(await getScanById(aliceScanId, bobMe.user.id), null);

        // Verify MongoDB indexes created cleanly via WeakSet ensureIndexes (and cached per db instance)
        const usersIndexes = db.collection("users").indexes;
        const sessionsIndexes = db.collection("sessions").indexes;
        const scansIndexes = db.collection("scans").indexes;
        assert.equal(usersIndexes.length, 2);
        assert.equal(sessionsIndexes.length, 2);
        assert.equal(scansIndexes.length, 2);
        assert.ok(usersIndexes.some(i => i.keys.googleId === 1 && i.options.unique === true));
        assert.ok(sessionsIndexes.some(i => i.keys.tokenHash === 1 && i.options.unique === true));
        assert.ok(sessionsIndexes.some(i => i.keys.expiresAt === 1 && i.options.expireAfterSeconds === 0));
        assert.ok(scansIndexes.some(i => i.keys.id === 1 && i.keys.userId === 1 && i.options.unique === true));
        assert.ok(scansIndexes.some(i => i.keys.userId === 1 && i.keys.createdAt === -1));
    });

    test("5. 15 free successful scans shared across all scanners; failures and deletions do not reset quota", async () => {
        const user = await loginWithMockGoogle({
            sub: "google-quota-user",
            email: "quota@example.com",
            email_verified: true,
            name: "Quota Tester",
            given_name: "Quota"
        });

        const badRepoRes = await dispatchRequest("/scan", {
            method: "POST",
            headers: { "Content-Type": "application/json", Cookie: user.cookieHeader },
            body: JSON.stringify({ repoUrl: "https://gitlab.com/not/github" })
        });
        assert.equal(badRepoRes.status, 400);

        setScannerOverridesForTesting({
            execTrivyFn: async () => {
                const { ScannerError } = require("../lib/scanners");
                throw new ScannerError(500, "Simulated Trivy failure");
            }
        });
        const failedTrivyRes = await dispatchRequest("/api/scan/docker", {
            method: "POST",
            headers: { "Content-Type": "application/json", Cookie: user.cookieHeader },
            body: JSON.stringify({ image: "alpine:3.18" })
        });
        assert.equal(failedTrivyRes.status, 500);

        let me = await (await dispatchRequest("/api/auth/me", { headers: { Cookie: user.cookieHeader } })).json();
        assert.equal(me.quota.used, 0);
        assert.equal(me.quota.remaining, 15);
        assert.equal(me.quota.activeReserved, 0);

        setScannerOverridesForTesting({
            execTrivyFn: async () => SAMPLE_TRIVY_OUTPUT,
            websiteProbeFn: async urlObj => ({
                finalUrl: urlObj.toString(),
                response: { statusCode: 200, headers: {} },
                tls: { available: true, authorized: true }
            })
        });

        for (let round = 0; round < 3; round += 1) {
            const r1 = await dispatchRequest("/scan", {
                method: "POST",
                headers: { "Content-Type": "application/json", Cookie: user.cookieHeader },
                body: JSON.stringify({ repoUrl: `https://github.com/example/repo-${round}` })
            });
            assert.equal(r1.status, 200);

            const r2 = await dispatchRequest("/api/scan/docker", {
                method: "POST",
                headers: { "Content-Type": "application/json", Cookie: user.cookieHeader },
                body: JSON.stringify({ image: `alpine:3.${18 + round}` })
            });
            assert.equal(r2.status, 200);

            const r3 = await dispatchRequest("/api/tools/website", {
                method: "POST",
                headers: { "Content-Type": "application/json", Cookie: user.cookieHeader },
                body: JSON.stringify({ url: `https://example-${round}.com` })
            });
            assert.equal(r3.status, 200);

            const r4 = await dispatchRequest("/api/tools/dependencies", {
                method: "POST",
                headers: { "Content-Type": "application/json", Cookie: user.cookieHeader },
                body: JSON.stringify({ files: [{ name: "package.json", content: '{"name":"demo"}' }] })
            });
            assert.equal(r4.status, 200);

            const r5 = await dispatchRequest("/api/tools/secrets", {
                method: "POST",
                headers: { "Content-Type": "application/json", Cookie: user.cookieHeader },
                body: JSON.stringify({ snippet: `API_KEY=secret_value_${round}_abcdef` })
            });
            assert.equal(r5.status, 200);
        }

        me = await (await dispatchRequest("/api/auth/me", { headers: { Cookie: user.cookieHeader } })).json();
        assert.equal(me.quota.used, 15);
        assert.equal(me.quota.remaining, 0);

        // Deleting individual or all scan history MUST NOT restore quota
        const listBeforeDelete = await (await dispatchRequest("/api/scans", { headers: { Cookie: user.cookieHeader } })).json();
        assert.equal(listBeforeDelete.scans.length, 15);

        const singleDelRes = await dispatchRequest(`/api/scans/${listBeforeDelete.scans[0].id}`, {
            method: "DELETE",
            headers: { Cookie: user.cookieHeader }
        });
        assert.equal(singleDelRes.status, 200);

        const clearRes = await dispatchRequest("/api/scans", {
            method: "DELETE",
            headers: { Cookie: user.cookieHeader }
        });
        assert.equal(clearRes.status, 200);

        // Separate Google account still has its own full 15-scan quota
        const otherAccount = await loginWithMockGoogle({
            sub: "google-separate-user",
            email: "separate@example.com",
            email_verified: true,
            name: "Separate Tester",
            given_name: "Separate"
        });
        const otherScanRes = await dispatchRequest("/api/tools/website", {
            method: "POST",
            remoteAddress: "198.51.100.55",
            headers: { "Content-Type": "application/json", Cookie: otherAccount.cookieHeader },
            body: JSON.stringify({ url: "https://example.org" })
        });
        assert.equal(otherScanRes.status, 200);

        const relogin = await loginWithMockGoogle({
            sub: "google-quota-user",
            email: "quota@example.com",
            email_verified: true,
            name: "Quota Tester",
            given_name: "Quota"
        });

        for (const [endpoint, body] of [
            ["/scan", { repoUrl: "https://github.com/example/over-limit" }],
            ["/api/scan/docker", { image: "nginx:latest" }],
            ["/api/tools/website", { url: "https://example.com" }],
            ["/api/tools/dependencies", { files: [{ name: "package.json", content: '{"name":"x"}' }] }],
            ["/api/tools/secrets", { snippet: "SECRET=1234567890" }]
        ]) {
            const blocked = await dispatchRequest(endpoint, {
                method: "POST",
                headers: { "Content-Type": "application/json", Cookie: relogin.cookieHeader },
                body: JSON.stringify(body)
            });
            assert.equal(blocked.status, 403, `${endpoint} must reject 16th scan`);
            const errData = await blocked.json();
            assert.equal(errData.code, "QUOTA_EXCEEDED");
        }
    });

    test("6. Concurrent scan requests cannot bypass the 15-scan quota ceiling", async () => {
        const raceUser = await loginWithMockGoogle({
            sub: "google-race-user",
            email: "race@example.com",
            email_verified: true,
            name: "Race Tester",
            given_name: "Race"
        });

        const usersCol = db.collection("users");
        await usersCol.updateOne({ googleId: "google-race-user" }, { $set: { scansUsed: 14 } });

        setScannerOverridesForTesting({
            execTrivyFn: async () => {
                await new Promise(resolve => setTimeout(resolve, 60));
                return SAMPLE_TRIVY_OUTPUT;
            }
        });

        const prevConc = config.maxConcurrentScans;
        config.maxConcurrentScans = 5;
        try {
            const responses = await Promise.all([
                dispatchRequest("/api/scan/docker", {
                    method: "POST",
                    remoteAddress: "198.51.100.6",
                    headers: { "Content-Type": "application/json", Cookie: raceUser.cookieHeader },
                    body: JSON.stringify({ image: "alpine:3.18" })
                }),
                dispatchRequest("/api/scan/docker", {
                    method: "POST",
                    remoteAddress: "198.51.100.6",
                    headers: { "Content-Type": "application/json", Cookie: raceUser.cookieHeader },
                    body: JSON.stringify({ image: "alpine:3.19" })
                }),
                dispatchRequest("/api/scan/docker", {
                    method: "POST",
                    remoteAddress: "198.51.100.6",
                    headers: { "Content-Type": "application/json", Cookie: raceUser.cookieHeader },
                    body: JSON.stringify({ image: "alpine:3.20" })
                })
            ]);

            const statuses = responses.map(r => r.status);
            assert.equal(statuses.filter(s => s === 200).length, 1, `Expected 1 success, got statuses=${JSON.stringify(statuses)}`);
            assert.equal(
                statuses.filter(s => s === 409 || s === 403).length,
                2,
                `Expected 2 quota rejections (409/403), got statuses=${JSON.stringify(statuses)}`
            );

            const me = await (await dispatchRequest("/api/auth/me", { headers: { Cookie: raceUser.cookieHeader } })).json();
            assert.equal(me.quota.used, 15);
            assert.equal(me.quota.remaining, 0);
        } finally {
            config.maxConcurrentScans = prevConc;
        }
    });

    test("7. Core validators & scoring remain intact", () => {
        assert.equal(validateGithubRepoUrl("https://github.com/juice-shop/juice-shop").valid, true);
        assert.equal(validateGithubRepoUrl("https://evil.com/owner/repo").valid, false);
        assert.equal(validateDockerImage("nginx:1.25-alpine").valid, true);
        assert.equal(validateDockerImage("--help").valid, false);
        assert.equal(maskSecretValue("sk_live_1234567890abcdef").includes("1234567890"), false);
        const score = calculateSecurityScore({ critical: 1, high: 2, medium: 0, low: 0, secretsCount: 0 });
        assert.ok(score.score >= 0 && score.score <= 100);
    });

    test("8. /api/status reports safe MongoDB health status, DB name resolution, and credential redaction", async () => {
        // /api/status and /healthz report safe { configured, connected } without leaking URI/error details
        const statusRes = await dispatchRequest("/api/status");
        assert.equal(statusRes.status, 200);
        const statusBody = await statusRes.json();
        assert.deepEqual(statusBody.database, { configured: true, connected: true });
        assert.equal("error" in statusBody.database, false);
        assert.equal("uri" in statusBody.database, false);

        const healthRes = await dispatchRequest("/healthz");
        assert.equal(healthRes.status, 200);
        assert.deepEqual((await healthRes.json()).database, { configured: true, connected: true });

        // Failed ping reports connected: false safely without crashing or leaking internal details
        const failingAdapter = {
            collection: () => ({ createIndex: async () => "ok" }),
            command: async () => {
                throw new Error("ping failed against mongodb+srv://admin:supersecret@cluster0.example.mongodb.net/prod");
            }
        };
        setTestDbAdapter(failingAdapter);
        const downStatusRes = await dispatchRequest("/api/status");
        assert.equal(downStatusRes.status, 200);
        const downBody = await downStatusRes.json();
        assert.deepEqual(downBody.database, { configured: true, connected: false });

        // Unconfigured MongoDB reports { configured: false, connected: false }
        const prevUri = config.mongodbUri;
        const prevDbName = config.mongodbDbName;
        setTestDbAdapter(null);
        config.mongodbUri = "";
        assert.deepEqual(await checkDbStatus(), { configured: false, connected: false });

        // MONGODB_URI and MONGODB_DB_NAME resolution (including multi-host replica set URIs)
        try {
            config.mongodbDbName = null;
            assert.equal(resolveDbName("mongodb+srv://u:p@cluster.mongodb.net/custom_prod?retryWrites=true"), "custom_prod");
            assert.equal(resolveDbName("mongodb+srv://u:p@cluster.mongodb.net/?retryWrites=true"), "bugshield_ai");
            assert.equal(resolveDbName("mongodb://u:p@h1:27017,h2:27017/replica_db?replicaSet=rs0"), "replica_db");

            config.mongodbDbName = "override_db";
            assert.equal(resolveDbName("mongodb+srv://u:p@cluster.mongodb.net/custom_prod"), "override_db");
        } finally {
            config.mongodbUri = prevUri;
            config.mongodbDbName = prevDbName;
            setTestDbAdapter(db);
        }

        // Credential sanitization strips connection strings and user:password pairs
        const sanitized = sanitizeMongoError(
            new Error("connect failed to mongodb+srv://alice:MyS3cr3tPass@cluster0.mongodb.net/appdb and user2:pass2@host2:27017")
        );
        assert.doesNotMatch(sanitized, /MyS3cr3tPass|alice|user2|pass2|cluster0\.mongodb\.net/);
        assert.match(sanitized, /mongodb:\/\/\[redacted\]/);
    });
});
