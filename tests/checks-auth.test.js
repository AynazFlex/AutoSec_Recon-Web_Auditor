import test from "node:test";
import assert from "node:assert/strict";
import {
    createCheckRegistry,
    runChecks,
} from "../lib/checks/index.js";
import {
    JWT_CHECK,
    SESSION_CHECK,
    LOGIN_SURFACE_CHECK,
    createDefaultCredsCheck,
    decodeJwt,
    extractJwtTokens,
    jwtIssues,
    normalizeCredentialList,
} from "../lib/checks/auth.js";

const BASE = "https://checks.test";

function b64url(value) {
    return Buffer.from(JSON.stringify(value)).toString("base64url");
}

function makeJwt(header, payload, signature = "c2ln") {
    const base = `${b64url(header)}.${b64url(payload)}`;
    return signature === null ? base : `${base}.${signature}`;
}

function fakeClient(handler) {
    const requests = [];
    return {
        requests,
        async request(url, options = {}) {
            requests.push({ url, options });
            return handler(url, options);
        },
    };
}

async function runOne(check, options = {}) {
    const client = fakeClient(
        options.handler ||
            (() => {
                throw new Error("GET не должен вызываться");
            })
    );
    const writeClient = options.writeHandler
        ? fakeClient(options.writeHandler)
        : null;
    const result = await runChecks({
        registry: createCheckRegistry([check]),
        httpClient: client,
        writeClient,
        baseUrl: BASE,
        inventory: options.inventory ?? null,
        fuzzResults: options.fuzzResults ?? [],
        profiles: options.profiles ?? [],
        selected: options.selected,
        active: options.active !== false,
        maxRequestsPerCheck: options.maxRequestsPerCheck || 20,
        timeoutMs: options.timeoutMs || 15_000,
        rate: 0,
    });
    return { result, checkResult: result.results[0], client, writeClient };
}

function response(body = "", status = 200, headers = {}) {
    return { status, headers, data: body };
}

function html(body) {
    return response(body, 200, {
        "content-type": "text/html; charset=utf-8",
    });
}

const loginForm = {
    action: "/login",
    method: "POST",
    hasPassword: true,
    parameters: [{ name: "user" }, { name: "pass" }],
};

test("decodeJwt разбирает base64url и отбрасывает мусор", () => {
    const token = makeJwt(
        { alg: "HS256", typ: "JWT" },
        { sub: "юзер", exp: 1893456000 }
    );
    const decoded = decodeJwt(token);

    assert.equal(decoded.header.alg, "HS256");
    assert.equal(decoded.payload.sub, "юзер");
    assert.equal(decoded.signature, "c2ln");
    assert.equal(decoded.segments, 3);
    assert.equal(decodeJwt("not-a-jwt"), null);
    assert.equal(decodeJwt("a.b"), null);
    assert.deepEqual(extractJwtTokens(`x ${token} y ${token}`), [token]);
});

test("jwtIssues находит alg:none, отсутствие подписи и exp", () => {
    const unsigned = {
        header: { alg: "HS256" },
        payload: { sub: "u" },
        signature: "",
        segments: 2,
    };
    const codes = jwtIssues(unsigned).map((issue) => issue.code);
    assert.ok(codes.includes("unsigned"));
    assert.ok(codes.includes("missing-exp"));

    const none = {
        header: { alg: "none" },
        payload: { exp: 1893456000 },
        signature: "",
        segments: 3,
    };
    const noneCodes = jwtIssues(none).map((issue) => issue.code);
    assert.ok(noneCodes.includes("alg-none"));
    assert.ok(!noneCodes.includes("unsigned"));

    const expired = {
        header: { alg: "RS256" },
        payload: { exp: 1 },
        signature: "sig",
        segments: 3,
    };
    assert.ok(
        jwtIssues(expired).some((issue) => issue.code === "expired")
    );
});

test("auth.jwt проверяет cookie, тело и URL и не сохраняет токен", async () => {
    const noneToken = makeJwt(
        { alg: "none", typ: "JWT" },
        { sub: "u", exp: 1893456000 },
        null
    );
    const noExpToken = makeJwt({ alg: "HS256" }, { sub: "u" });
    const inventory = {
        urls: [
            {
                url: `${BASE}/app?access_token=${makeJwt(
                    { alg: "RS256" },
                    { exp: 1 }
                )}`,
            },
        ],
    };

    const { checkResult } = await runOne(JWT_CHECK, {
        inventory,
        handler: () =>
            response(`<html>${noExpToken}</html>`, 200, {
                "set-cookie": `token=${noneToken}; Path=/; HttpOnly`,
            }),
    });

    assert.equal(checkResult.status, "completed");
    const tags = checkResult.findings.flatMap((finding) => finding.tags);
    assert.ok(tags.includes("alg-none"));
    assert.ok(tags.includes("missing-exp"));
    assert.ok(tags.includes("expired"));
    assert.ok(
        checkResult.findings.every(
            (finding) => finding.id.startsWith("checks.auth.jwt-")
        )
    );

    const serialized = JSON.stringify(checkResult.findings);
    assert.ok(!serialized.includes(noneToken));
    assert.ok(!serialized.includes(noExpToken));
    assert.ok(serialized.includes("значение токена скрыто"));
});

test("auth.session ищет токены в URL, Domain cookie и добавляет ручной чек-лист", async () => {
    const token = makeJwt({ alg: "HS256" }, { exp: 1893456000, sub: "u" });
    const inventory = {
        urls: [{ url: `${BASE}/reset?access_token=${token}` }],
        forms: [loginForm],
    };

    const { checkResult } = await runOne(SESSION_CHECK, {
        inventory,
        handler: () =>
            response("<html>ok</html>", 200, {
                "set-cookie":
                    "JSESSIONID=super-secret; Path=/; Domain=.checks.test; HttpOnly",
            }),
    });

    assert.equal(checkResult.status, "completed");
    const ids = checkResult.findings.map((finding) => finding.id);
    assert.ok(ids.some((id) => id.startsWith("checks.auth.token-in-url.")));
    assert.ok(ids.some((id) => id.startsWith("checks.auth.session-domain.")));
    assert.ok(ids.some((id) => id.startsWith("checks.auth.manual-review.")));

    const tokenFinding = checkResult.findings.find((finding) =>
        finding.id.startsWith("checks.auth.token-in-url.")
    );
    assert.equal(tokenFinding.severity, "medium");
    assert.ok(!JSON.stringify(tokenFinding).includes(token));

    const serialized = JSON.stringify(checkResult.findings);
    assert.ok(!serialized.includes("super-secret"));
    assert.ok(serialized.includes("[redacted]"));
});

test("auth.session без находок отмечает отсутствие login-форм", async () => {
    const { checkResult, client } = await runOne(SESSION_CHECK, {
        inventory: { urls: [], forms: [] },
        handler: () => html("<html>guest</html>"),
    });

    assert.equal(checkResult.findings.length, 0);
    assert.equal(client.requests.length, 1);
    assert.ok(
        checkResult.notes.some((note) => note.includes("login-форм не найдено"))
    );
});

test("normalizeCredentialList отбрасывает пустые и лишние пары", () => {
    assert.deepEqual(
        normalizeCredentialList([
            { username: "admin", password: "admin123" },
            { username: "", password: "x" },
            { username: "user", password: "" },
            {
                username: "user",
                password: "secret",
                usernameField: "login",
                passwordField: "pass",
            },
            { user: "admin", password: "admin123" },
            "bad",
        ]),
        [
            { username: "admin", password: "admin123" },
            {
                username: "user",
                password: "secret",
                usernameField: "login",
                passwordField: "pass",
            },
        ]
    );
});

test("default-creds отключён по умолчанию", async () => {
    const check = createDefaultCredsCheck();
    const { checkResult, client, writeClient } = await runOne(check, {
        inventory: { forms: [loginForm] },
    });

    assert.equal(checkResult.findings.length, 0);
    assert.equal(client.requests.length, 0);
    assert.equal(writeClient, null);
    assert.ok(
        checkResult.notes.some((note) => note.includes("defaultCreds=false"))
    );
});

test("default-creds без списка пар ничего не отправляет", async () => {
    const check = createDefaultCredsCheck({ enabled: true, credentials: [] });
    const { checkResult, writeClient } = await runOne(check, {
        inventory: { forms: [loginForm] },
        writeHandler: () => {
            throw new Error("POST не должен вызываться");
        },
    });

    assert.equal(checkResult.findings.length, 0);
    assert.equal(writeClient.requests.length, 0);
    assert.ok(
        checkResult.notes.some((note) => note.includes("credentials пуст"))
    );
});

test("default-creds подтверждает вход и скрывает пароль", async () => {
    const check = createDefaultCredsCheck({
        enabled: true,
        delayMs: 0,
        credentials: [{ username: "admin", password: "admin123" }],
    });

    const { checkResult, writeClient } = await runOne(check, {
        inventory: { forms: [loginForm] },
        writeHandler: () =>
            response("", 302, {
                Location: "/home",
                "Set-Cookie": "sid=ok; Path=/; HttpOnly",
            }),
    });

    assert.equal(checkResult.findings.length, 1);
    const finding = checkResult.findings[0];
    assert.ok(finding.id.startsWith("checks.auth.default-creds."));
    assert.equal(finding.severity, "high");
    assert.ok(finding.evidence.includes("username=admin"));
    assert.ok(!JSON.stringify(finding).includes("admin123"));

    assert.equal(writeClient.requests.length, 1);
    const request = writeClient.requests[0];
    assert.equal(request.options.method, "POST");
    assert.equal(
        request.options.headers["Content-Type"],
        "application/x-www-form-urlencoded"
    );
    assert.ok(request.options.data.includes("user=admin"));
    assert.ok(request.options.data.includes("pass=admin123"));
});

test("default-creds не подтверждает неудачный вход", async () => {
    const check = createDefaultCredsCheck({
        enabled: true,
        delayMs: 0,
        credentials: [{ username: "admin", password: "wrong" }],
    });

    const { checkResult } = await runOne(check, {
        inventory: { forms: [loginForm] },
        writeHandler: () =>
            html(
                '<html><title>Login</title><form><input type="password" name="pass"></form><p>Invalid credentials</p></html>'
            ),
    });

    assert.equal(checkResult.findings.length, 0);
    assert.ok(
        checkResult.notes.some((note) => note.includes("попыток 1/3"))
    );
});

test("default-creds соблюдает maxAttempts и обрабатывает safe mode", async () => {
    const credentials = Array.from({ length: 5 }, (_, index) => ({
        username: `user${index}`,
        password: `pass${index}`,
    }));
    const check = createDefaultCredsCheck({
        enabled: true,
        delayMs: 0,
        maxAttempts: 2,
        credentials,
    });

    const limited = await runOne(check, {
        inventory: { forms: [loginForm] },
        writeHandler: () => html("<html>Invalid credentials</html>"),
    });

    assert.equal(limited.checkResult.findings.length, 0);
    assert.equal(limited.writeClient.requests.length, 2);

    const blocked = await runOne(check, {
        inventory: { forms: [loginForm] },
        writeHandler: () => {
            const error = new Error("POST запрещён в safe mode");
            error.code = "ERR_METHOD_NOT_ALLOWED";
            throw error;
        },
    });

    assert.equal(blocked.checkResult.status, "completed");
    assert.ok(
        blocked.checkResult.notes.some((note) =>
            note.includes("POST запрещён safe mode")
        )
    );
});

test("auth.login-surface находит /login 200 из fuzzResults без запросов и query", async () => {
    const { checkResult, client } = await runOne(LOGIN_SURFACE_CHECK, {
        fuzzResults: [
            {
                url: `${BASE}/login?token=super-secret-token&next=/app`,
                status: 200,
                length: 1200,
                redirectLocation: "",
                contentType: "text/html",
            },
            {
                url: `${BASE}/signin`,
                status: 200,
            },
            {
                url: `${BASE}/login?other=1`,
                status: 200,
            },
        ],
    });

    assert.equal(checkResult.status, "completed");
    assert.equal(client.requests.length, 0);
    assert.equal(checkResult.requests, 0);

    const ids = checkResult.findings.map((finding) => finding.id);
    assert.equal(ids.length, 2);
    assert.ok(
        ids.every((id) => id.startsWith("checks.auth.login-surface.")),
        "id должен иметь префикс checks.auth.login-surface"
    );

    const loginFinding = checkResult.findings.find((finding) =>
        finding.evidence.includes("/login")
    );
    assert.equal(loginFinding.severity, "info");
    assert.ok(loginFinding.evidence.includes("HTTP 200"));
    assert.ok(loginFinding.evidence.includes("fuzz"));
    assert.match(loginFinding.remediation, /rate limit/i);
    assert.match(loginFinding.remediation, /lockout|блокировк/i);
    assert.match(loginFinding.remediation, /MFA/i);
    assert.match(loginFinding.remediation, /CAPTCHA/i);

    const serialized = JSON.stringify(checkResult.findings);
    assert.ok(!serialized.includes("super-secret-token"));
    assert.ok(!serialized.includes("token="));
    assert.ok(!serialized.includes("next=/app"));
});

test("auth.login-surface берёт кандидатов из inventory.urls и дедуплицирует пути", async () => {
    const inventory = {
        urls: [
            { url: `${BASE}/auth/admin?secret=1`, source: "crawl", status: 200 },
            { url: `${BASE}/login`, source: "js", status: 200 },
            { url: `${BASE}/login?tab=reset`, source: "crawl", status: 200 },
        ],
    };
    const { checkResult, client } = await runOne(LOGIN_SURFACE_CHECK, {
        inventory,
        fuzzResults: [{ url: `${BASE}/login`, status: 200 }],
    });

    assert.equal(client.requests.length, 0);
    const ids = checkResult.findings.map((finding) => finding.id);
    assert.equal(ids.length, 2);
    assert.equal(new Set(ids).size, 2);
    const serialized = JSON.stringify(checkResult.findings);
    assert.ok(serialized.includes("/auth/admin"));
    assert.ok(serialized.includes("/login"));
    assert.ok(!serialized.includes("secret=1"));
    assert.ok(!serialized.includes("tab=reset"));
});

test("auth.login-surface игнорирует 404, обычные пути и статику", async () => {
    const { checkResult, client } = await runOne(LOGIN_SURFACE_CHECK, {
        fuzzResults: [
            { url: `${BASE}/login`, status: 404 },
            { url: `${BASE}/products`, status: 200 },
            { url: `${BASE}/author`, status: 200 },
            { url: `${BASE}/administrator`, status: 200 },
            { url: `${BASE}/login.js`, status: 200 },
            { url: `${BASE}/static/auth/logo.png`, status: 200 },
        ],
        inventory: {
            urls: [
                { url: `${BASE}/login`, source: "crawl", status: 403 },
                { url: `${BASE}/products`, source: "crawl", status: 200 },
            ],
        },
    });

    assert.equal(client.requests.length, 0);
    assert.equal(checkResult.findings.length, 0);
});

test("auth.login-surface на пустых источниках не падает и не делает запросов", async () => {
    const { checkResult, client } = await runOne(LOGIN_SURFACE_CHECK, {
        inventory: null,
        fuzzResults: [],
    });

    assert.equal(checkResult.status, "completed");
    assert.equal(checkResult.findings.length, 0);
    assert.equal(checkResult.requests, 0);
    assert.equal(client.requests.length, 0);
});

test("auth.login-surface обрабатывает FFUF-подобный результат и status 2xx", async () => {
    const ffufResults = [
        {
            url: `${BASE}/admin/login?next=%2Fdashboard`,
            status: 200,
            length: 500,
            redirectLocation: "",
            contentType: "text/html",
        },
        {
            url: `${BASE}/admin/login`,
            status: 204,
            length: 0,
        },
    ];
    const { checkResult, client } = await runOne(LOGIN_SURFACE_CHECK, {
        fuzzResults: ffufResults,
    });

    assert.equal(client.requests.length, 0);
    assert.equal(checkResult.findings.length, 1);
    const finding = checkResult.findings[0];
    assert.ok(finding.evidence.includes("/admin/login"));
    assert.ok(finding.evidence.includes("HTTP 200"));
    assert.ok(!JSON.stringify(finding).includes("next="));
});
