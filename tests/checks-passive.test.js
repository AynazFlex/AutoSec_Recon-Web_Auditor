import test from "node:test";
import assert from "node:assert/strict";
import {
    createCheckRegistry,
    createDefaultCheckRegistry,
    runChecks,
} from "../lib/checks/index.js";
import {
    CSP_CHECK,
    HSTS_CHECK,
    CLICKJACKING_CHECK,
} from "../lib/checks/headers.js";
import { CORS_CHECK, CORS_ORIGIN } from "../lib/checks/cors.js";
import { COOKIE_FLAGS_CHECK } from "../lib/checks/cookies.js";
import { OPEN_REDIRECT_CHECK } from "../lib/checks/redirects.js";
import { CSRF_CHECK } from "../lib/checks/csrf.js";
import {
    buildHeaderFindings,
    mergeHeaderCheckFindings,
} from "../lib/findings.js";

const BASE = "https://checks.test";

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

async function runOne(check, handler, options = {}) {
    const client = fakeClient(handler);
    const result = await runChecks({
        registry: createCheckRegistry([check]),
        httpClient: client,
        baseUrl: options.baseUrl || BASE,
        inventory: options.inventory || null,
        active: options.active === true,
        maxRequestsPerCheck: options.maxRequestsPerCheck || 20,
        rate: 0,
    });

    return { result, checkResult: result.results[0], client };
}

function response(headers = {}, status = 200, data = "<html></html>") {
    return {
        status,
        headers: { "content-type": "text/html", ...headers },
        data,
    };
}

test("CSP: отсутствие, слабые директивы и report-only", async () => {
    const missing = await runOne(CSP_CHECK, () => response());
    assert.equal(missing.checkResult.status, "completed");
    assert.equal(missing.checkResult.findings[0].id, "checks.csp.missing");
    assert.equal(missing.checkResult.findings[0].severity, "medium");

    const weak = await runOne(CSP_CHECK, () =>
        response({
            "content-security-policy":
                "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' *; object-src 'none'; base-uri 'self'",
        })
    );
    const ids = weak.checkResult.findings.map((finding) => finding.id);
    assert.ok(ids.includes("checks.csp.unsafe-inline"));
    assert.ok(ids.includes("checks.csp.unsafe-eval"));
    assert.ok(ids.includes("checks.csp.wildcard-scripts"));
    assert.ok(!ids.includes("checks.csp.object-src"));
    assert.ok(!ids.includes("checks.csp.base-uri"));

    const reportOnly = await runOne(CSP_CHECK, () =>
        response({
            "content-security-policy-report-only": "default-src 'self'",
        })
    );
    assert.equal(
        reportOnly.checkResult.findings[0].id,
        "checks.csp.report-only"
    );
    assert.equal(reportOnly.checkResult.findings[0].severity, "low");

    const strict = await runOne(CSP_CHECK, () =>
        response({
            "content-security-policy":
                "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'",
        })
    );
    assert.equal(strict.checkResult.findings.length, 0);
});

test("HSTS: проверяется только HTTPS и учитывает max-age/includeSubDomains", async () => {
    const http = await runOne(
        HSTS_CHECK,
        (url) => response({}, 200, ""),
        { baseUrl: "http://checks.test" }
    );
    assert.equal(http.checkResult.findings.length, 0);
    assert.ok(http.checkResult.notes[0].includes("HTTPS"));

    const missing = await runOne(HSTS_CHECK, () => response());
    assert.equal(missing.checkResult.findings[0].id, "checks.hsts.missing");
    assert.equal(missing.checkResult.findings[0].severity, "medium");

    const short = await runOne(HSTS_CHECK, () =>
        response({ "strict-transport-security": "max-age=300" })
    );
    const shortIds = short.checkResult.findings.map((finding) => finding.id);
    assert.ok(shortIds.includes("checks.hsts.short-max-age"));
    assert.ok(shortIds.includes("checks.hsts.no-subdomains"));

    const disabled = await runOne(HSTS_CHECK, () =>
        response({ "strict-transport-security": "max-age=0; includeSubDomains" })
    );
    assert.equal(disabled.checkResult.findings[0].id, "checks.hsts.disabled");

    const valid = await runOne(HSTS_CHECK, () =>
        response({
            "strict-transport-security":
                "max-age=31536000; includeSubDomains; preload",
        })
    );
    assert.equal(valid.checkResult.findings.length, 0);
});

test("clickjacking: XFO, CSP frame-ancestors, wildcard и мусор", async () => {
    const missing = await runOne(CLICKJACKING_CHECK, () => response());
    assert.equal(
        missing.checkResult.findings[0].id,
        "checks.clickjacking.missing"
    );
    assert.equal(missing.checkResult.findings[0].severity, "medium");

    const xfo = await runOne(CLICKJACKING_CHECK, () =>
        response({ "x-frame-options": "SAMEORIGIN" })
    );
    assert.equal(xfo.checkResult.findings.length, 0);

    const cspFrame = await runOne(CLICKJACKING_CHECK, () =>
        response({ "content-security-policy": "frame-ancestors 'self'" })
    );
    assert.equal(cspFrame.checkResult.findings.length, 0);

    const wildcard = await runOne(CLICKJACKING_CHECK, () =>
        response({ "content-security-policy": "frame-ancestors *" })
    );
    assert.equal(
        wildcard.checkResult.findings[0].id,
        "checks.clickjacking.wildcard"
    );

    const invalid = await runOne(CLICKJACKING_CHECK, () =>
        response({ "x-frame-options": "ALLOW-FROM https://other.test" })
    );
    assert.equal(
        invalid.checkResult.findings[0].id,
        "checks.clickjacking.invalid-xfo"
    );
});

test("CORS: отражение Origin, credentials, wildcard и null", async () => {
    const reflected = await runOne(CORS_CHECK, (_url, options) =>
        response({
            "access-control-allow-origin": options.headers.Origin,
            "access-control-allow-credentials": "true",
        })
    );
    assert.equal(
        reflected.checkResult.findings[0].id,
        "checks.cors.reflected-credentials"
    );
    assert.equal(reflected.checkResult.findings[0].severity, "high");
    assert.equal(reflected.client.requests[0].options.headers.Origin, CORS_ORIGIN);

    const reflectedJson = await runOne(CORS_CHECK, (_url, options) =>
        response(
            {
                "content-type": "application/json",
                "access-control-allow-origin": options.headers.Origin,
            },
            200,
            "{}"
        )
    );
    assert.equal(
        reflectedJson.checkResult.findings[0].id,
        "checks.cors.reflected-origin"
    );

    const wildcardHtml = await runOne(CORS_CHECK, () =>
        response({ "access-control-allow-origin": "*" })
    );
    assert.equal(wildcardHtml.checkResult.findings.length, 0);

    const wildcardJson = await runOne(CORS_CHECK, () =>
        response(
            {
                "content-type": "application/json",
                "access-control-allow-origin": "*",
            },
            200,
            "{}"
        )
    );
    assert.equal(
        wildcardJson.checkResult.findings[0].id,
        "checks.cors.wildcard"
    );

    const nullOrigin = await runOne(CORS_CHECK, () =>
        response({ "access-control-allow-origin": "null" })
    );
    assert.equal(
        nullOrigin.checkResult.findings[0].id,
        "checks.cors.null-origin"
    );

    const none = await runOne(CORS_CHECK, () => response());
    assert.equal(none.checkResult.findings.length, 0);
});

test("cookie flags: значения не попадают в evidence", async () => {
    const insecure = await runOne(COOKIE_FLAGS_CHECK, () =>
        response({
            "set-cookie": ["sid=super-secret; Path=/", "theme=dark; Path=/"],
        })
    );
    const cookies = insecure.checkResult.findings;
    assert.equal(cookies.length, 2);
    const session = cookies.find((finding) =>
        finding.evidence.startsWith("sid:")
    );
    assert.equal(session.severity, "high");
    assert.ok(session.evidence.includes("HttpOnly отсутствует"));
    assert.ok(session.evidence.includes("Secure отсутствует"));
    assert.ok(!session.evidence.includes("super-secret"));
    assert.ok(
        !JSON.stringify(insecure.result.results).includes("super-secret"),
        "значение cookie не должно попадать в отчёт"
    );

    const theme = cookies.find((finding) =>
        finding.evidence.startsWith("theme:")
    );
    assert.equal(theme.severity, "low");

    const safe = await runOne(COOKIE_FLAGS_CHECK, () =>
        response({
            "set-cookie": [
                "sid=abc; Path=/; Secure; HttpOnly; SameSite=Strict",
            ],
        })
    );
    assert.equal(safe.checkResult.findings.length, 0);

    const hostPrefix = await runOne(COOKIE_FLAGS_CHECK, () =>
        response({
            "set-cookie": [
                "__Host-sid=abc; Path=/login; Secure; HttpOnly; SameSite=Lax",
            ],
        })
    );
    assert.ok(
        hostPrefix.checkResult.findings[0].evidence.includes("__Host-")
    );
});

test("open redirect: внешний Location и отсутствие перехода", async () => {
    const inventory = {
        parameters: [
            {
                url: `${BASE}/login?next=%2Fhome`,
                names: ["next"],
            },
        ],
    };

    const { result, checkResult, client } = await runOne(
        OPEN_REDIRECT_CHECK,
        (url, options) => {
            assert.equal(options.followRedirects, false);
            const target = new URL(url);
            const value = target.searchParams.get("next");
            if (value && value.includes("outside.invalid")) {
                return {
                    status: 302,
                    headers: { location: value },
                    data: "",
                };
            }
            return { status: 200, headers: {}, data: "" };
        },
        { inventory }
    );

    assert.equal(checkResult.status, "completed");
    assert.equal(checkResult.findings.length, 1);
    assert.ok(checkResult.findings[0].title.includes("next"));
    assert.ok(checkResult.findings[0].evidence.includes("outside.invalid"));
    assert.equal(client.requests.length, 1, "достаточно первого payload");
    assert.ok(
        !JSON.stringify(result).includes("outside.invalid/,"),
        "внешний URL не должен вызываться клиентом"
    );

    const safe = await runOne(
        OPEN_REDIRECT_CHECK,
        () => ({
            status: 302,
            headers: { location: "/home" },
            data: "",
        }),
        { inventory }
    );
    assert.equal(safe.checkResult.findings.length, 0);

    const empty = await runOne(OPEN_REDIRECT_CHECK, () => response(), {
        inventory: { parameters: [] },
    });
    assert.equal(empty.checkResult.findings.length, 0);
    assert.ok(empty.checkResult.notes[0].includes("не найдены"));
});

test("CSRF: POST-формы без токена, логин пропускается", async () => {
    const inventory = {
        forms: [
            {
                action: `${BASE}/settings/profile`,
                method: "POST",
                hasCsrfToken: false,
                hasPassword: false,
                parameters: [{ name: "email", type: "email" }],
            },
            {
                action: `${BASE}/search`,
                method: "POST",
                hasCsrfToken: false,
                hasPassword: false,
                parameters: [{ name: "q", type: "text" }],
            },
            {
                action: `${BASE}/settings/password`,
                method: "POST",
                hasCsrfToken: true,
                hasPassword: false,
                parameters: [{ name: "password", type: "password" }],
            },
            {
                action: `${BASE}/login`,
                method: "POST",
                hasCsrfToken: false,
                hasPassword: true,
                parameters: [{ name: "user", type: "text" }],
            },
            {
                action: `${BASE}/search`,
                method: "GET",
                hasCsrfToken: false,
                parameters: [{ name: "q", type: "text" }],
            },
        ],
    };

    const { checkResult, client } = await runOne(CSRF_CHECK, () => response(), {
        inventory,
    });

    assert.equal(client.requests.length, 0, "CSRF-проверка не делает запросов");
    assert.equal(checkResult.findings.length, 2);
    const sensitive = checkResult.findings.find((finding) =>
        finding.evidence.includes("/settings/profile")
    );
    const search = checkResult.findings.find((finding) =>
        finding.evidence.includes("/search")
    );
    assert.equal(sensitive.severity, "medium");
    assert.equal(search.severity, "low");
    assert.ok(checkResult.findings.every((finding) => !finding.evidence.includes("/login")));
});

test("headers.* и checks.* после сведения дают одну находку на заголовок", async () => {
    const client = fakeClient(() => response());
    const checks = await runChecks({
        registry: createCheckRegistry([
            CSP_CHECK,
            HSTS_CHECK,
            CLICKJACKING_CHECK,
        ]),
        httpClient: client,
        baseUrl: BASE,
        active: false,
        maxRequestsPerCheck: 20,
        rate: 0,
    });
    const summary = {
        findings: buildHeaderFindings([
            {
                host: "checks.test",
                header: "strict-transport-security",
                present: false,
            },
            {
                host: "checks.test",
                header: "content-security-policy",
                present: false,
            },
            {
                host: "checks.test",
                header: "x-frame-options",
                present: false,
            },
        ]),
    };

    const merged = mergeHeaderCheckFindings(summary, checks);

    assert.equal(merged.length, 3);
    assert.deepEqual(
        summary.findings.map((finding) => finding.id).sort(),
        [
            "checks.clickjacking.missing",
            "checks.csp.missing",
            "checks.hsts.missing",
        ]
    );
    const cspResult = checks.results.find(
        (result) => result.id === "headers.csp"
    );
    const cspFinding = cspResult.findings.find(
        (finding) => finding.id === "checks.csp.missing"
    );
    assert.ok(cspFinding.evidence.includes("Нет на 1 из 1 хостов: checks.test"));
    assert.equal(
        checks.stats.findings,
        checks.results.reduce(
            (total, result) => total + result.findings.length,
            0
        )
    );
});

test("если headers.hsts не запускалась, старая header.* находка остаётся", async () => {
    const checks = await runChecks({
        registry: createCheckRegistry([CSP_CHECK, CLICKJACKING_CHECK]),
        httpClient: fakeClient(() => response()),
        baseUrl: BASE,
        active: false,
        maxRequestsPerCheck: 20,
        rate: 0,
    });
    const summary = {
        findings: buildHeaderFindings([
            {
                host: "checks.test",
                header: "strict-transport-security",
                present: false,
            },
            {
                host: "checks.test",
                header: "content-security-policy",
                present: false,
            },
            {
                host: "checks.test",
                header: "x-frame-options",
                present: false,
            },
        ]),
    };

    const merged = mergeHeaderCheckFindings(summary, checks);

    assert.equal(merged.length, 2);
    const ids = summary.findings.map((finding) => finding.id);
    assert.ok(ids.includes("header.strict-transport-security"));
    assert.ok(ids.includes("checks.csp.missing"));
    assert.ok(ids.includes("checks.clickjacking.missing"));
    assert.ok(!ids.includes("header.content-security-policy"));
    assert.ok(!ids.includes("header.x-frame-options"));
});

test("реестр по умолчанию регистрирует все пассивные проверки C2.2", async () => {
    const registry = createDefaultCheckRegistry();
    const passiveIds = [
        "http.security-txt",
        "headers.csp",
        "headers.hsts",
        "headers.clickjacking",
        "cors.policy",
        "cookies.flags",
        "redirects.open",
        "csrf.tokens",
    ];

    for (const id of passiveIds) {
        const check = registry.get(id);
        assert.ok(check, `нет проверки ${id}`);
        assert.equal(check.active, false, `${id} должна быть пассивной`);
    }
    assert.equal(registry.get("xss.reflected")?.active, true);

    const result = await runChecks({
        registry,
        httpClient: fakeClient(() => response()),
        baseUrl: BASE,
        selected: passiveIds,
        inventory: { parameters: [], forms: [] },
        rate: 0,
    });

    assert.equal(result.stats.checks, passiveIds.length);
    assert.equal(result.stats.completed, passiveIds.length);
    assert.equal(result.stats.errors, 0);
});
