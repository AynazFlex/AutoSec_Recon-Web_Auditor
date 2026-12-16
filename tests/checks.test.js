import test from "node:test";
import assert from "node:assert/strict";
import {
    createCheckRegistry,
    createDefaultCheckRegistry,
    createEvidenceCollector,
    normalizeCheckIds,
    sanitizeHeaders,
    runChecks,
} from "../lib/checks/index.js";

const BASE = "https://checks.test";

function fakeClient(handler = () => ({ status: 200, headers: {}, data: "ok" })) {
    const requests = [];
    return {
        requests,
        async request(url, options = {}) {
            requests.push({ url, options });
            return handler(url, options);
        },
    };
}

test("реестр регистрирует проверки, отклоняет дубли и неизвестные id", () => {
    const registry = createCheckRegistry([
        {
            id: "test.passive",
            title: "Passive check",
            run: async () => [],
        },
    ]);

    assert.deepEqual(
        registry.list().map((check) => check.id),
        ["test.passive"]
    );
    assert.equal(registry.has("TEST.PASSIVE"), true);
    assert.equal(registry.get("test.passive").title, "Passive check");
    assert.equal(registry.get("missing"), null);

    assert.throws(
        () =>
            registry.register({
                id: "test.passive",
                title: "Duplicate",
                run: async () => [],
            }),
        /уже зарегистрирована/
    );
    assert.throws(
        () => registry.register({ id: "Bad ID", title: "x", run: async () => [] }),
        /check\.id/
    );
    assert.throws(
        () => registry.register({ id: "test.no-run", title: "x" }),
        /check\.run/
    );

    assert.deepEqual(
        registry.select(["test.passive"]).map((check) => check.id),
        ["test.passive"]
    );
    assert.equal(registry.select([]).length, 1);
    assert.throws(
        () => registry.select(["test.passive", "unknown.check"]),
        /Неизвестные проверки: unknown\.check/
    );

    assert.deepEqual(normalizeCheckIds(["A, b", "a", "c"]), ["a", "b", "c"]);
});

test("evidence очищает секреты и обрезает тело", () => {
    assert.deepEqual(
        sanitizeHeaders({
            Authorization: "Bearer secret",
            Cookie: "sid=1",
            "Set-Cookie": "sid=1",
            "X-Content-Type-Options": "nosniff",
            "X-Custom": ["a", "b"],
        }),
        {
            authorization: "[redacted]",
            cookie: "[redacted]",
            "set-cookie": "[redacted]",
            "x-content-type-options": "nosniff",
            "x-custom": "a, b",
        }
    );

    const collector = createEvidenceCollector({ maxBodyBytes: 10, maxEntries: 2 });
    collector.add({ status: 200, body: "0123456789ABCDEF" });
    collector.add({ status: 404, body: "not found" });
    assert.equal(collector.add({ status: 500 }), null);

    assert.equal(collector.size, 2);
    assert.equal(collector.entries[0].body, "0123456789…[truncated]");
    assert.equal(collector.entries[1].body, "not found");
});

test("runChecks выполняет пассивную проверку и нормализует находки", async () => {
    const client = fakeClient((url) => ({
        status: 200,
        headers: { "content-type": "text/plain" },
        data: `response ${url}`,
    }));
    const registry = createCheckRegistry([
        {
            id: "test.request",
            title: "Request check",
            active: false,
            async run(context) {
                const response = await context.request("/probe", {
                    responseType: "text",
                });
                context.note("probe done");
                return [
                    {
                        title: "Probe finding",
                        severity: "low",
                        evidence: `HTTP ${response.status}`,
                        tags: ["probe"],
                    },
                ];
            },
        },
    ]);

    const result = await runChecks({
        registry,
        httpClient: client,
        baseUrl: BASE,
        rate: 0,
    });

    assert.equal(result.schemaVersion, "1.0");
    assert.equal(result.dryRun, false);
    assert.deepEqual(result.selected, ["test.request"]);
    assert.equal(result.stats.checks, 1);
    assert.equal(result.stats.completed, 1);
    assert.equal(result.stats.requests, 1);
    assert.equal(result.stats.findings, 1);
    assert.equal(client.requests.length, 1);
    assert.equal(client.requests[0].url, `${BASE}/probe`);

    const check = result.results[0];
    assert.equal(check.status, "completed");
    assert.deepEqual(check.notes, ["probe done"]);
    assert.equal(check.evidence.length, 1);
    assert.equal(check.evidence[0].url, `${BASE}/probe`);
    assert.equal(check.evidence[0].status, 200);
    assert.equal(check.evidence[0].requestHeaders.authorization, undefined);

    const finding = check.findings[0];
    assert.equal(finding.severity, "low");
    assert.equal(finding.category, "checks");
    assert.equal(finding.source, "test.request");
    assert.deepEqual(finding.tags, ["test.request", "probe"]);
    assert.equal(finding.evidence, "HTTP 200");
});

test("runChecks пропускает активные проверки без --active и умеет --dry-run", async () => {
    const calls = [];
    const registry = createCheckRegistry([
        {
            id: "test.active",
            title: "Active check",
            active: true,
            async run() {
                calls.push("active");
                return [];
            },
        },
        {
            id: "test.passive",
            title: "Passive check",
            async run() {
                calls.push("passive");
                return [];
            },
        },
    ]);
    const client = fakeClient();

    const skipped = await runChecks({
        registry,
        httpClient: client,
        baseUrl: BASE,
        active: false,
        rate: 0,
    });
    assert.deepEqual(calls, ["passive"]);
    const activeResult = skipped.results.find(
        (result) => result.id === "test.active"
    );
    assert.equal(activeResult.status, "skipped");
    assert.equal(skipped.stats.skipped, 1);

    const active = await runChecks({
        registry,
        httpClient: client,
        baseUrl: BASE,
        active: true,
        rate: 0,
    });
    assert.deepEqual(calls, ["passive", "active", "passive"]);
    assert.equal(active.stats.completed, 2);

    calls.length = 0;
    const dryRun = await runChecks({
        registry,
        httpClient: {
            async request() {
                throw new Error("dry-run не должен делать запросы");
            },
        },
        baseUrl: BASE,
        dryRun: true,
        active: true,
        rate: 0,
    });
    assert.deepEqual(calls, []);
    assert.equal(dryRun.stats.dryRun, 2);
    assert.ok(
        dryRun.results.every((result) => result.status === "dry-run")
    );
});

test("--check ограничивает набор проверок", async () => {
    const calls = [];
    const registry = createCheckRegistry([
        {
            id: "test.one",
            title: "One",
            async run() {
                calls.push("one");
                return [];
            },
        },
        {
            id: "test.two",
            title: "Two",
            async run() {
                calls.push("two");
                return [];
            },
        },
    ]);

    const result = await runChecks({
        registry,
        httpClient: fakeClient(),
        baseUrl: BASE,
        selected: ["test.one"],
        rate: 0,
    });

    assert.deepEqual(calls, ["one"]);
    assert.deepEqual(result.selected, ["test.one"]);
    assert.equal(result.results.length, 1);
});

test("лимит запросов на проверку и общий rate limit", async () => {
    let consumed = 0;
    const limiter = {
        consume() {
            consumed += 1;
            return { allowed: true, retryAfterMs: 0 };
        },
    };
    const registry = createCheckRegistry([
        {
            id: "test.limit",
            title: "Limit check",
            async run(context) {
                await context.request("/1");
                await context.request("/2");
                await context.request("/3");
                return [];
            },
        },
        {
            id: "test.rate",
            title: "Rate check",
            async run(context) {
                await context.request("/4");
                return [];
            },
        },
    ]);
    const client = fakeClient();

    const result = await runChecks({
        registry,
        httpClient: client,
        baseUrl: BASE,
        maxRequestsPerCheck: 2,
        rateLimiter: limiter,
    });

    const limited = result.results.find((entry) => entry.id === "test.limit");
    assert.equal(limited.status, "error");
    assert.equal(limited.error, "ERR_CHECK_REQUEST_LIMIT");
    assert.equal(limited.requests, 2);
    assert.equal(client.requests.length, 3);
    assert.equal(consumed, 3);

    const second = result.results.find((entry) => entry.id === "test.rate");
    assert.equal(second.status, "completed");
    assert.equal(second.requests, 1);
    assert.equal(result.stats.errors, 1);
});

test("runChecks изолирует таймаут проверки", async () => {
    const registry = createCheckRegistry([
        {
            id: "test.slow",
            title: "Slow check",
            async run() {
                await new Promise((resolve) => setTimeout(resolve, 50));
                return [];
            },
        },
    ]);

    const result = await runChecks({
        registry,
        httpClient: fakeClient(),
        baseUrl: BASE,
        timeoutMs: 10,
        rate: 0,
    });

    assert.equal(result.results[0].status, "error");
    assert.equal(result.results[0].error, "ERR_CHECK_TIMEOUT");
    assert.equal(result.stats.errors, 1);
});

test("встроенная проверка security.txt работает через реестр", async () => {
    const registry = createDefaultCheckRegistry();
    assert.ok(registry.has("http.security-txt"));
    assert.ok(registry.has("headers.csp"));
    assert.ok(registry.has("cors.policy"));
    assert.ok(registry.has("cookies.flags"));
    assert.ok(registry.has("redirects.open"));
    assert.ok(registry.has("csrf.tokens"));
    assert.ok(registry.has("xss.reflected"));
    assert.ok(registry.has("sqli.error"));
    assert.ok(registry.has("sqli.time"));
    assert.ok(registry.has("lfi.traversal"));
    assert.ok(registry.has("ssrf.oob"));
    assert.ok(registry.has("access.forced-browsing"));
    assert.ok(registry.has("access.idor"));
    assert.ok(registry.has("access.methods"));
    assert.ok(registry.has("access.mass-assignment"));
    assert.ok(registry.has("auth.jwt"));
    assert.ok(registry.has("auth.session"));
    assert.ok(registry.has("auth.login-surface"));
    assert.ok(registry.has("auth.default-creds"));
    assert.ok(registry.has("upload.surface"));
    assert.ok(registry.has("upload.probe"));
    assert.ok(registry.has("race.surface"));
    assert.ok(registry.has("cve.inventory"));
    assert.ok(registry.has("cve.nuclei"));

    const found = await runChecks({
        registry,
        httpClient: fakeClient(() => ({
            status: 200,
            headers: { "content-type": "text/plain" },
            data: "Contact: mailto:security@checks.test\nExpires: 2027-01-01T00:00:00Z",
        })),
        baseUrl: BASE,
        selected: ["http.security-txt"],
        rate: 0,
    });
    assert.equal(found.stats.findings, 1);
    assert.equal(found.results[0].findings[0].id, "checks.security-txt");
    assert.ok(
        found.results[0].findings[0].evidence.includes("security.txt")
    );

    const missing = await runChecks({
        registry,
        httpClient: fakeClient(() => ({ status: 404, headers: {}, data: "" })),
        baseUrl: BASE,
        selected: ["http.security-txt"],
        rate: 0,
    });
    assert.equal(missing.stats.findings, 0);
    assert.equal(missing.results[0].status, "completed");
    assert.deepEqual(missing.results[0].notes, ["security.txt: HTTP 404"]);
});

test("per-check timeout переопределяет общий лимит", async () => {
    const registry = createCheckRegistry([
        {
            id: "test.slow",
            title: "Slow check",
            timeoutMs: 10,
            async run() {
                await new Promise((resolve) => setTimeout(resolve, 60));
                return [];
            },
        },
    ]);

    const result = await runChecks({
        registry,
        httpClient: fakeClient(),
        baseUrl: BASE,
        timeoutMs: 1000,
        rate: 0,
    });

    assert.equal(result.results[0].status, "error");
    assert.equal(result.results[0].error, "ERR_CHECK_TIMEOUT");
});
