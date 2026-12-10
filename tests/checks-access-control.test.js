import test from "node:test";
import assert from "node:assert/strict";
import {
    createCheckRegistry,
    createDefaultCheckRegistry,
    normalizeProfiles,
    runChecks,
} from "../lib/checks/index.js";
import {
    FORCED_BROWSING_CHECK,
    IDOR_CHECK,
    MASS_ASSIGNMENT_CHECK,
    METHOD_TAMPERING_CHECK,
} from "../lib/checks/access-control.js";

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
        baseUrl: BASE,
        inventory: options.inventory ?? null,
        profiles: options.profiles ?? [],
        selected: options.selected,
        active: options.active !== false,
        maxRequestsPerCheck: options.maxRequestsPerCheck || 20,
        timeoutMs: options.timeoutMs || 15_000,
        rate: 0,
    });
    return { result, checkResult: result.results[0], client };
}

function response(body, status = 200, headers = {}) {
    return {
        status,
        headers,
        data: body,
    };
}

function html(body) {
    return response(body, 200, {
        "content-type": "text/html; charset=utf-8",
    });
}

function json(body, status = 200) {
    return response(JSON.stringify(body), status, {
        "content-type": "application/json",
    });
}

const guest = { name: "guest", authenticated: false };
const user = { name: "user", authenticated: true };
const admin = { name: "admin", authenticated: true };

test("forced browsing находит чувствительный путь под гостевым профилем", async () => {
    const inventory = {
        robots: { disallow: ["/admin", "/backup/*"] },
        urls: [],
    };

    const { checkResult, client } = await runOne(
        FORCED_BROWSING_CHECK,
        (url) =>
            new URL(url).pathname === "/admin"
                ? html("<html><body><h1>Admin panel</h1></body></html>")
                : response("not found", 404),
        { inventory, profiles: [guest] }
    );

    assert.equal(checkResult.status, "completed");
    assert.equal(checkResult.findings.length, 1);
    const finding = checkResult.findings[0];
    assert.ok(finding.id.startsWith("checks.access.forced-browsing."));
    assert.equal(finding.severity, "medium");
    assert.ok(finding.evidence.includes("профилем guest"));
    assert.equal(client.requests.length, 2);
    assert.ok(
        client.requests.every((entry) => entry.options.profile === "guest")
    );
});

test("forced browsing пропускает login-страницы и работает без guest", async () => {
    const inventory = { robots: { disallow: ["/admin"] }, urls: [] };

    const login = await runOne(
        FORCED_BROWSING_CHECK,
        () =>
            html(
                '<html><body><form><input type="password" name="pass"></form></body></html>'
            ),
        { inventory, profiles: [guest] }
    );
    assert.equal(login.checkResult.findings.length, 0);
    assert.ok(
        login.checkResult.notes.some((note) => note.includes("логина"))
    );

    const noGuest = await runOne(
        FORCED_BROWSING_CHECK,
        () => {
            throw new Error("не должно быть запросов");
        },
        { inventory, profiles: [user] }
    );
    assert.equal(noGuest.checkResult.findings.length, 0);
    assert.equal(noGuest.client.requests.length, 0);
    assert.ok(noGuest.checkResult.notes[0].includes("guest"));
});

test("IDOR/BOLA детектирует инверсию доступа по роль-матрице", async () => {
    const inventory = {
        urls: [
            {
                url: `${BASE}/api/users/42`,
                methods: ["GET"],
                parameters: [],
            },
        ],
    };

    const { checkResult, client } = await runOne(
        IDOR_CHECK,
        (url, options) =>
            options.profile === "guest"
                ? json({ id: 42, email: "victim@example.test" })
                : json({ error: "forbidden" }, 403),
        { inventory, profiles: [guest, user, admin] }
    );

    assert.equal(checkResult.status, "completed");
    assert.equal(checkResult.findings.length, 1);
    const finding = checkResult.findings[0];
    assert.ok(finding.id.startsWith("checks.access.idor."));
    assert.equal(finding.severity, "medium");
    assert.ok(finding.evidence.includes("guest=200"));
    assert.ok(finding.evidence.includes("user=403"));
    assert.ok(finding.response.includes("role matrix"));
    assert.equal(client.requests.length, 3);
    assert.deepEqual(
        client.requests.map((entry) => entry.options.profile),
        ["guest", "user", "admin"]
    );
});

test("IDOR строит роль-матрицу без ложной инверсии", async () => {
    const inventory = {
        urls: [
            {
                url: `${BASE}/api/orders/7`,
                methods: ["GET"],
                parameters: [],
            },
        ],
    };

    const { checkResult, client } = await runOne(
        IDOR_CHECK,
        (url, options) => {
            if (options.profile === "guest") {
                return json({ error: "unauthorized" }, 401);
            }
            return json({ id: 7, owner: options.profile });
        },
        { inventory, profiles: [guest, user, admin] }
    );

    assert.equal(checkResult.findings.length, 1);
    const finding = checkResult.findings[0];
    assert.ok(finding.id.startsWith("checks.access.role-matrix."));
    assert.equal(finding.severity, "info");
    assert.ok(finding.evidence.includes("guest=401"));
    assert.equal(client.requests.length, 3);

    const oneProfile = await runOne(
        IDOR_CHECK,
        () => {
            throw new Error("не должно быть запросов");
        },
        { inventory, profiles: [user] }
    );
    assert.equal(oneProfile.checkResult.findings.length, 0);
    assert.equal(oneProfile.client.requests.length, 0);
    assert.ok(oneProfile.checkResult.notes[0].includes("два"));
});

test("method tampering находит TRACE и лишние state-changing методы", async () => {
    const inventory = {
        robots: { disallow: ["/admin"] },
        urls: [
            {
                url: `${BASE}/admin`,
                methods: ["GET"],
                parameters: [],
            },
        ],
    };

    const { checkResult, client } = await runOne(
        METHOD_TAMPERING_CHECK,
        () =>
            response("", 204, {
                allow: "GET, PUT, DELETE, TRACE",
            }),
        { inventory, profiles: [] }
    );

    assert.equal(checkResult.status, "completed");
    assert.equal(client.requests.length, 1);
    assert.equal(client.requests[0].options.method, "OPTIONS");

    const ids = checkResult.findings.map((finding) => finding.id);
    assert.ok(ids.some((id) => id.startsWith("checks.access.trace.")));
    assert.ok(
        ids.some((id) => id.startsWith("checks.access.method-surface."))
    );
    assert.ok(
        checkResult.findings.some(
            (finding) => finding.severity === "medium"
        )
    );
});

test("method tampering терпит отсутствие Allow и не делает изменяющих запросов", async () => {
    const inventory = { robots: { disallow: ["/admin"] }, urls: [] };

    const { checkResult, client } = await runOne(
        METHOD_TAMPERING_CHECK,
        () => response("", 204),
        { inventory }
    );

    assert.equal(checkResult.findings.length, 0);
    assert.equal(client.requests.length, 1);
    assert.ok(client.requests.every((entry) => entry.options.method === "OPTIONS"));
    assert.ok(checkResult.notes[0].includes("Allow"));
});

test("mass assignment находит привилегированные поля в формах и API", async () => {
    const inventory = {
        forms: [
            {
                action: `${BASE}/settings`,
                method: "POST",
                parameters: [
                    { name: "email", type: "email" },
                    { name: "role", type: "hidden" },
                ],
            },
            {
                action: `${BASE}/search`,
                method: "GET",
                parameters: [{ name: "role" }],
            },
        ],
        urls: [
            {
                url: `${BASE}/api/users/42`,
                methods: ["PATCH"],
                parameters: ["email", "isAdmin", "balance"],
            },
        ],
    };

    const { checkResult, client } = await runOne(
        MASS_ASSIGNMENT_CHECK,
        () => {
            throw new Error("mass assignment не должен делать запросов");
        },
        { inventory }
    );

    assert.equal(checkResult.status, "completed");
    assert.equal(client.requests.length, 0);
    assert.equal(checkResult.findings.length, 2);
    const text = checkResult.findings
        .map((finding) => finding.evidence)
        .join("\n");
    assert.ok(text.includes("role"));
    assert.ok(text.includes("isAdmin"));
    assert.ok(text.includes("balance"));
    assert.ok(
        checkResult.findings.every(
            (finding) =>
                finding.severity === "medium" &&
                finding.response.includes("inventory")
        )
    );
});

test("реестр по умолчанию содержит проверки контроля доступа", () => {
    const registry = createDefaultCheckRegistry();
    for (const id of [
        "access.forced-browsing",
        "access.idor",
        "access.methods",
        "access.mass-assignment",
    ]) {
        assert.ok(registry.has(id), `нет проверки ${id}`);
    }

    assert.equal(registry.get("access.forced-browsing").active, true);
    assert.equal(registry.get("access.idor").active, true);
    assert.equal(registry.get("access.methods").active, true);
    assert.equal(registry.get("access.mass-assignment").active, false);
    assert.equal(registry.get("access.mass-assignment").passive, true);
});

test("normalizeProfiles приводит строки и объекты к одному виду", () => {
    assert.deepEqual(
        normalizeProfiles([
            "guest",
            "user",
            { name: "admin", authenticated: true },
            { name: "anon", authenticated: false },
            "guest",
        ]),
        [
            { name: "guest", authenticated: false },
            { name: "user", authenticated: true },
            { name: "admin", authenticated: true },
            { name: "anon", authenticated: false },
        ]
    );
});
