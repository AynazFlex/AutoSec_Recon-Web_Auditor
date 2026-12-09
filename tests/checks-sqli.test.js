import test from "node:test";
import assert from "node:assert/strict";
import {
    createCheckRegistry,
    createDefaultCheckRegistry,
    runChecks,
} from "../lib/checks/index.js";
import {
    SQLI_ERROR_CHECK,
    createSqliTimeCheck,
} from "../lib/checks/sqli.js";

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
        active: options.active === true,
        maxRequestsPerCheck: options.maxRequestsPerCheck || 20,
        timeoutMs: options.timeoutMs || 15_000,
        rate: 0,
    });
    return { result, checkResult: result.results[0], client };
}

function html(body = "<html><body>ok</body></html>") {
    return {
        status: 200,
        headers: { "content-type": "text/html; charset=utf-8" },
        data: body,
    };
}

const inventory = {
    parameters: [
        {
            url: `${BASE}/item?id=1`,
            names: ["id"],
        },
    ],
};

test("error-based SQLi подтверждается сигнатурой ошибки и повтором", async () => {
    const { checkResult, client } = await runOne(
        SQLI_ERROR_CHECK,
        (url) => {
            const id = new URL(url).searchParams.get("id");
            if (id !== "1" && /['"]/.test(id)) {
                return html(
                    "<html><body>You have an error in your SQL syntax; check the manual near 'x'</body></html>"
                );
            }
            return html();
        },
        { inventory, active: true }
    );

    assert.equal(checkResult.status, "completed");
    assert.equal(checkResult.findings.length, 1);
    const finding = checkResult.findings[0];
    assert.ok(finding.id.startsWith("checks.sqli.error."));
    assert.equal(finding.severity, "high");
    assert.equal(finding.confidence, "high");
    assert.ok(finding.evidence.includes("SQL error"));
    assert.ok(finding.evidence.includes("mysql-syntax"));
    assert.ok(finding.request.startsWith("GET "));
    assert.ok(finding.response.startsWith("HTTP 200"));
    assert.equal(client.requests.length, 3, "baseline + payload + подтверждение");
});

test("error-based SQLi не срабатывает без сигнатуры и при ошибке в baseline", async () => {
    const normal = await runOne(SQLI_ERROR_CHECK, () => html(), {
        inventory,
        active: true,
    });
    assert.equal(normal.checkResult.findings.length, 0);
    assert.equal(normal.client.requests.length, 4, "baseline + 3 payload'а");
    assert.ok(normal.checkResult.notes[0].includes("Проверено payload'ов: 3"));

    const baselineError = await runOne(
        SQLI_ERROR_CHECK,
        () =>
            html(
                "<html><body>SQLSTATE[42000]: syntax error or access violation</body></html>"
            ),
        { inventory, active: true }
    );
    assert.equal(baselineError.checkResult.findings.length, 0);
    assert.equal(baselineError.client.requests.length, 1);
    assert.ok(
        baselineError.checkResult.notes.some((note) =>
            note.includes("baseline")
        )
    );
});

test("error-based SQLi уважает лимит запросов и --active", async () => {
    const limited = await runOne(SQLI_ERROR_CHECK, () => html(), {
        inventory,
        active: true,
        maxRequestsPerCheck: 1,
    });
    assert.equal(limited.checkResult.status, "completed");
    assert.equal(limited.client.requests.length, 1);
    assert.equal(limited.checkResult.findings.length, 0);

    const skipped = await runOne(
        SQLI_ERROR_CHECK,
        () => {
            throw new Error("не должно быть запросов");
        },
        { inventory, active: false }
    );
    assert.equal(skipped.checkResult.status, "skipped");
    assert.equal(skipped.client.requests.length, 0);
});

test("time-based SQLi подтверждается повторной задержкой", async () => {
    const check = createSqliTimeCheck({
        thresholdMs: 40,
        payloads: [
            {
                db: "test-db",
                payload: "' AND SLEEP(0.1)-- -",
                delayMs: 100,
            },
        ],
    });

    const delayed = await runOne(
        check,
        async (url) => {
            const id = new URL(url).searchParams.get("id");
            if (id && id.includes("SLEEP")) {
                await new Promise((resolve) => setTimeout(resolve, 80));
            }
            return html();
        },
        { inventory, active: true }
    );

    assert.equal(delayed.checkResult.status, "completed");
    assert.equal(delayed.checkResult.findings.length, 1);
    const finding = delayed.checkResult.findings[0];
    assert.ok(finding.id.startsWith("checks.sqli.time."));
    assert.equal(finding.severity, "high");
    assert.equal(finding.confidence, "medium");
    assert.ok(finding.evidence.includes("baseline"));
    assert.ok(finding.response.includes("payload"));
    assert.equal(delayed.client.requests.length, 3, "baseline + payload + повтор");

    const fast = await runOne(check, () => html(), {
        inventory,
        active: true,
    });
    assert.equal(fast.checkResult.findings.length, 0);
    assert.equal(fast.client.requests.length, 2, "baseline + payload");
    assert.ok(fast.checkResult.notes[0].includes("time-payload"));
});

test("реестр по умолчанию содержит активные SQLi-проверки", () => {
    const registry = createDefaultCheckRegistry();
    for (const id of ["sqli.error", "sqli.time"]) {
        const check = registry.get(id);
        assert.ok(check, `нет проверки ${id}`);
        assert.equal(check.active, true);
        assert.equal(check.passive, false);
    }
    assert.ok(registry.has("xss.reflected"));
});
