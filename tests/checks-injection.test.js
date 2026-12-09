import test from "node:test";
import assert from "node:assert/strict";
import {
    createCheckRegistry,
    createDefaultCheckRegistry,
    runChecks,
} from "../lib/checks/index.js";
import { XSS_CHECK } from "../lib/checks/xss.js";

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

async function runXss(handler, options = {}) {
    const client = fakeClient(handler);
    const result = await runChecks({
        registry: createCheckRegistry([XSS_CHECK]),
        httpClient: client,
        baseUrl: BASE,
        inventory: options.inventory ?? null,
        active: options.active === true,
        maxRequestsPerCheck: options.maxRequestsPerCheck || 20,
        rate: 0,
    });
    return { result, checkResult: result.results[0], client };
}

function htmlResponse(body) {
    return {
        status: 200,
        headers: { "content-type": "text/html; charset=utf-8" },
        data: body,
    };
}

function escapeHtml(value) {
    return String(value)
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll('"', "&quot;")
        .replaceAll("'", "&#39;");
}

const inventory = {
    parameters: [
        {
            url: `${BASE}/search?q=hello`,
            names: ["q"],
        },
    ],
};

test("reflected XSS подтверждается только при неэкранированном отражении", async () => {
    const reflected = await runXss(
        (url) => {
            const value = new URL(url).searchParams.get("q");
            return htmlResponse(
                `<html><body><p>Результат: ${value}</p></body></html>`
            );
        },
        { inventory, active: true }
    );

    assert.equal(reflected.checkResult.status, "completed");
    assert.equal(reflected.checkResult.findings.length, 1);
    const finding = reflected.checkResult.findings[0];
    assert.ok(finding.id.startsWith("checks.xss."));
    assert.equal(finding.severity, "high");
    assert.equal(finding.category, "checks");
    assert.ok(finding.evidence.includes("<svg/onload=alert(1)>"));
    assert.ok(finding.response.startsWith("HTTP 200; matched: autosec_"));
    assert.ok(finding.response.includes("<svg/onload=alert(1)>"));
    assert.ok(finding.request.startsWith("GET "));
    assert.ok(reflected.client.requests[0].url.includes("%3Csvg"));
    assert.ok(
        reflected.checkResult.evidence.some(
            (entry) => entry.status === 200
        )
    );

    const escaped = await runXss(
        (url) => {
            const value = new URL(url).searchParams.get("q");
            return htmlResponse(
                `<html><body><p>Результат: ${escapeHtml(value)}</p></body></html>`
            );
        },
        { inventory, active: true }
    );
    assert.equal(escaped.checkResult.findings.length, 0);
    assert.ok(escaped.checkResult.notes[0].includes("Проверено параметров: 1"));
});

test("XSS-проверка пропускается без --active и не делает запросов", async () => {
    const { checkResult, client } = await runXss(
        () => {
            throw new Error("не должно быть запросов");
        },
        { inventory, active: false }
    );

    assert.equal(checkResult.status, "skipped");
    assert.equal(client.requests.length, 0);
    assert.equal(checkResult.reason, "требуется --active");
});

test("XSS-проверка игнорирует не-HTML ответы и отсутствие кандидатов", async () => {
    const json = await runXss(
        (url) => {
            const value = new URL(url).searchParams.get("q");
            return {
                status: 200,
                headers: { "content-type": "application/json" },
                data: JSON.stringify({ q: value }),
            };
        },
        { inventory, active: true }
    );
    assert.equal(json.checkResult.findings.length, 0);
    assert.ok(json.checkResult.notes[0].includes("не-HTML"));

    const empty = await runXss(() => htmlResponse(""), {
        inventory: { parameters: [] },
        active: true,
    });
    assert.equal(empty.checkResult.findings.length, 0);
    assert.equal(empty.client.requests.length, 0);
    assert.ok(empty.checkResult.notes[0].includes("не найдены"));
});

test("XSS-проверка соблюдает лимит запросов на проверку", async () => {
    const multi = {
        parameters: [
            { url: `${BASE}/a?q=1`, names: ["q"] },
            { url: `${BASE}/b?q=1`, names: ["q"] },
            { url: `${BASE}/c?q=1`, names: ["q"] },
        ],
    };

    const { checkResult, client } = await runXss(
        () => htmlResponse("<html><body>ok</body></html>"),
        { inventory: multi, active: true, maxRequestsPerCheck: 2 }
    );

    assert.equal(client.requests.length, 2);
    assert.equal(checkResult.status, "completed");
    assert.equal(checkResult.requests, 2);
});

test("реестр по умолчанию содержит активную XSS-проверку", () => {
    const registry = createDefaultCheckRegistry();
    const check = registry.get("xss.reflected");
    assert.ok(check);
    assert.equal(check.active, true);
    assert.equal(check.passive, false);
});
