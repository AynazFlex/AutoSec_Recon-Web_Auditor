import test from "node:test";
import assert from "node:assert/strict";
import {
    createCheckRegistry,
    createDefaultCheckRegistry,
    runChecks,
} from "../lib/checks/index.js";
import { LFI_TRAVERSAL_CHECK } from "../lib/checks/lfi.js";
import { createSsrfCheck } from "../lib/checks/ssrf.js";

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

function text(body, status = 200) {
    return {
        status,
        headers: { "content-type": "text/plain; charset=utf-8" },
        data: body,
    };
}

function html(body = "<html><body>ok</body></html>") {
    return {
        status: 200,
        headers: { "content-type": "text/html; charset=utf-8" },
        data: body,
    };
}

const PASSWD =
    "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n";

const lfiInventory = {
    parameters: [
        {
            url: `${BASE}/download?file=notes.txt`,
            names: ["file"],
        },
    ],
};

test("path traversal/LFI подтверждается содержимым файла и повтором", async () => {
    const { checkResult, client } = await runOne(
        LFI_TRAVERSAL_CHECK,
        (url) => {
            const value = new URL(url).searchParams.get("file") || "";
            if (value.includes("etc/passwd")) return text(PASSWD);
            return text("notes");
        },
        { inventory: lfiInventory, active: true }
    );

    assert.equal(checkResult.status, "completed");
    assert.equal(checkResult.findings.length, 1);
    const finding = checkResult.findings[0];
    assert.ok(finding.id.startsWith("checks.lfi.traversal."));
    assert.equal(finding.severity, "high");
    assert.equal(finding.confidence, "high");
    assert.ok(finding.evidence.includes("unix-passwd"));
    assert.ok(finding.evidence.includes("root:x:0:0"));
    assert.ok(finding.request.startsWith("GET "));
    assert.equal(
        client.requests.length,
        3,
        "baseline + payload + подтверждение"
    );
});

test("LFI не срабатывает без сигнатуры и пропускает baseline с файлом", async () => {
    const normal = await runOne(LFI_TRAVERSAL_CHECK, () => text("notes"), {
        inventory: lfiInventory,
        active: true,
    });
    assert.equal(normal.checkResult.findings.length, 0);
    assert.equal(
        normal.client.requests.length,
        5,
        "baseline + 4 payload'а"
    );

    const baseline = await runOne(
        LFI_TRAVERSAL_CHECK,
        () => text(PASSWD),
        { inventory: lfiInventory, active: true }
    );
    assert.equal(baseline.checkResult.findings.length, 0);
    assert.equal(baseline.client.requests.length, 1);
    assert.ok(
        baseline.checkResult.notes.some((note) =>
            note.includes("baseline")
        )
    );
});

test("LFI уважает лимит запросов и --active", async () => {
    const limited = await runOne(LFI_TRAVERSAL_CHECK, () => text("notes"), {
        inventory: lfiInventory,
        active: true,
        maxRequestsPerCheck: 1,
    });
    assert.equal(limited.checkResult.status, "completed");
    assert.equal(limited.client.requests.length, 1);

    const skipped = await runOne(
        LFI_TRAVERSAL_CHECK,
        () => {
            throw new Error("не должно быть запросов");
        },
        { inventory: lfiInventory, active: false }
    );
    assert.equal(skipped.checkResult.status, "skipped");
    assert.equal(skipped.client.requests.length, 0);
});

const ssrfInventory = {
    parameters: [
        {
            url: `${BASE}/fetch?url=https%3A%2F%2Fexample.test%2F`,
            names: ["url"],
        },
    ],
};

test("SSRF подтверждается фактическим OOB-callback", async () => {
    const check = createSsrfCheck({
        waitMs: 400,
        pollIntervalMs: 20,
        maxCandidates: 1,
    });

    const { checkResult, client } = await runOne(
        check,
        async (url) => {
            const value = new URL(url).searchParams.get("url") || "";
            if (/^https?:\/\//i.test(value)) {
                await fetch(value);
            }
            return html("<html><body>fetched</body></html>");
        },
        { inventory: ssrfInventory, active: true }
    );

    assert.equal(checkResult.status, "completed");
    assert.equal(checkResult.findings.length, 1);
    const finding = checkResult.findings[0];
    assert.ok(finding.id.startsWith("checks.ssrf.oob."));
    assert.equal(finding.severity, "high");
    assert.equal(finding.confidence, "high");
    assert.ok(finding.evidence.includes("callback получен"));
    assert.ok(finding.evidence.includes("/ssrf/"));
    assert.ok(finding.response.includes("OOB callback"));
    assert.equal(client.requests.length, 1);
});

test("SSRF не считает отражение URL или отсутствие callback находкой", async () => {
    const check = createSsrfCheck({
        waitMs: 250,
        pollIntervalMs: 20,
        maxCandidates: 1,
    });

    const reflected = await runOne(
        check,
        (url) => {
            const value = new URL(url).searchParams.get("url") || "";
            return html(`<html><body>${value}</body></html>`);
        },
        { inventory: ssrfInventory, active: true }
    );
    assert.equal(reflected.checkResult.findings.length, 0);
    assert.equal(reflected.client.requests.length, 1);
    assert.ok(
        reflected.checkResult.notes.some((note) =>
            note.includes("callback'ов: 0")
        )
    );
});

test("SSRF уважает --active и лимит запросов", async () => {
    const check = createSsrfCheck({
        waitMs: 100,
        pollIntervalMs: 10,
        maxCandidates: 2,
    });

    const skipped = await runOne(
        check,
        () => {
            throw new Error("не должно быть запросов");
        },
        { inventory: ssrfInventory, active: false }
    );
    assert.equal(skipped.checkResult.status, "skipped");
    assert.equal(skipped.client.requests.length, 0);

    const multi = {
        parameters: [
            { url: `${BASE}/a?url=x`, names: ["url"] },
            { url: `${BASE}/b?url=x`, names: ["url"] },
        ],
    };
    const limited = await runOne(check, () => html(), {
        inventory: multi,
        active: true,
        maxRequestsPerCheck: 1,
    });
    assert.equal(limited.checkResult.findings.length, 0);
    assert.equal(limited.client.requests.length, 1);
});

test("реестр по умолчанию содержит LFI и SSRF-проверки", () => {
    const registry = createDefaultCheckRegistry();
    for (const id of ["lfi.traversal", "ssrf.oob"]) {
        const check = registry.get(id);
        assert.ok(check, `нет проверки ${id}`);
        assert.equal(check.active, true);
        assert.equal(check.passive, false);
    }
});
