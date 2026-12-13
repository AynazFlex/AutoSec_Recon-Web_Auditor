import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import {
    buildNotificationPayload,
    formatNotificationText,
    normalizeNotifyConfig,
    resolveNotifySettings,
    sendNotifications,
    sendTelegram,
    sendWebhook,
} from "../lib/notify.js";

const GENERATED_AT = "2026-12-13T00:00:00.000Z";

const SUMMARY = {
    domain: "example.com",
    findings: [
        {
            id: "checks.cors.reflected-credentials",
            title: "CORS отражает произвольный Origin с credentials",
            severity: "high",
            category: "checks",
            evidence:
                "https://example.com/?token=supersecret Authorization: Bearer abc",
            request: "GET /?token=supersecret HTTP/1.1",
            response: "HTTP/1.1 200 OK\nSet-Cookie: session=supersecret",
        },
        {
            id: "headers.csp.missing",
            title: "Отсутствует Content-Security-Policy",
            severity: "medium",
            category: "checks",
            evidence: "Ответ https://example.com не содержит CSP",
        },
    ],
};

const RETEST = {
    counts: { new: 1, open: 1, regressed: 0, fixed: 0, baseline: 1, current: 2 },
    baseline: { generatedAt: "2026-12-01T00:00:00.000Z", domain: "example.com" },
    new: [SUMMARY.findings[0]],
    open: [SUMMARY.findings[1]],
    regressed: [],
    fixed: [],
};

function listen(server) {
    return new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(0, "127.0.0.1", () => resolve(server.address().port));
    });
}

function close(server) {
    return new Promise((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
    });
}

function readBody(req) {
    return new Promise((resolve) => {
        let body = "";
        req.on("data", (chunk) => {
            body += chunk;
        });
        req.on("end", () => resolve(body));
    });
}

test("payload для уведомления не содержит evidence, request и response", () => {
    const payload = buildNotificationPayload({
        summary: SUMMARY,
        retest: RETEST,
        blocking: true,
        baseline: {
            created: false,
            known: 1,
            new: 1,
            regressed: 0,
            fixed: 0,
            generatedAt: "2026-12-01T00:00:00.000Z",
        },
        artifacts: {
            files: [{ kind: "html", path: "report.html", bytes: 42 }],
        },
        targetUrl: "https://example.com/?token=supersecret",
        generatedAt: GENERATED_AT,
    });

    assert.equal(payload.schemaVersion, "1.0");
    assert.equal(payload.event, "scan.completed");
    assert.equal(payload.status, "blocked");
    assert.equal(payload.blocking, true);
    assert.equal(payload.counts.total, 2);
    assert.equal(payload.counts.bySeverity.high, 1);
    assert.equal(payload.counts.bySeverity.medium, 1);
    assert.deepEqual(payload.retest, RETEST.counts);
    assert.equal(payload.findings.length, 2);
    assert.equal(payload.findings[0].id, "checks.cors.reflected-credentials");
    assert.equal(payload.findings[0].status, "new");
    assert.equal(payload.findings[1].status, "open");
    assert.equal(payload.artifacts[0].path, "report.html");
    assert.ok(!payload.target.url.includes("supersecret"));

    for (const finding of payload.findings) {
        assert.deepEqual(Object.keys(finding).sort(), [
            "category",
            "id",
            "severity",
            "status",
            "title",
        ]);
    }

    const serialized = JSON.stringify(payload);
    assert.ok(!serialized.includes("supersecret"));
    assert.ok(!serialized.includes("Set-Cookie"));
    assert.ok(!serialized.includes("Authorization"));
});

test("payload ограничивает число верхних находок", () => {
    const findings = Array.from({ length: 30 }, (_, index) => ({
        id: `finding.${index}`,
        title: `Находка ${index}`,
        severity: "low",
        category: "other",
    }));
    const payload = buildNotificationPayload({
        summary: { domain: "example.com", findings },
        maxFindings: 3,
        generatedAt: GENERATED_AT,
    });

    assert.equal(payload.counts.total, 30);
    assert.equal(payload.findings.length, 3);
});

test("resolveNotifySettings включает каналы из env и мержит заголовки", () => {
    const settings = resolveNotifySettings(
        { enabled: false, policy: "always" },
        {
            AUTOSEC_NOTIFY: "1",
            AUTOSEC_NOTIFY_POLICY: "blocking",
            AUTOSEC_WEBHOOK_URL: "https://hooks.example.test/autosec",
            AUTOSEC_WEBHOOK_HEADERS:
                '{"Authorization":"Bearer hook-secret","X-Trace":"ci"}',
            AUTOSEC_TELEGRAM_BOT_TOKEN: "123:abc",
            AUTOSEC_TELEGRAM_CHAT_ID: "-100200",
        }
    );

    assert.equal(settings.enabled, true);
    assert.equal(settings.policy, "blocking");
    assert.deepEqual(settings.channels, ["webhook", "telegram"]);
    assert.equal(
        settings.webhook.headers.Authorization,
        "Bearer hook-secret"
    );
    assert.equal(settings.webhook.headers["X-Trace"], "ci");
    assert.equal(settings.telegram.chatId, "-100200");
});

test("resolveNotifySettings не включает уведомления без каналов и чистит заголовки", () => {
    const disabled = resolveNotifySettings(
        { enabled: true },
        { AUTOSEC_NOTIFY: "1" }
    );
    assert.equal(disabled.enabled, false);
    assert.deepEqual(disabled.channels, []);

    const normalized = normalizeNotifyConfig({
        policy: "unknown",
        timeoutMs: 999999,
        maxFindings: 0,
        webhook: {
            url: "https://hooks.example.test/x",
            headers: {
                "X-Ok": "value",
                "Bad\nName": "value",
                "X-CRLF": "line\r\nInjected: 1",
            },
        },
    });
    assert.equal(normalized.policy, "blocking");
    assert.equal(normalized.timeoutMs, 60 * 1000);
    assert.equal(normalized.maxFindings, 1);
    assert.deepEqual(normalized.webhook.headers, { "X-Ok": "value" });
});

test("sendWebhook отправляет JSON и не раскрывает URL в ошибках", async () => {
    const received = [];
    const server = http.createServer(async (req, res) => {
        received.push({
            method: req.method,
            headers: req.headers,
            body: await readBody(req),
        });
        res.writeHead(204);
        res.end();
    });

    try {
        const port = await listen(server);
        const url = `http://127.0.0.1:${port}/notify`;
        const payload = { event: "scan.completed", blocking: true };

        const result = await sendWebhook(
            { url, headers: { "X-Trace": "ci" } },
            payload
        );
        assert.equal(result.ok, true);
        assert.equal(received.length, 1);
        assert.equal(received[0].method, "POST");
        assert.equal(received[0].headers["content-type"], "application/json");
        assert.equal(received[0].headers["x-trace"], "ci");
        assert.match(received[0].headers["user-agent"], /AutoSecRecon/);
        assert.deepEqual(JSON.parse(received[0].body), payload);
    } finally {
        await close(server);
    }

    const broken = http.createServer((_req, res) => {
        res.writeHead(500);
        res.end("nope");
    });
    try {
        const port = await listen(broken);
        await assert.rejects(
            () =>
                sendWebhook(
                    { url: `http://127.0.0.1:${port}/secret-token-path` },
                    { a: 1 }
                ),
            (err) => {
                assert.equal(err.message, "webhook HTTP 500");
                assert.ok(!err.message.includes("secret-token-path"));
                return true;
            }
        );
    } finally {
        await close(broken);
    }
});

test("sendTelegram использует sendMessage без parse_mode и не раскрывает токен", async () => {
    const calls = [];
    const fakeFetch = async (url, options) => {
        calls.push({ url, options });
        return { ok: true, status: 200 };
    };

    const result = await sendTelegram(
        { botToken: "123:secret-token", chatId: "-100200" },
        "Текст уведомления",
        { fetchImpl: fakeFetch }
    );

    assert.equal(result.ok, true);
    assert.equal(calls.length, 1);
    assert.equal(
        calls[0].url,
        "https://api.telegram.org/bot123%3Asecret-token/sendMessage"
    );
    const body = JSON.parse(calls[0].options.body);
    assert.equal(body.chat_id, "-100200");
    assert.equal(body.text, "Текст уведомления");
    assert.equal(body.parse_mode, undefined);
    assert.equal(body.disable_web_page_preview, true);

    await assert.rejects(
        () =>
            sendTelegram(
                { botToken: "123:secret-token", chatId: "1" },
                "text",
                {
                    fetchImpl: async () => ({ ok: false, status: 401 }),
                }
            ),
        (err) => {
            assert.equal(err.message, "telegram HTTP 401");
            assert.ok(!err.message.includes("secret-token"));
            return true;
        }
    );
});

test("sendNotifications соблюдает policy blocking/always и ошибки каналов", async () => {
    const payloadOk = buildNotificationPayload({
        summary: { domain: "example.com", findings: [] },
        blocking: false,
        generatedAt: GENERATED_AT,
    });

    const skipped = await sendNotifications(
        {
            enabled: true,
            policy: "blocking",
            webhook: { url: "http://127.0.0.1:1/never" },
        },
        payloadOk
    );
    assert.equal(skipped.results.length, 0);
    assert.equal(skipped.skipped[0].reason, "policy");

    const disabled = await sendNotifications(
        { enabled: false, policy: "always" },
        payloadOk
    );
    assert.equal(disabled.enabled, false);
    assert.equal(disabled.skipped[0].reason, "disabled");

    const calls = [];
    const always = await sendNotifications(
        {
            enabled: true,
            policy: "always",
            webhook: { url: "https://hooks.example.test/x" },
            telegram: { botToken: "1:a", chatId: "1" },
        },
        payloadOk,
        {
            fetchImpl: async (url) => {
                calls.push(url);
                if (url.includes("api.telegram.org")) {
                    return { ok: false, status: 500 };
                }
                return { ok: true, status: 204 };
            },
        }
    );

    assert.equal(calls.length, 2);
    assert.deepEqual(always.delivered, ["webhook"]);
    assert.deepEqual(always.failed, ["telegram"]);
    assert.equal(always.results[1].error, "telegram HTTP 500");
});

test("formatNotificationText содержит статус и обрезается по лимиту", () => {
    const payload = buildNotificationPayload({
        summary: SUMMARY,
        retest: RETEST,
        blocking: true,
        artifacts: {
            files: [
                { kind: "html", path: "report.html", bytes: 1 },
                { kind: "json", path: "findings.json", bytes: 2 },
            ],
        },
        generatedAt: GENERATED_AT,
    });
    const text = formatNotificationText(payload);

    assert.match(text, /BLOCKED: example\.com/);
    assert.match(text, /Ретест: new 1/);
    assert.match(text, /checks\.cors\.reflected-credentials|CORS/);
    assert.match(text, /report\.html/);

    const longPayload = buildNotificationPayload({
        summary: {
            domain: "example.com",
            findings: Array.from({ length: 30 }, (_, index) => ({
                id: `finding.${index}`,
                title: "Очень длинная находка ".repeat(20),
                severity: "low",
                category: "other",
            })),
        },
        maxFindings: 30,
        generatedAt: GENERATED_AT,
    });
    const truncated = formatNotificationText(longPayload, { maxLength: 120 });
    assert.equal(truncated.length <= 120, true);
    assert.match(truncated, /…$/);
});
