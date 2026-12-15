import test from "node:test";
import assert from "node:assert/strict";
import {
    createEvidenceCollector,
    isSensitiveHeader,
    normalizePoc,
    normalizeScreenshot,
    normalizeScreenshots,
    redactFinding,
    redactText,
    redactUrl,
    sanitizeHeaders,
} from "../lib/evidence.js";
import { normalizeFinding } from "../lib/finding.js";
import { renderReport } from "../lib/report.js";

const PNG_1X1 =
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";

test("sanitizeHeaders маскирует секретные заголовки и не портит остальные", () => {
    assert.equal(isSensitiveHeader("Authorization"), true);
    assert.equal(isSensitiveHeader("SET-COOKIE"), true);
    assert.equal(isSensitiveHeader("X-Client-Secret"), true);
    assert.equal(isSensitiveHeader("X-Content-Type-Options"), false);

    assert.deepEqual(
        sanitizeHeaders({
            Authorization: "Bearer secret",
            Cookie: "sid=1",
            "Set-Cookie": ["sid=1; HttpOnly", "theme=dark"],
            "X-Api-Key": "key",
            "X-Auth-Token": "token",
            "X-Content-Type-Options": "nosniff",
            "X-Custom": ["a", "b"],
        }),
        {
            authorization: "[redacted]",
            cookie: "[redacted]",
            "set-cookie": "[redacted]",
            "x-api-key": "[redacted]",
            "x-auth-token": "[redacted]",
            "x-content-type-options": "nosniff",
            "x-custom": "a, b",
        }
    );

    assert.deepEqual(
        sanitizeHeaders({
            Location: "https://example.test/cb?token=abc&state=ok",
        }),
        { location: "https://example.test/cb?token=[redacted]&state=ok" }
    );

    assert.deepEqual(
        sanitizeHeaders({ toJSON: () => ({ Cookie: "sid=1" }) }),
        { cookie: "[redacted]" }
    );
});

test("redactUrl маскирует userinfo и секретные query/hash-параметры", () => {
    const url = redactUrl(
        "https://user:pass@example.com/path?token=abc&access_token=def&x=1#access_token=ghi"
    );

    assert.equal(
        url,
        "https://[redacted]:[redacted]@example.com/path?token=[redacted]&access_token=[redacted]&x=1#access_token=[redacted]"
    );
    assert.equal(
        redactUrl("/relative?password=hunter2&user=admin"),
        "/relative?password=[redacted]&user=admin"
    );
    assert.equal(
        redactUrl(
            "https://e.test/?authToken=abc&accessToken=def&private_key=ghi&page=1"
        ),
        "https://e.test/?authToken=[redacted]&accessToken=[redacted]&private_key=[redacted]&page=1"
    );
    assert.equal(redactUrl(""), "");
    assert.ok(!redactUrl("not a url?token=abc").includes("abc"));
});

test("redactText маскирует JS-присваивания, Telegram-токены и не ломается на повторе", () => {
    const key = "aZ9xQ2mN7pL4kR8tW1vB6yC3";
    const telegram = "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi";
    const input = [
        `token = "${key}"`,
        `const apiKey = "${key}";`,
        `secret: '${key}'`,
        'apiKey": "0123456789abcdef0123"',
        `const bot = "${telegram}";`,
        "Token abc",
        "signature etc-passwd: root:x:0:0",
    ].join("\n");

    const redacted = redactText(input);

    assert.ok(!redacted.includes(key), "ключ не должен оставаться в тексте");
    assert.ok(
        !redacted.includes("0123456789abcdef0123"),
        "фрагмент без открывающей кавычки тоже маскируется"
    );
    assert.ok(!redacted.includes(telegram), "Telegram-токен маскируется");
    assert.ok(redacted.includes("[redacted-telegram-token]"));
    assert.ok(redacted.includes('token = "[redacted]"'));
    assert.ok(redacted.includes("Token [redacted]"));
    assert.ok(redacted.includes("signature etc-passwd: root:x:0:0"));
    assert.equal(redactText(redacted), redacted, "redaction идемпотентна");
});

test("redactText маскирует токены, cookie, JWT и PII, но не портит evidence", () => {
    const input = [
        "Authorization: Bearer abcdef123456",
        "Cookie: sid=super-secret; theme=dark",
        "password=hunter2&user=admin",
        '{"token":"abc","email":"user@example.com","note":"lodash@4.17.20"}',
        "root:x:0:0:root:/root:/bin/bash",
        "contact +1 (202) 555-0123 or 202-555-0123",
        "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature",
        "signature etc-passwd: root:x:0:0",
    ].join("\n");

    const redacted = redactText(input);

    assert.ok(redacted.includes("Authorization: [redacted]"));
    assert.ok(redacted.includes("Cookie: [redacted]"));
    assert.ok(redacted.includes("password=[redacted]&user=admin"));
    assert.ok(redacted.includes('"token":"[redacted]"'));
    assert.ok(redacted.includes("[redacted-email]"));
    assert.ok(redacted.includes("lodash@4.17.20"));
    assert.ok(redacted.includes("root:x:0:0:root:/root:/bin/bash"));
    assert.ok(redacted.includes("[redacted-phone]"));
    assert.ok(redacted.includes("[redacted-jwt]"));
    assert.ok(redacted.includes("signature etc-passwd: root:x:0:0"));
    assert.ok(!redacted.includes("abcdef123456"));
    assert.ok(!redacted.includes("super-secret"));
    assert.ok(!redacted.includes("hunter2"));
    assert.ok(!redacted.includes("user@example.com"));

    assert.equal(redactText(redacted), redacted, "redaction идемпотентна");
    assert.equal(redactText(null), "");
    assert.equal(redactText(42), "42");
});

test("redactText скрывает приватные ключи и AWS-ключи", () => {
    const text = [
        "-----BEGIN RSA PRIVATE KEY-----",
        "MIIEowIBAAKCAQEAsecret",
        "-----END RSA PRIVATE KEY-----",
        "aws AKIAIOSFODNN7EXAMPLE",
    ].join("\n");
    const redacted = redactText(text);

    assert.ok(redacted.includes("[redacted-private-key]"));
    assert.ok(!redacted.includes("MIIEowIBAAKCAQEAsecret"));
    assert.ok(!redacted.includes("AKIAIOSFODNN7EXAMPLE"));
});

test("redactFinding не мутирует находку и маскирует артефакты", () => {
    const finding = {
        id: "x",
        title: "T",
        evidence: "token=abc",
        request: "GET /?password=hunter2",
        response: "Cookie: sid=1",
        poc: "curl -H 'Authorization: Bearer abc'",
        screenshots: [
            { name: "shot", mediaType: "image/png", data: PNG_1X1 },
            { name: "svg", mediaType: "image/svg+xml", data: "PHN2Zz4=" },
        ],
    };

    const redacted = redactFinding(finding);

    assert.equal(finding.evidence, "token=abc");
    assert.equal(finding.poc, "curl -H 'Authorization: Bearer abc'");
    assert.equal(redacted.evidence, "token=[redacted]");
    assert.equal(redacted.request, "GET /?password=[redacted]");
    assert.equal(redacted.response, "Cookie: [redacted]");
    assert.ok(redacted.poc.includes("[redacted]"));
    assert.equal(redacted.screenshots.length, 1);
    assert.equal(redacted.screenshots[0].mediaType, "image/png");
});

test("normalizeScreenshot принимает только безопасные изображения в лимите", () => {
    const png = normalizeScreenshot({
        name: "login",
        data: `data:image/png;base64,${PNG_1X1}`,
    });
    assert.ok(png);
    assert.equal(png.name, "login");
    assert.equal(png.mediaType, "image/png");
    assert.equal(png.bytes > 0, true);
    assert.match(png.sha256, /^[a-f0-9]{64}$/);

    assert.equal(
        normalizeScreenshot({
            mediaType: "image/svg+xml",
            data: "PHN2Zz48c2NyaXB0PmFsZXJ0KDEpPC9zY3JpcHQ+PC9zdmc+",
        }),
        null,
        "SVG не должен попадать в отчёт"
    );
    assert.equal(
        normalizeScreenshot({ mediaType: "image/png", data: "not base64!" }),
        null
    );
    assert.equal(
        normalizeScreenshot(
            { mediaType: "image/png", data: Buffer.alloc(20).toString("base64") },
            { maxScreenshotBytes: 5 }
        ),
        null
    );

    const many = normalizeScreenshots(
        Array.from({ length: 5 }, (_, index) => ({
            name: `shot-${index}`,
            mediaType: "image/png",
            data: PNG_1X1,
        })),
        { maxScreenshots: 2 }
    );
    assert.equal(many.length, 2);
});

test("normalizePoc принимает строку/объект и маскирует секреты", () => {
    assert.equal(
        normalizePoc("curl https://example.test/?token=abc"),
        "curl https://example.test/?token=[redacted]"
    );
    assert.equal(
        normalizePoc({ command: "curl -H 'Authorization: Bearer abc'" }),
        "curl -H 'Authorization: [redacted]'"
    );
    assert.equal(normalizePoc({ text: "" }), "");
    assert.equal(normalizePoc(undefined), "");
});

test("evidence collector маскирует URL, заголовки и тела", () => {
    const collector = createEvidenceCollector({
        maxBodyBytes: 80,
        maxEntries: 2,
    });

    const entry = collector.add({
        method: "post",
        url: "https://example.test/cb?token=abc&x=1",
        status: "200",
        durationMs: "-5",
        requestHeaders: { Cookie: "sid=1", "Content-Type": "application/json" },
        responseHeaders: { "Set-Cookie": "sid=1", "X-Test": "ok" },
        body: "Authorization: Bearer abcdef token=abc",
        requestBody: '{"password":"hunter2"}',
        poc: "curl /?api_key=abc",
        screenshots: [{ name: "shot", mediaType: "image/png", data: PNG_1X1 }],
    });

    assert.equal(entry.method, "POST");
    assert.equal(entry.url, "https://example.test/cb?token=[redacted]&x=1");
    assert.equal(entry.status, 200);
    assert.equal(entry.durationMs, 0);
    assert.equal(entry.requestHeaders.cookie, "[redacted]");
    assert.equal(entry.requestHeaders["content-type"], "application/json");
    assert.equal(entry.responseHeaders["set-cookie"], "[redacted]");
    assert.ok(entry.body.includes("[redacted]"));
    assert.ok(!entry.body.includes("abcdef"));
    assert.ok(!entry.body.includes("token=abc"));
    assert.equal(entry.requestBody, '{"password":"[redacted]"}');
    assert.equal(entry.poc, "curl /?api_key=[redacted]");
    assert.equal(entry.screenshots.length, 1);

    const minimal = collector.add({ status: 204 });
    assert.equal(minimal.body, "");
    assert.equal("requestBody" in minimal, false);
    assert.equal("poc" in minimal, false);
    assert.equal("screenshots" in minimal, false);

    assert.equal(collector.add({ status: 500 }), null);
    assert.equal(collector.size, 2);
});

test("normalizeFinding проходит evidence/request/response/poc через redaction", () => {
    const finding = normalizeFinding({
        title: "T",
        evidence: "token=abc",
        request: "GET /?password=hunter2",
        response: "Cookie: sid=1",
        poc: "curl -H 'Authorization: Bearer abc'",
        screenshots: [
            { name: "shot", mediaType: "image/png", data: PNG_1X1 },
        ],
    });

    assert.equal(finding.evidence, "token=[redacted]");
    assert.equal(finding.request, "GET /?password=[redacted]");
    assert.equal(finding.response, "Cookie: [redacted]");
    assert.ok(finding.poc.includes("[redacted]"));
    assert.equal(finding.screenshots.length, 1);

    assert.deepEqual(normalizeFinding(finding), finding, "идемпотентность");
});

test("отчёт показывает request/response, PoC и скриншоты в экранированном виде", () => {
    const finding = normalizeFinding({
        id: "proof",
        title: "Proof",
        severity: "high",
        category: "checks",
        evidence: "HTTP 200",
        request: "GET /?password=hunter2 HTTP/1.1\nHost: example.test",
        response: "HTTP/1.1 200 OK\nSet-Cookie: sid=1",
        poc: "curl -H 'Authorization: Bearer secret' https://example.test/",
        screenshots: [
            { name: "shot", mediaType: "image/png", data: PNG_1X1 },
        ],
    });

    const html = renderReport({ domain: "example.test", findings: [finding] });

    assert.ok(html.includes("Доказательства"));
    assert.ok(html.includes("Request"));
    assert.ok(html.includes("Response"));
    assert.ok(html.includes("PoC"));
    assert.ok(html.includes("password=[redacted]"));
    assert.ok(html.includes("Set-Cookie: [redacted]"));
    assert.ok(html.includes("[redacted]"));
    assert.ok(!html.includes("hunter2"));
    assert.ok(!html.includes("Bearer secret"));
    assert.ok(html.includes(`data:image/png;base64,${PNG_1X1}`));
    assert.ok(html.includes("shot"));
});
