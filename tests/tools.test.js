import test from "node:test";
import assert from "node:assert/strict";
import {
    escapeHtml,
    safeForRc,
    shannonEntropy,
    normalizeDomain,
    mapLimit,
    addFinding,
} from "../lib/tools.js";

test("escapeHtml нейтрализует HTML-инъекции", () => {
    assert.equal(
        escapeHtml('<script>alert("x")</script>'),
        "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;"
    );
    assert.equal(escapeHtml(null), "");
    assert.equal(escapeHtml("a & b"), "a &amp; b");
});

test("safeForRc не пропускает перевод строки и спецсимволы", () => {
    const payload = "nginx 1.0\nspawn /bin/sh\nsearch name:x; rm -rf /";
    const sanitized = safeForRc(payload);

    assert.ok(!sanitized.includes("\n"));
    assert.ok(!sanitized.includes(";"));
    assert.ok(!sanitized.includes("/bin/sh"));
    assert.ok(sanitized.length <= 64);
});

test("shannonEntropy различает случайные и повторяющиеся строки", () => {
    assert.ok(shannonEntropy("aaaaaaaaaaaaaaaa") < 1);
    assert.ok(shannonEntropy("a8Fk2mQ9xLp4Zt7R") > 3);
});

test("normalizeDomain принимает многоуровневые домены и URL", () => {
    assert.equal(normalizeDomain("example.com"), "example.com");
    assert.equal(normalizeDomain("https://Example.CO.UK/path"), "example.co.uk");
    assert.equal(normalizeDomain("sub.example.com."), "sub.example.com");
    assert.equal(normalizeDomain("not a domain"), null);
    assert.equal(normalizeDomain("http://"), null);
    assert.equal(normalizeDomain("example"), null);
});

test("mapLimit сохраняет порядок и ограничивает конкурентность", async () => {
    let active = 0;
    let maxActive = 0;

    const results = await mapLimit([1, 2, 3, 4, 5], 2, async (value) => {
        active += 1;
        maxActive = Math.max(maxActive, active);
        await new Promise((resolve) => setTimeout(resolve, 5));
        active -= 1;
        return value * 2;
    });

    assert.deepEqual(results, [2, 4, 6, 8, 10]);
    assert.ok(maxActive <= 2);
});

test("addFinding добавляет значения по умолчанию", () => {
    const summary = {};
    addFinding(summary, { title: "test", severity: "high" });

    assert.equal(summary.findings.length, 1);
    assert.equal(summary.findings[0].severity, "high");
    assert.equal(summary.findings[0].category, "other");
});
