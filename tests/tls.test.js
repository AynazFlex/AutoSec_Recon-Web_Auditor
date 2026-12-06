import test from "node:test";
import assert from "node:assert/strict";
import {
    buildTlsTargets,
    classifyTlsError,
    buildTlsFindings,
} from "../lib/tls.js";
import { createScope } from "../lib/scope.js";

test("buildTlsTargets добавляет apex и дедуплицирует живые хосты", () => {
    const targets = buildTlsTargets(
        "https://example.com",
        [
            "https://api.example.com [200]",
            "http://api.example.com [301]",
            "http://shop.example.com:8080/path [200]",
            "некорректная строка",
        ],
        25
    );

    assert.deepEqual(
        targets.map((target) => target.url),
        [
            "https://example.com",
            "https://api.example.com",
            "https://shop.example.com:8080",
        ]
    );
    assert.equal(targets[1].hostname, "api.example.com");
    assert.equal(targets[2].host, "shop.example.com:8080");
});

test("buildTlsTargets соблюдает лимит хостов", () => {
    const targets = buildTlsTargets(
        "https://example.com",
        [
            "https://a.example.com",
            "https://b.example.com",
            "https://c.example.com",
        ],
        2
    );

    assert.equal(targets.length, 2);
    assert.deepEqual(
        targets.map((target) => target.hostname),
        ["example.com", "a.example.com"]
    );
});

test("buildTlsTargets отбрасывает хосты вне scope до лимита", () => {
    const scope = createScope({ domain: "example.com" });
    const targets = buildTlsTargets(
        "https://example.com",
        [
            "https://evil.com",
            "https://api.example.com",
            "https://example.com.evil.com",
            "https://b.example.com",
        ],
        2,
        scope
    );

    assert.deepEqual(
        targets.map((target) => target.url),
        ["https://example.com", "https://api.example.com"]
    );
});

test("classifyTlsError различает сертификат, сеть и прочие ошибки", () => {
    assert.equal(classifyTlsError("CERT_HAS_EXPIRED"), "certificate");
    assert.equal(
        classifyTlsError("ERR_TLS_CERT_ALTNAME_INVALID"),
        "certificate"
    );
    assert.equal(classifyTlsError("ECONNREFUSED"), "network");
    assert.equal(classifyTlsError("ERR_STREAM_PREMATURE_CLOSE"), "other");
});

test("buildTlsFindings формирует находки по каждому проблемному хосту", () => {
    const findings = buildTlsFindings([
        { host: "a.example.com", valid: false, error: "CERT_HAS_EXPIRED" },
        { host: "b.example.com", valid: false, error: "ECONNREFUSED" },
        {
            host: "c.example.com",
            valid: true,
            daysRemaining: 12,
            validTo: "2026-12-17T00:00:00.000Z",
        },
        { host: "d.example.com", valid: true, daysRemaining: 120 },
    ]);

    assert.equal(findings.length, 3);
    assert.ok(
        findings.some(
            (finding) =>
                finding.id === "tls.invalid:a.example.com" &&
                finding.severity === "high"
        )
    );
    assert.ok(
        findings.some(
            (finding) => finding.id === "web.https.unavailable:b.example.com"
        )
    );
    assert.ok(
        findings.some(
            (finding) =>
                finding.id === "tls.expiring:c.example.com" &&
                finding.severity === "medium" &&
                finding.evidence.includes("12")
        )
    );
    assert.ok(!findings.some((finding) => finding.id.includes("d.example.com")));
});
