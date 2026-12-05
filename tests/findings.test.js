import test from "node:test";
import assert from "node:assert/strict";
import {
    buildHeaderFindings,
    buildFuzzFindings,
} from "../lib/findings.js";

test("buildHeaderFindings группирует заголовки и выставляет критичность", () => {
    const findings = buildHeaderFindings([
        { host: "a.example.com", header: "content-security-policy", present: false },
        { host: "b.example.com", header: "content-security-policy", present: false },
        {
            host: "a.example.com",
            header: "x-content-type-options",
            present: false,
        },
        {
            host: "a.example.com",
            header: "strict-transport-security",
            present: true,
        },
    ]);

    assert.equal(findings.length, 2);

    const csp = findings.find(
        (finding) => finding.id === "header.content-security-policy"
    );
    assert.equal(csp.severity, "medium");
    assert.ok(csp.evidence.includes("2 из 2"));
    assert.ok(csp.evidence.includes("a.example.com, b.example.com"));

    const xcto = findings.find(
        (finding) => finding.id === "header.x-content-type-options"
    );
    assert.equal(xcto.severity, "low");
    assert.ok(!findings.some((finding) => finding.id.includes("strict-transport")));
});

test("buildHeaderFindings сокращает длинный список отсутствующих хостов", () => {
    const findings = buildHeaderFindings(
        Array.from({ length: 7 }, (_, index) => ({
            host: `h${index}.example.com`,
            header: "referrer-policy",
            present: false,
        }))
    );

    assert.equal(findings.length, 1);
    assert.ok(findings[0].evidence.includes("и ещё 2"));
    assert.ok(!findings[0].evidence.includes("h5.example.com"));
});

test("buildFuzzFindings классифицирует чувствительные файлы как critical", () => {
    const findings = buildFuzzFindings([
        { url: "https://example.com/.env", status: 200 },
        { url: "https://example.com/backup/db.sql", status: 200 },
        { url: "https://example.com/.git/HEAD", status: 403 },
    ]);

    assert.equal(findings.length, 2);
    assert.ok(findings.every((finding) => finding.severity === "critical"));
    assert.ok(findings.some((finding) => finding.id.includes("/.env")));
    assert.ok(findings.some((finding) => finding.id.includes("/backup/db.sql")));
});

test("buildFuzzFindings помечает служебные интерфейсы и закрытый доступ", () => {
    const findings = buildFuzzFindings([
        { url: "https://example.com/admin", status: 200 },
        { url: "https://example.com/phpmyadmin/", status: 403 },
        { url: "https://example.com/graphql", status: 401 },
        { url: "https://example.com/actuator", status: 302 },
    ]);

    assert.deepEqual(
        findings.map((finding) => finding.severity),
        ["medium", "info", "info"]
    );
    assert.ok(findings[0].title.includes("служебный интерфейс"));
    assert.ok(findings[1].title.includes("Защищённый"));
});

test("buildFuzzFindings игнорирует безопасные пути, ошибки и битые URL", () => {
    const findings = buildFuzzFindings([
        { url: "https://example.com/robots.txt", status: 200 },
        { url: "https://example.com/.env", status: 500 },
        { url: "https://example.com/admin", status: 404 },
        { url: "not-a-valid-url", status: 200 },
    ]);

    assert.deepEqual(findings, []);
});
