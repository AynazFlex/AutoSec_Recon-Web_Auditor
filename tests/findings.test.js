import test from "node:test";
import assert from "node:assert/strict";
import {
    buildHeaderFindings,
    buildFuzzFindings,
    mergeHeaderCheckFindings,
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

test("mergeHeaderCheckFindings объединяет дубли headers и checks и сохраняет хосты", () => {
    const summary = {
        findings: buildHeaderFindings([
            {
                host: "a.test",
                header: "content-security-policy",
                present: false,
            },
            {
                host: "b.test",
                header: "content-security-policy",
                present: false,
            },
            { host: "a.test", header: "x-frame-options", present: false },
            {
                host: "a.test",
                header: "strict-transport-security",
                present: false,
            },
            {
                host: "a.test",
                header: "x-content-type-options",
                present: false,
            },
        ]),
    };
    const checksResult = {
        results: [
            {
                id: "headers.csp",
                status: "completed",
                findings: [
                    {
                        id: "checks.csp.missing",
                        title: "Отсутствует Content-Security-Policy",
                        severity: "medium",
                        category: "checks",
                        confidence: "high",
                        evidence:
                            "Ответ https://a.test не содержит Content-Security-Policy",
                        remediation: "Внедрите CSP.",
                        tags: ["headers.csp", "csp"],
                        source: "headers.csp",
                    },
                ],
            },
            {
                id: "headers.hsts",
                status: "completed",
                findings: [
                    {
                        id: "checks.hsts.missing",
                        title: "Отсутствует Strict-Transport-Security",
                        severity: "medium",
                        category: "checks",
                        confidence: "high",
                        evidence:
                            "HTTPS-ответ https://a.test не содержит HSTS",
                        remediation: "Добавьте HSTS.",
                        tags: ["headers.hsts", "hsts"],
                        source: "headers.hsts",
                    },
                ],
            },
            {
                id: "headers.clickjacking",
                status: "completed",
                findings: [
                    {
                        id: "checks.clickjacking.missing",
                        title: "Страница не защищена от clickjacking",
                        severity: "medium",
                        category: "checks",
                        confidence: "high",
                        evidence:
                            "Ответ https://a.test не содержит X-Frame-Options и CSP frame-ancestors",
                        remediation: "Добавьте X-Frame-Options.",
                        tags: ["headers.clickjacking", "clickjacking"],
                        source: "headers.clickjacking",
                    },
                ],
            },
        ],
        stats: { findings: 3 },
    };

    const merged = mergeHeaderCheckFindings(summary, checksResult);

    assert.equal(merged.length, 3);
    const ids = summary.findings.map((finding) => finding.id);
    assert.deepEqual(ids.slice().sort(), [
        "checks.clickjacking.missing",
        "checks.csp.missing",
        "checks.hsts.missing",
        "header.x-content-type-options",
    ]);
    assert.ok(!ids.includes("header.content-security-policy"));
    assert.ok(!ids.includes("header.x-frame-options"));
    assert.ok(!ids.includes("header.strict-transport-security"));

    const csp = summary.findings.find(
        (finding) => finding.id === "checks.csp.missing"
    );
    assert.equal(csp.severity, "medium");
    assert.ok(csp.evidence.includes("не содержит Content-Security-Policy"));
    assert.ok(csp.evidence.includes("a.test, b.test"));
    assert.ok(csp.evidence.includes("2 из 2"));

    const hsts = summary.findings.find(
        (finding) => finding.id === "checks.hsts.missing"
    );
    assert.ok(hsts.evidence.includes("a.test"));
    assert.ok(hsts.evidence.includes("1 из 1 хостов"));

    const cspInChecks = checksResult.results[0].findings[0];
    assert.equal(cspInChecks.evidence, csp.evidence);
    assert.equal(checksResult.stats.findings, 3);
});

test("mergeHeaderCheckFindings оставляет старую header.* находку без канонической checks.*", () => {
    const summary = {
        findings: buildHeaderFindings([
            {
                host: "a.test",
                header: "strict-transport-security",
                present: false,
            },
            { host: "a.test", header: "x-frame-options", present: false },
        ]),
    };
    const checksResult = {
        results: [
            {
                id: "headers.clickjacking",
                status: "completed",
                findings: [
                    {
                        id: "checks.clickjacking.missing",
                        title: "Страница не защищена от clickjacking",
                        severity: "medium",
                        category: "checks",
                        evidence:
                            "Ответ https://a.test не содержит X-Frame-Options и CSP frame-ancestors",
                    },
                ],
            },
            { id: "headers.hsts", status: "completed", findings: [] },
        ],
        stats: { findings: 1 },
    };

    const merged = mergeHeaderCheckFindings(summary, checksResult);

    assert.equal(merged.length, 1);
    const ids = summary.findings.map((finding) => finding.id);
    assert.ok(ids.includes("header.strict-transport-security"));
    assert.ok(ids.includes("checks.clickjacking.missing"));
    assert.ok(!ids.includes("header.x-frame-options"));
    const hsts = summary.findings.find(
        (finding) => finding.id === "header.strict-transport-security"
    );
    assert.ok(hsts.evidence.includes("Нет на 1 из 1 хостов: a.test"));

    const untouched = {
        findings: buildHeaderFindings([
            { host: "a.test", header: "x-frame-options", present: false },
        ]),
    };
    const passThrough = mergeHeaderCheckFindings(untouched, { results: [] });
    assert.equal(passThrough.length, 0);
    assert.deepEqual(
        untouched.findings.map((finding) => finding.id),
        ["header.x-frame-options"]
    );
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
