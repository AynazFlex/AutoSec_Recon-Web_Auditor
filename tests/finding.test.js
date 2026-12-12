import test from "node:test";
import assert from "node:assert/strict";
import {
    SEVERITIES,
    CONFIDENCE_LEVELS,
    severityRank,
    normalizeFinding,
    validateFinding,
} from "../lib/finding.js";
import { addFinding } from "../lib/tools.js";
import { buildHeaderFindings, buildFuzzFindings } from "../lib/findings.js";
import { buildTlsFindings } from "../lib/tls.js";
import { compareFindings, findingKey } from "../lib/diff.js";
import { renderReport } from "../lib/report.js";

test("severityRank сортирует критичность от critical к info", () => {
    assert.ok(severityRank("critical") < severityRank("high"));
    assert.ok(severityRank("high") < severityRank("medium"));
    assert.ok(severityRank("medium") < severityRank("low"));
    assert.ok(severityRank("low") < severityRank("info"));
    assert.equal(severityRank("bogus"), severityRank("info"));
    assert.equal(severityRank(undefined), severityRank("info"));
    assert.deepEqual(SEVERITIES, [
        "critical",
        "high",
        "medium",
        "low",
        "info",
    ]);
    assert.deepEqual(CONFIDENCE_LEVELS, ["high", "medium", "low"]);
});

test("normalizeFinding заполняет поля по умолчанию", () => {
    const finding = normalizeFinding({ title: "t" });

    assert.equal(finding.title, "t");
    assert.equal(finding.severity, "info");
    assert.equal(finding.category, "other");
    assert.equal(finding.confidence, "medium");
    assert.equal(finding.cvss, null);
    assert.equal(finding.evidence, "");
    assert.equal(finding.remediation, "");
    assert.equal(finding.request, null);
    assert.equal(finding.response, null);
    assert.equal(finding.poc, "");
    assert.deepEqual(finding.screenshots, []);
    assert.equal(finding.source, null);
    assert.equal(finding.firstSeen, null);
    assert.equal(finding.lastSeen, null);
    assert.deepEqual(finding.references, []);
    assert.deepEqual(finding.tags, []);
    assert.ok(finding.id.length > 0);
});

test("normalizeFinding сохраняет заданные поля", () => {
    const finding = normalizeFinding({
        id: "x",
        title: "T",
        severity: "high",
        category: "tls",
        confidence: "low",
        cvss: 7.5,
        evidence: "e",
        request: "GET /",
        response: "HTTP/1.1 200",
        remediation: "fix",
        references: ["https://example.com/cvss"],
        tags: ["tls"],
        source: "tls",
        firstSeen: "2026-01-01T00:00:00.000Z",
        lastSeen: "2026-02-01T00:00:00.000Z",
    });

    assert.deepEqual(finding, {
        id: "x",
        title: "T",
        severity: "high",
        category: "tls",
        confidence: "low",
        cvss: 7.5,
        evidence: "e",
        request: "GET /",
        response: "HTTP/1.1 200",
        poc: "",
        screenshots: [],
        remediation: "fix",
        references: ["https://example.com/cvss"],
        tags: ["tls"],
        source: "tls",
        firstSeen: "2026-01-01T00:00:00.000Z",
        lastSeen: "2026-02-01T00:00:00.000Z",
    });
});

test("normalizeFinding преобразует recommendation в remediation", () => {
    const finding = normalizeFinding({
        id: "old",
        title: "Old",
        severity: "low",
        category: "other",
        evidence: "old",
        recommendation: "old fix",
    });

    assert.equal(finding.remediation, "old fix");
    assert.equal(finding.recommendation, undefined);
});

test("normalizeFinding приводит невалидные значения к безопасным", () => {
    const finding = normalizeFinding({
        severity: "bogus",
        confidence: "bogus",
        category: "BAD CATEGORY",
        cvss: 42,
        references: "not-an-array",
        tags: [1, " ok ", null, ""],
        firstSeen: "not-a-date",
        evidence: 42,
    });

    assert.equal(finding.severity, "info");
    assert.equal(finding.confidence, "medium");
    assert.equal(finding.category, "other");
    assert.equal(finding.cvss, null);
    assert.equal(finding.evidence, "");
    assert.deepEqual(finding.references, []);
    assert.deepEqual(finding.tags, ["ok"]);
    assert.equal(finding.firstSeen, null);
});

test("normalizeFinding принимает строковый CVSS и даты", () => {
    const finding = normalizeFinding({
        cvss: "9.8",
        firstSeen: new Date("2026-01-01T00:00:00.000Z"),
    });

    assert.equal(finding.cvss, 9.8);
    assert.equal(finding.firstSeen, "2026-01-01T00:00:00.000Z");
});

test("normalizeFinding идемпотентна", () => {
    const once = normalizeFinding({
        title: "t",
        severity: "high",
        recommendation: "r",
        cvss: 5,
    });
    const twice = normalizeFinding(once);

    assert.deepEqual(twice, once);
    assert.deepEqual(normalizeFinding(twice), once);
});

test("normalizeFinding не падает на не-объектах", () => {
    assert.equal(normalizeFinding(null).severity, "info");
    assert.equal(normalizeFinding(undefined).severity, "info");
    assert.equal(normalizeFinding("nope").severity, "info");
    assert.equal(normalizeFinding([1, 2]).category, "other");
});

test("validateFinding принимает валидную находку", () => {
    const result = validateFinding(
        normalizeFinding({ severity: "high", cvss: 9.8 })
    );

    assert.equal(result.valid, true);
    assert.deepEqual(result.errors, []);
    assert.equal(validateFinding({}).valid, true, "пустая находка валидна");
});

test("validateFinding отклоняет невалидный severity", () => {
    const result = validateFinding({ severity: "bogus" });

    assert.equal(result.valid, false);
    assert.ok(result.errors.length > 0);
    assert.equal(validateFinding({ severity: "high" }).valid, true);
    assert.equal(validateFinding({ severity: "info" }).valid, true);
});

test("validateFinding отклоняет невалидный CVSS", () => {
    assert.equal(validateFinding({ cvss: 11 }).valid, false);
    assert.equal(validateFinding({ cvss: -1 }).valid, false);
    assert.equal(validateFinding({ cvss: "abc" }).valid, false);
    assert.equal(validateFinding({ cvss: NaN }).valid, false);
    assert.equal(validateFinding({ cvss: 0 }).valid, true);
    assert.equal(validateFinding({ cvss: 10 }).valid, true);
    assert.equal(validateFinding({ cvss: null }).valid, true);
    assert.equal(validateFinding({ cvss: "7.5" }).valid, true);
});

test("validateFinding не принимает CVSS неверного типа", () => {
    for (const cvss of [true, false, [], [5], {}, " ", "  "]) {
        assert.equal(
            validateFinding({ cvss }).valid,
            false,
            `cvss ${JSON.stringify(cvss)} должен быть отклонён`
        );
        assert.equal(
            normalizeFinding({ cvss }).cvss,
            null,
            `normalizeFinding должен обнулить ${JSON.stringify(cvss)}`
        );
    }
});

test("validateFinding отклоняет прочие невалидные поля", () => {
    assert.equal(validateFinding({ confidence: "bogus" }).valid, false);
    assert.equal(validateFinding({ category: "bad category" }).valid, false);
    assert.equal(validateFinding({ references: "x" }).valid, false);
    assert.equal(validateFinding({ tags: [1] }).valid, false);
    assert.equal(validateFinding({ firstSeen: "not-a-date" }).valid, false);
    assert.equal(validateFinding({ id: "" }).valid, false);
    assert.equal(validateFinding("nope").valid, false);
    assert.equal(validateFinding(null).valid, false);
    assert.equal(validateFinding([]).valid, false);
});

test("генераторы находок возвращают модель Finding v2", () => {
    const generated = [
        ...buildHeaderFindings([
            {
                host: "a.example.com",
                header: "content-security-policy",
                present: false,
            },
        ]),
        ...buildFuzzFindings([
            { url: "https://example.com/.env", status: 200 },
        ]),
        ...buildTlsFindings([
            { host: "a.example.com", valid: false, error: "CERT_HAS_EXPIRED" },
        ]),
    ];

    assert.equal(generated.length, 3);

    for (const finding of generated) {
        const result = validateFinding(finding);
        assert.equal(result.valid, true, result.errors.join(", "));
        assert.ok(finding.confidence, "confidence должен быть задан");
        assert.ok(finding.source, "source должен быть задан");
        assert.equal(typeof finding.remediation, "string");
        assert.equal(finding.cvss, null, "CVSS задаётся явно, не генератором");
    }

    assert.equal(generated[0].source, "headers");
    assert.equal(generated[1].source, "ffuf");
    assert.equal(generated[2].source, "tls");
});

test("addFinding проводит находку через модель", () => {
    const summary = {};
    addFinding(summary, { title: "t", recommendation: "fix" });

    assert.equal(summary.findings.length, 1);
    assert.equal(summary.findings[0].severity, "info");
    assert.equal(summary.findings[0].category, "other");
    assert.equal(summary.findings[0].remediation, "fix");
    assert.ok(summary.findings[0].id);

    addFinding(summary, { title: "t2", severity: "high" });
    assert.equal(summary.findings.length, 2);
    assert.equal(summary.findings[1].severity, "high");
});

test("diff работает с находками модели", () => {
    const same = normalizeFinding({ id: "same", title: "Same" });
    const added = normalizeFinding({ id: "added", title: "Added" });

    assert.equal(findingKey(same), "same");

    const result = compareFindings([same], [same, added]);

    assert.deepEqual(result.counts, {
        added: 1,
        fixed: 0,
        persisting: 1,
    });
});

test("отчёт показывает remediation, CVSS и уверенность", () => {
    const finding = normalizeFinding({
        id: "n",
        title: "T",
        severity: "high",
        category: "tls",
        cvss: 8.1,
        confidence: "high",
        remediation: "Fix it",
    });
    const html = renderReport({ domain: "example.com", findings: [finding] });

    assert.ok(html.includes("Fix it"));
    assert.ok(html.includes("CVSS 8.1"));
    assert.ok(html.includes("Уверенность: high"));
});

test("отчёт поддерживает старые находки с recommendation", () => {
    const html = renderReport({
        domain: "example.com",
        findings: [
            {
                id: "old",
                title: "Old",
                severity: "low",
                category: "other",
                evidence: "e",
                recommendation: "Old fix",
            },
        ],
    });

    assert.ok(html.includes("Old fix"));
    assert.ok(!html.includes("CVSS"), "без cvss бейдж не рисуется");
});
