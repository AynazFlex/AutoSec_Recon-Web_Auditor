import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { buildJsonReport, sortFindings } from "../lib/export/json.js";
import { buildSarifReport } from "../lib/export/sarif.js";
import {
    buildBaseline,
    compareBaseline,
    filterKnownFindings,
    hasBlockingFindings,
    readBaselineFile,
} from "../lib/export/baseline.js";
import { writeExports } from "../lib/export/index.js";

const FIXTURES = path.join(
    path.dirname(fileURLToPath(import.meta.url)),
    "fixtures",
    "export"
);

const GENERATED_AT = "2026-12-06T00:00:00.000Z";

const SUMMARY = {
    domain: "example.com",
    findings: [
        {
            id: "header.x-frame-options",
            title: "Отсутствует заголовок x-frame-options",
            severity: "medium",
            category: "headers",
            confidence: "high",
            evidence: "Нет на 1 из 2 хостов: example.com",
            recommendation: "Добавьте X-Frame-Options: DENY или SAMEORIGIN.",
            references: [
                "https://developer.mozilla.org/docs/Web/HTTP/Headers/X-Frame-Options",
            ],
            tags: ["headers"],
            source: "headers",
        },
        {
            id: "tls.expired",
            title: "Истёк сертификат",
            severity: "high",
            category: "tls",
            confidence: "high",
            cvss: 7.5,
            evidence: "https://example.com: сертификат истёк",
            request: "https://example.com",
            response: "HTTP 200",
            remediation: "Обновите сертификат.",
            references: [],
            tags: ["tls"],
            source: "tls",
            firstSeen: "2026-01-01T00:00:00.000Z",
            lastSeen: "2026-01-02T00:00:00.000Z",
        },
        {
            id: "fuzz.env",
            title: "Доступен чувствительный файл: /.env",
            severity: "critical",
            category: "fuzz",
            evidence: "https://example.com/.env → HTTP 200",
            recommendation: "Закройте файл на уровне веб-сервера.",
            tags: [],
            source: "ffuf",
        },
    ],
};

test("buildJsonReport совпадает с golden-фикстурой", () => {
    const expected = JSON.parse(
        fs.readFileSync(path.join(FIXTURES, "findings.json"), "utf-8")
    );
    const actual = buildJsonReport(SUMMARY, { generatedAt: GENERATED_AT });

    assert.deepEqual(actual, expected);
    assert.equal(actual.schemaVersion, "1.0");
    assert.deepEqual(actual.counts.bySeverity, {
        critical: 1,
        high: 1,
        medium: 1,
        low: 0,
        info: 0,
    });
});

test("buildSarifReport совпадает с golden-фикстурой", () => {
    const expected = JSON.parse(
        fs.readFileSync(path.join(FIXTURES, "findings.sarif"), "utf-8")
    );
    const actual = buildSarifReport(SUMMARY, { generatedAt: GENERATED_AT });

    assert.deepEqual(actual, expected);
    assert.equal(actual.version, "2.1.0");
    assert.equal(actual.runs[0].results[0].level, "error");
    assert.equal(actual.runs[0].results[2].level, "warning");
});

test("экспорт детерминирован при любом порядке входных находок", () => {
    const shuffled = {
        ...SUMMARY,
        findings: [...SUMMARY.findings].reverse(),
    };

    assert.deepEqual(
        sortFindings(SUMMARY.findings).map((finding) => finding.id),
        ["fuzz.env", "tls.expired", "header.x-frame-options"]
    );
    assert.deepEqual(
        buildJsonReport(shuffled, { generatedAt: GENERATED_AT }),
        buildJsonReport(SUMMARY, { generatedAt: GENERATED_AT })
    );
});

test("baseline группирует дубликаты и фильтрует известные находки", () => {
    const baseline = buildBaseline(
        [SUMMARY.findings[0], SUMMARY.findings[0], SUMMARY.findings[1]],
        { generatedAt: GENERATED_AT, domain: "example.com" }
    );

    assert.equal(baseline.version, 1);
    assert.equal(baseline.domain, "example.com");
    assert.equal(baseline.findings.length, 2);
    assert.equal(
        baseline.findings.find((entry) => entry.id === "header.x-frame-options")
            .count,
        2
    );

    const filtered = filterKnownFindings(
        [SUMMARY.findings[0], SUMMARY.findings[0], SUMMARY.findings[1]],
        baseline
    );

    assert.equal(filtered.counts.known, 3);
    assert.equal(filtered.counts.new, 0);
    assert.deepEqual(filtered.findings, []);
});

test("baseline не скрывает находку, если критичность выросла", () => {
    const baseline = buildBaseline([
        { id: "x", title: "X", severity: "medium", category: "other" },
    ]);

    const filtered = filterKnownFindings(
        [{ id: "x", title: "X", severity: "critical", category: "other" }],
        baseline
    );

    assert.equal(filtered.counts.new, 1);
    assert.equal(filtered.counts.known, 0);
    assert.equal(hasBlockingFindings(filtered.findings), true);
});

test("hasBlockingFindings реагирует только на critical/high", () => {
    assert.equal(hasBlockingFindings([{ severity: "critical" }]), true);
    assert.equal(hasBlockingFindings([{ severity: "high" }]), true);
    assert.equal(hasBlockingFindings([{ severity: "medium" }]), false);
    assert.equal(hasBlockingFindings([{ severity: "info" }]), false);
});

test("старый baseline с header.* даёт open, а не new/fixed после перехода на checks.*", () => {
    const legacyBaseline = {
        version: 1,
        generatedAt: "2026-01-01T00:00:00.000Z",
        domain: "example.com",
        findings: [
            {
                key: "header.x-frame-options|medium",
                id: "header.x-frame-options",
                title: "Отсутствует заголовок x-frame-options",
                severity: "medium",
                category: "headers",
                count: 1,
            },
        ],
    };
    const currentFinding = {
        id: "checks.clickjacking.missing",
        title: "Страница не защищена от clickjacking",
        severity: "medium",
        category: "checks",
        evidence:
            "Ответ https://example.com не содержит X-Frame-Options и CSP frame-ancestors; Нет на 1 из 1 хостов: example.com",
    };

    const filtered = filterKnownFindings([currentFinding], legacyBaseline);
    assert.equal(filtered.counts.known, 1);
    assert.equal(filtered.counts.new, 0);

    const filteredOld = filterKnownFindings(
        [
            {
                id: "header.x-frame-options",
                title: "Отсутствует заголовок x-frame-options",
                severity: "medium",
                category: "headers",
            },
        ],
        legacyBaseline
    );
    assert.equal(filteredOld.counts.known, 1);
    assert.equal(filteredOld.counts.new, 0);

    const compared = compareBaseline([currentFinding], legacyBaseline);
    assert.equal(compared.counts.open, 1);
    assert.equal(compared.counts.new, 0);
    assert.equal(compared.counts.fixed, 0);

    const legacyNoKey = {
        ...legacyBaseline,
        findings: [{ id: "header.x-frame-options", severity: "medium" }],
    };
    assert.equal(
        filterKnownFindings([currentFinding], legacyNoKey).counts.known,
        1
    );
    const comparedNoKey = compareBaseline([currentFinding], legacyNoKey);
    assert.equal(comparedNoKey.counts.open, 1);
    assert.equal(comparedNoKey.counts.new, 0);
    assert.equal(comparedNoKey.counts.fixed, 0);
});

test("writeExports со старым baseline header.* не блокирует и считает находку open", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "autosec-export-"));
    const baselinePath = path.join(dir, "baseline.json");

    try {
        fs.writeFileSync(
            baselinePath,
            JSON.stringify({
                version: 1,
                generatedAt: GENERATED_AT,
                domain: "example.com",
                findings: [
                    {
                        key: "header.x-frame-options|medium",
                        id: "header.x-frame-options",
                        title: "Отсутствует заголовок x-frame-options",
                        severity: "medium",
                        category: "headers",
                        count: 1,
                    },
                ],
            }),
            "utf-8"
        );

        const result = writeExports({
            summary: {
                domain: "example.com",
                findings: [
                    {
                        id: "checks.clickjacking.missing",
                        title: "Страница не защищена от clickjacking",
                        severity: "medium",
                        category: "checks",
                        evidence:
                            "Ответ https://example.com не содержит X-Frame-Options и CSP frame-ancestors",
                    },
                ],
            },
            runDir: dir,
            formats: ["json", "sarif"],
            baselinePath,
            generatedAt: GENERATED_AT,
        });

        assert.equal(result.blocking, false);
        assert.equal(result.retest.counts.open, 1);
        assert.equal(result.retest.counts.new, 0);
        assert.equal(result.retest.counts.fixed, 0);
        assert.equal(result.baseline.known, 1);
        assert.equal(result.baseline.new, 0);
        assert.deepEqual(result.findings, []);
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test("writeExports создаёт baseline, а затем блокирует только новые critical/high", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "autosec-export-"));
    const baselinePath = path.join(dir, "baseline.json");

    try {
        const bootstrap = writeExports({
            summary: SUMMARY,
            runDir: dir,
            formats: ["json", "sarif"],
            baselinePath,
            generatedAt: GENERATED_AT,
        });

        assert.equal(bootstrap.baseline.created, true);
        assert.equal(bootstrap.blocking, false);
        assert.ok(fs.existsSync(path.join(dir, "findings.json")));
        assert.ok(fs.existsSync(path.join(dir, "findings.sarif")));

        const storedBaseline = readBaselineFile(baselinePath);
        assert.equal(storedBaseline.length, SUMMARY.findings.length);

        // Повторный прогон с теми же находками: всё известно, CI зелёный.
        const unchanged = writeExports({
            summary: SUMMARY,
            runDir: dir,
            formats: ["json", "sarif"],
            baselinePath,
            generatedAt: GENERATED_AT,
        });
        assert.equal(unchanged.blocking, false);
        assert.equal(unchanged.baseline.known, SUMMARY.findings.length);

        // Новая critical-находка должна ронять CI.
        const regression = writeExports({
            summary: {
                ...SUMMARY,
                findings: [
                    ...SUMMARY.findings,
                    {
                        id: "new.rce",
                        title: "Новая критическая находка",
                        severity: "critical",
                        category: "other",
                        evidence: "https://example.com/new",
                    },
                ],
            },
            runDir: dir,
            formats: ["json"],
            baselinePath,
            generatedAt: GENERATED_AT,
        });
        assert.equal(regression.blocking, true);
        assert.equal(regression.baseline.new, 1);

        const exported = JSON.parse(
            fs.readFileSync(path.join(dir, "findings.json"), "utf-8")
        );
        assert.deepEqual(
            exported.findings.map((finding) => finding.id),
            ["new.rce"]
        );
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test("writeExports возвращает retest-статусы и блокирует регрессию критичности", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "autosec-export-"));
    const baselinePath = path.join(dir, "baseline.json");

    try {
        writeExports({
            summary: SUMMARY,
            runDir: dir,
            formats: ["json", "sarif"],
            baselinePath,
            generatedAt: GENERATED_AT,
        });

        const severityRegression = {
            ...SUMMARY,
            findings: [
                {
                    ...SUMMARY.findings[0],
                    severity: "high",
                },
                ...SUMMARY.findings.slice(1),
            ],
        };
        const result = writeExports({
            summary: severityRegression,
            runDir: dir,
            formats: ["json", "sarif"],
            baselinePath,
            generatedAt: GENERATED_AT,
        });

        assert.equal(result.blocking, true);
        assert.equal(result.retest.counts.regressed, 1);
        assert.equal(result.retest.counts.open, SUMMARY.findings.length - 1);
        assert.equal(result.retest.baseline.domain, "example.com");
        assert.equal(result.baseline.regressed, 1);
        assert.deepEqual(
            result.findings.map((finding) => finding.id),
            ["header.x-frame-options"]
        );

        const exported = JSON.parse(
            fs.readFileSync(path.join(dir, "findings.json"), "utf-8")
        );
        assert.equal(exported.retest.counts.regressed, 1);
        assert.equal(exported.retest.counts.open, SUMMARY.findings.length - 1);

        const sarif = JSON.parse(
            fs.readFileSync(path.join(dir, "findings.sarif"), "utf-8")
        );
        assert.equal(
            sarif.runs[0].properties.retest.counts.regressed,
            1
        );
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test("writeExports не создаёт baseline, если это запрещено", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "autosec-export-"));
    const baselinePath = path.join(dir, "missing-baseline.json");

    try {
        const result = writeExports({
            summary: SUMMARY,
            runDir: dir,
            formats: ["json"],
            baselinePath,
            createBaselineIfMissing: false,
            generatedAt: GENERATED_AT,
        });

        assert.equal(result.baseline, null);
        assert.equal(fs.existsSync(baselinePath), false);
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});
