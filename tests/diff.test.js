import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
    compareFindings,
    compareWithBaseline,
    findPreviousRunDir,
    findingKey,
    resolveRunDir,
} from "../lib/diff.js";
import { buildBaseline } from "../lib/export/baseline.js";

test("compareFindings различает новые, исчезнувшие и сохранившиеся", () => {
    const result = compareFindings(
        [
            { id: "same", title: "Same" },
            { id: "fixed", title: "Fixed" },
        ],
        [
            { id: "same", title: "Same" },
            { id: "added", title: "Added" },
        ]
    );

    assert.deepEqual(result.added.map((finding) => finding.id), ["added"]);
    assert.deepEqual(result.fixed.map((finding) => finding.id), ["fixed"]);
    assert.deepEqual(result.persisting.map((finding) => finding.id), ["same"]);
    assert.deepEqual(result.counts, { added: 1, fixed: 1, persisting: 1 });
});

test("findingKey считает старые header.* и новые checks.* одной находкой", () => {
    assert.equal(
        findingKey({ id: "header.strict-transport-security" }),
        findingKey({ id: "checks.hsts.missing" })
    );
    assert.equal(
        findingKey({ id: "header.content-security-policy" }),
        findingKey({ id: "checks.csp.missing" })
    );
    assert.equal(
        findingKey({ id: "header.x-frame-options" }),
        findingKey({ id: "checks.clickjacking.missing" })
    );
    assert.equal(findingKey({ id: "header.x-content-type-options" }), "header.x-content-type-options");

    const diff = compareFindings(
        [{ id: "header.x-frame-options", title: "XFO", severity: "medium" }],
        [
            {
                id: "checks.clickjacking.missing",
                title: "Clickjacking",
                severity: "medium",
            },
        ]
    );
    assert.equal(diff.counts.persisting, 1);
    assert.equal(diff.counts.added, 0);
    assert.equal(diff.counts.fixed, 0);

    const baseline = buildBaseline([
        {
            id: "header.strict-transport-security",
            title: "HSTS",
            severity: "medium",
        },
    ]);
    const compared = compareWithBaseline(
        [
            {
                id: "checks.hsts.missing",
                title: "HSTS",
                severity: "medium",
            },
        ],
        baseline
    );
    assert.equal(compared.counts.open, 1);
    assert.equal(compared.counts.new, 0);
    assert.equal(compared.counts.fixed, 0);
});

test("старые находки без новых полей не ломают diff и baseline", () => {
    const legacyBaseline = [
        { id: "header.x-frame-options", severity: "medium" },
    ];
    const compared = compareWithBaseline(
        [{ id: "checks.clickjacking.missing", severity: "medium" }],
        legacyBaseline
    );
    assert.equal(compared.counts.open, 1);
    assert.equal(compared.counts.new, 0);
    assert.equal(compared.counts.fixed, 0);

    const diff = compareFindings(
        legacyBaseline,
        [{ id: "checks.clickjacking.missing", severity: "medium" }]
    );
    assert.equal(diff.counts.persisting, 1);
});

test("compareFindings поддерживает находки без id и дубликаты", () => {
    const first = { category: "headers", title: "CSP", evidence: "a" };
    const second = { category: "headers", title: "CSP", evidence: "b" };

    assert.equal(findingKey(first), "headers|CSP|a");

    const result = compareFindings([first, first], [first, second]);

    assert.equal(result.counts.persisting, 1);
    assert.equal(result.counts.added, 1);
    assert.equal(result.counts.fixed, 1);
});

test("compareWithBaseline различает new/open/regressed/fixed", () => {
    const baseline = buildBaseline(
        [
            { id: "known.medium", title: "Известная", severity: "medium" },
            { id: "known.high", title: "Известная высокая", severity: "high" },
            { id: "fixed", title: "Исправленная", severity: "low" },
        ],
        { generatedAt: "2026-01-01T00:00:00.000Z", domain: "example.com" }
    );

    const result = compareWithBaseline(
        [
            { id: "known.medium", title: "Известная", severity: "medium" },
            { id: "known.high", title: "Известная высокая", severity: "critical" },
            { id: "brand.new", title: "Новая", severity: "high" },
        ],
        baseline
    );

    assert.deepEqual(result.new.map((finding) => finding.id), ["brand.new"]);
    assert.deepEqual(result.open.map((finding) => finding.id), ["known.medium"]);
    assert.deepEqual(result.regressed.map((finding) => finding.id), ["known.high"]);
    assert.deepEqual(result.fixed.map((finding) => finding.id), ["fixed"]);
    assert.deepEqual(result.counts, {
        new: 1,
        open: 1,
        regressed: 1,
        fixed: 1,
        baseline: 3,
        current: 3,
    });
    assert.deepEqual(result.baseline, {
        generatedAt: "2026-01-01T00:00:00.000Z",
        domain: "example.com",
        version: 1,
    });
});

test("compareWithBaseline учитывает count и снижение критичности", () => {
    const baseline = buildBaseline([
        { id: "dup", title: "Дубль", severity: "high" },
        { id: "dup", title: "Дубль", severity: "high" },
        { id: "downgraded", title: "Снижение", severity: "high" },
    ]);

    const result = compareWithBaseline(
        [
            { id: "dup", title: "Дубль", severity: "high" },
            { id: "dup", title: "Дубль", severity: "high" },
            { id: "downgraded", title: "Снижение", severity: "low" },
        ],
        baseline
    );

    assert.equal(result.counts.new, 0);
    assert.equal(result.counts.open, 3);
    assert.equal(result.counts.regressed, 0);
    assert.equal(result.counts.fixed, 0);
});

test("compareWithBaseline не скрывает лишний дубль сверх baseline", () => {
    const baseline = buildBaseline([
        { id: "dup", title: "Дубль", severity: "high" },
    ]);

    const result = compareWithBaseline(
        [
            { id: "dup", title: "Дубль", severity: "high" },
            { id: "dup", title: "Дубль", severity: "high" },
        ],
        baseline
    );

    assert.equal(result.counts.open, 1);
    assert.equal(result.counts.new, 1);
    assert.equal(result.counts.fixed, 0);
});

test("findPreviousRunDir возвращает ближайший предыдущий прогон", () => {
    const base = fs.mkdtempSync(path.join(os.tmpdir(), "autosec-diff-"));
    const domainDir = path.join(base, "example_com");

    for (const name of ["run_20260101", "run_20260201", "run_20260301"]) {
        const runDir = path.join(domainDir, name);
        fs.mkdirSync(runDir, { recursive: true });
        fs.writeFileSync(
            path.join(runDir, "summary.json"),
            JSON.stringify({ findings: [] })
        );
    }

    assert.equal(
        findPreviousRunDir(path.join(domainDir, "run_20260301")),
        path.join(domainDir, "run_20260201")
    );
    assert.equal(
        findPreviousRunDir(path.join(domainDir, "run_20260101")),
        null
    );

    fs.rmSync(base, { recursive: true, force: true });
});

test("resolveRunDir создаёт новый run_* и не переиспользует предыдущий", () => {
    const base = fs.mkdtempSync(path.join(os.tmpdir(), "autosec-run-dir-"));
    const domainDir = path.join(base, "example_com");
    const previousDir = path.join(domainDir, "run_20200101000000");
    fs.mkdirSync(previousDir, { recursive: true });
    fs.writeFileSync(
        path.join(previousDir, "summary.json"),
        JSON.stringify({ marker: "old" })
    );

    const runDir = resolveRunDir(domainDir, {
        runId: "",
        now: Date.UTC(2026, 0, 1, 0, 0, 0),
    });

    assert.equal(runDir, path.join(domainDir, "run_20260101000000"));
    assert.ok(fs.existsSync(runDir));
    assert.deepEqual(fs.readdirSync(domainDir).sort(), [
        "run_20200101000000",
        "run_20260101000000",
    ]);
    assert.equal(
        JSON.parse(
            fs.readFileSync(path.join(previousDir, "summary.json"), "utf-8")
        ).marker,
        "old"
    );

    fs.rmSync(base, { recursive: true, force: true });
});

test("resolveRunDir переиспользует каталог при явном AUTOSEC_RUN_ID", () => {
    const base = fs.mkdtempSync(path.join(os.tmpdir(), "autosec-run-dir-"));
    const domainDir = path.join(base, "example_com");
    const sharedDir = path.join(domainDir, "run_20260101000000");
    fs.mkdirSync(sharedDir, { recursive: true });
    fs.writeFileSync(
        path.join(sharedDir, "summary.json"),
        JSON.stringify({ marker: "scanner" })
    );

    const runDir = resolveRunDir(domainDir, {
        runId: "20260101000000",
        now: Date.UTC(2027, 0, 1, 0, 0, 0),
    });

    assert.equal(runDir, sharedDir);
    assert.deepEqual(fs.readdirSync(domainDir).sort(), [
        "run_20260101000000",
    ]);
    assert.equal(
        JSON.parse(
            fs.readFileSync(path.join(sharedDir, "summary.json"), "utf-8")
        ).marker,
        "scanner"
    );

    fs.rmSync(base, { recursive: true, force: true });
});

test("resolveRunDir игнорирует некорректный runId и занятую метку времени", () => {
    const base = fs.mkdtempSync(path.join(os.tmpdir(), "autosec-run-dir-"));
    const domainDir = path.join(base, "example_com");
    const occupied = path.join(domainDir, "run_20260101000000");
    fs.mkdirSync(occupied, { recursive: true });
    const fixedNow = Date.UTC(2026, 0, 1, 0, 0, 0);

    const invalid = resolveRunDir(domainDir, {
        runId: "../outside",
        now: fixedNow,
    });
    assert.equal(invalid, path.join(domainDir, "run_20260101000001"));
    assert.ok(!fs.existsSync(path.join(base, "outside")));

    const empty = resolveRunDir(domainDir, { runId: "", now: fixedNow });
    assert.equal(empty, path.join(domainDir, "run_20260101000002"));

    const freshBase = path.join(base, "fresh", "example_com");
    const fresh = resolveRunDir(freshBase, { runId: "", now: fixedNow });
    assert.equal(fresh, path.join(freshBase, "run_20260101000000"));

    const envBase = path.join(base, "env", "example_com");
    const previousRunId = process.env.AUTOSEC_RUN_ID;
    delete process.env.AUTOSEC_RUN_ID;
    try {
        const noEnv = resolveRunDir(envBase, { now: fixedNow });
        assert.equal(noEnv, path.join(envBase, "run_20260101000000"));
    } finally {
        if (previousRunId === undefined) {
            delete process.env.AUTOSEC_RUN_ID;
        } else {
            process.env.AUTOSEC_RUN_ID = previousRunId;
        }
    }

    fs.rmSync(base, { recursive: true, force: true });
});

test("findPreviousRunDir пропускает прогоны без summary.json", () => {
    const base = fs.mkdtempSync(path.join(os.tmpdir(), "autosec-diff-"));
    const domainDir = path.join(base, "example_com");
    fs.mkdirSync(path.join(domainDir, "run_20260101"), { recursive: true });
    fs.mkdirSync(path.join(domainDir, "run_20260201"), { recursive: true });
    fs.writeFileSync(
        path.join(domainDir, "run_20260201", "summary.json"),
        JSON.stringify({ findings: [] })
    );
    fs.mkdirSync(path.join(domainDir, "run_20260301"), { recursive: true });
    fs.writeFileSync(
        path.join(domainDir, "run_20260301", "summary.json"),
        JSON.stringify({ findings: [] })
    );

    assert.equal(
        findPreviousRunDir(path.join(domainDir, "run_20260301")),
        path.join(domainDir, "run_20260201")
    );

    fs.rmSync(base, { recursive: true, force: true });
});
