import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
    compareFindings,
    findPreviousRunDir,
    findingKey,
} from "../lib/diff.js";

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

test("compareFindings поддерживает находки без id и дубликаты", () => {
    const first = { category: "headers", title: "CSP", evidence: "a" };
    const second = { category: "headers", title: "CSP", evidence: "b" };

    assert.equal(findingKey(first), "headers|CSP|a");

    const result = compareFindings([first, first], [first, second]);

    assert.equal(result.counts.persisting, 1);
    assert.equal(result.counts.added, 1);
    assert.equal(result.counts.fixed, 1);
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
