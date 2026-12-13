import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createHash } from "node:crypto";
import {
    ARTIFACT_SCHEMA_VERSION,
    buildArtifactManifest,
    writeArtifactManifest,
} from "../lib/export/artifacts.js";

const GENERATED_AT = "2026-12-13T00:00:00.000Z";

function sha256(filePath) {
    return createHash("sha256").update(fs.readFileSync(filePath)).digest("hex");
}

test("манифест артефактов содержит html/json/sarif с размером и sha256", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "autosec-artifacts-"));
    const outside = fs.mkdtempSync(
        path.join(os.tmpdir(), "autosec-artifacts-outside-")
    );

    try {
        const htmlPath = path.join(dir, "report.html");
        const jsonPath = path.join(dir, "findings.json");
        const sarifPath = path.join(dir, "findings.sarif");
        const outsidePath = path.join(outside, "secret.txt");
        fs.writeFileSync(htmlPath, "<html>report</html>", "utf-8");
        fs.writeFileSync(jsonPath, '{"findings":[]}\n', "utf-8");
        fs.writeFileSync(sarifPath, '{"version":"2.1.0"}\n', "utf-8");
        fs.writeFileSync(outsidePath, "outside", "utf-8");

        const manifest = buildArtifactManifest({
            runDir: dir,
            files: [
                { kind: "sarif", path: sarifPath },
                { kind: "html", path: htmlPath },
                { kind: "json", path: jsonPath },
                { kind: "json", path: path.join(dir, "missing.json") },
                { kind: "other", path: outsidePath },
            ],
            generatedAt: GENERATED_AT,
            target: { domain: "example.com", url: "https://example.com" },
            blocking: true,
            counts: { total: 3, bySeverity: { high: 1 } },
            retest: { counts: { new: 1, open: 0, regressed: 0, fixed: 0 } },
        });

        assert.equal(manifest.schemaVersion, ARTIFACT_SCHEMA_VERSION);
        assert.equal(manifest.generatedAt, GENERATED_AT);
        assert.equal(manifest.status, "blocked");
        assert.equal(manifest.blocking, true);
        assert.deepEqual(
            manifest.files.map((file) => [file.kind, file.path]),
            [
                ["html", "report.html"],
                ["json", "findings.json"],
                ["sarif", "findings.sarif"],
            ]
        );
        assert.equal(manifest.files[0].bytes, fs.statSync(htmlPath).size);
        assert.equal(manifest.files[0].sha256, sha256(htmlPath));
        assert.equal(manifest.files[1].sha256, sha256(jsonPath));
        assert.match(manifest.files[0].sha256, /^[a-f0-9]{64}$/);
        assert.equal(manifest.files.some((file) => file.path.includes(dir)), false);
        assert.equal(
            manifest.files.some((file) => file.path.includes("..")),
            false
        );
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
        fs.rmSync(outside, { recursive: true, force: true });
    }
});

test("манифест детерминирован и не зависит от порядка входных файлов", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "autosec-artifacts-"));

    try {
        const htmlPath = path.join(dir, "report.html");
        const jsonPath = path.join(dir, "findings.json");
        fs.writeFileSync(htmlPath, "html", "utf-8");
        fs.writeFileSync(jsonPath, "json", "utf-8");

        const options = {
            runDir: dir,
            generatedAt: GENERATED_AT,
            target: { domain: "example.com" },
            counts: { total: 0 },
        };
        const left = buildArtifactManifest({
            ...options,
            files: [
                { kind: "html", path: htmlPath },
                { kind: "json", path: jsonPath },
            ],
        });
        const right = buildArtifactManifest({
            ...options,
            files: [
                { kind: "json", path: jsonPath },
                { kind: "html", path: htmlPath },
            ],
        });

        assert.deepEqual(left, right);
        assert.equal(left.status, "ok");
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test("writeArtifactManifest пишет artifacts.json в каталог прогона", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "autosec-artifacts-"));

    try {
        const reportPath = path.join(dir, "report.html");
        fs.writeFileSync(reportPath, "html", "utf-8");

        const result = writeArtifactManifest({
            runDir: dir,
            files: [{ kind: "html", path: reportPath }],
            generatedAt: GENERATED_AT,
            target: { domain: "example.com" },
        });

        assert.equal(result.path, path.join(dir, "artifacts.json"));
        assert.ok(fs.existsSync(result.path));

        const stored = JSON.parse(fs.readFileSync(result.path, "utf-8"));
        assert.deepEqual(stored, result.manifest);
        assert.equal(stored.files.length, 1);
        assert.equal(stored.files[0].path, "report.html");
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});
