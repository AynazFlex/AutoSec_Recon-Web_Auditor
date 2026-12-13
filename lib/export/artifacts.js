/**
 * R3.4: манифест CI-артефактов.
 *
 * Собирает HTML/JSON/SARIF и служебные файлы прогона в `artifacts.json`:
 * относительный путь, размер и SHA-256. Манифест детерминирован и не
 * содержит абсолютных путей, поэтому его можно публиковать как артефакт
 * CI и использовать для проверки целостности.
 */

import fs from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";
import { GENERATOR } from "./json.js";

export const ARTIFACT_SCHEMA_VERSION = "1.0";

const KIND_ORDER = [
    "html",
    "json",
    "sarif",
    "manifest",
    "summary",
    "baseline",
    "inventory",
    "checks",
    "other",
];

function kindRank(kind) {
    const index = KIND_ORDER.indexOf(kind);
    return index === -1 ? KIND_ORDER.length : index;
}

function compareStrings(left, right) {
    if (left === right) return 0;
    return left < right ? -1 : 1;
}

function relativeArtifactPath(runDir, filePath) {
    const root = path.resolve(runDir);
    const absolute = path.resolve(filePath);
    const relative = path.relative(root, absolute);

    if (!relative || relative.startsWith("..") || path.isAbsolute(relative)) {
        return null;
    }

    return relative.split(path.sep).join("/");
}

function hashFile(filePath) {
    return createHash("sha256").update(fs.readFileSync(filePath)).digest("hex");
}

function normalizeFileEntries(files) {
    const entries = [];

    for (const file of Array.isArray(files) ? files : []) {
        if (!file || typeof file !== "object") continue;
        if (typeof file.path !== "string" || !file.path.trim()) continue;

        entries.push({
            kind: KIND_ORDER.includes(file.kind) ? file.kind : "other",
            path: file.path,
        });
    }

    return entries;
}

/**
 * Формирует манифест. Отсутствующие файлы и пути вне каталога прогона
 * пропускаются: манифест не должен ссылаться на чужие/абсолютные пути.
 */
export function buildArtifactManifest({
    runDir,
    files = [],
    generatedAt = new Date().toISOString(),
    target = {},
    status = "ok",
    blocking = false,
    counts = null,
    retest = null,
} = {}) {
    const entries = [];

    for (const file of normalizeFileEntries(files)) {
        const absolute = path.resolve(file.path);
        const relative = relativeArtifactPath(runDir, absolute);
        if (!relative) continue;

        let stat;
        try {
            stat = fs.statSync(absolute);
        } catch {
            continue;
        }
        if (!stat.isFile()) continue;

        entries.push({
            kind: file.kind,
            path: relative,
            bytes: stat.size,
            sha256: hashFile(absolute),
        });
    }

    entries.sort(
        (left, right) =>
            kindRank(left.kind) - kindRank(right.kind) ||
            compareStrings(left.path, right.path)
    );

    return {
        schemaVersion: ARTIFACT_SCHEMA_VERSION,
        generator: { ...GENERATOR },
        generatedAt,
        target: {
            domain: target.domain ?? null,
            url: target.url ?? null,
        },
        status: blocking ? "blocked" : status,
        blocking: blocking === true,
        counts: counts ?? null,
        ...(retest ? { retest } : {}),
        files: entries,
    };
}

/**
 * Пишет `artifacts.json` в каталог прогона и возвращает путь и манифест.
 */
export function writeArtifactManifest(options = {}) {
    const manifest = buildArtifactManifest(options);
    const manifestPath = path.join(path.resolve(options.runDir), "artifacts.json");

    fs.writeFileSync(
        manifestPath,
        `${JSON.stringify(manifest, null, 2)}\n`,
        "utf-8"
    );

    return {
        path: manifestPath,
        manifest,
    };
}
