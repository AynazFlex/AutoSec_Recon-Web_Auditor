import fs from "node:fs";
import path from "node:path";
import { normalizeFinding, severityRank } from "./finding.js";

/**
 * T2: старые находки этапа headers и канонические находки пассивных проверок
 * заголовков описывают одну проблему. Карта используется для сравнения
 * (diff/baseline), при этом id в выводе не переименовываются.
 */
export const FINDING_ID_ALIASES = Object.freeze({
    "header.strict-transport-security": "checks.hsts.missing",
    "header.content-security-policy": "checks.csp.missing",
    "header.x-frame-options": "checks.clickjacking.missing",
});

/** Канонический id для сравнения находок (алиасы header.* → checks.*). */
export function canonicalFindingId(id) {
    const text = String(id ?? "");
    return FINDING_ID_ALIASES[text] || text;
}

export function findingKey(finding = {}) {
    if (finding.id) return canonicalFindingId(finding.id);
    return [
        finding.category || "other",
        finding.title || "",
        finding.evidence || "",
    ].join("|");
}

function groupFindings(findings) {
    const groups = new Map();

    for (const finding of findings) {
        const key = findingKey(finding);
        if (!groups.has(key)) groups.set(key, []);
        groups.get(key).push(finding);
    }

    return groups;
}

/**
 * Сравнивает находки двух прогонов по стабильному id.
 * Возвращает новые, исчезнувшие и сохранившиеся находки.
 */
export function compareFindings(previous = [], current = []) {
    const previousGroups = groupFindings(previous);
    const currentGroups = groupFindings(current);
    const added = [];
    const fixed = [];
    const persisting = [];

    for (const [key, currentList] of currentGroups) {
        const previousList = previousGroups.get(key) || [];
        const matched = Math.min(previousList.length, currentList.length);

        for (let index = 0; index < matched; index += 1) {
            persisting.push(currentList[index]);
        }
        for (let index = matched; index < currentList.length; index += 1) {
            added.push(currentList[index]);
        }
    }

    for (const [key, previousList] of previousGroups) {
        const currentList = currentGroups.get(key) || [];
        for (let index = currentList.length; index < previousList.length; index += 1) {
            fixed.push(previousList[index]);
        }
    }

    return {
        added,
        fixed,
        persisting,
        counts: {
            added: added.length,
            fixed: fixed.length,
            persisting: persisting.length,
        },
    };
}

function baselineSnapshot(baseline) {
    if (Array.isArray(baseline)) return null;
    if (!baseline || typeof baseline !== "object") return null;
    return {
        generatedAt: baseline.generatedAt ?? null,
        domain: baseline.domain ?? null,
        version: baseline.version ?? null,
    };
}

function baselineEntries(baseline) {
    if (Array.isArray(baseline)) return baseline;
    if (baseline && Array.isArray(baseline.findings)) return baseline.findings;
    return [];
}

function entryCount(entry) {
    return Number.isInteger(entry?.count) && entry.count > 0 ? entry.count : 1;
}

/**
 * Сравнивает текущий прогон со статическим baseline.
 *
 * Ключ сравнения — стабильный id находки (без severity), поэтому рост
 * критичности известной находки распознаётся как `regressed`, а не как
 * новая находка. Статусы:
 * - `new` — находки нет в baseline;
 * - `open` — находка есть в baseline, критичность не выросла;
 * - `regressed` — находка была в baseline, но стала опаснее;
 * - `fixed` — находка была в baseline и исчезла.
 *
 * Повторяющиеся находки учитываются по `count`, поэтому baseline из
 * двух одинаковых записей не скрывает третью.
 */
export function compareWithBaseline(current = [], baseline = []) {
    const buckets = new Map();
    let baselineTotal = 0;

    for (const entry of baselineEntries(baseline)) {
        const finding = normalizeFinding(entry);
        const key = findingKey(finding);
        if (!buckets.has(key)) buckets.set(key, new Map());

        const bySeverity = buckets.get(key);
        const severity = finding.severity;
        const existing = bySeverity.get(severity);
        const count = entryCount(entry);

        if (existing) {
            existing.count += count;
        } else {
            bySeverity.set(severity, { count, finding });
        }
        baselineTotal += count;
    }

    const added = [];
    const open = [];
    const regressed = [];

    for (const rawFinding of current) {
        const finding = normalizeFinding(rawFinding);
        const bySeverity = buckets.get(findingKey(finding));

        if (!bySeverity || bySeverity.size === 0) {
            added.push(finding);
            continue;
        }

        let matchedSeverity = null;

        if (bySeverity.get(finding.severity)?.count > 0) {
            matchedSeverity = finding.severity;
        } else {
            for (const [severity, bucket] of bySeverity) {
                if (bucket.count <= 0) continue;
                if (
                    matchedSeverity === null ||
                    severityRank(severity) < severityRank(matchedSeverity)
                ) {
                    matchedSeverity = severity;
                }
            }
        }

        if (matchedSeverity === null) {
            added.push(finding);
            continue;
        }

        const bucket = bySeverity.get(matchedSeverity);
        bucket.count -= 1;

        if (severityRank(finding.severity) < severityRank(matchedSeverity)) {
            regressed.push(finding);
        } else {
            open.push(finding);
        }
    }

    const fixed = [];
    let fixedCount = 0;

    for (const bySeverity of buckets.values()) {
        for (const bucket of bySeverity.values()) {
            if (bucket.count <= 0) continue;
            fixed.push({ ...bucket.finding, count: bucket.count });
            fixedCount += bucket.count;
        }
    }

    return {
        baseline: baselineSnapshot(baseline),
        new: added,
        open,
        regressed,
        fixed,
        counts: {
            new: added.length,
            open: open.length,
            regressed: regressed.length,
            fixed: fixedCount,
            baseline: baselineTotal,
            current: current.length,
        },
    };
}

const RUN_ID_PATTERN = /^\d{14}$/;

function formatRunTimestamp(ms) {
    return new Date(ms)
        .toISOString()
        .replace(/[-:]/g, "")
        .replace("T", "")
        .split(".")[0];
}

/**
 * Выбирает каталог прогона:
 * - явный AUTOSEC_RUN_ID (14 цифр) — общий каталог пайплайна run.sh
 *   для scanner.js и web_scanner.js;
 * - иначе всегда создаёт новый уникальный run_* рядом с предыдущими.
 */
export function resolveRunDir(baseScanDir, options = {}) {
    const explicitRunId = options.runId ?? process.env.AUTOSEC_RUN_ID;
    if (typeof explicitRunId === "string" && RUN_ID_PATTERN.test(explicitRunId)) {
        const sharedDir = path.join(baseScanDir, `run_${explicitRunId}`);
        fs.mkdirSync(sharedDir, { recursive: true });
        return sharedDir;
    }

    const startMs =
        options.now instanceof Date
            ? options.now.getTime()
            : Number.isFinite(options.now)
              ? options.now
              : Date.now();
    let timestampMs = startMs;
    let runDir = "";
    do {
        runDir = path.join(
            baseScanDir,
            `run_${formatRunTimestamp(timestampMs)}`
        );
        timestampMs += 1000;
    } while (fs.existsSync(runDir));
    fs.mkdirSync(runDir, { recursive: true });
    return runDir;
}

/**
 * Ищет ближайший предыдущий run_* с summary.json.
 */
export function findPreviousRunDir(currentRunDir) {
    const baseDir = path.dirname(currentRunDir);
    const currentName = path.basename(currentRunDir);

    let entries;
    try {
        entries = fs.readdirSync(baseDir, { withFileTypes: true });
    } catch {
        return null;
    }

    const runDirs = entries
        .filter((entry) => entry.isDirectory() && entry.name.startsWith("run_"))
        .map((entry) => entry.name)
        .filter((name) =>
            fs.existsSync(path.join(baseDir, name, "summary.json"))
        )
        .sort();

    const currentIndex = runDirs.indexOf(currentName);
    const previousName =
        currentIndex > 0
            ? runDirs[currentIndex - 1]
            : runDirs.filter((name) => name < currentName).pop();

    return previousName ? path.join(baseDir, previousName) : null;
}
