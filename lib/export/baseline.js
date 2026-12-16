import fs from "node:fs";
import path from "node:path";
import { normalizeFinding } from "../finding.js";
import { canonicalFindingId, compareWithBaseline, findingKey } from "../diff.js";

export const BASELINE_VERSION = 1;

function compareStrings(left, right) {
    if (left === right) return 0;
    return left < right ? -1 : 1;
}

/**
 * Ключ baseline учитывает и стабильный id находки, и критичность.
 * Если известная medium-находка стала critical, она снова считается новой.
 */
export function baselineKey(finding) {
    const normalized = normalizeFinding(finding);
    return `${findingKey(normalized)}|${normalized.severity}`;
}

/**
 * Создаёт baseline-снимок находок. Дубликаты схлопываются в count,
 * чтобы фильтрация не теряла повторяющиеся находки.
 */
export function buildBaseline(findings = [], options = {}) {
    const generatedAt = options.generatedAt || new Date().toISOString();
    const groups = new Map();

    for (const rawFinding of findings) {
        const finding = normalizeFinding(rawFinding);
        const key = baselineKey(finding);
        const existing = groups.get(key);

        if (existing) {
            existing.count += 1;
            continue;
        }

        groups.set(key, {
            key,
            id: finding.id,
            title: finding.title,
            severity: finding.severity,
            category: finding.category,
            count: 1,
        });
    }

    const entries = [...groups.values()].sort((left, right) =>
        compareStrings(left.key, right.key)
    );

    return {
        version: BASELINE_VERSION,
        generatedAt,
        domain: options.domain ?? null,
        findings: entries,
    };
}

/**
 * Читает baseline-документ: полный объект с метаданными или массив
 * находок для совместимости с ручными baseline.
 */
export function readBaselineDocument(filePath) {
    const data = JSON.parse(fs.readFileSync(filePath, "utf-8"));
    if (Array.isArray(data)) return { findings: data };
    if (data && Array.isArray(data.findings)) return data;
    throw new Error("baseline должен содержать массив findings");
}

/**
 * Читает только массив находок baseline.
 */
export function readBaselineFile(filePath) {
    return readBaselineDocument(filePath).findings;
}

/**
 * Сравнивает текущие находки с baseline и возвращает retest-статусы
 * `new`/`open`/`regressed`/`fixed`. Является тонкой обёрткой над
 * `compareWithBaseline`, чтобы экспорт и отчёт использовали одну логику.
 */
export function compareBaseline(findings = [], baseline = []) {
    return compareWithBaseline(findings, baseline);
}

/**
 * Записывает baseline-снимок, создавая каталог при необходимости.
 */
export function writeBaselineFile(filePath, findings = [], options = {}) {
    const baseline = buildBaseline(findings, options);
    fs.mkdirSync(path.dirname(path.resolve(filePath)), { recursive: true });
    fs.writeFileSync(
        filePath,
        `${JSON.stringify(baseline, null, 2)}\n`,
        "utf-8"
    );
    return baseline;
}

/**
 * Канонизирует строковый ключ baseline (`<findingKey>|<severity>`), чтобы
 * старые baseline-файлы с `header.*` сравнивались с `checks.*`.
 */
function canonicalBaselineKey(key) {
    const text = String(key ?? "");
    const separator = text.lastIndexOf("|");
    if (separator < 0) return canonicalFindingId(text);
    return `${canonicalFindingId(text.slice(0, separator))}${text.slice(
        separator
    )}`;
}

/**
 * Делит находки на новые и известные по baseline. Известные находки
 * поглощаются не более count раз — так повторяющиеся находки не
 * маскируют дополнительные вхождения.
 */
export function filterKnownFindings(findings = [], baseline = []) {
    const entries = Array.isArray(baseline)
        ? baseline
        : Array.isArray(baseline?.findings)
          ? baseline.findings
          : [];
    const remaining = new Map();

    for (const entry of entries) {
        const key =
            typeof entry?.key === "string" && entry.key
                ? canonicalBaselineKey(entry.key)
                : baselineKey(entry);
        const count =
            Number.isInteger(entry?.count) && entry.count > 0
                ? entry.count
                : 1;
        remaining.set(key, (remaining.get(key) || 0) + count);
    }

    const fresh = [];
    const known = [];

    for (const rawFinding of findings) {
        const finding = normalizeFinding(rawFinding);
        const key = baselineKey(finding);
        const count = remaining.get(key) || 0;

        if (count > 0) {
            remaining.set(key, count - 1);
            known.push(finding);
        } else {
            fresh.push(finding);
        }
    }

    return {
        findings: fresh,
        suppressed: known,
        counts: {
            new: fresh.length,
            known: known.length,
        },
    };
}

/**
 * true, если после фильтрации остались новые critical/high.
 * Именно этот флаг определяет падение CI.
 */
export function hasBlockingFindings(findings = []) {
    return findings.some((finding) => {
        const severity = normalizeFinding(finding).severity;
        return severity === "critical" || severity === "high";
    });
}
