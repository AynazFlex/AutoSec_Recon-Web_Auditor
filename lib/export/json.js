import { createRequire } from "node:module";
import { normalizeFinding, severityRank, SEVERITIES } from "../finding.js";

const require = createRequire(import.meta.url);
const packageJson = require("../../package.json");

export const JSON_SCHEMA_VERSION = "1.0";
export const GENERATOR = {
    name: packageJson.name,
    version: packageJson.version,
};

function compareStrings(left, right) {
    if (left === right) return 0;
    return left < right ? -1 : 1;
}

/**
 * Детерминированный порядок находок: сначала критичность, затем id,
 * evidence и title. Нужен для стабильного экспорта и golden-тестов.
 */
export function sortFindings(findings = []) {
    return [...findings].sort(
        (left, right) =>
            severityRank(left.severity) - severityRank(right.severity) ||
            compareStrings(left.id || "", right.id || "") ||
            compareStrings(left.evidence || "", right.evidence || "") ||
            compareStrings(left.title || "", right.title || "")
    );
}

function countBySeverity(findings) {
    const counts = {};
    for (const severity of SEVERITIES) counts[severity] = 0;
    for (const finding of findings) {
        if (Object.hasOwn(counts, finding.severity)) {
            counts[finding.severity] += 1;
        }
    }
    return counts;
}

/**
 * Стабильная JSON-схема экспорта находок.
 *
 * Все поля находки уже нормализованы Finding v2, поэтому набор ключей
 * и их типы не зависят от источника находки.
 */
export function buildJsonReport(summary = {}, options = {}) {
    const generatedAt = options.generatedAt || new Date().toISOString();
    const findings = sortFindings(
        (Array.isArray(summary.findings) ? summary.findings : []).map(
            normalizeFinding
        )
    );

    const report = {
        schemaVersion: JSON_SCHEMA_VERSION,
        generator: { ...GENERATOR },
        generatedAt,
        target: {
            domain: summary.domain ?? null,
        },
        baseline: options.baseline ?? null,
        counts: {
            total: findings.length,
            bySeverity: countBySeverity(findings),
        },
        findings,
    };

    if (options.retest) report.retest = options.retest;
    return report;
}
