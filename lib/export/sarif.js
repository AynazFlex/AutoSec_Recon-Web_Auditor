import { normalizeFinding } from "../finding.js";
import { GENERATOR, sortFindings } from "./json.js";

export const SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json";
export const SARIF_VERSION = "2.1.0";

const SARIF_LEVEL = {
    critical: "error",
    high: "error",
    medium: "warning",
    low: "note",
    info: "note",
};

function extractUri(finding) {
    for (const value of [finding.request, finding.evidence]) {
        if (typeof value !== "string") continue;
        const match = value.match(/https?:\/\/[^\s"'<>),;]+/i);
        if (match) return match[0];
    }
    return null;
}

function buildRules(findings) {
    const ruleIndex = new Map();
    const rules = [];

    for (const finding of findings) {
        if (ruleIndex.has(finding.id)) continue;

        ruleIndex.set(finding.id, rules.length);
        const rule = {
            id: finding.id,
            name: finding.id,
            shortDescription: { text: finding.title || finding.id },
            fullDescription: {
                text: finding.remediation || finding.title || finding.id,
            },
            properties: {
                category: finding.category,
                severity: finding.severity,
                tags: finding.tags,
            },
        };

        const helpUri = finding.references.find((reference) =>
            /^https?:\/\//i.test(reference)
        );
        if (helpUri) rule.helpUri = helpUri;

        rules.push(rule);
    }

    return { ruleIndex, rules };
}

function buildResult(finding, ruleIndex) {
    const result = {
        ruleId: finding.id,
        ruleIndex: ruleIndex.get(finding.id),
        level: SARIF_LEVEL[finding.severity] || "note",
        message: { text: finding.title || finding.id },
        partialFingerprints: {
            "autosecFindingId/v1": finding.id,
        },
        properties: {
            id: finding.id,
            severity: finding.severity,
            category: finding.category,
            confidence: finding.confidence,
            cvss: finding.cvss,
            evidence: finding.evidence,
            remediation: finding.remediation,
            source: finding.source,
            tags: finding.tags,
        },
    };

    const uri = extractUri(finding);
    if (uri) {
        result.locations = [
            {
                physicalLocation: {
                    artifactLocation: { uri },
                },
            },
        ];
    }

    return result;
}

/**
 * Формирует SARIF 2.1.0 для CI: critical/high → error, medium → warning,
 * low/info → note. Один rule на уникальный id находки.
 */
export function buildSarifReport(summary = {}, options = {}) {
    const generatedAt = options.generatedAt || new Date().toISOString();
    const findings = sortFindings(
        (Array.isArray(summary.findings) ? summary.findings : []).map(
            normalizeFinding
        )
    );
    const { ruleIndex, rules } = buildRules(findings);

    return {
        $schema: SARIF_SCHEMA,
        version: SARIF_VERSION,
        runs: [
            {
                tool: {
                    driver: {
                        name: GENERATOR.name,
                        version: GENERATOR.version,
                        rules,
                    },
                },
                results: findings.map((finding) =>
                    buildResult(finding, ruleIndex)
                ),
                properties: {
                    generatedAt,
                    target: summary.domain ?? null,
                    baseline: options.baseline ?? null,
                    ...(options.retest ? { retest: options.retest } : {}),
                },
            },
        ],
    };
}
