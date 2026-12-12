import fs from "node:fs";
import path from "node:path";
import { buildJsonReport } from "./json.js";
import { buildSarifReport } from "./sarif.js";
import {
    compareBaseline,
    hasBlockingFindings,
    readBaselineDocument,
    writeBaselineFile,
} from "./baseline.js";

export const EXPORT_FORMATS = ["html", "json", "sarif"];

/**
 * Пишет запрошенные машиночитаемые экспорты в каталог прогона.
 *
 * `--baseline <path>`:
 * - файл существует — известные находки исключаются из экспорта,
 *   `blocking` = true только при новых critical/high;
 * - файла нет — он создаётся из текущих находок (bootstrap), падения нет.
 *
 * summary.json и HTML-отчёт по-прежнему содержат все находки.
 */
export function writeExports({
    summary = {},
    runDir,
    formats = ["html"],
    baselinePath = "",
    domain = summary.domain,
    generatedAt = new Date().toISOString(),
    createBaselineIfMissing = true,
} = {}) {
    const allFindings = Array.isArray(summary.findings)
        ? summary.findings
        : [];
    const selectedFormats = new Set(formats);
    let exportFindings = allFindings;
    let baseline = null;
    let retest = null;
    let blocking = false;

    if (baselinePath) {
        const resolvedPath = path.resolve(baselinePath);

        if (fs.existsSync(resolvedPath)) {
            const document = readBaselineDocument(resolvedPath);
            retest = compareBaseline(allFindings, document);

            // В экспорт и CI попадают только неизвестные и регрессировавшие
            // находки: open/fixed уже известны по baseline.
            exportFindings = [...retest.new, ...retest.regressed];
            blocking = hasBlockingFindings(exportFindings);
            baseline = {
                path: baselinePath,
                created: false,
                generatedAt: retest.baseline?.generatedAt ?? null,
                known: retest.counts.open,
                new: retest.counts.new,
                fixed: retest.counts.fixed,
                regressed: retest.counts.regressed,
            };
        } else if (createBaselineIfMissing) {
            writeBaselineFile(resolvedPath, allFindings, {
                domain,
                generatedAt,
            });
            baseline = {
                path: baselinePath,
                created: true,
                known: 0,
                new: allFindings.length,
            };
        }
    }

    const retestMeta = retest
        ? { baseline: retest.baseline, counts: retest.counts }
        : null;
    const reportSummary = { ...summary, findings: exportFindings };
    const files = {};

    if (selectedFormats.has("json")) {
        files.json = path.join(runDir, "findings.json");
        fs.writeFileSync(
            files.json,
            `${JSON.stringify(
                buildJsonReport(reportSummary, {
                    generatedAt,
                    baseline,
                    retest: retestMeta,
                }),
                null,
                2
            )}\n`,
            "utf-8"
        );
    }

    if (selectedFormats.has("sarif")) {
        files.sarif = path.join(runDir, "findings.sarif");
        fs.writeFileSync(
            files.sarif,
            `${JSON.stringify(
                buildSarifReport(reportSummary, {
                    generatedAt,
                    baseline,
                    retest: retestMeta,
                }),
                null,
                2
            )}\n`,
            "utf-8"
        );
    }

    return {
        files,
        baseline,
        retest,
        blocking,
        findings: exportFindings,
    };
}
