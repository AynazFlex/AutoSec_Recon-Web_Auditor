/**
 * C2.7: зависимости и CVE (safe mode).
 *
 * Две проверки:
 *   - `cve.inventory` — пассивная. Берёт уже собранный инвентарь технологий
 *     (офлайн-кэш OSV/NVD и `npm audit` локального проекта) и превращает
 *     **только точные** совпадения по версии/диапазону в находки. Если кэш
 *     не задан, CVE не выдумываются;
 *   - `cve.nuclei` — активная и **двойная opt-in** проверка
 *     (`checks.cve.nuclei=true` + `--active`). Запускает nuclei только с
 *     безопасными CVE-шаблонами, без interactsh и intrusive/bruteforce/fuzz/dos
 *     тегов. Результат — кандидат на ручное подтверждение, а не доказанная
 *     эксплуатация.
 *
 * В evidence попадают версия компонента, источник (offline cache/npm audit)
 * и id шаблона. Тела запросов/ответов nuclei не сохраняются.
 */

import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { buildInventoryFindings } from "../inventory.js";
import { which } from "../tools.js";
import { stableId } from "./helpers.js";

const execFileAsync = promisify(execFile);

const MAX_INVENTORY_FINDINGS = 50;
const MAX_NUCLEI_FINDINGS = 100;
const MAX_NUCLEI_OUTPUT_BYTES = 20 * 1024 * 1024;
const DEFAULT_NUCLEI_TIMEOUT_MS = 2 * 60 * 1000;
const DEFAULT_NUCLEI_RATE_LIMIT = 10;
const DEFAULT_NUCLEI_SEVERITY = "critical,high,medium";
const NUCLEI_SAFE_TAGS = "cve";
const NUCLEI_EXCLUDE_TAGS = "intrusive,bruteforce,fuzz,dos";
const NUCLEI_SEVERITIES = [
    "critical",
    "high",
    "medium",
    "low",
    "info",
    "unknown",
];

function isPlainObject(value) {
    return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function clampInt(value, fallback, min, max) {
    const number = Number(value);
    if (!Number.isFinite(number)) return fallback;
    return Math.min(max, Math.max(min, Math.trunc(number)));
}

function normalizeSeverity(value) {
    const severity = String(value ?? "").trim().toLowerCase();
    switch (severity) {
        case "critical":
            return "critical";
        case "high":
            return "high";
        case "moderate":
        case "medium":
            return "medium";
        case "low":
            return "low";
        case "info":
        case "informational":
            return "info";
        default:
            return "info";
    }
}

function normalizeSeverityList(value) {
    const raw = Array.isArray(value) ? value : String(value ?? "").split(",");
    const severities = [];
    for (const item of raw) {
        const severity = String(item ?? "").trim().toLowerCase();
        if (!NUCLEI_SEVERITIES.includes(severity)) continue;
        if (!severities.includes(severity)) severities.push(severity);
    }
    return severities.length > 0 ? severities.join(",") : "";
}

/** URL срабатывания без query/fragment/credentials — в evidence только путь. */
function safeMatchedUrl(raw) {
    const value = String(raw ?? "").trim();
    if (!value) return "";
    try {
        const url = new URL(value);
        if (url.protocol !== "http:" && url.protocol !== "https:") return "";
        url.username = "";
        url.password = "";
        url.search = "";
        url.hash = "";
        return url.toString();
    } catch {
        return value.split("?")[0].slice(0, 300);
    }
}

function safeReferences(value) {
    const raw = Array.isArray(value) ? value : value ? [value] : [];
    const references = [];
    for (const item of raw) {
        const url = typeof item === "string" ? item : item?.url;
        if (typeof url !== "string" || !/^https?:\/\//i.test(url)) continue;
        if (!references.includes(url)) references.push(url);
        if (references.length >= 10) break;
    }
    return references;
}

/**
 * Параметры запуска nuclei в safe mode. Экспортируется для тестов:
 * проверяем, что запрещены interactsh и агрессивные теги.
 */
export function buildNucleiArgs(baseUrl, options = {}) {
    const rateLimit = clampInt(
        options.rateLimit,
        DEFAULT_NUCLEI_RATE_LIMIT,
        1,
        150
    );
    const requestTimeout = clampInt(options.requestTimeout, 10, 1, 60);
    const severity =
        normalizeSeverityList(options.severity) || DEFAULT_NUCLEI_SEVERITY;

    return [
        "-u",
        String(baseUrl),
        "-jsonl",
        "-silent",
        "-no-color",
        "-no-interactsh",
        "-disable-update-check",
        "-tags",
        NUCLEI_SAFE_TAGS,
        "-exclude-tags",
        NUCLEI_EXCLUDE_TAGS,
        "-severity",
        severity,
        "-rate-limit",
        String(rateLimit),
        "-concurrency",
        "10",
        "-retries",
        "1",
        "-timeout",
        String(requestTimeout),
    ];
}

/**
 * Разбирает JSONL-вывод nuclei. Сохраняет только безопасные поля:
 * id шаблона, имя, критичность, путь срабатывания и CVE-ссылки.
 */
export function parseNucleiOutput(output) {
    const results = [];
    const seen = new Set();

    for (const line of String(output ?? "").split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed.startsWith("{")) continue;

        let entry;
        try {
            entry = JSON.parse(trimmed);
        } catch {
            continue;
        }
        if (!isPlainObject(entry)) continue;

        const templateId = String(
            entry["template-id"] ??
                entry.templateID ??
                entry.template ??
                ""
        ).trim();
        if (!templateId) continue;

        const info = isPlainObject(entry.info) ? entry.info : {};
        const name = String(info.name || entry.name || templateId)
            .replace(/\s+/g, " ")
            .trim()
            .slice(0, 200);
        const matchedAt = safeMatchedUrl(
            entry["matched-at"] ??
                entry.matched ??
                entry.host ??
                entry.url ??
                ""
        );
        const key = `${templateId}|${matchedAt}`;
        if (seen.has(key)) continue;
        seen.add(key);

        const classification = isPlainObject(info.classification)
            ? info.classification
            : {};
        const cveRaw = Array.isArray(classification["cve-id"])
            ? classification["cve-id"][0]
            : classification["cve-id"] ??
              classification.cve ??
              entry["cve-id"];
        const cveId = cveRaw ? String(cveRaw).trim().slice(0, 40) : "";

        results.push({
            templateId: templateId.slice(0, 100),
            name,
            severity: normalizeSeverity(info.severity ?? entry.severity),
            matchedAt,
            cveId,
            references: safeReferences(info.reference),
        });
    }

    return results;
}

/**
 * `cve.inventory` — пассивная проверка по единому inventory.
 * Использует `buildInventoryFindings`, поэтому совпадения уже точные:
 * без версии компонент не матчится, диапазоны проверяются по semver.
 */
export function createCveInventoryCheck(options = {}) {
    const maxFindings = clampInt(
        options.maxFindings,
        MAX_INVENTORY_FINDINGS,
        1,
        500
    );

    return {
        id: "cve.inventory",
        title: "Зависимости и CVE (inventory)",
        description:
            "Пассивно сопоставляет компоненты и версии из inventory с офлайн-кэшем OSV/NVD и результатами npm audit; без кэша CVE не выдумываются.",
        category: "checks",
        severity: "medium",
        passive: true,
        active: false,
        async run(context) {
            const tech = isPlainObject(context.inventory?.technologies)
                ? context.inventory.technologies
                : null;

            if (!tech) {
                context.note(
                    "cve.inventory: в inventory нет технологий (этап инвентаря отключён или не выполнялся)"
                );
                return [];
            }

            const advisories = Array.isArray(tech.advisories)
                ? tech.advisories
                : [];
            const npm = isPlainObject(tech.npm) ? tech.npm : null;
            const npmVulns = Array.isArray(npm?.vulnerabilities)
                ? npm.vulnerabilities
                : [];
            const components = Array.isArray(tech.components)
                ? tech.components
                : [];
            const cachePath = String(
                tech.settings?.advisoriesPath ||
                    context.inventory?.settings?.tech?.advisoriesPath ||
                    ""
            );

            if (advisories.length === 0 && npmVulns.length === 0) {
                const cacheState = cachePath
                    ? `кэш: ${cachePath}`
                    : "офлайн-кэш не задан";
                const auditState = npm
                    ? "npm audit выполнен"
                    : "npm audit не запускался";
                context.note(
                    `cve.inventory: совпадений нет (компонентов: ${components.length}, ${cacheState}, ${auditState})`
                );
                return [];
            }

            const findings = buildInventoryFindings(tech).slice(
                0,
                maxFindings
            );
            context.note(
                `cve.inventory: advisories ${advisories.length}, npm-уязвимостей ${npmVulns.length}, находок ${findings.length}`
            );
            return findings;
        },
    };
}

function nucleiFinding(result) {
    const cve = result.cveId ? ` (${result.cveId})` : "";
    return {
        id: stableId(
            "checks.cve.nuclei",
            `${result.templateId}|${result.matchedAt}`
        ),
        title: `nuclei: ${result.name || result.templateId}`,
        severity: result.severity,
        confidence: result.cveId ? "high" : "medium",
        evidence:
            `шаблон ${result.templateId}${cve} (${result.severity}); ` +
            `срабатывание: ${result.matchedAt || "URL не указан"}; ` +
            `источник: nuclei (safe mode, теги: ${NUCLEI_SAFE_TAGS}, без interactsh)`,
        request: result.matchedAt ? `GET ${result.matchedAt}` : null,
        response: "nuclei: совпадение шаблона",
        remediation:
            `Проверьте срабатывание шаблона ${result.templateId} вручную: ` +
            "nuclei подтверждает сигнатуру, но не эксплуатацию. Обновите уязвимый компонент до версии без CVE.",
        references: result.references,
        tags: ["cve", "nuclei", "active"],
    };
}

async function defaultExecNuclei(binary, args, options = {}) {
    const { stdout } = await execFileAsync(binary, args, {
        timeout: options.timeoutMs,
        maxBuffer: MAX_NUCLEI_OUTPUT_BYTES,
        env: {
            ...process.env,
            PATH: `/opt/homebrew/bin:/usr/local/bin:${process.env.PATH || ""}`,
        },
    });
    return { stdout };
}

/**
 * `cve.nuclei` — активная opt-in проверка. По умолчанию выключена и без
 * `--active` пропускается runner'ом. `exec`/`resolveBinary` можно подменить
 * в тестах, чтобы не запускать внешний бинарник.
 */
export function createNucleiCheck(options = {}) {
    const enabled = options.nuclei === true;
    const timeoutMs = clampInt(
        options.nucleiTimeoutMs,
        DEFAULT_NUCLEI_TIMEOUT_MS,
        5 * 1000,
        30 * 60 * 1000
    );
    const rateLimit = clampInt(
        options.nucleiRateLimit,
        DEFAULT_NUCLEI_RATE_LIMIT,
        1,
        150
    );
    const severity =
        normalizeSeverityList(options.nucleiSeverity) ||
        DEFAULT_NUCLEI_SEVERITY;
    const resolveBinary =
        typeof options.resolveBinary === "function"
            ? options.resolveBinary
            : which;
    const exec =
        typeof options.exec === "function" ? options.exec : defaultExecNuclei;

    return {
        id: "cve.nuclei",
        title: "CVE-шаблоны nuclei (safe mode)",
        description:
            "Активная opt-in проверка nuclei только по CVE-шаблонам без interactsh и intrusive/bruteforce/fuzz/dos; результат требует ручного подтверждения.",
        category: "checks",
        severity: "high",
        passive: false,
        active: true,
        timeoutMs,
        async run(context) {
            if (!enabled) {
                context.note(
                    "cve.nuclei=false: активный запуск nuclei отключён (opt-in)"
                );
                return [];
            }

            const binary = resolveBinary("nuclei");
            if (!binary) {
                context.note(
                    "cve.nuclei: nuclei не найден в PATH, проверка пропущена"
                );
                return [];
            }

            const args = buildNucleiArgs(context.baseUrl, {
                rateLimit,
                severity,
                requestTimeout: Math.min(
                    30,
                    Math.max(1, Math.floor(timeoutMs / 1000))
                ),
            });
            context.note(
                `cve.nuclei: запуск nuclei (теги: ${NUCLEI_SAFE_TAGS}; исключено: ${NUCLEI_EXCLUDE_TAGS})`
            );

            let stdout = "";
            try {
                const result = await exec(binary, args, { timeoutMs });
                stdout = String(result?.stdout ?? "");
            } catch (err) {
                stdout = String(err?.stdout ?? "");
                if (!stdout.trim()) {
                    context.note(
                        `cve.nuclei: ошибка nuclei: ${err?.code || err?.message || String(err)}`
                    );
                    return [];
                }
            }

            const parsed = parseNucleiOutput(stdout);
            const confirmed = parsed.filter(
                (result) =>
                    result.cveId ||
                    /^CVE-\d{4}-\d+$/i.test(result.templateId)
            );
            if (confirmed.length === 0) {
                context.note(
                    "cve.nuclei: nuclei не нашёл подтверждённых CVE-срабатываний"
                );
                return [];
            }

            context.note(
                `cve.nuclei: срабатываний ${confirmed.length} (требуется ручное подтверждение)`
            );
            return confirmed
                .slice(0, MAX_NUCLEI_FINDINGS)
                .map(nucleiFinding);
        },
    };
}

export const CVE_CHECKS = [createCveInventoryCheck(), createNucleiCheck()];
