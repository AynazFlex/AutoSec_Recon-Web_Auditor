/**
 * C2.3b: error/time-based SQL injection (safe mode).
 *
 * Две активные проверки:
 *   - `sqli.error` — подставляет синтаксические payload'ы в query-параметры
 *     из inventory и ищет сигнатуры SQL-ошибок, которых не было в baseline;
 *   - `sqli.time` — подставляет SLEEP/pg_sleep/WAITFOR и сравнивает время
 *     ответа с baseline, подтверждая задержку повторным запросом.
 *
 * Только GET, только явный `--active`. Находки не создаются без
 * воспроизводимого подтверждения (baseline + повторный запрос).
 */

import {
    collectQueryCandidates,
    stableId,
    withQueryValue,
} from "./helpers.js";

const MAX_BODY_BYTES = 512 * 1024;
const MAX_ERROR_CANDIDATES = 4;
const MAX_TIME_CANDIDATES = 2;

const ERROR_PAYLOADS = ["'", '"', "')"];

const TIME_PAYLOADS = [
    {
        db: "MySQL/MariaDB",
        payload: "' AND SLEEP(2)-- -",
        delayMs: 2000,
    },
    {
        db: "PostgreSQL",
        payload: "'; SELECT pg_sleep(2)-- -",
        delayMs: 2000,
    },
    {
        db: "MSSQL",
        payload: "'; WAITFOR DELAY '0:0:2'-- -",
        delayMs: 2000,
    },
];

const TIME_THRESHOLD_MS = 1000;

// Достаточно специфичные сигнатуры, чтобы не считать обычное слово SQL
// ошибкой. Проверка baseline отсекает страницы, которые и так показывают
// SQL-ошибку без инъекции.
const SQL_ERROR_PATTERNS = [
    {
        name: "mysql-syntax",
        pattern: /you have an error in your sql syntax[^<]{0,200}/i,
    },
    {
        name: "mysql-warning",
        pattern: /warning\s*:\s*mysqli?_[a-z_]+\([^)]*\)[^<]{0,160}/i,
    },
    {
        name: "sqlstate",
        pattern: /SQLSTATE\[[0-9A-Z]{5}\][^<]{0,160}/i,
    },
    {
        name: "postgres-syntax",
        pattern: /syntax error at or near\s+["'][^"']*["'][^<]{0,160}/i,
    },
    {
        name: "postgres-exception",
        pattern: /(?:org\.postgresql\.util\.PSQLException|PostgreSQL.*ERROR)[^<]{0,160}/i,
    },
    {
        name: "mssql-unclosed",
        pattern: /unclosed quotation mark after the character string[^<]{0,160}/i,
    },
    {
        name: "mssql-conversion",
        pattern: /conversion failed when converting[^<]{0,160}/i,
    },
    {
        name: "mssql-incorrect",
        pattern: /incorrect syntax near[^<]{0,160}/i,
    },
    {
        name: "oracle-ora",
        pattern: /ORA-\d{4,5}[^<]{0,160}/i,
    },
    {
        name: "oracle-quoted",
        pattern: /quoted string not properly terminated[^<]{0,160}/i,
    },
    {
        name: "sqlite",
        pattern: /(?:SQLite3?::|sqlite error|no such column)[^<]{0,160}/i,
    },
    {
        name: "jdbc",
        pattern: /(?:JDBC|SQLException)[^<]{0,160}/i,
    },
    {
        name: "oledb",
        pattern: /Microsoft OLE DB Provider for SQL Server[^<]{0,160}/i,
    },
    {
        name: "odbc",
        pattern: /ODBC SQL Server Driver[^<]{0,160}/i,
    },
    {
        name: "invalid-column",
        pattern: /(?:invalid column name|unknown column)[^<]{0,160}/i,
    },
];

function bodyText(response) {
    if (typeof response?.data === "string") return response.data;
    return String(response?.data ?? "");
}

function findSqlError(text) {
    for (const { name, pattern } of SQL_ERROR_PATTERNS) {
        const match = pattern.exec(text);
        if (match) {
            return {
                name,
                value: match[0],
                index: match.index,
            };
        }
    }
    return null;
}

function snippet(text, index, length, max = 220) {
    const start = Math.max(0, index - 70);
    const end = Math.min(text.length, index + length + 70);
    return text
        .slice(start, end)
        .replace(/\s+/g, " ")
        .trim()
        .slice(0, max);
}

async function fetchBaseline(context, url, cache) {
    if (cache.has(url)) return cache.get(url);

    const started = Date.now();
    const response = await context.request(url, {
        responseType: "text",
        maxBodyBytes: MAX_BODY_BYTES,
    });
    const baseline = {
        status: response.status,
        body: bodyText(response),
        durationMs: Math.max(0, Date.now() - started),
    };
    cache.set(url, baseline);
    return baseline;
}

function baseFinding(checkName, candidate, evidence, request, response) {
    return {
        id: stableId(`checks.sqli.${checkName}`, `${candidate.url}|${candidate.name}`),
        title: `Возможна SQL-инъекция через параметр ${candidate.name}`,
        severity: "high",
        confidence: checkName === "error" ? "high" : "medium",
        evidence,
        request,
        response,
        remediation:
            "Используйте параметризованные запросы/ORM, не склеивайте SQL с пользовательским вводом и ограничьте права БД.",
        references: [
            "https://owasp.org/www-community/attacks/SQL_Injection",
            "https://cwe.mitre.org/data/definitions/89.html",
        ],
        tags: [
            "sqli",
            "injection",
            checkName === "error" ? "error-based" : "time-based",
        ],
    };
}

export const SQLI_ERROR_CHECK = {
    id: "sqli.error",
    title: "Error-based SQLi",
    description:
        "Подставляет синтаксические SQL-payload'ы в query-параметры из inventory и подтверждает появление сигнатуры SQL-ошибки относительно baseline. Только GET; требует --active.",
    category: "checks",
    severity: "high",
    passive: false,
    active: true,
    async run(context) {
        const candidates = collectQueryCandidates(context.inventory, {
            max: MAX_ERROR_CANDIDATES,
        });

        if (candidates.length === 0) {
            context.note("Query-параметры в inventory не найдены");
            return [];
        }

        const baselineCache = new Map();
        const findings = [];
        let tested = 0;
        let skipped = 0;
        let limitReached = false;

        outer: for (const candidate of candidates) {
            let baseline;
            try {
                baseline = await fetchBaseline(
                    context,
                    candidate.url,
                    baselineCache
                );
            } catch (err) {
                if (err?.code === "ERR_CHECK_REQUEST_LIMIT") break;
                context.note(`sqli: baseline ${candidate.name} — ${err?.message || err}`);
                continue;
            }

            if (findSqlError(baseline.body)) {
                skipped += 1;
                context.note(
                    `sqli: baseline ${candidate.name} уже содержит SQL-ошибку`
                );
                continue;
            }

            for (const payload of ERROR_PAYLOADS) {
                const target = withQueryValue(
                    candidate.url,
                    candidate.name,
                    payload
                );

                let response;
                try {
                    response = await context.request(target.toString(), {
                        responseType: "text",
                        maxBodyBytes: MAX_BODY_BYTES,
                    });
                } catch (err) {
                    if (err?.code === "ERR_CHECK_REQUEST_LIMIT") {
                        limitReached = true;
                        break outer;
                    }
                    context.note(
                        `sqli: ${candidate.name} — ${err?.message || err}`
                    );
                    continue;
                }

                tested += 1;
                const body = bodyText(response);
                const error = findSqlError(body);
                if (!error) continue;

                let confirmation;
                try {
                    confirmation = await context.request(target.toString(), {
                        responseType: "text",
                        maxBodyBytes: MAX_BODY_BYTES,
                    });
                } catch (err) {
                    if (err?.code === "ERR_CHECK_REQUEST_LIMIT") {
                        limitReached = true;
                        break outer;
                    }
                    context.note(
                        `sqli: подтверждение ${candidate.name} — ${err?.message || err}`
                    );
                    continue;
                }

                const confirmError = findSqlError(bodyText(confirmation));
                if (!confirmError) continue;

                context.note(
                    `error-based SQLi через ${candidate.name} (${error.name})`
                );
                findings.push(
                    baseFinding(
                        "error",
                        candidate,
                        `${target.toString()} → HTTP ${response.status}; SQL error (${error.name}): ${snippet(
                            body,
                            error.index,
                            error.value.length
                        )}`,
                        `GET ${target.toString()}`,
                        `HTTP ${response.status}; ${error.name}: ${confirmError.value}`
                    )
                );
                break;
            }
        }

        if (findings.length === 0 && !limitReached) {
            context.note(
                `Проверено payload'ов: ${tested}, baseline с ошибками: ${skipped}`
            );
        }
        return findings;
    },
};

export function createSqliTimeCheck(options = {}) {
    const thresholdMs =
        Number(options.thresholdMs) > 0
            ? Number(options.thresholdMs)
            : TIME_THRESHOLD_MS;
    const timePayloads =
        Array.isArray(options.payloads) && options.payloads.length > 0
            ? options.payloads
            : TIME_PAYLOADS;

    return {
        id: "sqli.time",
        title: "Time-based SQLi",
        description:
            "Подставляет SLEEP/pg_sleep/WAITFOR в query-параметры из inventory и подтверждает задержку относительно baseline повторным запросом. Только GET; требует --active.",
        category: "checks",
        severity: "high",
        passive: false,
        active: true,
        async run(context) {
            const candidates = collectQueryCandidates(context.inventory, {
                max: MAX_TIME_CANDIDATES,
            });

            if (candidates.length === 0) {
                context.note("Query-параметры в inventory не найдены");
                return [];
            }

            const baselineCache = new Map();
            const findings = [];
            let tested = 0;
            let limitReached = false;

            outer: for (const candidate of candidates) {
                let baseline;
                try {
                    baseline = await fetchBaseline(
                        context,
                        candidate.url,
                        baselineCache
                    );
                } catch (err) {
                    if (err?.code === "ERR_CHECK_REQUEST_LIMIT") break;
                    context.note(`sqli: baseline ${candidate.name} — ${err?.message || err}`);
                    continue;
                }

                for (const entry of timePayloads) {
                    const target = withQueryValue(
                        candidate.url,
                        candidate.name,
                        entry.payload
                    );

                    let duration;
                    try {
                        const started = Date.now();
                        await context.request(target.toString(), {
                            responseType: "text",
                            maxBodyBytes: MAX_BODY_BYTES,
                        });
                        duration = Math.max(0, Date.now() - started);
                    } catch (err) {
                        if (err?.code === "ERR_CHECK_REQUEST_LIMIT") {
                            limitReached = true;
                            break outer;
                        }
                        context.note(
                            `sqli: ${candidate.name} — ${err?.message || err}`
                        );
                        continue;
                    }

                    tested += 1;
                    if (duration - baseline.durationMs < thresholdMs) {
                        continue;
                    }

                    let confirmDuration;
                    try {
                        const started = Date.now();
                        await context.request(target.toString(), {
                            responseType: "text",
                            maxBodyBytes: MAX_BODY_BYTES,
                        });
                        confirmDuration = Math.max(0, Date.now() - started);
                    } catch (err) {
                        if (err?.code === "ERR_CHECK_REQUEST_LIMIT") {
                            limitReached = true;
                            break outer;
                        }
                        context.note(
                            `sqli: подтверждение ${candidate.name} — ${err?.message || err}`
                        );
                        continue;
                    }

                    if (
                        confirmDuration - baseline.durationMs <
                        thresholdMs
                    ) {
                        continue;
                    }

                    context.note(
                        `time-based SQLi через ${candidate.name} (${entry.db})`
                    );
                    findings.push(
                        baseFinding(
                            "time",
                            candidate,
                            `${target.toString()} → ${duration} мс, повтор ${confirmDuration} мс, baseline ${baseline.durationMs} мс (${entry.db}, SLEEP ${entry.delayMs} мс)`,
                            `GET ${target.toString()}`,
                            `baseline ${baseline.durationMs} мс; payload ${duration} мс; confirm ${confirmDuration} мс`
                        )
                    );
                    break;
                }
            }

            if (findings.length === 0 && !limitReached) {
                context.note(`Проверено time-payload'ов: ${tested}`);
            }
            return findings;
        },
    };
}

export const SQLI_TIME_CHECK = createSqliTimeCheck();

export const SQLI_CHECKS = [SQLI_ERROR_CHECK, SQLI_TIME_CHECK];
