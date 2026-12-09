/**
 * C2.2: пассивные проверки заголовков безопасности.
 *
 * Проверки делают один GET базовой страницы и не меняют состояние цели.
 * Они дополняют старый этап `headers`: здесь анализируются не только
 * отсутствующие заголовки, но и слабые директивы CSP/HSTS и clickjacking.
 */

import {
    cspSources,
    finalUrl,
    headerValue,
    parseCsp,
} from "./helpers.js";

const FETCH_OPTIONS = {
    responseType: "text",
    maxBodyBytes: 256 * 1024,
};

const HSTS_MIN_MAX_AGE = 15552000; // 180 дней

async function fetchBase(context) {
    return context.request(context.baseUrl, FETCH_OPTIONS);
}

function shorten(value, max = 300) {
    const text = String(value ?? "");
    return text.length > max ? `${text.slice(0, max)}…` : text;
}

function cspFinding(id, title, severity, evidence, remediation) {
    return {
        id,
        title,
        severity,
        confidence: "high",
        evidence: shorten(evidence),
        remediation,
        tags: ["csp", "headers"],
    };
}

export const CSP_CHECK = {
    id: "headers.csp",
    title: "Content-Security-Policy",
    description:
        "Проверяет наличие CSP и опасные директивы script-src: unsafe-inline, unsafe-eval, wildcard/data/http-источники.",
    category: "checks",
    severity: "medium",
    passive: true,
    active: false,
    async run(context) {
        const response = await fetchBase(context);
        const headers = response?.headers || {};
        const csp = headerValue(headers, "content-security-policy");
        const reportOnly = headerValue(
            headers,
            "content-security-policy-report-only"
        );

        if (!csp) {
            if (reportOnly) {
                context.note("CSP настроена только в Report-Only");
                return [
                    cspFinding(
                        "checks.csp.report-only",
                        "CSP работает только в режиме Report-Only",
                        "low",
                        `Content-Security-Policy-Report-Only: ${reportOnly}`,
                        "После проверки отчётов переведите политику в Content-Security-Policy, чтобы браузер действительно блокировал нарушения."
                    ),
                ];
            }

            context.note("CSP отсутствует");
            return [
                cspFinding(
                    "checks.csp.missing",
                    "Отсутствует Content-Security-Policy",
                    "medium",
                    `Ответ ${context.baseUrl} не содержит Content-Security-Policy`,
                    "Внедрите Content-Security-Policy с минимально необходимыми источниками и без unsafe-inline/unsafe-eval."
                ),
            ];
        }

        const directives = parseCsp(csp);
        const sources = cspSources(directives, "script-src");
        const sourceText = sources.join(" ") || "(не задан)";
        const findings = [];

        if (sources.length === 0) {
            findings.push(
                cspFinding(
                    "checks.csp.script-src-missing",
                    "CSP не ограничивает источники скриптов",
                    "medium",
                    `CSP: ${csp}`,
                    "Добавьте script-src (или default-src) с явным списком доверенных источников."
                )
            );
        } else {
            const lower = sources.map((source) => source.toLowerCase());

            if (lower.includes("'unsafe-inline'")) {
                findings.push(
                    cspFinding(
                        "checks.csp.unsafe-inline",
                        "CSP разрешает inline-скрипты (unsafe-inline)",
                        "medium",
                        `script-src: ${sourceText}`,
                        "Уберите 'unsafe-inline' и используйте nonce/hash или внешние файлы."
                    )
                );
            }
            if (lower.includes("'unsafe-eval'")) {
                findings.push(
                    cspFinding(
                        "checks.csp.unsafe-eval",
                        "CSP разрешает eval (unsafe-eval)",
                        "medium",
                        `script-src: ${sourceText}`,
                        "Уберите 'unsafe-eval'; перепишите код без eval/new Function."
                    )
                );
            }
            if (
                lower.some((source) =>
                    ["*", "data:", "http:", "http://*"].includes(source)
                )
            ) {
                findings.push(
                    cspFinding(
                        "checks.csp.wildcard-scripts",
                        "CSP разрешает скрипты из широкого/небезопасного источника",
                        "medium",
                        `script-src: ${sourceText}`,
                        "Ограничьте script-src конкретными HTTPS-источниками; не используйте *, data: и http:."
                    )
                );
            }
        }

        const objectSources = directives.get("object-src");
        const defaultSources = directives.get("default-src") || [];
        const objectRestricted =
            (objectSources &&
                objectSources
                    .map((source) => source.toLowerCase())
                    .includes("'none'")) ||
            (!objectSources &&
                defaultSources
                    .map((source) => source.toLowerCase())
                    .includes("'none'"));

        if (!objectRestricted) {
            findings.push(
                cspFinding(
                    "checks.csp.object-src",
                    "CSP не запрещает object/embed",
                    "low",
                    `object-src: ${(objectSources || []).join(" ") || "(не задан)"}`,
                    "Добавьте object-src 'none', чтобы запретить legacy-плагины и Flash-контент."
                )
            );
        }

        if (!directives.has("base-uri")) {
            findings.push(
                cspFinding(
                    "checks.csp.base-uri",
                    "CSP не ограничивает base-uri",
                    "low",
                    `CSP: ${csp}`,
                    "Добавьте base-uri 'self' или 'none', чтобы исключить подмену базового URL."
                )
            );
        }

        if (findings.length === 0) {
            context.note("CSP настроена без явных слабых директив");
        }
        return findings;
    },
};

export const HSTS_CHECK = {
    id: "headers.hsts",
    title: "Strict-Transport-Security",
    description:
        "Проверяет HSTS на HTTPS: max-age не меньше 180 дней и includeSubDomains.",
    category: "checks",
    severity: "medium",
    passive: true,
    active: false,
    async run(context) {
        const response = await fetchBase(context);
        const url = finalUrl(response, context.baseUrl);
        let protocol = "";
        try {
            protocol = new URL(url).protocol;
        } catch {
            protocol = "";
        }

        if (protocol !== "https:") {
            context.note("HSTS проверяется только для HTTPS");
            return [];
        }

        const hsts = headerValue(
            response?.headers || {},
            "strict-transport-security"
        );

        if (!hsts) {
            context.note("HSTS отсутствует");
            return [
                {
                    id: "checks.hsts.missing",
                    title: "Отсутствует Strict-Transport-Security",
                    severity: "medium",
                    confidence: "high",
                    evidence: `HTTPS-ответ ${url} не содержит HSTS`,
                    remediation:
                        "Добавьте Strict-Transport-Security: max-age=31536000; includeSubDomains.",
                    tags: ["hsts", "headers", "tls"],
                },
            ];
        }

        const findings = [];
        const maxAgeMatch = /(?:^|;)\s*max-age\s*=\s*(\d+)/i.exec(hsts);
        const maxAge = maxAgeMatch ? Number(maxAgeMatch[1]) : null;

        if (maxAge === null) {
            findings.push({
                id: "checks.hsts.max-age-missing",
                title: "HSTS без корректного max-age",
                severity: "low",
                confidence: "high",
                evidence: `Strict-Transport-Security: ${shorten(hsts)}`,
                remediation:
                    "Укажите max-age (например, 31536000) в заголовке Strict-Transport-Security.",
                tags: ["hsts", "headers"],
            });
        } else if (maxAge === 0) {
            findings.push({
                id: "checks.hsts.disabled",
                title: "HSTS отключён (max-age=0)",
                severity: "medium",
                confidence: "high",
                evidence: `Strict-Transport-Security: ${shorten(hsts)}`,
                remediation:
                    "Установите положительный max-age; max-age=0 отключает HSTS и позволяет downgrade.",
                tags: ["hsts", "headers", "tls"],
            });
        } else if (maxAge < HSTS_MIN_MAX_AGE) {
            findings.push({
                id: "checks.hsts.short-max-age",
                title: "Слишком короткий max-age у HSTS",
                severity: "low",
                confidence: "high",
                evidence: `max-age=${maxAge} (рекомендуется не меньше ${HSTS_MIN_MAX_AGE})`,
                remediation:
                    "Увеличьте max-age до 31536000 (1 год) после проверки готовности домена.",
                tags: ["hsts", "headers"],
            });
        }

        if (!/(?:^|;)\s*includeSubDomains\b/i.test(hsts)) {
            findings.push({
                id: "checks.hsts.no-subdomains",
                title: "HSTS не распространяется на поддомены",
                severity: "low",
                confidence: "high",
                evidence: `Strict-Transport-Security: ${shorten(hsts)}`,
                remediation:
                    "Добавьте includeSubDomains, когда все поддомены доступны только по HTTPS.",
                tags: ["hsts", "headers", "subdomains"],
            });
        }

        if (findings.length === 0) {
            context.note("HSTS настроен корректно");
        }
        return findings;
    },
};

export const CLICKJACKING_CHECK = {
    id: "headers.clickjacking",
    title: "Защита от clickjacking",
    description:
        "Проверяет X-Frame-Options и CSP frame-ancestors; учитывает устаревшие значения и wildcard.",
    category: "checks",
    severity: "medium",
    passive: true,
    active: false,
    async run(context) {
        const response = await fetchBase(context);
        const headers = response?.headers || {};
        const xfo = headerValue(headers, "x-frame-options").trim();
        const csp = headerValue(headers, "content-security-policy");
        const frameAncestors = parseCsp(csp).get("frame-ancestors") || [];

        if (frameAncestors.length > 0) {
            const normalized = frameAncestors.map((source) =>
                source.toLowerCase()
            );
            if (normalized.includes("*")) {
                context.note("CSP frame-ancestors разрешает любой источник");
                return [
                    {
                        id: "checks.clickjacking.wildcard",
                        title: "CSP frame-ancestors разрешает любой источник",
                        severity: "medium",
                        confidence: "high",
                        evidence: `frame-ancestors: ${frameAncestors.join(" ")}`,
                        remediation:
                            "Ограничьте frame-ancestors 'self' или конкретными доверенными доменами.",
                        tags: ["clickjacking", "headers", "csp"],
                    },
                ];
            }
            context.note("Защита от clickjacking через CSP frame-ancestors");
            return [];
        }

        const normalizedXfo = xfo.toUpperCase();
        if (normalizedXfo === "DENY" || normalizedXfo === "SAMEORIGIN") {
            context.note(`Защита от clickjacking через X-Frame-Options: ${normalizedXfo}`);
            return [];
        }

        if (xfo) {
            context.note(`Устаревший/некорректный X-Frame-Options: ${xfo}`);
            return [
                {
                    id: "checks.clickjacking.invalid-xfo",
                    title: "Некорректный или устаревший X-Frame-Options",
                    severity: "low",
                    confidence: "high",
                    evidence: `X-Frame-Options: ${shorten(xfo)}`,
                    remediation:
                        "Используйте X-Frame-Options: DENY или SAMEORIGIN и/или CSP frame-ancestors.",
                    tags: ["clickjacking", "headers"],
                },
            ];
        }

        context.note("Нет X-Frame-Options и CSP frame-ancestors");
        return [
            {
                id: "checks.clickjacking.missing",
                title: "Страница не защищена от clickjacking",
                severity: "medium",
                confidence: "high",
                evidence: `Ответ ${context.baseUrl} не содержит X-Frame-Options и CSP frame-ancestors`,
                remediation:
                    "Добавьте X-Frame-Options: DENY/SAMEORIGIN и CSP frame-ancestors 'self'.",
                tags: ["clickjacking", "headers"],
            },
        ];
    },
};

export const HEADER_CHECKS = [CSP_CHECK, HSTS_CHECK, CLICKJACKING_CHECK];
