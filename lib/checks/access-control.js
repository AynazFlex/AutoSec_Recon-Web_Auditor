/**
 * C2.4: контроль доступа (safe mode).
 *
 * Четыре проверки:
 *   - `access.forced-browsing` — GET «чувствительных» путей (robots disallow,
 *     admin/internal/api) под гостевым профилем;
 *   - `access.idor` — сравнение ответов ролей на URL с идентификатором
 *     объекта, поиск инверсии доступа и построение роль-матрицы;
 *   - `access.methods` — OPTIONS-разведка: TRACE/TRACK и лишние
 *     state-changing методы. Сами state-changing запросы не отправляются;
 *   - `access.mass-assignment` — пассивный поиск привилегированных полей
 *     в write-формах и write-endpoint'ах.
 *
 * Сетевые проверки активные (`--active`) и делают только GET/OPTIONS.
 */

import { headerValue, stableId } from "./helpers.js";

const MAX_BODY_BYTES = 256 * 1024;
const MAX_FORCED_CANDIDATES = 5;
const MAX_OBJECT_CANDIDATES = 4;
const MAX_METHOD_CANDIDATES = 5;
const MAX_MASS_ASSIGNMENT_FINDINGS = 5;
const MAX_ROLE_MATRIX_FINDINGS = 3;

const SENSITIVE_PATH =
    /(?:^|\/)(admin|administrator|internal|private|debug|actuator|metrics|console|manage|management|backup|config|settings|users?|roles?|permissions?|billing|invoices?|orders?|accounts?)(?:\/|$)/i;

const OBJECT_PATH =
    /\/\d+(?:\/|$)|\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?:\/|$)/i;

const OBJECT_PARAM =
    /^(?:id|uid|user_?id|account_?id|order_?id|item_?id|invoice_?id|doc(?:ument)?_?id|file_?id)$/i;

const WRITE_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

const LOGIN_MARKER =
    /<input[^>]+type\s*=\s*["']?password|(?:name|id)\s*=\s*["']?(?:password|passwd)|<title>[^<]*(?:login|sign[ -]?in|log in|войти|авторизац)/i;

const PRIVILEGED_FIELD =
    /^(?:role|roles|is_?admin|admin|super_?user|is_?staff|permissions?|privileges?|grants?|owner(?:_?id)?|user_?id|account_?id|tenant_?id|org(?:anization)?_?id|balance|credits?|price|amount|discount|status|approved|verified|is_?active|enabled|email_?verified|mfa|two_?fa|password_?hash|api_?key|secret)$/i;

function isPlainObject(value) {
    return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function bodyText(response) {
    if (typeof response?.data === "string") return response.data;
    return String(response?.data ?? "");
}

function statusOf(response) {
    return Number(response?.status) || 0;
}

function isSuccess(status) {
    return status >= 200 && status < 300;
}

function isDenied(status) {
    return status === 401 || status === 403;
}

function parseUrl(raw, baseUrl) {
    try {
        const url = new URL(String(raw), baseUrl);
        if (url.protocol !== "http:" && url.protocol !== "https:") return null;
        url.hash = "";
        return url;
    } catch {
        return null;
    }
}

function methodNames(entry) {
    return (Array.isArray(entry?.methods) ? entry.methods : [])
        .map((method) => String(method || "").toUpperCase())
        .filter(Boolean);
}

function parameterNames(entry) {
    return (Array.isArray(entry?.parameters) ? entry.parameters : [])
        .map((parameter) =>
            typeof parameter === "string"
                ? parameter
                : String(parameter?.name || "")
        )
        .map((name) => name.trim())
        .filter(Boolean);
}

function hasObjectId(url) {
    if (OBJECT_PATH.test(url.pathname)) return true;

    for (const [name, value] of url.searchParams) {
        if (!OBJECT_PARAM.test(name)) continue;
        if (/^[A-Za-z0-9_-]{1,64}$/.test(value)) return true;
    }

    return /(?:users|accounts|orders|items|invoices|documents|files)\/[^/]+$/i.test(
        url.pathname
    );
}

function collectSensitiveCandidates(inventory, baseUrl, max) {
    const origin = new URL(String(baseUrl)).origin;
    const candidates = [];
    const byKey = new Map();

    const add = (raw, source, methods = []) => {
        const url = parseUrl(raw, baseUrl);
        if (!url || url.origin !== origin) return;
        const key = `${url.pathname}${url.search}`;
        const normalizedMethods = methods.map((method) =>
            String(method).toUpperCase()
        );
        const existing = byKey.get(key);
        if (existing) {
            for (const method of normalizedMethods) {
                if (!existing.methods.includes(method)) {
                    existing.methods.push(method);
                }
            }
            return;
        }

        const candidate = {
            url: url.toString(),
            source,
            methods: normalizedMethods,
        };
        byKey.set(key, candidate);
        candidates.push(candidate);
    };

    for (const raw of Array.isArray(inventory?.robots?.disallow)
        ? inventory.robots.disallow
        : []) {
        let path = String(raw || "").trim();
        if (!path) continue;
        if (path.includes("$")) path = path.split("$")[0];
        if (path.includes("*")) path = path.split("*")[0];
        if (!path.startsWith("/")) path = `/${path}`;
        add(path, "robots");
    }

    for (const entry of Array.isArray(inventory?.urls) ? inventory.urls : []) {
        if (!isPlainObject(entry) || !entry.url) continue;
        const url = parseUrl(entry.url, baseUrl);
        if (!url || url.origin !== origin) continue;
        if (!SENSITIVE_PATH.test(url.pathname)) continue;
        add(url.toString(), "inventory", methodNames(entry));
    }

    return candidates.slice(0, max);
}

function collectObjectCandidates(inventory, baseUrl, max) {
    const origin = new URL(String(baseUrl)).origin;
    const candidates = [];
    const seen = new Set();
    const entries = [
        ...(Array.isArray(inventory?.urls) ? inventory.urls : []),
        ...(Array.isArray(inventory?.parameters) ? inventory.parameters : []),
    ];

    for (const entry of entries) {
        if (!isPlainObject(entry) || !entry.url) continue;
        const url = parseUrl(entry.url, baseUrl);
        if (!url || url.origin !== origin || seen.has(url.toString())) continue;
        if (!hasObjectId(url)) continue;

        seen.add(url.toString());
        candidates.push({
            url: url.toString(),
            methods: methodNames(entry),
            score: /\/api\//i.test(url.pathname) ? 1 : 0,
        });
    }

    return candidates
        .sort((a, b) => b.score - a.score)
        .slice(0, max)
        .map(({ url, methods }) => ({ url, methods }));
}

function profileOptions(profileName) {
    return profileName ? { profile: profileName } : {};
}

function roleSummary(entries) {
    return entries
        .map((entry) => `${entry.profile}=${entry.status}`)
        .join(", ");
}

function findingBase(options) {
    return {
        id: options.id,
        title: options.title,
        severity: options.severity,
        confidence: options.confidence,
        evidence: options.evidence,
        request: options.request,
        response: options.response,
        remediation: options.remediation,
        references: options.references,
        tags: options.tags,
    };
}

async function fetchAs(context, url, profileName) {
    return context.request(url, {
        responseType: "text",
        maxBodyBytes: MAX_BODY_BYTES,
        followRedirects: false,
        ...profileOptions(profileName),
    });
}

export const FORCED_BROWSING_CHECK = {
    id: "access.forced-browsing",
    title: "Forced browsing",
    description:
        "GET-запросы к чувствительным путям из robots.txt и inventory под гостевым профилем; ищет доступ без аутентификации.",
    category: "checks",
    severity: "medium",
    passive: false,
    active: true,
    async run(context) {
        const profiles = Array.isArray(context.profiles)
            ? context.profiles
            : [];
        const lowProfile = profiles.find(
            (profile) => profile.authenticated === false
        );

        if (!lowProfile) {
            context.note(
                "Нет неаутентифицированного профиля (guest); forced browsing пропущен"
            );
            return [];
        }

        const candidates = collectSensitiveCandidates(
            context.inventory,
            context.baseUrl,
            MAX_FORCED_CANDIDATES
        );

        if (candidates.length === 0) {
            context.note("Чувствительные пути в inventory/robots не найдены");
            return [];
        }

        const findings = [];
        let tested = 0;
        let loginPages = 0;

        for (const candidate of candidates) {
            let response;
            try {
                response = await fetchAs(
                    context,
                    candidate.url,
                    lowProfile.name
                );
            } catch (err) {
                if (err?.code === "ERR_CHECK_REQUEST_LIMIT") break;
                context.note(
                    `forced-browsing: ${candidate.url} — ${err?.message || err}`
                );
                continue;
            }

            tested += 1;
            const status = statusOf(response);
            if (!isSuccess(status)) continue;

            const body = bodyText(response);
            if (LOGIN_MARKER.test(body)) {
                loginPages += 1;
                continue;
            }

            const parsed = new URL(candidate.url);
            context.note(
                `forced-browsing: ${parsed.pathname} доступен профилю ${lowProfile.name} (HTTP ${status})`
            );
            findings.push(
                findingBase({
                    id: stableId(
                        "checks.access.forced-browsing",
                        candidate.url
                    ),
                    title: `Чувствительный путь доступен без аутентификации: ${parsed.pathname}`,
                    severity: "medium",
                    confidence: "medium",
                    evidence: `${candidate.url} → HTTP ${status} под профилем ${lowProfile.name} (source: ${candidate.source})`,
                    request: `GET ${candidate.url} (profile ${lowProfile.name})`,
                    response: `HTTP ${status}; body ${body.length} байт`,
                    remediation:
                        "Закройте чувствительные разделы аутентификацией/авторизацией на сервере, не полагайтесь на скрытые ссылки и robots.txt. Проверьте, что гость получает 401/403.",
                    references: [
                        "https://owasp.org/www-community/attacks/Forced_browsing",
                        "https://cwe.mitre.org/data/definitions/425.html",
                    ],
                    tags: ["access-control", "forced-browsing"],
                })
            );
        }

        if (findings.length === 0) {
            context.note(
                `Проверено путей: ${tested}, страниц логина пропущено: ${loginPages}`
            );
        }
        return findings;
    },
};

export const IDOR_CHECK = {
    id: "access.idor",
    title: "IDOR/BOLA и роль-матрица",
    description:
        "Сравнивает GET-ответы профилей на URL с идентификаторами объектов, ищет инверсию доступа и сохраняет различия роль-матрицы. Требует минимум два профиля.",
    category: "checks",
    severity: "medium",
    passive: false,
    active: true,
    async run(context) {
        const profiles = Array.isArray(context.profiles)
            ? context.profiles
            : [];

        if (profiles.length < 2) {
            context.note(
                "Для IDOR/роль-матрицы нужно минимум два auth-профиля"
            );
            return [];
        }

        const candidates = collectObjectCandidates(
            context.inventory,
            context.baseUrl,
            MAX_OBJECT_CANDIDATES
        );

        if (candidates.length === 0) {
            context.note("URL с идентификаторами объектов не найдены");
            return [];
        }

        const findings = [];
        let roleMatrixFindings = 0;
        let tested = 0;

        outer: for (const candidate of candidates) {
            const entries = [];

            for (const profile of profiles) {
                let response;
                try {
                    response = await fetchAs(
                        context,
                        candidate.url,
                        profile.name
                    );
                } catch (err) {
                    if (err?.code === "ERR_CHECK_REQUEST_LIMIT") break outer;
                    context.note(
                        `idor: ${candidate.url} (${profile.name}) — ${err?.message || err}`
                    );
                    continue;
                }

                tested += 1;
                entries.push({
                    profile: profile.name,
                    authenticated: profile.authenticated === true,
                    status: statusOf(response),
                    bodyLength: bodyText(response).length,
                });
            }

            if (entries.length < 2) continue;

            const allowed = entries.filter((entry) =>
                isSuccess(entry.status)
            );
            const denied = entries.filter((entry) => isDenied(entry.status));
            const lowAllowed = allowed.some(
                (entry) => entry.authenticated === false
            );
            const authDenied = denied.some(
                (entry) => entry.authenticated === true
            );

            if (allowed.length > 0 && lowAllowed && authDenied) {
                const parsed = new URL(candidate.url);
                const low = allowed
                    .filter((entry) => entry.authenticated === false)
                    .map((entry) => `${entry.profile}=${entry.status}`)
                    .join(", ");
                const high = denied
                    .filter((entry) => entry.authenticated === true)
                    .map((entry) => `${entry.profile}=${entry.status}`)
                    .join(", ");

                context.note(
                    `IDOR/BOLA: ${parsed.pathname}; гость ${low}, авторизованные ${high}`
                );
                findings.push(
                    findingBase({
                        id: stableId("checks.access.idor", candidate.url),
                        title: `Возможен IDOR/BOLA: ${parsed.pathname}`,
                        severity: "medium",
                        confidence: "medium",
                        evidence: `${candidate.url}: низкопривилегированный профиль получил доступ (${low}), авторизованный — отказ (${high})`,
                        request: `GET ${candidate.url} (profiles ${entries
                            .map((entry) => entry.profile)
                            .join(", ")})`,
                        response: `role matrix: ${roleSummary(entries)}`,
                        remediation:
                            "Проверяйте принадлежность объекта текущему пользователю на сервере для каждого запроса; не полагайтесь на ID в URL и скрытие endpoint'ов.",
                        references: [
                            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References",
                            "https://cwe.mitre.org/data/definitions/639.html",
                        ],
                        tags: ["access-control", "idor", "bola"],
                    })
                );
                continue;
            }

            const statuses = new Set(entries.map((entry) => entry.status));
            const lengths = entries.map((entry) => entry.bodyLength);
            const maxLength = Math.max(...lengths);
            const minLength = Math.min(...lengths);
            const bodyDiffers =
                maxLength - minLength > 64 &&
                minLength / Math.max(1, maxLength) < 0.8;

            if (
                (statuses.size > 1 || bodyDiffers) &&
                roleMatrixFindings < MAX_ROLE_MATRIX_FINDINGS
            ) {
                roleMatrixFindings += 1;
                const parsed = new URL(candidate.url);
                context.note(
                    `role-matrix: ${parsed.pathname}; ${roleSummary(entries)}`
                );
                findings.push(
                    findingBase({
                        id: stableId(
                            "checks.access.role-matrix",
                            candidate.url
                        ),
                        title: `Различия роль-матрицы: ${parsed.pathname}`,
                        severity: "info",
                        confidence: "low",
                        evidence: `${candidate.url}: ${roleSummary(entries)}${
                            bodyDiffers
                                ? `; длина тела ${lengths.join("/")}`
                                : ""
                        }`,
                        request: `GET ${candidate.url} (profiles ${entries
                            .map((entry) => entry.profile)
                            .join(", ")})`,
                        response: `role matrix: ${roleSummary(entries)}`,
                        remediation:
                            "Сверьте различия с моделью доступа: низкопривилегированные роли не должны получать данные или статус 2xx там, где ожидается отказ.",
                        references: [
                            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/02-Testing_for_Bypassing_Authorization_Schema",
                        ],
                        tags: ["access-control", "role-matrix"],
                    })
                );
            }
        }

        if (findings.length === 0) {
            context.note(
                `Проверено ответов: ${tested}, профилей: ${profiles.length}`
            );
        }
        return findings;
    },
};

export const METHOD_TAMPERING_CHECK = {
    id: "access.methods",
    title: "Method surface / tampering",
    description:
        "OPTIONS-разведка чувствительных путей: ищет TRACE/TRACK и state-changing методы, которых не было в inventory. Сами изменяющие запросы не отправляются.",
    category: "checks",
    severity: "low",
    passive: false,
    active: true,
    async run(context) {
        const candidates = collectSensitiveCandidates(
            context.inventory,
            context.baseUrl,
            MAX_METHOD_CANDIDATES
        );

        if (candidates.length === 0) {
            context.note("Кандидаты для OPTIONS-разведки не найдены");
            return [];
        }

        const findings = [];
        let withAllow = 0;

        for (const candidate of candidates) {
            let response;
            try {
                response = await context.request(candidate.url, {
                    method: "OPTIONS",
                    responseType: "text",
                    maxBodyBytes: 64 * 1024,
                    followRedirects: false,
                });
            } catch (err) {
                if (err?.code === "ERR_CHECK_REQUEST_LIMIT") break;
                context.note(
                    `methods: ${candidate.url} — ${err?.message || err}`
                );
                continue;
            }

            const allow = headerValue(response?.headers, "allow");
            if (!allow) continue;
            withAllow += 1;

            const methods = allow
                .split(",")
                .map((method) => method.trim().toUpperCase())
                .filter(Boolean);
            const parsed = new URL(candidate.url);

            if (methods.includes("TRACE") || methods.includes("TRACK")) {
                context.note(
                    `TRACE/TRACK разрешён: ${parsed.pathname} (Allow: ${allow})`
                );
                findings.push(
                    findingBase({
                        id: stableId(
                            "checks.access.trace",
                            candidate.url
                        ),
                        title: `Метод TRACE разрешён: ${parsed.pathname}`,
                        severity: "medium",
                        confidence: "high",
                        evidence: `${candidate.url}: Allow: ${allow}`,
                        request: `OPTIONS ${candidate.url}`,
                        response: `HTTP ${statusOf(response)}; Allow: ${allow}`,
                        remediation:
                            "Отключите TRACE/TRACK на веб-сервере и в приложении; метод может приводить к Cross-Site Tracing и утечке заголовков.",
                        references: [
                            "https://owasp.org/www-community/attacks/Cross_Site_Tracing",
                            "https://cwe.mitre.org/data/definitions/749.html",
                        ],
                        tags: ["access-control", "methods", "trace"],
                    })
                );
            }

            const stateful = methods.filter((method) =>
                ["PUT", "PATCH", "DELETE"].includes(method)
            );
            const known = new Set(candidate.methods);
            const unexpected = stateful.filter(
                (method) => known.size > 0 && !known.has(method)
            );

            if (unexpected.length > 0) {
                context.note(
                    `Неожиданные методы ${unexpected.join(", ")}: ${parsed.pathname}`
                );
                findings.push(
                    findingBase({
                        id: stableId(
                            "checks.access.method-surface",
                            `${candidate.url}|${unexpected.join(",")}`
                        ),
                        title: `Endpoint принимает state-changing методы: ${parsed.pathname}`,
                        severity: "low",
                        confidence: "low",
                        evidence: `${candidate.url}: inventory methods [${candidate.methods.join(
                            ", "
                        )}], OPTIONS Allow: ${allow}`,
                        request: `OPTIONS ${candidate.url}`,
                        response: `HTTP ${statusOf(response)}; Allow: ${allow}`,
                        remediation:
                            "Проверьте авторизацию каждого метода отдельно и отключите неиспользуемые PUT/PATCH/DELETE. Отсутствие метода в документации не означает, что он запрещён.",
                        references: [
                            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/06-Testing_for_HTTP_Verb_Tampering",
                            "https://cwe.mitre.org/data/definitions/650.html",
                        ],
                        tags: ["access-control", "methods", "tampering"],
                    })
                );
            }
        }

        if (findings.length === 0) {
            context.note(
                `OPTIONS с Allow: ${withAllow} из ${candidates.length}`
            );
        }
        return findings;
    },
};

export const MASS_ASSIGNMENT_CHECK = {
    id: "access.mass-assignment",
    title: "Mass assignment",
    description:
        "Пассивно ищет привилегированные поля (role, isAdmin, ownerId, balance и т.п.) в POST/PUT/PATCH-формах и write-endpoint'ах inventory. Запросы не отправляются.",
    category: "checks",
    severity: "medium",
    passive: true,
    active: false,
    async run(context) {
        const forms = Array.isArray(context.inventory?.forms)
            ? context.inventory.forms
            : [];
        const urls = Array.isArray(context.inventory?.urls)
            ? context.inventory.urls
            : [];
        const findings = [];
        const seen = new Set();

        const add = (method, url, fields, source) => {
            const hits = fields.filter((name) => PRIVILEGED_FIELD.test(name));
            if (hits.length === 0) return;
            if (findings.length >= MAX_MASS_ASSIGNMENT_FINDINGS) return;

            const key = `${method}|${url}|${hits.join(",")}`;
            if (seen.has(key)) return;
            seen.add(key);

            let label = String(url);
            try {
                const parsed = new URL(url, context.baseUrl);
                label = `${parsed.hostname}${parsed.pathname}`;
            } catch {
                // Некорректный URL оставляем как есть.
            }

            context.note(`mass-assignment: ${method} ${label}: ${hits.join(", ")}`);
            findings.push(
                findingBase({
                    id: stableId(
                        "checks.access.mass-assignment",
                        key
                    ),
                    title: `Потенциальный mass assignment: ${label}`,
                    severity: "medium",
                    confidence: "low",
                    evidence: `${method} ${url} (${source}): привилегированные поля ${hits.join(", ")}`,
                    request: `${method} ${url} (запрос не отправлялся)`,
                    response: "только анализ inventory",
                    remediation:
                        "Принимайте только разрешённые поля через DTO/allowlist, игнорируйте role/isAdmin/ownerId/balance и другие служебные поля от клиента, проверяйте права на каждое изменение.",
                    references: [
                        "https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html",
                        "https://cwe.mitre.org/data/definitions/915.html",
                    ],
                    tags: ["access-control", "mass-assignment"],
                })
            );
        };

        for (const form of forms) {
            if (!isPlainObject(form)) continue;
            const method = String(form.method || "GET").toUpperCase();
            if (!WRITE_METHODS.has(method)) continue;
            add(
                method,
                String(form.action || form.page || context.baseUrl),
                parameterNames(form),
                "form"
            );
        }

        for (const entry of urls) {
            if (!isPlainObject(entry) || !entry.url) continue;
            const methods = methodNames(entry);
            if (!methods.some((method) => WRITE_METHODS.has(method))) {
                continue;
            }
            add(
                methods.join("/"),
                String(entry.url),
                parameterNames(entry),
                "inventory"
            );
        }

        if (findings.length === 0) {
            context.note(
                `Write-форм: ${forms.length}, URL с write-методами: ${
                    urls.filter((entry) =>
                        methodNames(entry).some((method) =>
                            WRITE_METHODS.has(method)
                        )
                    ).length
                }`
            );
        }
        return findings;
    },
};

export const ACCESS_CONTROL_CHECKS = [
    FORCED_BROWSING_CHECK,
    IDOR_CHECK,
    METHOD_TAMPERING_CHECK,
    MASS_ASSIGNMENT_CHECK,
];
