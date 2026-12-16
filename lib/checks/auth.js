/**
 * C2.5: аутентификация и сессии (safe mode).
 *
 * Четыре проверки:
 *   - `auth.jwt` — пассивно собирает JWT из Set-Cookie, тела базовой страницы
 *     и URL-параметров inventory и проверяет `alg`, наличие подписи и `exp`;
 *   - `auth.session` — ищет токены сессии в query-параметрах, слишком широкий
 *     Domain у session-cookie и добавляет info-находку для ручной проверки
 *     session fixation/logout/MFA;
 *   - `auth.login-surface` — пассивно ищет login/signin/auth/admin-пути со
 *     статусом 2xx в результатах FFUF (`context.fuzzResults`) и
 *     `inventory.urls`; запросы не отправляет, query в evidence не попадает;
 *   - `auth.default-creds` — активная и **двойной opt-in** проверка подбора
 *     учётных данных по умолчанию. Запускается только при
 *     `checks.auth.defaultCreds=true` и `--active`, делает не больше
 *     `maxAttempts` POST-запросов с паузой между попытками.
 *
 * Значения cookie, токенов и паролей никогда не попадают в evidence.
 * Cookie-флаги проверяет существующая `cookies.flags` (C2.2).
 */

import {
    headerValue,
    headerValues,
    isSessionCookieName,
    parseSetCookies,
    stableId,
} from "./helpers.js";

const MAX_BODY_BYTES = 256 * 1024;
const MAX_JWT_FINDINGS = 10;
const MAX_SESSION_URL_FINDINGS = 5;
const MAX_LOGIN_FORMS = 2;
const MAX_CREDENTIALS = 10;
const CLOCK_SKEW_SECONDS = 5 * 60;

const JWT_PATTERN =
    /eyJ[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{2,}(?:\.[A-Za-z0-9_-]*)?/g;
const WEAK_ALGORITHMS = new Set(["", "none", "null"]);
const TOKEN_PARAM =
    /^(?:access_?token|refresh_?token|id_?token|token|jwt|sess(?:ion)?_?id|session|sid|auth(?:_?token)?|api_?key|apikey|key)$/i;
const TOKEN_VALUE = /^[A-Za-z0-9_.-]{24,}={0,2}$/;
const FIELD_NAME = /^[A-Za-z0-9._[\]-]{1,64}$/;
const PASSWORD_FIELD = /pass(?:word|wd)?|pwd|secret/i;
const USERNAME_FIELD = /user|login|email|account|name|identifier/i;

const LOGIN_MARKER =
    /<input[^>]+type\s*=\s*["']?password|(?:name|id)\s*=\s*["']?(?:password|passwd)|<title>[^<]*(?:login|sign[ -]?in|log in|войти|авторизац)/i;
const LOGIN_FAILURE =
    /(?:invalid|incorrect|wrong|failed|denied|unauthori[sz]ed|неверн|неправильн|ошиб|отказано)/i;
const LOGIN_LOCATION =
    /(?:login|signin|sign-in|auth|session|error|failed|denied|войти)/i;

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

/** Безопасная метка URL для evidence: только pathname, без query. */
function displayUrl(raw, baseUrl = "http://localhost") {
    try {
        return new URL(String(raw), baseUrl).pathname || "/";
    } catch {
        return String(raw ?? "").split("?")[0] || "/";
    }
}

function clampInt(value, fallback, min, max) {
    const number = Number(value);
    if (!Number.isFinite(number)) return fallback;
    return Math.min(max, Math.max(min, Math.trunc(number)));
}

function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

/** Декодирует base64url-сегмент JWT в объект; при ошибке — null. */
export function decodeJwtSegment(segment) {
    if (typeof segment !== "string" || !segment) return null;

    const normalized = segment.replace(/-/g, "+").replace(/_/g, "/");
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(normalized)) return null;

    try {
        const text = Buffer.from(normalized, "base64").toString("utf-8");
        const value = JSON.parse(text);
        return isPlainObject(value) ? value : null;
    } catch {
        return null;
    }
}

/**
 * Разбирает JWT (2 или 3 сегмента). Возвращает header/payload/signature
 * либо null, если токен не похож на JWT.
 */
export function decodeJwt(token) {
    if (typeof token !== "string") return null;

    const parts = token.split(".");
    if (parts.length !== 2 && parts.length !== 3) return null;

    const header = decodeJwtSegment(parts[0]);
    if (!header) return null;
    const payload = decodeJwtSegment(parts[1]);
    if (!payload) return null;

    return {
        header,
        payload,
        signature: parts[2] || "",
        segments: parts.length,
    };
}

/** Уникальные JWT-подобные строки из текста (без ложных срабатываний). */
export function extractJwtTokens(text) {
    if (text === undefined || text === null) return [];

    const matches = String(text).match(JWT_PATTERN) || [];
    const tokens = [];
    const seen = new Set();

    for (const token of matches) {
        if (seen.has(token)) continue;
        if (!decodeJwt(token)) continue;
        seen.add(token);
        tokens.push(token);
    }

    return tokens;
}

function numericDate(value) {
    const number = Number(value);
    return Number.isFinite(number) ? number : null;
}

/**
 * Проблемы одного JWT: alg:none/пустой, отсутствие подписи, exp,
 * будущие nbf/iat. `detail` не содержит сам токен.
 */
export function jwtIssues(decoded, nowMs = Date.now()) {
    if (!decoded || !isPlainObject(decoded.header)) return [];

    const issues = [];
    const alg = String(decoded.header.alg ?? "").trim().toLowerCase();
    const nowSeconds = Math.floor(nowMs / 1000);

    if (WEAK_ALGORITHMS.has(alg)) {
        issues.push({
            code: "alg-none",
            severity: "high",
            title: "JWT с alg:none",
            detail: `header.alg=${decoded.header.alg ?? "отсутствует"}`,
        });
    } else if (decoded.segments < 3 || !decoded.signature) {
        issues.push({
            code: "unsigned",
            severity: "high",
            title: "JWT без подписи",
            detail: `header.alg=${decoded.header.alg}`,
        });
    }

    const exp = numericDate(decoded.payload.exp);
    if (exp === null) {
        issues.push({
            code: "missing-exp",
            severity: "medium",
            title: "JWT без срока действия (exp)",
            detail: "поле exp отсутствует",
        });
    } else if (exp <= nowSeconds) {
        issues.push({
            code: "expired",
            severity: "low",
            title: "Истёкший JWT",
            detail: `exp=${new Date(exp * 1000).toISOString()}`,
        });
    }

    for (const field of ["nbf", "iat"]) {
        const value = numericDate(decoded.payload[field]);
        if (value === null) continue;
        if (value > nowSeconds + CLOCK_SKEW_SECONDS) {
            issues.push({
                code: `future-${field}`,
                severity: "info",
                title: `JWT с ${field} в будущем`,
                detail: `${field}=${new Date(value * 1000).toISOString()}`,
            });
        }
    }

    return issues;
}

function jwtFinding(issue, decoded, source, token) {
    const exp = numericDate(decoded.payload.exp);
    const claims = [
        `alg=${decoded.header.alg ?? "нет"}`,
        `exp=${exp === null ? "нет" : new Date(exp * 1000).toISOString()}`,
    ].join(", ");

    return {
        id: stableId(`checks.auth.jwt-${issue.code}`, `${source}|${token}`),
        title: issue.title,
        severity: issue.severity,
        confidence: "high",
        evidence: `${source}: ${issue.detail}; ${claims}; значение токена скрыто`,
        request: `GET ${
            source.startsWith("URL ") ? source.slice(4).split(" ")[0] : "/"
        }`,
        response: `JWT claims: ${claims}`,
        remediation:
            "Проверяйте подпись JWT на сервере, запрещайте alg=none и алгоритмы вне allowlist, задавайте короткий exp и проверяйте его. Не принимайте неподписанные токены.",
        references: [
            "https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/347.html",
            "https://cwe.mitre.org/data/definitions/613.html",
        ],
        tags: ["auth", "jwt", issue.code],
    };
}

function addToken(tokens, token, source) {
    if (!tokens.has(token)) tokens.set(token, source);
}

function collectInventoryJwtTokens(inventory, baseUrl) {
    const tokens = new Map();
    const origin = new URL(String(baseUrl)).origin;
    const entries = [
        ...(Array.isArray(inventory?.urls) ? inventory.urls : []),
        ...(Array.isArray(inventory?.parameters) ? inventory.parameters : []),
    ];

    for (const entry of entries) {
        if (!isPlainObject(entry) || !entry.url) continue;
        const url = parseUrl(entry.url, baseUrl);
        if (!url || url.origin !== origin) continue;

        for (const [name, value] of url.searchParams) {
            for (const token of extractJwtTokens(value)) {
                addToken(tokens, token, `URL ${url.pathname} (${name})`);
            }
        }
    }

    return tokens;
}

export const JWT_CHECK = {
    id: "auth.jwt",
    title: "JWT: alg, подпись и срок действия",
    description:
        "Собирает JWT из Set-Cookie, тела базовой страницы и URL-параметров inventory, проверяет alg:none, отсутствие подписи и exp. Значения токенов не сохраняются.",
    category: "checks",
    severity: "medium",
    passive: true,
    active: false,
    async run(context) {
        const tokens = collectInventoryJwtTokens(
            context.inventory,
            context.baseUrl
        );

        let response = null;
        try {
            response = await context.request(context.baseUrl, {
                responseType: "text",
                maxBodyBytes: MAX_BODY_BYTES,
            });
        } catch (err) {
            if (err?.code === "ERR_CHECK_REQUEST_LIMIT") {
                context.note("auth.jwt: лимит запросов исчерпан");
            } else {
                context.note(
                    `auth.jwt: базовая страница недоступна — ${err?.message || err}`
                );
            }
        }

        if (response) {
            for (const raw of headerValues(response.headers, "set-cookie")) {
                const pair = String(raw).split(";")[0];
                const separator = pair.indexOf("=");
                if (separator <= 0) continue;
                const name = pair.slice(0, separator).trim();
                const value = pair.slice(separator + 1).trim();
                for (const token of extractJwtTokens(value)) {
                    addToken(tokens, token, `cookie "${name}"`);
                }
            }

            for (const token of extractJwtTokens(bodyText(response))) {
                addToken(tokens, token, `ответ ${new URL(context.baseUrl).pathname}`);
            }
        }

        const findings = [];

        for (const [token, source] of tokens) {
            if (findings.length >= MAX_JWT_FINDINGS) break;
            const decoded = decodeJwt(token);
            if (!decoded) continue;

            for (const issue of jwtIssues(decoded)) {
                if (findings.length >= MAX_JWT_FINDINGS) break;
                context.note(
                    `auth.jwt: ${issue.code} (${source}, alg=${decoded.header.alg ?? "нет"})`
                );
                findings.push(
                    jwtFinding(issue, decoded, source, token)
                );
            }
        }

        if (findings.length === 0) {
            context.note(
                `JWT в доступных источниках не найден (проверено токенов: ${tokens.size})`
            );
        }
        return findings;
    },
};

function collectSessionTokensInUrl(inventory, baseUrl, max) {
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
        if (!url || url.origin !== origin) continue;

        for (const [name, value] of url.searchParams) {
            if (!TOKEN_PARAM.test(name)) continue;
            if (!TOKEN_VALUE.test(value)) continue;

            const key = `${url.pathname}|${name}`;
            if (seen.has(key)) continue;
            seen.add(key);

            candidates.push({
                path: url.pathname,
                name,
                isJwt: decodeJwt(value) !== null,
            });
            if (candidates.length >= max) return candidates;
        }
    }

    return candidates;
}

function manualReviewFinding(loginActions, sessionCookies) {
    const actions = [...new Set(loginActions)]
        .slice(0, 5)
        .map((action) => displayUrl(action));
    const cookieNames = [...new Set(sessionCookies)].slice(0, 10);
    const key = `${actions.join("|")}|${cookieNames.join(",")}`;

    return {
        id: stableId("checks.auth.manual-review", key),
        title: "Ручная проверка сессий, MFA и бизнес-логики",
        severity: "info",
        confidence: "high",
        evidence:
            `Формы входа: ${actions.join(", ") || "не найдены"}; ` +
            `session-cookie: ${cookieNames.join(", ") || "не найдены"}; ` +
            "значения cookie не сохраняются",
        request: actions.length > 0 ? `GET ${actions[0]}` : "анализ inventory",
        response: "пассивный анализ; активные сценарии не выполнялись",
        remediation:
            "Проверьте вручную: ротацию session ID после логина (session fixation), инвалидацию сессии при logout и смене пароля, таймауты, MFA для привилегированных ролей, восстановление пароля и обходы бизнес-логики. Автоматическая проверка этих сценариев намеренно не выполняется.",
        references: [
            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/06-Session_Management_Testing/01-Testing_for_Session_Management_Schema",
            "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
            "https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html",
        ],
        tags: ["auth", "session", "mfa", "manual"],
    };
}

export const SESSION_CHECK = {
    id: "auth.session",
    title: "Сессии и токены в URL",
    description:
        "Ищет токены сессии в query-параметрах inventory, слишком широкий Domain у session-cookie и формирует чек-лист ручной проверки session fixation/logout/MFA.",
    category: "checks",
    severity: "low",
    passive: true,
    active: false,
    async run(context) {
        const findings = [];

        const urlTokens = collectSessionTokensInUrl(
            context.inventory,
            context.baseUrl,
            MAX_SESSION_URL_FINDINGS
        );

        for (const token of urlTokens) {
            context.note(
                `auth.session: токен в URL ${token.path} (${token.name})`
            );
            findings.push({
                id: stableId(
                    "checks.auth.token-in-url",
                    `${token.path}|${token.name}`
                ),
                title: "Токен сессии в URL",
                severity: token.isJwt ? "medium" : "low",
                confidence: "medium",
                evidence: `${token.path}?${token.name}=[redacted] (значение не сохраняется)`,
                request: `GET ${token.path}`,
                response: "query-параметр из inventory",
                remediation:
                    "Не передавайте токены сессии в URL: они попадают в логи, историю браузера, Referer и кэши. Используйте cookie с HttpOnly/Secure или заголовок Authorization.",
                references: [
                    "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
                    "https://cwe.mitre.org/data/definitions/598.html",
                ],
                tags: ["auth", "session", "token-in-url"],
            });
        }

        let response = null;
        try {
            response = await context.request(context.baseUrl, {
                responseType: "text",
                maxBodyBytes: 64 * 1024,
            });
        } catch (err) {
            if (err?.code !== "ERR_CHECK_REQUEST_LIMIT") {
                context.note(
                    `auth.session: базовая страница недоступна — ${err?.message || err}`
                );
            }
        }

        const sessionCookies = response
            ? parseSetCookies(response.headers).filter((cookie) =>
                  isSessionCookieName(cookie.name)
              )
            : [];

        for (const cookie of sessionCookies) {
            if (!cookie.domainValue) continue;

            context.note(
                `auth.session: session-cookie ${cookie.name} с Domain=${cookie.domainValue}`
            );
            findings.push({
                id: stableId(
                    "checks.auth.session-domain",
                    `${cookie.name}|${cookie.domainValue}`
                ),
                title: `Session-cookie ${cookie.name} доступна поддоменам`,
                severity: "low",
                confidence: "medium",
                evidence: `${cookie.name}: Domain=${cookie.domainValue} (значение cookie скрыто)`,
                request: `GET ${context.baseUrl}`,
                response: "Set-Cookie",
                remediation:
                    "Ограничьте session-cookie точным хостом (Host-only) без Domain, чтобы поддомены и скомпрометированные сервисы не получали идентификатор сессии.",
                references: [
                    "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
                    "https://cwe.mitre.org/data/definitions/1004.html",
                ],
                tags: ["auth", "session", "cookie-domain"],
            });
        }

        const forms = Array.isArray(context.inventory?.forms)
            ? context.inventory.forms
            : [];
        const loginActions = [];

        for (const form of forms) {
            if (!isPlainObject(form)) continue;
            const fields = (Array.isArray(form.parameters)
                ? form.parameters
                : []
            )
                .map((parameter) =>
                    typeof parameter === "string"
                        ? parameter
                        : String(parameter?.name || "")
                )
                .filter(Boolean);
            const hasPassword =
                form.hasPassword === true ||
                fields.some((name) => PASSWORD_FIELD.test(name));
            if (!hasPassword) continue;

            const action = String(
                form.action || form.page || context.baseUrl
            );
            loginActions.push(action);
        }

        if (loginActions.length > 0) {
            findings.push(
                manualReviewFinding(
                    loginActions,
                    sessionCookies.map((cookie) => cookie.name)
                )
            );
        } else {
            context.note(
                `auth.session: login-форм не найдено; session-cookie: ${
                    sessionCookies.map((cookie) => cookie.name).join(", ") ||
                    "нет"
                }`
            );
        }

        return findings;
    },
};

function cleanText(value, max = 256) {
    return String(value ?? "")
        .replace(/[\r\n]/g, "")
        .trim()
        .slice(0, max);
}

/**
 * Нормализует список учётных данных для default-creds. Пустые пары,
 * лишние поля и слишком длинные значения отбрасываются.
 */
export function normalizeCredentialList(list = []) {
    const result = [];
    const seen = new Set();

    for (const raw of Array.isArray(list) ? list : []) {
        if (!isPlainObject(raw)) continue;

        const username = cleanText(raw.username ?? raw.user ?? raw.login);
        const password = String(raw.password ?? "").slice(0, 256);
        if (!username || !password) continue;

        const key = `${username}\u0000${password}`;
        if (seen.has(key)) continue;
        seen.add(key);

        const credential = { username, password };
        const usernameField = cleanText(raw.usernameField, 64);
        const passwordField = cleanText(raw.passwordField, 64);
        if (FIELD_NAME.test(usernameField)) {
            credential.usernameField = usernameField;
        }
        if (FIELD_NAME.test(passwordField)) {
            credential.passwordField = passwordField;
        }

        result.push(credential);
        if (result.length >= MAX_CREDENTIALS) break;
    }

    return result;
}

function formFieldNames(form) {
    return (Array.isArray(form?.parameters) ? form.parameters : [])
        .map((parameter) =>
            typeof parameter === "string"
                ? parameter
                : String(parameter?.name || "")
        )
        .map((name) => name.trim())
        .filter(Boolean);
}

function collectLoginForms(inventory, baseUrl) {
    const forms = Array.isArray(inventory?.forms)
        ? inventory.forms
        : [];
    const result = [];
    const seen = new Set();
    let getForms = 0;

    for (const form of forms) {
        if (!isPlainObject(form)) continue;
        const fields = formFieldNames(form);
        const hasPassword =
            form.hasPassword === true ||
            fields.some((name) => PASSWORD_FIELD.test(name));
        if (!hasPassword) continue;

        const method = String(form.method || "GET").toUpperCase();
        if (method !== "POST") {
            getForms += 1;
            continue;
        }

        const action = parseUrl(
            form.action || form.page || baseUrl,
            baseUrl
        );
        if (!action) continue;

        const key = action.toString();
        if (seen.has(key)) continue;
        seen.add(key);
        result.push({ action: key, fields });
        if (result.length >= MAX_LOGIN_FORMS) break;
    }

    return { forms: result, getForms };
}

function resolveFields(form, credential) {
    const fields = form.fields;
    const passwordField =
        credential.passwordField ||
        fields.find((name) => PASSWORD_FIELD.test(name));
    const usernameField =
        credential.usernameField ||
        fields.find(
            (name) =>
                !PASSWORD_FIELD.test(name) && USERNAME_FIELD.test(name)
        ) ||
        fields.find((name) => name !== passwordField);

    return {
        usernameField: usernameField || "",
        passwordField: passwordField || "",
    };
}

function looksLikeLoginSuccess(response) {
    const status = statusOf(response);
    if (status === 401 || status === 403) return false;

    const body = bodyText(response);
    if (LOGIN_FAILURE.test(body)) return false;

    const location = headerValue(response?.headers, "location");
    if (status >= 300 && status < 400 && location) {
        return !LOGIN_LOCATION.test(location);
    }

    if (status >= 200 && status < 300) {
        if (LOGIN_MARKER.test(body)) return false;
        const cookies = parseSetCookies(response?.headers || {});
        return cookies.some((cookie) =>
            isSessionCookieName(cookie.name)
        );
    }

    return false;
}

/**
 * Активная проверка учётных данных по умолчанию.
 *
 * Двойной opt-in: `options.enabled` (config `checks.auth.defaultCreds`)
 * и общий `--active`. Список пар задаётся вручную, встроенных паролей нет.
 */
export function createDefaultCredsCheck(options = {}) {
    const enabled = options.enabled === true;
    const credentials = normalizeCredentialList(options.credentials);
    const maxAttempts = clampInt(options.maxAttempts, 3, 1, 10);
    const delayMs = clampInt(options.delayMs, 1000, 0, 10000);

    return {
        id: "auth.default-creds",
        title: "Учётные данные по умолчанию",
        description:
            "Opt-in POST-проверка логин-форм из inventory списком заданных вручную пар. Не более maxAttempts попыток с паузой; пароли не сохраняются.",
        category: "checks",
        severity: "high",
        passive: false,
        active: true,
        async run(context) {
            if (!enabled) {
                context.note(
                    "default-creds отключены (checks.auth.defaultCreds=false)"
                );
                return [];
            }
            if (!context.writeEnabled) {
                context.note(
                    "default-creds: write-клиент не сконфигурирован, POST пропущен"
                );
                return [];
            }
            if (credentials.length === 0) {
                context.note(
                    "default-creds: список checks.auth.credentials пуст"
                );
                return [];
            }

            const { forms, getForms } = collectLoginForms(
                context.inventory,
                context.baseUrl
            );

            if (forms.length === 0) {
                context.note(
                    `default-creds: POST-логин-форм не найдено (GET-форм с паролем: ${getForms})`
                );
                return [];
            }

            const findings = [];
            let attempts = 0;

            outer: for (const form of forms) {
                const formLabel = displayUrl(form.action, context.baseUrl);

                for (const credential of credentials) {
                    if (attempts >= maxAttempts) break outer;

                    const { usernameField, passwordField } = resolveFields(
                        form,
                        credential
                    );
                    if (!usernameField || !passwordField) {
                        context.note(
                            `default-creds: не удалось определить поля формы ${formLabel}`
                        );
                        continue;
                    }

                    const data = new URLSearchParams({
                        [usernameField]: credential.username,
                        [passwordField]: credential.password,
                    }).toString();

                    let response;
                    try {
                        response = await context.requestWrite(form.action, {
                            method: "POST",
                            headers: {
                                "Content-Type":
                                    "application/x-www-form-urlencoded",
                            },
                            data,
                            responseType: "text",
                            maxBodyBytes: MAX_BODY_BYTES,
                            followRedirects: false,
                        });
                    } catch (err) {
                        if (err?.code === "ERR_CHECK_REQUEST_LIMIT") break outer;
                        if (err?.code === "ERR_METHOD_NOT_ALLOWED") {
                            context.note(
                                "default-creds: POST запрещён safe mode, проверка остановлена"
                            );
                            break outer;
                        }
                        context.note(
                            `default-creds: ${formLabel} — ${err?.message || err}`
                        );
                        continue;
                    }

                    attempts += 1;

                    if (looksLikeLoginSuccess(response)) {
                        const status = statusOf(response);
                        const location = headerValue(
                            response?.headers,
                            "location"
                        );
                        context.note(
                            `default-creds: вход выполнен на ${formLabel} (username ${credential.username})`
                        );
                        findings.push({
                            id: stableId(
                                "checks.auth.default-creds",
                                `${form.action}|${credential.username}`
                            ),
                            title: "Подошли учётные данные по умолчанию",
                            severity: "high",
                            confidence: "medium",
                            evidence:
                                `POST ${formLabel}: username=${credential.username}, password=[redacted]; ` +
                                `HTTP ${status}${
                                    location ? `; Location: ${location}` : ""
                                }`,
                            request: `POST ${formLabel} (поля ${usernameField}, ${passwordField})`,
                            response: `HTTP ${status}${
                                location ? `; Location: ${location}` : ""
                            }; значения учётных данных скрыты`,
                            remediation:
                                "Смените пароль по умолчанию, запретите стандартные учётные данные и добавьте MFA/rate limit/блокировку после неудачных попыток. Проверьте все сервисы, использующие тот же пароль.",
                            references: [
                                "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/02-Testing_for_Default_Credentials",
                                "https://cwe.mitre.org/data/definitions/1392.html",
                            ],
                            tags: ["auth", "default-credentials"],
                        });
                        break outer;
                    }

                    if (delayMs > 0) {
                        await sleep(delayMs);
                    }
                }
            }

            if (findings.length === 0) {
                context.note(
                    `default-creds: попыток ${attempts}/${maxAttempts}, форм ${forms.length}`
                );
            }
            return findings;
        },
    };
}

const MAX_LOGIN_FINDINGS = 20;
const LOGIN_PATH_SEGMENT = /(?:^|\/)(?:login|signin|auth|admin)(?:\/|$)/i;
const STATIC_PATH_PREFIX = /^\/(?:_next|static|assets|public)\//i;
const STATIC_FILE_EXT =
    /\.(?:js|mjs|cjs|css|map|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|otf|eot|mp4|webm|mp3|wav|pdf|zip|tar|gz|rar|7z|txt|xml|json|ya?ml)$/i;

function isStaticLoginCandidate(pathname) {
    if (STATIC_PATH_PREFIX.test(pathname)) return true;
    return STATIC_FILE_EXT.test(pathname);
}

function normalizeLoginPath(pathname) {
    const trimmed = String(pathname || "/");
    if (trimmed.length > 1) return trimmed.replace(/\/+$/, "") || "/";
    return trimmed || "/";
}

/**
 * Кандидаты login-поверхности из fuzzResults и inventory.urls.
 * Для каждого сохраняются только pathname, статус и источник.
 */
function collectLoginCandidates(context) {
    const fuzzResults = Array.isArray(context.fuzzResults)
        ? context.fuzzResults
        : [];
    const inventoryUrls = Array.isArray(context.inventory?.urls)
        ? context.inventory.urls
        : [];
    const candidates = [
        ...fuzzResults.map((entry) => ({ entry, source: "fuzz" })),
        ...inventoryUrls.map((entry) => ({
            entry,
            source: isPlainObject(entry) && entry.source
                ? `inventory:${entry.source}`
                : "inventory",
        })),
    ];

    return candidates
        .filter(({ entry }) => isPlainObject(entry) && entry.url)
        .map(({ entry, source }) => {
            const url = parseUrl(entry.url, context.baseUrl);
            if (!url) return null;
            const status = Number(entry.status);
            return {
                path: normalizeLoginPath(url.pathname),
                status: Number.isFinite(status) ? status : 0,
                source,
            };
        })
        .filter(Boolean);
}

export const LOGIN_SURFACE_CHECK = {
    id: "auth.login-surface",
    title: "Login-интерфейсы в результатах FFUF/inventory",
    description:
        "Пассивно ищет пути с сегментом login/signin/auth/admin и статусом 2xx в fuzzResults и inventory.urls. Запросы не отправляются, query-параметры в evidence не сохраняются.",
    category: "checks",
    severity: "info",
    passive: true,
    active: false,
    async run(context) {
        const candidates = collectLoginCandidates(context);
        const findings = [];
        const seenPaths = new Set();

        for (const candidate of candidates) {
            if (findings.length >= MAX_LOGIN_FINDINGS) break;
            if (candidate.status < 200 || candidate.status >= 300) continue;
            if (!LOGIN_PATH_SEGMENT.test(candidate.path)) continue;
            if (isStaticLoginCandidate(candidate.path)) continue;
            if (seenPaths.has(candidate.path)) continue;
            seenPaths.add(candidate.path);

            context.note(
                `auth.login-surface: ${candidate.path} (HTTP ${candidate.status}, source: ${candidate.source})`
            );
            findings.push({
                id: stableId("checks.auth.login-surface", candidate.path),
                title: `Login-интерфейс доступен: ${candidate.path}`,
                severity: "info",
                confidence: "low",
                evidence: `${candidate.path} → HTTP ${candidate.status} (source: ${candidate.source}; запрос не отправлялся)`,
                request: `GET ${candidate.path}`,
                response: `HTTP ${candidate.status} (из ${
                    candidate.source.startsWith("fuzz") ? "FFUF" : "inventory"
                }); query и токены не сохраняются`,
                remediation:
                    "Проверьте вручную: rate limit и задержку после неудачных попыток, lockout/блокировку, MFA для привилегированных ролей, CAPTCHA и устойчивость к перебору/credential stuffing. Убедитесь, что страница входа не раскрывает лишних данных и использует HTTPS.",
                references: [
                    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/07-Testing_for_Weak_Authentication_Methods",
                    "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
                    "https://cwe.mitre.org/data/definitions/307.html",
                ],
                tags: ["auth", "login-surface", "manual"],
            });
        }

        if (findings.length === 0) {
            context.note(
                `auth.login-surface: подходящих login/auth/admin-путей со статусом 2xx не найдено (кандидатов: ${candidates.length})`
            );
        }
        return findings;
    },
};

export const AUTH_CHECKS = [JWT_CHECK, SESSION_CHECK, LOGIN_SURFACE_CHECK];
