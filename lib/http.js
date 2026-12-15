import axios from "axios";
import https from "node:https";
import { authAllowedForUrl } from "./auth.js";

/** Методы, разрешённые в safe mode (без изменения состояния цели). */
export const SAFE_METHODS = ["GET", "HEAD", "OPTIONS"];

const DEFAULT_RATE = 10;
export const DEFAULT_MAX_BODY_BYTES = 5 * 1024 * 1024;

/**
 * Token bucket: rate — пополнение токенов в секунду, burst — ёмкость.
 * `rate: 0` отключает лимит. `consume()` сообщает, можно ли отправлять
 * запрос сейчас и сколько ждать при превышении лимита.
 */
export function createRateLimiter({ rate = DEFAULT_RATE, burst } = {}) {
    const tokensPerSecond = Number(rate) > 0 ? Number(rate) : 0;
    const capacity =
        tokensPerSecond === 0
            ? 0
            : Math.max(1, Number.isFinite(Number(burst)) && burst ? Number(burst) : tokensPerSecond);

    let tokens = capacity;
    let lastRefill = Date.now();

    return {
        get rate() {
            return tokensPerSecond;
        },
        get burst() {
            return capacity;
        },
        consume() {
            if (tokensPerSecond === 0) {
                return { allowed: true, retryAfterMs: 0 };
            }

            const now = Date.now();
            tokens = Math.min(
                capacity,
                tokens + ((now - lastRefill) / 1000) * tokensPerSecond
            );
            lastRefill = now;

            if (tokens >= 1) {
                tokens -= 1;
                return { allowed: true, retryAfterMs: 0 };
            }

            const retryAfterMs = Math.ceil(
                ((1 - tokens) / tokensPerSecond) * 1000
            );
            return { allowed: false, retryAfterMs: Math.max(1, retryAfterMs) };
        },
    };
}

export class HttpClientError extends Error {
    constructor(message, code, details = {}) {
        super(message);
        this.name = "HttpClientError";
        this.code = code;
        Object.assign(this, details);
    }
}

function isPlainObject(value) {
    return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Приводит профиль к виду `{ headers, allowInsecureTls }`.
 * Допускается и «плоский» объект заголовков — так удобнее в тестах
 * и простых интеграциях.
 */
function normalizeClientProfile(profile) {
    if (isPlainObject(profile) && isPlainObject(profile.headers)) {
        return {
            headers: { ...profile.headers },
            allowInsecureTls: profile.allowInsecureTls === true,
            allowInsecureHttp: profile.allowInsecureHttp === true,
        };
    }

    return {
        headers: isPlainObject(profile) ? { ...profile } : {},
        allowInsecureTls: false,
        allowInsecureHttp: false,
    };
}

/**
 * Безопасный HTTP-клиент поверх axios:
 * - каждый запрос (и каждый hop редиректа) проходит проверку scope;
 * - учётные данные отправляются только в scope;
 * - профили (`authProfiles`) изолированы: запрос с профилем получает
 *   только его заголовки и никогда не смешивает их с другими;
 * - rate limit (throttle) на все запросы клиента;
 * - timeout, лимит размера ответа, лимит редиректов;
 * - в safe mode — только безопасные методы.
 */
export function createHttpClient(options = {}) {
    const {
        scope,
        auth = {},
        authProfiles: rawAuthProfiles = {},
        defaultProfile = "",
        userAgent = "autosec-recon",
        timeoutMs = 8000,
        maxRedirects = 3,
        maxBodyBytes = DEFAULT_MAX_BODY_BYTES,
        rate = DEFAULT_RATE,
        burst,
        safeMode = true,
        allowedMethods = SAFE_METHODS,
        tls: defaultTls = "strict",
        allowInsecureAuth = false,
        allowInsecureHttp = false,
        followRedirects = true,
    } = options;

    if (!scope || typeof scope.allowsUrl !== "function") {
        throw new TypeError(
            "createHttpClient: требуется scope, созданный через createScope()"
        );
    }

    const authProfiles = {};
    if (isPlainObject(rawAuthProfiles)) {
        for (const [name, profile] of Object.entries(rawAuthProfiles)) {
            authProfiles[String(name)] = normalizeClientProfile(profile);
        }
    }

    const limiter = createRateLimiter({ rate, burst });
    const agents = {
        strict: new https.Agent({ rejectUnauthorized: true }),
        lenient: new https.Agent({ rejectUnauthorized: false }),
    };

    async function waitForRate() {
        for (;;) {
            const { allowed, retryAfterMs } = limiter.consume();
            if (allowed) return;
            await new Promise((resolve) => setTimeout(resolve, retryAfterMs));
        }
    }

    function resolveRequestAuth(profileName) {
        if (profileName === undefined || profileName === null || profileName === "") {
            if (defaultProfile) {
                if (
                    !Object.prototype.hasOwnProperty.call(
                        authProfiles,
                        defaultProfile
                    )
                ) {
                    throw new HttpClientError(
                        `Неизвестный профиль по умолчанию: ${defaultProfile}`,
                        "ERR_UNKNOWN_PROFILE",
                        { profile: defaultProfile, available: Object.keys(authProfiles) }
                    );
                }
                return authProfiles[defaultProfile];
            }

            return {
                headers: auth,
                allowInsecureTls: false,
                allowInsecureHttp: false,
            };
        }

        const name = String(profileName);
        if (!Object.prototype.hasOwnProperty.call(authProfiles, name)) {
            throw new HttpClientError(
                `Неизвестный auth-профиль: ${name}`,
                "ERR_UNKNOWN_PROFILE",
                { profile: name, available: Object.keys(authProfiles) }
            );
        }

        return authProfiles[name];
    }

    function headersFor(url, baseHeaders, tlsMode, selectedAuth) {
        const headers = { "User-Agent": userAgent, ...baseHeaders };
        const authAllowed = authAllowedForUrl(url, {
            tlsMode,
            allowInsecureAuth,
            allowInsecureHttp,
            profile: selectedAuth,
        });

        // Учётные данные — только в scope и только по проверенному TLS
        // (или plain HTTP при явном opt-in). Для lenient TLS нужен явный
        // opt-in (общий или профильный). Выбирается ровно один набор
        // заголовков: профиль не смешивается с default-auth и другими.
        if (authAllowed && scope.allowsUrl(url)) {
            for (const [name, value] of Object.entries(selectedAuth.headers)) {
                headers[name] = value;
            }
        }
        return headers;
    }

    async function request(url, requestOptions = {}) {
        const {
            method = "GET",
            headers: userHeaders = {},
            data,
            profile: profileName,
            timeoutMs: requestTimeout = timeoutMs,
            maxRedirects: requestMaxRedirects = maxRedirects,
            maxBodyBytes: requestMaxBody = maxBodyBytes,
            responseType,
            tls: tlsMode = defaultTls,
            followRedirects: requestFollowRedirects = followRedirects,
        } = requestOptions;

        const selectedAuth = resolveRequestAuth(profileName);

        const upperMethod = String(method).toUpperCase();
        if (safeMode && !allowedMethods.includes(upperMethod)) {
            throw new HttpClientError(
                `Метод ${upperMethod} запрещён в safe mode`,
                "ERR_METHOD_NOT_ALLOWED",
                { method: upperMethod, allowedMethods: [...allowedMethods] }
            );
        }

        let currentUrl = String(url);
        let redirects = 0;

        for (;;) {
            if (!scope.allowsUrl(currentUrl)) {
                throw new HttpClientError(
                    `Запрос вне scope: ${currentUrl}`,
                    "ERR_OUT_OF_SCOPE",
                    { url: currentUrl }
                );
            }

            await waitForRate();

            let response;
            try {
                response = await axios.request({
                    url: currentUrl,
                    method: upperMethod,
                    headers: headersFor(
                        currentUrl,
                        userHeaders,
                        tlsMode,
                        selectedAuth
                    ),
                    data,
                    timeout: requestTimeout,
                    validateStatus: () => true,
                    maxRedirects: 0,
                    httpsAgent:
                        agents[tlsMode === "strict" ? "strict" : "lenient"],
                    responseType,
                    ...(responseType === "text"
                        ? { transformResponse: [(body) => body] }
                        : {}),
                    ...(requestMaxBody > 0
                        ? { maxContentLength: requestMaxBody }
                        : {}),
                });
            } catch (err) {
                if (
                    requestMaxBody > 0 &&
                    /maxContentLength/i.test(String(err.message))
                ) {
                    throw new HttpClientError(
                        `Ответ превышает лимит ${requestMaxBody} байт`,
                        "ERR_BODY_TOO_LARGE",
                        { url: currentUrl, maxBodyBytes: requestMaxBody }
                    );
                }
                throw err;
            }

            const location = response.headers?.location;
            const isRedirect =
                response.status >= 300 &&
                response.status < 400 &&
                Boolean(location);

            if (!isRedirect || !requestFollowRedirects) return response;

            if (redirects >= requestMaxRedirects) {
                throw new HttpClientError(
                    `Превышен лимит редиректов (${requestMaxRedirects})`,
                    "ERR_TOO_MANY_REDIRECTS",
                    { url: currentUrl, location }
                );
            }

            redirects += 1;
            currentUrl = new URL(location, currentUrl).toString();
        }
    }

    return {
        scope,
        limiter,
        request,
        get(url, requestOptions = {}) {
            return request(url, { ...requestOptions, method: "GET" });
        },
    };
}
