import axios from "axios";
import https from "node:https";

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

/**
 * Безопасный HTTP-клиент поверх axios:
 * - каждый запрос (и каждый hop редиректа) проходит проверку scope;
 * - учётные данные отправляются только в scope;
 * - rate limit (throttle) на все запросы клиента;
 * - timeout, лимит размера ответа, лимит редиректов;
 * - в safe mode — только безопасные методы.
 */
export function createHttpClient(options = {}) {
    const {
        scope,
        auth = {},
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
    } = options;

    if (!scope || typeof scope.allowsUrl !== "function") {
        throw new TypeError(
            "createHttpClient: требуется scope, созданный через createScope()"
        );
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

    function headersFor(url, baseHeaders, tlsMode) {
        const headers = { "User-Agent": userAgent, ...baseHeaders };
        // Учётные данные — только в scope и только по проверенному TLS.
        // Для lenient TLS нужен явный opt-in (allowInsecureAuth).
        if (
            (tlsMode === "strict" || allowInsecureAuth) &&
            scope.allowsUrl(url)
        ) {
            for (const [name, value] of Object.entries(auth)) {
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
            timeoutMs: requestTimeout = timeoutMs,
            maxRedirects: requestMaxRedirects = maxRedirects,
            maxBodyBytes: requestMaxBody = maxBodyBytes,
            responseType,
            tls: tlsMode = defaultTls,
        } = requestOptions;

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
                    headers: headersFor(currentUrl, userHeaders, tlsMode),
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

            if (!isRedirect) return response;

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
