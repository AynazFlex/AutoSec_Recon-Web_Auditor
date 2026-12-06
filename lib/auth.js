const HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

function cleanValue(value) {
    return String(value ?? "")
        .replace(/[\r\n]/g, "")
        .trim();
}

/**
 * Нормализует cookie/headers из конфига и CLI.
 * Небезопасные имена заголовков отбрасываются, переводы строк удаляются.
 */
export function normalizeAuth(auth = {}) {
    const headers = {};
    const source =
        auth.headers && typeof auth.headers === "object" && !Array.isArray(auth.headers)
            ? auth.headers
            : {};

    for (const [rawName, rawValue] of Object.entries(source)) {
        const name = String(rawName).trim();
        if (!HEADER_NAME_RE.test(name)) continue;
        headers[name] = cleanValue(rawValue);
    }

    return {
        cookie: cleanValue(auth.cookie),
        headers,
        allowInsecureTls: auth.allowInsecureTls === true,
    };
}

/**
 * Собирает заголовки для HTTP-клиента. Cookie объединяется с уже заданной.
 */
export function buildAuthHeaders(auth = {}, baseHeaders = {}) {
    const normalized = normalizeAuth(auth);
    const headers = { ...baseHeaders, ...normalized.headers };

    if (normalized.cookie) {
        const cookieKey = Object.keys(headers).find(
            (name) => name.toLowerCase() === "cookie"
        );
        if (cookieKey) {
            headers[cookieKey] = `${headers[cookieKey]}; ${normalized.cookie}`;
        } else {
            headers.Cookie = normalized.cookie;
        }
    }

    return headers;
}

/**
 * Аргументы ffuf для передачи аутентификационных заголовков.
 */
export function buildAuthHeaderArgs(auth = {}) {
    return Object.entries(buildAuthHeaders(auth)).flatMap(([name, value]) => [
        "-H",
        `${name}: ${value}`,
    ]);
}
