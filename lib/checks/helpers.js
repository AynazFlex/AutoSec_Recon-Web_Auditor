/**
 * Общие помощники пассивных проверок C2.2.
 *
 * Здесь нет сетевой логики: только разбор заголовков/HTML и стабильные id,
 * чтобы проверки оставались маленькими и легко тестировались.
 */

import { createHash } from "node:crypto";

/** Значение заголовка (первое, если пришёл массив). */
export function headerValue(headers, name) {
    if (!headers || typeof headers !== "object") return "";
    const key = String(name).toLowerCase();
    const value =
        headers[key] ??
        Object.entries(headers).find(
            ([headerName]) => headerName.toLowerCase() === key
        )?.[1];

    if (Array.isArray(value)) return value.length > 0 ? String(value[0]) : "";
    return value === undefined || value === null ? "" : String(value);
}

/** Все значения заголовка (например, несколько Set-Cookie). */
export function headerValues(headers, name) {
    if (!headers || typeof headers !== "object") return [];
    const key = String(name).toLowerCase();
    const value =
        headers[key] ??
        Object.entries(headers).find(
            ([headerName]) => headerName.toLowerCase() === key
        )?.[1];

    if (Array.isArray(value)) return value.map((entry) => String(entry));
    return value === undefined || value === null ? [] : [String(value)];
}

/** Итоговый URL после редиректов (если клиент их выполнял). */
export function finalUrl(response, fallback = "") {
    return (
        response?.request?.res?.responseUrl ||
        response?.config?.url ||
        fallback
    );
}

/** Ответ похож на HTML-страницу. */
export function isHtmlResponse(headers) {
    return /text\/html|application\/xhtml\+xml/i.test(
        headerValue(headers, "content-type")
    );
}

/** Короткий стабильный идентификатор для находок. */
export function stableId(prefix, value) {
    const hash = createHash("sha1")
        .update(String(value ?? ""))
        .digest("hex")
        .slice(0, 12);
    return `${prefix}.${hash}`;
}

/** Совпадает ли хост с целевым или его поддоменом. */
export function isSameSiteHost(hostname, baseHostname) {
    const host = String(hostname || "").toLowerCase();
    const base = String(baseHostname || "").toLowerCase();
    if (!host || !base) return false;
    if (host === base) return true;
    if (host === `www.${base}` || base === `www.${host}`) return true;
    return host.endsWith(`.${base}`);
}

const SESSION_COOKIE_RE =
    /(?:^|[._-])(?:sess|session|sid|auth|token|jwt|remember|login|csrf|xsrf)(?:$|[._-])/i;
const KNOWN_SESSION_COOKIES =
    /^(?:jsessionid|phpsessid|asp\.net_sessionid|connect\.sid|laravel_session|ci_session|django_session|sessionid)$/i;

/** Имя cookie похоже на идентификатор сессии/токена. */
export function isSessionCookieName(name) {
    const value = String(name ?? "");
    return (
        SESSION_COOKIE_RE.test(value) ||
        KNOWN_SESSION_COOKIES.test(value) ||
        /^(?:sid|sess|session|auth|token|jwt)$/i.test(value)
    );
}

/** Имена cookie из заголовков Set-Cookie без значений. */
export function parseSetCookies(headers) {
    const cookies = [];
    const seen = new Set();

    for (const raw of headerValues(headers, "set-cookie")) {
        const parts = String(raw).split(";");
        const pair = parts.shift() || "";
        const separator = pair.indexOf("=");
        if (separator <= 0) continue;

        const name = pair.slice(0, separator).trim();
        if (!name || seen.has(name)) continue;
        seen.add(name);

        const attributes = new Map();
        for (const part of parts) {
            const index = part.indexOf("=");
            const key = (index === -1 ? part : part.slice(0, index))
                .trim()
                .toLowerCase();
            const value = index === -1 ? "" : part.slice(index + 1).trim();
            if (key) attributes.set(key, value);
        }

        cookies.push({
            name,
            secure: attributes.has("secure"),
            httpOnly: attributes.has("httponly"),
            sameSite: attributes.get("samesite") || "",
            path: attributes.get("path") || "",
            domain: attributes.has("domain"),
            domainValue: attributes.get("domain") || "",
        });
    }

    return cookies;
}

/** Значение директивы CSP (с fallback на default-src). */
export function cspSources(directives, name) {
    return directives.get(name) || directives.get("default-src") || [];
}

/** Разбирает Content-Security-Policy в Map<директива, источники[]>. */
export function parseCsp(value) {
    const directives = new Map();

    for (const part of String(value ?? "").split(";")) {
        const tokens = part.trim().split(/\s+/).filter(Boolean);
        if (tokens.length === 0) continue;
        const name = tokens[0].toLowerCase();
        if (!directives.has(name)) directives.set(name, tokens.slice(1));
    }

    return directives;
}

/**
 * Собирает уникальные query-параметры из единого inventory.
 * Возвращает `{ url, name }[]`, где `url` — исходный URL без подстановок.
 */
export function collectQueryCandidates(inventory, { max = 10 } = {}) {
    const limit = Math.max(1, Number(max) || 10);
    const candidates = [];
    const seen = new Set();
    const entries = [];

    if (Array.isArray(inventory?.parameters)) {
        entries.push(...inventory.parameters);
    }
    if (Array.isArray(inventory?.urls)) entries.push(...inventory.urls);

    for (const entry of entries) {
        if (!entry || typeof entry !== "object" || !entry.url) continue;

        const names = Array.isArray(entry.names)
            ? entry.names
            : Array.isArray(entry.parameters)
              ? entry.parameters
              : [];

        for (const rawName of names) {
            const name = String(rawName || "").trim();
            if (!name || name.length > 64) continue;

            let url;
            try {
                url = new URL(String(entry.url));
            } catch {
                continue;
            }
            if (url.protocol !== "http:" && url.protocol !== "https:") continue;

            const key = `${url.origin}${url.pathname}|${name}`;
            if (seen.has(key)) continue;
            seen.add(key);
            candidates.push({ url: url.toString(), name });
            if (candidates.length >= limit) return candidates;
        }
    }

    return candidates;
}

/** Подставляет значение в query-параметр, сохраняя остальные параметры. */
export function withQueryValue(url, name, value) {
    const target = new URL(String(url));
    target.hash = "";
    target.searchParams.set(String(name), String(value));
    return target;
}
