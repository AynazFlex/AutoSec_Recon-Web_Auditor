import { normalizeFinding } from "./finding.js";

const HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const PROFILE_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$/;

/** Профиль по умолчанию: cookie/headers верхнего уровня (`auth.cookie`). */
export const DEFAULT_PROFILE = "default";

function cleanValue(value) {
    return String(value ?? "")
        .replace(/[\r\n]/g, "")
        .trim();
}

function isPlainObject(value) {
    return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hasCredentials(profile) {
    return Boolean(profile.cookie) || Object.keys(profile.headers).length > 0;
}

/**
 * Нормализует один auth-профиль. Поддерживает shorthand `token`:
 * он превращается в `Authorization: Bearer <token>`, если заголовок
 * Authorization не задан явно.
 */
export function normalizeAuthProfile(profile = {}) {
    const headers = {};
    const source = isPlainObject(profile.headers) ? profile.headers : {};

    for (const [rawName, rawValue] of Object.entries(source)) {
        const name = String(rawName).trim();
        if (!HEADER_NAME_RE.test(name)) continue;
        headers[name] = cleanValue(rawValue);
    }

    const token = cleanValue(profile.token);
    const hasAuthorization = Object.keys(headers).some(
        (name) => name.toLowerCase() === "authorization"
    );
    if (token && !hasAuthorization) {
        headers.Authorization = `Bearer ${token}`;
    }

    return {
        cookie: cleanValue(profile.cookie),
        headers,
        allowInsecureTls: profile.allowInsecureTls === true,
        allowInsecureHttp: profile.allowInsecureHttp === true,
    };
}

function mergeProfiles(base, override) {
    return {
        cookie: override.cookie || base.cookie,
        headers: { ...base.headers, ...override.headers },
        allowInsecureTls:
            override.allowInsecureTls === true ||
            base.allowInsecureTls === true,
        allowInsecureHttp:
            override.allowInsecureHttp === true ||
            base.allowInsecureHttp === true,
    };
}

/**
 * Можно ли отправлять учётные данные на URL:
 * - HTTPS: только strict TLS или явный opt-in для lenient TLS;
 * - HTTP: только явный opt-in allowInsecureHttp (общий или профильный),
 *   даже если TLS-режим strict.
 */
export function authAllowedForUrl(
    url,
    {
        tlsMode = "strict",
        allowInsecureAuth = false,
        allowInsecureHttp = false,
        profile = {},
    } = {}
) {
    let protocol = "";
    try {
        protocol = new URL(String(url ?? "")).protocol;
    } catch {
        protocol = "";
    }
    const isHttp = protocol
        ? protocol === "http:"
        : /^http:\/\//i.test(String(url ?? ""));

    if (isHttp) {
        return (
            allowInsecureHttp === true ||
            profile?.allowInsecureHttp === true
        );
    }

    return (
        tlsMode === "strict" ||
        allowInsecureAuth === true ||
        profile?.allowInsecureTls === true
    );
}

/**
 * Нормализует cookie/headers/profiles из конфига и CLI.
 *
 * Верхнеуровневые `cookie`/`headers` — это профиль `default` (обратная
 * совместимость). Именованные профили лежат в `auth.profiles`. Имена
 * профилей ограничены латиницей, цифрами, `_` и `-`; небезопасные
 * заголовки и переводы строк отбрасываются.
 */
export function normalizeAuth(auth = {}) {
    const base = normalizeAuthProfile(auth);
    const rawProfiles = isPlainObject(auth.profiles) ? auth.profiles : {};
    const profiles = {};

    const rawDefault = isPlainObject(rawProfiles[DEFAULT_PROFILE])
        ? normalizeAuthProfile(rawProfiles[DEFAULT_PROFILE])
        : null;
    const defaultProfile = rawDefault ? mergeProfiles(base, rawDefault) : base;

    if (rawDefault || hasCredentials(base)) {
        profiles[DEFAULT_PROFILE] = defaultProfile;
    }

    for (const [rawName, rawProfile] of Object.entries(rawProfiles)) {
        const name = String(rawName).trim();
        if (name === DEFAULT_PROFILE) continue;
        if (!PROFILE_NAME_RE.test(name)) continue;
        profiles[name] = normalizeAuthProfile(rawProfile);
    }

    const rawActiveProfile =
        typeof auth.profile === "string" ? auth.profile.trim() : "";
    const profile = PROFILE_NAME_RE.test(rawActiveProfile)
        ? rawActiveProfile
        : "";

    return {
        ...defaultProfile,
        profile,
        profiles,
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

/**
 * Аргументы ffuf для auth и TLS: `-k` (принимать любой сертификат)
 * добавляется только в lenient-режиме. При наличии учётных данных
 * используется strict TLS, как и в HTTP-клиенте. Для plain HTTP
 * заголовки передаются только при явном opt-in (allowInsecureHttp или
 * auth.allowInsecureHttp).
 */
export function buildFfufAuthArgs(
    auth = {},
    { tlsMode = "strict", url = "", allowInsecureHttp = false } = {}
) {
    const hasCredentials = Object.keys(buildAuthHeaders(auth)).length > 0;
    const headersAllowed =
        !url ||
        !hasCredentials ||
        authAllowedForUrl(url, {
            tlsMode,
            allowInsecureHttp,
            profile: auth,
        });

    return [
        ...(headersAllowed ? buildAuthHeaderArgs(auth) : []),
        ...(tlsMode === "strict" ? [] : ["-k"]),
    ];
}

/**
 * Возвращает настроенные профили с уже собранными заголовками.
 * Профиль без учётных данных (например, явный `guest: {}`) тоже
 * возвращается — он нужен как baseline при сравнении ролей.
 */
export function getAuthProfiles(auth = {}) {
    const normalized = normalizeAuth(auth);

    return Object.entries(normalized.profiles)
        .map(([name, profile]) => ({
            name,
            headers: buildAuthHeaders(profile),
            allowInsecureTls: profile.allowInsecureTls === true,
            allowInsecureHttp: profile.allowInsecureHttp === true,
        }))
        .filter(
            (profile) =>
                profile.name === DEFAULT_PROFILE ||
                Object.keys(profile.headers).length > 0 ||
                hasProfileEntry(auth, profile.name)
        );
}

function hasProfileEntry(auth, name) {
    return (
        isPlainObject(auth.profiles) &&
        Object.prototype.hasOwnProperty.call(auth.profiles, name)
    );
}

/**
 * Находит профиль по имени. Пустое имя — профиль по умолчанию.
 * Неизвестный профиль — ошибка, чтобы случайно не отправить запрос
 * без ожидаемых учётных данных.
 */
export function resolveAuthProfile(auth = {}, name = "") {
    const normalized = normalizeAuth(auth);
    const key = String(name ?? "").trim();
    if (!key) return normalized;

    if (!Object.prototype.hasOwnProperty.call(normalized.profiles, key)) {
        throw new Error(`Неизвестный auth-профиль: ${key}`);
    }

    return normalized.profiles[key];
}

function normalizeRoleSample(sample) {
    if (!isPlainObject(sample)) return null;
    if (!sample.profile || !sample.url || sample.error) return null;

    return {
        profile: String(sample.profile),
        url: String(sample.url),
        status: Number(sample.status) || 0,
        bodyLength: Number(sample.bodyLength) || 0,
        contentType: String(sample.contentType || ""),
        location: String(sample.location || ""),
    };
}

/**
 * Сравнивает ответы для разных ролей по URL.
 *
 * Возвращает только URL, где ответы отличаются: кодом, редиректом или
 * заметно (более 10% и >64 байт) длиной тела. Ошибки запросов
 * игнорируются, чтобы не сравнивать недоступные профили.
 */
export function compareRoleResponses(samples = []) {
    const grouped = new Map();

    for (const rawSample of Array.isArray(samples) ? samples : []) {
        const sample = normalizeRoleSample(rawSample);
        if (!sample) continue;
        if (!grouped.has(sample.url)) grouped.set(sample.url, []);
        grouped.get(sample.url).push(sample);
    }

    const diffs = [];

    for (const [url, entries] of grouped) {
        if (entries.length < 2) continue;

        const statuses = {};
        const locations = {};
        const bodyLengths = {};
        for (const entry of entries) {
            statuses[entry.profile] = entry.status;
            locations[entry.profile] = entry.location;
            bodyLengths[entry.profile] = entry.bodyLength;
        }

        const uniqueStatuses = new Set(entries.map((entry) => entry.status));
        const uniqueLocations = new Set(entries.map((entry) => entry.location));
        const lengths = entries.map((entry) => entry.bodyLength);
        const minLength = Math.min(...lengths);
        const maxLength = Math.max(...lengths);
        const bodyLengthDiffers =
            maxLength - minLength > 64 &&
            minLength / Math.max(1, maxLength) < 0.9;

        if (
            uniqueStatuses.size === 1 &&
            uniqueLocations.size === 1 &&
            !bodyLengthDiffers
        ) {
            continue;
        }

        diffs.push({
            url,
            profiles: entries.map((entry) => entry.profile),
            statuses,
            locations,
            bodyLengths,
            statusDiffers: uniqueStatuses.size > 1,
            locationDiffers: uniqueLocations.size > 1,
            bodyLengthDiffers,
        });
    }

    return diffs;
}

/**
 * Превращает различия по ролям в info-находки. В evidence попадают
 * только URL и коды ответов — cookie/токены не сохраняются.
 */
export function buildAuthRoleFindings(diffs = []) {
    return (Array.isArray(diffs) ? diffs : [])
        .filter((diff) => diff && diff.statusDiffers)
        .map((diff) => {
            let label = String(diff.url);
            try {
                const parsed = new URL(diff.url);
                label = `${parsed.hostname}${parsed.pathname}`;
            } catch {
                // Некорректный URL оставляем как есть.
            }

            const statuses = diff.profiles
                .map((profile) => `${profile}=${diff.statuses[profile]}`)
                .join(", ");

            return normalizeFinding({
                id: `auth.role-diff.${diff.url}`,
                title: `Разные ответы для ролей: ${label}`,
                severity: "info",
                category: "auth",
                confidence: "medium",
                evidence: `${diff.url}: ${statuses}`,
                remediation:
                    "Проверьте, что различия ответов соответствуют модели доступа, а низкопривилегированная роль не получает доступ к защищённым данным.",
                tags: ["auth", "roles"],
                source: "auth-roles",
            });
        });
}
