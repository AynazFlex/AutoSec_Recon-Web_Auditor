/**
 * Чистый разбор и сборка аргументов FFUF.
 *
 * Модуль не запускает процессы и не делает сетевых запросов: на вход
 * подаётся уже сохранённый JSON-вывод ffuf или параметры запуска.
 * В результат попадают только перечисленные безопасные поля, без сырых
 * тел, заголовков и cookie ответов.
 */

const DEFAULT_MAX_RESULTS = 500;
const HARD_MAX_RESULTS = 5000;
const MAX_EXTENSIONS = 20;
const MAX_URL_LENGTH = 2048;
const MAX_TEXT_LENGTH = 512;
const MAX_INPUT_KEYS = 50;

function normalizeLimit(value, fallback) {
    if (value === undefined || value === null || value === "") return fallback;
    const numeric = Number(value);
    if (!Number.isFinite(numeric)) return fallback;
    return Math.min(HARD_MAX_RESULTS, Math.max(0, Math.floor(numeric)));
}

function toNumber(value, fallback = 0) {
    if (typeof value === "number") {
        return Number.isFinite(value) ? value : fallback;
    }
    if (typeof value === "string" && value.trim() !== "") {
        const parsed = Number(value.trim());
        return Number.isFinite(parsed) ? parsed : fallback;
    }
    return fallback;
}

function toNonNegativeInt(value, fallback = 0) {
    const numeric = toNumber(value, fallback);
    return Math.max(0, Math.trunc(numeric));
}

function sanitizeText(value, maxLength = MAX_TEXT_LENGTH) {
    if (typeof value !== "string") return "";
    const text = value
        .replace(/[\u0000-\u001f\u007f]+/g, " ")
        .trim();
    if (!text) return "";
    return text.length > maxLength
        ? `${text.slice(0, maxLength - 1)}…`
        : text;
}

function sanitizeUrl(value) {
    if (typeof value !== "string") return null;
    const raw = value.trim();
    if (!raw || raw.length > MAX_URL_LENGTH) return null;
    if (/[\u0000-\u001f\u007f]/.test(raw)) return null;

    let parsed;
    try {
        parsed = new URL(raw);
    } catch {
        return null;
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        return null;
    }
    if (!parsed.hostname) return null;
    return raw;
}

function normalizeInput(value) {
    if (typeof value === "string") {
        return sanitizeText(value);
    }
    if (!value || typeof value !== "object" || Array.isArray(value)) {
        return {};
    }

    const result = {};
    let count = 0;
    for (const [rawKey, rawValue] of Object.entries(value)) {
        if (count >= MAX_INPUT_KEYS) break;
        const key = sanitizeText(rawKey, 64);
        if (!key) continue;
        if (typeof rawValue === "string") {
            result[key] = sanitizeText(rawValue, MAX_TEXT_LENGTH);
        } else if (typeof rawValue === "number" && Number.isFinite(rawValue)) {
            result[key] = rawValue;
        } else if (typeof rawValue === "boolean" || rawValue === null) {
            result[key] = rawValue;
        } else {
            continue;
        }
        count += 1;
    }
    return result;
}

function normalizeDurationMs(raw) {
    if (raw && typeof raw === "object") {
        const direct = toNumber(raw.durationMs, Number.NaN);
        if (Number.isFinite(direct)) {
            return Math.max(0, Math.round(direct * 1000) / 1000);
        }
        const nanoseconds = toNumber(raw.duration, Number.NaN);
        if (Number.isFinite(nanoseconds)) {
            return Math.max(0, Math.round(nanoseconds / 1000) / 1000);
        }
        return 0;
    }
    return 0;
}

/**
 * Нормализует расширения для FFUF: без точек/пробелов, только
 * [a-z0-9]{1,10}, уникальные, не больше 20.
 */
export function normalizeFfufExtensions(value) {
    const result = [];
    const seen = new Set();

    const sourceItems = Array.isArray(value) ? value : [value];
    const rawItems = [];
    for (const item of sourceItems) {
        if (typeof item !== "string") continue;
        for (const part of item.split(/[\s,]+/)) rawItems.push(part);
    }

    for (const rawItem of rawItems) {
        let extension = rawItem.trim().toLowerCase();
        extension = extension.replace(/^\.+/, "").replace(/\.+$/, "");
        if (!/^[a-z0-9]{1,10}$/.test(extension)) continue;
        if (seen.has(extension)) continue;
        seen.add(extension);
        result.push(extension);
        if (result.length >= MAX_EXTENSIONS) break;
    }

    return result;
}

/**
 * Форматирует значение для `ffuf -e` (например, `.php,.bak`).
 * При пустом списке возвращает пустую строку.
 */
export function formatExtensionArg(value) {
    return normalizeFfufExtensions(value)
        .map((extension) => `.${extension}`)
        .join(",");
}

/**
 * Собирает аргументы запуска FFUF. При пустом списке расширений
 * аргумент `-e` не добавляется — поведение остаётся прежним.
 */
export function buildFfufArgs(options = {}) {
    const {
        url,
        wordlist,
        threads = 20,
        rate = 50,
        timeoutSeconds = 10,
        matchCodes = "200,204,301,302,401,403",
        extensions = [],
        authArgs = [],
        outputPath,
        outputFormat = "json",
        silent = true,
    } = options && typeof options === "object" ? options : {};

    const args = [
        "-u",
        String(url ?? ""),
        "-w",
        String(wordlist ?? ""),
        "-t",
        String(threads),
        "-rate",
        String(rate),
        "-timeout",
        String(timeoutSeconds),
        "-mc",
        String(matchCodes),
    ];

    const extensionArg = formatExtensionArg(extensions);
    if (extensionArg) {
        args.push("-e", extensionArg);
    }

    if (Array.isArray(authArgs)) {
        args.push(...authArgs.map((arg) => String(arg)));
    }

    args.push("-o", String(outputPath ?? ""), "-of", String(outputFormat));
    if (silent) args.push("-s");

    return args;
}

/**
 * Безопасно разбирает JSON-вывод `ffuf -of json`.
 * Возвращает массив только с разрешёнными полями, дедуплицированный
 * по URL и ограниченный `maxResults` (по умолчанию 500).
 * На пустом/битом JSON или не-массиве `results` возвращает [].
 */
export function parseFfufJson(text, options = {}) {
    const settings =
        options && typeof options === "object" ? options : {};
    const limit = normalizeLimit(settings.maxResults, DEFAULT_MAX_RESULTS);
    if (limit === 0) return [];

    let allowedOrigin = "";
    if (typeof settings.baseUrl === "string" && settings.baseUrl.trim()) {
        try {
            const parsedBase = new URL(settings.baseUrl.trim());
            if (parsedBase.protocol === "http:" || parsedBase.protocol === "https:") {
                allowedOrigin = parsedBase.origin;
            }
        } catch {
            allowedOrigin = "";
        }
    }
    const allowedDomain =
        typeof settings.domain === "string"
            ? settings.domain.trim().toLowerCase().replace(/^\.+|\.+$/g, "")
            : "";

    let data = text;
    if (typeof text === "string") {
        if (!text.trim()) return [];
        try {
            data = JSON.parse(text);
        } catch {
            return [];
        }
    }

    if (!data || typeof data !== "object" || Array.isArray(data)) return [];
    if (!Array.isArray(data.results)) return [];

    const results = [];
    const seen = new Set();

    for (const entry of data.results) {
        if (results.length >= limit) break;
        if (!entry || typeof entry !== "object" || Array.isArray(entry)) continue;

        const url = sanitizeUrl(entry.url);
        if (!url || seen.has(url)) continue;
        if (allowedOrigin || allowedDomain) {
            let parsedUrl;
            try {
                parsedUrl = new URL(url);
            } catch {
                continue;
            }
            if (allowedOrigin && parsedUrl.origin !== allowedOrigin) continue;
            if (allowedDomain) {
                const hostname = parsedUrl.hostname.toLowerCase().replace(/\.+$/, "");
                if (
                    hostname !== allowedDomain &&
                    !hostname.endsWith(`.\${allowedDomain}`)
                ) {
                    continue;
                }
            }
        }
        seen.add(url);

        const redirectLocation = sanitizeText(
            entry.redirectlocation ?? entry.redirectLocation ?? "",
            MAX_URL_LENGTH
        );
        const contentType = sanitizeText(
            entry["content-type"] ?? entry.contentType ?? "",
            256
        );

        results.push({
            url,
            status: toNonNegativeInt(entry.status, 0),
            length: toNonNegativeInt(entry.length, 0),
            redirectLocation,
            contentType,
            words: toNonNegativeInt(entry.words, 0),
            lines: toNonNegativeInt(entry.lines, 0),
            durationMs: normalizeDurationMs(entry),
            input: normalizeInput(entry.input),
            position: toNonNegativeInt(entry.position, 0),
        });
    }

    return results;
}
