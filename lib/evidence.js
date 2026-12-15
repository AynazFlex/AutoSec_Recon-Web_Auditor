/**
 * R3.1: evidence artifacts и redaction.
 *
 * Через этот модуль проходят все доказательства, которые покидают сканер:
 * - заголовки: значения секретных заголовков заменяются на `[redacted]`;
 * - URL: userinfo и секретные query/hash-параметры маскируются;
 * - текст/тело: строки Authorization/Cookie, Bearer/Basic-токены, JWT,
 *   `key=value`-секреты, приватные ключи, e-mail и телефоны маскируются;
 * - артефакты: request/response, PoC и скриншоты нормализуются и
 *   ограничиваются по размеру.
 *
 * Модуль не зависит от модели находки, чтобы `lib/finding.js` мог вызывать
 * redaction без циклического импорта.
 */

import { createHash } from "node:crypto";

export const EVIDENCE_SCHEMA_VERSION = "1.0";

export const REDACTED = "[redacted]";
export const REDACTED_JWT = "[redacted-jwt]";
export const REDACTED_EMAIL = "[redacted-email]";
export const REDACTED_PHONE = "[redacted-phone]";
export const REDACTED_PRIVATE_KEY = "[redacted-private-key]";
export const REDACTED_TELEGRAM = "[redacted-telegram-token]";

export const MAX_EVIDENCE_ENTRIES = 50;
export const MAX_EVIDENCE_BODY_BYTES = 4096;
export const MAX_SCREENSHOTS = 3;
export const MAX_SCREENSHOT_BYTES = 256 * 1024;

const SENSITIVE_HEADERS = new Set([
    "authorization",
    "proxy-authorization",
    "authentication-info",
    "proxy-authenticate",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "apikey",
    "x-auth-token",
    "x-access-token",
    "x-refresh-token",
    "x-session-id",
    "x-csrf-token",
    "x-xsrf-token",
]);

const SENSITIVE_HEADER_PATTERN =
    /^x-.*(?:token|secret|password|api-key|apikey|session|auth).*$/i;

// Имена query-параметров и ключей, значения которых не должны попадать в отчёт.
const SECRET_NAME_SOURCE =
    "pass(?:word|wd)?|pwd|secret|private[_-]?key|client[_-]?secret|token|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|api[_-]?key|apikey|auth(?:orization)?|session(?:id)?|sess|sid|jwt|csrf(?:[_-]?token)?|xsrf(?:[_-]?token)?|otp|code|sig(?:nature)?";

const SECRET_NAME_RE = new RegExp(
    `(?:^|[._-])(?:${SECRET_NAME_SOURCE})(?:$|[._-])`,
    "i"
);

// В свободном тексте не маскируем `sid:`/`session:` — это может быть
// диагностика cookie-флагов, а не значение секрета.
const TEXT_SECRET_NAME_SOURCE =
    "pass(?:word|wd)?|pwd|secret|private[_-]?key|client[_-]?secret|token|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|api[_-]?key|apikey|auth(?:orization)?|jwt|csrf(?:[_-]?token)?|xsrf(?:[_-]?token)?|otp|sig(?:nature)?";

const STRONG_TEXT_SECRET_SOURCE =
    "pass(?:word|wd)?|pwd|secret|private[_-]?key|client[_-]?secret|api[_-]?key|apikey|authorization";

const JWT_PATTERN =
    /eyJ[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{2,}(?:\.[A-Za-z0-9_-]*)?/g;
// `(?!["'=])` не даёт путать JS-присваивание `token = "..."` со схемой
// авторизации и оставлять значение незамаскированным.
const BEARER_PATTERN = /\b(Bearer|Basic|Token)\s+(?!["'=])\S+/gi;
const AWS_KEY_PATTERN = /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g;
const TELEGRAM_TOKEN_PATTERN = /\b\d{8,10}:[A-Za-z0-9_-]{35}\b/g;
const PRIVATE_KEY_PATTERN =
    /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g;
const EMAIL_PATTERN =
    /[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}/g;
const INTL_PHONE_PATTERN =
    /\+\d{1,3}(?:[\s().-]+\d{2,4}){2,4}\b/g;
const US_PHONE_PATTERN =
    /\b(?:\(\d{3}\)\s*|\d{3}[-.])\d{3}[-.]\d{4}\b/g;
const INLINE_SECRET_HEADER_PATTERN =
    /\b(authorization|proxy-authorization|cookie|set-cookie)\s*:\s*[^\r\n'"]+/gi;

const HEADER_LINE_PATTERN = /^([A-Za-z0-9][A-Za-z0-9-]*)\s*:\s*(.*)$/;
const BASE64_PATTERN = /^[A-Za-z0-9+/=\s]+$/;
const DATA_URI_PATTERN = /^data:([a-z0-9.+-]+\/[a-z0-9.+-]+);base64,([\s\S]*)$/i;
const SAFE_SCREENSHOT_TYPES = new Set([
    "image/png",
    "image/jpeg",
    "image/webp",
    "image/gif",
]);

/** Похоже ли имя заголовка на секрет (без учёта регистра). */
export function isSensitiveHeader(name) {
    const value = String(name ?? "").trim().toLowerCase();
    if (!value) return false;
    return (
        SENSITIVE_HEADERS.has(value) ||
        SENSITIVE_HEADER_PATTERN.test(value)
    );
}

/** Похоже ли имя query-параметра/поля на секрет. */
export function isSensitiveName(name) {
    const value = String(name ?? "").trim().toLowerCase();
    if (!value) return false;
    return SECRET_NAME_RE.test(value);
}

function redactHeaderLines(text) {
    return text
        .split(/\r?\n/)
        .map((line) => {
            const match = line.match(HEADER_LINE_PATTERN);
            if (!match || !isSensitiveHeader(match[1])) return line;
            return `${match[1]}: ${REDACTED}`;
        })
        .join("\n");
}

function redactEqualsPairs(line) {
    const pattern = new RegExp(
        `(^|[\\s?&;"'])(${TEXT_SECRET_NAME_SOURCE})(\\s*=\\s*)(["']?)([^\\s&;"'<>,]+)\\4`,
        "gi"
    );

    return line.replace(
        pattern,
        (match, prefix, key, separator, quote) =>
            `${prefix}${key}${separator}${quote}${REDACTED}${quote}`
    );
}

// Маскирует `key: "value"` / `"key": "value"` / `key": "value"` — как в
// JSON, так и в JS-сниппетах, где фрагмент мог потерять открывающую кавычку.
function redactQuotedPairs(line) {
    const pattern = new RegExp(
        `(^|[^A-Za-z0-9_-])(["']?)(${TEXT_SECRET_NAME_SOURCE})(["']?)(\\s*:\\s*)(["'])([\\s\\S]*?)\\6`,
        "gi"
    );

    return line.replace(
        pattern,
        (
            match,
            prefix,
            openQuote,
            key,
            closeQuote,
            separator,
            valueQuote
        ) =>
            `${prefix}${openQuote}${key}${closeQuote}${separator}${valueQuote}${REDACTED}${valueQuote}`
    );
}

function redactStrongColonPairs(line) {
    const pattern = new RegExp(
        `(^|[^A-Za-z0-9_-])(${STRONG_TEXT_SECRET_SOURCE})(\\s*:\\s*)([^\\s,;'"]+)`,
        "gi"
    );

    return line.replace(
        pattern,
        (match, prefix, key, separator) =>
            `${prefix}${key}${separator}${REDACTED}`
    );
}

function redactPii(text) {
    return text
        .replace(EMAIL_PATTERN, REDACTED_EMAIL)
        .replace(INTL_PHONE_PATTERN, REDACTED_PHONE)
        .replace(US_PHONE_PATTERN, REDACTED_PHONE);
}

function redactLine(line, options = {}) {
    const { pii = true } = options;
    let result = line;

    result = result.replace(
        INLINE_SECRET_HEADER_PATTERN,
        (match, name) => `${name}: ${REDACTED}`
    );
    result = result.replace(
        BEARER_PATTERN,
        (match, scheme) => `${scheme} ${REDACTED}`
    );
    result = result.replace(JWT_PATTERN, REDACTED_JWT);
    result = result.replace(AWS_KEY_PATTERN, REDACTED);
    result = result.replace(TELEGRAM_TOKEN_PATTERN, REDACTED_TELEGRAM);
    result = redactEqualsPairs(result);
    result = redactQuotedPairs(result);
    result = redactStrongColonPairs(result);
    if (pii) result = redactPii(result);
    return result;
}

/**
 * Маскирует секреты в произвольном тексте: заголовки, токены, JWT,
 * Telegram-токены, `key=value`, `key: "value"`, приватные ключи, e-mail и
 * телефоны. Идемпотентна.
 */
export function redactText(value, options = {}) {
    if (value === undefined || value === null) return "";
    let text = String(value);
    if (!text) return "";

    text = text.replace(PRIVATE_KEY_PATTERN, REDACTED_PRIVATE_KEY);
    text = redactHeaderLines(text);

    return text
        .split(/\r?\n/)
        .map((line) => redactLine(line, options))
        .join("\n");
}

/**
 * Маскирует userinfo и секретные query/hash-параметры в URL.
 * Невалидный URL обрабатывается как обычный текст.
 */
export function redactUrl(value, options = {}) {
    const raw = String(value ?? "");
    if (!raw) return "";

    let url;
    try {
        url = new URL(raw);
    } catch {
        return redactText(raw, options);
    }

    if (url.username) url.username = REDACTED;
    if (url.password) url.password = REDACTED;

    for (const name of [...url.searchParams.keys()]) {
        if (isSensitiveName(name)) {
            url.searchParams.set(name, REDACTED);
        }
    }

    if (url.hash) {
        const hash = url.hash.slice(1);
        const redacted = redactText(hash, options);
        if (redacted !== hash) url.hash = redacted;
    }

    return url
        .toString()
        .replace(/%5Bredacted%5D/gi, REDACTED)
        .replace(/%5Bredacted-jwt%5D/gi, REDACTED_JWT)
        .replace(/%5Bredacted-email%5D/gi, REDACTED_EMAIL)
        .replace(/%5Bredacted-phone%5D/gi, REDACTED_PHONE);
}

/**
 * Приводит заголовки к плоскому виду и маскирует секретные значения.
 * Не мутирует исходный объект; массивы склеиваются через запятую.
 */
export function sanitizeHeaders(headers, options = {}) {
    if (!headers || typeof headers !== "object") return {};

    const plain =
        typeof headers.toJSON === "function" ? headers.toJSON() : headers;
    const result = {};

    for (const [rawName, rawValue] of Object.entries(plain || {})) {
        const name = String(rawName).toLowerCase();
        if (isSensitiveHeader(name)) {
            result[name] = REDACTED;
            continue;
        }
        if (rawValue === undefined || rawValue === null) continue;
        result[name] = Array.isArray(rawValue)
            ? rawValue
                  .map((item) => redactText(String(item), options))
                  .join(", ")
            : redactText(String(rawValue), options);
    }

    return result;
}

/** Копия находки с замаскированными evidence/request/response/poc. */
export function redactFinding(finding, options = {}) {
    if (!finding || typeof finding !== "object") return finding;

    const result = { ...finding };
    for (const field of ["evidence", "request", "response", "poc"]) {
        if (typeof result[field] === "string") {
            result[field] = redactText(result[field], options);
        }
    }
    if (result.screenshots !== undefined) {
        result.screenshots = normalizeScreenshots(
            result.screenshots,
            options
        );
    }
    return result;
}

/** Обрезает текст до лимита и добавляет маркер. */
export function truncateText(value, maxBytes = MAX_EVIDENCE_BODY_BYTES) {
    const text = typeof value === "string" ? value : "";
    const limit = Math.max(0, Number(maxBytes) || 0);
    if (limit === 0 || text.length <= limit) return text;
    return `${text.slice(0, limit)}…[truncated]`;
}

function bodyText(data) {
    if (data === undefined || data === null) return "";
    if (typeof data === "string") return data;
    if (Buffer.isBuffer(data)) return data.toString("utf-8");
    try {
        return JSON.stringify(data);
    } catch {
        return String(data);
    }
}

/**
 * Нормализует одну web-скриншот-запись. Принимает base64 или data-URI,
 * разрешает только растровые image-типы и ограничивает размер.
 * SVG и неизвестные типы отбрасываются.
 */
export function normalizeScreenshot(value, options = {}) {
    if (!value || typeof value !== "object") return null;

    const maxBytes = Math.max(
        1,
        Number(options.maxScreenshotBytes) || MAX_SCREENSHOT_BYTES
    );
    const name =
        String(value.name || "screenshot").trim().slice(0, 120) ||
        "screenshot";

    let mediaType = String(
        value.mediaType || value.type || "image/png"
    ).toLowerCase();
    let data = typeof value.data === "string" ? value.data : "";

    const dataUri = data.match(DATA_URI_PATTERN);
    if (dataUri) {
        mediaType = dataUri[1].toLowerCase();
        data = dataUri[2];
    }

    if (!SAFE_SCREENSHOT_TYPES.has(mediaType)) return null;

    data = data.replace(/\s+/g, "");
    if (!data || !BASE64_PATTERN.test(data)) return null;

    const bytes = Buffer.from(data, "base64");
    if (bytes.length === 0 || bytes.length > maxBytes) return null;

    return {
        name,
        mediaType,
        bytes: bytes.length,
        sha256: createHash("sha256").update(bytes).digest("hex"),
        data,
    };
}

/** Нормализует массив скриншотов и ограничивает их количество. */
export function normalizeScreenshots(values, options = {}) {
    if (!Array.isArray(values)) return [];

    const limit = Math.max(
        1,
        Number(options.maxScreenshots) || MAX_SCREENSHOTS
    );
    const result = [];

    for (const value of values) {
        if (result.length >= limit) break;
        const screenshot = normalizeScreenshot(value, options);
        if (screenshot) result.push(screenshot);
    }

    return result;
}

/** Нормализует PoC: строка или объект с полем text/command. */
export function normalizePoc(value, options = {}) {
    let text = "";

    if (typeof value === "string") {
        text = value.trim();
    } else if (value && typeof value === "object") {
        text =
            typeof value.text === "string"
                ? value.text.trim()
                : typeof value.command === "string"
                  ? value.command.trim()
                  : "";
    }

    if (!text) return "";
    const maxBytes = Math.max(
        1,
        Number(options.maxPocBytes) || MAX_EVIDENCE_BODY_BYTES
    );
    return truncateText(redactText(text, options), maxBytes);
}

/**
 * Нормализует одну запись evidence: секреты в URL/заголовках/телах
 * маскируются, тело обрезается, скриншоты и PoC проверяются.
 */
export function normalizeEvidenceEntry(entry = {}, options = {}) {
    const maxBodyBytes = Math.max(
        1,
        Number(options.maxBodyBytes) || MAX_EVIDENCE_BODY_BYTES
    );

    const record = {
        method: String(entry.method || "GET").toUpperCase(),
        url: redactUrl(entry.url || "", options),
        status: Number(entry.status) || 0,
        durationMs: Math.max(0, Number(entry.durationMs) || 0),
        requestHeaders: sanitizeHeaders(entry.requestHeaders, options),
        responseHeaders: sanitizeHeaders(entry.responseHeaders, options),
        body: truncateText(
            redactText(bodyText(entry.body ?? entry.responseBody), options),
            maxBodyBytes
        ),
    };

    if (entry.requestBody !== undefined && entry.requestBody !== null) {
        record.requestBody = truncateText(
            redactText(bodyText(entry.requestBody), options),
            maxBodyBytes
        );
    }

    if (entry.poc !== undefined && entry.poc !== null && entry.poc !== "") {
        record.poc = normalizePoc(entry.poc, options);
    }

    if (entry.screenshots !== undefined) {
        const screenshots = normalizeScreenshots(entry.screenshots, options);
        if (screenshots.length > 0) record.screenshots = screenshots;
    }

    return record;
}

/**
 * Коллектор evidence: ограниченное число записей, размер тела,
 * число и размер скриншотов. Секреты маскируются при добавлении.
 */
export function createEvidenceCollector(options = {}) {
    const maxEntries = Math.max(
        1,
        Number(options.maxEntries) || MAX_EVIDENCE_ENTRIES
    );
    const entries = [];

    return {
        get entries() {
            return entries;
        },
        get size() {
            return entries.length;
        },
        add(entry = {}) {
            if (entries.length >= maxEntries) return null;
            const record = normalizeEvidenceEntry(entry, options);
            entries.push(record);
            return record;
        },
        clear() {
            entries.length = 0;
        },
    };
}
