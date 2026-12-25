/**
 * Чистый парсер вывода httpx (JSON Lines и старый текстовый формат).
 *
 * Никаких сетевых вызовов: на вход подаётся уже сохранённый файл httpx.
 * В структурированный результат попадают только перечисленные поля;
 * query/fragment и данные авторизации из URL удаляются.
 */

const MAX_URL_LENGTH = 2048;
const MAX_TITLE_LENGTH = 300;
const MAX_WEBSERVER_LENGTH = 120;
const MAX_CDN_LENGTH = 120;
const MAX_HOST_LENGTH = 255;
const MAX_IP_LENGTH = 64;
const MAX_TECH_LENGTH = 80;
const MAX_TECH_ITEMS = 50;
const MAX_LEGACY_LINE_LENGTH = 8192;
const DEFAULT_MAX_HOSTS = 500;

function truncateText(value, maxLength) {
    const text = String(value);
    return text.length > maxLength
        ? `${text.slice(0, maxLength - 1)}…`
        : text;
}

function toText(value, maxLength) {
    let text = "";
    if (typeof value === "string") {
        text = value.trim();
    } else if (typeof value === "number" && Number.isFinite(value)) {
        text = String(value);
    } else if (typeof value === "boolean") {
        text = value ? "true" : "";
    }
    if (!text) return "";
    return truncateText(text, maxLength);
}

function sanitizeUrl(value) {
    if (typeof value !== "string") return null;
    const raw = value.trim();
    if (!raw) return null;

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

    parsed.username = "";
    parsed.password = "";
    parsed.search = "";
    parsed.hash = "";

    const hostname = parsed.hostname
        .toLowerCase()
        .replace(/\.+$/, "");
    if (!hostname) return null;

    return {
        url: truncateText(parsed.toString(), MAX_URL_LENGTH),
        hostname,
    };
}

function normalizeDomain(domain) {
    if (typeof domain !== "string") return "";
    return domain.trim().toLowerCase().replace(/^\.+|\.+$/g, "");
}

function hostInDomain(hostname, domain) {
    if (!domain) return true;
    return hostname === domain || hostname.endsWith(`.${domain}`);
}

function parseStatus(value) {
    let status;
    if (typeof value === "number") {
        status = value;
    } else if (typeof value === "string" && /^\d{3}$/.test(value.trim())) {
        status = Number(value.trim());
    } else {
        return null;
    }
    return Number.isInteger(status) && status >= 100 && status <= 599
        ? status
        : null;
}

function normalizeTech(value) {
    let parts;
    if (Array.isArray(value)) {
        parts = value;
    } else if (typeof value === "string") {
        parts = value.split(",");
    } else {
        parts = [];
    }

    const result = [];
    const seen = new Set();
    for (const part of parts) {
        const text = toText(part, MAX_TECH_LENGTH);
        if (!text) continue;
        const key = text.toLowerCase();
        if (seen.has(key)) continue;
        seen.add(key);
        result.push(text);
        if (result.length >= MAX_TECH_ITEMS) break;
    }
    return result;
}

function parseJsonEntry(raw) {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;

    const sanitized = sanitizeUrl(raw.url);
    if (!sanitized) return null;

    const status = parseStatus(raw.status_code ?? raw.status);
    if (status === null) return null;

    const host =
        toText(raw.host, MAX_HOST_LENGTH) ||
        truncateText(sanitized.hostname, MAX_HOST_LENGTH);
    const cdn =
        toText(raw.cdn, MAX_CDN_LENGTH) ||
        toText(raw.cdn_name, MAX_CDN_LENGTH);

    return {
        hostname: sanitized.hostname,
        host: {
            url: sanitized.url,
            status,
            title: toText(raw.title, MAX_TITLE_LENGTH),
            tech: normalizeTech(raw.tech),
            webserver: toText(raw.webserver, MAX_WEBSERVER_LENGTH),
            cdn,
            host,
            ip: toText(raw.ip, MAX_IP_LENGTH),
        },
    };
}

function parseLegacyLine(line) {
    const input =
        line.length > MAX_LEGACY_LINE_LENGTH
            ? line.slice(0, MAX_LEGACY_LINE_LENGTH)
            : line;
    const urlMatch = input.match(/https?:\/\/[^\s]+/);
    if (!urlMatch) return null;

    const sanitized = sanitizeUrl(urlMatch[0]);
    if (!sanitized) return null;

    const rest = input.slice(urlMatch.index + urlMatch[0].length);
    const statusMatch = rest.match(/\[(\d{3})\]/);
    if (!statusMatch) return null;
    const status = parseStatus(statusMatch[1]);
    if (status === null) return null;

    const restWithoutStatus = rest.replace(/\[(\d{3})\]/, "");
    const techText = [...restWithoutStatus.matchAll(/\[([^\]]*)\]/g)]
        .map((match) => match[1])
        .join(",");

    return {
        hostname: sanitized.hostname,
        host: {
            url: sanitized.url,
            status,
            title: "",
            tech: normalizeTech(techText),
            webserver: "",
            cdn: "",
            host: truncateText(sanitized.hostname, MAX_HOST_LENGTH),
            ip: "",
        },
    };
}

/**
 * Разбирает вывод httpx в массив `{ url, status, title, tech, webserver,
 * cdn, host, ip }`. Поддерживает JSON Lines (с `status_code`) и fallback
 * старого формата `url [status] [tech]`.
 */
export function parseHttpxOutput(
    text,
    { domain = "", maxHosts = DEFAULT_MAX_HOSTS } = {}
) {
    if (typeof text !== "string" || text.trim() === "") return [];

    const limit = Number.isFinite(maxHosts)
        ? Math.max(0, Math.floor(maxHosts))
        : DEFAULT_MAX_HOSTS;
    if (limit === 0) return [];

    const scopeDomain = normalizeDomain(domain);
    const results = [];
    const seenUrls = new Set();

    for (const line of text.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed) continue;

        let parsed = null;
        if (trimmed.startsWith("{")) {
            try {
                parsed = parseJsonEntry(JSON.parse(trimmed));
            } catch {
                parsed = null;
            }
        } else {
            parsed = parseLegacyLine(trimmed);
        }
        if (!parsed) continue;
        if (!hostInDomain(parsed.hostname, scopeDomain)) continue;
        if (seenUrls.has(parsed.host.url)) continue;

        seenUrls.add(parsed.host.url);
        results.push(parsed.host);
        if (results.length >= limit) break;
    }

    return results;
}
