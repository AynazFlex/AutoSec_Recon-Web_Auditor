/**
 * Чистые функции JS-OSINT: поиск известных форматов секретов и разбор
 * директивы `sourceMappingURL`.
 *
 * Сырые значения секретов никогда не возвращаются: в `matches` попадают
 * только маскированные маркеры, а исходный секрет не сохраняется.
 */

import { shannonEntropy } from "./tools.js";
import {
    REDACTED,
    REDACTED_TELEGRAM,
    REDACTED_PRIVATE_KEY,
    redactText,
} from "./evidence.js";

const MAX_MATCHES_PER_KIND = 50;
const SOURCE_MAP_MAX_SOURCES = 100;
const SOURCE_MAP_MAX_BYTES = 2 * 1024 * 1024;
const SOURCE_NAME_MAX_LENGTH = 300;
const POTENTIAL_KEY_MIN_ENTROPY = 3.2;
const POTENTIAL_KEY_PATTERN =
    /(secret|api[_-]?key|token|auth[_-]?key)["']?\s*[:=]\s*["']([A-Za-z0-9_\-.]{16,})["']/gi;

const SECRET_PATTERNS = [
    {
        kind: "aws",
        type: "AWS Access Key",
        severity: "high",
        marker: "[redacted-aws]",
        pattern: /(?<![A-Za-z0-9])(AKIA[0-9A-Z]{16})(?![A-Za-z0-9])/g,
    },
    {
        kind: "github",
        type: "GitHub Token",
        severity: "high",
        marker: "[redacted-github]",
        pattern: /(?<![A-Za-z0-9_])(gh[pousr]_[A-Za-z0-9]{20,})/g,
    },
    {
        kind: "slack",
        type: "Slack Token",
        severity: "high",
        marker: "[redacted-slack]",
        pattern: /(?<![A-Za-z0-9-])(xox[baprs]-[A-Za-z0-9-]{10,})/g,
    },
    {
        kind: "google",
        type: "Google API Key",
        severity: "high",
        marker: "[redacted-google]",
        pattern: /(?<![A-Za-z0-9_-])(AIza[0-9A-Za-z_-]{35})(?![A-Za-z0-9_-])/g,
    },
    {
        kind: "private-key",
        type: "Private Key",
        severity: "critical",
        marker: REDACTED_PRIVATE_KEY,
        pattern: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g,
    },
];

const TELEGRAM_PATTERN =
    /(?<!\d)\d{8,10}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])/g;

function overlaps(ranges, start, end) {
    return ranges.some((range) => start < range.end && end > range.start);
}

/**
 * Ищет известные форматы секретов в JS-коде.
 * Возвращает массив групп `{ type, kind, severity, matches: [masked...] }`.
 */
export function scanJsSecrets(content) {
    if (typeof content !== "string" || !content) return [];

    const found = new Map();
    const addMatches = (kind, matches) => {
        if (matches.length === 0) return;
        let group = found.get(kind);
        if (!group) {
            const descriptor = SECRET_PATTERNS.find((item) => item.kind === kind);
            group = {
                type:
                    descriptor?.type ||
                    (kind === "telegram"
                        ? "Telegram Bot"
                        : "Potential Key"),
                kind,
                severity:
                    descriptor?.severity ||
                    (kind === "telegram" ? "high" : "high"),
                matches: [],
            };
            found.set(kind, group);
        }
        for (const match of matches) {
            if (group.matches.length >= MAX_MATCHES_PER_KIND) break;
            group.matches.push(match);
        }
    };

    const knownRanges = [];
    for (const descriptor of SECRET_PATTERNS) {
        const matches = [];
        descriptor.pattern.lastIndex = 0;
        for (const match of content.matchAll(descriptor.pattern)) {
            if (match[0].length === 0) continue;
            knownRanges.push({
                start: match.index,
                end: match.index + match[0].length,
            });
            matches.push(descriptor.marker);
            if (matches.length >= MAX_MATCHES_PER_KIND) break;
        }
        addMatches(descriptor.kind, matches);
    }

    const telegramMatches = [];
    TELEGRAM_PATTERN.lastIndex = 0;
    for (const match of content.matchAll(TELEGRAM_PATTERN)) {
        if (overlaps(knownRanges, match.index, match.index + match[0].length)) {
            continue;
        }
        knownRanges.push({
            start: match.index,
            end: match.index + match[0].length,
        });
        telegramMatches.push(REDACTED_TELEGRAM);
        if (telegramMatches.length >= MAX_MATCHES_PER_KIND) break;
    }
    addMatches("telegram", telegramMatches);

    const potentialMatches = [];
    POTENTIAL_KEY_PATTERN.lastIndex = 0;
    for (const match of content.matchAll(POTENTIAL_KEY_PATTERN)) {
        const value = match[2];
        if (!value || shannonEntropy(value) < POTENTIAL_KEY_MIN_ENTROPY) {
            continue;
        }
        if (overlaps(knownRanges, match.index, match.index + match[0].length)) {
            continue;
        }
        const keyName = match[1];
        potentialMatches.push(`${keyName}: ${REDACTED}`);
        if (potentialMatches.length >= MAX_MATCHES_PER_KIND) break;
    }
    addMatches("potential-key", potentialMatches);

    const order = [
        "aws",
        "github",
        "slack",
        "google",
        "private-key",
        "telegram",
        "potential-key",
    ];
    return order
        .map((kind) => found.get(kind))
        .filter((group) => group && group.matches.length > 0);
}

function cleanSourceMapDirective(value) {
    let raw = String(value ?? "").trim();
    if (!raw) return "";
    if (
        (raw.startsWith('"') && raw.endsWith('"')) ||
        (raw.startsWith("'") && raw.endsWith("'"))
    ) {
        raw = raw.slice(1, -1).trim();
    }
    if (!raw || /[\s]/.test(raw)) return "";
    if (/^data:/i.test(raw)) return "";
    return raw;
}

function readSourceMapLimit(value, fallback) {
    if (value === undefined || value === null) return fallback;
    const number = Number(value);
    if (!Number.isFinite(number) || number < 0) return fallback;
    return Math.floor(number);
}

function sanitizeSourceName(value) {
    const redacted = redactText(
        String(value).replace(/[\u0000-\u001f\u007f]/g, "")
    ).trim();
    if (!redacted) return "";
    return redacted.length > SOURCE_NAME_MAX_LENGTH
        ? `${redacted.slice(0, SOURCE_NAME_MAX_LENGTH - 1)}…`
        : redacted;
}

/**
 * Безопасно разбирает source map v3 и возвращает исходники из
 * `sourcesContent` для отдельного сканирования. Битый/неподходящий JSON,
 * нестроковые и пустые значения игнорируются; число исходников и общий
 * объём содержимого ограничиваются. Никогда не бросает исключение.
 */
export function parseSourceMap(text, options = {}) {
    const empty = { sources: [], totalBytes: 0, truncated: false };
    if (typeof text !== "string" || text.trim() === "") return empty;

    let parsed;
    try {
        parsed = JSON.parse(text);
    } catch {
        return empty;
    }

    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return empty;
    }
    if (parsed.version !== 3) return empty;
    if (
        !Array.isArray(parsed.sources) ||
        !Array.isArray(parsed.sourcesContent)
    ) {
        return empty;
    }

    const opts =
        options && typeof options === "object" && !Array.isArray(options)
            ? options
            : {};
    const maxSources = readSourceMapLimit(
        opts.maxSources,
        SOURCE_MAP_MAX_SOURCES
    );
    const maxBytes = readSourceMapLimit(opts.maxBytes, SOURCE_MAP_MAX_BYTES);
    const count = Math.min(
        parsed.sources.length,
        parsed.sourcesContent.length
    );
    const sources = [];
    let totalBytes = 0;
    let truncated = false;

    for (let index = 0; index < count; index += 1) {
        const rawSource = parsed.sources[index];
        const rawContent = parsed.sourcesContent[index];
        if (typeof rawSource !== "string" || typeof rawContent !== "string") {
            continue;
        }
        const source = sanitizeSourceName(rawSource);
        if (!source || rawContent.trim() === "") continue;

        if (sources.length >= maxSources) {
            truncated = true;
            break;
        }
        const bytes = Buffer.byteLength(rawContent, "utf8");
        if (totalBytes + bytes > maxBytes) {
            truncated = true;
            break;
        }

        sources.push({ source, content: rawContent });
        totalBytes += bytes;
    }

    return { sources, totalBytes, truncated };
}

/**
 * Находит последнюю директиву `sourceMappingURL` и возвращает абсолютный
 * URL только в пределах origin скрипта. `data:`, внешние URL и невалидные
 * значения отбрасываются.
 */
export function extractSourceMapUrl(content, scriptUrl) {
    if (typeof content !== "string" || typeof scriptUrl !== "string") {
        return null;
    }
    if (!content || !scriptUrl) return null;

    let base;
    try {
        base = new URL(scriptUrl);
    } catch {
        return null;
    }
    if (base.protocol !== "http:" && base.protocol !== "https:") {
        return null;
    }

    const candidates = [];
    const linePattern = /\/\/[#@]\s*sourceMappingURL\s*=\s*([^\r\n]*)/gi;
    for (const match of content.matchAll(linePattern)) {
        candidates.push({ index: match.index, value: match[1] });
    }
    const blockPattern = /\/\*[#@]\s*sourceMappingURL\s*=\s*([\s\S]*?)\*\//gi;
    for (const match of content.matchAll(blockPattern)) {
        candidates.push({ index: match.index, value: match[1] });
    }
    candidates.sort((left, right) => left.index - right.index);

    for (let index = candidates.length - 1; index >= 0; index -= 1) {
        const raw = cleanSourceMapDirective(candidates[index].value);
        if (!raw) continue;
        let resolved;
        try {
            resolved = new URL(raw, base);
        } catch {
            continue;
        }
        if (resolved.protocol !== "http:" && resolved.protocol !== "https:") {
            continue;
        }
        if (resolved.origin !== base.origin) continue;
        return resolved.toString();
    }

    return null;
}
