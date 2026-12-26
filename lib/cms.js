const FALLBACK_CMS = "Custom / Static HTML";
const CONFIDENCE_ORDER = { high: 3, medium: 2, low: 1 };

const CMS_RULES = [
    {
        name: "Next.js (React)",
        checks: [
            { source: "html", confidence: "high", html: /\/_next\//i },
            { source: "html", confidence: "high", html: /__next_data__/i },
            { source: "html", confidence: "medium", html: /turbopack/i },
        ],
    },
    {
        name: "WordPress",
        checks: [
            { source: "html", confidence: "high", html: /wp-(?:content|includes)\b/i },
            { source: "meta", confidence: "high", generator: /wordpress/i },
            {
                source: "header",
                confidence: "high",
                header: "x-powered-by",
                value: /wordpress/i,
            },
            {
                source: "header",
                confidence: "medium",
                header: "x-generator",
                value: /wordpress/i,
            },
            {
                source: "cookie",
                confidence: "high",
                cookie: /(?:^|[;\s])wordpress_/i,
            },
        ],
    },
    {
        name: "1C-Bitrix",
        checks: [
            { source: "html", confidence: "high", html: /\/bitrix\//i },
            {
                source: "meta",
                confidence: "high",
                generator: /(?:1c-)?bitrix/i,
            },
            {
                source: "header",
                confidence: "medium",
                header: "x-powered-by",
                value: /bitrix/i,
            },
        ],
    },
    {
        name: "Drupal",
        checks: [
            {
                source: "header",
                confidence: "high",
                header: "x-drupal-cache",
                exists: true,
            },
            {
                source: "html",
                confidence: "medium",
                html: /sites\/default\/files/i,
            },
            { source: "meta", confidence: "high", generator: /drupal/i },
            {
                source: "header",
                confidence: "medium",
                header: "x-generator",
                value: /drupal/i,
            },
        ],
    },
    {
        name: "Joomla",
        checks: [
            { source: "html", confidence: "high", html: /\/media\/jui\//i },
            { source: "meta", confidence: "high", generator: /joomla/i },
        ],
    },
    {
        name: "Shopify",
        checks: [
            { source: "html", confidence: "high", html: /cdn\.shopify\.com/i },
            {
                source: "header",
                confidence: "high",
                header: "x-shopify-stage",
                exists: true,
            },
            {
                source: "cookie",
                confidence: "medium",
                cookie: /(?:^|[;\s])_shopify_/i,
            },
        ],
    },
    {
        name: "Nuxt",
        checks: [
            { source: "html", confidence: "high", html: /\/_nuxt\//i },
            { source: "html", confidence: "high", html: /__nuxt__/i },
        ],
    },
    {
        name: "Tilda",
        checks: [
            {
                source: "html",
                confidence: "high",
                html: /tildacdn\.com|data-tilda-|tilda\.ws|tilda\.cc|tilda-(?:form|open|module)|\bt-records\b/i,
            },
            { source: "meta", confidence: "high", generator: /tilda/i },
        ],
    },
];

function toText(value) {
    if (typeof value === "string") return value;
    if (typeof value === "number" || typeof value === "boolean") {
        return String(value);
    }
    if (Array.isArray(value)) {
        return value.map((item) => toText(item)).filter(Boolean).join(", ");
    }
    return "";
}

function codePointToString(code) {
    return Number.isFinite(code) && code >= 0 && code <= 0x10ffff
        ? String.fromCodePoint(code)
        : "\uFFFD";
}

function decodeEntities(value) {
    return String(value ?? "")
        .replace(/&#x([0-9a-f]+);/gi, (_, hex) =>
            codePointToString(Number.parseInt(hex, 16))
        )
        .replace(/&#(\d+);/g, (_, code) =>
            codePointToString(Number.parseInt(code, 10))
        )
        .replace(/&quot;/gi, '"')
        .replace(/&apos;/gi, "'")
        .replace(/&lt;/gi, "<")
        .replace(/&gt;/gi, ">")
        .replace(/&amp;/gi, "&");
}

function parseAttributes(source) {
    const attrs = {};
    const pattern =
        /([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/g;
    for (const match of String(source ?? "").matchAll(pattern)) {
        const name = match[1].toLowerCase();
        if (!Object.prototype.hasOwnProperty.call(attrs, name)) {
            attrs[name] = decodeEntities(match[2] ?? match[3] ?? match[4] ?? "");
        }
    }
    return attrs;
}

function normalizeHeaders(headers) {
    const map = new Map();
    if (!headers || typeof headers !== "object" || Array.isArray(headers)) {
        return map;
    }
    let source = headers;
    if (typeof headers.toJSON === "function") {
        try {
            source = headers.toJSON();
        } catch {
            source = headers;
        }
    }
    if (!source || typeof source !== "object") return map;
    for (const [key, value] of Object.entries(source)) {
        if (typeof key !== "string") continue;
        const name = key.toLowerCase();
        const text = toText(value);
        map.set(name, map.has(name) ? `${map.get(name)}, ${text}` : text);
    }
    return map;
}

function collectGenerators(html) {
    const generators = [];
    for (const match of String(html ?? "").matchAll(/<meta\b([^>]*)>/gi)) {
        const attrs = parseAttributes(match[1]);
        if (
            String(attrs.name ?? "").trim().toLowerCase() === "generator" &&
            attrs.content
        ) {
            generators.push(attrs.content);
        }
    }
    return generators.join(" ").toLowerCase();
}

function matchesCheck(check, context) {
    if (check.html) return check.html.test(context.html);
    if (check.generator) return check.generator.test(context.generators);
    if (check.cookie) return check.cookie.test(context.cookies);
    if (check.header) {
        if (check.exists) return context.headers.has(check.header);
        const value = context.headers.get(check.header) ?? "";
        if (!value) return false;
        return check.value ? check.value.test(value) : true;
    }
    return false;
}

/**
 * Эвристическое определение CMS по HTML, заголовкам, cookie и meta generator.
 * Не делает сетевых запросов; при отсутствии явных маркеров возвращает
 * `Custom / Static HTML` и пустой список.
 */
export function detectCms(input = {}) {
    const raw = input && typeof input === "object" ? input : {};
    const html = toText(raw.html);
    const headers = normalizeHeaders(raw.headers);
    const cookies = [
        toText(raw.cookies),
        headers.get("set-cookie") ?? "",
        headers.get("cookie") ?? "",
    ]
        .filter(Boolean)
        .join("; ")
        .toLowerCase();

    const context = {
        html,
        headers,
        cookies,
        generators: collectGenerators(html),
    };

    const detected = [];
    for (const definition of CMS_RULES) {
        const matches = definition.checks.filter((check) =>
            matchesCheck(check, context)
        );
        if (matches.length === 0) continue;

        const best = matches.reduce((current, candidate) =>
            (CONFIDENCE_ORDER[candidate.confidence] ?? 0) >
            (CONFIDENCE_ORDER[current.confidence] ?? 0)
                ? candidate
                : current
        );
        detected.push({
            name: definition.name,
            confidence: best.confidence,
            source: best.source,
        });
    }

    return {
        primary: detected[0]?.name || FALLBACK_CMS,
        detected,
    };
}
