/**
 * Краулер D1.2: same-origin обход ссылок, форм и JavaScript.
 *
 * Модуль намеренно не отправляет формы и не выходит за origin: он только
 * собирает инвентарь страниц, ссылок, форм, query-параметров и JS-endpoint'ов.
 * Сетевой слой передаётся снаружи (`fetchPage`), а inline-скрипты — через
 * callback, чтобы их содержимое не попадало в сохраняемый инвентарь.
 */

export const DEFAULT_CRAWL = {
    enabled: true,
    maxDepth: 2,
    maxPages: 50,
    maxForms: 100,
    maxLinks: 1000,
    maxScripts: 200,
    maxSitemapUrls: 200,
    respectRobots: true,
};

const HTML_CONTENT_TYPE = /text\/html|application\/xhtml\+xml/i;
const SKIP_HREF = /^\s*(?:#|javascript:|mailto:|tel:|data:|vbscript:|blob:)/i;
const CSRF_NAME = /csrf|xsrf|authenticity[_-]?token|__requestverificationtoken|_token/i;
const STATIC_ASSET_EXT =
    /\.(?:m?js|css|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|otf|eot|map|mp4|webm|mp3|pdf|zip|gz|txt)$/i;

const JS_ENDPOINT_PATTERNS = [
    {
        re: /\bfetch\s*\(\s*[`'"]([^`'"]+)[`'"]/g,
        kind: "fetch",
        url: 1,
    },
    {
        re: /\baxios\s*\.\s*(get|post|put|patch|delete|head|options)\s*\(\s*[`'"]([^`'"]+)[`'"]/gi,
        kind: "axios",
        method: 1,
        url: 2,
    },
    {
        re: /\baxios\s*\(\s*\{[\s\S]{0,200}?\burl\s*:\s*[`'"]([^`'"]+)[`'"]/g,
        kind: "axios",
        url: 1,
    },
    {
        re: /\$\.\s*(get|post|ajax)\s*\(\s*[`'"]([^`'"]+)[`'"]/gi,
        kind: "jquery",
        method: 1,
        url: 2,
    },
    {
        re: /\$\.ajax\s*\(\s*\{[\s\S]{0,300}?\burl\s*:\s*[`'"]([^`'"]+)[`'"]/g,
        kind: "jquery",
        url: 1,
    },
    {
        re: /\.open\s*\(\s*["'](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["']\s*,\s*["']([^"']+)["']/gi,
        kind: "xhr",
        method: 1,
        url: 2,
    },
    {
        re: /\b(?:url|endpoint|path|baseURL|baseUrl|apiUrl)\s*:\s*[`'"]([^`'"]+)[`'"]/g,
        kind: "property",
        url: 1,
    },
    {
        re: /["'`](\/(?:api|v\d+|graphql|rest|internal)\/[A-Za-z0-9_\-./:${}?=&%*]*)/g,
        kind: "api-path",
        url: 1,
    },
];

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

function escapeRegExp(value) {
    return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Убирает fragment и (при заданном origin) отбрасывает чужие origin.
 * Возвращает нормализованный URL или null.
 */
export function normalizeCrawlUrl(url, origin) {
    try {
        const parsed = new URL(String(url));
        if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
            return null;
        }
        if (origin && parsed.origin !== origin) return null;
        parsed.hash = "";
        return parsed.toString();
    } catch {
        return null;
    }
}

/** Имена query-параметров URL без значений и дублей. */
export function extractQueryParameters(url) {
    try {
        const parsed = new URL(String(url));
        return [...new Set(parsed.searchParams.keys())];
    } catch {
        return [];
    }
}

function normalizeJsEndpoint(raw, pageUrl, origin) {
    const value = String(raw ?? "").trim();
    if (!value || value.length > 300) return null;
    if (/\s/.test(value)) return null;
    if (/^(?:#|javascript:|data:|mailto:|tel:|blob:)/i.test(value)) return null;

    let path;
    if (value.startsWith("//")) {
        try {
            const parsed = new URL(value, pageUrl);
            if (parsed.origin !== origin) return null;
            path = `${parsed.pathname}${parsed.search}`;
        } catch {
            return null;
        }
    } else if (value.startsWith("/")) {
        path = value.split("#")[0];
    } else if (value.startsWith("./") || value.startsWith("../")) {
        try {
            const parsed = new URL(value, pageUrl);
            if (parsed.origin !== origin) return null;
            path = `${parsed.pathname}${parsed.search}`;
        } catch {
            return null;
        }
    } else if (/^https?:\/\//i.test(value)) {
        try {
            const parsed = new URL(value);
            if (parsed.origin !== origin) return null;
            path = `${parsed.pathname}${parsed.search}`;
        } catch {
            return null;
        }
    } else {
        // Голые относительные пути слишком шумные и зависят от контекста.
        return null;
    }

    if (!path.startsWith("/")) path = `/${path}`;
    if (STATIC_ASSET_EXT.test(path.split("?")[0])) return null;
    return path;
}

/**
 * Endpoint'ы из JS: fetch/axios/jQuery/XHR, url-свойства и API-пути.
 * Возвращает только same-origin пути, шаблоны (`:id`, `${id}`) сохраняются.
 */
export function extractJsEndpoints(content, pageUrl) {
    const endpoints = [];
    const byUrl = new Map();
    const source = String(content ?? "");

    let origin;
    try {
        origin = new URL(String(pageUrl)).origin;
    } catch {
        return endpoints;
    }

    const add = (raw, kind, method = null) => {
        const url = normalizeJsEndpoint(raw, pageUrl, origin);
        if (!url) return;

        const normalizedMethod = method ? String(method).toUpperCase() : null;
        const existing = byUrl.get(url);
        if (existing) {
            // Один URL — одна запись; явный метод важнее «неизвестного».
            if (!existing.method && normalizedMethod) {
                existing.method = normalizedMethod;
                existing.kind = kind;
            }
            return;
        }

        const entry = {
            url,
            kind,
            method: normalizedMethod,
            parameters: extractQueryParameters(new URL(url, origin).toString()),
        };
        byUrl.set(url, entry);
        endpoints.push(entry);
    };

    for (const pattern of JS_ENDPOINT_PATTERNS) {
        if (endpoints.length >= 300) break;
        const regex = new RegExp(pattern.re.source, pattern.re.flags);
        for (const match of source.matchAll(regex)) {
            if (endpoints.length >= 300) break;
            let method = pattern.method ? match[pattern.method] : null;
            if (
                pattern.kind === "jquery" &&
                method &&
                method.toLowerCase() === "ajax"
            ) {
                method = null;
            }
            if (pattern.kind === "fetch") {
                const after = source.slice(match.index, match.index + 300);
                method =
                    after.match(/method\s*:\s*[`'"]([a-z]+)[`'"]/i)?.[1] ??
                    null;
            } else if (
                !method &&
                (pattern.kind === "axios" || pattern.kind === "jquery")
            ) {
                const after = source.slice(match.index, match.index + 300);
                method =
                    after.match(/method\s*:\s*[`'"]([a-z]+)[`'"]/i)?.[1] ??
                    null;
            }
            add(match[pattern.url], pattern.kind, method);
        }
    }

    return endpoints;
}

/** Разбирает атрибуты HTML-тега в объект (имена в нижнем регистре). */
function parseAttributes(source) {
    const attrs = {};
    const pattern =
        /([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/g;

    for (const match of String(source ?? "").matchAll(pattern)) {
        const name = match[1].toLowerCase();
        const value = match[2] ?? match[3] ?? match[4] ?? "";
        if (!Object.prototype.hasOwnProperty.call(attrs, name)) {
            attrs[name] = decodeEntities(value);
        }
    }

    return attrs;
}

function parseMetaRefreshUrl(content) {
    const value = String(content ?? "");
    const match = /\burl\s*=\s*/i.exec(value);
    if (!match) return null;

    let rest = value.slice(match.index + match[0].length).trim();
    if (!rest) return null;

    const quote = rest[0];
    if (quote === '"' || quote === "'") {
        const end = rest.indexOf(quote, 1);
        rest = end === -1 ? rest.slice(1) : rest.slice(1, end);
    }

    const url = rest.trim();
    return url || null;
}

function resolveDocumentBase(html, baseUrl) {
    let fallback;
    try {
        fallback = new URL(String(baseUrl)).toString();
    } catch {
        return baseUrl;
    }

    for (const match of String(html ?? "").matchAll(/<base\b([^>]*)>/gi)) {
        const href = String(parseAttributes(match[1]).href ?? "").trim();
        if (!href) continue;
        try {
            const resolved = new URL(href, fallback);
            if (resolved.protocol === "http:" || resolved.protocol === "https:") {
                return resolved.toString();
            }
        } catch {
            // Некорректный base — пробуем следующий.
        }
    }

    return baseUrl;
}

/**
 * Ссылки навигации и встраиваемого контента: `<a href>`, `<area href>`,
 * `<iframe/frame/embed src>`, `<object data>` и `<meta http-equiv="refresh">`.
 * Первый валидный `<base href>` меняет базу разрешения относительных URL.
 * Возвращает абсолютные URL без fragment, без опасных схем и дублей.
 */
export function extractLinks(html, baseUrl) {
    const links = [];
    const seen = new Set();
    const pattern = /<(a|area|iframe|frame|embed|object|meta)\b([^>]*)>/gi;
    const documentBase = resolveDocumentBase(html, baseUrl);

    for (const match of String(html ?? "").matchAll(pattern)) {
        const tag = match[1].toLowerCase();
        const attrs = parseAttributes(match[2]);
        let raw;

        if (tag === "a" || tag === "area") {
            raw = attrs.href;
        } else if (tag === "iframe" || tag === "frame" || tag === "embed") {
            raw = attrs.src;
        } else if (tag === "object") {
            raw = attrs.data;
        } else {
            if (
                String(attrs["http-equiv"] ?? "").trim().toLowerCase() !==
                "refresh"
            ) {
                continue;
            }
            raw = parseMetaRefreshUrl(attrs.content);
        }

        const href = String(raw ?? "").trim();
        if (!href || SKIP_HREF.test(href)) continue;

        let absolute;
        try {
            absolute = new URL(href, documentBase);
        } catch {
            continue;
        }
        if (absolute.protocol !== "http:" && absolute.protocol !== "https:") {
            continue;
        }
        absolute.hash = "";
        const normalized = absolute.toString();
        if (seen.has(normalized)) continue;
        seen.add(normalized);
        links.push(normalized);
    }

    return links;
}

/**
 * Скрипты страницы: внешние `src` (абсолютные URL) и inline-содержимое.
 * Inline-скрипты возвращаются отдельно и не попадают в инвентарь.
 */
export function extractScripts(html, baseUrl) {
    const external = [];
    const inline = [];
    const seen = new Set();
    const pattern = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
    const documentBase = resolveDocumentBase(html, baseUrl);

    for (const match of String(html ?? "").matchAll(pattern)) {
        const attrs = parseAttributes(match[1]);

        if (attrs.src) {
            try {
                const absolute = new URL(attrs.src, documentBase);
                if (
                    absolute.protocol !== "http:" &&
                    absolute.protocol !== "https:"
                ) {
                    continue;
                }
                absolute.hash = "";
                const normalized = absolute.toString();
                if (seen.has(normalized)) continue;
                seen.add(normalized);
                external.push(normalized);
            } catch {
                // Некорректный src — пропускаем.
            }
        } else if (String(match[2] ?? "").trim()) {
            inline.push(match[2]);
        }
    }

    return { external, inline };
}

/**
 * Формы страницы. Значения полей не сохраняются — только имена и типы,
 * чтобы cookie/token из разметки не попадали в отчёт.
 */
export function extractForms(html, baseUrl) {
    const forms = [];
    const formPattern = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
    const fieldPattern = /<(input|select|textarea|button)\b([^>]*)>/gi;
    const documentBase = resolveDocumentBase(html, baseUrl);

    for (const match of String(html ?? "").matchAll(formPattern)) {
        const attrs = parseAttributes(match[1]);
        const rawAction = attrs.action ?? "";
        const method = String(attrs.method || "GET").toUpperCase();

        let action = baseUrl;
        try {
            action = new URL(rawAction || baseUrl, documentBase);
            action.hash = "";
            action = action.toString();
        } catch {
            action = baseUrl;
        }

        const parameters = [];
        const seenParams = new Set();
        let hasPassword = false;
        let hasFile = false;
        let hasCsrfToken = false;

        for (const field of String(match[2] ?? "").matchAll(fieldPattern)) {
            const fieldAttrs = parseAttributes(field[2]);
            const name = String(fieldAttrs.name ?? "").trim();
            if (!name) continue;

            const tag = field[1].toLowerCase();
            const type = (
                fieldAttrs.type ||
                (tag === "select" ? "select" : tag === "textarea" ? "textarea" : "text")
            ).toLowerCase();

            if (type === "password") hasPassword = true;
            if (type === "file") hasFile = true;
            if (CSRF_NAME.test(name)) hasCsrfToken = true;

            if (!seenParams.has(name)) {
                seenParams.add(name);
                parameters.push({ name, type });
            }
        }

        forms.push({
            page: baseUrl,
            action,
            method,
            enctype: (attrs.enctype || "application/x-www-form-urlencoded").toLowerCase(),
            parameters,
            hasPassword,
            hasFile,
            hasCsrfToken,
        });
    }

    return forms;
}

/** Заголовок `<title>` страницы (декодированный, обрезанный). */
export function extractTitle(html) {
    const match = String(html ?? "").match(/<title\b[^>]*>([\s\S]*?)<\/title>/i);
    return match ? decodeEntities(match[1]).replace(/\s+/g, " ").trim().slice(0, 200) : "";
}

/**
 * Разбирает robots.txt с учётом групп User-agent.
 * Если для бота есть специфичная группа, группа `*` не применяется.
 */
export function parseRobotsTxt(text, userAgent = "*") {
    const groups = [];
    const sitemaps = [];
    let group = null;

    for (const rawLine of String(text ?? "").split(/\r?\n/)) {
        const line = rawLine.replace(/#.*/, "").trim();
        if (!line) continue;

        const separator = line.indexOf(":");
        if (separator <= 0) continue;

        const key = line.slice(0, separator).trim().toLowerCase();
        const value = line.slice(separator + 1).trim();

        if (key === "user-agent") {
            if (!group || group.rules.length > 0) {
                group = { agents: [], rules: [] };
                groups.push(group);
            }
            if (value) group.agents.push(value.toLowerCase());
            continue;
        }

        if (key === "allow" || key === "disallow") {
            if (!group || !value) continue;
            group.rules.push({ type: key, path: value });
            continue;
        }

        if (key === "sitemap" && value) {
            sitemaps.push(value);
        }
    }

    const bot = String(userAgent || "*").toLowerCase();
    const specific = groups.filter((candidate) =>
        candidate.agents.some((agent) => agent !== "*" && bot.includes(agent))
    );
    const applicable =
        specific.length > 0
            ? specific
            : groups.filter((candidate) => candidate.agents.includes("*"));

    const rules = applicable.flatMap((candidate) =>
        candidate.rules.map((rule) => ({ ...rule }))
    );

    return {
        rules,
        sitemaps: [...new Set(sitemaps.map((value) => decodeEntities(value)))],
    };
}

function robotRuleMatches(rulePath, path) {
    let pattern = rulePath;
    let anchored = false;

    if (pattern.endsWith("$")) {
        anchored = true;
        pattern = pattern.slice(0, -1);
    }

    const body = pattern
        .split("*")
        .map((part) => escapeRegExp(part))
        .join(".*");
    const regex = new RegExp(`^${body}${anchored ? "$" : ""}`);
    return regex.test(path);
}

/**
 * Проверка пути по правилам robots. Действует самое длинное совпадение;
 * при равной длине Allow побеждает Disallow.
 */
export function isAllowedByRobots(urlOrPath, robots) {
    if (!robots || !Array.isArray(robots.rules) || robots.rules.length === 0) {
        return true;
    }

    let path;
    try {
        const parsed = new URL(String(urlOrPath), "http://robots.local");
        path = `${parsed.pathname}${parsed.search}`;
    } catch {
        path = String(urlOrPath || "/");
    }

    let best = null;
    for (const rule of robots.rules) {
        if (!robotRuleMatches(rule.path, path)) continue;
        const length = rule.path.replace(/\$$/, "").length;
        if (
            !best ||
            length > best.length ||
            (length === best.length && rule.type === "allow")
        ) {
            best = { length, type: rule.type };
        }
    }

    return !best || best.type === "allow";
}

/** URL из sitemap (`<loc>`), с декодированием `&amp;` и без дублей. */
export function parseSitemapUrls(text) {
    const urls = [];
    const seen = new Set();

    for (const match of String(text ?? "").matchAll(/<loc>\s*([\s\S]*?)\s*<\/loc>/gi)) {
        const value = decodeEntities(match[1]).trim();
        if (!value || seen.has(value)) continue;
        seen.add(value);
        urls.push(value);
    }

    return urls;
}

function isHtmlResponse(page) {
    const contentType = String(page?.contentType || "");
    if (HTML_CONTENT_TYPE.test(contentType)) return true;
    if (contentType && !/text\/plain/i.test(contentType)) return false;
    return /<html|<body|<form|<a\s/i.test(String(page?.body || ""));
}

function stableHash(value) {
    let hash = 5381;
    for (const char of String(value)) {
        hash = ((hash << 5) + hash + char.codePointAt(0)) >>> 0;
    }
    return hash.toString(36);
}

/**
 * Обходит сайт в пределах одного origin.
 *
 * `fetchPage(url)` должен вернуть `{ status, contentType, body }`.
 * Ошибки отдельных страниц попадают в `errors` и не прерывают обход.
 */
export async function crawlSite(options = {}) {
    const {
        startUrl,
        fetchPage,
        maxDepth = DEFAULT_CRAWL.maxDepth,
        maxPages = DEFAULT_CRAWL.maxPages,
        maxForms = DEFAULT_CRAWL.maxForms,
        maxLinks = DEFAULT_CRAWL.maxLinks,
        maxScripts = DEFAULT_CRAWL.maxScripts,
        maxSitemapUrls = DEFAULT_CRAWL.maxSitemapUrls,
        respectRobots = DEFAULT_CRAWL.respectRobots,
        collectScripts = true,
        onInlineScript = null,
        userAgent = "autosec-recon",
        now = () => new Date(),
    } = options;

    if (typeof fetchPage !== "function") {
        throw new TypeError("crawlSite: требуется fetchPage(url)");
    }

    let start;
    try {
        start = new URL(String(startUrl));
    } catch {
        throw new TypeError(`crawlSite: некорректный startUrl: ${startUrl}`);
    }
    if (start.protocol !== "http:" && start.protocol !== "https:") {
        throw new TypeError("crawlSite: поддерживаются только http/https");
    }

    const origin = start.origin;
    const normalizedStart = normalizeCrawlUrl(start.toString(), origin);
    const depthLimit = Math.max(0, Number(maxDepth) || 0);
    const pageLimit = Math.max(1, Number(maxPages) || 1);
    const formLimit = Math.max(1, Number(maxForms) || 1);
    const linkLimit = Math.max(1, Number(maxLinks) || 1);
    const scriptLimit = Math.max(1, Number(maxScripts) || 1);
    const sitemapLimit = Math.max(1, Number(maxSitemapUrls) || 1);

    const errors = [];
    const robots = {
        url: new URL("/robots.txt", origin).toString(),
        fetched: false,
        status: null,
        rules: [],
        disallow: [],
        allow: [],
        sitemaps: [],
    };

    const recordError = (url, err) => {
        if (errors.length >= 50) return;
        errors.push({
            url,
            error: err?.code || err?.message || String(err),
        });
    };

    if (respectRobots) {
        try {
            const response = await fetchPage(robots.url);
            robots.fetched = true;
            robots.status = response?.status ?? null;
            const body = String(response?.body ?? "");
            if (robots.status >= 200 && robots.status < 300 && body) {
                const parsed = parseRobotsTxt(body, userAgent);
                robots.rules = parsed.rules;
                robots.disallow = parsed.rules
                    .filter((rule) => rule.type === "disallow")
                    .map((rule) => rule.path);
                robots.allow = parsed.rules
                    .filter((rule) => rule.type === "allow")
                    .map((rule) => rule.path);
                robots.sitemaps = parsed.sitemaps;
            }
        } catch (err) {
            recordError(robots.url, err);
        }
    }

    // Sitemap: директивы robots + /sitemap.xml, один уровень вложенности индексов.
    const sitemapUrls = [];
    const sitemapQueue = [
        ...robots.sitemaps,
        new URL("/sitemap.xml", origin).toString(),
    ].map((seed) => {
        try {
            return new URL(seed, robots.url).toString();
        } catch {
            return null;
        }
    });

    const sitemapSeen = new Set();
    for (let index = 0; index < sitemapQueue.length; index += 1) {
        const seed = sitemapQueue[index];
        if (!seed || sitemapSeen.has(seed) || sitemapSeen.size >= 5) continue;
        const normalized = normalizeCrawlUrl(seed, origin);
        if (!normalized) continue;
        sitemapSeen.add(seed);

        try {
            const response = await fetchPage(normalized);
            if (response?.status < 200 || response?.status >= 300) continue;
            const body = String(response?.body ?? "");
            const isIndex = /<sitemapindex\b/i.test(body);

            for (const loc of parseSitemapUrls(body)) {
                let resolved;
                try {
                    resolved = new URL(loc, normalized).toString();
                } catch {
                    continue;
                }
                const absolute = normalizeCrawlUrl(resolved, origin);
                if (!absolute) continue;

                if (isIndex) {
                    if (sitemapQueue.length < 20) sitemapQueue.push(absolute);
                } else if (
                    sitemapUrls.length < sitemapLimit &&
                    !sitemapUrls.includes(absolute)
                ) {
                    sitemapUrls.push(absolute);
                }
            }
        } catch (err) {
            recordError(normalized, err);
        }
    }

    const pages = [];
    const links = [];
    const forms = [];
    const scripts = [];
    const parametersByUrl = new Map();
    const seenPages = new Set();
    const seenLinks = new Set();
    const seenScripts = new Set();
    const queue = [];

    const stats = {
        pagesFetched: 0,
        pagesParsed: 0,
        linksFound: 0,
        externalLinks: 0,
        formsFound: 0,
        scriptsFound: 0,
        inlineScriptsFound: 0,
        externalScripts: 0,
        parametersFound: 0,
        skippedRobots: 0,
        errors: 0,
    };

    const addParameter = (url) => {
        if (!parametersByUrl.has(url) && parametersByUrl.size >= 2000) return;
        for (const name of extractQueryParameters(url)) {
            if (!parametersByUrl.has(url)) parametersByUrl.set(url, new Set());
            parametersByUrl.get(url).add(name);
        }
    };

    const enqueue = (url, depth) => {
        if (depth > depthLimit) return;
        const normalized = normalizeCrawlUrl(url, origin);
        if (!normalized || seenPages.has(normalized)) return;
        queue.push({ url: normalized, depth });
    };

    enqueue(normalizedStart, 0);
    for (const url of sitemapUrls) enqueue(url, 1);

    while (queue.length > 0 && pages.length < pageLimit) {
        const { url, depth } = queue.shift();
        if (seenPages.has(url)) continue;

        if (respectRobots && url !== normalizedStart && !isAllowedByRobots(url, robots)) {
            stats.skippedRobots += 1;
            continue;
        }

        seenPages.add(url);

        let response;
        try {
            response = await fetchPage(url);
        } catch (err) {
            recordError(url, err);
            continue;
        }

        stats.pagesFetched += 1;
        const status = Number(response?.status) || 0;
        const contentType = String(response?.contentType || "");
        const page = {
            url,
            status,
            depth,
            contentType,
            title: "",
        };
        pages.push(page);

        if (status < 200 || status >= 300) continue;

        addParameter(url);

        const body = String(response?.body ?? "");
        if (!isHtmlResponse({ contentType, body })) continue;

        stats.pagesParsed += 1;
        page.title = extractTitle(body);

        for (const link of extractLinks(body, url)) {
            const normalized = normalizeCrawlUrl(link, origin);
            if (!normalized) {
                stats.externalLinks += 1;
                continue;
            }

            addParameter(normalized);
            if (!seenLinks.has(normalized) && links.length < linkLimit) {
                seenLinks.add(normalized);
                links.push({ from: url, to: normalized });
            }
            enqueue(normalized, depth + 1);
        }

        for (const form of extractForms(body, url)) {
            if (forms.length >= formLimit) break;
            forms.push(form);
            addParameter(form.action);
        }

        const scriptTags = extractScripts(body, url);
        stats.inlineScriptsFound += scriptTags.inline.length;

        if (typeof onInlineScript === "function") {
            for (const content of scriptTags.inline) {
                try {
                    onInlineScript(url, content);
                } catch (err) {
                    recordError(url, err);
                }
            }
        }

        if (collectScripts) {
            for (const source of scriptTags.external) {
                const normalized = normalizeCrawlUrl(source, origin);
                if (!normalized) {
                    stats.externalScripts += 1;
                    continue;
                }
                if (!seenScripts.has(normalized) && scripts.length < scriptLimit) {
                    seenScripts.add(normalized);
                    scripts.push({ url: normalized, page: url });
                }
            }
        }
    }

    stats.linksFound = links.length;
    stats.formsFound = forms.length;
    stats.scriptsFound = scripts.length;
    stats.parametersFound = [...parametersByUrl.values()].reduce(
        (total, names) => total + names.size,
        0
    );
    stats.errors = errors.length;

    return {
        schemaVersion: "1.0",
        generatedAt: now().toISOString(),
        startUrl: normalizedStart,
        origin,
        settings: {
            maxDepth: depthLimit,
            maxPages: pageLimit,
            maxForms: formLimit,
            maxLinks: linkLimit,
            maxScripts: scriptLimit,
            maxSitemapUrls: sitemapLimit,
            respectRobots: respectRobots === true,
        },
        robots: {
            url: robots.url,
            fetched: robots.fetched,
            status: robots.status,
            disallow: robots.disallow,
            allow: robots.allow,
            sitemaps: robots.sitemaps,
        },
        sitemapUrls,
        pages,
        links,
        forms,
        scripts,
        parameters: [...parametersByUrl.entries()]
            .map(([url, names]) => ({ url, names: [...names].sort() }))
            .sort((a, b) => a.url.localeCompare(b.url)),
        stats,
        errors,
        truncated: {
            pages: queue.length > 0,
            links: links.length >= linkLimit,
            forms: forms.length >= formLimit,
            scripts: scripts.length >= scriptLimit,
        },
    };
}

/**
 * Пассивные находки по формам: пароль в GET-запросе и отправка пароля
 * по HTTP со страницы HTTPS. Формы не отправляются.
 */
export function buildCrawlFindings(inventory) {
    const forms = Array.isArray(inventory?.forms) ? inventory.forms : [];
    const findings = [];
    const seenActions = new Set();

    for (const form of forms) {
        if (!form.hasPassword) continue;

        const action = String(form.action || form.page || "");
        const key = `${form.method}:${action}`;
        if (seenActions.has(key)) continue;
        seenActions.add(key);

        const fields = (form.parameters || [])
            .map((parameter) => parameter.name)
            .join(", ");

        if (String(form.method).toUpperCase() === "GET") {
            findings.push({
                id: `crawl.password-get.${stableHash(key)}`,
                title: "Пароль передаётся через GET-форму",
                severity: "medium",
                category: "crawl",
                confidence: "high",
                evidence: `${form.page}: ${action} (${fields})`,
                remediation:
                    "Используйте POST и HTTPS для форм с паролем, чтобы учётные данные не попадали в URL, логи и историю браузера.",
                tags: ["crawl", "form", "credentials"],
            });
            continue;
        }

        if (
            String(form.page).startsWith("https://") &&
            String(action).startsWith("http://")
        ) {
            findings.push({
                id: `crawl.password-http.${stableHash(key)}`,
                title: "Пароль отправляется по незашифрованному HTTP",
                severity: "high",
                category: "crawl",
                confidence: "high",
                evidence: `${form.page}: action ${action}`,
                remediation:
                    "Укажите HTTPS-action для формы с паролем и включите HSTS, чтобы исключить передачу учётных данных открытым текстом.",
                tags: ["crawl", "form", "tls", "credentials"],
            });
        }
    }

    return findings;
}
