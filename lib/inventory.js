/**
 * Инвентарь технологий и зависимостей D1.4.
 *
 * Модуль собирает версии серверного ПО и фреймворков из заголовков и HTML,
 * Next.js build data, JS-чанки и манифесты. CVE/OSV берутся только из
 * офлайн-кэша и сопоставляются по точной версии/диапазону; при отсутствии
 * кэша никакие CVE не выдумываются. `npm audit` запускается только для
 * явно указанного локального проекта.
 */

import fs from "node:fs";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

export const DEFAULT_INVENTORY = {
    enabled: true,
    advisoriesPath: "",
    localProject: "",
    npmAudit: true,
    npmAuditTimeoutMs: 60 * 1000,
    manifests: true,
    maxManifests: 5,
    maxChunks: 200,
};

const PRODUCT_NAMES = [
    ["apache tomcat", "Apache Tomcat"],
    ["microsoft-iis", "Microsoft IIS"],
    ["node.js", "Node.js"],
    ["nodejs", "Node.js"],
    ["asp.net", "ASP.NET"],
    ["next.js", "Next.js"],
    ["openresty", "OpenResty"],
    ["litespeed", "LiteSpeed"],
    ["cloudflare", "Cloudflare"],
    ["gunicorn", "Gunicorn"],
    ["werkzeug", "Werkzeug"],
    ["jetty", "Jetty"],
    ["tomcat", "Apache Tomcat"],
    ["express", "Express"],
    ["nginx", "nginx"],
    ["apache", "Apache"],
    ["caddy", "Caddy"],
    ["iis", "Microsoft IIS"],
    ["php", "PHP"],
    ["kestrel", "Kestrel"],
    ["traefik", "Traefik"],
    ["envoy", "Envoy"],
    ["haproxy", "HAProxy"],
    ["varnish", "Varnish"],
    ["nuxt", "Nuxt"],
    ["django", "Django"],
    ["laravel", "Laravel"],
    ["rails", "Ruby on Rails"],
    ["servlet", "Java Servlet"],
];

const PRODUCT_PATTERN = new RegExp(
    `\\b(${PRODUCT_NAMES.map(([token]) => token.replace(/\./g, "\\.")).join("|")})\\b` +
        `(?:\\s*\\/\\s*([0-9][0-9A-Za-z._-]*))?`,
    "gi"
);

const PRODUCT_LABELS = new Map(PRODUCT_NAMES);
const HTML_SCRIPT_EXT = /\.(?:m?js)$/i;
export const DEFAULT_SCRIPT_CHUNK_LIMIT = 50;
const SCRIPT_CHUNK_MARKER =
    /(?:^|\/)(?:static\/(?:chunks|js)|assets\/chunks|_next\/static)\//i;
const SCRIPT_CHUNK_LITERAL = /(["'`])([^"'`\r\n]{1,500}?)\1/g;

// Имена компонентов в отчёте не всегда совпадают с именами пакетов OSV.
const PACKAGE_ALIASES = new Map([
    ["next.js", "next"],
    ["nextauth.js", "next-auth"],
    ["node.js", "node"],
    ["angular", "@angular/core"],
    ["ruby on rails", "rails"],
    ["apache tomcat", "tomcat"],
    ["microsoft iis", "iis"],
    ["java servlet", "javax.servlet"],
]);

function componentPackageNames(component) {
    const name = String(component?.name || "").toLowerCase();
    const names = new Set([name]);
    const alias = PACKAGE_ALIASES.get(name);
    if (alias) names.add(alias);
    return names;
}

function stableHash(value) {
    let hash = 5381;
    for (const char of String(value)) {
        hash = ((hash << 5) + hash + char.codePointAt(0)) >>> 0;
    }
    return hash.toString(36);
}

function normalizeUrl(value, baseUrl, origin) {
    try {
        const parsed = new URL(String(value), baseUrl);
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

function parseAttributes(source) {
    const attrs = {};
    const pattern =
        /([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/g;

    for (const match of String(source ?? "").matchAll(pattern)) {
        const name = match[1].toLowerCase();
        if (!Object.prototype.hasOwnProperty.call(attrs, name)) {
            attrs[name] = match[2] ?? match[3] ?? match[4] ?? "";
        }
    }

    return attrs;
}

function headerMap(headers) {
    const normalized = {};
    for (const [name, value] of Object.entries(headers || {})) {
        if (value === undefined || value === null) continue;
        normalized[String(name).toLowerCase()] = Array.isArray(value)
            ? value.join(", ")
            : String(value);
    }
    return normalized;
}

function productLabel(name) {
    return PRODUCT_LABELS.get(String(name).toLowerCase()) || String(name);
}

function parseProducts(value) {
    const products = [];
    for (const match of String(value ?? "").matchAll(PRODUCT_PATTERN)) {
        const name = productLabel(match[1]);
        const version = match[2] ? match[2].replace(/[.,;:]+$/, "") : null;
        products.push({ name, version });
    }
    return products;
}

/** Разбирает `Server` и подобные заголовки в компоненты с версиями. */
export function parseServerHeader(value) {
    return parseProducts(value);
}

/** Разбирает `X-Powered-By`, `X-Generator` и `meta generator`. */
export function parseGenerator(value) {
    const text = String(value ?? "").trim();
    if (!text) return [];

    const products = parseProducts(text);
    const cleaned = text.replace(/\s*\([^)]*\)\s*$/, "").trim();
    const generic = cleaned.match(
        /^([A-Za-z][A-Za-z0-9 .!+_-]*?)(?:\s+v?([0-9][0-9A-Za-z._-]*))?$/
    );

    if (generic) {
        const name = generic[1].trim();
        const version = generic[2] || null;
        const existing = products.find(
            (product) =>
                product.name.toLowerCase() === name.toLowerCase()
        );
        if (existing) {
            if (version && !existing.version) existing.version = version;
            return products;
        }
        if (name && name.length <= 60 && products.length === 0) {
            return [{ name, version }];
        }
    }

    if (products.length > 0) return products;
    return [];
}

function addComponent(components, byName, entry) {
    const name = String(entry.name || "").trim();
    if (!name) return;

    const version = entry.version ? String(entry.version).trim() : null;
    const confidence = entry.confidence || "medium";
    const source = entry.source || "html";
    const key = name.toLowerCase();
    const existing = byName.get(key);

    if (!existing) {
        const component = {
            name,
            version,
            source,
            confidence,
            ecosystem: entry.ecosystem || null,
        };
        byName.set(key, component);
        components.push(component);
        return;
    }

    // Версия из более надёжного источника важнее эвристики из HTML.
    const rank = { high: 3, medium: 2, low: 1 };
    if (
        version &&
        (!existing.version ||
            (rank[confidence] ?? 0) > (rank[existing.confidence] ?? 0))
    ) {
        existing.version = version;
        existing.source = source;
        existing.confidence = confidence;
        if (entry.ecosystem) existing.ecosystem = entry.ecosystem;
    }
}

/**
 * Определяет технологии по заголовкам, cookie и HTML.
 * Версии берутся только из явных источников; иначе `version: null`.
 */
export function detectTechnologies(input = {}) {
    const headers = headerMap(input.headers);
    const html = String(input.html ?? "");
    const components = [];
    const byName = new Map();

    const add = (name, version, source, confidence, ecosystem = null) =>
        addComponent(components, byName, {
            name,
            version,
            source,
            confidence,
            ecosystem,
        });

    for (const product of parseServerHeader(headers.server)) {
        add(product.name, product.version, "server-header", "high");
    }
    for (const product of parseServerHeader(headers.via)) {
        add(product.name, product.version, "via-header", "medium");
    }
    for (const product of parseGenerator(headers["x-powered-by"])) {
        add(product.name, product.version, "x-powered-by", "high");
    }
    for (const product of parseGenerator(headers["x-generator"])) {
        add(product.name, product.version, "x-generator", "high");
    }

    if (headers["x-drupal-cache"]) add("Drupal", null, "x-drupal-cache", "medium");
    if (headers["x-shopid"] || headers["x-shopify-stage"]) {
        add("Shopify", null, "shopify-header", "medium");
    }

    const cookies = headers["set-cookie"] || "";
    if (/PHPSESSID/i.test(cookies)) add("PHP", null, "cookie", "medium");
    if (/JSESSIONID/i.test(cookies)) {
        add("Java", null, "cookie", "medium");
    }
    if (/ASP\.NET_SessionId/i.test(cookies)) {
        add("ASP.NET", null, "cookie", "medium");
    }
    if (/laravel_session/i.test(cookies)) {
        add("Laravel", null, "cookie", "medium");
    }
    if (/next-auth\./i.test(cookies)) {
        add("NextAuth.js", null, "cookie", "medium");
    }
    if (/wordpress_|wp-settings/i.test(cookies)) {
        add("WordPress", null, "cookie", "medium");
    }
    if (/csrftoken/i.test(cookies)) add("Django", null, "cookie", "low");

    const generatorMeta = [];
    for (const match of html.matchAll(/<meta\b([^>]*)>/gi)) {
        const attrs = parseAttributes(match[1]);
        if (String(attrs.name || "").toLowerCase() === "generator") {
            generatorMeta.push(attrs.content || "");
        }
    }
    for (const content of generatorMeta) {
        for (const product of parseGenerator(content)) {
            add(product.name, product.version, "meta-generator", "medium");
        }
    }

    const angular = html.match(/\bng-version\s*=\s*["']([0-9][0-9A-Za-z._-]*)["']/i);
    if (angular) add("Angular", angular[1], "html", "high");

    if (/__NEXT_DATA__|\/_next\//i.test(html)) {
        add("Next.js", null, "html", "medium");
    }
    if (/\bwp-content\/|\bwp-includes\//i.test(html)) {
        add("WordPress", null, "html", "low");
    }
    if (/\/_nuxt\/|__NUXT__/i.test(html)) add("Nuxt", null, "html", "low");
    if (/\/bitrix\//i.test(html)) add("1C-Bitrix", null, "html", "low");
    if (/cdn\.shopify\.com/i.test(html)) {
        add("Shopify", null, "html", "low");
    }
    if (/__NEXT_DATA__|data-reactroot|react-dom/i.test(html)) {
        add("React", null, "html", "low");
    }

    return components.sort((a, b) => a.name.localeCompare(b.name));
}

/**
 * Извлекает безопасное подмножество `__NEXT_DATA__` (buildId, page, ключи
 * query/locales). Значения runtimeConfig и props не сохраняются.
 */
export function extractNextData(html) {
    const match = String(html ?? "").match(
        /<script\b[^>]*\bid\s*=\s*["']__NEXT_DATA__["'][^>]*>([\s\S]*?)<\/script>/i
    );
    if (!match) return null;

    let data;
    try {
        data = JSON.parse(match[1]);
    } catch {
        return null;
    }
    if (!data || typeof data !== "object" || Array.isArray(data)) return null;

    const query =
        data.query && typeof data.query === "object" && !Array.isArray(data.query)
            ? Object.keys(data.query).slice(0, 50)
            : [];

    return {
        buildId: data.buildId ? String(data.buildId).slice(0, 100) : null,
        page: data.page ? String(data.page).slice(0, 200) : null,
        query,
        locale: data.locale ? String(data.locale).slice(0, 40) : null,
        locales: Array.isArray(data.locales)
            ? data.locales.slice(0, 30).map((value) => String(value).slice(0, 40))
            : [],
    };
}

/** JS-скрипты из `<script src>` и `<link rel=preload/modulepreload>`. */
export function extractScriptAssets(html, baseUrl) {
    const origin = new URL(String(baseUrl)).origin;
    const urls = [];
    const seen = new Set();

    const add = (raw) => {
        const url = normalizeUrl(raw, baseUrl, origin);
        if (!url) return;
        const pathname = new URL(url).pathname;
        if (!HTML_SCRIPT_EXT.test(pathname)) return;
        if (seen.has(url)) return;
        seen.add(url);
        urls.push(url);
    };

    for (const match of String(html ?? "").matchAll(/<script\b([^>]*)>/gi)) {
        const attrs = parseAttributes(match[1]);
        if (attrs.src) add(attrs.src);
    }
    for (const match of String(html ?? "").matchAll(/<link\b([^>]*)>/gi)) {
        const attrs = parseAttributes(match[1]);
        const rel = String(attrs.rel || "").toLowerCase();
        const as = String(attrs.as || "").toLowerCase();
        if (
            attrs.href &&
            (rel.includes("modulepreload") ||
                (rel.includes("preload") && as === "script"))
        ) {
            add(attrs.href);
        }
    }

    return urls;
}

const CLIENT_LIBRARY_NAMES = [
    "jquery",
    "lodash",
    "bootstrap",
    "moment",
    "handlebars",
    "vue",
    "react",
    "underscore",
];

function clientScriptPaths(html, baseUrl) {
    const source = String(html ?? "");
    const refs = [];

    for (const match of source.matchAll(/<script\b([^>]*)>/gi)) {
        const attrs = parseAttributes(match[1]);
        if (attrs.src) refs.push(attrs.src);
    }
    for (const match of source.matchAll(/<link\b([^>]*)>/gi)) {
        const attrs = parseAttributes(match[1]);
        const rel = String(attrs.rel || "").toLowerCase().split(/\s+/);
        const as = String(attrs.as || "").toLowerCase();
        if (!attrs.href) continue;
        if (
            rel.includes("modulepreload") ||
            (rel.includes("preload") && (as === "script" || !as))
        ) {
            refs.push(attrs.href);
        }
    }

    const paths = [];
    const seen = new Set();
    for (const raw of refs.slice(0, 1000)) {
        let parsed;
        try {
            parsed = new URL(
                String(raw),
                baseUrl || "https://client-library.invalid/"
            );
        } catch {
            continue;
        }
        if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
            continue;
        }
        let pathname;
        try {
            pathname = decodeURIComponent(parsed.pathname).toLowerCase();
        } catch {
            pathname = parsed.pathname.toLowerCase();
        }
        if (!/\.m?js$/i.test(pathname) || pathname.endsWith(".js.map")) {
            continue;
        }
        if (seen.has(pathname)) continue;
        seen.add(pathname);
        paths.push(pathname);
    }

    return paths;
}

function clientLibraryVersion(filename, segments, library) {
    const escaped = library.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const direct = new RegExp(
        `(?:^|[^a-z0-9])${escaped}[-_.@]v?(\\d+\\.\\d+(?:\\.\\d+)?)(?!\\d|\\.\\d)`
    );
    const directMatch = filename.match(direct);
    if (directMatch) return directMatch[1];

    // В CDN-путях версия часто стоит в отдельном сегменте:
    // /jquery/3.5.1/jquery.min.js или /lodash@4.17.21/lodash.min.js.
    // Fallback допускаем только для «чистого» имени библиотеки, чтобы не
    // приписать версию jquery к jquery-ui.
    const suffix =
        "(?:[.-](?:min|slim|bundle|production|development|umd|esm|es|all|cjs|prod|dev))*";
    const strictFilename = new RegExp(`^${escaped}${suffix}\\.m?js$`);
    if (!strictFilename.test(filename)) return null;

    const versionSegment = /^v?(\d+\.\d+(?:\.\d+)?)$/;
    const combinedSegment = new RegExp(
        `^${escaped}(?:@|[-_])(?:v?)(\\d+\\.\\d+(?:\\.\\d+)?)$`
    );
    for (let index = 0; index < segments.length; index += 1) {
        const segment = segments[index];
        const combined = segment.match(combinedSegment);
        if (combined) return combined[1];
        if (segment === library) {
            const next = segments[index + 1];
            const nextMatch = next ? next.match(versionSegment) : null;
            if (nextMatch) return nextMatch[1];
        }
    }
    return null;
}

/**
 * Извлекает клиентские JS-библиотеки с точной версией из URL скриптов и
 * preload-ссылок (включая внешние CDN, без сетевых запросов). Версия берётся
 * только из имени файла или соседнего сегмента CDN-пути, не из query и не из
 * содержимого чанков. При равной confidence в addComponent остаётся первая
 * встреченная версия; более надёжный источник может её заменить.
 */
export function extractClientLibraryComponents(html, baseUrl = "") {
    const components = [];
    const byName = new Map();

    for (const pathname of clientScriptPaths(html, baseUrl)) {
        const segments = pathname.split("/").filter(Boolean);
        const filename = segments[segments.length - 1] || "";
        if (!/\.m?js$/.test(filename)) continue;

        for (const library of CLIENT_LIBRARY_NAMES) {
            const version = clientLibraryVersion(filename, segments, library);
            if (!version) continue;
            addComponent(components, byName, {
                name: library,
                version,
                source: "script-url",
                confidence: "medium",
                ecosystem: "npm",
            });
        }
    }

    return components.sort((a, b) => a.name.localeCompare(b.name));
}

/** `<link rel="manifest">` — PWA-манифесты (не build manifest). */
export function extractManifestLinks(html, baseUrl) {
    const origin = new URL(String(baseUrl)).origin;
    const urls = [];
    const seen = new Set();

    for (const match of String(html ?? "").matchAll(/<link\b([^>]*)>/gi)) {
        const attrs = parseAttributes(match[1]);
        if (!attrs.href) continue;
        if (!String(attrs.rel || "").toLowerCase().split(/\s+/).includes("manifest")) {
            continue;
        }
        const url = normalizeUrl(attrs.href, baseUrl, origin);
        if (!url || seen.has(url)) continue;
        seen.add(url);
        urls.push(url);
    }

    return urls;
}

/**
 * Пути JS-чанков из build manifest: JSON (`asset-manifest.json`) или
 * JS-объект Next.js (`_buildManifest.js`).
 */
export function extractChunkPaths(text) {
    const source = String(text ?? "");
    const chunks = [];
    const seen = new Set();

    const add = (value) => {
        const clean = String(value ?? "").trim();
        if (!clean || clean.length > 500) return;
        if (!HTML_SCRIPT_EXT.test(clean.split("?")[0])) return;
        if (seen.has(clean)) return;
        seen.add(clean);
        chunks.push(clean);
    };

    const json = tryParseJson(source);
    if (json && typeof json === "object") {
        const visit = (value, depth = 0) => {
            if (depth > 5 || chunks.length >= 500) return;
            if (typeof value === "string") {
                add(value);
                return;
            }
            if (Array.isArray(value)) {
                for (const item of value) visit(item, depth + 1);
                return;
            }
            if (value && typeof value === "object") {
                for (const item of Object.values(value)) visit(item, depth + 1);
            }
        };
        visit(json);
        if (chunks.length > 0) return chunks;
    }

    for (const match of source.matchAll(
        /["']([^"']*(?:static\/chunks|_next\/static)[^"']*\.js)["']/gi
    )) {
        add(match[1]);
    }

    return chunks;
}

/**
 * Извлекает same-origin `.js`-ссылки на чанки из содержимого уже
 * загруженного скрипта: строки и dynamic import с типовыми путями
 * `static/chunks`, `static/js`, `assets/chunks`, `_next/static`.
 * Относительные ссылки разрешаются от URL скрипта; сетевых запросов нет.
 */
export function extractScriptChunks(content, scriptUrl, options = {}) {
    if (typeof content !== "string" || content === "") return [];

    let base;
    try {
        base = new URL(String(scriptUrl));
    } catch {
        return [];
    }
    if (base.protocol !== "http:" && base.protocol !== "https:") return [];

    const rawLimit =
        options && typeof options === "object"
            ? Number(options.maxChunks)
            : Number.NaN;
    const limit = Number.isFinite(rawLimit)
        ? Math.max(0, Math.floor(rawLimit))
        : DEFAULT_SCRIPT_CHUNK_LIMIT;
    if (limit === 0) return [];

    const origin = base.origin;
    const chunks = [];
    const seen = new Set();

    for (const match of content.matchAll(SCRIPT_CHUNK_LITERAL)) {
        if (chunks.length >= limit) break;
        const raw = match[2].trim();
        if (!raw || raw.length > 500) continue;
        if (/\s/.test(raw) || raw.includes("${")) continue;

        const pathPart = raw.split(/[?#]/, 1)[0];
        if (!HTML_SCRIPT_EXT.test(pathPart)) continue;
        if (!SCRIPT_CHUNK_MARKER.test(pathPart)) continue;

        let parsed;
        try {
            parsed = new URL(raw, base.href);
        } catch {
            continue;
        }
        if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
            continue;
        }
        if (parsed.origin !== origin) continue;
        parsed.hash = "";
        const url = parsed.toString();
        if (seen.has(url)) continue;
        seen.add(url);
        chunks.push(url);
    }

    return chunks;
}

function tryParseJson(text) {
    try {
        return JSON.parse(String(text));
    } catch {
        return null;
    }
}

function normalizeVersionText(value) {
    return String(value ?? "").trim().replace(/^v/i, "");
}

function versionParts(value) {
    const match = normalizeVersionText(value).match(
        /^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?/
    );
    if (!match) return null;
    return {
        numbers: [1, 2, 3, 4].map((index) => Number(match[index] || 0)),
        prerelease: match[5] || "",
    };
}

/** Сравнивает версии. Возвращает -1/0/1 или null для невалидных значений. */
export function compareVersions(left, right) {
    const a = versionParts(left);
    const b = versionParts(right);
    if (!a || !b) return null;

    for (let index = 0; index < a.numbers.length; index += 1) {
        if (a.numbers[index] !== b.numbers[index]) {
            return a.numbers[index] < b.numbers[index] ? -1 : 1;
        }
    }
    if (a.prerelease === b.prerelease) return 0;
    if (!a.prerelease) return 1;
    if (!b.prerelease) return -1;
    return a.prerelease < b.prerelease ? -1 : 1;
}

function versionInRange(version, events) {
    let affected = false;

    for (const event of Array.isArray(events) ? events : []) {
        if (!event || typeof event !== "object") continue;

        if (event.introduced !== undefined) {
            const cmp = compareVersions(version, event.introduced);
            if (cmp !== null && cmp >= 0) affected = true;
        }
        if (event.fixed !== undefined) {
            const cmp = compareVersions(version, event.fixed);
            if (cmp !== null && cmp >= 0) affected = false;
        }
        if (event.last_affected !== undefined) {
            const cmp = compareVersions(version, event.last_affected);
            if (cmp !== null && cmp > 0) affected = false;
        }
    }

    return affected;
}

function advisorySeverity(advisory) {
    const database = advisory.database_specific || {};
    const raw = database.severity ?? advisory.severity_label ?? advisory.severity;
    const value = Array.isArray(raw)
        ? raw.find((item) => typeof item === "string")
        : typeof raw === "string"
          ? raw
          : "";

    switch (String(value || "").toLowerCase()) {
        case "critical":
            return "critical";
        case "high":
            return "high";
        case "moderate":
        case "medium":
            return "medium";
        case "low":
            return "low";
        case "info":
            return "info";
        default:
            return "medium";
    }
}

function advisoryReferences(advisory) {
    const references = Array.isArray(advisory.references)
        ? advisory.references
        : [];
    return references
        .map((reference) =>
            typeof reference === "string" ? reference : reference?.url
        )
        .filter((value) => typeof value === "string" && /^https?:\/\//i.test(value))
        .slice(0, 10);
}

function fixedVersions(affected) {
    const versions = [];
    for (const range of Array.isArray(affected.ranges) ? affected.ranges : []) {
        for (const event of Array.isArray(range.events) ? range.events : []) {
            if (event?.fixed && !versions.includes(String(event.fixed))) {
                versions.push(String(event.fixed));
            }
        }
    }
    return versions.slice(0, 10);
}

/**
 * Сопоставляет компоненты с офлайн-кэшем OSV/CVE. Совпадение только по
 * имени пакета и точной версии/диапазону; без версии компонент не матчится.
 */
export function matchAdvisories(components, advisories) {
    const matches = [];
    const seen = new Set();

    for (const advisory of Array.isArray(advisories) ? advisories : []) {
        const advisoryId = String(
            advisory?.id || advisory?.ghsa_id || advisory?.cve || ""
        ).trim();
        if (!advisoryId) continue;

        for (const affected of Array.isArray(advisory.affected)
            ? advisory.affected
            : []) {
            const packageName = String(
                affected?.package?.name ?? ""
            ).trim().toLowerCase();
            if (!packageName) continue;
            const ecosystem = affected?.package?.ecosystem
                ? String(affected.package.ecosystem).toLowerCase()
                : null;

            for (const component of components) {
                if (!componentPackageNames(component).has(packageName)) {
                    continue;
                }
                if (!component.version) continue;
                if (
                    ecosystem &&
                    component.ecosystem &&
                    String(component.ecosystem).toLowerCase() !== ecosystem
                ) {
                    continue;
                }

                const exact = (Array.isArray(affected.versions)
                    ? affected.versions
                    : []
                ).some(
                    (version) =>
                        normalizeVersionText(version) ===
                        normalizeVersionText(component.version)
                );
                const ranged = (Array.isArray(affected.ranges)
                    ? affected.ranges
                    : []
                ).some(
                    (range) =>
                        (!range.type || /SEMVER|ECOSYSTEM/i.test(range.type)) &&
                        versionInRange(component.version, range.events)
                );
                if (!exact && !ranged) continue;

                const key = `${advisoryId}:${component.name}@${component.version}`;
                if (seen.has(key)) continue;
                seen.add(key);

                matches.push({
                    advisoryId,
                    aliases: Array.isArray(advisory.aliases)
                        ? advisory.aliases
                              .map((alias) => String(alias))
                              .slice(0, 10)
                        : [],
                    severity: advisorySeverity(advisory),
                    summary: String(advisory.summary || advisory.details || "")
                        .replace(/\s+/g, " ")
                        .trim()
                        .slice(0, 300),
                    component: {
                        name: component.name,
                        version: component.version,
                        source: component.source,
                    },
                    fixed: fixedVersions(affected),
                    references: advisoryReferences(advisory),
                });
            }
        }
    }

    return matches;
}

/** Загружает офлайн-кэш OSV/CVE из JSON-файла. */
export function loadAdvisoryCache(filePath) {
    const raw = fs.readFileSync(filePath, "utf-8");
    const data = JSON.parse(raw);
    if (Array.isArray(data)) return data;
    if (Array.isArray(data.vulns)) return data.vulns;
    if (Array.isArray(data.advisories)) return data.advisories;
    return [];
}

function readLockVersions(lockfile) {
    const versions = new Map();
    if (!lockfile || typeof lockfile !== "object") return versions;

    if (lockfile.packages && typeof lockfile.packages === "object") {
        for (const [key, meta] of Object.entries(lockfile.packages)) {
            if (!key || !meta || typeof meta !== "object") continue;
            const name =
                meta.name || key.split("node_modules/").filter(Boolean).pop();
            if (name && meta.version) versions.set(String(name), String(meta.version));
        }
    }

    const walk = (dependencies) => {
        if (!dependencies || typeof dependencies !== "object") return;
        for (const [name, meta] of Object.entries(dependencies)) {
            if (!meta || typeof meta !== "object") continue;
            if (meta.version) versions.set(String(name), String(meta.version));
            walk(meta.dependencies);
        }
    };
    walk(lockfile.dependencies);

    return versions;
}

function npmVia(via) {
    const titles = [];
    const urls = [];
    for (const item of Array.isArray(via) ? via : []) {
        if (typeof item === "string") {
            if (!titles.includes(item)) titles.push(item);
            continue;
        }
        if (!item || typeof item !== "object") continue;
        const title = item.title || item.name;
        if (title && !titles.includes(String(title))) {
            titles.push(String(title));
        }
        if (item.url && /^https?:\/\//i.test(String(item.url))) {
            urls.push(String(item.url));
        }
    }
    return { titles: titles.slice(0, 5), urls: [...new Set(urls)].slice(0, 5) };
}

/** Разбирает JSON-вывод `npm audit` и lockfile без запуска процесса. */
export function parseNpmAuditOutput(output, options = {}) {
    let data;
    try {
        data = typeof output === "string" ? JSON.parse(output) : output;
    } catch {
        return { error: "invalid-json", vulnerabilities: [] };
    }
    if (!data || typeof data !== "object") {
        return { error: "invalid-json", vulnerabilities: [] };
    }
    if (data.error) {
        return {
            error: String(data.error.summary || data.error.code || "npm-audit-error"),
            vulnerabilities: [],
        };
    }

    const versions = readLockVersions(options.lockfile);
    const vulnerabilities = [];

    for (const [name, entry] of Object.entries(
        data.vulnerabilities && typeof data.vulnerabilities === "object"
            ? data.vulnerabilities
            : {}
    )) {
        if (vulnerabilities.length >= 200) break;
        const via = npmVia(entry.via);
        vulnerabilities.push({
            name,
            version: versions.get(name) || null,
            severity: String(entry.severity || "medium").toLowerCase(),
            range: entry.range ? String(entry.range) : null,
            direct: entry.isDirect === true,
            titles: via.titles,
            references: via.urls,
            fixAvailable:
                entry.fixAvailable === true
                    ? true
                    : entry.fixAvailable && typeof entry.fixAvailable === "object"
                      ? {
                            name: String(entry.fixAvailable.name || ""),
                            version: String(entry.fixAvailable.version || ""),
                        }
                      : false,
        });
    }

    return {
        error: null,
        summary:
            data.metadata && typeof data.metadata === "object"
                ? data.metadata.vulnerabilities || null
                : null,
        dependencies:
            data.metadata && typeof data.metadata === "object"
                ? data.metadata.dependencies || null
                : null,
        vulnerabilities,
    };
}

async function auditLocalProject(projectDir, options = {}) {
    const { timeoutMs = DEFAULT_INVENTORY.npmAuditTimeoutMs } = options;
    const resolved = path.resolve(projectDir);
    const packagePath = path.join(resolved, "package.json");
    const lockPath = path.join(resolved, "package-lock.json");

    if (!fs.existsSync(packagePath)) {
        return { error: "package.json не найден", vulnerabilities: [] };
    }

    let packageJson = {};
    let lockfile = null;
    try {
        packageJson = JSON.parse(fs.readFileSync(packagePath, "utf-8"));
    } catch (err) {
        return {
            error: `package.json: ${err.message}`,
            vulnerabilities: [],
        };
    }
    if (fs.existsSync(lockPath)) {
        try {
            lockfile = JSON.parse(fs.readFileSync(lockPath, "utf-8"));
        } catch (err) {
            lockfile = null;
            // audit всё равно может отработать; ошибка попадёт в inventory.
            void err;
        }
    }

    try {
        const { stdout } = await execFileAsync(
            "npm",
            ["audit", "--json", "--omit=dev"],
            {
                cwd: resolved,
                timeout: timeoutMs,
                maxBuffer: 10 * 1024 * 1024,
                env: {
                    ...process.env,
                    PATH: `/opt/homebrew/bin:/usr/local/bin:${process.env.PATH || ""}`,
                },
            }
        );
        const parsed = parseNpmAuditOutput(stdout, { lockfile });
        return {
            ...parsed,
            project: {
                path: resolved,
                name: String(packageJson.name || ""),
                version: String(packageJson.version || ""),
            },
        };
    } catch (err) {
        // npm audit возвращает код 1 при найденных уязвимостях — stdout
        // всё равно содержит валидный JSON.
        if (err?.stdout) {
            const parsed = parseNpmAuditOutput(err.stdout, { lockfile });
            if (!parsed.error) {
                return {
                    ...parsed,
                    project: {
                        path: resolved,
                        name: String(packageJson.name || ""),
                        version: String(packageJson.version || ""),
                    },
                };
            }
        }
        return {
            error: err?.code || err?.message || String(err),
            vulnerabilities: [],
            project: {
                path: resolved,
                name: String(packageJson.name || ""),
                version: String(packageJson.version || ""),
            },
        };
    }
}

function buildManifestTargets(html, baseUrl, nextData) {
    const targets = [];
    const seen = new Set();
    const origin = new URL(String(baseUrl)).origin;

    const add = (url, type) => {
        const normalized = normalizeUrl(url, baseUrl, origin);
        if (!normalized || seen.has(normalized)) return;
        seen.add(normalized);
        targets.push({ url: normalized, type });
    };

    for (const url of extractManifestLinks(html, baseUrl)) {
        add(url, "web-manifest");
    }

    if (nextData?.buildId) {
        const buildId = String(nextData.buildId);
        if (/^[A-Za-z0-9._-]+$/.test(buildId)) {
            add(
                `/_next/static/${encodeURIComponent(buildId)}/_buildManifest.js`,
                "next-build"
            );
            add(
                `/_next/static/${encodeURIComponent(buildId)}/_ssgManifest.js`,
                "next-ssg"
            );
        }
    }

    if (/\/static\/js\/|asset-manifest/i.test(html)) {
        add("/asset-manifest.json", "asset-manifest");
    }

    return targets;
}

/**
 * Собирает инвентарь технологий, JS-чанков, манифестов, офлайн-advisories
 * и (опционально) `npm audit` локального проекта.
 */
export async function buildInventory(options = {}) {
    const {
        baseUrl,
        fetchPage,
        crawl = null,
        jsChunks = [],
        advisories = null,
        advisoriesPath = "",
        localProject = "",
        npmAudit = DEFAULT_INVENTORY.npmAudit,
        npmAuditTimeoutMs = DEFAULT_INVENTORY.npmAuditTimeoutMs,
        manifests = DEFAULT_INVENTORY.manifests,
        maxManifests = DEFAULT_INVENTORY.maxManifests,
        maxChunks = DEFAULT_INVENTORY.maxChunks,
        now = () => new Date(),
    } = options;

    if (typeof fetchPage !== "function") {
        throw new TypeError("buildInventory: требуется fetchPage(url, options)");
    }

    let start;
    try {
        start = new URL(String(baseUrl));
    } catch {
        throw new TypeError(`buildInventory: некорректный baseUrl: ${baseUrl}`);
    }
    if (start.protocol !== "http:" && start.protocol !== "https:") {
        throw new TypeError("buildInventory: поддерживаются только http/https");
    }

    const origin = start.origin;
    const normalizedBase = normalizeUrl(start.toString(), baseUrl, origin);
    const manifestLimit = Math.max(0, Number(maxManifests) || 0);
    const chunkLimit = Math.max(0, Number(maxChunks) || 0);

    const errors = [];
    const recordError = (url, err) => {
        if (errors.length >= 50) return;
        errors.push({ url, error: err?.code || err?.message || String(err) });
    };

    let response = null;
    try {
        response = await fetchPage(normalizedBase, {
            method: "GET",
            maxBodyBytes: 2 * 1024 * 1024,
        });
    } catch (err) {
        recordError(normalizedBase, err);
    }

    const headers =
        response?.headers && typeof response.headers === "object"
            ? response.headers
            : {};
    const html = String(response?.body ?? "");
    const components = detectTechnologies({ headers, html });
    const componentByName = new Map(
        components.map((component) => [
            String(component.name).toLowerCase(),
            component,
        ])
    );
    for (const component of extractClientLibraryComponents(
        html,
        normalizedBase
    )) {
        addComponent(components, componentByName, component);
    }
    components.sort((a, b) => a.name.localeCompare(b.name));
    const nextData = extractNextData(html);

    if (nextData && !components.some((item) => item.name === "Next.js")) {
        components.push({
            name: "Next.js",
            version: null,
            source: "next-data",
            confidence: "medium",
            ecosystem: null,
        });
        components.sort((a, b) => a.name.localeCompare(b.name));
    }

    const chunks = [];
    const seenChunks = new Set();

    const addChunk = (raw, source, base) => {
        if (chunks.length >= chunkLimit) return;
        const url = normalizeUrl(raw, base || normalizedBase, origin);
        if (!url) return;
        const parsed = new URL(url);
        if (!HTML_SCRIPT_EXT.test(parsed.pathname)) return;
        if (seenChunks.has(url)) return;
        seenChunks.add(url);
        chunks.push({
            url,
            file: parsed.pathname.split("/").filter(Boolean).pop() || "",
            source,
        });
    };

    for (const url of extractScriptAssets(html, normalizedBase)) {
        addChunk(url, "script-tag", normalizedBase);
    }
    for (const script of Array.isArray(crawl?.scripts) ? crawl.scripts : []) {
        if (script?.url) addChunk(script.url, "crawl", normalizedBase);
    }
    for (const entry of Array.isArray(jsChunks) ? jsChunks : []) {
        const raw = typeof entry === "string" ? entry : entry?.url;
        if (raw) addChunk(raw, "script-content", normalizedBase);
    }

    const manifestsFound = [];
    if (manifests && manifestLimit > 0) {
        const targets = buildManifestTargets(html, normalizedBase, nextData);
        for (const target of targets.slice(0, manifestLimit)) {
            let manifestResponse;
            try {
                manifestResponse = await fetchPage(target.url, {
                    method: "GET",
                    maxBodyBytes: 2 * 1024 * 1024,
                });
            } catch (err) {
                recordError(target.url, err);
                continue;
            }
            if (
                manifestResponse.status < 200 ||
                manifestResponse.status >= 300
            ) {
                continue;
            }

            const body = String(manifestResponse.body ?? "");
            const entry = {
                url: target.url,
                type: target.type,
                status: manifestResponse.status,
                chunks: 0,
            };

            if (
                target.type === "next-build" ||
                target.type === "next-ssg" ||
                target.type === "asset-manifest"
            ) {
                const chunkBase = target.type.startsWith("next-")
                    ? `${origin}/_next/`
                    : `${origin}/`;
                const paths = extractChunkPaths(body);
                for (const chunk of paths) {
                    addChunk(chunk, target.type, chunkBase);
                }
                entry.chunks = paths.length;
            } else {
                const json = tryParseJson(body);
                if (json && typeof json === "object") {
                    entry.name = String(json.name || json.short_name || "")
                        .slice(0, 100);
                    entry.version = json.version
                        ? String(json.version).slice(0, 50)
                        : null;
                }
            }

            manifestsFound.push(entry);
        }
    }

    let advisoryList = Array.isArray(advisories) ? advisories : null;
    if (!advisoryList && advisoriesPath) {
        try {
            advisoryList = loadAdvisoryCache(advisoriesPath);
        } catch (err) {
            recordError(advisoriesPath, err);
            advisoryList = [];
        }
    }
    const advisoryMatches = matchAdvisories(
        components,
        advisoryList || []
    );

    let npm = null;
    if (localProject) {
        if (npmAudit) {
            npm = await auditLocalProject(localProject, {
                timeoutMs: npmAuditTimeoutMs,
            });
        } else {
            npm = { skipped: true, vulnerabilities: [] };
        }
    }

    const stats = {
        components: components.length,
        versionedComponents: components.filter((item) => item.version).length,
        chunks: chunks.length,
        manifests: manifestsFound.length,
        advisories: advisoryMatches.length,
        npmVulnerabilities: Array.isArray(npm?.vulnerabilities)
            ? npm.vulnerabilities.length
            : 0,
        errors: errors.length,
    };

    return {
        schemaVersion: "1.0",
        generatedAt: now().toISOString(),
        baseUrl: normalizedBase,
        origin,
        settings: {
            manifests: manifests === true,
            maxManifests: manifestLimit,
            maxChunks: chunkLimit,
            advisoriesPath: advisoriesPath || "",
            localProject: localProject || "",
            npmAudit: npmAudit === true,
        },
        components,
        next: nextData,
        chunks,
        manifests: manifestsFound,
        advisories: advisoryMatches,
        npm,
        stats,
        errors,
        truncated: {
            manifests:
                manifestLimit > 0 && manifestsFound.length >= manifestLimit,
            chunks: chunkLimit > 0 && chunks.length >= chunkLimit,
        },
    };
}

function npmSeverity(value) {
    switch (String(value || "").toLowerCase()) {
        case "critical":
            return "critical";
        case "high":
            return "high";
        case "moderate":
        case "medium":
            return "medium";
        case "low":
            return "low";
        default:
            return "info";
    }
}

/** Находки: только точно сопоставленные advisories и результаты npm audit. */
export function buildInventoryFindings(inventory) {
    const findings = [];
    const seen = new Set();

    for (const match of Array.isArray(inventory?.advisories)
        ? inventory.advisories
        : []) {
        const key = `${match.advisoryId}:${match.component?.name}@${match.component?.version}`;
        if (seen.has(key)) continue;
        seen.add(key);

        const fixed =
            Array.isArray(match.fixed) && match.fixed.length > 0
                ? ` Обновите до ${match.fixed.join(" или ")}.`
                : "";
        findings.push({
            id: `inventory.advisory.${stableHash(key)}`,
            title: `Уязвимость: ${match.component?.name} ${match.component?.version}`,
            severity: match.severity || "medium",
            category: "inventory",
            confidence: "high",
            evidence:
                `${match.component?.name} ${match.component?.version} ` +
                `(source: ${match.component?.source || "unknown"}) ` +
                `соответствует ${match.advisoryId}` +
                (match.aliases?.length
                    ? ` (${match.aliases.join(", ")})`
                    : "") +
                (match.summary ? `: ${match.summary}` : ""),
            remediation: `Обновите компонент до версии без уязвимости.${fixed}`,
            references: match.references || [],
            tags: ["inventory", "advisory", "cve"],
        });
    }

    for (const vuln of Array.isArray(inventory?.npm?.vulnerabilities)
        ? inventory.npm.vulnerabilities
        : []) {
        const severity = npmSeverity(vuln.severity);
        const key = `${vuln.name}@${vuln.version || vuln.range || ""}`;
        if (seen.has(`npm:${key}`)) continue;
        seen.add(`npm:${key}`);

        const fix =
            vuln.fixAvailable === true
                ? " Выполните npm audit fix."
                : vuln.fixAvailable?.version
                  ? ` Обновите ${vuln.fixAvailable.name || vuln.name} до ${vuln.fixAvailable.version}.`
                  : "";
        findings.push({
            id: `inventory.npm.${stableHash(key)}`,
            title: `Уязвимая зависимость: ${vuln.name}`,
            severity,
            category: "inventory",
            confidence: "high",
            evidence:
                `${vuln.name}@${vuln.version || "?"}` +
                (vuln.range ? ` (уязвимый диапазон ${vuln.range})` : "") +
                ` (source: npm audit)` +
                (vuln.titles?.length ? `: ${vuln.titles.join("; ")}` : ""),
            remediation: `Обновите зависимость в локальном проекте.${fix}`,
            references: vuln.references || [],
            tags: ["inventory", "npm", "dependency"],
        });
    }

    return findings;
}

/* ------------------------------------------------------------------------- *
 * D1.5: единое хранилище инвентаря.
 *
 * `inventory.json` объединяет то, что нашли разные этапы:
 *   - URL/страницы/ссылки/параметры/формы/скрипты из краулера;
 *   - JS-endpoint'ы из анализа скриптов;
 *   - OpenAPI/GraphQL/endpoint'ы из API discovery;
 *   - компоненты и версии из инвентаря технологий.
 *
 * Секции намеренно остаются на верхнем уровне (`pages`, `forms`, …), чтобы
 * старые потребители `inventory.json` продолжали работать. `urls` — сводный
 * индекс уникальных URL, `stats` — общие счётчики.
 * ------------------------------------------------------------------------- */

export const INVENTORY_SCHEMA_VERSION = "1.0";

const INVENTORY_LIST_FIELDS = [
    "urls",
    "parameters",
    "forms",
    "links",
    "pages",
    "scripts",
];

function isPlainObject(value) {
    return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function asArray(value) {
    return Array.isArray(value) ? value : [];
}

function asStringArray(value, limit = 100) {
    return asArray(value)
        .map((item) => String(item ?? "").trim())
        .filter(Boolean)
        .slice(0, limit);
}

function absoluteUrl(value, origin) {
    const raw = String(value ?? "").trim();
    if (!raw) return null;
    try {
        const url = new URL(raw, origin);
        if (url.protocol !== "http:" && url.protocol !== "https:") return null;
        if (origin && url.origin !== origin) return null;
        url.hash = "";
        return url.toString();
    } catch {
        return null;
    }
}

/** Имена query-параметров URL без значений и дублей. */
function queryParameterNames(url) {
    try {
        return [...new Set(new URL(String(url)).searchParams.keys())];
    } catch {
        return [];
    }
}

function compactApi(api) {
    if (!isPlainObject(api)) {
        return {
            openapi: [],
            graphql: [],
            endpoints: [],
            stats: {},
        };
    }

    const openapi = asArray(api.openapi)
        .map((spec) => {
            if (!isPlainObject(spec)) return null;
            return {
                url: String(spec.url || ""),
                status: Number(spec.status) || 0,
                format: String(spec.format || "json"),
                specVersion: String(spec.specVersion || ""),
                title: String(spec.title || ""),
                version: String(spec.version || ""),
                description: String(spec.description || ""),
                servers: asArray(spec.servers)
                    .map((server) =>
                        isPlainObject(server)
                            ? {
                                  url: String(server.url || ""),
                                  description: String(server.description || ""),
                              }
                            : null
                    )
                    .filter(Boolean),
                securitySchemes: asArray(spec.securitySchemes)
                    .map((scheme) =>
                        isPlainObject(scheme)
                            ? {
                                  name: String(scheme.name || ""),
                                  type: String(scheme.type || ""),
                                  in: scheme.in ? String(scheme.in) : null,
                                  scheme: scheme.scheme
                                      ? String(scheme.scheme)
                                      : null,
                              }
                            : null
                    )
                    .filter(Boolean),
                paths: asArray(spec.paths)
                    .map((path) =>
                        isPlainObject(path)
                            ? {
                                  path: String(path.path || ""),
                                  methods: asStringArray(path.methods, 20),
                                  parameters: asStringArray(
                                      path.parameters,
                                      100
                                  ),
                              }
                            : null
                    )
                    .filter(Boolean),
                stats: {
                    paths: Number(spec.stats?.paths) || 0,
                    operations: Number(spec.stats?.operations) || 0,
                    parameters: Number(spec.stats?.parameters) || 0,
                },
                truncated: spec.truncated === true,
            };
        })
        .filter(Boolean);

    const graphql = asArray(api.graphql)
        .map((entry) => {
            if (!isPlainObject(entry)) return null;
            return {
                url: String(entry.url || ""),
                status: Number(entry.status) || 0,
                introspection: entry.introspection === true,
                error: entry.error ? String(entry.error) : null,
                queryType: entry.queryType ? String(entry.queryType) : null,
                mutationType: entry.mutationType
                    ? String(entry.mutationType)
                    : null,
                subscriptionType: entry.subscriptionType
                    ? String(entry.subscriptionType)
                    : null,
                queries: asArray(entry.queries)
                    .map((field) =>
                        isPlainObject(field)
                            ? {
                                  name: String(field.name || ""),
                                  args: asStringArray(field.args, 50),
                              }
                            : null
                    )
                    .filter(Boolean),
                mutations: asArray(entry.mutations)
                    .map((field) =>
                        isPlainObject(field)
                            ? {
                                  name: String(field.name || ""),
                                  args: asStringArray(field.args, 50),
                              }
                            : null
                    )
                    .filter(Boolean),
                types: Number(entry.types) || 0,
            };
        })
        .filter(Boolean);

    const endpoints = asArray(api.endpoints)
        .map((endpoint) => {
            if (!isPlainObject(endpoint)) return null;
            return {
                url: String(endpoint.url || ""),
                source: String(endpoint.source || ""),
                status: Number(endpoint.status) || 0,
                contentType: String(endpoint.contentType || ""),
                methods: asStringArray(endpoint.methods, 20),
                json: endpoint.json === true,
            };
        })
        .filter(Boolean);

    return {
        openapi,
        graphql,
        endpoints,
        stats: isPlainObject(api.stats) ? { ...api.stats } : {},
    };
}

function compactTechnologies(tech) {
    if (!isPlainObject(tech)) {
        return {
            components: [],
            chunks: [],
            manifests: [],
            advisories: [],
            npm: null,
            stats: {},
        };
    }

    return {
        components: asArray(tech.components),
        chunks: asArray(tech.chunks),
        manifests: asArray(tech.manifests),
        advisories: asArray(tech.advisories),
        npm: isPlainObject(tech.npm) ? tech.npm : null,
        stats: isPlainObject(tech.stats) ? { ...tech.stats } : {},
    };
}

/**
 * Собирает единый `inventory.json` из результатов этапов.
 *
 * `crawl` — объект `crawlSite`, `api` — `discoverApi`, `tech` — `buildInventory`,
 * `jsEndpoints` — массив `{ url, kind, method, parameters }` из `web_scanner`.
 */
export function buildUnifiedInventory(options = {}) {
    const {
        baseUrl,
        crawl = null,
        api = null,
        tech = null,
        jsEndpoints = [],
        now = () => new Date(),
    } = options;

    let start;
    try {
        start = new URL(String(baseUrl));
    } catch {
        throw new TypeError(
            `buildUnifiedInventory: некорректный baseUrl: ${baseUrl}`
        );
    }
    if (start.protocol !== "http:" && start.protocol !== "https:") {
        throw new TypeError(
            "buildUnifiedInventory: поддерживаются только http/https"
        );
    }

    const origin = start.origin;
    const normalizedBase = absoluteUrl(start.toString(), origin);
    const crawlInventory = isPlainObject(crawl) ? crawl : null;
    const apiInventory = compactApi(api);
    const technologies = compactTechnologies(tech);

    const pages = asArray(crawlInventory?.pages);
    const links = asArray(crawlInventory?.links);
    const forms = asArray(crawlInventory?.forms);
    const scripts = asArray(crawlInventory?.scripts);
    const parameters = asArray(crawlInventory?.parameters);

    // Сводный индекс URL: страницы краулера, JS-endpoint'ы и API.
    const urls = [];
    const byUrl = new Map();

    const addUrl = (raw, source, extra = {}) => {
        const url = absoluteUrl(raw, origin);
        if (!url) return null;

        let entry = byUrl.get(url);
        if (!entry) {
            entry = {
                url,
                source,
                status: null,
                methods: [],
                parameters: [],
                title: "",
            };
            byUrl.set(url, entry);
            urls.push(entry);
        }

        if (!entry.status && Number(extra.status)) {
            entry.status = Number(extra.status);
        }
        if (!entry.title && extra.title) {
            entry.title = String(extra.title).slice(0, 200);
        }
        for (const method of asStringArray(extra.methods, 20)) {
            const value = method.toUpperCase();
            if (!entry.methods.includes(value)) entry.methods.push(value);
        }
        for (const name of asStringArray(extra.parameters, 100)) {
            if (!entry.parameters.includes(name)) entry.parameters.push(name);
        }
        return entry;
    };

    for (const page of pages) {
        if (!isPlainObject(page)) continue;
        addUrl(page.url, "crawl", {
            status: page.status,
            title: page.title,
            parameters: queryParameterNames(page.url),
        });
    }

    for (const endpoint of asArray(jsEndpoints)) {
        if (!isPlainObject(endpoint)) continue;
        addUrl(endpoint.url, "js", {
            methods: endpoint.method ? [endpoint.method] : [],
            parameters: endpoint.parameters,
        });
    }

    for (const endpoint of apiInventory.endpoints) {
        addUrl(endpoint.url, "api", {
            status: endpoint.status,
            methods: endpoint.methods,
        });
    }

    // Параметры: краулер + JS-endpoint'ы, объединённые по URL.
    const parametersByUrl = new Map();
    for (const entry of parameters) {
        if (!isPlainObject(entry)) continue;
        const url = absoluteUrl(entry.url, origin);
        if (!url) continue;
        if (!parametersByUrl.has(url)) parametersByUrl.set(url, new Set());
        for (const name of asStringArray(entry.names, 200)) {
            parametersByUrl.get(url).add(name);
        }
    }
    for (const endpoint of asArray(jsEndpoints)) {
        if (!isPlainObject(endpoint)) continue;
        const url = absoluteUrl(endpoint.url, origin);
        if (!url) continue;
        if (!parametersByUrl.has(url)) parametersByUrl.set(url, new Set());
        for (const name of asStringArray(
            endpoint.parameters,
            100
        )) {
            parametersByUrl.get(url).add(name);
        }
    }

    const mergedParameters = [...parametersByUrl.entries()]
        .map(([url, names]) => ({ url, names: [...names].sort() }))
        .sort((a, b) => a.url.localeCompare(b.url));

    urls.sort((a, b) => a.url.localeCompare(b.url));

    const errors = [
        ...asArray(crawlInventory?.errors).map((entry) => ({
            ...(isPlainObject(entry) ? entry : { error: String(entry) }),
            source: "crawl",
        })),
        ...asArray(isPlainObject(api) ? api.errors : []).map((entry) => ({
            ...(isPlainObject(entry) ? entry : { error: String(entry) }),
            source: "api",
        })),
        ...asArray(isPlainObject(tech) ? tech.errors : []).map((entry) => ({
            ...(isPlainObject(entry) ? entry : { error: String(entry) }),
            source: "tech",
        })),
    ].slice(0, 200);

    const stats = {
        urls: urls.length,
        pages: pages.length,
        links: links.length,
        forms: forms.length,
        parameters: mergedParameters.reduce(
            (total, entry) => total + entry.names.length,
            0
        ),
        scripts: scripts.length,
        jsEndpoints: asArray(jsEndpoints).length,
        apiEndpoints: apiInventory.endpoints.length,
        openapi: apiInventory.openapi.length,
        graphql: apiInventory.graphql.length,
        technologies: asArray(technologies.components).length,
        errors: errors.length,
    };

    return {
        schemaVersion: INVENTORY_SCHEMA_VERSION,
        generatedAt: now().toISOString(),
        baseUrl: normalizedBase,
        origin,
        sources: {
            crawl: Boolean(crawlInventory),
            api: Boolean(isPlainObject(api)),
            tech: Boolean(isPlainObject(tech)),
            jsEndpoints: asArray(jsEndpoints).length > 0,
        },
        urls,
        parameters: mergedParameters,
        forms,
        links,
        pages,
        scripts,
        robots: isPlainObject(crawlInventory?.robots)
            ? crawlInventory.robots
            : null,
        sitemapUrls: asArray(crawlInventory?.sitemapUrls),
        api: apiInventory,
        technologies,
        stats,
        errors,
        settings: {
            crawl: isPlainObject(crawlInventory?.settings)
                ? crawlInventory.settings
                : null,
            api: isPlainObject(api) && isPlainObject(api.settings)
                ? api.settings
                : null,
            tech: isPlainObject(tech) && isPlainObject(tech.settings)
                ? tech.settings
                : null,
        },
        truncated: isPlainObject(crawlInventory?.truncated)
            ? crawlInventory.truncated
            : {},
    };
}

/** JSON Schema (draft 2020-12) для единого `inventory.json`. */
export const INVENTORY_SCHEMA = {
    $schema: "https://json-schema.org/draft/2020-12/schema",
    $id: "https://autosec-recon.local/schema/inventory-1.0.json",
    title: "autosec-recon inventory",
    type: "object",
    required: [
        "schemaVersion",
        "generatedAt",
        "baseUrl",
        "origin",
        "sources",
        "urls",
        "parameters",
        "forms",
        "links",
        "pages",
        "scripts",
        "api",
        "technologies",
        "stats",
    ],
    properties: {
        schemaVersion: { const: INVENTORY_SCHEMA_VERSION },
        generatedAt: { type: "string" },
        baseUrl: { type: "string" },
        origin: { type: "string" },
        sources: {
            type: "object",
            required: ["crawl", "api", "tech", "jsEndpoints"],
            properties: {
                crawl: { type: "boolean" },
                api: { type: "boolean" },
                tech: { type: "boolean" },
                jsEndpoints: { type: "boolean" },
            },
        },
        urls: {
            type: "array",
            items: {
                type: "object",
                required: ["url", "source"],
                properties: {
                    url: { type: "string" },
                    source: { type: "string" },
                    status: { type: ["integer", "null"] },
                    methods: { type: "array", items: { type: "string" } },
                    parameters: { type: "array", items: { type: "string" } },
                    title: { type: "string" },
                },
            },
        },
        parameters: {
            type: "array",
            items: {
                type: "object",
                required: ["url", "names"],
                properties: {
                    url: { type: "string" },
                    names: { type: "array", items: { type: "string" } },
                },
            },
        },
        forms: { type: "array", items: { type: "object" } },
        links: { type: "array", items: { type: "object" } },
        pages: { type: "array", items: { type: "object" } },
        scripts: { type: "array", items: { type: "object" } },
        api: {
            type: "object",
            required: ["openapi", "graphql", "endpoints", "stats"],
            properties: {
                openapi: { type: "array", items: { type: "object" } },
                graphql: { type: "array", items: { type: "object" } },
                endpoints: { type: "array", items: { type: "object" } },
                stats: { type: "object" },
            },
        },
        technologies: {
            type: "object",
            required: ["components", "stats"],
            properties: {
                components: { type: "array", items: { type: "object" } },
                chunks: { type: "array", items: { type: "object" } },
                manifests: { type: "array", items: { type: "object" } },
                advisories: { type: "array", items: { type: "object" } },
                npm: { type: ["object", "null"] },
                stats: { type: "object" },
            },
        },
        stats: { type: "object" },
        errors: { type: "array", items: { type: "object" } },
        settings: { type: "object" },
        truncated: { type: "object" },
    },
    additionalProperties: true,
};

/**
 * Структурная проверка единого инвентаря без внешних зависимостей.
 * Возвращает `{ valid, errors }`.
 */
export function validateInventory(document) {
    const errors = [];

    if (!isPlainObject(document)) {
        return { valid: false, errors: ["inventory: ожидался объект"] };
    }

    if (document.schemaVersion !== INVENTORY_SCHEMA_VERSION) {
        errors.push(
            `schemaVersion: ожидалось "${INVENTORY_SCHEMA_VERSION}", получено "${document.schemaVersion}"`
        );
    }
    for (const field of ["generatedAt", "baseUrl", "origin"]) {
        if (typeof document[field] !== "string" || !document[field]) {
            errors.push(`${field}: ожидалась непустая строка`);
        }
    }

    for (const field of INVENTORY_LIST_FIELDS) {
        if (!Array.isArray(document[field])) {
            errors.push(`${field}: ожидался массив`);
        }
    }

    if (!isPlainObject(document.sources)) {
        errors.push("sources: ожидался объект");
    }

    if (!isPlainObject(document.api)) {
        errors.push("api: ожидался объект");
    } else {
        for (const field of ["openapi", "graphql", "endpoints"]) {
            if (!Array.isArray(document.api[field])) {
                errors.push(`api.${field}: ожидался массив`);
            }
        }
        if (!isPlainObject(document.api.stats)) {
            errors.push("api.stats: ожидался объект");
        }
    }

    if (!isPlainObject(document.technologies)) {
        errors.push("technologies: ожидался объект");
    } else if (!Array.isArray(document.technologies.components)) {
        errors.push("technologies.components: ожидался массив");
    }

    if (!isPlainObject(document.stats)) {
        errors.push("stats: ожидался объект");
    }

    if (Array.isArray(document.urls)) {
        document.urls.forEach((entry, index) => {
            if (!isPlainObject(entry) || !entry.url) {
                errors.push(`urls[${index}]: ожидался { url, source }`);
            }
        });
    }

    if (Array.isArray(document.parameters)) {
        document.parameters.forEach((entry, index) => {
            if (!isPlainObject(entry) || !entry.url || !Array.isArray(entry.names)) {
                errors.push(`parameters[${index}]: ожидался { url, names[] }`);
            }
        });
    }

    return { valid: errors.length === 0, errors };
}
