import test from "node:test";
import assert from "node:assert/strict";
import {
    parseServerHeader,
    parseGenerator,
    detectTechnologies,
    extractNextData,
    extractScriptAssets,
    extractClientLibraryComponents,
    extractManifestLinks,
    extractChunkPaths,
    extractScriptChunks,
    DEFAULT_SCRIPT_CHUNK_LIMIT,
    compareVersions,
    matchAdvisories,
    parseNpmAuditOutput,
    buildInventory,
    buildInventoryFindings,
    buildUnifiedInventory,
    validateInventory,
    INVENTORY_SCHEMA,
    INVENTORY_SCHEMA_VERSION,
} from "../lib/inventory.js";

test("parseServerHeader извлекает продукты и версии", () => {
    assert.deepEqual(parseServerHeader("nginx/1.25.3"), [
        { name: "nginx", version: "1.25.3" },
    ]);
    assert.deepEqual(parseServerHeader("Apache/2.4.57 (Ubuntu)"), [
        { name: "Apache", version: "2.4.57" },
    ]);
    assert.deepEqual(parseServerHeader("Microsoft-IIS/10.0"), [
        { name: "Microsoft IIS", version: "10.0" },
    ]);
    assert.deepEqual(parseServerHeader("Node.js/20.11.1"), [
        { name: "Node.js", version: "20.11.1" },
    ]);
    assert.deepEqual(parseServerHeader("cloudflare"), [
        { name: "Cloudflare", version: null },
    ]);
    assert.deepEqual(parseServerHeader("Apache Tomcat/9.0.75"), [
        { name: "Apache Tomcat", version: "9.0.75" },
    ]);
});

test("parseGenerator понимает meta generator и X-Powered-By", () => {
    assert.deepEqual(parseGenerator("WordPress 6.4.2"), [
        { name: "WordPress", version: "6.4.2" },
    ]);
    assert.deepEqual(parseGenerator("Next.js 14.2.3"), [
        { name: "Next.js", version: "14.2.3" },
    ]);
    assert.deepEqual(parseGenerator("Express"), [
        { name: "Express", version: null },
    ]);
    assert.deepEqual(parseGenerator("PHP/8.2.1"), [
        { name: "PHP", version: "8.2.1" },
    ]);
    assert.deepEqual(parseGenerator("Drupal 10 (https://www.drupal.org)"), [
        { name: "Drupal", version: "10" },
    ]);
});

test("detectTechnologies объединяет заголовки, cookie и HTML", () => {
    const components = detectTechnologies({
        headers: {
            Server: "nginx/1.25.3",
            "X-Powered-By": "PHP/8.2.1",
            "Set-Cookie": "PHPSESSID=abc; path=/",
        },
        html:
            '<html><head><meta name="generator" content="WordPress 6.4.2">' +
            '</head><body class="wp-content"></body></html>',
    });

    const byName = Object.fromEntries(
        components.map((component) => [component.name, component])
    );

    assert.deepEqual(byName.nginx, {
        name: "nginx",
        version: "1.25.3",
        source: "server-header",
        confidence: "high",
        ecosystem: null,
    });
    assert.equal(byName.PHP.version, "8.2.1");
    assert.equal(byName.WordPress.version, "6.4.2");
    assert.equal(byName.WordPress.source, "meta-generator");
    assert.equal(byName.WordPress.confidence, "medium");
});

test("detectTechnologies находит Next.js, React и версию Angular", () => {
    const components = detectTechnologies({
        headers: { Server: "Node.js/20.11.1" },
        html:
            '<div ng-version="17.1.0"></div>' +
            '<script id="__NEXT_DATA__" type="application/json">{}</script>',
    });

    const byName = Object.fromEntries(
        components.map((component) => [component.name, component])
    );

    assert.equal(byName["Node.js"].version, "20.11.1");
    assert.equal(byName["Next.js"].version, null);
    assert.equal(byName.Angular.version, "17.1.0");
    assert.equal(byName.React.version, null);
});

test("extractNextData не сохраняет runtimeConfig и props", () => {
    const html =
        '<script id="__NEXT_DATA__" type="application/json">' +
        JSON.stringify({
            buildId: "build-123",
            page: "/account",
            query: { id: "42" },
            locale: "ru",
            locales: ["ru", "en"],
            runtimeConfig: { SECRET_TOKEN: "super-secret" },
            props: { pageProps: { secret: "hidden" } },
        }) +
        "</script>";

    const data = extractNextData(html);

    assert.deepEqual(data, {
        buildId: "build-123",
        page: "/account",
        query: ["id"],
        locale: "ru",
        locales: ["ru", "en"],
    });
    assert.ok(!JSON.stringify(data).includes("super-secret"));
    assert.equal(extractNextData("<html></html>"), null);
});

test("extractScriptAssets и extractManifestLinks фильтруют чужие origin", () => {
    const html = `
<script src="/static/app.js"></script>
<script src="https://other.test/x.js"></script>
<link rel="modulepreload" href="/static/vendor.js">
<link rel="preload" as="image" href="/static/logo.png">
<link rel="manifest" href="/manifest.json">
`;

    assert.deepEqual(extractScriptAssets(html, "https://example.com/"), [
        "https://example.com/static/app.js",
        "https://example.com/static/vendor.js",
    ]);
    assert.deepEqual(extractManifestLinks(html, "https://example.com/"), [
        "https://example.com/manifest.json",
    ]);
});

test("extractChunkPaths разбирает asset-manifest и Next.js manifest", () => {
    const cra = extractChunkPaths(
        JSON.stringify({
            files: {
                "main.js": "/static/js/main.abc.js",
                "main.css": "/static/css/main.abc.css",
            },
            entrypoints: ["static/js/runtime.abc.js"],
        })
    );
    assert.deepEqual(cra, [
        "/static/js/main.abc.js",
        "static/js/runtime.abc.js",
    ]);

    const next = extractChunkPaths(
        'self.__BUILD_MANIFEST={"/":["static/chunks/pages/index-abc.js"],' +
            '"/_app":["static/chunks/pages/_app-1.js"]};'
    );
    assert.deepEqual(next, [
        "static/chunks/pages/index-abc.js",
        "static/chunks/pages/_app-1.js",
    ]);
});

test("extractScriptChunks извлекает same-origin .js ссылки из строк и dynamic import", () => {
    const content = `
const next = "/_next/static/chunks/pages/index-abc.js";
const vendor = "static/chunks/vendors.123.js";
const runtime = './static/js/runtime~main.js';
const remote = "https://example.test/assets/chunks/async.abc.js";
import("./static/chunks/lazy.js");
const tpl = \`static/chunks/template.js\`;
const dup = "/_next/static/chunks/pages/index-abc.js";
`;

    assert.deepEqual(
        extractScriptChunks(content, "https://example.test/assets/app.js"),
        [
            "https://example.test/_next/static/chunks/pages/index-abc.js",
            "https://example.test/assets/static/chunks/vendors.123.js",
            "https://example.test/assets/static/js/runtime~main.js",
            "https://example.test/assets/chunks/async.abc.js",
            "https://example.test/assets/static/chunks/lazy.js",
            "https://example.test/assets/static/chunks/template.js",
        ]
    );
});

test("extractScriptChunks отбрасывает чужие origin, не-js, map/css и обычный текст", () => {
    const content = `
const foreign = "https://other.test/static/chunks/evil.js";
const css = "/static/chunks/style.css";
const map = "/static/chunks/app.js.map";
const staticCss = "/static/css/main.js";
const api = "/api/users.js";
const fragment = "static/chunks/";
const text = "plain text static/chunks/foo.js";
const dynamic = \`/static/chunks/\${chunk}.js\`;
const ok = "/static/chunks/ok.js";
`;

    assert.deepEqual(
        extractScriptChunks(content, "https://example.test/assets/app.js"),
        ["https://example.test/static/chunks/ok.js"]
    );
    assert.deepEqual(
        extractScriptChunks('"//other.test/static/chunks/a.js"', "https://example.test/"),
        []
    );
});

test("extractScriptChunks: пустой ввод, лимит ссылок и относительный путь от скрипта", () => {
    assert.deepEqual(
        extractScriptChunks("", "https://example.test/app.js"),
        []
    );
    assert.deepEqual(
        extractScriptChunks('"/static/chunks/a.js"', "not-a-url"),
        []
    );
    assert.equal(DEFAULT_SCRIPT_CHUNK_LIMIT, 50);

    const many = Array.from(
        { length: 55 },
        (_, index) => `"static/chunks/c${index}.js"`
    ).join("\n");
    const urls = extractScriptChunks(many, "https://example.test/a/b.js");
    assert.equal(urls.length, DEFAULT_SCRIPT_CHUNK_LIMIT);
    assert.equal(urls[0], "https://example.test/a/static/chunks/c0.js");
    assert.equal(
        extractScriptChunks(many, "https://example.test/a/b.js", {
            maxChunks: 3,
        }).length,
        3
    );
    assert.deepEqual(
        extractScriptChunks(many, "https://example.test/a/b.js", {
            maxChunks: 0,
        }),
        []
    );
});

test("compareVersions сравнивает версии и отбрасывает мусор", () => {
    assert.equal(compareVersions("1.2.3", "1.2.4"), -1);
    assert.equal(compareVersions("2.0.0", "2.0.0"), 0);
    assert.equal(compareVersions("1.2", "1.2.0"), 0);
    assert.equal(compareVersions("2.0.0-beta", "2.0.0"), -1);
    assert.equal(compareVersions("not-a-version", "1.0.0"), null);
});

test("matchAdvisories сопоставляет только точные версии и диапазоны", () => {
    const components = [
        { name: "nginx", version: "1.24.0", source: "server-header" },
        { name: "nginx", version: "1.26.0", source: "server-header" },
        { name: "Next.js", version: "14.2.3", source: "meta", ecosystem: null },
        { name: "WordPress", version: null, source: "meta" },
    ];
    const advisories = [
        {
            id: "CVE-2024-0001",
            summary: "nginx issue",
            database_specific: { severity: "HIGH" },
            affected: [
                {
                    package: { name: "nginx" },
                    ranges: [
                        {
                            type: "SEMVER",
                            events: [
                                { introduced: "1.20.0" },
                                { fixed: "1.25.0" },
                            ],
                        },
                    ],
                },
            ],
        },
        {
            id: "GHSA-next-1",
            summary: "next issue",
            database_specific: { severity: "MODERATE" },
            affected: [
                {
                    package: { name: "next", ecosystem: "npm" },
                    ranges: [
                        {
                            type: "SEMVER",
                            events: [
                                { introduced: "14.0.0" },
                                { fixed: "14.2.25" },
                            ],
                        },
                    ],
                },
            ],
        },
        {
            id: "CVE-2024-0002",
            affected: [
                {
                    package: { name: "wordpress" },
                    versions: ["6.4.2"],
                },
            ],
        },
    ];

    const matches = matchAdvisories(components, advisories);

    assert.deepEqual(
        matches.map((match) => `${match.advisoryId}:${match.component.name}`),
        ["CVE-2024-0001:nginx", "GHSA-next-1:Next.js"]
    );
    assert.equal(matches[0].severity, "high");
    assert.equal(matches[0].component.version, "1.24.0");
    assert.deepEqual(matches[0].fixed, ["1.25.0"]);
    assert.equal(matches[1].severity, "medium");
    assert.ok(
        matches.every(
            (match) => match.component.name !== "WordPress",
            "компонент без версии не должен матчиться"
        )
    );
    assert.ok(
        !matches.some((match) => match.component.version === "1.26.0"),
        "исправленная версия не должна попадать в находки"
    );
});

test("parseNpmAuditOutput извлекает версию из lockfile и via-описания", () => {
    const output = JSON.stringify({
        auditReportVersion: 2,
        vulnerabilities: {
            lodash: {
                name: "lodash",
                severity: "high",
                isDirect: true,
                via: [
                    {
                        title: "Prototype Pollution",
                        url: "https://example.com/advisory",
                    },
                ],
                range: "<4.17.21",
                fixAvailable: { name: "lodash", version: "4.17.21" },
            },
        },
        metadata: {
            vulnerabilities: { high: 1 },
            dependencies: { total: 1 },
        },
    });

    const parsed = parseNpmAuditOutput(output, {
        lockfile: {
            packages: {
                "node_modules/lodash": { version: "4.17.20" },
            },
        },
    });

    assert.equal(parsed.error, null);
    assert.equal(parsed.vulnerabilities.length, 1);
    assert.equal(parsed.vulnerabilities[0].version, "4.17.20");
    assert.equal(parsed.vulnerabilities[0].severity, "high");
    assert.deepEqual(parsed.vulnerabilities[0].titles, [
        "Prototype Pollution",
    ]);
    assert.deepEqual(parsed.vulnerabilities[0].fixAvailable, {
        name: "lodash",
        version: "4.17.21",
    });
    assert.deepEqual(parsed.summary, { high: 1 });

    assert.equal(parseNpmAuditOutput("not json").error, "invalid-json");
});

test("buildInventory собирает компоненты, чанки, манифесты и advisories", async () => {
    const origin = "https://inventory.test";
    const requested = [];

    const fetchPage = async (url, options = {}) => {
        requested.push({ url, method: options.method || "GET" });
        if (url === `${origin}/`) {
            return {
                status: 200,
                headers: {
                    server: "nginx/1.25.3",
                    "x-powered-by": "PHP/8.2.1",
                },
                body:
                    '<html><head>' +
                    '<meta name="generator" content="WordPress 6.4.2">' +
                    '<script src="/static/app.js"></script>' +
                    '<link rel="manifest" href="/manifest.json">' +
                    '</head><body class="wp-content"></body></html>',
            };
        }
        if (url === `${origin}/manifest.json`) {
            return {
                status: 200,
                body: JSON.stringify({ name: "Demo PWA", version: "1.1.0" }),
            };
        }
        return { status: 404, body: "not found" };
    };

    const inventory = await buildInventory({
        baseUrl: `${origin}/`,
        fetchPage,
        crawl: {
            scripts: [{ url: `${origin}/static/other.js`, page: `${origin}/` }],
        },
        advisories: [
            {
                id: "TEST-2026-0001",
                summary: "wordpress test issue",
                database_specific: { severity: "HIGH" },
                affected: [
                    {
                        package: { name: "wordpress" },
                        ranges: [
                            {
                                type: "SEMVER",
                                events: [
                                    { introduced: "6.0.0" },
                                    { fixed: "6.4.3" },
                                ],
                            },
                        ],
                    },
                ],
            },
        ],
        now: () => new Date("2026-02-01T00:00:00Z"),
    });

    const byName = Object.fromEntries(
        inventory.components.map((component) => [component.name, component])
    );

    assert.equal(inventory.schemaVersion, "1.0");
    assert.equal(inventory.generatedAt, "2026-02-01T00:00:00.000Z");
    assert.equal(byName.nginx.version, "1.25.3");
    assert.equal(byName.PHP.version, "8.2.1");
    assert.equal(byName.WordPress.version, "6.4.2");

    assert.deepEqual(
        inventory.chunks.map((chunk) => chunk.file),
        ["app.js", "other.js"]
    );
    assert.equal(inventory.manifests.length, 1);
    assert.equal(inventory.manifests[0].type, "web-manifest");
    assert.equal(inventory.manifests[0].name, "Demo PWA");

    assert.equal(inventory.advisories.length, 1);
    assert.equal(inventory.advisories[0].advisoryId, "TEST-2026-0001");
    assert.deepEqual(inventory.advisories[0].fixed, ["6.4.3"]);
    assert.deepEqual(inventory.stats, {
        components: 3,
        versionedComponents: 3,
        chunks: 2,
        manifests: 1,
        advisories: 1,
        npmVulnerabilities: 0,
        errors: 0,
    });
    assert.deepEqual(inventory.errors, []);
    assert.ok(
        requested.some((entry) => entry.url === `${origin}/manifest.json`)
    );
});

test("buildInventory добавляет jsChunks без сетевых запросов и соблюдает maxChunks", async () => {
    const origin = "https://inventory.test";
    const requested = [];
    const fetchPage = async (url) => {
        requested.push(url);
        if (url === `${origin}/`) {
            return {
                status: 200,
                headers: {},
                body: '<script src="/app.js"></script>',
            };
        }
        return { status: 404, body: "not found" };
    };

    const inventory = await buildInventory({
        baseUrl: `${origin}/`,
        fetchPage,
        manifests: false,
        maxChunks: 3,
        jsChunks: [
            `${origin}/static/chunks/async.1.js`,
            `${origin}/app.js`,
            `${origin}/static/chunks/async.2.js`,
            `${origin}/static/chunks/async.3.js`,
            "https://other.test/static/chunks/foreign.js",
        ],
        now: () => new Date("2026-02-04T00:00:00Z"),
    });

    assert.deepEqual(requested, [`${origin}/`]);
    assert.deepEqual(
        inventory.chunks.map((chunk) => [chunk.file, chunk.source]),
        [
            ["app.js", "script-tag"],
            ["async.1.js", "script-content"],
            ["async.2.js", "script-content"],
        ]
    );
    assert.equal(inventory.stats.chunks, 3);
    assert.equal(inventory.truncated.chunks, true);
    assert.ok(!JSON.stringify(inventory.chunks).includes("foreign.js"));
});

test("buildUnifiedInventory сохраняет JS-чанки из скриптов", () => {
    const origin = "https://inventory.test";
    const tech = {
        chunks: [
            {
                url: `${origin}/static/chunks/async.js`,
                file: "async.js",
                source: "script-content",
            },
        ],
        stats: { chunks: 1 },
    };

    const inventory = buildUnifiedInventory({
        baseUrl: `${origin}/`,
        tech,
        now: () => new Date("2026-02-05T00:00:00Z"),
    });

    assert.deepEqual(inventory.technologies.chunks, tech.chunks);
    assert.deepEqual(validateInventory(inventory), { valid: true, errors: [] });
});

test("buildInventoryFindings: advisories и npm audit", () => {
    const findings = buildInventoryFindings({
        advisories: [
            {
                advisoryId: "CVE-2024-0001",
                aliases: ["GHSA-xxxx"],
                severity: "high",
                summary: "nginx issue",
                component: { name: "nginx", version: "1.24.0", source: "server-header" },
                fixed: ["1.25.0"],
                references: ["https://example.com/cve"],
            },
        ],
        npm: {
            vulnerabilities: [
                {
                    name: "lodash",
                    version: "4.17.20",
                    severity: "moderate",
                    range: "<4.17.21",
                    titles: ["Prototype Pollution"],
                    references: ["https://example.com/npm"],
                    fixAvailable: { name: "lodash", version: "4.17.21" },
                },
            ],
        },
    });

    assert.equal(findings.length, 2);
    assert.ok(findings.every((finding) => finding.category === "inventory"));
    assert.match(findings[0].id, /^inventory\.advisory\./);
    assert.equal(findings[0].severity, "high");
    assert.ok(findings[0].evidence.includes("CVE-2024-0001"));
    assert.ok(findings[0].evidence.includes("source: server-header"));
    assert.match(findings[1].id, /^inventory\.npm\./);
    assert.equal(findings[1].severity, "medium");
    assert.ok(findings[1].evidence.includes("lodash@4.17.20"));
    assert.ok(findings[1].evidence.includes("source: npm audit"));

    assert.deepEqual(buildInventoryFindings({}), []);
});

test("buildUnifiedInventory объединяет crawl, JS, API и технологии", () => {
    const origin = "https://inventory.test";
    const crawl = {
        pages: [
            {
                url: `${origin}/?a=1`,
                status: 200,
                depth: 0,
                contentType: "text/html",
                title: "Home",
            },
        ],
        links: [{ from: `${origin}/`, to: `${origin}/about` }],
        forms: [
            {
                page: `${origin}/`,
                action: `${origin}/login`,
                method: "POST",
                enctype: "application/x-www-form-urlencoded",
                parameters: [{ name: "user", type: "text" }],
                hasPassword: true,
                hasFile: false,
                hasCsrfToken: false,
            },
        ],
        scripts: [{ url: `${origin}/app.js`, page: `${origin}/` }],
        parameters: [{ url: `${origin}/?a=1`, names: ["a"] }],
        robots: { url: `${origin}/robots.txt`, fetched: true, status: 200 },
        sitemapUrls: [`${origin}/about`],
        settings: { maxDepth: 2, respectRobots: true },
        truncated: { pages: false, links: false },
        errors: [{ url: `${origin}/broken`, error: "ECONNRESET" }],
    };
    const api = {
        openapi: [
            {
                url: `${origin}/openapi.json`,
                status: 200,
                specVersion: "3.0.1",
                title: "Inventory API",
                version: "1.0.0",
                paths: [
                    {
                        path: "/users/{id}",
                        methods: ["get", "delete"],
                        parameters: ["id"],
                    },
                ],
                stats: { paths: 1, operations: 2, parameters: 1 },
                truncated: false,
            },
        ],
        graphql: [
            {
                url: `${origin}/graphql`,
                status: 200,
                introspection: true,
                queryType: "Query",
                mutationType: "Mutation",
                queries: [{ name: "user", args: ["id"] }],
                mutations: [],
                types: 12,
            },
        ],
        endpoints: [
            {
                url: `${origin}/api/users`,
                source: "common",
                status: 200,
                methods: ["GET", "POST"],
                contentType: "application/json",
                json: true,
            },
            {
                url: `${origin}/?a=1`,
                source: "crawl",
                status: 200,
                methods: ["GET"],
                contentType: "text/html",
                json: false,
            },
        ],
        stats: { specsFound: 1, endpointsProbed: 2 },
        settings: { maxCandidates: 40 },
        errors: [{ url: `${origin}/api/missing`, error: "HTTP 404" }],
    };
    const tech = {
        components: [
            {
                name: "nginx",
                version: "1.25.3",
                source: "server-header",
                confidence: "high",
            },
        ],
        chunks: [{ url: `${origin}/static/app.js`, file: "app.js" }],
        manifests: [],
        advisories: [],
        npm: null,
        stats: { components: 1, versionedComponents: 1 },
        settings: { manifests: true },
        errors: [{ url: `${origin}/manifest.json`, error: "timeout" }],
    };
    const jsEndpoints = [
        {
            url: "/api/v1/items?page=2",
            kind: "fetch",
            method: "GET",
            parameters: ["page"],
        },
    ];

    const inventory = buildUnifiedInventory({
        baseUrl: `${origin}/`,
        crawl,
        api,
        tech,
        jsEndpoints,
        now: () => new Date("2026-02-02T00:00:00Z"),
    });

    assert.equal(inventory.schemaVersion, INVENTORY_SCHEMA_VERSION);
    assert.equal(inventory.generatedAt, "2026-02-02T00:00:00.000Z");
    assert.equal(inventory.origin, origin);
    assert.deepEqual(inventory.sources, {
        crawl: true,
        api: true,
        tech: true,
        jsEndpoints: true,
    });

    const urls = Object.fromEntries(
        inventory.urls.map((entry) => [entry.url, entry])
    );
    assert.equal(urls[`${origin}/?a=1`].status, 200);
    assert.deepEqual(urls[`${origin}/?a=1`].methods, ["GET"]);
    assert.deepEqual(urls[`${origin}/?a=1`].parameters, ["a"]);
    assert.deepEqual(urls[`${origin}/api/users`].methods, ["GET", "POST"]);
    assert.equal(urls[`${origin}/api/v1/items?page=2`].source, "js");
    assert.deepEqual(inventory.urls.map((entry) => entry.url), [
        `${origin}/?a=1`,
        `${origin}/api/users`,
        `${origin}/api/v1/items?page=2`,
    ].sort());

    const parameters = Object.fromEntries(
        inventory.parameters.map((entry) => [entry.url, entry.names])
    );
    assert.deepEqual(parameters[`${origin}/?a=1`], ["a"]);
    assert.deepEqual(parameters[`${origin}/api/v1/items?page=2`], ["page"]);

    assert.deepEqual(inventory.forms, crawl.forms);
    assert.deepEqual(inventory.links, crawl.links);
    assert.deepEqual(inventory.scripts, crawl.scripts);
    assert.equal(inventory.api.openapi[0].title, "Inventory API");
    assert.deepEqual(inventory.api.openapi[0].paths[0].methods, [
        "get",
        "delete",
    ]);
    assert.equal(inventory.api.graphql[0].introspection, true);
    assert.equal(inventory.technologies.components[0].name, "nginx");
    assert.equal(inventory.technologies.chunks.length, 1);

    assert.deepEqual(inventory.stats, {
        urls: inventory.urls.length,
        pages: 1,
        links: 1,
        forms: 1,
        parameters: 2,
        scripts: 1,
        jsEndpoints: 1,
        apiEndpoints: 2,
        openapi: 1,
        graphql: 1,
        technologies: 1,
        errors: 3,
    });
    assert.deepEqual(inventory.errors.map((entry) => entry.source), [
        "crawl",
        "api",
        "tech",
    ]);

    const validation = validateInventory(inventory);
    assert.deepEqual(validation, { valid: true, errors: [] });
    assert.doesNotThrow(() => JSON.stringify(inventory));
});

test("buildUnifiedInventory работает без данных этапов", () => {
    const inventory = buildUnifiedInventory({
        baseUrl: "https://empty.test",
        now: () => new Date("2026-02-03T00:00:00Z"),
    });

    assert.deepEqual(inventory.sources, {
        crawl: false,
        api: false,
        tech: false,
        jsEndpoints: false,
    });
    for (const field of ["urls", "parameters", "forms", "links", "pages", "scripts"]) {
        assert.deepEqual(inventory[field], []);
    }
    assert.deepEqual(inventory.api.openapi, []);
    assert.deepEqual(inventory.api.graphql, []);
    assert.deepEqual(inventory.api.endpoints, []);
    assert.deepEqual(inventory.technologies.components, []);
    assert.equal(inventory.robots, null);
    assert.deepEqual(inventory.errors, []);
    assert.deepEqual(validateInventory(inventory), {
        valid: true,
        errors: [],
    });

    assert.throws(
        () => buildUnifiedInventory({ baseUrl: "ftp://empty.test" }),
        /только http\/https/
    );
});

test("validateInventory находит нарушения схемы", () => {
    const valid = buildUnifiedInventory({ baseUrl: "https://schema.test" });

    assert.equal(validateInventory(null).valid, false);
    assert.equal(validateInventory([]).valid, false);

    const wrongVersion = { ...valid, schemaVersion: "2.0" };
    const wrongVersionResult = validateInventory(wrongVersion);
    assert.equal(wrongVersionResult.valid, false);
    assert.ok(
        wrongVersionResult.errors.some((error) =>
            error.includes("schemaVersion")
        )
    );

    const missingUrls = { ...valid };
    delete missingUrls.urls;
    const missingUrlsResult = validateInventory(missingUrls);
    assert.equal(missingUrlsResult.valid, false);
    assert.ok(
        missingUrlsResult.errors.some((error) => error.includes("urls"))
    );

    const brokenApi = { ...valid, api: { openapi: [], graphql: [] } };
    const brokenApiResult = validateInventory(brokenApi);
    assert.equal(brokenApiResult.valid, false);
    assert.ok(
        brokenApiResult.errors.some((error) =>
            error.includes("api.endpoints")
        )
    );

    const brokenParameter = {
        ...valid,
        parameters: [{ url: "https://schema.test/" }],
    };
    assert.equal(validateInventory(brokenParameter).valid, false);

    assert.equal(INVENTORY_SCHEMA.type, "object");
    assert.ok(INVENTORY_SCHEMA.required.includes("urls"));
    assert.ok(INVENTORY_SCHEMA.required.includes("api"));
    assert.ok(INVENTORY_SCHEMA.required.includes("technologies"));
});

test("extractClientLibraryComponents извлекает точные версии из script/preload URL", () => {
    const html = `
<script src="https://cdn.example.test/static/jquery-3.5.1.min.js"></script>
<link rel="preload" as="script" href="/vendor/lodash-4.17.21.js">
<script src="https://cdnjs.cloudflare.com/ajax/libs/bootstrap/4.6.0/js/bootstrap.bundle.min.js"></script>
<script src="/js/moment-2.29.4.min.js"></script>
<script src="/js/handlebars-4.7.7.min.js"></script>
<script src="https://unpkg.com/vue@2.6.14/dist/vue.min.js"></script>
<script src="/js/react-17.0.2.min.js"></script>
<link rel="modulepreload" href="/js/underscore-1.13.6.min.js">
`;

    const components = extractClientLibraryComponents(
        html,
        "https://shop.test/catalog"
    );
    const byName = Object.fromEntries(
        components.map((component) => [component.name, component])
    );

    assert.deepEqual(Object.keys(byName).sort(), [
        "bootstrap",
        "handlebars",
        "jquery",
        "lodash",
        "moment",
        "react",
        "underscore",
        "vue",
    ]);
    for (const component of components) {
        assert.equal(component.source, "script-url");
        assert.equal(component.confidence, "medium");
        assert.equal(component.ecosystem, "npm");
    }
    assert.equal(byName.jquery.version, "3.5.1");
    assert.equal(byName.lodash.version, "4.17.21");
    assert.equal(byName.bootstrap.version, "4.6.0");
    assert.equal(byName.moment.version, "2.29.4");
    assert.equal(byName.handlebars.version, "4.7.7");
    assert.equal(byName.vue.version, "2.6.14");
    assert.equal(byName.react.version, "17.0.2");
    assert.equal(byName.underscore.version, "1.13.6");
});

test("extractClientLibraryComponents понимает CDN-пути с версией в каталоге", () => {
    const html = `
<script src="https://cdnjs.cloudflare.com/ajax/libs/jquery/3.6.0/jquery.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/lodash@4.17.21/lodash.min.js"></script>
<script src="https://unpkg.com/react@17.0.2/umd/react.production.min.js"></script>
<script src="https://cdn.example.test/npm/bootstrap@4.6.0/dist/js/bootstrap.bundle.min.js"></script>
<script src="https://cdn.example.test/moment/2.29.4/moment.min.js"></script>
`;
    const components = extractClientLibraryComponents(html);
    const byName = Object.fromEntries(
        components.map((component) => [component.name, component])
    );

    assert.equal(byName.jquery?.version, "3.6.0");
    assert.equal(byName.lodash?.version, "4.17.21");
    assert.equal(byName.react?.version, "17.0.2");
    assert.equal(byName.bootstrap?.version, "4.6.0");
    assert.equal(byName.moment?.version, "2.29.4");
});

test("extractClientLibraryComponents не выдумывает версии", () => {
    const html = `
<script src="/static/app.js"></script>
<script src="/static/chunk-abc123.js"></script>
<script src="/static/jquery.min.js"></script>
<script src="/static/lib.js?v=1.2.3"></script>
<script src="/static/jquery-3.5.1.min.js.map"></script>
<script src="/static/bootstrap.bundle.min.js"></script>
<script src="/static/vue.min.js"></script>
<script src="/static/react.production.min.js"></script>
<link rel="preload" as="image" href="/jquery-3.5.1.min.js">
<script src="/static/jquery-ui-1.13.2.min.js"></script>
`;

    assert.deepEqual(extractClientLibraryComponents(html, "https://x.test/"), []);
});

test("extractClientLibraryComponents дедуплицирует, сохраняет первую версию и понимает регистр", () => {
    const html = `
<script src="/a/jquery-3.5.1.min.js"></script>
<script src="/b/jquery-3.5.1.min.js"></script>
<script src="/c/jquery-3.4.1.min.js"></script>
<script src="/d/JQuery-3.5.1.MIN.JS"></script>
<script src="/e/lodash-4.17.js"></script>
<script src="/f/bootstrap-4.6.0.bundle.js"></script>
<script src="https://external.cdn.test/underscore/1.13.6/underscore-min.js"></script>
`;
    const components = extractClientLibraryComponents(html, "https://x.test/");
    const byName = Object.fromEntries(
        components.map((component) => [component.name, component])
    );

    assert.equal(components.length, 4);
    assert.equal(byName.jquery.version, "3.5.1");
    assert.equal(byName.lodash.version, "4.17");
    assert.equal(byName.bootstrap.version, "4.6.0");
    assert.equal(byName.underscore.version, "1.13.6");
});

test("buildInventory добавляет клиентские библиотеки до advisories и не запрашивает CDN", async () => {
    const origin = "https://inventory.test";
    const calls = [];
    const html =
        '<html><head>' +
        '<script src="https://cdn.external.test/jquery-3.5.1.min.js"></script>' +
        '<script src="/static/lodash-4.17.20.min.js"></script>' +
        '</head><body>' +
        '<script src="/static/app.js"></script>' +
        '</body></html>';

    const inventory = await buildInventory({
        baseUrl: `${origin}/`,
        fetchPage: async (url) => {
            calls.push(url);
            if (url === `${origin}/`) {
                return { status: 200, headers: { server: "nginx/1.25.3" }, body: html };
            }
            return { status: 404, body: "not found" };
        },
        advisories: [
            {
                id: "GHSA-lodash-test",
                summary: "lodash test issue",
                database_specific: { severity: "HIGH" },
                affected: [
                    {
                        package: { name: "lodash", ecosystem: "npm" },
                        ranges: [
                            {
                                type: "SEMVER",
                                events: [
                                    { introduced: "4.0.0" },
                                    { fixed: "4.17.21" },
                                ],
                            },
                        ],
                    },
                ],
            },
        ],
        now: () => new Date("2026-02-01T00:00:00Z"),
    });

    assert.ok(calls.every((url) => url.startsWith(origin)));
    const byName = Object.fromEntries(
        inventory.components.map((component) => [component.name, component])
    );
    assert.equal(byName.jquery.version, "3.5.1");
    assert.equal(byName.jquery.source, "script-url");
    assert.equal(byName.jquery.ecosystem, "npm");
    assert.equal(byName.lodash.version, "4.17.20");
    assert.equal(countByName(inventory.components, "lodash"), 1);

    assert.equal(inventory.advisories.length, 1);
    assert.equal(inventory.advisories[0].advisoryId, "GHSA-lodash-test");
    assert.equal(inventory.advisories[0].component.name, "lodash");
    assert.equal(inventory.advisories[0].component.version, "4.17.20");
    assert.equal(inventory.advisories[0].component.source, "script-url");

    const findings = buildInventoryFindings(inventory);
    assert.equal(findings.length, 1);
    assert.ok(findings[0].evidence.includes("lodash 4.17.20"));
    assert.ok(findings[0].evidence.includes("source: script-url"));
});

function countByName(components, name) {
    return components.filter(
        (component) => String(component.name).toLowerCase() === name
    ).length;
}

test("matchAdvisories сопоставляет клиентские npm-компоненты по точной версии", () => {
    const components = extractClientLibraryComponents(
        '<script src="/js/jquery-3.5.1.min.js"></script>' +
            '<script src="/js/vue-2.6.14.min.js"></script>'
    );
    const advisories = [
        {
            id: "CVE-jquery-test",
            affected: [
                {
                    package: { name: "jquery", ecosystem: "npm" },
                    ranges: [
                        {
                            type: "SEMVER",
                            events: [
                                { introduced: "3.0.0" },
                                { fixed: "3.5.2" },
                            ],
                        },
                    ],
                },
            ],
        },
        {
            id: "CVE-vue-test",
            affected: [
                {
                    package: { name: "vue", ecosystem: "npm" },
                    versions: ["2.6.14"],
                },
            ],
        },
    ];

    const matches = matchAdvisories(components, advisories);
    assert.deepEqual(
        matches.map((match) => `${match.advisoryId}:${match.component.name}`),
        ["CVE-jquery-test:jquery", "CVE-vue-test:vue"]
    );
});
