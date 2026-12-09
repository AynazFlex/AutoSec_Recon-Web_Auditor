import test from "node:test";
import assert from "node:assert/strict";
import {
    parseServerHeader,
    parseGenerator,
    detectTechnologies,
    extractNextData,
    extractScriptAssets,
    extractManifestLinks,
    extractChunkPaths,
    compareVersions,
    matchAdvisories,
    parseNpmAuditOutput,
    buildInventory,
    buildInventoryFindings,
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

test("buildInventoryFindings: advisories и npm audit", () => {
    const findings = buildInventoryFindings({
        advisories: [
            {
                advisoryId: "CVE-2024-0001",
                aliases: ["GHSA-xxxx"],
                severity: "high",
                summary: "nginx issue",
                component: { name: "nginx", version: "1.24.0" },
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
    assert.match(findings[1].id, /^inventory\.npm\./);
    assert.equal(findings[1].severity, "medium");
    assert.ok(findings[1].evidence.includes("lodash@4.17.20"));

    assert.deepEqual(buildInventoryFindings({}), []);
});
