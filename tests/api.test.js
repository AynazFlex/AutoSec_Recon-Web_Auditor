import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import {
    parseOpenApiSpec,
    buildApiCandidates,
    discoverApi,
    buildApiFindings,
} from "../lib/api.js";

function listen(server) {
    return new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(0, "127.0.0.1", () => resolve(server.address().port));
    });
}

function close(server) {
    return new Promise((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
    });
}

function jsonResponse(res, status, value, extraHeaders = {}) {
    res.writeHead(status, {
        "Content-Type": "application/json",
        ...extraHeaders,
    });
    res.end(JSON.stringify(value));
}

test("parseOpenApiSpec извлекает метаданные, пути, методы и параметры", () => {
    const spec = {
        openapi: "3.0.3",
        info: { title: "Demo API", version: "1.2.3" },
        servers: [{ url: "https://api.example.com/v1", description: "prod" }],
        components: {
            securitySchemes: {
                bearerAuth: { type: "http", scheme: "bearer" },
            },
            parameters: {
                PageParam: { name: "page", in: "query" },
            },
        },
        paths: {
            "/users": {
                get: { parameters: [{ name: "limit", in: "query" }] },
                post: {},
            },
            "/users/{id}": {
                parameters: [{ $ref: "#/components/parameters/PageParam" }],
                get: { parameters: [{ name: "id", in: "path" }] },
            },
        },
    };

    const parsed = parseOpenApiSpec(JSON.stringify(spec));

    assert.equal(parsed.specVersion, "3.0.3");
    assert.equal(parsed.title, "Demo API");
    assert.equal(parsed.version, "1.2.3");
    assert.deepEqual(parsed.servers, [
        { url: "https://api.example.com/v1", description: "prod" },
    ]);
    assert.deepEqual(parsed.securitySchemes, [
        { name: "bearerAuth", type: "http", in: null, scheme: "bearer" },
    ]);
    assert.deepEqual(
        parsed.paths.map((entry) => entry.path),
        ["/users", "/users/{id}"]
    );
    assert.deepEqual(parsed.paths[0].methods, ["get", "post"]);
    assert.deepEqual(parsed.paths[0].parameters, ["limit"]);
    assert.deepEqual(parsed.paths[1].methods, ["get"]);
    assert.deepEqual(parsed.paths[1].parameters, ["page", "id"]);
    assert.deepEqual(parsed.stats, {
        paths: 2,
        operations: 3,
        parameters: 3,
    });
    assert.equal(parsed.truncated, false);
});

test("parseOpenApiSpec поддерживает Swagger 2.0 и отбрасывает не-OpenAPI", () => {
    const parsed = parseOpenApiSpec({
        swagger: "2.0",
        info: { title: "Legacy", version: "1.0" },
        host: "legacy.example.com",
        basePath: "/api",
        schemes: ["https"],
        securityDefinitions: {
            key: { type: "apiKey", in: "header", name: "X-Key" },
        },
        paths: {
            "/items": { get: { parameters: [{ name: "q" }] } },
        },
    });

    assert.equal(parsed.specVersion, "2.0");
    assert.deepEqual(parsed.servers, [
        { url: "https://legacy.example.com/api", description: "" },
    ]);
    assert.deepEqual(parsed.securitySchemes, [
        { name: "key", type: "apiKey", in: "header", scheme: null },
    ]);
    assert.deepEqual(parsed.paths, [
        { path: "/items", methods: ["get"], parameters: ["q"] },
    ]);

    assert.equal(parseOpenApiSpec({ hello: "world" }), null);
    assert.equal(parseOpenApiSpec("not json"), null);
});

test("parseOpenApiSpec ограничивает число сохранённых путей", () => {
    const spec = {
        openapi: "3.0.0",
        info: {},
        paths: {
            "/a": { get: {} },
            "/b": { get: {} },
            "/c": { get: {} },
        },
    };

    const parsed = parseOpenApiSpec(spec, { maxPaths: 2 });

    assert.equal(parsed.paths.length, 2);
    assert.equal(parsed.stats.paths, 3);
    assert.equal(parsed.truncated, true);
});

test("buildApiCandidates: типовые пути, JS и API-ссылки без дублей", () => {
    const candidates = buildApiCandidates({
        baseUrl: "https://example.com/app/",
        commonPaths: ["/api", "/api/health"],
        jsEndpoints: [
            { url: "/api/v1/users?page=1" },
            { url: "https://other.test/api/secret" },
            { url: "/static/app.js" },
        ],
        crawl: {
            links: [
                { to: "https://example.com/api/docs" },
                { to: "https://example.com/about" },
            ],
            forms: [{ action: "https://example.com/api/login" }],
        },
    });

    assert.deepEqual(
        candidates.map((entry) => entry.url),
        [
            "https://example.com/api",
            "https://example.com/api/health",
            "https://example.com/api/v1/users?page=1",
            "https://example.com/api/docs",
            "https://example.com/api/login",
        ]
    );
    assert.deepEqual(
        candidates.map((entry) => entry.source),
        ["common", "common", "js", "crawl-link", "crawl-form"]
    );
});

test("discoverApi находит OpenAPI, GraphQL introspection и методы endpoint'ов", async () => {
    const server = http.createServer((req, res) => {
        const url = new URL(req.url, "http://127.0.0.1");

        if (url.pathname === "/openapi.json") {
            jsonResponse(res, 200, {
                openapi: "3.0.3",
                info: { title: "Demo API", version: "2.0" },
                servers: [{ url: "https://api.example.com" }],
                paths: {
                    "/ping": { get: {}, head: {} },
                },
            });
            return;
        }

        if (url.pathname === "/graphql") {
            assert.ok(url.searchParams.get("query").includes("__schema"));
            jsonResponse(res, 200, {
                data: {
                    __schema: {
                        queryType: {
                            name: "Query",
                            fields: [{ name: "user", args: [{ name: "id" }] }],
                        },
                        mutationType: null,
                        subscriptionType: null,
                        types: [{ name: "User", kind: "OBJECT" }],
                    },
                },
            });
            return;
        }

        if (url.pathname === "/api/v1/users") {
            if (req.method === "OPTIONS") {
                res.writeHead(204, { Allow: "GET, POST" });
                res.end();
                return;
            }
            jsonResponse(res, 200, { users: [] });
            return;
        }

        if (url.pathname === "/api/health") {
            jsonResponse(res, 200, { ok: true });
            return;
        }

        if (url.pathname === "/api") {
            jsonResponse(res, 401, { error: "auth required" });
            return;
        }

        res.writeHead(404, { "Content-Type": "text/plain" });
        res.end("not found");
    });

    try {
        const port = await listen(server);
        const baseUrl = `http://127.0.0.1:${port}`;

        const inventory = await discoverApi({
            baseUrl,
            fetchPage: async (url, options = {}) => {
                const response = await fetch(url, {
                    method: options.method || "GET",
                });
                return {
                    status: response.status,
                    contentType:
                        response.headers.get("content-type") || "",
                    headers: Object.fromEntries(response.headers),
                    body: await response.text(),
                };
            },
            specPaths: ["/openapi.json"],
            graphqlPaths: ["/graphql"],
            commonPaths: ["/api/v1/users", "/api/health", "/api"],
            respectRobots: false,
            now: () => new Date("2026-01-01T00:00:00Z"),
        });

        assert.equal(inventory.schemaVersion, "1.0");
        assert.equal(inventory.baseUrl, `${baseUrl}/`);
        assert.equal(inventory.generatedAt, "2026-01-01T00:00:00.000Z");

        assert.equal(inventory.openapi.length, 1);
        assert.equal(inventory.openapi[0].url, `${baseUrl}/openapi.json`);
        assert.equal(inventory.openapi[0].title, "Demo API");
        assert.equal(inventory.openapi[0].stats.operations, 2);

        assert.equal(inventory.graphql.length, 1);
        assert.equal(inventory.graphql[0].url, `${baseUrl}/graphql`);
        assert.equal(inventory.graphql[0].introspection, true);
        assert.equal(inventory.graphql[0].queryType, "Query");
        assert.deepEqual(inventory.graphql[0].queries, [
            { name: "user", args: ["id"] },
        ]);
        assert.equal(inventory.graphql[0].types, 1);

        const byPath = Object.fromEntries(
            inventory.endpoints.map((endpoint) => [
                new URL(endpoint.url).pathname,
                endpoint,
            ])
        );
        assert.equal(byPath["/api/v1/users"].status, 204);
        assert.deepEqual(byPath["/api/v1/users"].methods, ["GET", "POST"]);
        assert.equal(byPath["/api/health"].status, 200);
        assert.equal(byPath["/api/health"].json, true);
        assert.equal(byPath["/api"].status, 401);
        assert.equal(byPath["/api"].json, true);

        assert.deepEqual(inventory.stats, {
            specsFound: 1,
            graphqlFound: 1,
            graphqlIntrospection: 1,
            endpointsProbed: 3,
            endpointsWithMethods: 1,
            skippedRobots: 0,
            errors: 0,
        });
        assert.deepEqual(inventory.errors, []);
    } finally {
        await close(server);
    }
});

test("discoverApi соблюдает robots и ограничивает кандидатов", async () => {
    const requested = [];

    const inventory = await discoverApi({
        baseUrl: "https://robots.test",
        fetchPage: async (url, options = {}) => {
            requested.push({ url, method: options.method || "GET" });
            return { status: 404, contentType: "text/plain", body: "nope" };
        },
        specPaths: [],
        graphqlPaths: [],
        commonPaths: ["/api/public", "/api/private"],
        crawl: { robots: { disallow: ["/api/private"] } },
        respectRobots: true,
        maxCandidates: 1,
    });

    assert.equal(inventory.stats.skippedRobots, 1);
    assert.equal(inventory.stats.endpointsProbed, 1);
    assert.equal(inventory.truncated.candidates, true);
    assert.ok(
        requested.every((entry) => !entry.url.includes("/api/private"))
    );
});

test("buildApiFindings: OpenAPI и GraphQL introspection", () => {
    const findings = buildApiFindings({
        openapi: [
            {
                url: "https://example.com/openapi.json",
                title: "Demo",
                version: "1.0",
                stats: { operations: 12 },
            },
        ],
        graphql: [
            {
                url: "https://example.com/graphql",
                introspection: true,
                queries: [{ name: "user" }],
                mutations: [],
            },
            {
                url: "https://example.com/gql",
                introspection: false,
                queries: [],
                mutations: [],
            },
        ],
    });

    assert.equal(findings.length, 2);
    assert.ok(findings.every((finding) => finding.category === "api"));
    assert.ok(findings.every((finding) => finding.severity === "low"));
    assert.match(findings[0].id, /^api\.openapi\./);
    assert.match(findings[1].id, /^api\.graphql-introspection\./);
    assert.ok(findings[0].evidence.includes("12 операций"));
});
