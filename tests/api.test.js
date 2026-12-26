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

test("discoverApi: spec-кандидаты из JS/краулера, source, дубли и source=path", async () => {
    const requested = [];
    const spec = (title) => ({
        openapi: "3.0.3",
        info: { title, version: "1.0" },
        paths: { "/ping": { get: {} } },
    });
    const responses = new Map([
        ["/openapi.json", { status: 200, body: JSON.stringify(spec("Fixed")) }],
        ["/api/openapi.json", { status: 200, body: JSON.stringify(spec("FromJS")) }],
        ["/swagger.json", { status: 200, body: JSON.stringify(spec("FromLink")) }],
        ["/api/api-docs", { status: 200, body: JSON.stringify(spec("FromForm")) }],
        ["/api/broken-openapi.json", { status: 200, body: "{broken" }],
        ["/api/openapi", { status: 200, contentType: "application/yaml", body: "openapi: 3.0.0\npaths: {}\n" }],
        ["/api/not-openapi.json", { status: 200, body: JSON.stringify({ hello: "world" }) }],
    ]);

    const inventory = await discoverApi({
        baseUrl: "https://example.test",
        specPaths: ["/openapi.json"],
        graphqlPaths: [],
        commonPaths: [],
        jsEndpoints: [
            { url: "/api/openapi.json" },
            { url: "/openapi.json" },
            { url: "/api/broken-openapi.json" },
            { url: "/api/openapi" },
            { url: "/api/not-openapi.json" },
            { url: "https://other.test/api/openapi.json" },
            { url: "/api/v1/users/123" },
        ],
        crawl: {
            links: [
                { to: "/swagger.json" },
                { to: "https://other.test/swagger.json" },
                { to: "/about" },
            ],
            forms: [{ action: "/api/api-docs" }, { action: "/login" }],
        },
        respectRobots: false,
        fetchPage: async (url, options = {}) => {
            requested.push({ url, method: options.method || "GET" });
            const parsed = new URL(url);
            const response = responses.get(parsed.pathname);
            if (response) {
                return {
                    status: response.status,
                    contentType: response.contentType || "application/json",
                    headers: {},
                    body: response.body,
                };
            }
            return { status: 404, contentType: "text/plain", headers: {}, body: "not found" };
        },
    });

    const byUrl = Object.fromEntries(inventory.openapi.map((entry) => [entry.url, entry]));
    assert.equal(inventory.openapi.length, 4);
    assert.equal(byUrl["https://example.test/openapi.json"].source, "path");
    assert.equal(byUrl["https://example.test/api/openapi.json"].source, "js");
    assert.equal(byUrl["https://example.test/swagger.json"].source, "crawl-link");
    assert.equal(byUrl["https://example.test/api/api-docs"].source, "crawl-form");
    assert.equal(
        requested.filter((entry) => entry.url === "https://example.test/openapi.json").length,
        1,
        "дубль spec URL не должен запрашиваться повторно"
    );
    assert.ok(
        requested.every((entry) => !entry.url.includes("other.test")),
        "внешние spec-URL не должны запрашиваться"
    );
    const findings = buildApiFindings(inventory);
    assert.equal(findings.length, 4);
    assert.ok(findings.every((finding) => /^api\.openapi\./.test(finding.id)));
});

test("discoverApi: robots disallow и лимит дополнительных spec-кандидатов", async () => {
    const requested = [];
    const manySpecs = {
        openapi: "3.0.3",
        info: { title: "Many", version: "1.0" },
        paths: { "/ping": { get: {} } },
    };
    const jsEndpoints = Array.from({ length: 15 }, (_, index) => ({
        url: `/api/openapi-${index}.json`,
    }));

    const skipped = await discoverApi({
        baseUrl: "https://example.test",
        specPaths: [],
        graphqlPaths: [],
        commonPaths: [],
        jsEndpoints: [{ url: "/api/openapi.json" }],
        crawl: { robots: { disallow: ["/api/openapi.json"] } },
        respectRobots: true,
        fetchPage: async (url, options = {}) => {
            requested.push({ url, method: options.method || "GET" });
            return { status: 200, contentType: "application/json", headers: {}, body: JSON.stringify(manySpecs) };
        },
    });
    assert.equal(skipped.openapi.length, 0);
    assert.ok(skipped.stats.skippedRobots >= 1);
    assert.ok(requested.every((entry) => !entry.url.includes("/api/openapi.json")));

    const limited = await discoverApi({
        baseUrl: "https://example.test",
        specPaths: [],
        graphqlPaths: [],
        commonPaths: [],
        jsEndpoints,
        respectRobots: false,
        fetchPage: async (url, options = {}) => {
            requested.push({ url, method: options.method || "GET" });
            const parsed = new URL(url);
            if (parsed.pathname.endsWith(".json")) {
                return { status: 200, contentType: "application/json", headers: {}, body: JSON.stringify(manySpecs) };
            }
            return { status: 404, contentType: "text/plain", headers: {}, body: "no" };
        },
    });
    assert.equal(limited.openapi.length, 10);
    assert.ok(limited.openapi.every((entry) => entry.source === "js"));
});

test("parseOpenApiSpec: requestBody через $ref, example-ключи, циклы и глубина", () => {
    const spec = {
        openapi: "3.0.3",
        info: { title: "Bodies", version: "1.0" },
        components: {
            schemas: {
                Profile: {
                    type: "object",
                    properties: {
                        bio: { type: "string" },
                        contact: {
                            type: "object",
                            properties: {
                                email: { type: "string" },
                                deeper: {
                                    type: "object",
                                    properties: { tooDeep: { type: "string" } },
                                },
                            },
                        },
                    },
                },
                User: {
                    type: "object",
                    properties: {
                        username: { type: "string" },
                        profile: { $ref: "#/components/schemas/Profile" },
                        node: { $ref: "#/components/schemas/Node" },
                    },
                    example: {
                        username: "alice",
                        password: "super-secret-example-value",
                    },
                },
                Node: {
                    type: "object",
                    properties: {
                        id: { type: "string" },
                        child: { $ref: "#/components/schemas/Node" },
                    },
                },
            },
            requestBodies: {
                CreateUser: {
                    content: {
                        "application/json": {
                            schema: { $ref: "#/components/schemas/User" },
                        },
                    },
                },
            },
        },
        paths: {
            "/users": {
                post: {
                    requestBody: { $ref: "#/components/requestBodies/CreateUser" },
                },
            },
            "/empty": {
                post: { requestBody: { content: {} } },
            },
        },
    };

    const parsed = parseOpenApiSpec(spec);
    const users = parsed.paths.find((entry) => entry.path === "/users");
    for (const name of ["username", "profile", "bio", "contact", "email", "node", "id", "child", "password"]) {
        assert.ok(users.parameters.includes(name), `нет параметра ${name}`);
    }
    assert.ok(!users.parameters.includes("tooDeep"), "глубокая вложенность должна ограничиваться");
    const serialized = JSON.stringify(parsed);
    assert.ok(!serialized.includes("super-secret-example-value"));
    assert.ok(!serialized.includes("alice"));
    const empty = parsed.paths.find((entry) => entry.path === "/empty");
    assert.deepEqual(empty.parameters, []);
});

test("parseOpenApiSpec: Swagger 2 body/formData и лимит полей schema", () => {
    const properties = {};
    for (let index = 0; index < 150; index += 1) {
        properties[`field_${index}`] = { type: "string" };
    }
    const spec = {
        swagger: "2.0",
        info: { title: "Legacy", version: "1.0" },
        definitions: {
            Item: {
                type: "object",
                properties: {
                    id: { type: "string" },
                    name: { type: "string" },
                    nested: { type: "object", properties: { code: { type: "string" } } },
                },
                example: { token: "secret-token-value" },
            },
            Wide: {
                type: "object",
                properties,
            },
        },
        paths: {
            "/upload": {
                post: {
                    parameters: [
                        { name: "file", in: "formData", type: "file" },
                        { name: "title", in: "formData", type: "string" },
                        { name: "payload", in: "body", schema: { $ref: "#/definitions/Item" } },
                    ],
                },
            },
            "/example-only": {
                post: {
                    parameters: [
                        {
                            name: "q",
                            in: "query",
                            schema: { type: "object", example: "not-an-object" },
                        },
                    ],
                },
            },
            "/wide": {
                post: {
                    parameters: [
                        { name: "payload", in: "body", schema: { $ref: "#/definitions/Wide" } },
                    ],
                },
            },
        },
    };

    const parsed = parseOpenApiSpec(spec);
    const upload = parsed.paths.find((entry) => entry.path === "/upload");
    for (const name of ["file", "title", "payload", "id", "name", "nested", "code", "token"]) {
        assert.ok(upload.parameters.includes(name), `нет параметра ${name}`);
    }
    const wide = parsed.paths.find((entry) => entry.path === "/wide");
    assert.ok(wide.parameters.length <= 101, "число полей schema должно ограничиваться");
    assert.ok(wide.parameters.length >= 50);
    const serialized = JSON.stringify(parsed);
    assert.ok(!serialized.includes("secret-token-value"));
    const exampleOnly = parsed.paths.find((entry) => entry.path === "/example-only");
    assert.deepEqual(exampleOnly.parameters, ["q"]);
});
