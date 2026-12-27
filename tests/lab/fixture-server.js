/**
 * L4.2: офлайн-фикстура для E2E-теста сканера.
 *
 * Мини-приложение повторяет свойства уязвимого стенда, но не требует Docker:
 * отсутствует CSP, cookie без флагов, query-параметр отражается без
 * экранирования, а подстановка кавычки в `id` даёт SQL-ошибку. Все запросы
 * идут только на 127.0.0.1.
 */

import http from "node:http";

const SQL_ERROR =
    "<html><body><b>Fatal error</b>: You have an error in your SQL syntax; " +
    "check the manual that corresponds to your MySQL server version</body></html>";

function page(body) {
    return `<html><body>${body}</body></html>`;
}

const OPENAPI_SPEC = {
    openapi: "3.0.3",
    info: {
        title: "Fixture API",
        version: "1.0.0",
    },
    paths: {
        "/api/v1/users": {
            get: {
                summary: "List users",
                parameters: [
                    {
                        name: "limit",
                        in: "query",
                        required: false,
                        schema: { type: "integer" },
                    },
                ],
                responses: {
                    200: {
                        description: "OK",
                    },
                },
            },
            post: {
                summary: "Create user",
                requestBody: {
                    required: true,
                    content: {
                        "application/json": {
                            schema: {
                                type: "object",
                                properties: {
                                    name: { type: "string" },
                                    email: { type: "string" },
                                },
                            },
                        },
                    },
                },
                responses: {
                    201: {
                        description: "Created",
                    },
                },
            },
        },
    },
};

const GRAPHQL_SCHEMA = {
    data: {
        __schema: {
            queryType: {
                name: "Query",
                fields: [
                    { name: "users", args: [] },
                    { name: "user", args: [{ name: "id" }] },
                ],
            },
            mutationType: {
                name: "Mutation",
                fields: [{ name: "createUser", args: [{ name: "name" }] }],
            },
            subscriptionType: null,
            types: [{ name: "Query" }, { name: "Mutation" }, { name: "User" }],
        },
    },
};

export function createVulnerableFixtureServer() {
    return http.createServer((req, res) => {
        const url = new URL(req.url || "/", "http://127.0.0.1");
        const pathname = url.pathname;

        if (pathname === "/") {
            res.writeHead(200, {
                "content-type": "text/html; charset=utf-8",
                "x-powered-by": "Express",
                "set-cookie": "session=fixture; Path=/",
            });
            res.end(
                page(
                    '<a href="/search?q=hello">Search</a> ' +
                        '<a href="/item?id=1&submit=1">Item</a> ' +
                        '<script src="/assets/app.js"></script>'
                )
            );
            return;
        }

        if (pathname === "/search") {
            const query = url.searchParams.get("q") || "";
            res.writeHead(200, {
                "content-type": "text/html; charset=utf-8",
            });
            res.end(page(`<div id="result">${query}</div>`));
            return;
        }

        if (pathname === "/item") {
            const id = url.searchParams.get("id") || "";
            if (id.includes("'") || id.includes('"')) {
                res.writeHead(500, {
                    "content-type": "text/html; charset=utf-8",
                });
                res.end(SQL_ERROR);
                return;
            }
            res.writeHead(200, {
                "content-type": "text/html; charset=utf-8",
            });
            res.end(page(`<div id="item">Item ${id}</div>`));
            return;
        }

        if (pathname === "/robots.txt") {
            res.writeHead(200, { "content-type": "text/plain" });
            res.end("User-agent: *\nAllow: /\n");
            return;
        }

        if (pathname === "/openapi.json") {
            res.writeHead(200, {
                "content-type": "application/json; charset=utf-8",
            });
            res.end(JSON.stringify(OPENAPI_SPEC));
            return;
        }

        if (pathname === "/graphql") {
            if (
                req.method === "GET" &&
                url.searchParams.has("query")
            ) {
                res.writeHead(200, {
                    "content-type": "application/json; charset=utf-8",
                });
                res.end(JSON.stringify(GRAPHQL_SCHEMA));
                return;
            }
            res.writeHead(400, {
                "content-type": "application/json; charset=utf-8",
            });
            res.end(
                JSON.stringify({
                    errors: [{ message: "GET query required" }],
                })
            );
            return;
        }

        if (pathname === "/assets/app.js") {
            res.writeHead(200, {
                "content-type": "application/javascript; charset=utf-8",
            });
            res.end(
                'fetch("/api/v1/users");\n' +
                    'import("/static/chunks/fixture-lazy.js");\n' +
                    "//# sourceMappingURL=/assets/app.js.map\n"
            );
            return;
        }

        if (pathname === "/assets/app.js.map") {
            res.writeHead(200, {
                "content-type": "application/json; charset=utf-8",
            });
            res.end(
                JSON.stringify({
                    version: 3,
                    sources: [
                        "webpack:///src/config.js",
                        "webpack:///src/api.js",
                    ],
                    sourcesContent: [
                        'const awsKey = "AKIAFIXTURESECRET123";',
                        'fetch("/api/v2/map-users");',
                    ],
                    mappings: "",
                })
            );
            return;
        }

        if (pathname === "/api/v1/users") {
            if (req.method === "OPTIONS") {
                res.writeHead(204, {
                    allow: "GET, POST, OPTIONS",
                });
                res.end();
                return;
            }
            if (req.method === "GET") {
                res.writeHead(200, {
                    "content-type": "application/json; charset=utf-8",
                });
                res.end(
                    JSON.stringify({
                        users: [{ id: 1, name: "Fixture User" }],
                    })
                );
                return;
            }
            res.writeHead(405, {
                allow: "GET, POST, OPTIONS",
                "content-type": "application/json; charset=utf-8",
            });
            res.end(JSON.stringify({ error: "method not allowed" }));
            return;
        }

        res.writeHead(404, { "content-type": "text/plain" });
        res.end("not found");
    });
}

export function listen(server) {
    return new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(0, "127.0.0.1", () => {
            resolve(server.address().port);
        });
    });
}

export function close(server) {
    return new Promise((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
    });
}
