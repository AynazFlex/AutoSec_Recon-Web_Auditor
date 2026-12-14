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

export function createVulnerableFixtureServer() {
    return http.createServer((req, res) => {
        const url = new URL(req.url || "/", "http://127.0.0.1");
        const pathname = url.pathname;

        if (pathname === "/") {
            res.writeHead(200, {
                "content-type": "text/html; charset=utf-8",
                "set-cookie": "session=fixture; Path=/",
            });
            res.end(
                page(
                    '<a href="/search?q=hello">Search</a> ' +
                        '<a href="/item?id=1&submit=1">Item</a>'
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
