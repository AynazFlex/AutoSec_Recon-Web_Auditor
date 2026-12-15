import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import {
    createHttpClient,
    createRateLimiter,
    DEFAULT_MAX_BODY_BYTES,
    SAFE_METHODS,
} from "../lib/http.js";
import { authAllowedForUrl } from "../lib/auth.js";
import { createScope } from "../lib/scope.js";

function listen(server, host) {
    return new Promise((resolve, reject) => {
        server.once("error", reject);
        const onListening = () => resolve(server.address().port);
        if (host) server.listen(0, host, onListening);
        else server.listen(0, onListening);
    });
}

function close(server) {
    return new Promise((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
    });
}

function loopbackScope() {
    return createScope({ domain: "127.0.0.1" });
}

test("клиент отправляет запрос и учётные данные в scope", async () => {
    let seen = null;
    const server = http.createServer((req, res) => {
        seen = {
            cookie: req.headers.cookie,
            authorization: req.headers.authorization,
        };
        res.end("ok");
    });
    const port = await listen(server, "127.0.0.1");

    try {
        const client = createHttpClient({
            scope: loopbackScope(),
            auth: { Cookie: "session=secret", Authorization: "Bearer token" },
            rate: 0,
            allowInsecureHttp: true,
        });

        const response = await client.get(`http://127.0.0.1:${port}/`);

        assert.equal(response.status, 200);
        assert.equal(response.data, "ok");
        assert.deepEqual(seen, {
            cookie: "session=secret",
            authorization: "Bearer token",
        });
        assert.deepEqual([...SAFE_METHODS], ["GET", "HEAD", "OPTIONS"]);
    } finally {
        await close(server);
    }
});

test("authAllowedForUrl: strict TLS для HTTPS и явный opt-in для HTTP/lenient", () => {
    assert.equal(authAllowedForUrl("https://example.test/", {}), true);
    assert.equal(
        authAllowedForUrl("https://example.test/", { tlsMode: "lenient" }),
        false
    );
    assert.equal(
        authAllowedForUrl("https://example.test/", {
            tlsMode: "lenient",
            allowInsecureAuth: true,
        }),
        true
    );
    assert.equal(
        authAllowedForUrl("https://example.test/", {
            tlsMode: "lenient",
            profile: { allowInsecureTls: true },
        }),
        true
    );
    assert.equal(
        authAllowedForUrl("http://example.test/", { tlsMode: "strict" }),
        false
    );
    assert.equal(
        authAllowedForUrl("http://example.test/", {
            tlsMode: "strict",
            allowInsecureAuth: true,
            profile: { allowInsecureTls: true },
        }),
        false,
        "strict/lenient TLS не разрешают auth по plain HTTP"
    );
    assert.equal(
        authAllowedForUrl("http://example.test/", {
            allowInsecureHttp: true,
        }),
        true
    );
    assert.equal(
        authAllowedForUrl("http://example.test/", {
            profile: { allowInsecureHttp: true },
        }),
        true
    );
});

test("auth не уходит по plain HTTP без явного opt-in", async () => {
    let seen = null;
    const server = http.createServer((req, res) => {
        seen = {
            cookie: req.headers.cookie ?? null,
            authorization: req.headers.authorization ?? null,
        };
        res.end("ok");
    });
    const port = await listen(server, "127.0.0.1");

    try {
        const client = createHttpClient({
            scope: loopbackScope(),
            auth: {
                Cookie: "session=secret",
                Authorization: "Bearer token",
            },
            rate: 0,
        });

        await client.get(`http://127.0.0.1:${port}/`);
        assert.deepEqual(seen, { cookie: null, authorization: null });
    } finally {
        await close(server);
    }
});

test("allowInsecureHttp разрешает auth по plain HTTP", async () => {
    let seenCookie = null;
    const server = http.createServer((req, res) => {
        seenCookie = req.headers.cookie ?? null;
        res.end("ok");
    });
    const port = await listen(server, "127.0.0.1");

    try {
        const client = createHttpClient({
            scope: loopbackScope(),
            auth: { Cookie: "session=secret" },
            rate: 0,
            tls: "lenient",
            allowInsecureAuth: true,
            allowInsecureHttp: true,
        });

        await client.get(`http://127.0.0.1:${port}/`);
        assert.equal(seenCookie, "session=secret");
    } finally {
        await close(server);
    }
});

test("запрос вне scope блокируется до соединения", async () => {
    let hits = 0;
    const server = http.createServer((req, res) => {
        hits += 1;
        res.end("secret");
    });
    const port = await listen(server, "127.0.0.1");

    try {
        // 127.0.0.1 не входит в scope — только localhost.
        const client = createHttpClient({
            scope: createScope({ domain: "localhost" }),
            auth: { Cookie: "session=secret" },
            rate: 0,
        });

        await assert.rejects(
            () => client.get(`http://127.0.0.1:${port}/`),
            (err) => err.code === "ERR_OUT_OF_SCOPE"
        );
        assert.equal(hits, 0, "соединение не должно устанавливаться");
    } finally {
        await close(server);
    }
});

test("URL с userinfo не обходит scope", async () => {
    let hits = 0;
    const server = http.createServer((req, res) => {
        hits += 1;
        res.end("secret");
    });
    const port = await listen(server, "127.0.0.1");

    try {
        const client = createHttpClient({
            scope: createScope({ domain: "localhost" }),
            auth: { Cookie: "session=secret" },
            rate: 0,
        });

        await assert.rejects(
            () => client.get(`http://localhost@127.0.0.1:${port}/`),
            (err) => err.code === "ERR_OUT_OF_SCOPE"
        );
        assert.equal(hits, 0, "hostname должен определяться как 127.0.0.1");
    } finally {
        await close(server);
    }
});

test("редирект вне scope не утекает учётными данными", async () => {
    const evilHits = [];
    const evil = http.createServer((req, res) => {
        evilHits.push({ url: req.url, cookie: req.headers.cookie });
        res.end("evil");
    });
    const evilPort = await listen(evil, "127.0.0.1");

    let targetHits = 0;
    const target = http.createServer((req, res) => {
        targetHits += 1;
        res.writeHead(302, { Location: `http://127.0.0.1:${evilPort}/steal` });
        res.end();
    });
    // Все интерфейсы, чтобы target был доступен по hostname localhost.
    const targetPort = await listen(target);

    try {
        const client = createHttpClient({
            scope: createScope({ domain: "localhost" }),
            auth: { Cookie: "session=secret" },
            rate: 0,
        });

        await assert.rejects(
            () => client.get(`http://localhost:${targetPort}/`),
            (err) => err.code === "ERR_OUT_OF_SCOPE"
        );
        assert.equal(targetHits, 1, "первый hop прошёл в scope");
        assert.equal(evilHits.length, 0, "внешний хост не получал запросов");
    } finally {
        await close(target);
        await close(evil);
    }
});

test("редирект внутри scope следует и сохраняет учётные данные", async () => {
    let finalCookie = null;
    const server = http.createServer((req, res) => {
        if (req.url === "/start") {
            res.writeHead(302, { Location: "/final" });
            res.end();
            return;
        }
        finalCookie = req.headers.cookie;
        res.end("done");
    });
    const port = await listen(server, "127.0.0.1");

    try {
        const client = createHttpClient({
            scope: loopbackScope(),
            auth: { Cookie: "session=secret" },
            rate: 0,
            allowInsecureHttp: true,
        });

        const response = await client.get(`http://127.0.0.1:${port}/start`);

        assert.equal(response.status, 200);
        assert.equal(response.data, "done");
        assert.equal(finalCookie, "session=secret");
    } finally {
        await close(server);
    }
});

test("клиент останавливается на лимите редиректов", async () => {
    const server = http.createServer((req, res) => {
        res.writeHead(302, { Location: req.url });
        res.end();
    });
    const port = await listen(server, "127.0.0.1");

    try {
        const client = createHttpClient({
            scope: loopbackScope(),
            rate: 0,
            maxRedirects: 3,
        });

        await assert.rejects(
            () => client.get(`http://127.0.0.1:${port}/`),
            (err) => err.code === "ERR_TOO_MANY_REDIRECTS"
        );
    } finally {
        await close(server);
    }
});

test("followRedirects:false возвращает редирект без перехода", async () => {
    const hits = [];
    const server = http.createServer((req, res) => {
        hits.push(req.url);
        if (req.url === "/start") {
            res.writeHead(302, {
                Location: "https://outside.invalid/",
            });
            res.end();
            return;
        }
        res.end("should not happen");
    });
    const port = await listen(server, "127.0.0.1");

    try {
        const client = createHttpClient({
            scope: loopbackScope(),
            rate: 0,
        });

        const response = await client.get(
            `http://127.0.0.1:${port}/start`,
            { followRedirects: false }
        );

        assert.equal(response.status, 302);
        assert.equal(response.headers.location, "https://outside.invalid/");
        assert.deepEqual(hits, ["/start"], "внешний редирект не выполняется");
    } finally {
        await close(server);
    }
});

test("safe mode запрещает небезопасные методы", async () => {
    let received = null;
    const server = http.createServer((req, res) => {
        received = req.method;
        res.end("ok");
    });
    const port = await listen(server, "127.0.0.1");

    try {
        const client = createHttpClient({ scope: loopbackScope(), rate: 0 });

        await assert.rejects(
            () =>
                client.request(`http://127.0.0.1:${port}/`, {
                    method: "POST",
                    data: "x",
                }),
            (err) => err.code === "ERR_METHOD_NOT_ALLOWED"
        );
        assert.equal(received, null, "POST не должен дойти до сервера");

        await assert.rejects(
            () => client.request(`http://127.0.0.1:${port}/`, { method: "DELETE" }),
            (err) => err.code === "ERR_METHOD_NOT_ALLOWED"
        );
        assert.equal(received, null, "DELETE не должен дойти до сервера");

        await client.get(`http://127.0.0.1:${port}/`);
        assert.equal(received, "GET", "GET разрешён");
    } finally {
        await close(server);
    }
});

test("safeMode:false разрешает небезопасные методы", async () => {
    let received = null;
    const server = http.createServer((req, res) => {
        received = req.method;
        res.end("ok");
    });
    const port = await listen(server, "127.0.0.1");

    try {
        const client = createHttpClient({
            scope: loopbackScope(),
            rate: 0,
            safeMode: false,
        });

        await client.request(`http://127.0.0.1:${port}/`, {
            method: "POST",
            data: "x",
        });
        assert.equal(received, "POST");
    } finally {
        await close(server);
    }
});

test("лимитер отклоняет превышение rate limit", () => {
    const limiter = createRateLimiter({ rate: 0.001, burst: 1 });

    assert.equal(limiter.rate, 0.001);
    assert.equal(limiter.burst, 1);

    const first = limiter.consume();
    assert.equal(first.allowed, true, "первый запрос в пределах burst");

    const second = limiter.consume();
    assert.equal(second.allowed, false, "лимит исчерпан");
    assert.ok(second.retryAfterMs > 0, "нужно ждать пополнения");

    // Лимит можно отключить.
    const disabled = createRateLimiter({ rate: 0 });
    for (let i = 0; i < 100; i += 1) {
        assert.equal(disabled.consume().allowed, true);
    }
});

test("клиент выдерживает паузы при превышении rate limit", async () => {
    const server = http.createServer((req, res) => {
        res.end("ok");
    });
    const port = await listen(server, "127.0.0.1");

    try {
        const client = createHttpClient({
            scope: loopbackScope(),
            rate: 5,
            burst: 1,
            timeoutMs: 5000,
        });

        const started = Date.now();
        for (let i = 0; i < 3; i += 1) {
            const response = await client.get(`http://127.0.0.1:${port}/`);
            assert.equal(response.status, 200);
        }
        const elapsed = Date.now() - started;

        // rate=5/с при burst=1: 1-й запрос мгновенно, 2-й и 3-й ждут ~200мс.
        assert.ok(
            elapsed >= 300,
            `прошло ${elapsed}мс, ожидалось >= 300мс (throttle rate limit)`
        );
    } finally {
        await close(server);
    }
});

test("клиент отклоняет ответ крупнее лимита", async () => {
    const server = http.createServer((req, res) => {
        res.end("x".repeat(5000));
    });
    const port = await listen(server, "127.0.0.1");

    try {
        const client = createHttpClient({
            scope: loopbackScope(),
            rate: 0,
            maxBodyBytes: 1000,
        });

        await assert.rejects(
            () => client.get(`http://127.0.0.1:${port}/`),
            (err) => err.code === "ERR_BODY_TOO_LARGE"
        );
    } finally {
        await close(server);
    }
});

test("клиент применяет лимит тела по умолчанию", async () => {
    const server = http.createServer((req, res) => {
        res.end(Buffer.alloc(DEFAULT_MAX_BODY_BYTES + 1, "x"));
    });
    const port = await listen(server, "127.0.0.1");

    try {
        const client = createHttpClient({
            scope: loopbackScope(),
            rate: 0,
        });

        await assert.rejects(
            () => client.get(`http://127.0.0.1:${port}/`),
            (err) => err.code === "ERR_BODY_TOO_LARGE"
        );
    } finally {
        await close(server);
    }
});

test("клиент применяет timeout", async () => {
    const server = http.createServer((req, res) => {
        setTimeout(() => res.end("late"), 300);
    });
    const port = await listen(server, "127.0.0.1");

    try {
        const client = createHttpClient({
            scope: loopbackScope(),
            rate: 0,
            timeoutMs: 50,
        });

        await assert.rejects(
            () => client.get(`http://127.0.0.1:${port}/`),
            (err) => /timeout/i.test(String(err.message))
        );
    } finally {
        await close(server);
    }
});

test("auth-профили изолированы и не смешиваются с default auth", async () => {
    const seen = [];
    const server = http.createServer((req, res) => {
        seen.push({
            cookie: req.headers.cookie ?? null,
            authorization: req.headers.authorization ?? null,
        });
        res.end("ok");
    });
    const port = await listen(server, "127.0.0.1");

    try {
        const client = createHttpClient({
            scope: loopbackScope(),
            auth: { Cookie: "session=default" },
            authProfiles: {
                guest: {},
                user: { headers: { Cookie: "session=user" } },
                admin: {
                    headers: {
                        Cookie: "session=admin",
                        Authorization: "Bearer admin",
                    },
                },
            },
            rate: 0,
            allowInsecureHttp: true,
        });
        const url = `http://127.0.0.1:${port}/`;

        await client.get(url, { profile: "guest" });
        await client.get(url, { profile: "user" });
        await client.get(url, { profile: "admin" });

        assert.deepEqual(seen, [
            { cookie: null, authorization: null },
            { cookie: "session=user", authorization: null },
            { cookie: "session=admin", authorization: "Bearer admin" },
        ]);
    } finally {
        await close(server);
    }
});

test("неизвестный профиль отклоняется без запроса к серверу", async () => {
    let hits = 0;
    const server = http.createServer((req, res) => {
        hits += 1;
        res.end("ok");
    });
    const port = await listen(server, "127.0.0.1");

    try {
        const client = createHttpClient({
            scope: loopbackScope(),
            authProfiles: { user: { Cookie: "session=user" } },
            rate: 0,
        });

        await assert.rejects(
            () =>
                client.get(`http://127.0.0.1:${port}/`, {
                    profile: "admin",
                }),
            (err) => err.code === "ERR_UNKNOWN_PROFILE"
        );
        assert.equal(hits, 0, "запрос не должен уходить на сервер");
    } finally {
        await close(server);
    }
});

test("профиль может явно разрешить auth по plain HTTP", async () => {
    const seen = [];
    const server = http.createServer((req, res) => {
        seen.push(req.headers.cookie ?? null);
        res.end("ok");
    });
    const port = await listen(server, "127.0.0.1");

    try {
        const client = createHttpClient({
            scope: loopbackScope(),
            authProfiles: {
                strict: { headers: { Cookie: "strict=1" } },
                insecure: {
                    headers: { Cookie: "insecure=1" },
                    allowInsecureHttp: true,
                },
            },
            rate: 0,
        });
        const url = `http://127.0.0.1:${port}/`;

        await client.get(url, { profile: "strict" });
        await client.get(url, { profile: "insecure" });

        assert.deepEqual(seen, [null, "insecure=1"]);
    } finally {
        await close(server);
    }
});

test("defaultProfile задаёт профиль для запросов без явного имени", async () => {
    const seen = [];
    const server = http.createServer((req, res) => {
        seen.push(req.headers.cookie ?? null);
        res.end("ok");
    });
    const port = await listen(server, "127.0.0.1");

    try {
        const client = createHttpClient({
            scope: loopbackScope(),
            auth: { Cookie: "session=default" },
            authProfiles: {
                user: { headers: { Cookie: "session=user" } },
            },
            defaultProfile: "user",
            rate: 0,
            allowInsecureHttp: true,
        });

        await client.get(`http://127.0.0.1:${port}/`);
        assert.deepEqual(seen, ["session=user"]);
    } finally {
        await close(server);
    }
});
