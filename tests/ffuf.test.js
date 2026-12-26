import test from "node:test";
import assert from "node:assert/strict";
import {
    parseFfufJson,
    normalizeFfufExtensions,
    formatExtensionArg,
    buildFfufArgs,
} from "../lib/ffuf.js";

test("parseFfufJson разбирает результаты и оставляет только безопасные поля", () => {
    const payload = JSON.stringify({
        results: [
            {
                input: { FFUFHASH: "abc123", FUZZ: "admin" },
                position: 1,
                status: 200,
                length: 1234,
                words: 120,
                lines: 30,
                "content-type": "text/html; charset=utf-8",
                redirectlocation: "",
                duration: 12_500_000,
                url: "https://example.com/admin",
                body: "<html>secret body</html>",
                header: "Set-Cookie: session=secret",
            },
            {
                input: { FUZZ: "backup.zip" },
                position: 2,
                status: "302",
                length: "0",
                words: "0",
                lines: "0",
                "content-type": "text/plain",
                redirectlocation: "/login",
                duration: 450_000,
                url: "https://example.com/backup.zip",
            },
        ],
    });

    const results = parseFfufJson(payload);
    assert.deepEqual(results, [
        {
            url: "https://example.com/admin",
            status: 200,
            length: 1234,
            redirectLocation: "",
            contentType: "text/html; charset=utf-8",
            words: 120,
            lines: 30,
            durationMs: 12.5,
            input: { FFUFHASH: "abc123", FUZZ: "admin" },
            position: 1,
        },
        {
            url: "https://example.com/backup.zip",
            status: 302,
            length: 0,
            redirectLocation: "/login",
            contentType: "text/plain",
            words: 0,
            lines: 0,
            durationMs: 0.45,
            input: { FUZZ: "backup.zip" },
            position: 2,
        },
    ]);
    assert.ok(!JSON.stringify(results).includes("secret"));
});

test("parseFfufJson на пустых и битых данных возвращает пустой массив", () => {
    for (const input of [
        "",
        "   ",
        null,
        undefined,
        "{not json",
        "[]",
        JSON.stringify({}),
        JSON.stringify({ results: null }),
        JSON.stringify({ results: {} }),
        JSON.stringify({ results: "not-array" }),
        JSON.stringify({ results: [null, 42, "str"] }),
        JSON.stringify({
            results: [
                { url: "", status: 200 },
                { url: "ftp://example.com/file", status: 200 },
                { url: "javascript:alert(1)", status: 200 },
                { url: "not-a-url", status: 200 },
                { status: 200 },
            ],
        }),
    ]) {
        assert.deepEqual(parseFfufJson(input), []);
    }
});

test("parseFfufJson отбрасывает невалидные URL и не падает на смешанном вводе", () => {
    const payload = JSON.stringify({
        results: [
            { url: "ftp://example.com/a", status: 200 },
            { url: "", status: 200 },
            { url: "https://example.com/ok", status: "201", length: "42" },
        ],
    });
    const results = parseFfufJson(payload);
    assert.equal(results.length, 1);
    assert.equal(results[0].url, "https://example.com/ok");
    assert.equal(results[0].status, 201);
    assert.equal(results[0].length, 42);
});

test("parseFfufJson дедуплицирует URL и соблюдает maxResults", () => {
    const payload = JSON.stringify({
        results: [
            { url: "https://example.com/a", status: 200, position: 1 },
            { url: "https://example.com/a", status: 403, position: 2 },
            { url: "https://example.com/b", status: 200, position: 3 },
            { url: "https://example.com/c", status: 200, position: 4 },
        ],
    });

    const all = parseFfufJson(payload);
    assert.deepEqual(
        all.map((entry) => entry.url),
        [
            "https://example.com/a",
            "https://example.com/b",
            "https://example.com/c",
        ]
    );
    assert.equal(all[0].status, 200);

    const limited = parseFfufJson(payload, { maxResults: 2 });
    assert.deepEqual(
        limited.map((entry) => entry.url),
        ["https://example.com/a", "https://example.com/b"]
    );

    assert.deepEqual(parseFfufJson(payload, { maxResults: 0 }), []);
});

test("normalizeFfufExtensions нормализует и ограничивает список", () => {
    assert.deepEqual(
        normalizeFfufExtensions([".PHP", "bak", "php", "bad/ext", ""]),
        ["php", "bak"]
    );
    assert.deepEqual(normalizeFfufExtensions(".txt, .TXT, old"), [
        "txt",
        "old",
    ]);
    assert.deepEqual(normalizeFfufExtensions(null), []);
    assert.deepEqual(normalizeFfufExtensions([123, "a".repeat(11), "ok"]), [
        "ok",
    ]);

    const many = Array.from({ length: 25 }, (_, index) => `e${index}`);
    assert.equal(normalizeFfufExtensions(many).length, 20);
});

test("formatExtensionArg и buildFfufArgs добавляют -e только при расширениях", () => {
    assert.equal(formatExtensionArg([".PHP", "bak"]), ".php,.bak");
    assert.equal(formatExtensionArg([]), "");

    const base = {
        url: "https://example.com/FUZZ",
        wordlist: "/tmp/words.txt",
        threads: 10,
        rate: 20,
        timeoutSeconds: 5,
        authArgs: ["-H", "X-Test: 1"],
        outputPath: "/tmp/ffuf.json",
    };

    const withoutExtensions = buildFfufArgs(base);
    assert.deepEqual(withoutExtensions, [
        "-u",
        "https://example.com/FUZZ",
        "-w",
        "/tmp/words.txt",
        "-t",
        "10",
        "-rate",
        "20",
        "-timeout",
        "5",
        "-mc",
        "200,204,301,302,401,403",
        "-H",
        "X-Test: 1",
        "-o",
        "/tmp/ffuf.json",
        "-of",
        "json",
        "-s",
    ]);
    assert.ok(!withoutExtensions.includes("-e"));

    const withExtensions = buildFfufArgs({
        ...base,
        extensions: [".PHP", "bak"],
    });
    const index = withExtensions.indexOf("-e");
    assert.ok(index >= 0);
    assert.equal(withExtensions[index + 1], ".php,.bak");
    assert.ok(withExtensions.includes("-H"));
    assert.ok(withExtensions.includes("-s"));
});
