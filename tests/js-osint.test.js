import test from "node:test";
import assert from "node:assert/strict";
import {
    scanJsSecrets,
    extractSourceMapUrl,
    parseSourceMap,
} from "../lib/js-osint.js";

test("scanJsSecrets: известные форматы ключей маскируются и не содержат сырых значений", () => {
    const aws = "AKIAABCDEFGHIJKLMNOP";
    const github = `ghp_${"A1b2C3d4E5f6G7h8I9j0K1l2M3n4"}`;
    const slack = ["xoxb", "123456789012", "123456789012", "AbCdEfGhIjKlMnOpQrStUvWx"].join("-");
    const google = `AIza${"SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"}`;
    const content = [
        `aws = "${aws}";`,
        `github = "${github}";`,
        `slack = "${slack}";`,
        `google = "${google}";`,
        '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtestbody\n-----END RSA PRIVATE KEY-----',
    ].join("\n");

    const groups = scanJsSecrets(content);
    const byKind = Object.fromEntries(groups.map((group) => [group.kind, group]));

    for (const kind of ["aws", "github", "slack", "google", "private-key"]) {
        const group = byKind[kind];
        assert.ok(group, `нет группы ${kind}`);
        assert.equal(typeof group.type, "string");
        assert.ok(group.type.length > 0);
        assert.ok(["high", "critical"].includes(group.severity));
        assert.ok(Array.isArray(group.matches) && group.matches.length >= 1);
        assert.ok(group.matches.every((match) => match.includes("[redacted")));
    }

    const serialized = JSON.stringify(groups);
    for (const raw of [aws, github, slack, google, "MIIEowIBAAKCAQEAtestbody"]) {
        assert.ok(!serialized.includes(raw), `сырой секрет попал в результат: ${raw}`);
    }
});

test("scanJsSecrets: Telegram и Potential Key с высокой энтропией обнаруживаются", () => {
    const telegram = "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi";
    const content = [
        `const bot = "${telegram}";`,
        'const apiKey = "aZ9xQ2mN7pL4kR8tW1vB6yC3";',
    ].join("\n");

    const groups = scanJsSecrets(content);
    const telegramGroup = groups.find((group) => group.kind === "telegram");
    assert.ok(telegramGroup);
    assert.equal(telegramGroup.type, "Telegram Bot");
    assert.deepEqual(telegramGroup.matches, ["[redacted-telegram-token]"]);
    assert.equal(telegramGroup.severity, "high");

    const keyGroup = groups.find((group) => group.kind === "potential-key");
    assert.ok(keyGroup);
    assert.equal(keyGroup.type, "Potential Key");
    assert.ok(keyGroup.matches.some((match) => match.includes("[redacted]")));
    assert.ok(!JSON.stringify(groups).includes(telegram));
    assert.ok(!JSON.stringify(groups).includes("aZ9xQ2mN7pL4kR8tW1vB6yC3"));
});

test("scanJsSecrets: обычный текст, короткие ключи и низкая энтропия → пустой результат", () => {
    for (const content of [
        "",
        "const title = 'Hello world'; fetch('/api/v1/items');",
        'const apiKey = "short";',
        'const token = "aaaaaaaaaaaaaaaaaaaaaaaa";',
        "AKIA123",
        "ghp_short",
        "xoxb-short",
        "AIza123",
        "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END PUBLIC KEY-----",
        "123456789:" + "A".repeat(20),
    ]) {
        assert.deepEqual(scanJsSecrets(content), []);
    }
    for (const content of [null, undefined, 123, {}]) {
        assert.deepEqual(scanJsSecrets(content), []);
    }
});

test("scanJsSecrets: граница длины ключей и несколько ключей одного типа", () => {
    const tooShortAws = "AKIAABCDEFGHIJKLMNO";
    const okAws = "AKIAABCDEFGHIJKLMNOP";
    const tooShortGoogle = `AIza${"A".repeat(34)}`;
    const okGoogle = `AIza${"A".repeat(35)}`;
    const tooShortGithub = `ghp_${"A".repeat(19)}`;
    const okGithub = `ghp_${"A".repeat(20)}`;

    assert.deepEqual(scanJsSecrets(tooShortAws), []);
    assert.equal(scanJsSecrets(okAws).find((g) => g.kind === "aws").matches.length, 1);
    assert.deepEqual(scanJsSecrets(tooShortGoogle), []);
    assert.equal(scanJsSecrets(okGoogle).find((g) => g.kind === "google").matches.length, 1);
    assert.deepEqual(scanJsSecrets(tooShortGithub), []);
    assert.equal(scanJsSecrets(okGithub).find((g) => g.kind === "github").matches.length, 1);

    const content = `a="${okAws}"; b="${"AKIAZZZZZZZZZZZZZZZZ"}";`;
    const groups = scanJsSecrets(content);
    const awsGroup = groups.find((group) => group.kind === "aws");
    assert.equal(awsGroup.matches.length, 2);
    assert.ok(awsGroup.matches.every((match) => match.includes("[redacted")));
    assert.ok(!JSON.stringify(groups).includes("AKIAZZZZZZZZZZZZZZZZ"));
});

test("parseSourceMap: разбирает v3 sourcesContent и отдаёт исходники по отдельности", () => {
    const secret = "AKIAABCDEFGHIJKLMNOP";
    const map = {
        version: 3,
        file: "app.js",
        sources: ["webpack:///src/secret.js", "webpack:///src/api.js"],
        sourcesContent: [
            `const awsKey = "${secret}";`,
            'fetch("/api/v1/users");',
        ],
        mappings: "AAAA",
    };

    const parsed = parseSourceMap(JSON.stringify(map));
    assert.equal(parsed.truncated, false);
    assert.equal(parsed.sources.length, 2);
    assert.deepEqual(parsed.sources[0], {
        source: "webpack:///src/secret.js",
        content: `const awsKey = "${secret}";`,
    });
    assert.deepEqual(parsed.sources[1], {
        source: "webpack:///src/api.js",
        content: 'fetch("/api/v1/users");',
    });
    assert.equal(
        parsed.totalBytes,
        Buffer.byteLength(map.sourcesContent[0], "utf8") +
            Buffer.byteLength(map.sourcesContent[1], "utf8")
    );

    const groups = scanJsSecrets(parsed.sources[0].content);
    const aws = groups.find((group) => group.kind === "aws");
    assert.ok(aws);
    assert.deepEqual(aws.matches, ["[redacted-aws]"]);
    assert.ok(!JSON.stringify(groups).includes(secret));
    assert.ok(parsed.sources[1].content.includes('fetch("/api/v1/users")'));
});

test("parseSourceMap: битый JSON, не-v3, нет sourcesContent и мусорные значения безопасны", () => {
    const empty = { sources: [], totalBytes: 0, truncated: false };

    for (const input of [
        "",
        "{",
        "not json",
        "[]",
        "null",
        "123",
        null,
        undefined,
        42,
        {},
    ]) {
        assert.deepEqual(parseSourceMap(input), empty);
    }

    for (const map of [
        { version: 2, sources: ["a.js"], sourcesContent: ["x"] },
        { version: "3", sources: ["a.js"], sourcesContent: ["x"] },
        { version: 3, sources: ["a.js"] },
        { version: 3, sources: ["a.js"], sourcesContent: "x" },
        { version: 3, sources: "a.js", sourcesContent: ["x"] },
        { version: 3, sources: ["a.js"], sourcesContent: [] },
        { version: 3, sources: ["a.js"], sourcesContent: [""] },
        { version: 3, sources: ["a.js"], sourcesContent: ["   "] },
    ]) {
        assert.deepEqual(parseSourceMap(JSON.stringify(map)), empty);
    }

    const mixed = parseSourceMap(
        JSON.stringify({
            version: 3,
            sources: [123, null, "", "   ", "ok.js", "skip.js"],
            sourcesContent: [{}, "ignored", "ignored", "ignored", "fetch('/ok');", 42],
        })
    );
    assert.deepEqual(mixed, {
        sources: [{ source: "ok.js", content: "fetch('/ok');" }],
        totalBytes: Buffer.byteLength("fetch('/ok');", "utf8"),
        truncated: false,
    });
});

test("parseSourceMap: пустой sources, лимиты числа исходников и общего объёма", () => {
    const emptyMap = parseSourceMap(
        JSON.stringify({ version: 3, sources: [], sourcesContent: [] })
    );
    assert.deepEqual(emptyMap, { sources: [], totalBytes: 0, truncated: false });

    const makeMap = (contents) =>
        JSON.stringify({
            version: 3,
            sources: contents.map((_, index) => `src/${index}.js`),
            sourcesContent: contents,
        });

    const limitedCount = parseSourceMap(makeMap(["a", "b", "c"]), {
        maxSources: 2,
    });
    assert.equal(limitedCount.sources.length, 2);
    assert.equal(limitedCount.totalBytes, 2);
    assert.equal(limitedCount.truncated, true);

    const zeroSources = parseSourceMap(makeMap(["a"]), { maxSources: 0 });
    assert.deepEqual(zeroSources, { sources: [], totalBytes: 0, truncated: true });

    const limitedBytes = parseSourceMap(makeMap(["12345", "67890", "abc"]), {
        maxBytes: 10,
    });
    assert.equal(limitedBytes.sources.length, 2);
    assert.equal(limitedBytes.totalBytes, 10);
    assert.equal(limitedBytes.truncated, true);

    const exactBytes = parseSourceMap(makeMap(["12345"]), { maxBytes: 5 });
    assert.deepEqual(exactBytes, {
        sources: [{ source: "src/0.js", content: "12345" }],
        totalBytes: 5,
        truncated: false,
    });

    const tooBig = parseSourceMap(makeMap(["123456", "x"]), { maxBytes: 5 });
    assert.deepEqual(tooBig, { sources: [], totalBytes: 0, truncated: true });

    const defaults = parseSourceMap(makeMap(["ok"]), null);
    assert.equal(defaults.sources.length, 1);
});

test("parseSourceMap: Unicode и JSON escape-последовательности декодируются", () => {
    const rawJson =
        '{"version":3,"sources":["src/\\u0410.js"],"sourcesContent":["const greeting = \\"\\u041f\\u0440\\u0438\\u0432\\u0435\\u0442\\";\\nfetch(\\"/api/v1/users\\");"]}';
    const parsed = parseSourceMap(rawJson);
    assert.equal(parsed.sources.length, 1);
    assert.equal(parsed.sources[0].source, "src/А.js");
    assert.equal(
        parsed.sources[0].content,
        'const greeting = "Привет";\nfetch("/api/v1/users");'
    );
    assert.equal(
        parsed.totalBytes,
        Buffer.byteLength(parsed.sources[0].content, "utf8")
    );
    assert.ok(parsed.totalBytes > parsed.sources[0].content.length);
});

test("extractSourceMapUrl: относительный путь, корень, блочный комментарий, query", () => {
    const script = "https://app.example.com/static/js/app.js";
    assert.equal(
        extractSourceMapUrl("code\n//# sourceMappingURL=app.js.map", script),
        "https://app.example.com/static/js/app.js.map"
    );
    assert.equal(
        extractSourceMapUrl("//# sourceMappingURL=/maps/app.js.map", script),
        "https://app.example.com/maps/app.js.map"
    );
    assert.equal(
        extractSourceMapUrl("/*# sourceMappingURL = app.js.map */", script),
        "https://app.example.com/static/js/app.js.map"
    );
    assert.equal(
        extractSourceMapUrl("//# sourceMappingURL=app.js.map?v=2&x=1", script),
        "https://app.example.com/static/js/app.js.map?v=2&x=1"
    );
    assert.equal(
        extractSourceMapUrl(
            "//# sourceMappingURL=https://app.example.com/assets/app.map",
            script
        ),
        "https://app.example.com/assets/app.map"
    );
    assert.equal(
        extractSourceMapUrl("/*# sourceMappingURL=\"app.js.map\" */", script),
        "https://app.example.com/static/js/app.js.map"
    );
    assert.equal(
        extractSourceMapUrl(
            "//# sourceMappingURL=old.map\n/*# sourceMappingURL=new.map */",
            script
        ),
        "https://app.example.com/static/js/new.map"
    );
});

test("extractSourceMapUrl: data:, внешние URL, невалидные значения и отсутствие директивы → null", () => {
    const script = "https://app.example.com/static/app.js";
    for (const content of [
        "",
        "//# sourceMappingURL=",
        "//# sourceMappingURL=data:application/json;base64,eyJ2ZXJzaW9uIjozfQ==",
        "//# sourceMappingURL=https://cdn.other.com/app.js.map",
        "//# sourceMappingURL=//cdn.other.com/app.js.map",
        "//# sourceMappingURL=http://[broken",
        "/*# sourceMappingURL=https://evil.test/app.map */",
        "//# sourceMappingURL=has space.map",
        "// sourceMappingURL=app.js.map",
        "const map = 'app.js.map';",
    ]) {
        assert.equal(extractSourceMapUrl(content, script), null, content);
    }
    assert.equal(extractSourceMapUrl("//# sourceMappingURL=app.js.map", "not a url"), null);
    assert.equal(extractSourceMapUrl("//# sourceMappingURL=app.js.map", "ftp://example.com/app.js"), null);
    assert.equal(extractSourceMapUrl(null, script), null);
    assert.equal(extractSourceMapUrl("//# sourceMappingURL=app.js.map", null), null);
});
