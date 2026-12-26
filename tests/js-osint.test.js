import test from "node:test";
import assert from "node:assert/strict";
import { scanJsSecrets, extractSourceMapUrl } from "../lib/js-osint.js";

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
