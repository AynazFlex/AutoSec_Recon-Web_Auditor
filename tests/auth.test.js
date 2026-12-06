import test from "node:test";
import assert from "node:assert/strict";
import {
    normalizeAuth,
    buildAuthHeaders,
    buildAuthHeaderArgs,
} from "../lib/auth.js";

test("normalizeAuth удаляет переводы строк и небезопасные заголовки", () => {
    const auth = normalizeAuth({
        cookie: " session=abc\r\nInjected: yes ",
        headers: {
            Authorization: " Bearer token ",
            "X-Bad\nName": "value",
            "X-Test": "ok\r\nX-Evil: 1",
        },
    });

    assert.equal(auth.cookie, "session=abcInjected: yes");
    assert.deepEqual(auth.headers, {
        Authorization: "Bearer token",
        "X-Test": "okX-Evil: 1",
    });
});

test("normalizeAuth сохраняет opt-in для auth при lenient TLS", () => {
    assert.equal(normalizeAuth({}).allowInsecureTls, false);
    assert.equal(
        normalizeAuth({ allowInsecureTls: true }).allowInsecureTls,
        true
    );
    assert.equal(
        normalizeAuth({ allowInsecureTls: "yes" }).allowInsecureTls,
        false
    );
});

test("buildAuthHeaders объединяет cookie и базовые заголовки", () => {
    const headers = buildAuthHeaders(
        { cookie: "session=abc", headers: { Authorization: "Bearer t" } },
        { "User-Agent": "scanner", Cookie: "theme=dark" }
    );

    assert.equal(headers["User-Agent"], "scanner");
    assert.equal(headers.Authorization, "Bearer t");
    assert.equal(headers.Cookie, "theme=dark; session=abc");
});

test("buildAuthHeaderArgs формирует аргументы ffuf", () => {
    const args = buildAuthHeaderArgs({
        cookie: "session=abc",
        headers: { Authorization: "Bearer t" },
    });

    assert.deepEqual(args, [
        "-H",
        "Authorization: Bearer t",
        "-H",
        "Cookie: session=abc",
    ]);
});

test("buildAuthHeaders не добавляет пустые значения", () => {
    const headers = buildAuthHeaders({ cookie: "  ", headers: {} });
    assert.deepEqual(headers, {});
    assert.deepEqual(buildAuthHeaderArgs({}), []);
});
