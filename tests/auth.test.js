import test from "node:test";
import assert from "node:assert/strict";
import {
    normalizeAuth,
    normalizeAuthProfile,
    buildAuthHeaders,
    buildAuthHeaderArgs,
    buildFfufAuthArgs,
    getAuthProfiles,
    resolveAuthProfile,
    compareRoleResponses,
    buildAuthRoleFindings,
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

test("normalizeAuth сохраняет opt-in для auth по plain HTTP", () => {
    assert.equal(normalizeAuth({}).allowInsecureHttp, false);
    assert.equal(
        normalizeAuth({ allowInsecureHttp: true }).allowInsecureHttp,
        true
    );
    assert.equal(
        normalizeAuth({ allowInsecureHttp: "yes" }).allowInsecureHttp,
        false
    );

    const auth = normalizeAuth({
        cookie: "a=1",
        allowInsecureHttp: true,
        profiles: {
            user: { cookie: "u=1", allowInsecureHttp: true },
            admin: { token: "t" },
        },
    });
    assert.equal(auth.profiles.default.allowInsecureHttp, true);
    assert.equal(auth.profiles.user.allowInsecureHttp, true);
    assert.equal(auth.profiles.admin.allowInsecureHttp, false);
    assert.equal(auth.profiles.user.allowInsecureTls, false);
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

test("buildFfufAuthArgs не включает -k при strict TLS с учётными данными", () => {
    const auth = {
        cookie: "session=abc",
        headers: { Authorization: "Bearer t" },
    };

    const strictArgs = buildFfufAuthArgs(auth, { tlsMode: "strict" });
    assert.ok(strictArgs.includes("-H"));
    assert.ok(!strictArgs.includes("-k"), "-k запрещён при strict TLS");

    const lenientArgs = buildFfufAuthArgs(auth, { tlsMode: "lenient" });
    assert.equal(lenientArgs[lenientArgs.length - 1], "-k");
    assert.deepEqual(
        buildFfufAuthArgs({}, { tlsMode: "strict" }),
        []
    );
    assert.deepEqual(buildFfufAuthArgs({}, { tlsMode: "lenient" }), ["-k"]);

    const httpStrict = buildFfufAuthArgs(auth, {
        tlsMode: "strict",
        url: "http://example.test/",
    });
    assert.deepEqual(httpStrict, [], "auth по HTTP не передаётся без opt-in");

    assert.ok(
        buildFfufAuthArgs(auth, {
            tlsMode: "strict",
            url: "http://example.test/",
            allowInsecureHttp: true,
        }).includes("-H")
    );
    assert.ok(
        buildFfufAuthArgs(
            { ...auth, allowInsecureHttp: true },
            { tlsMode: "strict", url: "http://example.test/" }
        ).includes("-H")
    );
    assert.ok(
        buildFfufAuthArgs(auth, {
            tlsMode: "strict",
            url: "https://example.test/",
        }).includes("-H")
    );
});

test("buildAuthHeaders не добавляет пустые значения", () => {
    const headers = buildAuthHeaders({ cookie: "  ", headers: {} });
    assert.deepEqual(headers, {});
    assert.deepEqual(buildAuthHeaderArgs({}), []);
});

test("normalizeAuthProfile превращает token в Bearer, не перетирая Authorization", () => {
    const tokenProfile = normalizeAuthProfile({ token: " secret-token " });
    assert.deepEqual(tokenProfile.headers, {
        Authorization: "Bearer secret-token",
    });

    const explicit = normalizeAuthProfile({
        token: "ignored",
        headers: { Authorization: "Basic abc" },
    });
    assert.deepEqual(explicit.headers, { Authorization: "Basic abc" });
});

test("profiles нормализуются, небезопасные имена и заголовки отбрасываются", () => {
    const auth = normalizeAuth({
        profiles: {
            guest: {},
            user: {
                cookie: " session=user ",
                token: "user-token",
            },
            admin: {
                headers: {
                    Authorization: "Bearer admin",
                    "Bad\nName": "x",
                },
            },
            "bad name": { cookie: "nope" },
        },
    });

    assert.deepEqual(Object.keys(auth.profiles).sort(), [
        "admin",
        "guest",
        "user",
    ]);
    assert.equal(auth.profiles.user.cookie, "session=user");
    assert.deepEqual(auth.profiles.user.headers, {
        Authorization: "Bearer user-token",
    });
    assert.deepEqual(auth.profiles.admin.headers, {
        Authorization: "Bearer admin",
    });
});

test("верхнеуровневый auth остаётся профилем default", () => {
    const auth = normalizeAuth({
        cookie: "session=default",
        profiles: {
            default: { headers: { "X-Env": "staging" } },
            user: { token: "user-token" },
        },
    });

    assert.equal(auth.profiles.default.cookie, "session=default");
    assert.deepEqual(auth.profiles.default.headers, { "X-Env": "staging" });
    assert.ok(auth.profiles.user);
});

test("getAuthProfiles возвращает изолированные заголовки и пустой guest", () => {
    const profiles = getAuthProfiles({
        profiles: {
            guest: {},
            user: { cookie: "session=user" },
            admin: { token: "admin-token", cookie: "session=admin" },
        },
    });

    const byName = Object.fromEntries(
        profiles.map((profile) => [profile.name, profile])
    );

    assert.deepEqual(byName.guest.headers, {});
    assert.deepEqual(byName.user.headers, { Cookie: "session=user" });
    assert.deepEqual(byName.admin.headers, {
        Authorization: "Bearer admin-token",
        Cookie: "session=admin",
    });
    assert.ok(!("Cookie" in byName.guest.headers));
});

test("getAuthProfiles не добавляет пустой default без учётных данных", () => {
    const profiles = getAuthProfiles({ profiles: { guest: {} } });
    assert.deepEqual(profiles.map((profile) => profile.name), ["guest"]);

    const withDefault = getAuthProfiles({ cookie: "session=abc" });
    assert.deepEqual(withDefault.map((profile) => profile.name), ["default"]);
    assert.deepEqual(withDefault[0].headers, { Cookie: "session=abc" });
});

test("resolveAuthProfile находит профиль и падает на неизвестном", () => {
    const auth = {
        profiles: { user: { cookie: "session=user" } },
    };

    assert.equal(
        resolveAuthProfile(auth, "user").cookie,
        "session=user"
    );
    assert.throws(
        () => resolveAuthProfile(auth, "admin"),
        /Неизвестный auth-профиль/
    );
});

test("compareRoleResponses находит различия по статусу", () => {
    const diffs = compareRoleResponses([
        { profile: "guest", url: "https://example.com/", status: 401, bodyLength: 10 },
        { profile: "user", url: "https://example.com/", status: 200, bodyLength: 1000 },
        { profile: "admin", url: "https://example.com/", status: 200, bodyLength: 1000 },
    ]);

    assert.equal(diffs.length, 1);
    assert.equal(diffs[0].statusDiffers, true);
    assert.deepEqual(diffs[0].statuses, {
        guest: 401,
        user: 200,
        admin: 200,
    });
});

test("compareRoleResponses игнорирует одинаковые ответы и ошибки", () => {
    const same = compareRoleResponses([
        { profile: "guest", url: "https://example.com/", status: 200, bodyLength: 100 },
        { profile: "user", url: "https://example.com/", status: 200, bodyLength: 101 },
        { profile: "admin", url: "https://example.com/", status: 200, bodyLength: 100 },
    ]);
    assert.deepEqual(same, []);

    const withError = compareRoleResponses([
        { profile: "guest", url: "https://example.com/", error: "ECONNREFUSED" },
        { profile: "user", url: "https://example.com/", status: 200, bodyLength: 100 },
    ]);
    assert.deepEqual(withError, []);
});

test("buildAuthRoleFindings не сохраняет токены в evidence", () => {
    const diffs = compareRoleResponses([
        {
            profile: "guest",
            url: "https://example.com/admin",
            status: 403,
            bodyLength: 100,
        },
        {
            profile: "admin",
            url: "https://example.com/admin",
            status: 200,
            bodyLength: 100,
        },
    ]);
    const findings = buildAuthRoleFindings(diffs);
    const serialized = JSON.stringify(findings);

    assert.equal(findings.length, 1);
    assert.equal(findings[0].category, "auth");
    assert.equal(findings[0].severity, "info");
    assert.ok(!serialized.includes("session="));
    assert.ok(!serialized.includes("token"));
    assert.ok(findings[0].evidence.includes("guest=403"));
});
