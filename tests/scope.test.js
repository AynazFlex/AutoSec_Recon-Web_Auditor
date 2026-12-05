import test from "node:test";
import assert from "node:assert/strict";
import { createScope } from "../lib/scope.js";

test("scope разрешает домен цели и его поддомены", () => {
    const scope = createScope({ domain: "example.com" });

    assert.equal(scope.allows("example.com"), true);
    assert.equal(scope.allows("api.example.com"), true);
    assert.equal(scope.allows("a.b.example.com"), true);
    assert.equal(scope.allows("EXAMPLE.com"), true, "регистр не важен");
    assert.equal(scope.allows("example.com."), true, "завершающая точка");
    assert.deepEqual(scope.entries, ["example.com"]);
});

test("scope блокирует похожие и внешние хосты", () => {
    const scope = createScope({ domain: "example.com" });

    assert.equal(scope.allows("example.com.evil.com"), false);
    assert.equal(scope.allows("evilexample.com"), false);
    assert.equal(scope.allows("example.com.evil"), false);
    assert.equal(scope.allows("evil.com"), false);
    assert.equal(scope.allows(""), false);
    assert.equal(scope.allows(null), false);
    assert.equal(scope.allows(undefined), false);
});

test("scope работает с явным allowlist IP", () => {
    const scope = createScope({
        domain: "example.com",
        allow: ["127.0.0.1"],
    });

    assert.equal(scope.allows("127.0.0.1"), true);
    assert.equal(scope.allows("10.0.0.1"), false);
    assert.equal(
        scope.allows("evil.127.0.0.1"),
        false,
        "суффикс-матчинг не применяется к IP"
    );

    const ipv6 = createScope({ allow: ["::1"] });
    assert.equal(ipv6.allows("[::1]"), true, "IPv6 в скобках");
    assert.equal(ipv6.allows("::1"), true);
});

test("scope пуст, если домен и allow не заданы", () => {
    const scope = createScope();

    assert.equal(scope.domain, "");
    assert.equal(scope.allows("example.com"), false);
    assert.equal(scope.allowsUrl("http://example.com/"), false);
});

test("scope проверяет URL: протокол, userinfo и обходы", () => {
    const scope = createScope({
        domain: "example.com",
        allow: ["127.0.0.1"],
    });

    assert.equal(scope.allowsUrl("http://example.com/"), true);
    assert.equal(scope.allowsUrl("https://sub.example.com:8443/path"), true);
    assert.equal(scope.allowsUrl("http://127.0.0.1:8080/"), true);

    assert.equal(scope.allowsUrl("ftp://example.com/"), false);
    assert.equal(scope.allowsUrl("file:///etc/passwd"), false);
    assert.equal(scope.allowsUrl("javascript:alert(1)"), false);
    // userinfo: hostname на самом деле evil-хост.
    assert.equal(scope.allowsUrl("http://example.com@evil.com/"), false);
    assert.equal(scope.allowsUrl("http://evil.com#@example.com/"), false);
    assert.equal(scope.allowsUrl("http://example.com.evil.com/"), false);
    assert.equal(scope.allowsUrl("not a url"), false);
    assert.equal(scope.allowsUrl(""), false);
    assert.equal(scope.allowsUrl(null), false);
});
