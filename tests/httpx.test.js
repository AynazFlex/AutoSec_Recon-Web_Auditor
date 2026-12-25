import test from "node:test";
import assert from "node:assert/strict";
import { parseHttpxOutput } from "../lib/httpx.js";

const jsonLine = (value) => JSON.stringify(value);

test("parseHttpxOutput: JSONL с несколькими хостами, domain-фильтр и дедупликация", () => {
    const text = [
        jsonLine({
            url: "https://app.example.com/path?token=secret#frag",
            status_code: 200,
            title: "App",
            tech: ["Nginx", "React"],
            webserver: "nginx",
            cdn: "cloudflare",
            host: "app.example.com",
            ip: "203.0.113.5",
        }),
        jsonLine({
            url: "https://app.example.com/path?other=1",
            status_code: 404,
            title: "Duplicate",
            tech: ["Duplicate"],
            webserver: "other",
            cdn: "",
            host: "app.example.com",
            ip: "203.0.113.5",
        }),
        jsonLine({
            url: "https://api.example.com/",
            status_code: 201,
            title: "API",
            tech: ["Envoy"],
            webserver: "envoy",
            cdn: "",
            host: "api.example.com",
            ip: "203.0.113.6",
        }),
        "https://evil.example.com.other/ [200] [Nginx]",
        "https://badexample.com/ [200] [Nginx]",
    ].join("\n");

    const hosts = parseHttpxOutput(text, { domain: "example.com" });
    assert.equal(hosts.length, 2);

    assert.deepEqual(hosts[0], {
        url: "https://app.example.com/path",
        status: 200,
        title: "App",
        tech: ["Nginx", "React"],
        webserver: "nginx",
        cdn: "cloudflare",
        host: "app.example.com",
        ip: "203.0.113.5",
    });
    assert.ok(!JSON.stringify(hosts).includes("secret"));
    assert.equal(hosts[1].url, "https://api.example.com/");
    assert.equal(hosts[1].status, 201);
    assert.equal(hosts[1].title, "API");
    assert.deepEqual(hosts[1].tech, ["Envoy"]);
});

test("parseHttpxOutput: пустой/битый ввод и объект только с url → пустой результат без исключения", () => {
    for (const input of [
        "",
        "   \n  ",
        null,
        undefined,
        123,
        "{not json",
        '{"url":',
        jsonLine({ url: "https://only-url.example.com" }),
        jsonLine({ url: "https://no-status.example.com", title: "No status" }),
        jsonLine({ status_code: 200, title: "No url" }),
        jsonLine({ url: "ftp://example.com/file", status_code: 200 }),
        jsonLine({ url: "not-a-url", status_code: 200 }),
        jsonLine({ url: "https://example.com", status_code: "abc" }),
        "garbage line without url",
    ]) {
        assert.deepEqual(parseHttpxOutput(input), []);
    }

    const mixed = [
        "{broken json",
        jsonLine({
            url: "https://ok.example.com",
            status_code: 200,
            title: "OK",
            tech: [],
            webserver: "",
            cdn: "",
            host: "ok.example.com",
            ip: "",
        }),
    ].join("\n");
    const hosts = parseHttpxOutput(mixed);
    assert.equal(hosts.length, 1);
    assert.equal(hosts[0].url, "https://ok.example.com/");
});

test("parseHttpxOutput: внешний домен при заданном domain отбрасывается, включая суффикс-обман", () => {
    const text = [
        jsonLine({ url: "https://example.com/", status_code: 200, host: "example.com" }),
        jsonLine({
            url: "https://app.example.com/",
            status_code: 200,
            host: "app.example.com",
        }),
        jsonLine({
            url: "https://evil.example.com.other/",
            status_code: 200,
            host: "evil.example.com.other",
        }),
        jsonLine({
            url: "https://notexample.com/",
            status_code: 200,
            host: "notexample.com",
        }),
        jsonLine({
            url: "https://external.test/",
            status_code: 200,
            host: "external.test",
        }),
    ].join("\n");

    const hosts = parseHttpxOutput(text, { domain: "example.com" });
    assert.deepEqual(
        hosts.map((entry) => new URL(entry.url).hostname),
        ["example.com", "app.example.com"]
    );

    const filtered = parseHttpxOutput(text, { domain: "sub.example.com" });
    assert.deepEqual(filtered, []);
});

test("parseHttpxOutput: fallback старого текстового формата httpx", () => {
    const text = [
        "https://a.example.com [200] [Nginx]",
        "https://b.example.com/login?token=secret#x [403] [PHP,WordPress]",
        "no url here [200]",
    ].join("\n");

    const hosts = parseHttpxOutput(text, { domain: "example.com" });
    assert.equal(hosts.length, 2);
    assert.deepEqual(hosts[0], {
        url: "https://a.example.com/",
        status: 200,
        title: "",
        tech: ["Nginx"],
        webserver: "",
        cdn: "",
        host: "a.example.com",
        ip: "",
    });
    assert.equal(hosts[1].url, "https://b.example.com/login");
    assert.equal(hosts[1].status, 403);
    assert.deepEqual(hosts[1].tech, ["PHP", "WordPress"]);
    assert.ok(!JSON.stringify(hosts).includes("secret"));
});

test("parseHttpxOutput: URL с query-секретом не сохраняет query/fragment", () => {
    const hosts = parseHttpxOutput(
        jsonLine({
            url: "https://app.example.com/reset?token=very-secret-token&api_key=leak#access_token=abc",
            status_code: 302,
            title: "Redirect",
            tech: [],
            webserver: "nginx",
            cdn: "",
            host: "app.example.com",
            ip: "198.51.100.7",
        })
    );

    assert.equal(hosts.length, 1);
    assert.equal(hosts[0].url, "https://app.example.com/reset");
    assert.ok(!JSON.stringify(hosts).includes("secret"));
    assert.ok(!JSON.stringify(hosts).includes("api_key"));
    assert.ok(!JSON.stringify(hosts).includes("access_token"));
});

test("parseHttpxOutput: соблюдается maxHosts", () => {
    const lines = Array.from({ length: 10 }, (_, index) =>
        jsonLine({
            url: `https://h${index}.example.com/`,
            status_code: 200,
            title: `Host ${index}`,
            tech: ["Nginx"],
            webserver: "nginx",
            cdn: "",
            host: `h${index}.example.com`,
            ip: "203.0.113.1",
        })
    ).join("\n");

    const limited = parseHttpxOutput(lines, { domain: "example.com", maxHosts: 3 });
    assert.equal(limited.length, 3);
    assert.deepEqual(
        limited.map((entry) => entry.host),
        ["h0.example.com", "h1.example.com", "h2.example.com"]
    );
    assert.deepEqual(parseHttpxOutput(lines, { maxHosts: 0 }), []);

    const all = parseHttpxOutput(lines, { maxHosts: 500 });
    assert.equal(all.length, 10);
});

test("parseHttpxOutput: нестроковые и огромные поля безопасно нормализуются/обрезаются", () => {
    const huge = "A".repeat(10000);
    const hosts = parseHttpxOutput(
        jsonLine({
            url: "https://big.example.com/",
            status_code: "200",
            title: huge,
            tech: Array.from({ length: 200 }, (_, index) => `tech-${index}-${huge}`),
            webserver: huge,
            cdn: { nested: "object" },
            host: huge,
            ip: 12345,
        })
    );

    assert.equal(hosts.length, 1);
    const host = hosts[0];
    assert.equal(host.status, 200);
    assert.equal(typeof host.title, "string");
    assert.ok(host.title.length > 0 && host.title.length < huge.length);
    assert.ok(Array.isArray(host.tech));
    assert.ok(host.tech.length > 0 && host.tech.length <= 50);
    assert.ok(host.tech.every((entry) => typeof entry === "string" && entry.length < 200));
    assert.ok(host.webserver.length < huge.length);
    assert.equal(host.cdn, "");
    assert.ok(host.host.length > 0 && host.host.length < huge.length);
    assert.equal(host.ip, "12345");

    const nonString = parseHttpxOutput(
        jsonLine({
            url: "https://quirky.example.com/",
            status_code: 200,
            title: { bad: true },
            tech: "Nginx, React, Nginx",
            webserver: ["nginx"],
            cdn: null,
            host: null,
            ip: null,
        })
    );
    assert.equal(nonString.length, 1);
    assert.equal(nonString[0].title, "");
    assert.equal(nonString[0].webserver, "");
    assert.equal(nonString[0].cdn, "");
    assert.equal(nonString[0].host, "quirky.example.com");
    assert.deepEqual(nonString[0].tech, ["Nginx", "React"]);
});

test("parseHttpxOutput: host/ip берутся из JSON, host по умолчанию из URL, дубли tech схлопываются", () => {
    const hosts = parseHttpxOutput(
        jsonLine({
            url: "https://app.example.com:8443/",
            status_code: 200,
            title: "App",
            tech: ["Nginx", "nginx", "React", ""],
            webserver: "nginx",
            cdn: "fastly",
            host: "custom-host.example.com",
            ip: "203.0.113.9",
        })
    );

    assert.equal(hosts[0].host, "custom-host.example.com");
    assert.equal(hosts[0].ip, "203.0.113.9");
    assert.deepEqual(hosts[0].tech, ["Nginx", "React"]);

    const withoutHost = parseHttpxOutput(
        jsonLine({
            url: "https://app.example.com/",
            status_code: 200,
        })
    );
    assert.equal(withoutHost[0].host, "app.example.com");
    assert.equal(withoutHost[0].ip, "");
});
