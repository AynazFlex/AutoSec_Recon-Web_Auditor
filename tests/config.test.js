import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
    loadConfig,
    parseCli,
    minutesToMs,
    resolveWordlistPath,
    DEFAULT_CONFIG,
} from "../lib/config.js";

const missingConfig = {
    config: path.join(os.tmpdir(), "autosec-missing-config.json"),
};

test("loadConfig возвращает значения по умолчанию без config.json", () => {
    const config = loadConfig(missingConfig);

    assert.equal(config.maxLiveHosts, DEFAULT_CONFIG.maxLiveHosts);
    assert.equal(config.nmap.enabled, true);
    assert.equal(config.ffuf.rate, DEFAULT_CONFIG.ffuf.rate);
});

test("CLI-опции переопределяют конфиг", () => {
    const config = loadConfig({
        ...missingConfig,
        "max-hosts": "5",
        rate: "10",
        threads: "3",
        timeout: "2",
        "no-nmap": true,
        wordlist: "custom.txt",
    });

    assert.equal(config.maxLiveHosts, 5);
    assert.equal(config.ffuf.rate, 10);
    assert.equal(config.ffuf.threads, 3);
    assert.equal(config.nmap.enabled, false);
    assert.equal(config.ffuf.wordlist, "custom.txt");
    assert.equal(config.timeoutsMinutes.subfinder, 2);
    assert.equal(config.timeoutsMinutes.nmap, 2);
});

test("config.json мержится с дефолтами", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "autosec-config-"));
    const configPath = path.join(dir, "config.json");
    fs.writeFileSync(
        configPath,
        JSON.stringify({ maxLiveHosts: 7, ffuf: { rate: 11 } }),
        "utf-8"
    );

    const config = loadConfig({ config: configPath });

    assert.equal(config.maxLiveHosts, 7);
    assert.equal(config.ffuf.rate, 11);
    assert.equal(config.ffuf.threads, DEFAULT_CONFIG.ffuf.threads);
    assert.equal(config.nmap.enabled, true);

    fs.rmSync(dir, { recursive: true, force: true });
});

test("parseCli разбирает флаги и позиционный домен", () => {
    const { values, positionals } = parseCli([
        "--max-hosts",
        "5",
        "--no-nmap",
        "example.com",
    ]);

    assert.equal(values["max-hosts"], "5");
    assert.equal(values["no-nmap"], true);
    assert.deepEqual(positionals, ["example.com"]);
});

test("CLI задаёт cookie, несколько заголовков и полный диапазон портов", () => {
    const config = loadConfig({
        ...missingConfig,
        cookie: "session=abc",
        header: ["Authorization: Bearer token", "X-Env: staging"],
        "full-ports": true,
    });

    assert.equal(config.auth.cookie, "session=abc");
    assert.equal(config.auth.headers.Authorization, "Bearer token");
    assert.equal(config.auth.headers["X-Env"], "staging");
    assert.equal(config.nmap.fullPorts, true);
});

test("nmap.requireDirectRoute включён по умолчанию и отключается --allow-proxied-nmap", () => {
    const defaults = loadConfig(missingConfig);
    assert.equal(defaults.nmap.requireDirectRoute, true);

    const allowed = loadConfig({
        ...missingConfig,
        "allow-proxied-nmap": true,
    });
    assert.equal(allowed.nmap.requireDirectRoute, false);

    const { values } = parseCli(["--allow-proxied-nmap", "example.com"]);
    assert.equal(values["allow-proxied-nmap"], true);
});

test("auth из config.json нормализуется", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "autosec-auth-"));
    const configPath = path.join(dir, "config.json");
    fs.writeFileSync(
        configPath,
        JSON.stringify({
            auth: {
                cookie: "a=1\r\n",
                headers: { "X-Token": " value ", "Bad\nName": "x" },
            },
        }),
        "utf-8"
    );

    const config = loadConfig({ config: configPath });

    assert.equal(config.auth.cookie, "a=1");
    assert.deepEqual(config.auth.headers, { "X-Token": "value" });

    fs.rmSync(dir, { recursive: true, force: true });
});

test("auth.profiles и активный профиль загружаются из config.json", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "autosec-roles-"));
    const configPath = path.join(dir, "config.json");
    fs.writeFileSync(
        configPath,
        JSON.stringify({
            auth: {
                profile: "user",
                profiles: {
                    guest: {},
                    user: { cookie: "session=user" },
                    admin: { token: "admin-token" },
                },
            },
        }),
        "utf-8"
    );

    const config = loadConfig({ config: configPath });

    assert.equal(config.auth.profile, "user");
    assert.deepEqual(Object.keys(config.auth.profiles).sort(), [
        "admin",
        "guest",
        "user",
    ]);
    assert.equal(config.auth.profiles.user.cookie, "session=user");
    assert.deepEqual(config.auth.profiles.admin.headers, {
        Authorization: "Bearer admin-token",
    });

    fs.rmSync(dir, { recursive: true, force: true });
});

test("--auth-profile задаёт активный профиль", () => {
    const config = loadConfig({
        ...missingConfig,
        "auth-profile": "admin",
    });

    assert.equal(config.auth.profile, "admin");
});

test("minutesToMs переводит минуты в миллисекунды", () => {
    assert.equal(minutesToMs(2), 120000);
    assert.equal(minutesToMs(0), 60000);
});

test("CLI задаёт форматы экспорта и baseline", () => {
    const config = loadConfig({
        ...missingConfig,
        format: "json, sarif,json",
        baseline: "baseline.json",
    });

    assert.deepEqual(config.output.formats, ["json", "sarif"]);
    assert.equal(config.output.baseline, "baseline.json");
});

test("CLI включает небезопасный auth при lenient TLS", () => {
    const config = loadConfig({
        ...missingConfig,
        cookie: "session=abc",
        "insecure-auth-tls": true,
    });

    assert.equal(config.auth.allowInsecureTls, true);
    assert.equal(loadConfig(missingConfig).auth.allowInsecureTls, false);
});

test("CLI включает небезопасный auth по plain HTTP", () => {
    const config = loadConfig({
        ...missingConfig,
        cookie: "session=abc",
        "insecure-auth-http": true,
    });

    assert.equal(config.auth.allowInsecureHttp, true);
    assert.equal(loadConfig(missingConfig).auth.allowInsecureHttp, false);
});

test("неизвестные форматы игнорируются, пустой список даёт html", () => {
    const config = loadConfig({
        ...missingConfig,
        format: "bogus",
    });

    assert.deepEqual(config.output.formats, ["html"]);
    assert.equal(DEFAULT_CONFIG.output.formats[0], "html");
});

test("CLI настраивает краулер и может его отключить", () => {
    const enabled = loadConfig({
        ...missingConfig,
        "crawl-depth": "3",
        "crawl-pages": "10",
    });

    assert.equal(enabled.crawl.enabled, true);
    assert.equal(enabled.crawl.maxDepth, 3);
    assert.equal(enabled.crawl.maxPages, 10);
    assert.equal(enabled.crawl.maxScripts, 200);

    const disabled = loadConfig({ ...missingConfig, "no-crawl": true });
    assert.equal(disabled.crawl.enabled, false);
    assert.equal(DEFAULT_CONFIG.crawl.maxDepth, 2);
});

test("CLI настраивает API discovery и может его отключить", () => {
    const enabled = loadConfig({
        ...missingConfig,
        "api-candidates": "5",
    });

    assert.equal(enabled.api.enabled, true);
    assert.equal(enabled.api.maxCandidates, 5);
    assert.equal(enabled.api.introspectGraphql, true);
    assert.equal(enabled.api.respectRobots, true);
    assert.equal(enabled.api.maxSpecBytes, 2 * 1024 * 1024);

    const disabled = loadConfig({ ...missingConfig, "no-api": true });
    assert.equal(disabled.api.enabled, false);
    assert.equal(DEFAULT_CONFIG.api.maxCandidates, 40);
});

test("config.json может переопределить API-пути", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "autosec-api-"));
    const configPath = path.join(dir, "config.json");
    fs.writeFileSync(
        configPath,
        JSON.stringify({
            api: {
                specPaths: ["/custom/openapi.json", "http://bad"],
                commonPaths: ["/api/custom"],
            },
        }),
        "utf-8"
    );

    const config = loadConfig({ config: configPath });

    assert.deepEqual(config.api.specPaths, ["/custom/openapi.json"]);
    assert.deepEqual(config.api.commonPaths, ["/api/custom"]);

    fs.rmSync(dir, { recursive: true, force: true });
});

test("CLI настраивает инвентарь технологий", () => {
    const config = loadConfig({
        ...missingConfig,
        project: "./target-project",
        advisories: "./data/osv.json",
        "no-npm-audit": true,
    });

    assert.equal(config.inventory.enabled, true);
    assert.equal(config.inventory.localProject, "./target-project");
    assert.equal(config.inventory.advisoriesPath, "./data/osv.json");
    assert.equal(config.inventory.npmAudit, false);
    assert.equal(config.inventory.manifests, true);

    const disabled = loadConfig({ ...missingConfig, "no-inventory": true });
    assert.equal(disabled.inventory.enabled, false);
    assert.equal(DEFAULT_CONFIG.inventory.maxChunks, 200);
});

test("CLI настраивает фреймворк проверок", () => {
    const defaults = loadConfig(missingConfig);

    assert.equal(defaults.checks.enabled, true);
    assert.deepEqual(defaults.checks.selected, []);
    assert.equal(defaults.checks.dryRun, false);
    assert.equal(defaults.checks.active, false);
    assert.equal(defaults.checks.maxRequestsPerCheck, 20);
    assert.equal(defaults.checks.timeoutMs, 15000);
    assert.equal(defaults.checks.ssrf.listenHost, "127.0.0.1");
    assert.equal(defaults.checks.ssrf.callbackBase, "");
    assert.equal(defaults.checks.ssrf.port, 0);
    assert.equal(defaults.checks.ssrf.waitMs, 1500);
    assert.equal(defaults.checks.auth.defaultCreds, false);
    assert.equal(defaults.checks.auth.maxAttempts, 3);
    assert.equal(defaults.checks.auth.delayMs, 1000);
    assert.deepEqual(defaults.checks.auth.credentials, []);
    assert.equal(defaults.checks.upload.probe, false);
    assert.equal(defaults.checks.upload.maxForms, 2);
    assert.equal(defaults.checks.upload.maxBytes, 32768);
    assert.equal(defaults.checks.race.maxFindings, 3);
    assert.equal(defaults.checks.cve.nuclei, false);
    assert.equal(defaults.checks.cve.maxFindings, 50);
    assert.equal(defaults.checks.cve.nucleiTimeoutMs, 120000);
    assert.equal(defaults.checks.cve.nucleiRateLimit, 10);
    assert.equal(defaults.checks.cve.nucleiSeverity, "critical,high,medium");

    const config = loadConfig({
        ...missingConfig,
        check: ["http.security-txt,test.one", "test.two"],
        "dry-run": true,
        active: true,
    });

    assert.deepEqual(config.checks.selected, [
        "http.security-txt",
        "test.one",
        "test.two",
    ]);
    assert.equal(config.checks.dryRun, true);
    assert.equal(config.checks.active, true);
});

test("notify выключен по умолчанию и настраивается CLI/конфигом", () => {
    const defaults = loadConfig(missingConfig);

    assert.equal(defaults.notify.enabled, false);
    assert.equal(defaults.notify.policy, "blocking");
    assert.equal(defaults.notify.timeoutMs, 10000);
    assert.equal(defaults.notify.maxFindings, 10);
    assert.deepEqual(defaults.notify.webhook, { url: "", headers: {} });

    const config = loadConfig({
        ...missingConfig,
        notify: true,
        "notify-policy": "always",
    });
    assert.equal(config.notify.enabled, true);
    assert.equal(config.notify.policy, "always");

    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "autosec-notify-"));
    const configPath = path.join(dir, "config.json");
    fs.writeFileSync(
        configPath,
        JSON.stringify({
            notify: {
                enabled: true,
                webhook: {
                    url: "https://hooks.example.test/x",
                    headers: { "X-Token": "secret" },
                },
                telegram: { botToken: "1:abc", chatId: "-100" },
            },
        }),
        "utf-8"
    );

    const fromFile = loadConfig({ config: configPath });
    assert.equal(fromFile.notify.enabled, true);
    assert.equal(fromFile.notify.policy, "blocking");
    assert.equal(
        fromFile.notify.webhook.headers["X-Token"],
        "secret"
    );
    assert.equal(fromFile.notify.telegram.chatId, "-100");

    fs.rmSync(dir, { recursive: true, force: true });
});

test("ffuf.extensions и maxResults по умолчанию безопасны и нормализуются из config.json", () => {
    const defaults = loadConfig(missingConfig);
    assert.deepEqual(defaults.ffuf.extensions, []);
    assert.equal(defaults.ffuf.maxResults, 500);

    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "autosec-ffuf-"));
    const configPath = path.join(dir, "config.json");
    fs.writeFileSync(
        configPath,
        JSON.stringify({
            ffuf: {
                extensions: [".PHP", "bak", "php", "bad/ext", ""],
                maxResults: 100000,
            },
        }),
        "utf-8"
    );

    const config = loadConfig({ config: configPath });
    assert.deepEqual(config.ffuf.extensions, ["php", "bak"]);
    assert.equal(config.ffuf.maxResults, 5000);
    assert.equal(config.ffuf.rate, DEFAULT_CONFIG.ffuf.rate);

    fs.rmSync(dir, { recursive: true, force: true });
});

test("resolveWordlistPath учитывает базовую директорию", () => {
    const base = fs.mkdtempSync(path.join(os.tmpdir(), "autosec-base-"));
    fs.mkdirSync(path.join(base, "wordlists"));
    fs.writeFileSync(path.join(base, "wordlists", "custom.txt"), "test\n");

    assert.equal(
        resolveWordlistPath("wordlists/custom.txt", base),
        path.join(base, "wordlists", "custom.txt")
    );

    fs.rmSync(base, { recursive: true, force: true });
});
