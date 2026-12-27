import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const ROOT_DIR = path.resolve(
    path.dirname(fileURLToPath(import.meta.url)),
    ".."
);
const WEB_SCANNER = path.join(ROOT_DIR, "web_scanner.js");

function listen(server) {
    return new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(0, "127.0.0.1", () => resolve(server.address().port));
    });
}

function close(server) {
    return new Promise((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
    });
}

function runScanner(cwd, args, env) {
    return new Promise((resolve) => {
        const child = spawn(process.execPath, [WEB_SCANNER, ...args], {
            cwd,
            env: { ...process.env, AUTOSEC_RUN_ID: "", ...env },
            stdio: ["ignore", "pipe", "pipe"],
        });

        let stdout = "";
        let stderr = "";
        child.stdout.on("data", (chunk) => {
            stdout += chunk;
        });
        child.stderr.on("data", (chunk) => {
            stderr += chunk;
        });
        child.on("close", (code) => resolve({ code, stdout, stderr }));
    });
}

test(
    "web_scanner переиспользует AUTOSEC_RUN_ID каталог пайплайна",
    { timeout: 60_000 },
    async () => {
        const workDir = fs.mkdtempSync(
            path.join(os.tmpdir(), "autosec-run-id-")
        );
        const wordlist = path.join(workDir, "wordlist.txt");
        fs.writeFileSync(wordlist, "");
        const domainDir = path.join(workDir, "scans", "pipeline_local");
        const sharedDir = path.join(domainDir, "run_20260101000000");
        fs.mkdirSync(sharedDir, { recursive: true });
        fs.writeFileSync(
            path.join(sharedDir, "summary.json"),
            JSON.stringify({
                domain: "pipeline.local",
                openPorts: [{ port: 8080, service: "http" }],
                findings: [],
            }),
            "utf-8"
        );

        const server = http.createServer((req, res) => {
            res.writeHead(200, { "Content-Type": "text/html" });
            res.end("<html><body>pipeline</body></html>");
        });
        const port = await listen(server);

        try {
            const result = await runScanner(
                workDir,
                [
                    "pipeline.local",
                    "--config",
                    path.join(ROOT_DIR, "config.json"),
                    "--max-hosts",
                    "1",
                    "--no-crawl",
                    "--no-api",
                    "--no-inventory",
                    "--timeout",
                    "1",
                    "--wordlist",
                    wordlist,
                    "--check",
                    "headers.csp",
                    "--dry-run",
                ],
                {
                    SCAN_BASE_URL: `http://127.0.0.1:${port}`,
                    AUTOSEC_RUN_ID: "20260101000000",
                }
            );

            assert.equal(
                result.code,
                0,
                `сканер завершился с ошибкой\n${result.stdout}\n${result.stderr}`
            );
            const runDirs = fs
                .readdirSync(domainDir)
                .filter((entry) => entry.startsWith("run_"));
            assert.deepEqual(runDirs, ["run_20260101000000"]);

            const summary = JSON.parse(
                fs.readFileSync(path.join(sharedDir, "summary.json"), "utf-8")
            );
            assert.deepEqual(summary.openPorts, [
                { port: 8080, service: "http" },
            ]);
            assert.ok(fs.existsSync(path.join(sharedDir, "report.html")));
        } finally {
            await close(server);
            fs.rmSync(workDir, { recursive: true, force: true });
        }
    }
);

test(
    "интеграционный smoke: локальный HTTP-стенд",
    { timeout: 120_000 },
    async () => {
        const workDir = fs.mkdtempSync(
            path.join(os.tmpdir(), "autosec-smoke-")
        );
        const wordlist = path.join(workDir, "wordlist.txt");
        fs.writeFileSync(wordlist, "robots.txt\n", "utf-8");
        const baselinePath = path.join(workDir, "baseline.json");
        const advisoriesPath = path.join(workDir, "advisories.json");
        fs.writeFileSync(
            advisoriesPath,
            JSON.stringify({
                vulns: [
                    {
                        id: "TEST-2026-SMOKE",
                        summary: "Smoke WordPress issue",
                        database_specific: { severity: "HIGH" },
                        affected: [
                            {
                                package: { name: "wordpress" },
                                ranges: [
                                    {
                                        type: "SEMVER",
                                        events: [
                                            { introduced: "6.0.0" },
                                            { fixed: "6.4.3" },
                                        ],
                                    },
                                ],
                            },
                        ],
                    },
                ],
            }),
            "utf-8"
        );

        // Готовим прошлый прогон: standalone web_scanner должен создать новый
        // каталог и сравнить его с самым свежим существующим, не перезаписывая его.
        const scanRoot = path.join(workDir, "scans", "smoke_local");
        const previousDir = path.join(scanRoot, "run_20200101000000");
        fs.mkdirSync(previousDir, { recursive: true });
        fs.writeFileSync(
            path.join(previousDir, "summary.json"),
            JSON.stringify({
                domain: "smoke.local",
                findings: [
                    {
                        id: "old.finding",
                        title: "Старая находка",
                        severity: "low",
                        category: "other",
                        evidence: "old",
                        recommendation: "old",
                    },
                ],
            }),
            "utf-8"
        );

        const seenAuth = {
            authorization: false,
            cookie: false,
            rootAuthorization: false,
            rootCookie: false,
        };
        const server = http.createServer(async (req, res) => {
            if (req.headers.authorization === "Bearer smoke") {
                seenAuth.authorization = true;
                if (req.url === "/") seenAuth.rootAuthorization = true;
            }
            if (req.headers.cookie === "session=smoke") {
                seenAuth.cookie = true;
                if (req.url === "/") seenAuth.rootCookie = true;
            }

            if (req.url === "/") {
                const headers = {
                    "Content-Type": "text/html",
                    Server: "nginx/1.25.3",
                    "X-Powered-By": "PHP/8.2.1",
                    "Set-Cookie": [
                        "sid=cookie-secret; Path=/",
                        "token=eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJzbW9rZSJ9.; Path=/",
                    ],
                };
                if (req.headers.origin) {
                    headers["Access-Control-Allow-Origin"] = req.headers.origin;
                    headers["Access-Control-Allow-Credentials"] = "true";
                }
                res.writeHead(200, headers);
                res.end(
                    "<html><head><title>smoke</title>" +
                        '<meta name="generator" content="WordPress 6.4.2">' +
                        '<script src="/app.js"></script>' +
                        '<script src="/app2.js"></script></head><body>smoke' +
                        '<a href="/about">About</a>' +
                        '<form action="/login" method="post">' +
                        '<input name="user"><input type="password" name="pass"></form>' +
                        '<form action="/upload" method="post" enctype="multipart/form-data">' +
                        '<input type="file" name="file"></form>' +
                        '<form action="/coupon/redeem" method="post">' +
                        '<input name="code"></form>' +
                        "</body></html>"
                );
                return;
            }

            if (req.url === "/about") {
                res.writeHead(200, { "Content-Type": "text/html" });
                res.end(
                    '<html><head><title>About</title></head><body>' +
                        '<a href="/login?ref=about">Login</a>' +
                        '<a href="/redirect?next=/home">Continue</a>' +
                        '<a href="/echo?q=hello">Echo</a>' +
                        '<a href="/download?file=notes.txt">Download</a>' +
                        '<a href="/fetch?url=http%3A%2F%2Fexample.test%2F">Fetch</a>' +
                        '<form action="/settings/profile" method="post">' +
                        '<input name="email" type="email"></form>' +
                        "</body></html>"
                );
                return;
            }

            if (req.url.startsWith("/redirect")) {
                const next = new URL(
                    req.url,
                    `http://${req.headers.host}`
                ).searchParams.get("next");
                if (next && /^(?:https?:)?\/\//i.test(next)) {
                    res.writeHead(302, { Location: next });
                    res.end();
                    return;
                }
                res.writeHead(200, { "Content-Type": "text/html" });
                res.end(
                    "<html><head><title>Redirect</title></head></html>"
                );
                return;
            }

            if (req.url.startsWith("/echo")) {
                const q = new URL(
                    req.url,
                    `http://${req.headers.host}`
                ).searchParams.get("q") || "";
                res.writeHead(200, { "Content-Type": "text/html" });
                res.end(
                    `<html><head><title>Echo</title></head><body><p>${q}</p></body></html>`
                );
                return;
            }

            if (req.url.startsWith("/download")) {
                const file = new URL(
                    req.url,
                    `http://${req.headers.host}`
                ).searchParams.get("file") || "";
                if (file.includes("etc/passwd")) {
                    res.writeHead(200, { "Content-Type": "text/plain" });
                    res.end(
                        "root:x:0:0:root:/root:/bin/bash\n" +
                            "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
                    );
                    return;
                }
                res.writeHead(200, { "Content-Type": "text/plain" });
                res.end("download notes");
                return;
            }

            if (req.url.startsWith("/fetch")) {
                const target = new URL(
                    req.url,
                    `http://${req.headers.host}`
                ).searchParams.get("url") || "";
                if (/^https?:\/\//i.test(target)) {
                    try {
                        await fetch(target, {
                            signal: AbortSignal.timeout(1500),
                        });
                        res.writeHead(200, { "Content-Type": "text/html" });
                        res.end("<html><body>fetched</body></html>");
                        return;
                    } catch {
                        res.writeHead(502, { "Content-Type": "text/plain" });
                        res.end("fetch failed");
                        return;
                    }
                }
                res.writeHead(400, { "Content-Type": "text/plain" });
                res.end("missing url");
                return;
            }

            if (req.url.startsWith("/settings/profile")) {
                res.writeHead(200, { "Content-Type": "text/html" });
                res.end(
                    "<html><head><title>Profile</title></head></html>"
                );
                return;
            }

            if (req.url.startsWith("/login")) {
                res.writeHead(200, { "Content-Type": "text/html" });
                res.end(
                    '<html><head><title>Login</title></head><body>' +
                        '<form action="/login" method="get">' +
                        '<input name="user"><input type="password" name="pass"></form>' +
                        "</body></html>"
                );
                return;
            }

            if (req.url === "/robots.txt") {
                res.writeHead(200, { "Content-Type": "text/plain" });
                res.end(
                    `User-agent: *\nDisallow: /admin\nSitemap: http://${req.headers.host}/sitemap.xml\n`
                );
                return;
            }

            if (req.url === "/sitemap.xml") {
                res.writeHead(200, { "Content-Type": "application/xml" });
                res.end(
                    `<urlset><url><loc>http://${req.headers.host}/from-sitemap</loc></url></urlset>`
                );
                return;
            }

            if (req.url === "/from-sitemap") {
                res.writeHead(200, { "Content-Type": "text/html" });
                res.end(
                    "<html><head><title>From sitemap</title></head></html>"
                );
                return;
            }

            if (req.url === "/app.js") {
                res.writeHead(200, {
                    "Content-Type": "application/javascript",
                });
                res.end(
                    'fetch("/api/v1/users?page=1&limit=20", { method: "POST" });' +
                        'axios.get("/api/v1/items");' +
                        '$.ajax({ url: "/internal/stats" });' +
                        'const external = "https://other.test/api/secret";' +
                        'import("/static/chunks/smoke-async.js");' +
                        'const apiKey = "aZ9xQ2mN7pL4kR8tW1vB6yC3";' +
                        'const bot = "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi";' +
                        'const gh = "ghp_SmokeSmokeSmokeSmokeSmokeSmoke1234";' +
                        'const gapi = "AIzaSmokeSmokeSmokeSmokeSmokeSmokeSmoke";' +
                        'const aws = "AKIASMOKESMOKESMOKES";' +
                        '//# sourceMappingURL=/custom/app.js.map?v=1\n'
                );
                return;
            }

            if (req.url === "/app2.js") {
                res.writeHead(200, {
                    "Content-Type": "application/javascript",
                });
                res.end(
                    'fetch("/api/v1/users?page=1&limit=20");' +
                        'axios.get("/api/v1/users?page=1&limit=20");' +
                        'fetch("/api/v1/orders");' +
                        'const gh = "ghp_SecondSecondSecondSecondSecond1234";' +
                        'const gh2 = "ghp_ThirdThirdThirdThirdThirdThird1234";' +
                        'const aws = "AKIASECONDSECONDSECONDS";'
                );
                return;
            }

            if (req.url.startsWith("/custom/app.js.map")) {
                res.writeHead(200, {
                    "Content-Type": "application/json",
                });
                res.end('fetch("/api/v9/from-map");');
                return;
            }

            if (req.url === "/openapi.json") {
                res.writeHead(200, { "Content-Type": "application/json" });
                res.end(
                    JSON.stringify({
                        openapi: "3.0.3",
                        info: { title: "Smoke API", version: "1.0" },
                        servers: [{ url: `http://${req.headers.host}` }],
                        paths: {
                            "/api/v1/users": { get: {}, post: {} },
                        },
                    })
                );
                return;
            }

            if (req.url.startsWith("/graphql")) {
                res.writeHead(200, { "Content-Type": "application/json" });
                res.end(
                    JSON.stringify({
                        data: {
                            __schema: {
                                queryType: {
                                    name: "Query",
                                    fields: [{ name: "user", args: [] }],
                                },
                                mutationType: null,
                                subscriptionType: null,
                                types: [{ name: "User", kind: "OBJECT" }],
                            },
                        },
                    })
                );
                return;
            }

            if (req.url.startsWith("/api/v1/users")) {
                if (req.method === "OPTIONS") {
                    res.writeHead(204, { Allow: "GET, POST" });
                    res.end();
                    return;
                }
                res.writeHead(200, { "Content-Type": "application/json" });
                res.end(JSON.stringify({ users: [] }));
                return;
            }

            if (req.url === "/.well-known/security.txt") {
                res.writeHead(200, { "Content-Type": "text/plain" });
                res.end(
                    "Contact: mailto:security@smoke.local\nExpires: 2027-01-01T00:00:00Z\n"
                );
                return;
            }

            res.writeHead(404, { "Content-Type": "text/plain" });
            res.end("not found");
        });
        server.on("clientError", (_error, socket) => socket.destroy());

        try {
            const port = await listen(server);
            const baseUrl = `http://127.0.0.1:${port}`;

            const result = await runScanner(
                workDir,
                [
                    "smoke.local",
                    "--max-hosts",
                    "5",
                    "--timeout",
                    "1",
                    "--wordlist",
                    wordlist,
                    "--format",
                    "html,json,sarif",
                    "--baseline",
                    baselinePath,
                    "--advisories",
                    advisoriesPath,
                    "--cookie",
                    "session=smoke",
                    "--header",
                    "Authorization: Bearer smoke",
                    "--insecure-auth-http",
                    "--active",
                ],
                { SCAN_BASE_URL: baseUrl }
            );

            assert.equal(
                result.code,
                0,
                `сканер завершился с ошибкой\n${result.stdout}\n${result.stderr}`
            );

            const runDirs = fs
                .readdirSync(scanRoot)
                .filter((entry) => entry.startsWith("run_"))
                .sort();
            assert.equal(runDirs.length, 2);
            const runDir = runDirs[runDirs.length - 1];
            assert.notEqual(runDir, "run_20200101000000");
            assert.match(runDir, /^run_\d{14}$/);
            const preservedPrevious = JSON.parse(
                fs.readFileSync(
                    path.join(previousDir, "summary.json"),
                    "utf-8"
                )
            );
            assert.ok(
                preservedPrevious.findings.some(
                    (finding) => finding.id === "old.finding"
                ),
                "прошлый прогон не должен перезаписываться"
            );

            const summaryPath = path.join(scanRoot, runDir, "summary.json");
            const summary = JSON.parse(fs.readFileSync(summaryPath, "utf-8"));

            assert.deepEqual(seenAuth, {
                authorization: true,
                cookie: true,
                rootAuthorization: true,
                rootCookie: true,
            });
            assert.equal(summary.domain, "smoke.local");
            assert.ok(Array.isArray(summary.findings));

            const summaryText = JSON.stringify(summary);
            assert.ok(
                !summaryText.includes("session=smoke"),
                "cookie не должен попадать в summary"
            );
            assert.ok(
                !summaryText.includes("Bearer smoke"),
                "токен не должен попадать в summary"
            );
            assert.ok(
                !summaryText.includes("aZ9xQ2mN7pL4kR8tW1vB6yC3"),
                "ключ из JS не должен попадать в summary"
            );
            assert.ok(
                !summaryText.includes("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi"),
                "Telegram-токен из JS не должен попадать в summary"
            );
            assert.ok(
                summary.jsSecrets.some(
                    (entry) =>
                        entry.type === "Potential Key" &&
                        entry.matches.some((match) =>
                            match.includes("[redacted]")
                        )
                ),
                "ключ из JS должен быть обнаружен в замаскированном виде"
            );
            assert.ok(
                summary.jsSecrets.some(
                    (entry) =>
                        entry.type === "Telegram Bot" &&
                        entry.matches.includes(
                            "[redacted-telegram-token]"
                        )
                ),
                "Telegram-токен должен быть обнаружен в замаскированном виде"
            );
            for (const [type, marker] of [
                ["GitHub Token", "[redacted-github]"],
                ["Google API Key", "[redacted-google]"],
                ["AWS Access Key", "[redacted-aws]"],
            ]) {
                assert.ok(
                    summary.jsSecrets.some(
                        (entry) =>
                            entry.type === type &&
                            entry.matches.includes(marker)
                    ),
                    `${type} должен быть обнаружен в замаскированном виде`
                );
            }
            assert.ok(
                !summaryText.includes("ghp_SmokeSmokeSmokeSmokeSmokeSmoke1234"),
                "GitHub-токен не должен попадать в summary"
            );
            assert.ok(
                !summaryText.includes("AIzaSmokeSmokeSmokeSmokeSmokeSmokeSmoke"),
                "Google API key не должен попадать в summary"
            );
            assert.ok(
                !summaryText.includes("AKIASMOKESMOKESMOKES"),
                "AWS key не должен попадать в summary"
            );
            assert.ok(
                summary.findings.some((finding) =>
                    String(finding.id).startsWith("js.secret.github.")
                ),
                "должна быть находка js.secret.github.*"
            );

            const githubEntries = summary.jsSecrets.filter(
                (entry) => entry.type === "GitHub Token"
            );
            for (const scriptPath of ["/app.js", "/app2.js"]) {
                const entries = githubEntries.filter((entry) =>
                    String(entry.script).endsWith(scriptPath)
                );
                assert.equal(
                    entries.length,
                    1,
                    `${scriptPath} должен дать отдельную запись GitHub Token`
                );
                assert.deepEqual(
                    entries[0].matches,
                    ["[redacted-github]"],
                    `повторы внутри ${scriptPath} должны схлопываться`
                );
                const findings = summary.findings.filter((finding) =>
                    String(finding.id).startsWith(
                        `js.secret.github.${baseUrl}${scriptPath}`
                    )
                );
                assert.equal(
                    findings.length,
                    1,
                    `${scriptPath} должен дать отдельную находку js.secret.github.*`
                );
            }
            assert.equal(
                githubEntries.length,
                2,
                "секреты одного типа из разных скриптов не должны скрывать друг друга"
            );

            const app2ApiEntry = summary.jsSecrets.find(
                (entry) =>
                    entry.type === "API Path" &&
                    String(entry.script).endsWith("/app2.js")
            );
            assert.ok(
                app2ApiEntry,
                "второй скрипт должен дать собственную запись API Path"
            );
            assert.ok(app2ApiEntry.matches.includes("/api/v1/orders"));
            assert.equal(
                app2ApiEntry.matches.filter(
                    (match) => match === "/api/v1/users"
                ).length,
                1,
                "повторяющийся API-путь внутри скрипта должен схлопываться"
            );
            assert.ok(
                !JSON.stringify(summary).includes(
                    "ghp_SecondSecondSecondSecondSecond1234"
                ) &&
                    !JSON.stringify(summary).includes(
                        "ghp_ThirdThirdThirdThirdThirdThird1234"
                    ) &&
                    !JSON.stringify(summary).includes(
                        "AKIASECONDSECONDSECONDS"
                    ),
                "сырые значения секретов из второго скрипта не должны попадать в summary"
            );
            assert.equal(summary.tlsHosts.length, 1);
            assert.equal(summary.tlsHosts[0].url, `https://127.0.0.1:${port}`);
            assert.equal(summary.tlsHosts[0].valid, false);
            assert.ok(
                summary.findings.some(
                    (finding) => finding.category === "tls"
                ),
                "TLS-находка для HTTP-only стенда должна присутствовать"
            );
            assert.equal(
                summary.diff.previousRun,
                "run_20200101000000"
            );
            assert.ok(
                summary.diff.fixed.some(
                    (finding) => finding.id === "old.finding"
                )
            );
            assert.ok(summary.diff.counts.added > 0);
            assert.ok(
                fs.existsSync(path.join(scanRoot, runDir, "diff.json"))
            );

            assert.ok(summary.crawl, "краулер должен сохранить инвентарь");
            assert.ok(
                summary.crawl.stats.pagesFetched >= 4,
                `ожидались страницы краулера, получено ${summary.crawl.stats.pagesFetched}`
            );
            assert.ok(summary.crawl.forms.length >= 1);
            assert.ok(summary.crawl.robots.disallow.includes("/admin"));
            assert.ok(
                summary.findings.some(
                    (finding) => finding.category === "crawl"
                ),
                "GET-форма с паролем должна дать находку краулера"
            );
            const inventoryPath = path.join(
                scanRoot,
                runDir,
                "inventory.json"
            );
            assert.ok(fs.existsSync(inventoryPath));
            const inventory = JSON.parse(
                fs.readFileSync(inventoryPath, "utf-8")
            );
            assert.equal(inventory.schemaVersion, "1.0");
            assert.equal(inventory.origin, baseUrl);
            assert.ok(
                !JSON.stringify(inventory).includes("session=smoke"),
                "cookie не должен попадать в инвентарь краулера"
            );
            assert.ok(
                inventory.scripts.some(
                    (script) => script.url === `${baseUrl}/app.js`
                ),
                "внешний JS должен попасть в инвентарь"
            );
            assert.ok(
                Array.isArray(inventory.urls) && inventory.urls.length > 0,
                "единый инвентарь должен содержать индекс URL"
            );
            assert.equal(
                inventory.api.endpoints.length,
                summary.api.endpoints.length,
                "API endpoint'ы должны попасть в единый inventory.json"
            );
            assert.equal(inventory.technologies.stats.components, 3);
            assert.ok(
                inventory.technologies.components.some(
                    (component) => component.name === "nginx"
                ),
                "технологии должны попасть в единый inventory.json"
            );
            assert.ok(
                inventory.parameters.some(
                    (entry) => entry.url === `${baseUrl}/?a=1`
                ) ||
                    inventory.parameters.length >= 1,
                "параметры должны попасть в единый инвентарь"
            );

            const endpointUrls = summary.jsEndpoints.map(
                (endpoint) => endpoint.url
            );
            assert.ok(endpointUrls.includes("/api/v1/users?page=1&limit=20"));
            assert.ok(endpointUrls.includes("/api/v1/items"));
            assert.ok(endpointUrls.includes("/internal/stats"));
            assert.ok(
                endpointUrls.includes("/api/v9/from-map"),
                "sourceMappingURL должен загружаться и сканироваться"
            );
            assert.ok(
                !endpointUrls.some((url) => url.includes("other.test")),
                "внешние endpoint'ы не должны попадать в инвентарь"
            );

            assert.ok(summary.api, "API discovery должен сохранить инвентарь");
            assert.equal(summary.api.openapi.length, 1);
            assert.equal(summary.api.openapi[0].title, "Smoke API");
            assert.ok(
                summary.api.graphql.some(
                    (endpoint) => endpoint.introspection === true
                ),
                "GraphQL introspection должен быть обнаружен"
            );
            assert.ok(
                summary.api.endpoints.some(
                    (endpoint) =>
                        endpoint.methods.includes("GET") &&
                        endpoint.methods.includes("POST")
                ),
                "OPTIONS должен вернуть разрешённые методы"
            );
            assert.ok(
                summary.findings.some(
                    (finding) => finding.category === "api"
                ),
                "публичная OpenAPI-схема должна дать находку"
            );
            const apiPath = path.join(scanRoot, runDir, "api.json");
            assert.ok(fs.existsSync(apiPath));
            const apiInventory = JSON.parse(
                fs.readFileSync(apiPath, "utf-8")
            );
            assert.equal(apiInventory.schemaVersion, "1.0");
            assert.equal(apiInventory.stats.specsFound, 1);

            assert.ok(
                summary.tech,
                "инвентарь технологий должен сохраниться"
            );
            const techByName = Object.fromEntries(
                summary.tech.components.map((component) => [
                    component.name,
                    component,
                ])
            );
            assert.equal(techByName.nginx?.version, "1.25.3");
            assert.equal(techByName.PHP?.version, "8.2.1");
            assert.equal(techByName.WordPress?.version, "6.4.2");
            assert.ok(
                summary.tech.advisories.some(
                    (match) => match.advisoryId === "TEST-2026-SMOKE"
                ),
                "офлайн-advisory должен сопоставиться по версии"
            );
            assert.ok(
                summary.findings.some(
                    (finding) => finding.category === "inventory"
                ),
                "advisory должен дать находку inventory"
            );
            const techPath = path.join(scanRoot, runDir, "tech.json");
            assert.ok(fs.existsSync(techPath));
            const techInventory = JSON.parse(
                fs.readFileSync(techPath, "utf-8")
            );
            assert.equal(techInventory.schemaVersion, "1.0");
            assert.ok(
                techInventory.chunks.some(
                    (chunk) => chunk.url === `${baseUrl}/app.js`
                ),
                "JS-чанк должен попасть в инвентарь"
            );
            assert.ok(
                Array.isArray(summary.jsChunks) &&
                    summary.jsChunks.includes(
                        `${baseUrl}/static/chunks/smoke-async.js`
                    ),
                "чанк из содержимого скрипта должен попасть в summary.jsChunks"
            );
            assert.ok(
                techInventory.chunks.some(
                    (chunk) =>
                        chunk.url ===
                            `${baseUrl}/static/chunks/smoke-async.js` &&
                        chunk.source === "script-content"
                ),
                "чанк из содержимого скрипта должен попасть в инвентарь"
            );
            assert.ok(
                inventory.technologies.chunks.some(
                    (chunk) =>
                        chunk.url ===
                            `${baseUrl}/static/chunks/smoke-async.js` &&
                        chunk.source === "script-content"
                ),
                "чанк из скрипта должен попасть в единый inventory.json"
            );

            assert.ok(summary.checks, "этап проверок должен сохранить результат");
            assert.ok(
                summary.checks.stats.completed >= 1,
                "встроенная проверка должна выполниться"
            );
            assert.ok(
                summary.checks.results.some(
                    (result) =>
                        result.id === "http.security-txt" &&
                        result.evidence.some(
                            (entry) =>
                                entry.url ===
                                `${baseUrl}/.well-known/security.txt`
                        )
                ),
                "evidence проверки должен содержать запрос"
            );
            assert.ok(
                summary.findings.some(
                    (finding) => finding.category === "checks"
                ),
                "security.txt должен дать находку checks"
            );
            const checksPath = path.join(scanRoot, runDir, "checks.json");
            assert.ok(fs.existsSync(checksPath));
            const checksFile = JSON.parse(
                fs.readFileSync(checksPath, "utf-8")
            );
            assert.equal(checksFile.schemaVersion, "1.0");

            // C2.2: пассивные клиентские проверки на стенде.
            const checkFindingIds = summary.findings
                .filter((finding) => finding.category === "checks")
                .map((finding) => finding.id);
            for (const id of [
                "checks.csp.missing",
                "checks.clickjacking.missing",
                "checks.cors.reflected-credentials",
            ]) {
                assert.ok(
                    checkFindingIds.includes(id),
                    `ожидалась находка ${id}`
                );
            }

            // T2: дубли header.* и checks.* сведены в одну находку на проблему.
            assert.ok(
                !summary.findings.some(
                    (finding) =>
                        finding.id === "header.content-security-policy" ||
                        finding.id === "header.x-frame-options"
                ),
                "дубли header.* должны быть объединены с checks.*"
            );
            assert.ok(
                summary.findings.some(
                    (finding) =>
                        finding.id === "header.strict-transport-security"
                ),
                "на HTTP HSTS-проверка не даёт находку — старая header.* остаётся"
            );
            const mergedCsp = summary.findings.find(
                (finding) => finding.id === "checks.csp.missing"
            );
            assert.ok(
                mergedCsp.evidence.includes("Нет на 1 из") &&
                    mergedCsp.evidence.includes("хостов"),
                "evidence checks.csp.missing должно содержать хосты из header.*"
            );
            const cspCheckResult = checksFile.results.find(
                (result) => result.id === "headers.csp"
            );
            assert.ok(
                cspCheckResult.findings.some(
                    (finding) =>
                        finding.id === "checks.csp.missing" &&
                        finding.evidence.includes("хостов")
                ),
                "checks.json должен быть согласован с объединённой находкой"
            );
            assert.ok(
                checkFindingIds.some((id) =>
                    id.startsWith("checks.cookies.")
                ),
                "cookie без флагов должен дать находку"
            );
            assert.ok(
                checkFindingIds.some((id) =>
                    id.startsWith("checks.open-redirect.")
                ),
                "open redirect на стенде должен быть найден"
            );
            assert.ok(
                checkFindingIds.some((id) => id.startsWith("checks.csrf.")),
                "POST-форма без CSRF-токена должна дать находку"
            );
            assert.ok(
                checkFindingIds.some((id) => id.startsWith("checks.xss.")),
                "reflected XSS на /echo должен быть подтверждён"
            );
            assert.ok(
                checkFindingIds.some((id) =>
                    id.startsWith("checks.lfi.traversal.")
                ),
                "path traversal на /download должен быть подтверждён"
            );
            assert.ok(
                checkFindingIds.some((id) =>
                    id.startsWith("checks.ssrf.oob.")
                ),
                "SSRF на /fetch должен подтвердиться OOB-callback"
            );
            assert.ok(
                checkFindingIds.some((id) =>
                    id.startsWith("checks.auth.jwt-")
                ),
                "JWT с alg:none должен дать находку"
            );
            assert.ok(
                checkFindingIds.some((id) =>
                    id.startsWith("checks.auth.manual-review.")
                ),
                "login-форма должна добавить ручной чек-лист по сессиям"
            );
            assert.ok(
                checkFindingIds.some((id) =>
                    id.startsWith("checks.upload.surface.")
                ),
                "форма с file-полем должна дать upload-находку"
            );
            assert.ok(
                checkFindingIds.some((id) =>
                    id.startsWith("checks.race.surface.")
                ),
                "купонный endpoint должен дать предупреждение о гонках"
            );

            const cveResult = summary.checks.results.find(
                (result) => result.id === "cve.inventory"
            );
            assert.ok(cveResult, "cve.inventory должен выполниться");
            assert.ok(
                cveResult.findings.some((finding) =>
                    finding.id.startsWith("inventory.advisory.")
                ),
                "офлайн-advisory должен попасть в cve.inventory"
            );
            assert.ok(
                cveResult.findings.every(
                    (finding) => finding.evidence.includes("source: ")
                ),
                "CVE-находка должна содержать версию и источник в evidence"
            );
            for (const id of [
                "headers.csp",
                "headers.hsts",
                "headers.clickjacking",
                "cors.policy",
                "cookies.flags",
                "redirects.open",
                "csrf.tokens",
                "xss.reflected",
                "sqli.error",
                "sqli.time",
                "lfi.traversal",
                "ssrf.oob",
                "access.forced-browsing",
                "access.idor",
                "access.methods",
                "access.mass-assignment",
                "auth.jwt",
                "auth.session",
                "auth.login-surface",
                "auth.default-creds",
                "upload.surface",
                "upload.probe",
                "race.surface",
                "cve.inventory",
                "cve.nuclei",
            ]) {
                assert.ok(
                    summary.checks.results.some(
                        (result) =>
                            result.id === id && result.status === "completed"
                    ),
                    `проверка ${id} должна выполниться`
                );
            }
            assert.ok(
                !JSON.stringify(summary).includes("cookie-secret"),
                "значение Set-Cookie не должно попадать в summary"
            );
            assert.ok(
                !JSON.stringify(checksFile).includes("cookie-secret"),
                "значение Set-Cookie не должно попадать в evidence"
            );

            const jsonPath = path.join(scanRoot, runDir, "findings.json");
            const sarifPath = path.join(scanRoot, runDir, "findings.sarif");
            assert.ok(fs.existsSync(jsonPath));
            assert.ok(fs.existsSync(sarifPath));
            assert.ok(fs.existsSync(baselinePath));

            const exportedText = fs.readFileSync(jsonPath, "utf-8");
            assert.ok(!exportedText.includes("aZ9xQ2mN7pL4kR8tW1vB6yC3"));
            assert.ok(!exportedText.includes("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi"));
            assert.ok(!exportedText.includes("ghp_SmokeSmokeSmokeSmokeSmokeSmoke1234"));
            assert.ok(!exportedText.includes("AIzaSmokeSmokeSmokeSmokeSmokeSmokeSmoke"));
            assert.ok(!exportedText.includes("AKIASMOKESMOKESMOKES"));
            assert.ok(
                !exportedText.includes(
                    "ghp_SecondSecondSecondSecondSecond1234"
                ) &&
                    !exportedText.includes(
                        "ghp_ThirdThirdThirdThirdThirdThird1234"
                    ) &&
                    !exportedText.includes("AKIASECONDSECONDSECONDS"),
                "сырые секреты из второго скрипта не должны попадать в экспорт"
            );
            const exported = JSON.parse(exportedText);
            assert.equal(exported.schemaVersion, "1.0");
            assert.equal(exported.target.domain, "smoke.local");
            assert.equal(exported.counts.total, summary.findings.length);
            assert.equal(
                exported.baseline.created,
                true,
                "первый прогон должен создать baseline"
            );

            const sarif = JSON.parse(fs.readFileSync(sarifPath, "utf-8"));
            assert.equal(sarif.version, "2.1.0");
            assert.equal(
                sarif.runs[0].results.length,
                summary.findings.length
            );

            const baseline = JSON.parse(
                fs.readFileSync(baselinePath, "utf-8")
            );
            assert.ok(baseline.findings.length > 0);

            const reportPath = path.join(scanRoot, runDir, "report.html");
            const report = fs.readFileSync(reportPath, "utf-8");
            assert.ok(report.includes("TLS по хостам"));
            assert.ok(report.includes("Динамика с прошлого прогона"));
            assert.ok(report.includes("Краулер: страницы, формы и параметры"));
            assert.ok(report.includes("API discovery"));
            assert.ok(report.includes("OpenAPI / Swagger"));
            assert.ok(report.includes("Технологии и зависимости"));
            assert.ok(report.includes("Advisories (CVE/OSV)"));
            assert.ok(report.includes("JS endpoints"));
            assert.ok(!report.includes("aZ9xQ2mN7pL4kR8tW1vB6yC3"));
            assert.ok(!report.includes("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi"));
            assert.ok(report.includes("[redacted-telegram-token]"));
            assert.ok(report.includes("[redacted-github]"));
            assert.ok(report.includes("[redacted-google]"));
            assert.ok(report.includes("[redacted-aws]"));
            assert.ok(!report.includes("ghp_SmokeSmokeSmokeSmokeSmokeSmoke1234"));
            assert.ok(!report.includes("AIzaSmokeSmokeSmokeSmokeSmokeSmokeSmoke"));
            assert.ok(!report.includes("AKIASMOKESMOKESMOKES"));
            assert.ok(
                !report.includes("ghp_SecondSecondSecondSecondSecond1234") &&
                    !report.includes("ghp_ThirdThirdThirdThirdThirdThird1234") &&
                    !report.includes("AKIASECONDSECONDSECONDS"),
                "сырые секреты из второго скрипта не должны попадать в отчёт"
            );
            assert.ok(report.includes("/api/v1/users?page=1&amp;limit=20"));
            assert.ok(report.includes("smoke.local"));
            assert.ok(!report.includes("cdn.tailwindcss.com"));
            assert.ok(!/<script\s+src=/i.test(report));
        } finally {
            await close(server);
            fs.rmSync(workDir, { recursive: true, force: true });
        }
    }
);
