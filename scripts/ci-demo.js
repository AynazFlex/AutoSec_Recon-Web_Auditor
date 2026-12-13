/**
 * R3.4: демонстрационный CI-прогон.
 *
 * Сценарий полностью локальный и детерминированный:
 * 1. чистый стенд → baseline создаётся, CI зелёный, артефакты пишутся;
 * 2. стенд с отражением CORS Origin → новая high-находка → exit 1,
 *    artifacts.json помечает прогон как blocked;
 * 3. уведомление на локальный webhook приходит только при блокировке
 *    (policy=blocking) и не содержит evidence/request/response.
 *
 * Результаты складываются в `ci-artifacts/` для upload-artifact.
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const ROOT_DIR = path.resolve(
    path.dirname(fileURLToPath(import.meta.url)),
    ".."
);
const SCANNER = path.join(ROOT_DIR, "web_scanner.js");
const OUT_DIR = path.join(ROOT_DIR, "ci-artifacts");
const BASELINE_PATH = path.join(OUT_DIR, "baseline.json");
const WORDLIST_PATH = path.join(OUT_DIR, "demo-wordlist.txt");

function listen(server, port = 0) {
    return new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(port, "127.0.0.1", () => resolve(server.address().port));
    });
}

function close(server) {
    return new Promise((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
    });
}

function createTarget({ reflectCors }) {
    const server = http.createServer((req, res) => {
        if (req.url === "/" || req.url === "/index.html") {
            const headers = { "content-type": "text/html; charset=utf-8" };
            if (reflectCors && req.headers.origin) {
                headers["access-control-allow-origin"] = req.headers.origin;
                headers["access-control-allow-credentials"] = "true";
            }
            res.writeHead(200, headers);
            res.end(
                "<!doctype html><html><head><title>AutoSec CI demo</title></head>" +
                    "<body><h1>CI demo target</h1></body></html>"
            );
            return;
        }

        res.writeHead(404, { "content-type": "text/plain" });
        res.end("not found");
    });

    server.on("clientError", (_error, socket) => socket.destroy());
    return server;
}

function runScanner(cwd, args, env) {
    return new Promise((resolve) => {
        const child = spawn(process.execPath, [SCANNER, ...args], {
            cwd,
            env: { ...process.env, ...env },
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

function latestRunDir(cwd, domainDir = "ci_local") {
    const root = path.join(cwd, "scans", domainDir);
    const dirs = fs
        .readdirSync(root, { withFileTypes: true })
        .filter((entry) => entry.isDirectory() && entry.name.startsWith("run_"))
        .map((entry) => entry.name)
        .sort();

    assert.ok(dirs.length > 0, `в ${root} нет run_*`);
    return path.join(root, dirs[dirs.length - 1]);
}

function readJson(filePath) {
    return JSON.parse(fs.readFileSync(filePath, "utf-8"));
}

function relative(filePath) {
    return path.relative(OUT_DIR, filePath).split(path.sep).join("/");
}

function scannerArgs() {
    return [
        "ci.local",
        "--format",
        "html,json,sarif",
        "--baseline",
        BASELINE_PATH,
        "--wordlist",
        WORDLIST_PATH,
        "--no-crawl",
        "--no-api",
        "--no-inventory",
        "--max-hosts",
        "1",
        "--timeout",
        "1",
    ];
}

function scannerEnvironment(baseUrl, webhookUrl) {
    return {
        SCAN_BASE_URL: baseUrl,
        AUTOSEC_NOTIFY: "1",
        AUTOSEC_NOTIFY_POLICY: "blocking",
        AUTOSEC_WEBHOOK_URL: webhookUrl,
        // Демо никогда не отправляет настоящие Telegram-сообщения.
        AUTOSEC_TELEGRAM_BOT_TOKEN: "",
        AUTOSEC_TELEGRAM_CHAT_ID: "",
    };
}

function assertReports(runDir) {
    for (const name of [
        "report.html",
        "findings.json",
        "findings.sarif",
        "artifacts.json",
        "summary.json",
    ]) {
        assert.ok(
            fs.existsSync(path.join(runDir, name)),
            `не создан ${name} в ${runDir}`
        );
    }

    const manifest = readJson(path.join(runDir, "artifacts.json"));
    assert.deepEqual(
        manifest.files.map((file) => file.kind),
        ["html", "json", "sarif", "summary"]
    );
    for (const file of manifest.files) {
        assert.match(file.sha256, /^[a-f0-9]{64}$/);
        assert.ok(!file.path.includes(".."));
    }

    return manifest;
}

async function main() {
    fs.rmSync(OUT_DIR, { recursive: true, force: true });
    fs.mkdirSync(OUT_DIR, { recursive: true });
    fs.writeFileSync(WORDLIST_PATH, "robots.txt\n", "utf-8");

    const notifications = [];
    const receiver = http.createServer((req, res) => {
        if (req.method !== "POST") {
            res.writeHead(405);
            res.end();
            return;
        }

        let body = "";
        req.on("data", (chunk) => {
            body += chunk;
        });
        req.on("end", () => {
            try {
                notifications.push(JSON.parse(body));
                res.writeHead(204);
                res.end();
            } catch {
                res.writeHead(400);
                res.end("invalid json");
            }
        });
    });

    const servers = [];
    let receiverPort;
    let cleanTarget;
    let blockedTarget;

    try {
        receiverPort = await listen(receiver);
        servers.push(receiver);
        const webhookUrl = `http://127.0.0.1:${receiverPort}/ci-notify`;

        // Прогон 1: чистый стенд, baseline создаётся, блокировки нет.
        const cleanDir = path.join(OUT_DIR, "clean");
        fs.mkdirSync(cleanDir, { recursive: true });
        cleanTarget = createTarget({ reflectCors: false });
        servers.push(cleanTarget);
        const cleanPort = await listen(cleanTarget);
        const clean = await runScanner(
            cleanDir,
            scannerArgs(),
            scannerEnvironment(`http://127.0.0.1:${cleanPort}`, webhookUrl)
        );
        await close(cleanTarget);
        servers.splice(servers.indexOf(cleanTarget), 1);

        if (clean.code !== 0) {
            throw new Error(
                `чистый прогон завершился с кодом ${clean.code}\n${clean.stdout}\n${clean.stderr}`
            );
        }

        const cleanRunDir = latestRunDir(cleanDir);
        const cleanManifest = assertReports(cleanRunDir);
        const cleanSummary = readJson(path.join(cleanRunDir, "summary.json"));

        assert.equal(fs.existsSync(BASELINE_PATH), true);
        assert.equal(cleanManifest.blocking, false);
        assert.equal(cleanManifest.status, "ok");
        assert.equal(notifications.length, 0, "не должно быть уведомлений");
        assert.equal(cleanSummary.retest ?? null, null);

        // Прогон 2: стенд отражает CORS Origin → новая high-находка.
        const blockedDir = path.join(OUT_DIR, "blocked");
        fs.mkdirSync(blockedDir, { recursive: true });
        blockedTarget = createTarget({ reflectCors: true });
        servers.push(blockedTarget);
        // Тот же порт, что и в чистом прогоне: TLS-находка остаётся
        // известной, а blocking даёт именно новая CORS-находка.
        await listen(blockedTarget, cleanPort);
        const blocked = await runScanner(
            blockedDir,
            scannerArgs(),
            scannerEnvironment(
                `http://127.0.0.1:${cleanPort}`,
                webhookUrl
            )
        );
        await close(blockedTarget);
        servers.splice(servers.indexOf(blockedTarget), 1);

        if (blocked.code !== 1) {
            throw new Error(
                `прогон с CORS-находкой должен вернуть 1, получено ${blocked.code}\n${blocked.stdout}\n${blocked.stderr}`
            );
        }

        const blockedRunDir = latestRunDir(blockedDir);
        const blockedManifest = assertReports(blockedRunDir);
        const blockedSummary = readJson(
            path.join(blockedRunDir, "summary.json")
        );
        const corsFinding = blockedSummary.findings.find(
            (finding) => finding.id === "checks.cors.reflected-credentials"
        );

        assert.ok(corsFinding, "CORS-находка не найдена");
        assert.equal(corsFinding.severity, "high");
        assert.deepEqual(
            blockedSummary.retest.new.map((finding) => finding.id),
            ["checks.cors.reflected-credentials"],
            "единственной новой находкой должна быть CORS high"
        );
        assert.equal(blockedManifest.blocking, true);
        assert.equal(blockedManifest.status, "blocked");

        const blockedReport = fs.readFileSync(
            path.join(blockedRunDir, "report.html"),
            "utf-8"
        );
        assert.match(blockedReport, /Ретест по baseline/);
        assert.match(
            blockedReport,
            /CORS отражает произвольный Origin с credentials/
        );

        assert.equal(
            notifications.length,
            1,
            "при блокировке должно прийти одно уведомление"
        );
        const notification = notifications[0];
        assert.equal(notification.event, "scan.completed");
        assert.equal(notification.status, "blocked");
        assert.equal(notification.blocking, true);
        assert.equal(notification.target.domain, "ci.local");
        assert.ok(notification.counts.bySeverity.high >= 1);
        assert.ok(
            notification.findings.some(
                (finding) =>
                    finding.id === "checks.cors.reflected-credentials" &&
                    finding.status === "new"
            )
        );
        for (const finding of notification.findings) {
            assert.deepEqual(Object.keys(finding).sort(), [
                "category",
                "id",
                "severity",
                "status",
                "title",
            ]);
        }
        assert.ok(!JSON.stringify(notification).includes("Authorization"));

        const demoSummary = {
            generatedAt: new Date().toISOString(),
            baseline: relative(BASELINE_PATH),
            runs: {
                clean: {
                    exitCode: clean.code,
                    runDir: relative(cleanRunDir),
                    blocking: cleanManifest.blocking,
                    findings: cleanSummary.findings.length,
                },
                blocked: {
                    exitCode: blocked.code,
                    runDir: relative(blockedRunDir),
                    blocking: blockedManifest.blocking,
                    findings: blockedSummary.findings.length,
                    newHigh: corsFinding.id,
                },
            },
            notifications: {
                delivered: notifications.length,
                status: notification.status,
                policy: "blocking",
            },
            artifacts: [
                ...cleanManifest.files.map((file) => ({
                    kind: file.kind,
                    path: relative(path.join(cleanRunDir, file.path)),
                })),
                ...blockedManifest.files.map((file) => ({
                    kind: file.kind,
                    path: relative(path.join(blockedRunDir, file.path)),
                })),
            ],
        };

        fs.writeFileSync(
            path.join(OUT_DIR, "demo-summary.json"),
            `${JSON.stringify(demoSummary, null, 2)}\n`,
            "utf-8"
        );

        console.log("\n[OK] CI-демо завершено:");
        console.log(
            `  чистый прогон: exit ${clean.code}, файлов ${cleanManifest.files.length}`
        );
        console.log(
            `  blocked-прогон: exit ${blocked.code}, new high: ${corsFinding.id}`
        );
        console.log(
            `  уведомления: ${notifications.length} (${notification.status})`
        );
        console.log(`  артефакты: ${OUT_DIR}`);
    } finally {
        for (const server of servers) {
            await close(server);
        }
    }
}

main()
    .then(() => {
        process.exitCode = 0;
    })
    .catch((err) => {
        console.error(`\x1b[31m[-] CI-демо упало: ${err.message}\x1b[0m`);
        process.exitCode = 1;
    });
