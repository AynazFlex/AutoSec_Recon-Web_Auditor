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

test(
    "auth-роли: сравнение ответов и отсутствие утечки cookie",
    { timeout: 120_000 },
    async () => {
        const workDir = fs.mkdtempSync(
            path.join(os.tmpdir(), "autosec-roles-")
        );
        const wordlist = path.join(workDir, "wordlist.txt");
        fs.writeFileSync(wordlist, "robots.txt\n", "utf-8");

        const configPath = path.join(workDir, "config.json");
        fs.writeFileSync(
            configPath,
            JSON.stringify({
                auth: {
                    profiles: {
                        guest: {},
                        user: { cookie: "role=user" },
                        admin: { cookie: "role=admin" },
                    },
                },
                ffuf: { wordlist },
            }),
            "utf-8"
        );

        const seen = [];
        const server = http.createServer((req, res) => {
            const cookie = req.headers.cookie || "";
            const match = cookie.match(/role=(guest|user|admin)/);
            const role = match ? match[1] : null;
            seen.push({ url: req.url, role, cookie });

            if (req.url === "/") {
                if (role === "user" || role === "admin") {
                    res.writeHead(200, { "Content-Type": "text/html" });
                    res.end("<html><body>dashboard</body></html>");
                } else {
                    res.writeHead(401, { "Content-Type": "text/html" });
                    res.end("<html><body>login</body></html>");
                }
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
                    "roles.local",
                    "--config",
                    configPath,
                    "--max-hosts",
                    "1",
                    "--timeout",
                    "1",
                    "--wordlist",
                    wordlist,
                    "--insecure-auth-http",
                ],
                { SCAN_BASE_URL: baseUrl }
            );

            assert.equal(
                result.code,
                0,
                `сканер завершился с ошибкой\n${result.stdout}\n${result.stderr}`
            );

            const runDir = fs
                .readdirSync(path.join(workDir, "scans", "roles_local"))
                .filter((entry) => entry.startsWith("run_"))
                .sort()
                .pop();
            const summaryPath = path.join(
                workDir,
                "scans",
                "roles_local",
                runDir,
                "summary.json"
            );
            const summary = JSON.parse(fs.readFileSync(summaryPath, "utf-8"));

            assert.deepEqual(summary.authRoles, ["guest", "user", "admin"]);
            assert.equal(summary.authRoleDiffs.length, 1);
            assert.deepEqual(summary.authRoleDiffs[0].statuses, {
                guest: 401,
                user: 200,
                admin: 200,
            });
            assert.equal(summary.authRoleDiffs[0].statusDiffers, true);
            assert.ok(
                summary.findings.some(
                    (finding) =>
                        finding.category === "auth" &&
                        finding.id.includes("role-diff")
                ),
                "различие ролей должно давать info-находку"
            );

            const summaryText = JSON.stringify(summary);
            assert.ok(!summaryText.includes("role=user"));
            assert.ok(!summaryText.includes("role=admin"));

            assert.ok(
                seen.some((entry) => entry.role === null),
                "guest-профиль ходит без cookie"
            );
            for (const role of ["user", "admin"]) {
                assert.ok(
                    seen.some((entry) => entry.role === role),
                    `сервер должен получить запрос с ролью ${role}`
                );
            }
        } finally {
            await close(server);
            fs.rmSync(workDir, { recursive: true, force: true });
        }
    }
);

test(
    "auth по plain HTTP без opt-in блокируется до сетевых запросов",
    { timeout: 60_000 },
    async () => {
        const workDir = fs.mkdtempSync(
            path.join(os.tmpdir(), "autosec-http-auth-")
        );
        let hits = 0;
        const server = http.createServer((req, res) => {
            hits += 1;
            res.end("ok");
        });
        server.on("clientError", (_error, socket) => socket.destroy());

        try {
            const port = await listen(server);
            const baseUrl = `http://127.0.0.1:${port}`;

            const result = await runScanner(
                workDir,
                [
                    "http-auth.local",
                    "--max-hosts",
                    "1",
                    "--timeout",
                    "1",
                    "--cookie",
                    "session=secret",
                ],
                { SCAN_BASE_URL: baseUrl }
            );

            assert.notEqual(result.code, 0, "сканер должен завершиться ошибкой");
            assert.ok(
                result.stderr.includes("--insecure-auth-http"),
                `в stderr должна быть подсказка про opt-in: ${result.stderr}`
            );
            assert.equal(hits, 0, "учётные данные не должны уйти по HTTP");
        } finally {
            await close(server);
            fs.rmSync(workDir, { recursive: true, force: true });
        }
    }
);
