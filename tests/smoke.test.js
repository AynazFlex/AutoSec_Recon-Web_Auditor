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
    "интеграционный smoke: локальный HTTP-стенд",
    { timeout: 120_000 },
    async () => {
        const workDir = fs.mkdtempSync(
            path.join(os.tmpdir(), "autosec-smoke-")
        );
        const wordlist = path.join(workDir, "wordlist.txt");
        fs.writeFileSync(wordlist, "robots.txt\n", "utf-8");
        const baselinePath = path.join(workDir, "baseline.json");

        // Готовим два прогона: web_scanner выберет самый свежий и сравнит с предыдущим.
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
        const currentDir = path.join(scanRoot, "run_20260101000000");
        fs.mkdirSync(currentDir, { recursive: true });
        fs.writeFileSync(
            path.join(currentDir, "summary.json"),
            JSON.stringify({ domain: "smoke.local", findings: [] }),
            "utf-8"
        );

        const seenAuth = {
            authorization: false,
            cookie: false,
            rootAuthorization: false,
            rootCookie: false,
        };
        const server = http.createServer((req, res) => {
            if (req.headers.authorization === "Bearer smoke") {
                seenAuth.authorization = true;
                if (req.url === "/") seenAuth.rootAuthorization = true;
            }
            if (req.headers.cookie === "session=smoke") {
                seenAuth.cookie = true;
                if (req.url === "/") seenAuth.rootCookie = true;
            }

            if (req.url === "/") {
                res.writeHead(200, { "Content-Type": "text/html" });
                res.end("<html><body>smoke</body></html>");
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
                    "--cookie",
                    "session=smoke",
                    "--header",
                    "Authorization: Bearer smoke",
                ],
                { SCAN_BASE_URL: baseUrl }
            );

            assert.equal(
                result.code,
                0,
                `сканер завершился с ошибкой\n${result.stdout}\n${result.stderr}`
            );

            const runDir = fs
                .readdirSync(scanRoot)
                .filter((entry) => entry.startsWith("run_"))
                .sort()
                .pop();
            assert.equal(runDir, "run_20260101000000");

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

            const jsonPath = path.join(scanRoot, runDir, "findings.json");
            const sarifPath = path.join(scanRoot, runDir, "findings.sarif");
            assert.ok(fs.existsSync(jsonPath));
            assert.ok(fs.existsSync(sarifPath));
            assert.ok(fs.existsSync(baselinePath));

            const exported = JSON.parse(fs.readFileSync(jsonPath, "utf-8"));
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
            assert.ok(report.includes("smoke.local"));
            assert.ok(!report.includes("cdn.tailwindcss.com"));
            assert.ok(!/<script\s+src=/i.test(report));
        } finally {
            await close(server);
            fs.rmSync(workDir, { recursive: true, force: true });
        }
    }
);
