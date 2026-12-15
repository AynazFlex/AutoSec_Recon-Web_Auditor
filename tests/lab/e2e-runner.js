#!/usr/bin/env node
/**
 * L4.2: E2E-сценарии на Docker-лаборатории.
 *
 * Запускает `web_scanner.js` для каждого сценария из
 * `lab/e2e-scenarios.json` в отдельном временном каталоге и проверяет
 * ожидаемые находки в `summary.json`. Стенд должен быть поднят заранее
 * (`npm run lab:up`); готовность проверяется тем же smoke-кодом, что и
 * `npm run lab:smoke`.
 *
 * Сценарии не выходят во внешнюю сеть: все URL указывают на 127.0.0.1,
 * nmap отключён, а DVWA-аутентификация выполняется локально.
 *
 * Использование:
 *   npm run lab:e2e
 *   npm run lab:e2e -- --scenario dvwa-reflected-xss
 *   npm run lab:e2e -- --profile full --json --keep
 */

import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { createDefaultCheckRegistry } from "../../lib/checks/index.js";
import {
    MANIFEST_PATH as DEFAULT_MANIFEST_PATH,
    loadManifest,
    resolveProfile,
    runSmoke,
} from "../../scripts/lab-smoke.js";

const TESTS_DIR = path.dirname(fileURLToPath(import.meta.url));
export const PROJECT_ROOT = path.resolve(TESTS_DIR, "..", "..");
export const SCENARIOS_PATH = path.join(
    PROJECT_ROOT,
    "lab",
    "e2e-scenarios.json"
);
export const SCANNER_PATH = path.join(PROJECT_ROOT, "web_scanner.js");
const MAX_BODY_BYTES = 512 * 1024;
const DEFAULT_SCAN_TIMEOUT_MS = 180000;

export function loadScenarios(scenariosPath = SCENARIOS_PATH) {
    return JSON.parse(fs.readFileSync(scenariosPath, "utf-8"));
}

function isLoopbackHost(hostname) {
    return (
        hostname === "127.0.0.1" ||
        hostname === "localhost" ||
        hostname === "::1" ||
        hostname === "[::1]"
    );
}

/**
 * Проверяет схему сценариев до запуска сканера. Ошибки собираются все
 * сразу, чтобы не чинить манифест по одной.
 */
export function validateScenarios(document, { registry } = {}) {
    const errors = [];
    const checkRegistry = registry || createDefaultCheckRegistry();

    if (!document || typeof document !== "object") {
        return ["манифест сценариев должен быть объектом"];
    }
    if (document.schemaVersion !== "1.0") {
        errors.push("schemaVersion должен быть \"1.0\"");
    }
    if (!Array.isArray(document.scenarios) || document.scenarios.length === 0) {
        errors.push("scenarios должен быть непустым массивом");
        return errors;
    }

    const names = new Set();
    document.scenarios.forEach((scenario, index) => {
        const label = `scenarios[${index}]`;
        if (!scenario || typeof scenario !== "object") {
            errors.push(`${label}: ожидался объект`);
            return;
        }

        const name = String(scenario.name || "").trim();
        if (!/^[a-z0-9][a-z0-9-]*$/.test(name)) {
            errors.push(`${label}: name должен быть kebab-case`);
        } else if (names.has(name)) {
            errors.push(`${label}: имя ${name} повторяется`);
        } else {
            names.add(name);
        }

        let baseUrl;
        try {
            baseUrl = new URL(String(scenario.baseUrl));
        } catch {
            errors.push(`${label}: некорректный baseUrl`);
        }
        if (baseUrl) {
            if (baseUrl.protocol !== "http:" && baseUrl.protocol !== "https:") {
                errors.push(`${label}: поддерживаются только http/https`);
            }
            if (!isLoopbackHost(baseUrl.hostname)) {
                errors.push(
                    `${label}: baseUrl должен указывать на loopback, а не ${baseUrl.hostname}`
                );
            }
        }

        if (!String(scenario.domain || "").trim()) {
            errors.push(`${label}: не задан домен для каталога результатов`);
        }

        if (!Array.isArray(scenario.checks) || scenario.checks.length === 0) {
            errors.push(`${label}: checks должен быть непустым массивом`);
        } else {
            for (const id of scenario.checks) {
                if (!checkRegistry.has(id)) {
                    errors.push(`${label}: неизвестная проверка ${id}`);
                }
            }
        }

        if (
            scenario.auth !== undefined &&
            scenario.auth !== "dvwa" &&
            scenario.auth !== ""
        ) {
            errors.push(`${label}: auth поддерживает только "dvwa"`);
        }

        if (
            scenario.profile !== undefined &&
            !["core", "full", "crapi"].includes(scenario.profile)
        ) {
            errors.push(`${label}: profile должен быть core или full`);
        }

        const expect = scenario.expect;
        if (!expect || typeof expect !== "object") {
            errors.push(`${label}: отсутствует expect`);
            return;
        }
        if (!Array.isArray(expect.findings) || expect.findings.length === 0) {
            errors.push(`${label}: expect.findings должен быть непустым`);
            return;
        }

        expect.findings.forEach((rule, ruleIndex) => {
            const ruleLabel = `${label}.expect.findings[${ruleIndex}]`;
            if (!rule || typeof rule !== "object") {
                errors.push(`${ruleLabel}: ожидался объект`);
                return;
            }
            if (!String(rule.prefix || "").trim()) {
                errors.push(`${ruleLabel}: не задан prefix`);
            }
            if (
                rule.severity !== undefined &&
                ![
                    "info",
                    "low",
                    "medium",
                    "high",
                    "critical",
                ].includes(rule.severity)
            ) {
                errors.push(`${ruleLabel}: неизвестная severity`);
            }
            if (
                rule.minCount !== undefined &&
                (!Number.isInteger(rule.minCount) || rule.minCount < 1)
            ) {
                errors.push(`${ruleLabel}: minCount должен быть >= 1`);
            }
        });
    });

    return errors;
}

export function selectScenarios(
    document,
    { profile = "core", names = [] } = {}
) {
    const resolvedProfile = resolveProfile(profile);
    const allowedProfiles =
        resolvedProfile === "full" ? ["core", "full", "crapi"] : ["core"];
    let scenarios = (document.scenarios || []).filter((scenario) =>
        allowedProfiles.includes(scenario.profile || "core")
    );

    const requested = (Array.isArray(names) ? names : [names])
        .map((name) => String(name || "").trim())
        .filter(Boolean);
    if (requested.length > 0) {
        const missing = requested.filter(
            (name) => !scenarios.some((scenario) => scenario.name === name)
        );
        if (missing.length > 0) {
            throw new Error(`неизвестные E2E-сценарии: ${missing.join(", ")}`);
        }
        scenarios = scenarios.filter((scenario) =>
            requested.includes(scenario.name)
        );
    }

    return scenarios;
}

/**
 * Сверяет summary.json с ожиданиями сценария. Проверяются статусы проверок,
 * находки выбранных проверок и их попадание в общий `summary.findings`
 * (иначе сломан экспорт/конвейер).
 */
export function evaluateExpectations(summary, expect = {}) {
    const failures = [];
    const results = Array.isArray(summary?.checks?.results)
        ? summary.checks.results
        : [];
    const summaryFindings = Array.isArray(summary?.findings)
        ? summary.findings
        : [];
    const summaryIds = new Set(summaryFindings.map((finding) => finding.id));
    const findings = results.flatMap((result) =>
        Array.isArray(result.findings) ? result.findings : []
    );

    if (!summary) {
        return {
            ok: false,
            failures: ["summary.json не создан"],
            matched: [],
        };
    }

    for (const result of results) {
        if (result.status === "error") {
            failures.push(
                `проверка ${result.id} завершилась ошибкой: ${
                    result.error || "без описания"
                }`
            );
        }
    }

    const matched = [];
    for (const rule of expect.findings || []) {
        const prefix = String(rule.prefix || "");
        const minCount = rule.minCount ?? 1;
        const candidates = findings.filter((finding) =>
            String(finding.id || "").startsWith(prefix)
        );

        if (candidates.length < minCount) {
            failures.push(
                `ожидалось находок с префиксом ${prefix}: ${minCount}, найдено ${candidates.length}`
            );
            continue;
        }

        if (rule.severity) {
            const withSeverity = candidates.filter(
                (finding) => finding.severity === rule.severity
            );
            if (withSeverity.length === 0) {
                const actual = [...new Set(candidates.map((f) => f.severity))];
                failures.push(
                    `находка ${prefix} есть, но severity ${rule.severity} не найдена (${actual.join("/")})`
                );
                continue;
            }
            matched.push(...withSeverity);
        } else {
            matched.push(...candidates);
        }

        for (const finding of candidates) {
            if (!summaryIds.has(finding.id)) {
                failures.push(
                    `находка ${finding.id} не попала в summary.findings`
                );
            }
        }
    }

    return {
        ok: failures.length === 0,
        failures,
        matched: [...new Set(matched.map((finding) => finding.id))],
    };
}

function runChild(command, args, options = {}) {
    const {
        cwd,
        env = process.env,
        timeoutMs = DEFAULT_SCAN_TIMEOUT_MS,
    } = options;

    return new Promise((resolve) => {
        const started = Date.now();
        let stdout = "";
        let stderr = "";
        let timedOut = false;
        let settled = false;

        const child = spawn(command, args, {
            cwd,
            env,
            shell: false,
        });

        const timer = setTimeout(() => {
            timedOut = true;
            child.kill("SIGKILL");
        }, timeoutMs);

        const finish = (code, signal, error) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            resolve({
                code,
                signal,
                error,
                timedOut,
                stdout,
                stderr,
                durationMs: Date.now() - started,
            });
        };

        child.stdout.on("data", (chunk) => {
            stdout += chunk;
        });
        child.stderr.on("data", (chunk) => {
            stderr += chunk;
        });
        child.on("error", (error) => finish(null, null, error));
        child.on("close", (code, signal) => finish(code, signal, null));
    });
}

function findRunDir(workspace, domain) {
    const base = path.join(workspace, "scans", String(domain).replace(/\./g, "_"));
    if (!fs.existsSync(base)) return null;
    const runs = fs
        .readdirSync(base)
        .filter((entry) => entry.startsWith("run_"))
        .sort();
    return runs.length > 0 ? path.join(base, runs[runs.length - 1]) : null;
}

function readJson(filePath) {
    try {
        return JSON.parse(fs.readFileSync(filePath, "utf-8"));
    } catch {
        return null;
    }
}

function scannerArgs(scenario, { cookie, baseUrl = scenario.baseUrl }) {
    const args = [
        scenario.domain,
        "--config",
        path.join(PROJECT_ROOT, "config.json"),
        "--max-hosts",
        "1",
        "--no-nmap",
        "--format",
        "json,html,sarif",
        "--check",
        scenario.checks.join(","),
    ];

    if (scenario.active === true) args.push("--active");
    if (scenario.crawl === false) args.push("--no-crawl");
    if (scenario.api === false) args.push("--no-api");
    if (scenario.inventory === false) args.push("--no-inventory");
    if (Number.isInteger(scenario.crawlPages) && scenario.crawlPages > 0) {
        args.push("--crawl-pages", String(scenario.crawlPages));
    }
    if (cookie) {
        args.push("--cookie", cookie);
        // Локальный DVWA в лаборатории работает по plain HTTP; это явный
        // opt-in только для доверенного loopback-стенда.
        if (/^http:\/\//i.test(String(baseUrl))) {
            args.push("--insecure-auth-http");
        }
    }

    // baseUrl передаётся через SCAN_BASE_URL, а не аргументом.
    return args;
}

/**
 * Запускает сканер для одного сценария. Каталог `workspace` должен быть
 * пустым (создаётся вызывающим кодом), чтобы результаты прогонов не
 * смешивались.
 */
export async function runScenario(
    scenario,
    {
        workspace,
        baseUrl = scenario.baseUrl,
        cookie = "",
        timeoutMs = DEFAULT_SCAN_TIMEOUT_MS,
    } = {}
) {
    if (!workspace) {
        throw new TypeError("runScenario: требуется workspace");
    }
    fs.mkdirSync(workspace, { recursive: true });

    const env = {
        ...process.env,
        SCAN_BASE_URL: baseUrl,
    };
    for (const key of Object.keys(env)) {
        if (
            key === "AUTOSEC_NOTIFY" ||
            key === "AUTOSEC_RUN_ID" ||
            key.startsWith("AUTOSEC_WEBHOOK") ||
            key.startsWith("AUTOSEC_TELEGRAM")
        ) {
            delete env[key];
        }
    }

    const child = await runChild(
        process.execPath,
        [SCANNER_PATH, ...scannerArgs(scenario, { cookie, baseUrl })],
        { cwd: workspace, env, timeoutMs }
    );
    const runDir = findRunDir(workspace, scenario.domain);
    const summary = runDir ? readJson(path.join(runDir, "summary.json")) : null;

    return {
        scenario: scenario.name,
        baseUrl,
        runDir,
        summary,
        files: runDir
            ? {
                  summary: fs.existsSync(path.join(runDir, "summary.json")),
                  checks: fs.existsSync(path.join(runDir, "checks.json")),
                  findings: fs.existsSync(path.join(runDir, "findings.json")),
                  sarif: fs.existsSync(path.join(runDir, "findings.sarif")),
                  report: fs.existsSync(path.join(runDir, "report.html")),
                  artifacts: fs.existsSync(
                      path.join(runDir, "artifacts.json")
                  ),
              }
            : {},
        ...child,
    };
}

function createCookieJar() {
    const cookies = new Map();
    return {
        cookies,
        set(name, value) {
            cookies.set(name, value);
        },
        setFromHeaders(setCookie) {
            const list = Array.isArray(setCookie)
                ? setCookie
                : setCookie
                  ? [setCookie]
                  : [];
            for (const raw of list) {
                const pair = String(raw).split(";")[0];
                const index = pair.indexOf("=");
                if (index <= 0) continue;
                const name = pair.slice(0, index).trim();
                const value = pair.slice(index + 1).trim();
                if (name) cookies.set(name, value);
            }
        },
        header() {
            return [...cookies.entries()]
                .map(([name, value]) => `${name}=${value}`)
                .join("; ");
        },
    };
}

function httpRequest(
    url,
    { method = "GET", headers = {}, body = "", jar = null, timeoutMs = 10000 } = {}
) {
    return new Promise((resolve, reject) => {
        let target;
        try {
            target = new URL(url);
        } catch {
            reject(new Error(`некорректный URL: ${url}`));
            return;
        }

        const transport = target.protocol === "https:" ? https : http;
        const requestHeaders = {
            "user-agent": "autosec-lab-e2e/1.0",
            accept: "text/html,application/json;q=0.9,*/*;q=0.8",
            ...headers,
        };
        if (jar && jar.header()) requestHeaders.cookie = jar.header();
        if (body) {
            requestHeaders["content-type"] =
                "application/x-www-form-urlencoded";
            requestHeaders["content-length"] = Buffer.byteLength(body);
        }

        const req = transport.request(
            target,
            { method, headers: requestHeaders, timeout: timeoutMs },
            (res) => {
                const chunks = [];
                let size = 0;
                res.on("data", (chunk) => {
                    if (size >= MAX_BODY_BYTES) return;
                    const slice = chunk.subarray(
                        0,
                        Math.max(0, MAX_BODY_BYTES - size)
                    );
                    chunks.push(slice);
                    size += slice.length;
                });
                res.on("end", () => {
                    jar?.setFromHeaders(res.headers["set-cookie"]);
                    resolve({
                        status: res.statusCode || 0,
                        headers: res.headers,
                        body: Buffer.concat(chunks).toString("utf-8"),
                    });
                });
                res.on("error", reject);
            }
        );

        req.on("timeout", () => {
            req.destroy(new Error(`таймаут ${timeoutMs} мс`));
        });
        req.on("error", reject);
        if (body) req.write(body);
        req.end();
    });
}

function extractUserToken(body) {
    const match = String(body).match(
        /name=['"]user_token['"]\s+value=['"]([^'"]+)['"]/i
    );
    return match ? match[1] : "";
}

function isLoginSuccess(response) {
    const location = String(response.headers.location || "");
    if (
        response.status >= 300 &&
        response.status < 400 &&
        location &&
        !location.includes("login.php")
    ) {
        return true;
    }
    return response.status === 200 && /logout\.php/i.test(response.body);
}

async function dvwaLogin(origin, username, password, timeoutMs) {
    const jar = createCookieJar();
    const page = await httpRequest(`${origin}/login.php`, {
        jar,
        timeoutMs,
    });
    const token = extractUserToken(page.body);
    if (!token) return null;

    const body = new URLSearchParams({
        username,
        password,
        Login: "Login",
        user_token: token,
    }).toString();
    const response = await httpRequest(`${origin}/login.php`, {
        method: "POST",
        jar,
        body,
        timeoutMs,
    });
    return isLoginSuccess(response) ? jar : null;
}

async function dvwaResetDatabase(origin, timeoutMs) {
    const jar = createCookieJar();
    const page = await httpRequest(`${origin}/setup.php`, { jar, timeoutMs });
    const token = extractUserToken(page.body);
    if (!token) {
        throw new Error("DVWA: на /setup.php нет CSRF-токена");
    }
    await httpRequest(`${origin}/setup.php`, {
        method: "POST",
        jar,
        timeoutMs,
        body: new URLSearchParams({
            create_db: "Create / Reset Database",
            user_token: token,
        }).toString(),
    });
}

/**
 * Логинится в DVWA и возвращает cookie для сканера. Если база ещё не
 * создана, автоматически выполняет Create/Reset Database. Уровень
 * безопасности выставляется cookie `security=low` — так же, как в
 * документации лаборатории.
 */
export async function prepareDvwaAuth({
    origin,
    username = "admin",
    password = "password",
    timeoutMs = 10000,
} = {}) {
    const base = String(origin || "").replace(/\/+$/, "");
    if (!base) throw new Error("prepareDvwaAuth: требуется origin");

    let jar = null;
    try {
        jar = await dvwaLogin(base, username, password, timeoutMs);
    } catch {
        jar = null;
    }

    if (!jar) {
        await dvwaResetDatabase(base, timeoutMs);
        jar = await dvwaLogin(base, username, password, timeoutMs);
    }

    if (!jar) {
        throw new Error(
            "DVWA: не удалось войти admin/password даже после Create/Reset Database"
        );
    }

    jar.set("security", "low");
    return {
        cookie: jar.header(),
        credentials: { username },
    };
}

function scenarioAuth(scenario, { manifest, cache }) {
    if (!scenario.auth) return "";
    if (scenario.auth !== "dvwa") {
        throw new Error(
            `сценарий ${scenario.name}: неизвестный auth ${scenario.auth}`
        );
    }

    const scan = manifest.scan?.dvwa;
    if (!scan?.baseUrl) {
        throw new Error("в lab-manifest.json нет scan.dvwa.baseUrl");
    }
    if (cache.has("dvwa")) return cache.get("dvwa");

    const credentials = scan.credentials || {};
    const origin = new URL(scan.baseUrl).origin;
    const promise = prepareDvwaAuth({
        origin,
        username: credentials.username || "admin",
        password: credentials.password || "password",
    }).then((auth) => auth.cookie);
    cache.set("dvwa", promise);
    return promise;
}

export async function runE2E({
    manifestPath = DEFAULT_MANIFEST_PATH,
    scenariosPath = SCENARIOS_PATH,
    profile = "core",
    names = [],
    waitTimeoutMs = 120000,
    timeoutMs = DEFAULT_SCAN_TIMEOUT_MS,
    keep = false,
    logger = console,
} = {}) {
    const manifest = loadManifest(manifestPath);
    const smoke = await runSmoke({
        manifest,
        profile,
        timeoutMs: waitTimeoutMs,
    });
    if (!smoke.ok) {
        const failed = smoke.results
            .filter((result) => !result.ok)
            .map((result) => `${result.name}: ${result.error}`)
            .join("; ");
        throw new Error(
            `лаборатория не готова (${failed}). Запустите npm run lab:up`
        );
    }

    const document = loadScenarios(scenariosPath);
    const errors = validateScenarios(document);
    if (errors.length > 0) {
        throw new Error(`некорректный манифест сценариев: ${errors.join("; ")}`);
    }

    const scenarios = selectScenarios(document, { profile, names });
    if (scenarios.length === 0) {
        throw new Error("для выбранного профиля нет E2E-сценариев");
    }

    const root = fs.mkdtempSync(path.join(os.tmpdir(), "autosec-lab-e2e-"));
    const authCache = new Map();
    const results = [];

    try {
        for (const scenario of scenarios) {
            logger.log?.(`\n[E2E] ${scenario.name}`);
            const started = Date.now();
            let cookie = "";
            let result;
            let evaluation;

            try {
                cookie = await scenarioAuth(scenario, {
                    manifest,
                    cache: authCache,
                });
                result = await runScenario(scenario, {
                    workspace: path.join(root, scenario.name),
                    cookie,
                    timeoutMs,
                });
                evaluation = evaluateExpectations(
                    result.summary,
                    scenario.expect
                );
            } catch (error) {
                result = {
                    scenario: scenario.name,
                    runDir: null,
                    summary: null,
                    files: {},
                    code: null,
                    timedOut: false,
                    stdout: "",
                    stderr: "",
                    durationMs: Date.now() - started,
                };
                evaluation = {
                    ok: false,
                    failures: [error.message],
                    matched: [],
                };
            }

            const ok =
                evaluation.ok &&
                result.code === 0 &&
                result.timedOut !== true;
            const failures = [...evaluation.failures];
            if (result.code !== 0) {
                failures.push(
                    result.timedOut
                        ? `сканер не уложился в ${timeoutMs} мс`
                        : `сканер завершился с кодом ${result.code}`
                );
            }

            const entry = {
                name: scenario.name,
                description: scenario.description || "",
                target: scenario.target || "",
                baseUrl: result.baseUrl || scenario.baseUrl,
                ok,
                durationMs: Date.now() - started,
                runDir: result.runDir,
                exitCode: result.code,
                timedOut: result.timedOut === true,
                failures,
                matched: evaluation.matched,
                files: result.files,
                findings: Array.isArray(result.summary?.findings)
                    ? result.summary.findings.length
                    : 0,
            };
            results.push(entry);

            if (ok) {
                logger.log?.(
                    `  [OK] ${entry.matched.length} ожидаемых находок, ${entry.findings} всего, ${entry.durationMs} мс`
                );
            } else {
                logger.error?.(`  [FAIL] ${failures.join("; ")}`);
                const tail = String(result.stderr || "")
                    .trim()
                    .split("\n")
                    .slice(-8)
                    .join("\n");
                if (tail) logger.error?.(tail);
            }
        }
    } finally {
        if (keep) {
            logger.log?.(`\n[E2E] результаты сохранены: ${root}`);
        } else {
            fs.rmSync(root, { recursive: true, force: true });
            for (const result of results) result.runDir = null;
        }
    }

    return {
        profile: resolveProfile(profile),
        ok: results.every((result) => result.ok),
        services: smoke.results.map((result) => ({
            name: result.name,
            ok: result.ok,
            status: result.status,
        })),
        results,
    };
}

function parseArgs(argv) {
    const options = {
        profile: process.env.LAB_PROFILE || "core",
        names: [],
        waitTimeoutMs: 120000,
        timeoutMs: DEFAULT_SCAN_TIMEOUT_MS,
        keep: false,
        json: false,
        list: false,
        help: false,
    };

    for (let index = 0; index < argv.length; index += 1) {
        const arg = argv[index];
        if (arg === "--profile") {
            options.profile = argv[++index] || "";
        } else if (arg.startsWith("--profile=")) {
            options.profile = arg.slice("--profile=".length);
        } else if (arg === "--scenario") {
            options.names.push(argv[++index] || "");
        } else if (arg.startsWith("--scenario=")) {
            options.names.push(arg.slice("--scenario=".length));
        } else if (arg === "--wait-timeout") {
            options.waitTimeoutMs = Number(argv[++index]);
        } else if (arg.startsWith("--wait-timeout=")) {
            options.waitTimeoutMs = Number(
                arg.slice("--wait-timeout=".length)
            );
        } else if (arg === "--timeout") {
            options.timeoutMs = Number(argv[++index]);
        } else if (arg.startsWith("--timeout=")) {
            options.timeoutMs = Number(arg.slice("--timeout=".length));
        } else if (arg === "--keep") {
            options.keep = true;
        } else if (arg === "--json") {
            options.json = true;
        } else if (arg === "--list") {
            options.list = true;
        } else if (arg === "-h" || arg === "--help") {
            options.help = true;
        } else {
            throw new Error(`неизвестный аргумент: ${arg}`);
        }
    }

    if (!Number.isFinite(options.waitTimeoutMs) || options.waitTimeoutMs <= 0) {
        throw new Error("--wait-timeout должен быть положительным числом мс");
    }
    if (!Number.isFinite(options.timeoutMs) || options.timeoutMs <= 0) {
        throw new Error("--timeout должен быть положительным числом мс");
    }
    return options;
}

function usage() {
    return [
        "Использование: node tests/lab/e2e-runner.js [опции]",
        "",
        "  --profile core|full   профиль готовности лаборатории (по умолчанию core)",
        "  --scenario <name>     выполнить только выбранный сценарий (можно несколько)",
        "  --wait-timeout <ms>   ожидание сервисов (по умолчанию 120000)",
        "  --timeout <ms>        таймаут одного скана (по умолчанию 180000)",
        "  --keep                сохранить временные результаты прогонов",
        "  --json                машинный вывод",
        "  --list                показать доступные сценарии",
        "",
        "Перед запуском поднимите стенд: npm run lab:up",
    ].join("\n");
}

async function main(argv) {
    const options = parseArgs(argv);
    if (options.help) {
        console.log(usage());
        return 0;
    }

    if (options.list) {
        const document = loadScenarios();
        for (const scenario of selectScenarios(document, {
            profile: options.profile,
        })) {
            console.log(
                `${scenario.name.padEnd(24)} ${scenario.target.padEnd(12)} ${scenario.baseUrl}`
            );
        }
        return 0;
    }

    let summary;
    try {
        summary = await runE2E({
            profile: options.profile,
            names: options.names,
            waitTimeoutMs: options.waitTimeoutMs,
            timeoutMs: options.timeoutMs,
            keep: options.keep,
        });
    } catch (error) {
        console.error(`\x1b[31m[-] E2E не выполнен: ${error.message}\x1b[0m`);
        return 1;
    }

    if (options.json) {
        console.log(JSON.stringify(summary, null, 2));
    } else {
        console.log(
            `\n[LAB] E2E (${summary.profile}): ${
                summary.ok ? "OK" : "FAIL"
            }, сценариев ${summary.results.length}`
        );
        for (const result of summary.results) {
            const status = result.ok
                ? "\x1b[32m[OK]\x1b[0m  "
                : "\x1b[31m[FAIL]\x1b[0m";
            console.log(
                `  ${status} ${result.name.padEnd(24)} ${result.durationMs} мс — находок ${result.findings}`
            );
        }
    }

    return summary.ok ? 0 : 1;
}

const isMain =
    process.argv[1] &&
    path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
    main(process.argv.slice(2))
        .then((code) => {
            process.exitCode = code;
        })
        .catch((error) => {
            console.error(`\x1b[31m[-] ${error.message}\x1b[0m`);
            process.exitCode = 1;
        });
}
