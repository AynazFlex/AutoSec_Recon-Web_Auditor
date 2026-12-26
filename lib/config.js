import fs from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";
import { normalizeAuth } from "./auth.js";
import { DEFAULT_CHECKS, normalizeCheckIds } from "./checks/index.js";
import { normalizeCredentialList } from "./checks/auth.js";
import { DEFAULT_NOTIFY, normalizeNotifyConfig } from "./notify.js";
import { normalizeFfufExtensions } from "./ffuf.js";

export const DEFAULT_CONFIG = {
    maxLiveHosts: 25,
    dnsConcurrency: 20,
    httpConcurrency: 5,
    timeoutsMinutes: {
        subfinder: 10,
        httpx: 15,
        dnsx: 10,
        nmap: 45,
        ffuf: 15,
    },
    nmap: {
        enabled: true,
        maxRate: 150,
        hostTimeout: "300s",
        fullPorts: false,
        requireDirectRoute: true,
    },
    auth: {
        profile: "",
        cookie: "",
        headers: {},
        allowInsecureTls: false,
        allowInsecureHttp: false,
        profiles: {},
    },
    ffuf: {
        threads: 20,
        rate: 50,
        timeoutSeconds: 10,
        wordlist: "wordlists/common.txt",
        extensions: [],
        maxResults: 500,
    },
    js: {
        maxScripts: 30,
        maxBytes: 5 * 1024 * 1024,
    },
    crawl: {
        enabled: true,
        maxDepth: 2,
        maxPages: 50,
        maxForms: 100,
        maxLinks: 1000,
        maxScripts: 200,
        maxSitemapUrls: 200,
        respectRobots: true,
    },
    api: {
        enabled: true,
        maxCandidates: 40,
        maxSpecBytes: 2 * 1024 * 1024,
        maxSpecPaths: 300,
        introspectGraphql: true,
        respectRobots: true,
    },
    inventory: {
        enabled: true,
        advisoriesPath: "",
        localProject: "",
        npmAudit: true,
        npmAuditTimeoutMs: 60 * 1000,
        manifests: true,
        maxManifests: 5,
        maxChunks: 200,
    },
    checks: {
        ...structuredClone(DEFAULT_CHECKS),
        selected: [...DEFAULT_CHECKS.selected],
    },
    output: {
        formats: ["html"],
        baseline: "",
    },
    notify: structuredClone(DEFAULT_NOTIFY),
};

export const OUTPUT_FORMATS = ["html", "json", "sarif"];

const CLI_OPTIONS = {
    config: { type: "string" },
    "max-hosts": { type: "string" },
    rate: { type: "string" },
    threads: { type: "string" },
    timeout: { type: "string" },
    wordlist: { type: "string" },
    cookie: { type: "string" },
    header: { type: "string", multiple: true },
    "auth-profile": { type: "string" },
    "insecure-auth-tls": { type: "boolean" },
    "insecure-auth-http": { type: "boolean" },
    "full-ports": { type: "boolean" },
    "no-nmap": { type: "boolean" },
    "allow-proxied-nmap": { type: "boolean" },
    "no-crawl": { type: "boolean" },
    "crawl-depth": { type: "string" },
    "crawl-pages": { type: "string" },
    "no-api": { type: "boolean" },
    "api-candidates": { type: "string" },
    "no-inventory": { type: "boolean" },
    project: { type: "string" },
    advisories: { type: "string" },
    "no-npm-audit": { type: "boolean" },
    check: { type: "string", multiple: true },
    "dry-run": { type: "boolean" },
    active: { type: "boolean" },
    format: { type: "string" },
    baseline: { type: "string" },
    notify: { type: "boolean" },
    "notify-policy": { type: "string" },
    help: { type: "boolean", short: "h" },
};

export function printUsage() {
    console.log(`
Использование: ./run.sh <domain> [опции]
                node scanner.js <domain> [опции]
                node web_scanner.js <domain> [опции]

Опции:
  --config <path>     путь к config.json (по умолчанию ./config.json)
  --max-hosts <n>     максимум хостов (apex + поддомены) для заголовков, TLS и ролей
  --rate <n>          запросов в секунду для ffuf
  --threads <n>       потоков ffuf
  --timeout <min>     таймаут каждой утилиты в минутах
  --wordlist <path>   словарь для ffuf
  --cookie <value>    Cookie для аутентифицированного сканирования
  --header <N: V>     дополнительный HTTP-заголовок (можно несколько раз)
  --auth-profile <n>  активный профиль из auth.profiles (guest/user/admin/…)
  --insecure-auth-tls разрешить auth-заголовки при lenient TLS (небезопасно)
  --insecure-auth-http разрешить auth-заголовки по plain HTTP (небезопасно)
  --format <list>     форматы вывода: html,json,sarif (через запятую)
  --baseline <path>   baseline-файл: известные находки не попадают в экспорт
  --notify            включить уведомления (URL/токены — в config или env)
  --notify-policy <p> когда уведомлять: blocking (по умолчанию) или always
  --no-crawl          пропустить краулер ссылок и форм
  --crawl-depth <n>   максимальная глубина обхода краулера (0–5)
  --crawl-pages <n>   максимум страниц для краулера
  --no-api            пропустить API discovery (OpenAPI/GraphQL)
  --api-candidates <n> максимум API-кандидатов для проверки
  --no-inventory      пропустить инвентарь технологий
  --project <path>    локальный проект для npm audit
  --advisories <path> офлайн-кэш CVE/OSV (JSON)
  --no-npm-audit      не запускать npm audit для --project
  --check <ids>       выполнить только указанные проверки (через запятую)
  --dry-run           показать выбранные проверки без запросов
  --active            разрешить активные проверки
  --full-ports        сканировать все порты 1-65535 (очень долго)
  --no-nmap           пропустить сканирование портов
  --allow-proxied-nmap разрешить nmap при TUN/VPN-маршруте (результаты могут быть ложными)
  -h, --help          показать эту справку
`);
}

/**
 * Разбирает список форматов через запятую, убирает дубликаты и
 * неизвестные значения. Пустой результат означает html по умолчанию.
 */
export function parseFormats(value) {
    const rawValues = Array.isArray(value) ? value : [value];
    const formats = [];

    for (const rawValue of rawValues) {
        for (const part of String(rawValue ?? "").split(",")) {
            const format = part.trim().toLowerCase();
            if (!format) continue;
            if (!OUTPUT_FORMATS.includes(format)) {
                console.error(
                    `\x1b[33m[!] Неизвестный формат "${format}", доступны: ${OUTPUT_FORMATS.join(", ")}\x1b[0m`
                );
                continue;
            }
            if (!formats.includes(format)) formats.push(format);
        }
    }

    return formats.length > 0 ? formats : ["html"];
}

export function parseCli(argv) {
    try {
        return parseArgs({
            args: argv,
            allowPositionals: true,
            options: CLI_OPTIONS,
        });
    } catch (err) {
        console.error(`\x1b[31m[-] ${err.message}\x1b[0m`);
        printUsage();
        process.exit(1);
    }
}

function deepMerge(target, source) {
    for (const [key, value] of Object.entries(source)) {
        const isObject =
            value && typeof value === "object" && !Array.isArray(value);
        if (
            isObject &&
            target[key] &&
            typeof target[key] === "object" &&
            !Array.isArray(target[key])
        ) {
            deepMerge(target[key], value);
        } else {
            target[key] = value;
        }
    }
    return target;
}

function toInt(value, fallback, min, max) {
    const parsed = Number.parseInt(value, 10);
    if (!Number.isFinite(parsed)) return fallback;
    return Math.min(max, Math.max(min, parsed));
}

function applyOverrides(config, cli) {
    if (!config.auth || typeof config.auth !== "object") {
        config.auth = {
            profile: "",
            cookie: "",
            headers: {},
            allowInsecureTls: false,
            allowInsecureHttp: false,
            profiles: {},
        };
    }
    if (!config.auth.headers || typeof config.auth.headers !== "object") {
        config.auth.headers = {};
    }
    if (
        !config.auth.profiles ||
        typeof config.auth.profiles !== "object" ||
        Array.isArray(config.auth.profiles)
    ) {
        config.auth.profiles = {};
    }
    if (!config.output || typeof config.output !== "object") {
        config.output = {
            formats: [...DEFAULT_CONFIG.output.formats],
            baseline: DEFAULT_CONFIG.output.baseline,
        };
    }
    if (!config.crawl || typeof config.crawl !== "object") {
        config.crawl = structuredClone(DEFAULT_CONFIG.crawl);
    }
    if (!config.api || typeof config.api !== "object") {
        config.api = structuredClone(DEFAULT_CONFIG.api);
    }
    if (!config.inventory || typeof config.inventory !== "object") {
        config.inventory = structuredClone(DEFAULT_CONFIG.inventory);
    }
    if (!config.checks || typeof config.checks !== "object") {
        config.checks = structuredClone(DEFAULT_CONFIG.checks);
    }
    if (!config.notify || typeof config.notify !== "object") {
        config.notify = structuredClone(DEFAULT_CONFIG.notify);
    }

    if (cli["max-hosts"] !== undefined) {
        config.maxLiveHosts = toInt(cli["max-hosts"], config.maxLiveHosts, 1, 200);
    }
    if (cli.rate !== undefined) {
        config.ffuf.rate = toInt(cli.rate, config.ffuf.rate, 1, 1000);
    }
    if (cli.threads !== undefined) {
        config.ffuf.threads = toInt(cli.threads, config.ffuf.threads, 1, 200);
    }
    if (cli.timeout !== undefined) {
        const timeout = toInt(cli.timeout, 10, 1, 240);
        for (const tool of Object.keys(config.timeoutsMinutes)) {
            config.timeoutsMinutes[tool] = timeout;
        }
    }
    if (cli.wordlist !== undefined) {
        config.ffuf.wordlist = cli.wordlist;
    }
    if (cli.cookie !== undefined) {
        config.auth.cookie = cli.cookie;
    }
    if (cli["auth-profile"] !== undefined) {
        config.auth.profile = cli["auth-profile"];
    }
    const headerArgs = Array.isArray(cli.header)
        ? cli.header
        : cli.header
          ? [cli.header]
          : [];
    for (const raw of headerArgs) {
        const separator = raw.indexOf(":");
        if (separator <= 0) {
            console.error(
                `\x1b[31m[-] Некорректный --header "${raw}": ожидается "Name: value".\x1b[0m`
            );
            continue;
        }
        config.auth.headers[raw.slice(0, separator).trim()] = raw
            .slice(separator + 1)
            .trim();
    }
    if (cli["full-ports"]) {
        config.nmap.fullPorts = true;
    }
    if (cli["no-nmap"]) {
        config.nmap.enabled = false;
    }
    if (cli["allow-proxied-nmap"]) {
        config.nmap.requireDirectRoute = false;
    }
    if (cli["no-crawl"]) {
        config.crawl.enabled = false;
    }
    if (cli["crawl-depth"] !== undefined) {
        config.crawl.maxDepth = toInt(cli["crawl-depth"], config.crawl.maxDepth, 0, 5);
    }
    if (cli["crawl-pages"] !== undefined) {
        config.crawl.maxPages = toInt(cli["crawl-pages"], config.crawl.maxPages, 1, 500);
    }
    if (cli["no-api"]) {
        config.api.enabled = false;
    }
    if (cli["api-candidates"] !== undefined) {
        config.api.maxCandidates = toInt(
            cli["api-candidates"],
            config.api.maxCandidates,
            1,
            200
        );
    }
    if (cli["no-inventory"]) {
        config.inventory.enabled = false;
    }
    if (cli.project !== undefined) {
        config.inventory.localProject = String(cli.project);
    }
    if (cli.advisories !== undefined) {
        config.inventory.advisoriesPath = String(cli.advisories);
    }
    if (cli["no-npm-audit"]) {
        config.inventory.npmAudit = false;
    }
    if (cli.check !== undefined) {
        config.checks.selected = normalizeCheckIds(cli.check);
    }
    if (cli["dry-run"]) {
        config.checks.dryRun = true;
    }
    if (cli.active) {
        config.checks.active = true;
    }
    if (cli["insecure-auth-tls"]) {
        config.auth.allowInsecureTls = true;
    }
    if (cli["insecure-auth-http"]) {
        config.auth.allowInsecureHttp = true;
    }
    if (cli.format !== undefined) {
        config.output.formats = parseFormats(cli.format);
    }
    if (cli.baseline !== undefined) {
        config.output.baseline = cli.baseline;
    }
    if (cli.notify) {
        config.notify.enabled = true;
    }
    if (
        cli["notify-policy"] === "blocking" ||
        cli["notify-policy"] === "always"
    ) {
        config.notify.policy = cli["notify-policy"];
    }
}

function validateConfig(config) {
    if (!config.timeoutsMinutes || typeof config.timeoutsMinutes !== "object") {
        config.timeoutsMinutes = structuredClone(DEFAULT_CONFIG.timeoutsMinutes);
    }
    if (!config.nmap || typeof config.nmap !== "object") {
        config.nmap = structuredClone(DEFAULT_CONFIG.nmap);
    }
    if (!config.ffuf || typeof config.ffuf !== "object") {
        config.ffuf = structuredClone(DEFAULT_CONFIG.ffuf);
    }
    if (!config.js || typeof config.js !== "object") {
        config.js = structuredClone(DEFAULT_CONFIG.js);
    }
    if (!config.output || typeof config.output !== "object") {
        config.output = structuredClone(DEFAULT_CONFIG.output);
    }

    config.maxLiveHosts = toInt(config.maxLiveHosts, 25, 1, 200);
    config.dnsConcurrency = toInt(config.dnsConcurrency, 20, 1, 100);
    config.httpConcurrency = toInt(config.httpConcurrency, 5, 1, 50);

    for (const tool of Object.keys(DEFAULT_CONFIG.timeoutsMinutes)) {
        config.timeoutsMinutes[tool] = toInt(
            config.timeoutsMinutes[tool],
            DEFAULT_CONFIG.timeoutsMinutes[tool],
            1,
            240
        );
    }

    config.nmap.enabled = config.nmap.enabled !== false;
    config.nmap.maxRate = toInt(config.nmap.maxRate, 150, 1, 5000);
    config.nmap.hostTimeout = String(config.nmap.hostTimeout || "300s");
    config.nmap.fullPorts = config.nmap.fullPorts === true;
    config.nmap.requireDirectRoute = config.nmap.requireDirectRoute !== false;

    config.auth = normalizeAuth(config.auth);

    config.ffuf.threads = toInt(config.ffuf.threads, 20, 1, 200);
    config.ffuf.rate = toInt(config.ffuf.rate, 50, 1, 1000);
    config.ffuf.timeoutSeconds = toInt(
        config.ffuf.timeoutSeconds,
        10,
        1,
        120
    );
    config.ffuf.wordlist = String(
        config.ffuf.wordlist || DEFAULT_CONFIG.ffuf.wordlist
    );
    config.ffuf.extensions = normalizeFfufExtensions(config.ffuf.extensions);
    config.ffuf.maxResults = toInt(
        config.ffuf.maxResults,
        DEFAULT_CONFIG.ffuf.maxResults,
        1,
        5000
    );

    config.js.maxScripts = toInt(config.js.maxScripts, 30, 1, 200);
    config.js.maxBytes = toInt(config.js.maxBytes, 5 * 1024 * 1024, 1024, 50 * 1024 * 1024);

    if (!config.crawl || typeof config.crawl !== "object") {
        config.crawl = structuredClone(DEFAULT_CONFIG.crawl);
    }
    config.crawl.enabled = config.crawl.enabled !== false;
    config.crawl.maxDepth = toInt(config.crawl.maxDepth, 2, 0, 5);
    config.crawl.maxPages = toInt(config.crawl.maxPages, 50, 1, 500);
    config.crawl.maxForms = toInt(config.crawl.maxForms, 100, 1, 1000);
    config.crawl.maxLinks = toInt(config.crawl.maxLinks, 1000, 1, 10000);
    config.crawl.maxScripts = toInt(config.crawl.maxScripts, 200, 1, 2000);
    config.crawl.maxSitemapUrls = toInt(
        config.crawl.maxSitemapUrls,
        200,
        1,
        1000
    );
    config.crawl.respectRobots = config.crawl.respectRobots !== false;

    if (!config.api || typeof config.api !== "object") {
        config.api = structuredClone(DEFAULT_CONFIG.api);
    }
    config.api.enabled = config.api.enabled !== false;
    config.api.maxCandidates = toInt(
        config.api.maxCandidates,
        40,
        1,
        200
    );
    config.api.maxSpecBytes = toInt(
        config.api.maxSpecBytes,
        2 * 1024 * 1024,
        1024,
        20 * 1024 * 1024
    );
    config.api.maxSpecPaths = toInt(config.api.maxSpecPaths, 300, 1, 1000);
    config.api.introspectGraphql = config.api.introspectGraphql !== false;
    config.api.respectRobots = config.api.respectRobots !== false;
    for (const key of ["specPaths", "graphqlPaths", "commonPaths"]) {
        if (!Array.isArray(config.api[key])) continue;
        config.api[key] = config.api[key]
            .filter(
                (value) => typeof value === "string" && value.startsWith("/")
            )
            .slice(0, 100);
    }

    if (!config.inventory || typeof config.inventory !== "object") {
        config.inventory = structuredClone(DEFAULT_CONFIG.inventory);
    }
    config.inventory.enabled = config.inventory.enabled !== false;
    config.inventory.advisoriesPath =
        typeof config.inventory.advisoriesPath === "string"
            ? config.inventory.advisoriesPath
            : "";
    config.inventory.localProject =
        typeof config.inventory.localProject === "string"
            ? config.inventory.localProject
            : "";
    config.inventory.npmAudit = config.inventory.npmAudit !== false;
    config.inventory.npmAuditTimeoutMs = toInt(
        config.inventory.npmAuditTimeoutMs,
        60 * 1000,
        5 * 1000,
        5 * 60 * 1000
    );
    config.inventory.manifests = config.inventory.manifests !== false;
    config.inventory.maxManifests = toInt(
        config.inventory.maxManifests,
        5,
        0,
        20
    );
    config.inventory.maxChunks = toInt(
        config.inventory.maxChunks,
        200,
        0,
        2000
    );

    if (!config.checks || typeof config.checks !== "object") {
        config.checks = structuredClone(DEFAULT_CONFIG.checks);
    }
    config.checks.enabled = config.checks.enabled !== false;
    config.checks.selected = normalizeCheckIds(config.checks.selected);
    config.checks.dryRun = config.checks.dryRun === true;
    config.checks.active = config.checks.active === true;
    config.checks.maxRequestsPerCheck = toInt(
        config.checks.maxRequestsPerCheck,
        DEFAULT_CHECKS.maxRequestsPerCheck,
        1,
        200
    );
    config.checks.rate = toInt(
        config.checks.rate,
        DEFAULT_CHECKS.rate,
        0,
        200
    );
    config.checks.burst = toInt(
        config.checks.burst,
        DEFAULT_CHECKS.burst,
        1,
        200
    );
    config.checks.timeoutMs = toInt(
        config.checks.timeoutMs,
        DEFAULT_CHECKS.timeoutMs,
        1000,
        120000
    );

    if (!config.checks.ssrf || typeof config.checks.ssrf !== "object") {
        config.checks.ssrf = structuredClone(DEFAULT_CHECKS.ssrf);
    }
    config.checks.ssrf.listenHost =
        typeof config.checks.ssrf.listenHost === "string" &&
        config.checks.ssrf.listenHost.trim()
            ? config.checks.ssrf.listenHost.trim()
            : DEFAULT_CHECKS.ssrf.listenHost;
    config.checks.ssrf.callbackBase =
        typeof config.checks.ssrf.callbackBase === "string"
            ? config.checks.ssrf.callbackBase.trim()
            : DEFAULT_CHECKS.ssrf.callbackBase;
    config.checks.ssrf.port = toInt(
        config.checks.ssrf.port,
        DEFAULT_CHECKS.ssrf.port,
        0,
        65535
    );
    config.checks.ssrf.waitMs = toInt(
        config.checks.ssrf.waitMs,
        DEFAULT_CHECKS.ssrf.waitMs,
        100,
        10000
    );

    if (!config.checks.auth || typeof config.checks.auth !== "object") {
        config.checks.auth = structuredClone(DEFAULT_CHECKS.auth);
    }
    config.checks.auth.defaultCreds =
        config.checks.auth.defaultCreds === true;
    config.checks.auth.maxAttempts = toInt(
        config.checks.auth.maxAttempts,
        DEFAULT_CHECKS.auth.maxAttempts,
        1,
        10
    );
    config.checks.auth.delayMs = toInt(
        config.checks.auth.delayMs,
        DEFAULT_CHECKS.auth.delayMs,
        0,
        10000
    );
    config.checks.auth.credentials = normalizeCredentialList(
        config.checks.auth.credentials
    );

    if (!config.checks.upload || typeof config.checks.upload !== "object") {
        config.checks.upload = structuredClone(DEFAULT_CHECKS.upload);
    }
    config.checks.upload.probe = config.checks.upload.probe === true;
    config.checks.upload.maxForms = toInt(
        config.checks.upload.maxForms,
        DEFAULT_CHECKS.upload.maxForms,
        1,
        5
    );
    config.checks.upload.maxBytes = toInt(
        config.checks.upload.maxBytes,
        DEFAULT_CHECKS.upload.maxBytes,
        256,
        256 * 1024
    );

    if (!config.checks.race || typeof config.checks.race !== "object") {
        config.checks.race = structuredClone(DEFAULT_CHECKS.race);
    }
    config.checks.race.maxFindings = toInt(
        config.checks.race.maxFindings,
        DEFAULT_CHECKS.race.maxFindings,
        1,
        20
    );

    if (!config.checks.cve || typeof config.checks.cve !== "object") {
        config.checks.cve = structuredClone(DEFAULT_CHECKS.cve);
    }
    config.checks.cve.maxFindings = toInt(
        config.checks.cve.maxFindings,
        DEFAULT_CHECKS.cve.maxFindings,
        1,
        500
    );
    config.checks.cve.nuclei = config.checks.cve.nuclei === true;
    config.checks.cve.nucleiTimeoutMs = toInt(
        config.checks.cve.nucleiTimeoutMs,
        DEFAULT_CHECKS.cve.nucleiTimeoutMs,
        5 * 1000,
        30 * 60 * 1000
    );
    config.checks.cve.nucleiRateLimit = toInt(
        config.checks.cve.nucleiRateLimit,
        DEFAULT_CHECKS.cve.nucleiRateLimit,
        1,
        150
    );
    config.checks.cve.nucleiSeverity =
        typeof config.checks.cve.nucleiSeverity === "string" &&
        config.checks.cve.nucleiSeverity.trim()
            ? config.checks.cve.nucleiSeverity.trim()
            : DEFAULT_CHECKS.cve.nucleiSeverity;

    config.output.formats = parseFormats(
        config.output.formats ?? DEFAULT_CONFIG.output.formats
    );
    config.output.baseline =
        typeof config.output.baseline === "string"
            ? config.output.baseline
            : DEFAULT_CONFIG.output.baseline;

    config.notify = normalizeNotifyConfig(
        config.notify ?? DEFAULT_CONFIG.notify
    );

    return config;
}

export function loadConfig(cli = {}) {
    const configPath = cli.config
        ? path.resolve(cli.config)
        : path.resolve("config.json");

    let fileConfig = {};

    if (fs.existsSync(configPath)) {
        try {
            fileConfig = JSON.parse(fs.readFileSync(configPath, "utf-8"));
        } catch (err) {
            console.error(
                `\x1b[31m[-] Не удалось прочитать ${configPath}: ${err.message}\x1b[0m`
            );
            process.exit(1);
        }
    }

    const config = deepMerge(structuredClone(DEFAULT_CONFIG), fileConfig);
    applyOverrides(config, cli);
    return validateConfig(config);
}

export function minutesToMs(minutes) {
    return Math.max(1, Number(minutes) || 1) * 60 * 1000;
}

export function resolveWordlistPath(wordlist, baseDir) {
    if (path.isAbsolute(wordlist)) return wordlist;
    const candidates = [
        path.resolve(baseDir, wordlist),
        path.resolve(wordlist),
    ];
    for (const candidate of candidates) {
        if (fs.existsSync(candidate)) return candidate;
    }
    return candidates[0];
}
