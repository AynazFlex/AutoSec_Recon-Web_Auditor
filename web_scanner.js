import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
    findMissingTools,
    runTool,
    mapLimit,
    normalizeDomain,
    createLogStream,
    addFinding,
} from "./lib/tools.js";
import { renderReport } from "./lib/report.js";
import {
    buildTlsTargets,
    checkTlsHost,
    buildTlsFindings,
    probeWeakProtocols,
    collectCertSubdomains,
} from "./lib/tls.js";
import {
    buildHeaderFindings,
    buildFuzzFindings,
    mergeHeaderCheckFindings,
} from "./lib/findings.js";
import {
    buildAuthHeaders,
    buildFfufAuthArgs,
    getAuthProfiles,
    resolveAuthProfile,
    compareRoleResponses,
    buildAuthRoleFindings,
} from "./lib/auth.js";
import { createScope } from "./lib/scope.js";
import { createHttpClient } from "./lib/http.js";
import { crawlSite, buildCrawlFindings, extractScripts, extractJsEndpoints } from "./lib/crawl.js";
import { discoverApi, buildApiFindings } from "./lib/api.js";
import {
    scanJsSecrets,
    extractSourceMapUrl,
    parseSourceMap,
} from "./lib/js-osint.js";
import {
    buildInventory,
    buildInventoryFindings,
    buildUnifiedInventory,
    validateInventory,
    extractScriptChunks,
} from "./lib/inventory.js";
import {
    createDefaultCheckRegistry,
    runChecks,
} from "./lib/checks/index.js";
import {
    compareFindings,
    findPreviousRunDir,
    resolveRunDir,
} from "./lib/diff.js";
import { redactUrl } from "./lib/evidence.js";
import { detectCms } from "./lib/cms.js";
import { buildFfufArgs, parseFfufJson } from "./lib/ffuf.js";
import { writeExports } from "./lib/export/index.js";
import { writeArtifactManifest } from "./lib/export/artifacts.js";
import { notifyRun } from "./lib/notify.js";
import {
    parseCli,
    loadConfig,
    printUsage,
    minutesToMs,
    resolveWordlistPath,
} from "./lib/config.js";

const ROOT_DIR = path.dirname(fileURLToPath(import.meta.url));
const { values, positionals } = parseCli(process.argv.slice(2));

if (values.help) {
    printUsage();
    process.exit(0);
}

const RAW_DOMAIN = positionals[0];

if (!RAW_DOMAIN) {
    console.error("\x1b[31m[-] Ошибка: Не указан целевой домен!\x1b[0m");
    printUsage();
    process.exit(1);
}

const TARGET_DOMAIN = normalizeDomain(RAW_DOMAIN);

if (!TARGET_DOMAIN) {
    console.error("\x1b[31m[-] Ошибка: Некорректный формат домена!\x1b[0m");
    process.exit(1);
}

const config = loadConfig(values);

const DOMAIN_DIR_NAME = TARGET_DOMAIN.replace(/\./g, "_");
const BASE_SCAN_DIR = path.join("scans", DOMAIN_DIR_NAME);
const RUN_DIR = resolveRunDir(BASE_SCAN_DIR);

const SUMMARY_JSON_PATH = path.join(RUN_DIR, "summary.json");

let scanSummary = {
    domain: TARGET_DOMAIN,
    timestamp: new Date().toLocaleString("ru-RU"),
    subdomains: [],
    dnsAudit: { spf: null, dmarc: null, cnames: [] },
    liveHosts: [],
    openPorts: [],
    securityHeaders: [],
    fuzzResults: [],
    cms: "Не определено",
    cmsDetails: [],
    server: "Не определено",
    jsSecrets: [],
    jsEndpoints: [],
    jsChunks: [],
    tls: null,
    tlsHosts: [],
    certSubdomains: [],
    authRoles: [],
    authRoleDiffs: [],
    crawl: null,
    api: null,
    tech: null,
    checks: null,
    findings: [],
    diff: null,
    retest: null,
};

if (fs.existsSync(SUMMARY_JSON_PATH)) {
    try {
        scanSummary = {
            ...scanSummary,
            ...JSON.parse(fs.readFileSync(SUMMARY_JSON_PATH, "utf-8")),
        };
    } catch (err) {
        console.error(`[-] Не удалось прочитать summary.json: ${err.message}`);
    }
} else {
    console.warn(
        "\x1b[33m[!] summary.json не найден: веб-аудит запускается без данных инфраструктурного сканирования.\x1b[0m"
    );
}

if (!Array.isArray(scanSummary.findings)) scanSummary.findings = [];
if (!Array.isArray(scanSummary.liveHosts)) scanSummary.liveHosts = [];

// Повторный запуск веб-аудита не должен дублировать его собственные находки.
const WEB_CATEGORIES = new Set(["headers", "tls", "fuzz", "js", "auth", "crawl", "api", "inventory", "checks"]);
scanSummary.findings = scanSummary.findings.filter(
    (finding) => !WEB_CATEGORIES.has(finding.category)
);

const add = (finding) => addFinding(scanSummary, finding);

const UA =
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 " +
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";

// Профили ролей: cookie/header/token на профиль из auth.profiles.
// Профиль без учётных данных (guest) допустим как baseline для сравнения.
const AUTH_PROFILES = getAuthProfiles(config.auth);
const ACTIVE_PROFILE_NAME = String(config.auth.profile || "").trim();

if (
    ACTIVE_PROFILE_NAME &&
    !AUTH_PROFILES.some((profile) => profile.name === ACTIVE_PROFILE_NAME)
) {
    console.error(
        `\x1b[31m[-] Неизвестный auth-профиль "${ACTIVE_PROFILE_NAME}". ` +
            `Доступны: ${AUTH_PROFILES.map((profile) => profile.name).join(", ") || "нет"}\x1b[0m`
    );
    process.exit(1);
}

const ACTIVE_AUTH = ACTIVE_PROFILE_NAME
    ? resolveAuthProfile(config.auth, ACTIVE_PROFILE_NAME)
    : config.auth;
const AUTH_HEADERS = buildAuthHeaders(ACTIVE_AUTH);
const HAS_AUTH = Object.keys(AUTH_HEADERS).length > 0;
const ALLOW_INSECURE_AUTH =
    config.auth.allowInsecureTls === true ||
    ACTIVE_AUTH.allowInsecureTls === true;

// С учётными данными используем strict TLS, чтобы не отправлять cookie/token
// по соединению с невалидным сертификатом. Lenient остаётся для обычного
// сканирования хостов с самоподписанными сертификатами; явный opt-in —
// auth.allowInsecureTls / --insecure-auth-tls или профильный allowInsecureTls.
const AUTH_TLS_MODE =
    HAS_AUTH && !ALLOW_INSECURE_AUTH ? "strict" : "lenient";
const ALLOW_INSECURE_AUTH_HTTP =
    config.auth.allowInsecureHttp === true ||
    ACTIVE_AUTH.allowInsecureHttp === true;
const AUTH_PROFILES_WITH_CREDENTIALS = AUTH_PROFILES.filter(
    (profile) => Object.keys(profile.headers).length > 0
);
const HAS_ANY_AUTH =
    HAS_AUTH || AUTH_PROFILES_WITH_CREDENTIALS.length > 0;
const HTTP_AUTH_BLOCKED_PROFILES = AUTH_PROFILES_WITH_CREDENTIALS.filter(
    (profile) =>
        !ALLOW_INSECURE_AUTH_HTTP &&
        profile.allowInsecureHttp !== true
).map((profile) => profile.name);
const HTTP_AUTH_BLOCKED =
    HTTP_AUTH_BLOCKED_PROFILES.length > 0 ||
    (HAS_AUTH && !ALLOW_INSECURE_AUTH_HTTP);

// Scope: целевой домен с поддоменами + явно разрешённый хост стенда.
const scopeAllow = [];
if (process.env.SCAN_BASE_URL) {
    try {
        scopeAllow.push(new URL(process.env.SCAN_BASE_URL).hostname);
    } catch {
        // Некорректный SCAN_BASE_URL обработается позже при запуске.
    }
}

const scope = createScope({ domain: TARGET_DOMAIN, allow: scopeAllow });

// Единый безопасный клиент: проверка scope на каждый запрос и каждый hop
// редиректа, учётные данные только в scope, rate limit, timeout, лимит
// тела ответа и редиректов, safe mode (GET/HEAD/OPTIONS).
const httpClientOptions = {
    scope,
    auth: AUTH_HEADERS,
    authProfiles: Object.fromEntries(
        AUTH_PROFILES.map((profile) => [
            profile.name,
            {
                headers: profile.headers,
                allowInsecureTls: profile.allowInsecureTls,
                allowInsecureHttp: profile.allowInsecureHttp,
            },
        ])
    ),
    userAgent: UA,
    timeoutMs: 8000,
    maxRedirects: 3,
    maxBodyBytes: config.js.maxBytes,
    rate: 10,
    tls: AUTH_TLS_MODE,
    allowInsecureAuth: ALLOW_INSECURE_AUTH,
    allowInsecureHttp: ALLOW_INSECURE_AUTH_HTTP,
};

const httpClient = createHttpClient({
    ...httpClientOptions,
    safeMode: true,
});

// C2.5/C2.6: отдельный клиент только для opt-in POST-проверок
// (default creds и upload probe). POST разрешён лишь этим проверкам;
// по умолчанию клиента нет.
const writeHttpClient =
    config.checks.auth?.defaultCreds === true ||
    config.checks.upload?.probe === true
        ? createHttpClient({
              ...httpClientOptions,
              safeMode: true,
              allowedMethods: ["POST"],
          })
        : null;

let logStream = null;
const logLine = (text) => logStream?.write(`${text}\n`);

const CERT_ERRORS = new Set([
    "DEPTH_ZERO_SELF_SIGNED_CERT",
    "SELF_SIGNED_CERT_IN_CHAIN",
    "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
    "UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
    "CERT_HAS_EXPIRED",
    "ERR_TLS_CERT_ALTNAME_INVALID",
]);

const NETWORK_ERRORS = new Set([
    "ECONNREFUSED",
    "ENOTFOUND",
    "EAI_AGAIN",
    "ETIMEDOUT",
    "ECONNRESET",
    "EHOSTUNREACH",
]);

async function probeTarget() {
    const httpsUrl = `https://${TARGET_DOMAIN}`;

    try {
        await httpClient.get(httpsUrl, { tls: "strict" });
        scanSummary.tls = { valid: true, error: null };
        return httpsUrl;
    } catch (err) {
        const code = err.code || err.message;

        if (
            CERT_ERRORS.has(code) ||
            /certificate|self[- ]signed|altname/i.test(String(err.message))
        ) {
            scanSummary.tls = { valid: false, error: code };
            return httpsUrl;
        }

        scanSummary.tls = { valid: false, error: code };

        if (NETWORK_ERRORS.has(code)) {
            return `http://${TARGET_DOMAIN}`;
        }

        // Ошибка не связана с TLS/сетью (например, цикл редиректов).
        return httpsUrl;
    }
}

const HEADER_CHECKS = {
    "strict-transport-security": "Защита HSTS",
    "x-frame-options": "Защита от Clickjacking",
    "x-content-type-options": "Защита от MIME-sniffing",
    "content-security-policy": "Защита от XSS",
    "referrer-policy": "Управление Referrer",
};

async function collectHeaders(hostUrl) {
    try {
        const response = await httpClient.get(hostUrl);
        const host = new URL(hostUrl).hostname;

        for (const [header, description] of Object.entries(HEADER_CHECKS)) {
            scanSummary.securityHeaders.push({
                host,
                header,
                description,
                present: Boolean(response.headers[header]),
            });
        }
        return true;
    } catch (err) {
        logLine(`[headers] ${hostUrl}: ${err.message}`);
        return false;
    }
}

/**
 * URL для проверок: apex + до maxLiveHosts живых поддоменов.
 * Один и тот же список используют проверка заголовков и сравнение ролей.
 */
function buildCheckUrls(baseUrl) {
    const urls = [baseUrl];
    const seenHosts = new Set([new URL(baseUrl).hostname]);

    for (const line of scanSummary.liveHosts) {
        const match = line.match(/https?:\/\/[^\s]+/);
        if (!match) continue;
        try {
            const parsed = new URL(match[0]);
            if (seenHosts.has(parsed.hostname)) continue;
            seenHosts.add(parsed.hostname);
            urls.push(parsed.origin);
        } catch {
            // Некорректная строка httpx — пропускаем.
        }
        if (urls.length >= config.maxLiveHosts) break;
    }

    return urls;
}

async function checkSecurityHeaders(baseUrl) {
    console.log(
        `\n\x1b[34m--- ЭТАП 1: Анализ HTTP-заголовков безопасности ---\x1b[0m`
    );

    scanSummary.securityHeaders = [];

    const urls = buildCheckUrls(baseUrl);

    const results = await mapLimit(urls, config.httpConcurrency, collectHeaders);
    const reachable = results.filter(Boolean).length;

    console.log(
        `  \x1b[36m[*] Проверено хостов: ${reachable} из ${urls.length}\x1b[0m`
    );
    for (const finding of buildHeaderFindings(scanSummary.securityHeaders)) {
        add(finding);
    }
    return reachable;
}

async function sampleAuthRole(url, profile) {
    const tlsMode =
        profile.allowInsecureTls || ALLOW_INSECURE_AUTH ? "lenient" : "strict";

    try {
        const response = await httpClient.get(url, {
            profile: profile.name,
            responseType: "text",
            tls: tlsMode,
        });
        const body = typeof response.data === "string" ? response.data : "";

        return {
            profile: profile.name,
            url,
            status: response.status,
            bodyLength: Buffer.byteLength(body, "utf-8"),
            contentType: response.headers?.["content-type"] || "",
            location: response.headers?.location || "",
        };
    } catch (err) {
        logLine(`[auth] ${profile.name} ${url}: ${err.message}`);
        return {
            profile: profile.name,
            url,
            error: err.code || err.message,
        };
    }
}

async function checkAuthRoles(baseUrl) {
    console.log(
        `\n\x1b[34m--- ЭТАП 1.5: Сравнение auth-ролей ---\x1b[0m`
    );

    scanSummary.authRoles = AUTH_PROFILES.map((profile) => profile.name);
    scanSummary.authRoleDiffs = [];

    if (AUTH_PROFILES.length < 2) {
        console.log(
            "  \x1b[36m[*] Настроено меньше двух профилей — сравнение пропущено\x1b[0m"
        );
        return;
    }

    const urls = buildCheckUrls(baseUrl);
    const samples = await mapLimit(urls, config.httpConcurrency, async (url) => {
        const urlSamples = [];
        for (const profile of AUTH_PROFILES) {
            urlSamples.push(await sampleAuthRole(url, profile));
        }
        return urlSamples;
    });

    const diffs = compareRoleResponses(samples.flat());
    scanSummary.authRoleDiffs = diffs;

    for (const finding of buildAuthRoleFindings(diffs)) {
        add(finding);
    }

    console.log(
        `  \x1b[36m[*] Профили: ${scanSummary.authRoles.join(", ")}; URL с различиями: ${diffs.length}\x1b[0m`
    );
}

async function checkAllTls(baseUrl) {
    console.log(
        `\n\x1b[34m--- ЭТАП 2: TLS-аудит всех живых хостов ---\x1b[0m`
    );

    const targets = buildTlsTargets(
        baseUrl,
        scanSummary.liveHosts,
        config.maxLiveHosts,
        scope
    );
    const results = await mapLimit(targets, config.httpConcurrency, (target) =>
        checkTlsHost(target)
    );

    const resultsWithWeak = await mapLimit(
        results,
        config.httpConcurrency,
        async (result) => {
            if (!result?.valid) return { ...result, weakProtocols: [] };
            try {
                const probe = await probeWeakProtocols(result);
                return {
                    ...result,
                    weakProtocols: Array.isArray(probe.supported)
                        ? probe.supported
                        : [],
                };
            } catch {
                return { ...result, weakProtocols: [] };
            }
        }
    );

    scanSummary.tlsHosts = resultsWithWeak;
    scanSummary.certSubdomains = collectCertSubdomains(resultsWithWeak, scope);

    const apexHost = new URL(baseUrl).hostname;
    const apexTls =
        resultsWithWeak.find((result) => result.hostname === apexHost) ||
        resultsWithWeak[0];
    if (apexTls) {
        scanSummary.tls = { valid: apexTls.valid, error: apexTls.error };
    }

    for (const finding of buildTlsFindings(resultsWithWeak)) {
        add(finding);
    }

    const valid = resultsWithWeak.filter((result) => result.valid).length;
    console.log(
        `  \x1b[36m[*] Проверено TLS: ${resultsWithWeak.length} хостов, валидных: ${valid}\x1b[0m`
    );

    return valid;
}

async function fuzzWebFiles(baseUrl) {
    console.log(
        `\n\x1b[34m--- ЭТАП 3: Высокоскоростной фаззинг через FFUF ---\x1b[0m`
    );

    if (findMissingTools(["ffuf"]).length > 0) {
        console.warn(
            "\x1b[33m[!] ffuf не найден — фаззинг пропущен.\x1b[0m"
        );
        return;
    }

    let wordlistPath = resolveWordlistPath(config.ffuf.wordlist, ROOT_DIR);

    if (!fs.existsSync(wordlistPath)) {
        console.warn(
            `\x1b[33m[!] Словарь ${wordlistPath} не найден — использую минимальный встроенный.\x1b[0m`
        );
        wordlistPath = path.join(RUN_DIR, "mini_wordlist.txt");
        if (!fs.existsSync(wordlistPath)) {
            const defaultWords = [
                ".env",
                ".git/HEAD",
                "robots.txt",
                "sitemap.xml",
                "wp-config.php",
                "admin",
                "api/v1",
                "upload",
            ];
            fs.writeFileSync(
                wordlistPath,
                defaultWords.join("\n") + "\n",
                "utf-8"
            );
        }
    }

    const jsonResult = path.join(RUN_DIR, "ffuf_out.json");
    const ffufArgs = buildFfufArgs({
        url: `${baseUrl}/FUZZ`,
        wordlist: wordlistPath,
        threads: config.ffuf.threads,
        rate: config.ffuf.rate,
        timeoutSeconds: config.ffuf.timeoutSeconds,
        extensions: config.ffuf.extensions,
        authArgs: buildFfufAuthArgs(ACTIVE_AUTH, {
            tlsMode: AUTH_TLS_MODE,
            url: baseUrl,
            allowInsecureHttp: ALLOW_INSECURE_AUTH_HTTP,
        }),
        outputPath: jsonResult,
    });

    const result = await runTool("ffuf", ffufArgs, "FFUF Web Fuzzing", {
        logStream,
        timeoutMs: minutesToMs(config.timeoutsMinutes.ffuf),
    });

    if (!result.ok) return;

    if (fs.existsSync(jsonResult)) {
        try {
            const rawData = fs.readFileSync(jsonResult, "utf-8");
            let ffData;
            try {
                ffData = JSON.parse(rawData);
            } catch (err) {
                logLine(`[ffuf] Не удалось разобрать JSON: ${err.message}`);
            }
            if (ffData !== undefined) {
                if (!Array.isArray(ffData?.results)) {
                    logLine("[ffuf] В JSON отсутствует массив results");
                }
                scanSummary.fuzzResults = parseFfufJson(ffData, {
                    maxResults: config.ffuf.maxResults,
                });
            }
        } catch (err) {
            logLine(`[ffuf] Не удалось прочитать JSON: ${err.message}`);
        }
    }

    for (const finding of buildFuzzFindings(scanSummary.fuzzResults)) {
        add(finding);
    }
}

async function fetchText(url) {
    const response = await httpClient.get(url, {
        responseType: "text",
        maxBodyBytes: config.js.maxBytes,
    });

    if (response.status >= 400) {
        throw new Error(`HTTP ${response.status}`);
    }

    return typeof response.data === "string"
        ? response.data
        : String(response.data ?? "");
}

let crawlInlineScripts = [];
let crawlInlineBytes = 0;

async function crawlSiteContent(baseUrl) {
    console.log(
        `\n\x1b[34m--- ЭТАП 5: Краулер ссылок и форм ---\x1b[0m`
    );

    scanSummary.crawl = null;
    crawlInlineScripts = [];
    crawlInlineBytes = 0;

    if (!config.crawl.enabled) {
        console.log("  \x1b[36m[*] Краулер отключён (crawl.enabled=false)\x1b[0m");
        return;
    }

    try {
        const inventory = await crawlSite({
            startUrl: baseUrl,
            fetchPage: fetchCrawlPage,
            maxDepth: config.crawl.maxDepth,
            maxPages: config.crawl.maxPages,
            maxForms: config.crawl.maxForms,
            maxLinks: config.crawl.maxLinks,
            maxScripts: config.crawl.maxScripts,
            maxSitemapUrls: config.crawl.maxSitemapUrls,
            respectRobots: config.crawl.respectRobots,
            userAgent: UA,
            onInlineScript: (pageUrl, content) => {
                if (crawlInlineScripts.length >= 200) return;
                if (content.length > 512 * 1024) return;
                if (crawlInlineBytes + content.length > 2 * 1024 * 1024) return;
                crawlInlineBytes += content.length;
                crawlInlineScripts.push({ url: pageUrl, inline: content });
            },
        });

        scanSummary.crawl = inventory;

        for (const finding of buildCrawlFindings(inventory)) {
            add(finding);
        }

        console.log(
            `  \x1b[36m[*] Страниц: ${inventory.stats.pagesFetched}, ссылок: ${inventory.stats.linksFound}, форм: ${inventory.stats.formsFound}, скриптов: ${inventory.stats.scriptsFound}, параметров: ${inventory.stats.parametersFound}\x1b[0m`
        );
    } catch (err) {
        logLine(`[crawl] ${err.message}`);
        console.warn(
            `\x1b[33m[!] Краулер завершился с ошибкой: ${err.message}\x1b[0m`
        );
    }
}

async function fetchCrawlPage(url) {
    const response = await httpClient.get(url, {
        responseType: "text",
        maxBodyBytes: config.js.maxBytes,
    });

    return {
        status: response.status,
        contentType: response.headers?.["content-type"] || "",
        body:
            typeof response.data === "string"
                ? response.data
                : String(response.data ?? ""),
    };
}

async function fetchApiPage(url, options = {}) {
    const method = String(options.method || "GET").toUpperCase();
    const maxBodyBytes =
        Number(options.maxBodyBytes) || config.api.maxSpecBytes;
    const response = await httpClient.request(url, {
        method,
        responseType: "text",
        maxBodyBytes,
    });

    return {
        status: response.status,
        contentType: response.headers?.["content-type"] || "",
        headers: response.headers || {},
        body:
            typeof response.data === "string"
                ? response.data
                : String(response.data ?? ""),
    };
}

async function fetchInventoryPage(url, options = {}) {
    const method = String(options.method || "GET").toUpperCase();
    const maxBodyBytes = Number(options.maxBodyBytes) || 2 * 1024 * 1024;
    const response = await httpClient.request(url, {
        method,
        responseType: "text",
        maxBodyBytes,
    });

    return {
        status: response.status,
        contentType: response.headers?.["content-type"] || "",
        headers: response.headers || {},
        body:
            typeof response.data === "string"
                ? response.data
                : String(response.data ?? ""),
    };
}

async function detectCMS(baseUrl) {
    console.log(
        `\n\x1b[34m--- ЭТАП 4: Определение CMS и веб-технологий ---\x1b[0m`
    );

    try {
        const response = await httpClient.get(baseUrl);
        const headers = response.headers || {};
        const result = detectCms({
            html: String(response.data ?? ""),
            headers,
            cookies: headers["set-cookie"] ?? headers.cookie ?? "",
        });
        scanSummary.cms = result.primary;
        scanSummary.cmsDetails = result.detected;

        if (response.headers.server) {
            scanSummary.server = response.headers.server;
        }
    } catch (err) {
        logLine(`[cms] ${err.message}`);
    }
}

function scanJsContent(
    scriptUrl,
    content,
    pageUrl,
    seenEndpoints,
    seenChunks
) {
    const safeScriptUrl = redactUrl(scriptUrl);
    const seenMatches = new Set();
    const pushUnique = (type, matches, limit = 3) => {
        const unique = [];
        for (const match of matches) {
            const key = `${type}:${match}`;
            if (seenMatches.has(key)) continue;
            seenMatches.add(key);
            unique.push(match);
            if (unique.length >= limit) break;
        }
        return unique;
    };

    const apiPaths = pushUnique(
        "API Path",
        content.match(/\/api\/v\d+\/[A-Za-z0-9_\-\/]+/g) || [],
        5
    );
    if (apiPaths.length > 0) {
        scanSummary.jsSecrets.push({
            script: safeScriptUrl,
            type: "API Path",
            matches: apiPaths,
        });
    }

    for (const group of scanJsSecrets(content)) {
        const unique = pushUnique(group.type, group.matches);
        if (unique.length === 0) continue;

        scanSummary.jsSecrets.push({
            script: safeScriptUrl,
            type: group.type,
            matches: unique,
        });

        if (group.kind === "potential-key") {
            add({
                id: `js.key.${safeScriptUrl}`,
                title: "Возможный секрет в JavaScript",
                severity: "high",
                category: "js",
                evidence: `${safeScriptUrl}: ${unique.slice(0, 2).join(", ")}`,
                recommendation:
                    "Вынесите секреты на сервер, смените ключи и добавьте их в .gitignore.",
            });
        } else if (group.kind === "telegram") {
            add({
                id: `js.telegram.${safeScriptUrl}`,
                title: "Токен Telegram-бота в JavaScript",
                severity: "high",
                category: "js",
                evidence: `${safeScriptUrl}: ${unique[0]}`,
                recommendation:
                    "Отзовите токен через @BotFather и перенесите работу с API на сервер.",
            });
        } else {
            const isPrivateKey = group.kind === "private-key";
            add({
                id: `js.secret.${group.kind}.${safeScriptUrl}`,
                title: `Секрет в JavaScript: ${group.type}`,
                severity: group.severity,
                category: "js",
                evidence: `${safeScriptUrl}: ${unique.slice(0, 2).join(", ")}`,
                recommendation: isPrivateKey
                    ? "Удалите приватный ключ из клиентского кода, перевыпустите ключ и перенесите подпись на сервер."
                    : "Отзовите и смените ключ, перенесите секреты на сервер и удалите их из клиентского кода.",
            });
        }
    }

    if (seenEndpoints) {
        for (const endpoint of extractJsEndpoints(content, pageUrl || scriptUrl)) {
            if (seenEndpoints.has(endpoint.url)) continue;
            seenEndpoints.add(endpoint.url);
            if (scanSummary.jsEndpoints.length >= 300) break;
            scanSummary.jsEndpoints.push({
                ...endpoint,
                source: scriptUrl,
            });
        }
    }

    if (seenChunks) {
        const chunkLimit = Math.max(
            0,
            Number(config.inventory.maxChunks ?? 0) || 0
        );
        for (const chunkUrl of extractScriptChunks(content, scriptUrl)) {
            if (scanSummary.jsChunks.length >= chunkLimit) break;
            if (seenChunks.has(chunkUrl)) continue;
            seenChunks.add(chunkUrl);
            scanSummary.jsChunks.push(chunkUrl);
        }
    }
}

async function extractAndScanJs(baseUrl) {
    console.log(
        `\n\x1b[34m--- ЭТАП 6: Автоматический JS-OSINT ---\x1b[0m`
    );

    scanSummary.jsSecrets = [];
    scanSummary.jsEndpoints = [];
    scanSummary.jsChunks = [];

    try {
        const html = await fetchText(baseUrl);
        const candidates = [];
        const baseScripts = extractScripts(html, baseUrl);

        for (const url of baseScripts.external) {
            candidates.push({ url, inline: null, pageUrl: baseUrl });
        }
        for (const content of baseScripts.inline) {
            candidates.push({ url: baseUrl, inline: content, pageUrl: baseUrl });
        }

        const crawlScripts = Array.isArray(scanSummary.crawl?.scripts)
            ? scanSummary.crawl.scripts
            : [];
        for (const script of crawlScripts) {
            candidates.push({
                url: script.url,
                inline: null,
                pageUrl: script.page || baseUrl,
            });
        }

        for (const script of crawlInlineScripts) {
            candidates.push({
                url: script.url,
                inline: script.inline,
                pageUrl: script.url,
            });
        }

        const seenUrls = new Set();
        const seenInline = new Set();
        const uniqueCandidates = [];

        for (const candidate of candidates) {
            if (candidate.inline !== null) {
                if (seenInline.has(candidate.inline)) continue;
                seenInline.add(candidate.inline);
            } else {
                if (seenUrls.has(candidate.url)) continue;
                seenUrls.add(candidate.url);
            }
            uniqueCandidates.push(candidate);
        }

        const seenEndpoints = new Set();
        const seenChunks = new Set();
        const loadedUrls = new Set();
        let processed = 0;

        for (const candidate of uniqueCandidates.slice(0, config.js.maxScripts)) {
            let content = candidate.inline;

            if (content === null) {
                loadedUrls.add(candidate.url);
                content = await fetchText(candidate.url).catch((err) => {
                    logLine(`[js] ${candidate.url}: ${err.message}`);
                    return null;
                });
            }
            if (!content) continue;

            scanJsContent(
                candidate.url,
                content,
                candidate.pageUrl,
                seenEndpoints,
                seenChunks
            );
            processed += 1;

            let mapUrl = extractSourceMapUrl(content, candidate.url);
            if (!mapUrl && candidate.inline === null) {
                const cleanUrl = candidate.url.split("?")[0];
                if (cleanUrl.endsWith(".js")) {
                    try {
                        const parsed = new URL(candidate.url);
                        parsed.pathname = `${parsed.pathname}.map`;
                        mapUrl = parsed.toString();
                    } catch {
                        mapUrl = `${candidate.url}.map`;
                    }
                }
            }

            if (mapUrl && !loadedUrls.has(mapUrl)) {
                loadedUrls.add(mapUrl);
                const sourceMap = await fetchText(mapUrl).catch(() => null);
                if (sourceMap) {
                    const parsedMap = parseSourceMap(sourceMap);
                    if (parsedMap.sources.length > 0) {
                        const mapLabel = redactUrl(mapUrl).replace(/#.*$/, "");
                        parsedMap.sources.forEach((entry, index) => {
                            scanJsContent(
                                `${mapLabel}#source-${index}`,
                                entry.content,
                                candidate.pageUrl,
                                seenEndpoints,
                                seenChunks
                            );
                        });
                    } else {
                        scanJsContent(
                            mapUrl,
                            sourceMap,
                            candidate.pageUrl,
                            seenEndpoints,
                            seenChunks
                        );
                    }
                }
            }
        }

        console.log(
            `  \x1b[36m[*] Проанализировано JS-файлов/блоков: ${processed}; endpoint'ов: ${scanSummary.jsEndpoints.length}\x1b[0m`
        );
    } catch (err) {
        logLine(`[js] ${err.message}`);
    }
}

async function discoverApiContent(baseUrl) {
    console.log(
        `\n\x1b[34m--- ЭТАП 7: API discovery ---\x1b[0m`
    );

    scanSummary.api = null;

    if (!config.api.enabled) {
        console.log(
            "  \x1b[36m[*] API discovery отключён (api.enabled=false)\x1b[0m"
        );
        return;
    }

    try {
        const api = await discoverApi({
            baseUrl,
            fetchPage: fetchApiPage,
            jsEndpoints: scanSummary.jsEndpoints,
            crawl: scanSummary.crawl,
            maxCandidates: config.api.maxCandidates,
            maxSpecBytes: config.api.maxSpecBytes,
            maxSpecPaths: config.api.maxSpecPaths,
            introspectGraphql: config.api.introspectGraphql,
            respectRobots: config.api.respectRobots && config.crawl.enabled,
            specPaths: config.api.specPaths,
            graphqlPaths: config.api.graphqlPaths,
            commonPaths: config.api.commonPaths,
        });

        scanSummary.api = api;

        fs.writeFileSync(
            path.join(RUN_DIR, "api.json"),
            JSON.stringify(api, null, 2),
            "utf-8"
        );

        for (const finding of buildApiFindings(api)) {
            add(finding);
        }

        console.log(
            `  \x1b[36m[*] OpenAPI: ${api.stats.specsFound}, GraphQL: ${api.stats.graphqlFound} ` +
                `(introspection: ${api.stats.graphqlIntrospection}), endpoint'ов: ${api.stats.endpointsProbed}\x1b[0m`
        );
    } catch (err) {
        logLine(`[api] ${err.message}`);
        console.warn(
            `\x1b[33m[!] API discovery завершился с ошибкой: ${err.message}\x1b[0m`
        );
    }
}

async function collectTechInventory(baseUrl) {
    console.log(
        `\n\x1b[34m--- ЭТАП 8: Инвентарь технологий и зависимостей ---\x1b[0m`
    );

    scanSummary.tech = null;

    if (!config.inventory.enabled) {
        console.log(
            "  \x1b[36m[*] Инвентарь технологий отключён (inventory.enabled=false)\x1b[0m"
        );
        return;
    }

    try {
        const advisoriesPath = config.inventory.advisoriesPath
            ? path.resolve(config.inventory.advisoriesPath)
            : "";
        const localProject = config.inventory.localProject
            ? path.resolve(config.inventory.localProject)
            : "";

        const inventory = await buildInventory({
            baseUrl,
            fetchPage: fetchInventoryPage,
            crawl: scanSummary.crawl,
            jsChunks: scanSummary.jsChunks,
            advisoriesPath,
            localProject,
            npmAudit: config.inventory.npmAudit,
            npmAuditTimeoutMs: config.inventory.npmAuditTimeoutMs,
            manifests: config.inventory.manifests,
            maxManifests: config.inventory.maxManifests,
            maxChunks: config.inventory.maxChunks,
        });

        scanSummary.tech = inventory;

        fs.writeFileSync(
            path.join(RUN_DIR, "tech.json"),
            JSON.stringify(inventory, null, 2),
            "utf-8"
        );

        // C2.7: при включённых проверках CVE-находки создаёт
        // `cve.inventory` из единого inventory, чтобы не дублировать их.
        if (!config.checks.enabled) {
            for (const finding of buildInventoryFindings(inventory)) {
                add(finding);
            }
        }

        console.log(
            `  \x1b[36m[*] Компонентов: ${inventory.stats.components} ` +
                `(с версией: ${inventory.stats.versionedComponents}), ` +
                `чанков: ${inventory.stats.chunks}, ` +
                `advisories: ${inventory.stats.advisories}, ` +
                `npm-уязвимостей: ${inventory.stats.npmVulnerabilities}\x1b[0m`
        );
    } catch (err) {
        logLine(`[inventory] ${err.message}`);
        console.warn(
            `\x1b[33m[!] Инвентарь технологий завершился с ошибкой: ${err.message}\x1b[0m`
        );
    }
}

/**
 * D1.5: единый `inventory.json` — URL, параметры, формы, JS-endpoint'ы,
 * API и технологии. Пишется после всех этапов discovery.
 */
function writeUnifiedInventory(baseUrl) {
    try {
        const inventory = buildUnifiedInventory({
            baseUrl,
            crawl: scanSummary.crawl,
            api: scanSummary.api,
            tech: scanSummary.tech,
            jsEndpoints: scanSummary.jsEndpoints,
        });

        const validation = validateInventory(inventory);
        if (!validation.valid) {
            logLine(
                `[inventory] схема inventory.json: ${validation.errors.join("; ")}`
            );
            console.warn(
                `\x1b[33m[!] inventory.json не соответствует схеме: ${validation.errors.join("; ")}\x1b[0m`
            );
        }

        fs.writeFileSync(
            path.join(RUN_DIR, "inventory.json"),
            JSON.stringify(inventory, null, 2),
            "utf-8"
        );

        console.log(
            `  \x1b[36m[*] inventory.json: URL ${inventory.stats.urls}, ` +
                `параметров ${inventory.stats.parameters}, ` +
                `форм ${inventory.stats.forms}, ` +
                `JS-endpoint'ов ${inventory.stats.jsEndpoints}, ` +
                `API ${inventory.stats.apiEndpoints}\x1b[0m`
        );
        return inventory;
    } catch (err) {
        logLine(`[inventory] ${err.message}`);
        console.warn(
            `\x1b[33m[!] Не удалось сохранить единый inventory.json: ${err.message}\x1b[0m`
        );
        return null;
    }
}

/**
 * C2.1: этап проверок. Реестр и runner изолируют ошибки и лимиты;
 * `--dry-run` не делает запросов, `--active` разрешает активные проверки.
 */
async function runSecurityChecks(baseUrl, inventory) {
    console.log(`\n\x1b[34m--- ЭТАП 9: Проверки ---\x1b[0m`);

    scanSummary.checks = null;

    if (!config.checks.enabled) {
        console.log("  \x1b[36m[*] Проверки отключены (checks.enabled=false)\x1b[0m");
        return;
    }

    try {
        const result = await runChecks({
            registry: createDefaultCheckRegistry({
                ssrf: config.checks.ssrf,
                auth: config.checks.auth,
                upload: config.checks.upload,
                race: config.checks.race,
                cve: config.checks.cve,
            }),
            httpClient,
            writeClient: writeHttpClient,
            baseUrl,
            selected: config.checks.selected,
            active: config.checks.active,
            dryRun: config.checks.dryRun,
            maxRequestsPerCheck: config.checks.maxRequestsPerCheck,
            rate: config.checks.rate,
            burst: config.checks.burst,
            timeoutMs: config.checks.timeoutMs,
            inventory,
            fuzzResults: scanSummary.fuzzResults,
            profiles: AUTH_PROFILES.map((profile) => ({
                name: profile.name,
                authenticated: Object.keys(profile.headers).length > 0,
            })),
        });

        scanSummary.checks = result;

        for (const checkResult of result.results) {
            for (const finding of checkResult.findings) add(finding);
        }

        // T2: одна находка на проблему заголовка — старая header.* удаляется,
        // её evidence (хосты) объединяется в каноническую checks.* находку
        // до записи checks.json и до сравнения с предыдущим прогоном.
        mergeHeaderCheckFindings(scanSummary, result);

        fs.writeFileSync(
            path.join(RUN_DIR, "checks.json"),
            JSON.stringify(result, null, 2),
            "utf-8"
        );

        const { stats } = result;
        console.log(
            `  \x1b[36m[*] Проверок: ${stats.checks}, выполнено: ${stats.completed}, ` +
                `пропущено: ${stats.skipped}, dry-run: ${stats.dryRun}, ` +
                `ошибок: ${stats.errors}, запросов: ${stats.requests}, ` +
                `находок: ${stats.findings}\x1b[0m`
        );
    } catch (err) {
        logLine(`[checks] ${err.message}`);
        console.warn(
            `\x1b[33m[!] Этап проверок завершился с ошибкой: ${err.message}\x1b[0m`
        );
    }
}

function compareWithPreviousRun() {
    const previousDir = findPreviousRunDir(RUN_DIR);
    if (!previousDir) return null;

    try {
        const previousSummary = JSON.parse(
            fs.readFileSync(path.join(previousDir, "summary.json"), "utf-8")
        );
        const comparison = compareFindings(
            Array.isArray(previousSummary.findings)
                ? previousSummary.findings
                : [],
            scanSummary.findings
        );

        return {
            previousRun: path.basename(previousDir),
            comparedAt: new Date().toISOString(),
            ...comparison,
        };
    } catch (err) {
        logLine(`[diff] Не удалось сравнить прогоны: ${err.message}`);
        return null;
    }
}

async function main() {
    logStream = createLogStream(path.join(RUN_DIR, "scan.log"));

    const missingTools = findMissingTools(["ffuf"]);
    if (missingTools.length > 0) {
        console.warn(
            `\x1b[33m[!] Не найдены утилиты: ${missingTools.join(", ")}. Соответствующие этапы будут пропущены.\x1b[0m`
        );
    }

    // SCAN_BASE_URL позволяет прогнать аудит по тестовому стенду или staging.
    const baseUrl = process.env.SCAN_BASE_URL
        ? process.env.SCAN_BASE_URL.replace(/\/$/, "")
        : await probeTarget();
    console.log(`\x1b[32m[START] Запуск веб-аудита для: ${baseUrl}\x1b[0m`);

    if (/^http:\/\//i.test(baseUrl) && HAS_ANY_AUTH) {
        if (HTTP_AUTH_BLOCKED) {
            const profiles =
                HTTP_AUTH_BLOCKED_PROFILES.length > 0
                    ? HTTP_AUTH_BLOCKED_PROFILES.join(", ")
                    : ACTIVE_PROFILE_NAME || "default";
            console.error(
                `\x1b[31m[-] Цель доступна только по plain HTTP: передача учётных данных (профили: ${profiles}) запрещена без явного opt-in. Используйте --insecure-auth-http или auth.allowInsecureHttp (только для доверенных локальных стендов).\x1b[0m`
            );
            logStream?.end();
            return 1;
        }
        console.warn(
            "\x1b[33m[!] Цель доступна по plain HTTP: передача учётных данных явно разрешена (--insecure-auth-http / auth.allowInsecureHttp) без TLS. Используйте это только на доверенных стендах.\x1b[0m"
        );
    }

    const reachable = await checkSecurityHeaders(baseUrl);
    await checkAuthRoles(baseUrl);
    await checkAllTls(baseUrl);
    await fuzzWebFiles(baseUrl);
    await detectCMS(baseUrl);
    await crawlSiteContent(baseUrl);
    await extractAndScanJs(baseUrl);
    await discoverApiContent(baseUrl);
    await collectTechInventory(baseUrl);
    const unifiedInventory = writeUnifiedInventory(baseUrl);
    await runSecurityChecks(baseUrl, unifiedInventory);

    scanSummary.diff = compareWithPreviousRun();
    if (scanSummary.diff) {
        fs.writeFileSync(
            path.join(RUN_DIR, "diff.json"),
            JSON.stringify(scanSummary.diff, null, 2),
            "utf-8"
        );
        const { added, fixed, persisting } = scanSummary.diff.counts;
        console.log(
            `  \x1b[36m[*] Динамика с ${scanSummary.diff.previousRun}: новых ${added}, исчезло ${fixed}, сохранилось ${persisting}\x1b[0m`
        );
    }

    // Не переносим retest из summary.json предыдущего прогона: статусы
    // пересчитываются относительно baseline в текущем запуске.
    scanSummary.retest = null;

    fs.writeFileSync(
        SUMMARY_JSON_PATH,
        JSON.stringify(scanSummary, null, 2),
        "utf-8"
    );

    const reportPath = path.join(RUN_DIR, "report.html");

    let exportResult;
    try {
        exportResult = writeExports({
            summary: scanSummary,
            runDir: RUN_DIR,
            formats: config.output.formats,
            baselinePath: config.output.baseline,
            domain: TARGET_DOMAIN,
        });
    } catch (err) {
        console.error(
            `\x1b[31m[-] Не удалось сформировать экспорт: ${err.message}\x1b[0m`
        );
        logStream?.end();
        return 1;
    }

    // retest должен попасть и в summary.json, и в HTML-отчёт.
    if (exportResult.retest) {
        scanSummary.retest = exportResult.retest;
        fs.writeFileSync(
            SUMMARY_JSON_PATH,
            JSON.stringify(scanSummary, null, 2),
            "utf-8"
        );
    }

    if (config.output.formats.includes("html")) {
        fs.writeFileSync(reportPath, renderReport(scanSummary), "utf-8");
        console.log(
            `\x1b[36m[*] Графический HTML-отчет сгенерирован:\x1b[0m ${reportPath}`
        );
    }

    if (exportResult.baseline) {
        if (exportResult.baseline.created) {
            console.log(
                `\x1b[36m[*] Baseline создан:\x1b[0m ${exportResult.baseline.path}`
            );
        } else {
            console.log(
                `\x1b[36m[*] Baseline:\x1b[0m известно ${exportResult.baseline.known}, новых ${exportResult.baseline.new}, регрессий ${exportResult.baseline.regressed ?? 0}, исправлено ${exportResult.baseline.fixed ?? 0}`
            );
        }
    }
    if (exportResult.files.json) {
        console.log(
            `\x1b[36m[*] JSON-экспорт:\x1b[0m ${exportResult.files.json}`
        );
    }
    if (exportResult.files.sarif) {
        console.log(
            `\x1b[36m[*] SARIF-экспорт:\x1b[0m ${exportResult.files.sarif}`
        );
    }

    const severityCounts = {
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        info: 0,
    };
    for (const finding of scanSummary.findings) {
        if (Object.hasOwn(severityCounts, finding.severity)) {
            severityCounts[finding.severity] += 1;
        }
    }

    let artifactResult = null;
    try {
        artifactResult = writeArtifactManifest({
            runDir: RUN_DIR,
            files: [
                { kind: "html", path: reportPath },
                { kind: "json", path: exportResult.files.json },
                { kind: "sarif", path: exportResult.files.sarif },
                { kind: "summary", path: SUMMARY_JSON_PATH },
            ].filter((file) => typeof file.path === "string" && file.path),
            target: { domain: TARGET_DOMAIN, url: baseUrl },
            blocking: exportResult.blocking,
            counts: {
                total: scanSummary.findings.length,
                bySeverity: severityCounts,
            },
            retest: exportResult.retest
                ? {
                    counts: exportResult.retest.counts,
                    baseline: exportResult.retest.baseline,
                }
                : null,
        });
        console.log(
            `\x1b[36m[*] Манифест артефактов:\x1b[0m ${artifactResult.path} (${artifactResult.manifest.files.length} файлов)`
        );
    } catch (err) {
        console.warn(
            `\x1b[33m[!] Не удалось записать artifacts.json: ${err.message}\x1b[0m`
        );
    }

    try {
        const notification = await notifyRun({
            summary: scanSummary,
            exportResult,
            config: config.notify,
            artifacts: artifactResult?.manifest ?? null,
            targetUrl: baseUrl,
        });

        for (const result of notification.delivery.results) {
            if (result.ok) {
                console.log(
                    `\x1b[36m[*] Уведомление ${result.channel}: отправлено\x1b[0m`
                );
            } else {
                console.warn(
                    `\x1b[33m[!] Уведомление ${result.channel}: ${result.error}\x1b[0m`
                );
            }
        }
        if (
            !notification.delivery.enabled &&
            (config.notify.enabled ||
                /^(?:1|true|yes|on)$/i.test(
                    process.env.AUTOSEC_NOTIFY || ""
                ))
        ) {
            console.warn(
                "\x1b[33m[!] Уведомления включены, но webhook/Telegram не настроены\x1b[0m"
            );
        }
        if (
            notification.delivery.enabled &&
            notification.delivery.skipped.some(
                (entry) => entry.reason === "policy"
            )
        ) {
            console.log(
                "\x1b[36m[*] Уведомления пропущены: policy=blocking, новых critical/high нет\x1b[0m"
            );
        }
    } catch (err) {
        console.warn(
            `\x1b[33m[!] Не удалось отправить уведомления: ${err.message}\x1b[0m`
        );
    }

    logStream?.end();

    console.log(`\n\x1b[32m[SUCCESS] Веб-аудит успешно завершен!\x1b[0m`);
    console.log(
        `\x1b[36m[*] Находок: ${scanSummary.findings.length} (critical: ${
            scanSummary.findings.filter((f) => f.severity === "critical").length
        })\x1b[0m`
    );

    if (exportResult.blocking) {
        console.error(
            "\x1b[31m[!] Обнаружены новые critical/high находки относительно baseline.\x1b[0m"
        );
        return 1;
    }

    if (reachable === 0) {
        console.error(
            "\x1b[31m[!] Ни один хост не ответил на HTTP-запросы. Проверьте доступность цели и сеть.\x1b[0m"
        );
        return 1;
    }

    return 0;
}

main()
    .then((code) => {
        process.exitCode = code;
    })
    .catch((err) => {
        console.error(
            `\x1b[31m[-] Необработанная ошибка: ${err.stack || err}\x1b[0m`
        );
        process.exitCode = 1;
    });
