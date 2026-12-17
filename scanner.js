import fs from "node:fs";
import path from "node:path";
import dns from "node:dns/promises";
import xml2js from "xml2js";
import {
    findMissingTools,
    printMissingTools,
    runTool,
    mapLimit,
    safeForRc,
    normalizeDomain,
    createLogStream,
    addFinding,
} from "./lib/tools.js";
import {
    parseCli,
    loadConfig,
    printUsage,
    minutesToMs,
} from "./lib/config.js";
import { writeExports } from "./lib/export/index.js";
import { writeArtifactManifest } from "./lib/export/artifacts.js";
import { notifyRun } from "./lib/notify.js";
import { resolveRunDir } from "./lib/diff.js";
import { detectTunnelRoute } from "./lib/nmap-guard.js";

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
    console.log("\x1b[36m[*] Пример: node scanner.js example.com\x1b[0m");
    process.exit(1);
}

const config = loadConfig(values);

// === НАСТРОЙКА ИЗОЛИРОВАННЫХ ПАПОК ===
const DOMAIN_DIR_NAME = TARGET_DOMAIN.replace(/\./g, "_");
const BASE_SCAN_DIR = path.join("scans", DOMAIN_DIR_NAME);
const RUN_DIR = resolveRunDir(BASE_SCAN_DIR);

const OUTPUT_PREFIX = path.join(RUN_DIR, `scan_${DOMAIN_DIR_NAME}`);
const SUMMARY_JSON_PATH = path.join(RUN_DIR, "summary.json");

// Базовая структура отчета
const scanSummary = {
    domain: TARGET_DOMAIN,
    timestamp: new Date().toLocaleString("ru-RU"),
    subdomains: [],
    dnsAudit: { spf: null, dmarc: null, cnames: [] },
    liveHosts: [],
    openPorts: [],
    securityHeaders: [],
    fuzzResults: [],
    cms: "Не определено",
    server: "Не определено",
    jsSecrets: [],
    tls: null,
    findings: [],
};

const add = (finding) => addFinding(scanSummary, finding);

function saveSummary() {
    fs.writeFileSync(SUMMARY_JSON_PATH, JSON.stringify(scanSummary, null, 2), "utf-8");
}

console.log(
    `\x1b[35m[*] Результаты сканирования сохраняются в:\x1b[0m ${RUN_DIR}`
);

function isFileNotEmpty(filePath) {
    try {
        if (!fs.existsSync(filePath)) return false;
        const content = fs.readFileSync(filePath, "utf-8").trim();
        return content.length > 0;
    } catch {
        return false;
    }
}

// === АУДИТ DNS ===
const CLOUD_FINGERPRINTS = [
    { name: "GitHub Pages", pattern: /\.github\.io$/i },
    { name: "Heroku", pattern: /\.herokuapp\.com$/i },
    { name: "Amazon S3", pattern: /\.s3[.-][a-z0-9-]*\.amazonaws\.com$/i },
    { name: "Amazon S3 (legacy)", pattern: /\.s3\.amazonaws\.com$/i },
    { name: "Azure", pattern: /\.azurewebsites\.net$/i },
    { name: "Zendesk", pattern: /\.zendesk\.com$/i },
    { name: "Shopify", pattern: /\.myshopify\.com$/i },
    { name: "Bitbucket", pattern: /\.bitbucket\.io$/i },
    { name: "Netlify", pattern: /\.netlify\.app$/i },
    { name: "Vercel", pattern: /\.vercel\.app$/i },
    { name: "Surge", pattern: /\.surge\.sh$/i },
    { name: "Unbounce", pattern: /\.unbouncepages\.com$/i },
];

async function auditMailDns(domain) {
    console.log(
        `\n\x1b[34m--- ЭТАП: Аудит почтовой безопасности (SPF, DMARC) для ${domain} ---\x1b[0m`
    );

    try {
        const txtRecords = await dns.resolveTxt(domain).catch(() => []);
        const flatTxt = txtRecords.flat();
        const spfRecords = flatTxt.filter((record) => /^v=spf1\b/i.test(record));

        if (spfRecords.length === 0) {
            scanSummary.dnsAudit.spf = {
                status: "missing",
                detail: "Запись отсутствует",
            };
            add({
                id: "dns.spf.missing",
                title: "SPF-запись отсутствует",
                severity: "high",
                category: "dns",
                evidence: domain,
                recommendation:
                    "Добавьте TXT-запись v=spf1 с перечнем легитимных отправителей и механизмом -all.",
            });
            console.log(`  \x1b[31m[!] КРИТИЧНО: SPF-запись отсутствует!\x1b[0m`);
        } else {
            if (spfRecords.length > 1) {
                add({
                    id: "dns.spf.multiple",
                    title: "Несколько SPF-записей",
                    severity: "high",
                    category: "dns",
                    evidence: spfRecords.join(" | "),
                    recommendation:
                        "Оставьте одну SPF-запись и объедините механизмы include/ip4/ip6.",
                });
            }

            const spfRecord = spfRecords[0];
            const qualifier = spfRecord.match(/([+\-~?])all\b/i)?.[1] ?? null;

            let status = "ok";
            if (qualifier === "+") {
                status = "critical";
                add({
                    id: "dns.spf.plus-all",
                    title: "SPF разрешает отправку от любого сервера (+all)",
                    severity: "critical",
                    category: "dns",
                    evidence: spfRecord,
                    recommendation:
                        "Замените +all на -all и перечислите только доверенные отправители.",
                });
            } else if (qualifier === "~" || qualifier === "?") {
                status = "warning";
                add({
                    id: "dns.spf.softfail",
                    title: "SPF использует мягкую политику (~all/?all)",
                    severity: "medium",
                    category: "dns",
                    evidence: spfRecord,
                    recommendation:
                        "После проверки легитимных отправителей перейдите на -all.",
                });
            } else if (qualifier === null) {
                status = "warning";
                add({
                    id: "dns.spf.no-all",
                    title: "В SPF отсутствует механизм all",
                    severity: "medium",
                    category: "dns",
                    evidence: spfRecord,
                    recommendation: "Добавьте завершающий механизм -all.",
                });
            }

            scanSummary.dnsAudit.spf = { status, detail: spfRecord };
            console.log(`  \x1b[32m[✓] SPF найдена:\x1b[0m ${spfRecord}`);
        }
    } catch (err) {
        console.error(`[-] Ошибка проверки SPF: ${err.message}`);
    }

    try {
        const dmarcDomain = `_dmarc.${domain}`;
        const dmarcRecords = await dns.resolveTxt(dmarcDomain).catch(() => []);
        const flatDmarc = dmarcRecords.flat();
        const dmarcRecord = flatDmarc.find((record) => /^v=DMARC1\b/i.test(record));

        if (!dmarcRecord) {
            scanSummary.dnsAudit.dmarc = {
                status: "missing",
                detail: "Запись отсутствует",
            };
            add({
                id: "dns.dmarc.missing",
                title: "DMARC-запись отсутствует",
                severity: "high",
                category: "dns",
                evidence: dmarcDomain,
                recommendation:
                    "Добавьте TXT-запись _dmarc с политикой p=quarantine или p=reject и адресом rua.",
            });
            console.log(`  \x1b[31m[!] КРИТИЧНО: DMARC-запись отсутствует!\x1b[0m`);
        } else {
            const policy = dmarcRecord
                .match(/p\s*=\s*(none|quarantine|reject)/i)?.[1]
                ?.toLowerCase();
            const isWeak = !policy || policy === "none";

            scanSummary.dnsAudit.dmarc = {
                status: isWeak ? "warning" : "ok",
                detail: dmarcRecord,
            };

            if (isWeak) {
                add({
                    id: "dns.dmarc.none",
                    title: "DMARC не блокирует поддельные письма (p=none)",
                    severity: "medium",
                    category: "dns",
                    evidence: dmarcRecord,
                    recommendation:
                        "Переведите политику на p=quarantine, затем p=reject после анализа отчётов.",
                });
            }
            console.log(`  \x1b[32m[✓] DMARC найдена:\x1b[0m ${dmarcRecord}`);
        }
    } catch (err) {
        console.error(`[-] Ошибка проверки DMARC: ${err.message}`);
    }
}

async function auditSubdomainTakeover(domains) {
    console.log(
        `\n\x1b[34m--- ЭТАП: Проверка Subdomain Takeover по ${domains.length} именам ---\x1b[0m`
    );

    const uniqueDomains = [...new Set(domains.filter(Boolean))];

    const results = await mapLimit(uniqueDomains, config.dnsConcurrency, async (subdomain) => {
        const cnames = await dns.resolveCname(subdomain).catch(() => []);
        const entries = [];

        for (const target of cnames) {
            const matched = CLOUD_FINGERPRINTS.find((fingerprint) =>
                fingerprint.pattern.test(target)
            );
            if (!matched) continue;

            const checks = await Promise.allSettled([
                dns.resolve4(target),
                dns.resolve6(target),
            ]);
            const dangling = checks.every((check) => check.status === "rejected");

            entries.push({
                subdomain,
                cname: target,
                provider: matched.name,
                takeoverRisk: dangling,
            });

            if (dangling) {
                add({
                    id: `takeover.${subdomain}`,
                    title: `Возможен subdomain takeover: ${subdomain}`,
                    severity: "critical",
                    category: "takeover",
                    evidence: `CNAME ${subdomain} → ${target} (${matched.name}); цель не резолвится`,
                    recommendation:
                        "Удалите CNAME или займите имя у провайдера. Проверьте домен в панели облака.",
                });
                console.log(
                    `  \x1b[31m[!] TAKEOVER: ${subdomain} → ${target} (${matched.name})\x1b[0m`
                );
            }
        }

        return entries;
    });

    scanSummary.dnsAudit.cnames.push(...results.flat());

    if (scanSummary.dnsAudit.cnames.length === 0) {
        console.log("  \x1b[32m[✓] Подозрительных CNAME не найдено.\x1b[0m");
    }
}

async function generateMetasploitScript(xmlPath) {
    if (!fs.existsSync(xmlPath)) return;

    try {
        const xmlData = fs.readFileSync(xmlPath, "utf-8");
        const parser = new xml2js.Parser({ explicitArray: false });
        const result = await parser.parseStringPromise(xmlData);

        let hosts = result?.nmaprun?.host;
        if (!hosts) return;
        if (!Array.isArray(hosts)) hosts = [hosts];

        const absoluteXmlPath = fs.realpathSync(xmlPath);
        const rcCommands = [
            `# Автоматический скрипт импорта для ${TARGET_DOMAIN}`,
            `db_status`,
            `db_import "${absoluteXmlPath.replace(/"/g, "")}"`,
            `hosts`,
            `services`,
        ];

        for (const host of hosts) {
            let ip = "Unknown IP";
            if (host.address) {
                ip = Array.isArray(host.address)
                    ? host.address.find((entry) => entry?.$?.addrtype === "ipv4")?.$?.addr ||
                      host.address[0]?.$?.addr ||
                      "Unknown IP"
                    : host.address?.$?.addr || "Unknown IP";
            }

            let portList = host?.ports?.port;
            if (!portList) continue;
            if (!Array.isArray(portList)) portList = [portList];

            for (const portInfo of portList) {
                const portId = portInfo?.$?.portid;
                const state = portInfo?.state?.$?.state;
                const service = portInfo?.service?.$;

                if (state !== "open" || !service) continue;

                const product = service.product || service.name || "Unknown";
                const version = service.version || "";

                scanSummary.openPorts.push({
                    ip,
                    port: portId,
                    service: service.name || "unknown",
                    product,
                    version,
                });

                const safeProduct = safeForRc(product.split(" ")[0]);
                const safeVersion = safeForRc(version);

                if (safeProduct && safeProduct !== "Unknown") {
                    const searchTerm = safeVersion
                        ? `${safeProduct} ${safeVersion}`
                        : safeProduct;
                    rcCommands.push(`search name:${searchTerm} type:exploit`);
                }
            }
        }

        const rcPath = `${OUTPUT_PREFIX}_metasploit.rc`;
        fs.writeFileSync(rcPath, rcCommands.join("\n"), "utf-8");
    } catch (err) {
        console.error(`[-] Ошибка генерации MSF: ${err.message}`);
    }
}

const RISKY_PORTS = new Map([
    [21, "FTP"],
    [23, "Telnet"],
    [445, "SMB"],
    [3389, "RDP"],
    [5900, "VNC"],
    [3306, "MySQL"],
    [5432, "PostgreSQL"],
    [6379, "Redis"],
    [9200, "Elasticsearch"],
    [11211, "Memcached"],
    [2375, "Docker API"],
    [27017, "MongoDB"],
]);

const HIGH_RISK_PORTS = new Set([21, 23, 445, 3389, 5900, 2375]);

function evaluateOpenPorts() {
    const seen = new Set();

    for (const portInfo of scanSummary.openPorts) {
        const port = Number(portInfo.port);
        const riskyLabel = RISKY_PORTS.get(port);
        const key = `${portInfo.ip}:${portInfo.port}`;

        if (riskyLabel && !seen.has(key)) {
            seen.add(key);
            add({
                id: `port.${portInfo.ip}.${portInfo.port}`,
                title: `Доступен потенциально опасный сервис ${riskyLabel} (${portInfo.port}/tcp)`,
                severity: HIGH_RISK_PORTS.has(port) ? "high" : "medium",
                category: "ports",
                evidence: `${portInfo.ip}:${portInfo.port} ${portInfo.service} ${portInfo.product} ${portInfo.version}`.trim(),
                recommendation:
                    "Ограничьте доступ по сети/VPN, включите аутентификацию и обновите сервис.",
            });
        }

        if (
            /proxy/i.test(portInfo.service) ||
            /proxy/i.test(portInfo.product) ||
            portInfo.product === "tinyproxy"
        ) {
            add({
                id: `port.proxy.${portInfo.ip}.${portInfo.port}`,
                title: `Открытый HTTP-прокси (${portInfo.port}/tcp)`,
                severity: "high",
                category: "ports",
                evidence: `${portInfo.ip}:${portInfo.port} ${portInfo.product} ${portInfo.version}`.trim(),
                recommendation:
                    "Закройте прокси из интернета или включите аутентификацию и ACL.",
            });
        }
    }
}

async function main() {
    const requiredTools = ["subfinder", "httpx", "dnsx"];
    if (config.nmap.enabled) requiredTools.push("nmap");
    const missingTools = findMissingTools(requiredTools);

    if (missingTools.length > 0) {
        printMissingTools(missingTools);
        return 1;
    }

    const logStream = createLogStream(path.join(RUN_DIR, "scan.log"));
    const failures = [];

    console.log(
        `\x1b[32m[START] Запуск инфраструктурного пайплайна: ${TARGET_DOMAIN}\x1b[0m`
    );

    const subdomainsFile = `${OUTPUT_PREFIX}_subdomains.txt`;
    const subfinderResult = await runTool(
        "subfinder",
        ["-d", TARGET_DOMAIN, "-o", subdomainsFile],
        "Subfinder Recon",
        { logStream, timeoutMs: minutesToMs(config.timeoutsMinutes.subfinder) }
    );
    if (!subfinderResult.ok) failures.push("subfinder");

    if (!isFileNotEmpty(subdomainsFile)) {
        fs.writeFileSync(subdomainsFile, `${TARGET_DOMAIN}\n`, "utf-8");
    }

    scanSummary.subdomains = fs
        .readFileSync(subdomainsFile, "utf-8")
        .split("\n")
        .map((line) => line.trim())
        .filter(Boolean);

    await auditMailDns(TARGET_DOMAIN);
    await auditSubdomainTakeover([TARGET_DOMAIN, ...scanSummary.subdomains]);

    const liveFile = `${OUTPUT_PREFIX}_live.txt`;
    const httpxResult = await runTool(
        "httpx",
        [
            "-l",
            subdomainsFile,
            "-status-code",
            "-tech-detect",
            "-no-color",
            "-timeout",
            "10",
            "-retries",
            "1",
            "-o",
            liveFile,
        ],
        "HTTPX Verification",
        { logStream, timeoutMs: minutesToMs(config.timeoutsMinutes.httpx) }
    );
    if (!httpxResult.ok) failures.push("httpx");

    if (isFileNotEmpty(liveFile)) {
        scanSummary.liveHosts = fs
            .readFileSync(liveFile, "utf-8")
            .split("\n")
            .map((line) => line.trim())
            .filter(Boolean);
    }

    const ipsFile = `${OUTPUT_PREFIX}_ips.txt`;
    const dnsxResult = await runTool(
        "dnsx",
        ["-l", subdomainsFile, "-resp-only", "-a", "-o", ipsFile],
        "DNS Resolution",
        { logStream, timeoutMs: minutesToMs(config.timeoutsMinutes.dnsx) }
    );
    if (!dnsxResult.ok) failures.push("dnsx");

    if (config.nmap.enabled && isFileNotEmpty(ipsFile)) {
        const targetIps = fs
            .readFileSync(ipsFile, "utf-8")
            .split("\n")
            .map((line) => line.trim())
            .filter(Boolean);

        let nmapSkip = null;
        if (config.nmap.requireDirectRoute && targetIps.length > 0) {
            const route = detectTunnelRoute(targetIps[0]);
            if (route.error) {
                console.warn(
                    `\x1b[33m[!] Не удалось определить маршрут до ${route.ip}: ${route.error}; продолжаю Nmap Scan.\x1b[0m`
                );
            }
            if (route.isTunnel) {
                nmapSkip = {
                    skipped: true,
                    reason: "tunnel-route",
                    interface: route.interface,
                    ip: route.ip,
                };
            }
        }

        if (nmapSkip) {
            scanSummary.nmap = nmapSkip;
            const message =
                `Nmap Scan пропущен: трафик к ${nmapSkip.ip} идёт через туннельный интерфейс ` +
                `${nmapSkip.interface} (VPN/TUN). Результаты port-скана через TUN-прокси ` +
                `недостоверны. Отключите VPN, настройте split-routing или используйте ` +
                `--allow-proxied-nmap.`;
            console.warn(`\x1b[33m[!] ${message}\x1b[0m`);
            logStream?.write(`[stderr] ${message}\n`);
        } else {
            const xmlReportPath = `${OUTPUT_PREFIX}_nmap_report.xml`;
            const nmapResult = await runTool(
                "nmap",
                [
                    "-sT",
                    "-sV",
                    "-Pn",
                    "-T4",
                    "--max-rate",
                    String(config.nmap.maxRate),
                    "--host-timeout",
                    config.nmap.hostTimeout,
                    ...(config.nmap.fullPorts ? ["-p", "1-65535"] : []),
                    "-iL",
                    ipsFile,
                    "-oA",
                    `${OUTPUT_PREFIX}_nmap_report`,
                ],
                "Nmap Scan",
                { logStream, timeoutMs: minutesToMs(config.timeoutsMinutes.nmap) }
            );
            if (!nmapResult.ok) failures.push("nmap");
            await generateMetasploitScript(xmlReportPath);
            evaluateOpenPorts();
        }
    }

    logStream?.end();
    saveSummary();

    let exportResult;
    try {
        exportResult = writeExports({
            summary: scanSummary,
            runDir: RUN_DIR,
            formats: config.output.formats,
            baselinePath: config.output.baseline,
            domain: TARGET_DOMAIN,
        });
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
        if (exportResult.retest) {
            scanSummary.retest = exportResult.retest;
            saveSummary();
        }
    } catch (err) {
        console.error(
            `\x1b[31m[-] Не удалось сформировать экспорт: ${err.message}\x1b[0m`
        );
        return 1;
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
                { kind: "json", path: exportResult.files.json },
                { kind: "sarif", path: exportResult.files.sarif },
                { kind: "summary", path: SUMMARY_JSON_PATH },
            ].filter((file) => typeof file.path === "string" && file.path),
            target: { domain: TARGET_DOMAIN },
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
            targetUrl: `https://${TARGET_DOMAIN}`,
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
    } catch (err) {
        console.warn(
            `\x1b[33m[!] Не удалось отправить уведомления: ${err.message}\x1b[0m`
        );
    }

    if (exportResult.blocking) {
        console.error(
            "\x1b[31m[!] Обнаружены новые critical/high находки относительно baseline.\x1b[0m"
        );
        return 1;
    }

    if (failures.length > 0) {
        console.error(
            `\n\x1b[31m[!] Сканирование завершено с ошибками: ${failures.join(", ")}\x1b[0m`
        );
        return 1;
    }

    console.log(
        `\n\x1b[32m[SUCCESS] Инфраструктурное сканирование завершено!\x1b[0m`
    );
    return 0;
}

main()
    .then((code) => {
        process.exitCode = code;
    })
    .catch((err) => {
        console.error(`\x1b[31m[-] Необработанная ошибка: ${err.stack || err}\x1b[0m`);
        process.exitCode = 1;
    });
