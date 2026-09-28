import { spawn, execSync } from "child_process";
import fs from "fs";
import path from "path";
import xml2js from "xml2js";
import dns from "node:dns/promises";

const TARGET_DOMAIN = process.argv[2];

if (!TARGET_DOMAIN) {
    console.error("\x1b[31m[-] Ошибка: Не указан целевой домен!\x1b[0m");
    console.log("\x1b[36m[*] Использование: node scanner.js <domain>\x1b[0m");
    process.exit(1);
}

if (
    !/^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.[a-zA-Z]{2,}$/.test(
        TARGET_DOMAIN
    )
) {
    console.error("\x1b[31m[-] Ошибка: Некорректный формат домена!\x1b[0m");
    process.exit(1);
}

// === НАСТРОЙКА ИЗОЛИРОВАННЫХ ПАПОК ===
const DOMAIN_DIR_NAME = TARGET_DOMAIN.replace(/\./g, "_");

const timestamp = new Date()
    .toISOString()
    .replace(/[-T]/g, "")
    .split(".")[0]
    .replace(/:/g, "");

const RUN_DIR = path.join("scans", DOMAIN_DIR_NAME, `run_${timestamp}`);
fs.mkdirSync(RUN_DIR, { recursive: true });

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
};

function saveSummary() {
    fs.writeFileSync(SUMMARY_JSON_PATH, JSON.stringify(scanSummary, null, 2), "utf-8");
}

console.log(
    `\x1b[35m[*] Результаты сканирования сохраняются в:\x1b[0m ${RUN_DIR}`
);

function which(command) {
    const searchPaths = [
        "/opt/homebrew/bin",
        "/usr/local/bin",
        "/usr/bin",
        "/bin",
        ...(process.env.PATH ? process.env.PATH.split(path.delimiter) : []),
    ];

    for (const dir of searchPaths) {
        const fullPath = path.join(dir, command);
        try {
            if (fs.existsSync(fullPath) && fs.statSync(fullPath).isFile()) {
                fs.accessSync(fullPath, fs.constants.X_OK);
                return fullPath;
            }
        } catch (e) { }
    }
    return command;
}

function runToolLive(commandName, args, stepName) {
    return new Promise((resolve) => {
        console.log(`\n\x1b[33m[+] Запуск ${stepName}...\x1b[0m`);

        const fullPath = which(commandName);
        const env = {
            ...process.env,
            PATH: `/opt/homebrew/bin:/usr/local/bin:${process.env.PATH || ""}`,
        };

        const child = spawn(fullPath, args, { shell: false, env });

        child.stdin.end();

        child.stdout.on("data", (data) => {
            process.stdout.write(data.toString());
        });

        child.stderr.on("data", (data) => {
            const msg = data.toString();
            if (msg.trim() && !msg.includes("UI Dashboard is disabled")) {
                process.stdout.write(`\x1b[31m${msg}\x1b[0m`);
            }
        });

        child.on("close", (code) => {
            if (code === 0) {
                console.log(`\x1b[32m[✓] ${stepName} успешно завершен.\x1b[0m`);
            } else {
                console.log(
                    `\x1b[31m[!] ${stepName} завершился с кодом ${code}.\x1b[0m`
                );
            }
            resolve();
        });

        child.on("error", (err) => {
            console.error(
                `\x1b[31m[-] Ошибка запуска ${commandName}: ${err.message}\x1b[0m`
            );
            resolve();
        });
    });
}

function isFileNotEmpty(filePath) {
    try {
        if (!fs.existsSync(filePath)) return false;
        const content = fs.readFileSync(filePath, "utf-8").trim();
        return content.length > 0;
    } catch (err) {
        return false;
    }
}

// === АУДИТ DNS ===
const CLOUD_FINGERPRINTS = [
    { name: "GitHub Pages", pattern: /\.github\.io$/i },
    { name: "Heroku", pattern: /\.herokuapp\.com$/i },
    { name: "Amazon S3", pattern: /\.s3.*\.amazonaws\.com$/i },
    { name: "Azure", pattern: /\.azurewebsites\.net$/i },
    { name: "Zendesk", pattern: /\.zendesk\.com$/i },
    { name: "Shopify", pattern: /\.myshopify\.com$/i },
];

async function auditDomainDNS(domain) {
    console.log(`\n\x1b[34m--- ЭТАП: Глубокий аудит DNS (SPF, DMARC, Takeover) для ${domain} ---\x1b[0m`);

    try {
        const txtRecords = await dns.resolveTxt(domain).catch(() => []);
        const flatTxt = txtRecords.flat();

        const spfRecord = flatTxt.find((r) => r.startsWith("v=spf1"));
        if (!spfRecord) {
            scanSummary.dnsAudit.spf = { status: "missing", detail: "Запись отсутствует" };
            console.log(`  \x1b[31m[!] КРИТИЧНО: SPF-запись отсутствует!\x1b[0m`);
        } else {
            const isWeak = spfRecord.includes("+all") || spfRecord.includes("~all");
            scanSummary.dnsAudit.spf = {
                status: isWeak ? "warning" : "ok",
                detail: spfRecord
            };
            console.log(`  \x1b[32m[✓] SPF найдена:\x1b[0m ${spfRecord}`);
        }

        const dmarcDomain = `_dmarc.${domain}`;
        const dmarcRecords = await dns.resolveTxt(dmarcDomain).catch(() => []);
        const flatDmarc = dmarcRecords.flat();
        const dmarcRecord = flatDmarc.find((r) => r.startsWith("v=DMARC1"));

        if (!dmarcRecord) {
            scanSummary.dnsAudit.dmarc = { status: "missing", detail: "Запись отсутствует" };
            console.log(`  \x1b[31m[!] КРИТИЧНО: DMARC-запись отсутствует!\x1b[0m`);
        } else {
            const isWeak = dmarcRecord.includes("p=none");
            scanSummary.dnsAudit.dmarc = {
                status: isWeak ? "warning" : "ok",
                detail: dmarcRecord
            };
            console.log(`  \x1b[32m[✓] DMARC найдена:\x1b[0m ${dmarcRecord}`);
        }
    } catch (err) {
        console.error(`[-] Ошибка проверки SPF/DMARC: ${err.message}`);
    }

    try {
        const cnames = await dns.resolveCname(domain).catch(() => []);
        for (const targetCname of cnames) {
            const matched = CLOUD_FINGERPRINTS.find((f) => f.pattern.test(targetCname));
            scanSummary.dnsAudit.cnames.push({
                cname: targetCname,
                takeoverRisk: !!matched,
                provider: matched ? matched.name : null
            });
        }
    } catch (err) { }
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
        let rcCommands = [
            `# Автоматический скрипт импорта для ${TARGET_DOMAIN}`,
            `db_status`,
            `db_import ${absoluteXmlPath}`,
            `hosts`,
            `services`,
        ];

        for (const host of hosts) {
            let ip = "Unknown IP";
            if (host.address) {
                ip = Array.isArray(host.address)
                    ? host.address.find((a) => a?.$?.addrtype === "ipv4")?.$?.addr ||
                    host.address[0]?.$?.addr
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
                    version
                });

                if (product && product !== "Unknown") {
                    const searchTerm = version ? `${product.split(" ")[0]} ${version}` : product.split(" ")[0];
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

async function main() {
    console.log(`\x1b[32m[START] Запуск инфраструктурного пайплайна: ${TARGET_DOMAIN}\x1b[0m`);

    const subdomainsFile = `${OUTPUT_PREFIX}_subdomains.txt`;
    await runToolLive("subfinder", ["-d", TARGET_DOMAIN, "-o", subdomainsFile], "Subfinder Recon");

    if (!isFileNotEmpty(subdomainsFile)) {
        fs.writeFileSync(subdomainsFile, `${TARGET_DOMAIN}\n`, "utf-8");
    }

    scanSummary.subdomains = fs.readFileSync(subdomainsFile, "utf-8")
        .split("\n")
        .map(s => s.trim())
        .filter(Boolean);

    await auditDomainDNS(TARGET_DOMAIN);

    const liveFile = `${OUTPUT_PREFIX}_live.txt`;
    await runToolLive("httpx", ["-l", subdomainsFile, "-status-code", "-tech-detect", "-no-color", "-o", liveFile], "HTTPX Verification");

    if (isFileNotEmpty(liveFile)) {
        scanSummary.liveHosts = fs.readFileSync(liveFile, "utf-8")
            .split("\n")
            .map(s => s.trim())
            .filter(Boolean);
    }

    const ipsFile = `${OUTPUT_PREFIX}_ips.txt`;
    await runToolLive("dnsx", ["-l", subdomainsFile, "-resp-only", "-a", "-o", ipsFile], "DNS Resolution");

    if (isFileNotEmpty(ipsFile)) {
        const xmlReportPath = `${OUTPUT_PREFIX}_nmap_report.xml`;
        await runToolLive("nmap", ["-sT", "-sV", "-Pn", "--max-rate", "150", "-iL", ipsFile, "-oA", `${OUTPUT_PREFIX}_nmap_report`], "Nmap Scan");
        await generateMetasploitScript(xmlReportPath);
    }

    saveSummary();
    console.log(`\n\x1b[32m[SUCCESS] Инфраструктурное сканирование завершено!\x1b[0m`);
}

main();
