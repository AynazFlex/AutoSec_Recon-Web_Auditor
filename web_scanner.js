import { spawn } from "child_process";
import fs from "fs";
import https from "https";
import axios from "axios";
import path from "path";

const TARGET_DOMAIN = process.argv[2];

if (!TARGET_DOMAIN) {
    console.error("\x1b[31m[-] Ошибка: Не указан целевой домен!\x1b[0m");
    process.exit(1);
}

const DOMAIN_DIR_NAME = TARGET_DOMAIN.replace(/\./g, "_");
const BASE_SCAN_DIR = path.join("scans", DOMAIN_DIR_NAME);
let RUN_DIR = "";

if (fs.existsSync(BASE_SCAN_DIR)) {
    const dirs = fs.readdirSync(BASE_SCAN_DIR).filter((f) => f.startsWith("run_")).sort();
    if (dirs.length > 0) RUN_DIR = path.join(BASE_SCAN_DIR, dirs[dirs.length - 1]);
}

if (!RUN_DIR) {
    const timestamp = new Date().toISOString().replace(/[-T]/g, "").split(".")[0].replace(/:/g, "");
    RUN_DIR = path.join("scans", DOMAIN_DIR_NAME, `run_${timestamp}`);
    fs.mkdirSync(RUN_DIR, { recursive: true });
}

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
    server: "Не определено",
    jsSecrets: [],
};

if (fs.existsSync(SUMMARY_JSON_PATH)) {
    try {
        scanSummary = JSON.parse(fs.readFileSync(SUMMARY_JSON_PATH, "utf-8"));
    } catch (e) { }
}

const TARGET_URL = `https://${TARGET_DOMAIN.replace(/^(https?:\/\/)?(www\.)?/, "")}`;

const axiosInstance = axios.create({
    timeout: 7000,
    validateStatus: () => true,
    httpsAgent: new https.Agent({ rejectUnauthorized: false }),
    headers: {
        "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/120.0.0.0 Safari/537.36",
    },
});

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

        child.stdout.on("data", (data) => process.stdout.write(data.toString()));
        child.stderr.on("data", (data) => process.stdout.write(`\x1b[31m${data.toString()}\x1b[0m`));
        child.on("close", () => resolve());
        child.on("error", () => resolve());
    });
}

async function checkSecurityHeaders(url) {
    console.log(`\n\x1b[34m--- ЭТАП 1: Анализ HTTP-заголовков безопасности ---\x1b[0m`);
    try {
        const res = await axiosInstance.get(url);
        const headers = res.headers;
        const list = {
            "strict-transport-security": "Защита HSTS",
            "x-frame-options": "Защита от Clickjacking",
            "x-content-type-options": "Защита от MIME-sniffing",
            "content-security-policy": "Защита от XSS",
            "referrer-policy": "Управление Referrer",
        };

        scanSummary.securityHeaders = [];
        for (const [h, desc] of Object.entries(list)) {
            const present = !!headers[h];
            scanSummary.securityHeaders.push({ header: h, description: desc, present });
            console.log(
                present
                    ? `  \x1b[32m[✓] Найдено: ${h}\x1b[0m`
                    : `  \x1b[31m[!] ОТСУТСТВУЕТ: ${h}\x1b[0m`
            );
        }
    } catch (err) { }
}

async function fuzzWebFilesWithFfuf(baseUrl) {
    console.log(`\n\x1b[34m--- ЭТАП 2: Высокоскоростной фаззинг через FFUF ---\x1b[0m`);
    let wordlistPath = "fuzz.txt";

    if (!fs.existsSync(wordlistPath)) {
        wordlistPath = path.join(RUN_DIR, "mini_wordlist.txt");
        if (!fs.existsSync(wordlistPath)) {
            const defaultWords = [".env", ".git/HEAD", "robots.txt", "sitemap.xml", "wp-config.php", "admin", "api/v1", "upload"];
            fs.writeFileSync(wordlistPath, defaultWords.join("\n") + "\n", "utf-8");
        }
    }

    const jsonResult = path.join(RUN_DIR, "ffuf_out.json");
    const ffufArgs = ["-u", `${baseUrl}/FUZZ`, "-w", wordlistPath, "-t", "40", "-fc", "404", "-o", jsonResult, "-of", "json", "-s"];

    await runToolLive("ffuf", ffufArgs, "FFUF Web Fuzzing");

    if (fs.existsSync(jsonResult)) {
        try {
            const ffData = JSON.parse(fs.readFileSync(jsonResult, "utf-8"));
            if (ffData.results) {
                scanSummary.fuzzResults = ffData.results.map((r) => ({
                    url: r.url,
                    status: r.status,
                    length: r.length,
                }));
            }
        } catch (e) { }
    }
}

async function detectCMS(url) {
    console.log(`\n\x1b[34m--- ЭТАП 3: Определение CMS и веб-технологий ---\x1b[0m`);
    try {
        const res = await axiosInstance.get(url);
        const html = (res.data || "").toString().toLowerCase();
        const headers = res.headers;

        if (html.includes("/_next/") || html.includes("turbopack")) scanSummary.cms = "Next.js (React)";
        else if (html.includes("/wp-content/")) scanSummary.cms = "WordPress";
        else if (html.includes("/bitrix/")) scanSummary.cms = "1C-Bitrix";
        else scanSummary.cms = "Custom / Static HTML";

        if (headers["server"]) scanSummary.server = headers["server"];
    } catch (err) { }
}

async function extractAndScanJs(baseUrl) {
    console.log(`\n\x1b[34m--- ЭТАП 4: Автоматический JS-OSINT ---\x1b[0m`);
    try {
        const res = await axiosInstance.get(baseUrl);
        const html = (res.data || "").toString();
        const scriptRegex = /<script\s+[^>]*src=["']([^"']+)["']/gi;
        let match;

        scanSummary.jsSecrets = [];
        while ((match = scriptRegex.exec(html)) !== null) {
            try {
                const fullScriptUrl = new URL(match[1], baseUrl).href;
                const jsRes = await axiosInstance.get(fullScriptUrl);
                const content = (jsRes.data || "").toString();

                const patterns = {
                    "API Path": /\/api\/v[0-9]\/[a-zA-Z0-9_\-\/]+/gi,
                    "Potential Key": /(secret|api_key|token|auth_key)["']?\s*[:=]\s*["']([a-zA-Z0-9_-]{10,})["']/gi,
                    "Telegram Bot": /[0-9]{9,10}:[a-zA-Z0-9_-]{35}/g,
                };

                for (const [type, regex] of Object.entries(patterns)) {
                    const found = content.match(regex);
                    if (found) {
                        scanSummary.jsSecrets.push({ script: fullScriptUrl, type, matches: [...new Set(found)].slice(0, 3) });
                    }
                }
            } catch (e) { }
        }
    } catch (err) { }
}

// === ГЕНЕРАЦИЯ ИНТЕРАКТИВНОГО HTML ОТЧЕТА С CHART.JS ===
function generateHtmlReport() {
    const htmlPath = path.join(RUN_DIR, "report.html");

    // Подсчет статистики для диаграмм
    const missingHeadersCount = scanSummary.securityHeaders.filter(h => !h.present).length;
    const missingDnsCount = (scanSummary.dnsAudit.spf?.status === 'missing' ? 1 : 0) + (scanSummary.dnsAudit.dmarc?.status === 'missing' ? 1 : 0);
    const jsSecretsCount = scanSummary.jsSecrets.length;
    const openPortsCount = scanSummary.openPorts.length;
    const sensitiveFilesCount = scanSummary.fuzzResults.filter(r => r.status === 200).length;

    // Категоризация по уровням риска
    const criticalCount = jsSecretsCount + (scanSummary.dnsAudit.spf?.status === 'missing' ? 1 : 0);
    const highCount = missingDnsCount + sensitiveFilesCount;
    const mediumCount = missingHeadersCount + (openPortsCount > 5 ? 1 : 0);
    const infoCount = scanSummary.subdomains.length + openPortsCount;

    const htmlContent = `<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Pentest Dashboard: ${scanSummary.domain}</title>
  <script src="https://cdn.tailwindcss.com"></script>
  <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
  <style>
    body { background-color: #0f172a; color: #f8fafc; font-family: system-ui, -apple-system, sans-serif; }
    .card { background-color: #1e293b; border: 1px solid #334155; border-radius: 0.75rem; }
  </style>
</head>
<body class="p-6 md:p-10 max-w-7xl mx-auto">

  <!-- HEADER -->
  <div class="flex flex-col md:flex-row justify-between items-start md:items-center mb-8 border-b border-slate-700 pb-6">
    <div>
      <h1 class="text-3xl font-bold text-emerald-400 flex items-center gap-2">
        <span>🛡️</span> Дашборд безопасности
      </h1>
      <p class="text-slate-400 mt-1">Целевой домен: <span class="text-white font-mono font-bold">${scanSummary.domain}</span></p>
    </div>
    <div class="mt-4 md:mt-0 text-right">
      <span class="bg-slate-800 text-slate-300 px-4 py-2 rounded-full text-xs font-mono border border-slate-700">Сгенерировано: ${scanSummary.timestamp}</span>
    </div>
  </div>

  <!-- SUMMARY CARDS -->
  <div class="grid grid-cols-2 md:grid-cols-4 gap-4 mb-8">
    <div class="card p-4 text-center border-l-4 border-l-rose-500">
      <div class="text-slate-400 text-xs uppercase tracking-wider mb-1">Критичные уязвимости</div>
      <div class="text-3xl font-bold text-rose-400">${criticalCount}</div>
    </div>
    <div class="card p-4 text-center border-l-4 border-l-amber-500">
      <div class="text-slate-400 text-xs uppercase tracking-wider mb-1">Высокий / Средний риск</div>
      <div class="text-3xl font-bold text-amber-400">${highCount + mediumCount}</div>
    </div>
    <div class="card p-4 text-center border-l-4 border-l-indigo-500">
      <div class="text-slate-400 text-xs uppercase tracking-wider mb-1">Найдено поддоменов</div>
      <div class="text-3xl font-bold text-indigo-400">${scanSummary.subdomains.length}</div>
    </div>
    <div class="card p-4 text-center border-l-4 border-l-emerald-500">
      <div class="text-slate-400 text-xs uppercase tracking-wider mb-1">Стек / CMS</div>
      <div class="text-lg font-bold text-emerald-400 truncate mt-1">${scanSummary.cms}</div>
    </div>
  </div>

  <!-- GRAPHICAL CHARTS SECTION -->
  <div class="grid grid-cols-1 md:grid-cols-2 gap-8 mb-8">
    
    <!-- DONUT CHART: RISK SEVERITY -->
    <div class="card p-6 flex flex-col items-center">
      <h2 class="text-lg font-semibold mb-4 text-slate-200 self-start">📊 Распределение уровня риска</h2>
      <div class="w-full max-w-[280px]">
        <canvas id="severityChart"></canvas>
      </div>
    </div>

    <!-- BAR CHART: VULNERABILITY CATEGORIES -->
    <div class="card p-6 flex flex-col items-center">
      <h2 class="text-lg font-semibold mb-4 text-slate-200 self-start">📈 Проблемы по категориям</h2>
      <div class="w-full h-full min-h-[220px] flex items-center">
        <canvas id="categoryChart"></canvas>
      </div>
    </div>

  </div>

  <!-- DETAILS GRID -->
  <div class="grid grid-cols-1 md:grid-cols-2 gap-8">
    
    <!-- DNS SECURITY -->
    <div class="card p-6">
      <h2 class="text-xl font-semibold mb-4 text-indigo-400 flex items-center gap-2">📧 Почтовая безопасность (DNS)</h2>
      <div class="space-y-4">
        <div class="bg-slate-900/60 p-3 rounded border border-slate-800">
          <div class="flex justify-between items-center mb-1">
            <span class="font-mono text-sm font-bold">SPF Record</span>
            <span class="text-xs px-2 py-0.5 rounded font-bold ${scanSummary.dnsAudit.spf?.status === 'ok' ? 'bg-emerald-500/20 text-emerald-400' : 'bg-rose-500/20 text-rose-400'
        }">${scanSummary.dnsAudit.spf?.status?.toUpperCase() || 'N/A'}</span>
          </div>
          <p class="text-xs font-mono text-slate-400 break-all">${scanSummary.dnsAudit.spf?.detail || 'Запись отсутствует'}</p>
        </div>

        <div class="bg-slate-900/60 p-3 rounded border border-slate-800">
          <div class="flex justify-between items-center mb-1">
            <span class="font-mono text-sm font-bold">DMARC Record</span>
            <span class="text-xs px-2 py-0.5 rounded font-bold ${scanSummary.dnsAudit.dmarc?.status === 'ok' ? 'bg-emerald-500/20 text-emerald-400' : 'bg-rose-500/20 text-rose-400'
        }">${scanSummary.dnsAudit.dmarc?.status?.toUpperCase() || 'N/A'}</span>
          </div>
          <p class="text-xs font-mono text-slate-400 break-all">${scanSummary.dnsAudit.dmarc?.detail || 'Запись отсутствует'}</p>
        </div>
      </div>
    </div>

    <!-- SECURITY HEADERS -->
    <div class="card p-6">
      <h2 class="text-xl font-semibold mb-4 text-cyan-400">🔒 HTTP-заголовки</h2>
      <div class="space-y-2">
        ${scanSummary.securityHeaders.map(h => `
          <div class="flex justify-between items-center bg-slate-900/40 p-2 rounded border border-slate-800 text-sm">
            <div>
              <span class="font-mono text-slate-200">${h.header}</span>
              <span class="text-xs text-slate-500 block">${h.description}</span>
            </div>
            <span class="text-xs px-2 py-1 rounded font-bold ${h.present ? 'bg-emerald-500/20 text-emerald-400' : 'bg-rose-500/20 text-rose-400'}">
              ${h.present ? 'ЕСТЬ' : 'НЕТ'}
            </span>
          </div>
        `).join('')}
      </div>
    </div>

    <!-- OPEN PORTS -->
    <div class="card p-6 md:col-span-2">
      <h2 class="text-xl font-semibold mb-4 text-amber-400">⚡ Открытые сетевые порты (Nmap)</h2>
      ${scanSummary.openPorts.length === 0 ? '<p class="text-slate-500 text-sm">Открытые порты не найдены</p>' : `
        <div class="overflow-x-auto">
          <table class="w-full text-left text-sm border-collapse">
            <thead>
              <tr class="border-b border-slate-700 text-slate-400 font-mono text-xs">
                <th class="py-2">IP ADDR</th>
                <th class="py-2">PORT</th>
                <th class="py-2">SERVICE</th>
                <th class="py-2">PRODUCT / VERSION</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-slate-800 font-mono">
              ${scanSummary.openPorts.map(p => `
                <tr>
                  <td class="py-2 text-indigo-300">${p.ip}</td>
                  <td class="py-2 text-amber-300">${p.port}</td>
                  <td class="py-2 text-slate-300">${p.service}</td>
                  <td class="py-2 text-slate-400">${p.product} ${p.version}</td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      `}
    </div>

    <!-- JS OSINT SECRETS -->
    <div class="card p-6 md:col-span-2">
      <h2 class="text-xl font-semibold mb-4 text-rose-400">🗝️ Находки JS-OSINT Разведки</h2>
      ${scanSummary.jsSecrets.length === 0 ? '<p class="text-slate-500 text-sm">Скрытые токены или API пути в JS-скриптах не обнаружены</p>' : `
        <div class="space-y-3">
          ${scanSummary.jsSecrets.map(s => `
            <div class="bg-slate-900/60 p-3 rounded border border-slate-800 font-mono text-xs">
              <span class="text-rose-400 font-bold">[${s.type}]</span> <span class="text-slate-400">${s.script}</span>
              <div class="mt-2 text-slate-200 bg-slate-950 p-2 rounded">${s.matches.join(', ')}</div>
            </div>
          `).join('')}
        </div>
      `}
    </div>

  </div>

  <!-- CHART JS INITIALIZATION SCRIPT -->
  <script>
    document.addEventListener("DOMContentLoaded", function() {
      // 1. Donut Chart: Severity
      const ctxSeverity = document.getElementById('severityChart').getContext('2d');
      new Chart(ctxSeverity, {
        type: 'doughnut',
        data: {
          labels: ['Critical', 'High', 'Medium', 'Info'],
          datasets: [{
            data: [${criticalCount}, ${highCount}, ${mediumCount}, ${infoCount}],
            backgroundColor: ['#f43f5e', '#f59e0b', '#6366f1', '#10b981'],
            borderWidth: 0
          }]
        },
        options: {
          responsive: true,
          plugins: {
            legend: { position: 'bottom', labels: { color: '#94a3b8', boxWidth: 12 } }
          }
        }
      });

      // 2. Bar Chart: Categories
      const ctxCategory = document.getElementById('categoryChart').getContext('2d');
      new Chart(ctxCategory, {
        type: 'bar',
        data: {
          labels: ['Заголовки', 'DNS', 'JS-Секреты', 'Открытые порты', 'Файлы (200 OK)'],
          datasets: [{
            label: 'Количество замечаний',
            data: [${missingHeadersCount}, ${missingDnsCount}, ${jsSecretsCount}, ${openPortsCount}, ${sensitiveFilesCount}],
            backgroundColor: '#38bdf8',
            borderRadius: 6
          }]
        },
        options: {
          responsive: true,
          scales: {
            x: { ticks: { color: '#94a3b8' }, grid: { display: false } },
            y: { ticks: { color: '#94a3b8', precision: 0 }, grid: { color: '#334155' } }
          },
          plugins: {
            legend: { display: false }
          }
        }
      });
    });
  </script>
</body>
</html>`;

    fs.writeFileSync(htmlPath, htmlContent, "utf-8");
    return htmlPath;
}

async function main() {
    console.log(`\x1b[32m[START] Запуск веб-аудита для: ${TARGET_URL}\x1b[0m`);
    await checkSecurityHeaders(TARGET_URL);
    await fuzzWebFilesWithFfuf(TARGET_URL);
    await detectCMS(TARGET_URL);
    await extractAndScanJs(TARGET_URL);

    fs.writeFileSync(SUMMARY_JSON_PATH, JSON.stringify(scanSummary, null, 2), "utf-8");
    const reportPath = generateHtmlReport();

    console.log(`\n\x1b[32m[SUCCESS] Веб-аудит успешно завершен!\x1b[0m`);
    console.log(`\x1b[36m[*] Графический HTML-отчет сгенерирован:\x1b[0m ${reportPath}`);
}

main();
