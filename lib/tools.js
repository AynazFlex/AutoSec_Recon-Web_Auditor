import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const DEFAULT_TIMEOUT_MS = 10 * 60 * 1000;
const EXTRA_PATHS = ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"];

/**
 * Ищет исполняемый файл по имени. Возвращает абсолютный путь или null.
 */
export function which(command) {
    const searchPaths = [
        ...EXTRA_PATHS,
        ...(process.env.PATH ? process.env.PATH.split(path.delimiter) : []),
    ];

    for (const dir of searchPaths) {
        if (!dir) continue;
        const fullPath = path.join(dir, command);
        try {
            if (fs.existsSync(fullPath) && fs.statSync(fullPath).isFile()) {
                fs.accessSync(fullPath, fs.constants.X_OK);
                return fullPath;
            }
        } catch {
            // Игнорируем недоступные каталоги и продолжаем поиск.
        }
    }
    return null;
}

export function findMissingTools(names) {
    return names.filter((name) => !which(name));
}

export function printMissingTools(missing) {
    console.error(
        `\x1b[31m[-] Не найдены обязательные утилиты: ${missing.join(", ")}\x1b[0m`
    );
    console.error(
        "    macOS:  brew install subfinder httpx dnsx nmap ffuf"
    );
    console.error(
        "    Debian: sudo apt install nmap ffuf; subfinder/httpx/dnsx — бинарники ProjectDiscovery"
    );
}

/**
 * Запускает внешнюю утилиту с таймаутом и логированием.
 * Всегда резолвится объектом { ok, code, signal, timedOut, error }.
 */
export function runTool(commandName, args, stepName, options = {}) {
    const {
        timeoutMs = DEFAULT_TIMEOUT_MS,
        logStream = null,
    } = options;

    return new Promise((resolve) => {
        const fullPath = which(commandName);

        if (!fullPath) {
            console.error(
                `\x1b[31m[-] ${stepName}: утилита "${commandName}" не найдена в PATH.\x1b[0m`
            );
            resolve({ ok: false, code: null, timedOut: false, error: "not-found" });
            return;
        }

        console.log(`\n\x1b[33m[+] Запуск ${stepName}...\x1b[0m`);

        const env = {
            ...process.env,
            PATH: `/opt/homebrew/bin:/usr/local/bin:${process.env.PATH || ""}`,
        };

        let child;
        try {
            child = spawn(fullPath, args, { shell: false, env });
        } catch (err) {
            console.error(
                `\x1b[31m[-] Ошибка запуска ${commandName}: ${err.message}\x1b[0m`
            );
            resolve({ ok: false, code: null, timedOut: false, error: err.message });
            return;
        }

        child.stdin.end();
        child.stdin.on("error", () => {
            // Процесс мог завершиться раньше, чем мы закрыли stdin.
        });

        let settled = false;
        let timedOut = false;
        let killTimer = null;

        const timer = setTimeout(() => {
            timedOut = true;
            console.error(
                `\x1b[31m[!] ${stepName}: превышен таймаут ${Math.round(timeoutMs / 1000)} с, останавливаю процесс.\x1b[0m`
            );
            child.kill("SIGTERM");
            killTimer = setTimeout(() => {
                if (child.exitCode === null && child.signalCode === null) {
                    child.kill("SIGKILL");
                }
            }, 5000);
            killTimer.unref();
        }, timeoutMs);

        const log = (stream, text) => {
            if (logStream) logStream.write(`[${stream}] ${text}`);
        };

        child.stdout.on("data", (data) => {
            const text = data.toString();
            process.stdout.write(text);
            log("stdout", text);
        });

        child.stderr.on("data", (data) => {
            const text = data.toString();
            if (text.trim() && !text.includes("UI Dashboard is disabled")) {
                process.stdout.write(`\x1b[31m${text}\x1b[0m`);
            }
            log("stderr", text);
        });

        const finish = (result) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            if (killTimer) clearTimeout(killTimer);

            if (result.ok) {
                console.log(`\x1b[32m[✓] ${stepName} успешно завершен.\x1b[0m`);
            } else if (result.timedOut) {
                console.log(`\x1b[31m[!] ${stepName} остановлен по таймауту.\x1b[0m`);
            } else {
                console.log(
                    `\x1b[31m[!] ${stepName} завершился с кодом ${result.code ?? "?"}.\x1b[0m`
                );
            }
            resolve(result);
        };

        child.on("close", (code, signal) => {
            finish({ ok: code === 0 && !timedOut, code, signal, timedOut });
        });

        child.on("error", (err) => {
            finish({ ok: false, code: null, timedOut, error: err.message });
        });
    });
}

/**
 * Ограничивает конкурентность асинхронных задач.
 */
export async function mapLimit(items, limit, fn) {
    if (!items.length) return [];
    const effectiveLimit = Math.max(1, Math.min(limit, items.length));
    const results = new Array(items.length);
    let index = 0;

    const workers = Array.from({ length: effectiveLimit }, async () => {
        while (index < items.length) {
            const current = index++;
            results[current] = await fn(items[current], current);
        }
    });

    await Promise.all(workers);
    return results;
}

export function escapeHtml(value) {
    return String(value ?? "").replace(/[&<>"']/g, (char) => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;",
    }[char]));
}

/**
 * Приводит строку к безопасному виду для записи в rc-файл Metasploit.
 * Защищает от инъекции команд через баннеры сервисов.
 */
export function safeForRc(value) {
    return String(value ?? "")
        .replace(/[^\w .-]/g, "")
        .replace(/\s+/g, " ")
        .trim()
        .slice(0, 64);
}

export function shannonEntropy(value) {
    const text = String(value ?? "");
    if (!text) return 0;

    const frequency = new Map();
    for (const char of text) {
        frequency.set(char, (frequency.get(char) || 0) + 1);
    }

    let entropy = 0;
    for (const count of frequency.values()) {
        const probability = count / text.length;
        entropy -= probability * Math.log2(probability);
    }
    return entropy;
}

/**
 * Нормализует домен: убирает схему, путь и завершающую точку.
 * Возвращает null для некорректного значения.
 */
export function normalizeDomain(input) {
    const value = String(input ?? "")
        .trim()
        .toLowerCase()
        .replace(/^https?:\/\//, "")
        .replace(/\/.*$/, "")
        .replace(/\.$/, "");

    if (!value || value.length > 253) return null;

    const label = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
    const domainPattern = new RegExp(`^(?:${label}\\.)+[a-z]{2,63}$`);

    return domainPattern.test(value) ? value : null;
}

export function addFinding(summary, finding) {
    if (!Array.isArray(summary.findings)) {
        summary.findings = [];
    }
    summary.findings.push({
        severity: "info",
        category: "other",
        evidence: "",
        recommendation: "",
        ...finding,
    });
}

export function createLogStream(filePath) {
    try {
        return fs.createWriteStream(filePath, { flags: "a" });
    } catch {
        return null;
    }
}
