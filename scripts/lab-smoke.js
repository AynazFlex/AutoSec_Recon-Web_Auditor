#!/usr/bin/env node
/**
 * L4.1: smoke-проверка Docker-лаборатории.
 *
 * Проверяет только доступность endpoints из `lab/lab-manifest.json` —
 * без запуска сканера, без активных проверок и без внешней сети. Для каждой
 * цели ждёт ожидаемый HTTP-статус и маркер в теле. Self-signed HTTPS
 * (`allowSelfSigned`) принимается осознанно: это локальный CA Caddy.
 *
 * Использование:
 *   npm run lab:smoke                 # core-профиль
 *   npm run lab:smoke -- --profile full
 *   LAB_PROFILE=crapi npm run lab:smoke -- --json
 */

import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT_DIR = path.resolve(
    path.dirname(fileURLToPath(import.meta.url)),
    ".."
);

export const MANIFEST_PATH = path.join(
    ROOT_DIR,
    "lab",
    "lab-manifest.json"
);

const MAX_BODY_BYTES = 512 * 1024;

export function loadManifest(manifestPath = MANIFEST_PATH) {
    return JSON.parse(fs.readFileSync(manifestPath, "utf-8"));
}

export function resolveProfile(value = "core") {
    const normalized = String(value || "core").trim().toLowerCase();
    if (normalized === "core") return "core";
    if (normalized === "full" || normalized === "all" || normalized === "crapi") {
        return "full";
    }
    throw new Error(`неизвестный профиль лаборатории: ${value}`);
}

export function selectServices(manifest, profile = "core") {
    const selected = resolveProfile(profile);
    const profiles =
        selected === "full" ? ["core", "crapi"] : ["core"];
    return manifest.services.filter((service) =>
        profiles.includes(service.profile || "core")
    );
}

function requestOnce(service, timeoutMs) {
    return new Promise((resolve, reject) => {
        let url;
        try {
            url = new URL(service.url);
        } catch {
            reject(new Error(`некорректный URL: ${service.url}`));
            return;
        }

        if (url.protocol !== "http:" && url.protocol !== "https:") {
            reject(new Error(`неподдерживаемый протокол: ${url.protocol}`));
            return;
        }

        const isHttps = url.protocol === "https:";
        const transport = isHttps ? https : http;
        const options = {
            method: "GET",
            timeout: timeoutMs,
            headers: {
                "user-agent": "autosec-lab-smoke/1.0",
                accept: "text/html,application/json;q=0.9,*/*;q=0.8",
            },
        };
        if (isHttps) {
            options.rejectUnauthorized = !service.allowSelfSigned;
        }

        const req = transport.request(url, options, (res) => {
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
                resolve({
                    status: res.statusCode ?? 0,
                    headers: res.headers,
                    body: Buffer.concat(chunks).toString("utf-8"),
                });
            });
            res.on("error", reject);
        });

        req.on("timeout", () => {
            req.destroy(new Error(`таймаут ${timeoutMs} мс`));
        });
        req.on("error", reject);
        req.end();
    });
}

function matches(service, response) {
    const statuses = Array.isArray(service.expectStatus)
        ? service.expectStatus
        : [200];
    if (!statuses.includes(response.status)) {
        return {
            ok: false,
            reason: `статус ${response.status}, ожидался ${statuses.join("/")}`,
        };
    }

    if (service.marker && !response.body.includes(service.marker)) {
        return {
            ok: false,
            reason: `в ответе нет маркера "${service.marker}"`,
        };
    }

    return { ok: true };
}

/**
 * Опрашивает endpoint до дедлайна. Возвращает результат последней попытки.
 */
export async function waitForService(
    service,
    { timeoutMs = 120000, intervalMs = 1500 } = {}
) {
    const started = Date.now();
    const deadline = started + timeoutMs;
    let lastError = "";
    let attempts = 0;

    while (Date.now() <= deadline) {
        attempts += 1;
        const remaining = Math.max(1000, deadline - Date.now());
        try {
            const response = await requestOnce(
                service,
                Math.min(5000, remaining)
            );
            const check = matches(service, response);
            if (check.ok) {
                return {
                    name: service.name,
                    url: service.url,
                    ok: true,
                    status: response.status,
                    attempts,
                    ms: Date.now() - started,
                };
            }
            lastError = check.reason;
        } catch (error) {
            lastError =
                error instanceof Error ? error.message : String(error);
        }

        if (Date.now() >= deadline) break;
        await new Promise((resolve) =>
            setTimeout(resolve, Math.min(intervalMs, deadline - Date.now()))
        );
    }

    return {
        name: service.name,
        url: service.url,
        ok: false,
        status: 0,
        attempts,
        ms: Date.now() - started,
        error: lastError || "endpoint не ответил",
    };
}

export async function runSmoke({
    manifest = loadManifest(),
    profile = "core",
    timeoutMs = 120000,
    intervalMs = 1500,
} = {}) {
    const services = selectServices(manifest, profile);
    if (services.length === 0) {
        throw new Error("в манифесте нет сервисов для выбранного профиля");
    }

    const started = Date.now();
    const results = await Promise.all(
        services.map((service) =>
            waitForService(service, { timeoutMs, intervalMs })
        )
    );

    return {
        profile: resolveProfile(profile),
        ok: results.every((result) => result.ok),
        ms: Date.now() - started,
        results,
    };
}

function parseArgs(argv) {
    const options = {
        profile: process.env.LAB_PROFILE || "core",
        timeoutMs: 120000,
        intervalMs: 1500,
        json: false,
        help: false,
    };

    for (let i = 0; i < argv.length; i += 1) {
        const arg = argv[i];
        if (arg === "--profile") {
            options.profile = argv[++i] || "";
        } else if (arg.startsWith("--profile=")) {
            options.profile = arg.slice("--profile=".length);
        } else if (arg === "--timeout") {
            options.timeoutMs = Number(argv[++i]);
        } else if (arg.startsWith("--timeout=")) {
            options.timeoutMs = Number(arg.slice("--timeout=".length));
        } else if (arg === "--json") {
            options.json = true;
        } else if (arg === "-h" || arg === "--help") {
            options.help = true;
        } else {
            throw new Error(`неизвестный аргумент: ${arg}`);
        }
    }

    if (!Number.isFinite(options.timeoutMs) || options.timeoutMs <= 0) {
        throw new Error("--timeout должен быть положительным числом мс");
    }

    return options;
}

function usage() {
    return [
        "Использование: node scripts/lab-smoke.js [--profile core|full] [--timeout ms] [--json]",
        "",
        "  --profile core   Juice Shop, самоподписанный HTTPS, DVWA (по умолчанию)",
        "  --profile full   всё вышеперечисленное + crAPI и MailHog",
        "  --timeout ms     общий дедлайн ожидания сервисов (по умолчанию 120000)",
        "  --json           машинный вывод",
        "",
        "Профиль также можно задать через LAB_PROFILE.",
    ].join("\n");
}

async function main(argv) {
    const options = parseArgs(argv);
    if (options.help) {
        console.log(usage());
        return 0;
    }

    let summary;
    try {
        summary = await runSmoke(options);
    } catch (error) {
        console.error(
            `\x1b[31m[-] Не удалось выполнить smoke: ${error.message}\x1b[0m`
        );
        return 1;
    }

    if (options.json) {
        console.log(JSON.stringify(summary, null, 2));
    } else {
        console.log(
            `\n[LAB] smoke (${summary.profile}), ${summary.ms} мс`
        );
        for (const result of summary.results) {
            if (result.ok) {
                console.log(
                    `  \x1b[32m[OK]\x1b[0m   ${result.name.padEnd(12)} ${result.url} (${result.status}, ${result.ms} мс)`
                );
            } else {
                console.log(
                    `  \x1b[31m[FAIL]\x1b[0m ${result.name.padEnd(12)} ${result.url} — ${result.error}`
                );
            }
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
