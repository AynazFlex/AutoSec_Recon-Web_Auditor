/**
 * Фреймворк проверок C2.1.
 *
 * Проверка — это объект `{ id, title, description, passive, active, run }`.
 * `run(context)` получает ограниченный контекст:
 *   - `request(url, options)` — запрос через общий HTTP-клиент с учётом,
 *     лимита запросов на проверку и общего rate limit;
 *   - `evidence` — собранные запрос/ответ (заголовки очищаются от секретов,
 *     тело обрезается);
 *   - `note(text)` — заметки проверки;
 *   - `inventory` — единый инвентарь предыдущих этапов (может быть `null`);
 *   - `profiles` — `{ name, authenticated }[]` для ролевых проверок доступа.
 *
 * Реестр не выполняет проверки сам: `runChecks` выбирает их по `--check`,
 * пропускает активные без `--active`, поддерживает `--dry-run` и изолирует
 * ошибки одной проверки от остальных.
 */

import { createRateLimiter } from "../http.js";
import { normalizeFinding } from "../finding.js";
import { HEADER_CHECKS } from "./headers.js";
import { CORS_CHECKS } from "./cors.js";
import { COOKIE_CHECKS } from "./cookies.js";
import { REDIRECT_CHECKS } from "./redirects.js";
import { CSRF_CHECKS } from "./csrf.js";
import { XSS_CHECKS } from "./xss.js";
import { SQLI_CHECKS } from "./sqli.js";
import { LFI_CHECKS } from "./lfi.js";
import { createSsrfCheck } from "./ssrf.js";
import { ACCESS_CONTROL_CHECKS } from "./access-control.js";
import { AUTH_CHECKS, createDefaultCredsCheck } from "./auth.js";
import {
    UPLOAD_SURFACE_CHECK,
    createUploadProbeCheck,
} from "./upload.js";
import { createRaceSurfaceCheck } from "./race.js";
import { createCveInventoryCheck, createNucleiCheck } from "./cve.js";

export const CHECKS_SCHEMA_VERSION = "1.0";

export const DEFAULT_CHECKS = {
    enabled: true,
    selected: [],
    dryRun: false,
    active: false,
    maxRequestsPerCheck: 20,
    rate: 5,
    burst: 5,
    timeoutMs: 15 * 1000,
    ssrf: {
        listenHost: "127.0.0.1",
        callbackBase: "",
        port: 0,
        waitMs: 1500,
    },
    auth: {
        defaultCreds: false,
        maxAttempts: 3,
        delayMs: 1000,
        credentials: [],
    },
    upload: {
        probe: false,
        maxForms: 2,
        maxBytes: 32 * 1024,
    },
    race: {
        maxFindings: 3,
    },
    cve: {
        maxFindings: 50,
        nuclei: false,
        nucleiTimeoutMs: 2 * 60 * 1000,
        nucleiRateLimit: 10,
        nucleiSeverity: "critical,high,medium",
    },
};

const CHECK_ID_PATTERN = /^[a-z0-9][a-z0-9._-]*$/;
const SENSITIVE_HEADERS = new Set([
    "authorization",
    "cookie",
    "set-cookie",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
]);
const MAX_EVIDENCE_ENTRIES = 50;

export class CheckError extends Error {
    constructor(message, code, details = {}) {
        super(message);
        this.name = "CheckError";
        this.code = code;
        Object.assign(this, details);
    }
}

export class UnknownCheckError extends CheckError {
    constructor(ids) {
        super(
            `Неизвестные проверки: ${ids.join(", ")}`,
            "ERR_UNKNOWN_CHECK",
            { ids }
        );
        this.name = "UnknownCheckError";
    }
}

export class CheckLimitError extends CheckError {
    constructor(id, maxRequests) {
        super(
            `Проверка ${id} превысила лимит запросов (${maxRequests})`,
            "ERR_CHECK_REQUEST_LIMIT",
            { check: id, maxRequests }
        );
        this.name = "CheckLimitError";
    }
}

export class CheckTimeoutError extends CheckError {
    constructor(id, timeoutMs) {
        super(
            `Проверка ${id} превысила таймаут (${timeoutMs} мс)`,
            "ERR_CHECK_TIMEOUT",
            { check: id, timeoutMs }
        );
        this.name = "CheckTimeoutError";
    }
}

function isPlainObject(value) {
    return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

/** Разбирает `--check a,b` / массив в уникальный список id. */
export function normalizeCheckIds(value) {
    const rawValues = Array.isArray(value) ? value : [value];
    const ids = [];

    for (const rawValue of rawValues) {
        for (const part of String(rawValue ?? "").split(",")) {
            const id = part.trim().toLowerCase();
            if (!id) continue;
            if (!ids.includes(id)) ids.push(id);
        }
    }

    return ids;
}

/**
 * Приводит список ролей к `{ name, authenticated }[]`.
 * Строка — имя профиля; проверки используют `authenticated`, чтобы
 * отличить гостевой профиль от профиля с учётными данными.
 */
export function normalizeProfiles(profiles = []) {
    const source = Array.isArray(profiles) ? profiles : [];
    const result = [];
    const seen = new Set();

    for (const raw of source) {
        let name;
        let authenticated;

        if (typeof raw === "string") {
            name = raw.trim();
            authenticated = name !== "guest";
        } else if (raw && typeof raw === "object") {
            name = String(raw.name || "").trim();
            authenticated =
                raw.authenticated === undefined
                    ? name !== "guest"
                    : raw.authenticated === true;
        } else {
            continue;
        }

        if (!name || seen.has(name)) continue;
        seen.add(name);
        result.push({ name, authenticated });
    }

    return result;
}

/** Приводит заголовки к плоскому виду и убирает секреты. */
export function sanitizeHeaders(headers) {
    if (!headers || typeof headers !== "object") return {};

    const plain =
        typeof headers.toJSON === "function" ? headers.toJSON() : headers;
    const result = {};

    for (const [rawName, rawValue] of Object.entries(plain || {})) {
        const name = String(rawName).toLowerCase();
        if (SENSITIVE_HEADERS.has(name)) {
            result[name] = "[redacted]";
            continue;
        }
        if (rawValue === undefined || rawValue === null) continue;
        result[name] = Array.isArray(rawValue)
            ? rawValue.map((value) => String(value)).join(", ")
            : String(rawValue);
    }

    return result;
}

function bodySnippet(data, maxBytes) {
    if (data === undefined || data === null) return "";
    let text;
    if (typeof data === "string") {
        text = data;
    } else if (Buffer.isBuffer(data)) {
        text = data.toString("utf-8");
    } else {
        try {
            text = JSON.stringify(data);
        } catch {
            text = String(data);
        }
    }
    if (text.length <= maxBytes) return text;
    return `${text.slice(0, maxBytes)}…[truncated]`;
}

/** Коллектор evidence: ограниченное число записей и размер тела. */
export function createEvidenceCollector(options = {}) {
    const {
        maxBodyBytes = 4096,
        maxEntries = MAX_EVIDENCE_ENTRIES,
    } = options;
    const entries = [];

    return {
        get entries() {
            return entries;
        },
        get size() {
            return entries.length;
        },
        add(entry = {}) {
            if (entries.length >= maxEntries) return null;
            const record = {
                method: String(entry.method || "GET").toUpperCase(),
                url: String(entry.url || ""),
                status: Number(entry.status) || 0,
                durationMs: Math.max(0, Number(entry.durationMs) || 0),
                requestHeaders: sanitizeHeaders(entry.requestHeaders),
                responseHeaders: sanitizeHeaders(entry.responseHeaders),
                body: bodySnippet(entry.body, maxBodyBytes),
            };
            entries.push(record);
            return record;
        },
        clear() {
            entries.length = 0;
        },
    };
}

/**
 * Реестр проверок. `register` проверяет id/title/run и не допускает дублей.
 */
export function createCheckRegistry(definitions = []) {
    const checks = new Map();

    const registry = {
        register(definition) {
            if (!isPlainObject(definition)) {
                throw new TypeError("check: ожидался объект");
            }
            const id = String(definition.id || "").trim().toLowerCase();
            if (!CHECK_ID_PATTERN.test(id)) {
                throw new TypeError(
                    `check.id должен соответствовать ${CHECK_ID_PATTERN}: ${definition.id}`
                );
            }
            if (checks.has(id)) {
                throw new CheckError(
                    `Проверка уже зарегистрирована: ${id}`,
                    "ERR_DUPLICATE_CHECK",
                    { id }
                );
            }
            if (typeof definition.title !== "string" || !definition.title.trim()) {
                throw new TypeError(`check.title обязателен: ${id}`);
            }
            if (typeof definition.run !== "function") {
                throw new TypeError(`check.run обязателен: ${id}`);
            }

            const check = {
                id,
                title: definition.title.trim(),
                description: String(definition.description || "").trim(),
                category: String(definition.category || "checks")
                    .trim()
                    .toLowerCase(),
                severity: String(definition.severity || "info").toLowerCase(),
                passive: definition.passive !== false,
                active: definition.active === true,
                timeoutMs:
                    Number.isFinite(Number(definition.timeoutMs)) &&
                    Number(definition.timeoutMs) > 0
                        ? Number(definition.timeoutMs)
                        : null,
                run: definition.run,
            };
            checks.set(id, check);
            return check;
        },
        get(id) {
            return checks.get(String(id || "").trim().toLowerCase()) || null;
        },
        has(id) {
            return checks.has(String(id || "").trim().toLowerCase());
        },
        list() {
            return [...checks.values()].sort((a, b) =>
                a.id.localeCompare(b.id)
            );
        },
        select(ids) {
            const normalized = normalizeCheckIds(ids);
            const unknown = normalized.filter((id) => !checks.has(id));
            if (unknown.length > 0) throw new UnknownCheckError(unknown);
            return normalized.length > 0
                ? normalized.map((id) => checks.get(id))
                : registry.list();
        },
        get size() {
            return checks.size;
        },
    };

    for (const definition of definitions) registry.register(definition);
    return registry;
}

function withTimeout(promise, timeoutMs, onTimeout) {
    if (!(timeoutMs > 0)) return promise;

    return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
            try {
                reject(onTimeout());
            } catch (err) {
                reject(err);
            }
        }, timeoutMs);
        if (typeof timer.unref === "function") timer.unref();

        promise.then(
            (value) => {
                clearTimeout(timer);
                resolve(value);
            },
            (err) => {
                clearTimeout(timer);
                reject(err);
            }
        );
    });
}

async function waitForRate(limiter) {
    for (;;) {
        const { allowed, retryAfterMs } = limiter.consume();
        if (allowed) return;
        await sleep(retryAfterMs);
    }
}

function normalizeCheckFinding(finding, check) {
    const source = isPlainObject(finding) ? finding : {};
    const tags = [
        check.id,
        ...(Array.isArray(source.tags) ? source.tags : []),
    ].filter((tag, index, list) => tag && list.indexOf(tag) === index);

    return normalizeFinding({
        id: source.id || `check.${check.id}`,
        title: source.title || check.title,
        severity: source.severity || check.severity,
        category: source.category || check.category,
        confidence: source.confidence || "medium",
        ...source,
        source: source.source || check.id,
        tags,
    });
}

function createContext(options) {
    const {
        check,
        baseUrl,
        active,
        httpClient,
        writeClient,
        limiter,
        inventory,
        profiles,
        maxRequestsPerCheck,
    } = options;
    const evidence = createEvidenceCollector(options.evidenceOptions);
    const notes = [];
    let requests = 0;

    async function send(client, url, requestOptions = {}) {
        if (!client || typeof client.request !== "function") {
            throw new CheckError(
                `Проверка ${check.id}: клиент для запроса не сконфигурирован`,
                "ERR_REQUEST_CLIENT_MISSING",
                { check: check.id }
            );
        }
        if (requests >= maxRequestsPerCheck) {
            throw new CheckLimitError(check.id, maxRequestsPerCheck);
        }

        const target = new URL(String(url), baseUrl).toString();
        await waitForRate(limiter);
        requests += 1;

        const started = Date.now();
        const response = await client.request(target, requestOptions);
        const durationMs = Date.now() - started;

        evidence.add({
            method: requestOptions.method || "GET",
            url: target,
            status: response?.status,
            durationMs,
            requestHeaders: requestOptions.headers,
            responseHeaders: response?.headers,
            body: response?.data,
        });

        return response;
    }

    return {
        check: {
            id: check.id,
            title: check.title,
            description: check.description,
            active: check.active,
        },
        baseUrl,
        active,
        inventory,
        profiles,
        evidence,
        notes,
        get requests() {
            return requests;
        },
        get writeEnabled() {
            return Boolean(writeClient);
        },
        remainingRequests() {
            return Math.max(0, maxRequestsPerCheck - requests);
        },
        note(text) {
            if (notes.length >= 100) return;
            const value = String(text ?? "").trim();
            if (value) notes.push(value.slice(0, 500));
        },
        request(url, requestOptions = {}) {
            return send(httpClient, url, requestOptions);
        },
        requestWrite(url, requestOptions = {}) {
            return send(writeClient, url, {
                method: "POST",
                ...requestOptions,
            });
        },
    };
}

/**
 * Выполняет выбранные проверки.
 *
 * `selected` пустой — все зарегистрированные; `active: false` пропускает
 * проверки с `active: true`; `dryRun: true` не делает запросов.
 */
export async function runChecks(options = {}) {
    const {
        registry,
        httpClient,
        writeClient = null,
        baseUrl,
        selected = [],
        active = false,
        dryRun = false,
        maxRequestsPerCheck = DEFAULT_CHECKS.maxRequestsPerCheck,
        rate = DEFAULT_CHECKS.rate,
        burst = DEFAULT_CHECKS.burst,
        timeoutMs = DEFAULT_CHECKS.timeoutMs,
        rateLimiter,
        inventory = null,
        profiles = [],
        evidenceOptions,
        now = () => new Date(),
    } = options;

    if (!registry || typeof registry.select !== "function") {
        throw new TypeError(
            "runChecks: требуется реестр, созданный через createCheckRegistry()"
        );
    }
    if (!httpClient || typeof httpClient.request !== "function") {
        throw new TypeError("runChecks: требуется httpClient.request(url, options)");
    }

    let normalizedBase;
    try {
        normalizedBase = new URL(String(baseUrl)).toString();
    } catch {
        throw new TypeError(`runChecks: некорректный baseUrl: ${baseUrl}`);
    }

    const checks = registry.select(selected);
    const limiter =
        rateLimiter || createRateLimiter({ rate, burst });
    const requestLimit = Math.max(
        1,
        Number(maxRequestsPerCheck) || DEFAULT_CHECKS.maxRequestsPerCheck
    );
    const results = [];

    for (const check of checks) {
        if (check.active && !active) {
            results.push({
                id: check.id,
                title: check.title,
                status: "skipped",
                reason: "требуется --active",
                requests: 0,
                findings: [],
                evidence: [],
                notes: [],
            });
            continue;
        }

        if (dryRun) {
            results.push({
                id: check.id,
                title: check.title,
                status: "dry-run",
                reason: "dry-run: запросы не выполнялись",
                requests: 0,
                findings: [],
                evidence: [],
                notes: [],
            });
            continue;
        }

        const context = createContext({
            check,
            baseUrl: normalizedBase,
            active,
            httpClient,
            writeClient,
            limiter,
            inventory,
            profiles: normalizeProfiles(profiles),
            maxRequestsPerCheck: requestLimit,
            evidenceOptions,
        });

        try {
            const checkTimeoutMs = check.timeoutMs || timeoutMs;
            const output = await withTimeout(
                Promise.resolve().then(() => check.run(context)),
                checkTimeoutMs,
                () => new CheckTimeoutError(check.id, checkTimeoutMs)
            );
            const rawFindings = Array.isArray(output)
                ? output
                : Array.isArray(output?.findings)
                  ? output.findings
                  : [];
            results.push({
                id: check.id,
                title: check.title,
                status: "completed",
                requests: context.requests,
                findings: rawFindings.map((finding) =>
                    normalizeCheckFinding(finding, check)
                ),
                evidence: context.evidence.entries,
                notes: context.notes,
            });
        } catch (err) {
            results.push({
                id: check.id,
                title: check.title,
                status: "error",
                error: err?.code || err?.message || String(err),
                requests: context.requests,
                findings: [],
                evidence: context.evidence.entries,
                notes: context.notes,
            });
        }
    }

    const completed = results.filter(
        (result) => result.status === "completed"
    );
    const findings = completed.flatMap((result) => result.findings);

    return {
        schemaVersion: CHECKS_SCHEMA_VERSION,
        generatedAt: now().toISOString(),
        baseUrl: normalizedBase,
        active: active === true,
        dryRun: dryRun === true,
        selected: checks.map((check) => check.id),
        results,
        stats: {
            checks: results.length,
            completed: completed.length,
            skipped: results.filter((result) => result.status === "skipped")
                .length,
            dryRun: results.filter((result) => result.status === "dry-run")
                .length,
            errors: results.filter((result) => result.status === "error")
                .length,
            requests: results.reduce(
                (total, result) => total + result.requests,
                0
            ),
            findings: findings.length,
        },
    };
}

/**
 * Встроенная тестовая проверка фреймворка: ищет `security.txt`.
 * Пассивная, один GET; не является частью C2.2.
 */
export const SECURITY_TXT_CHECK = {
    id: "http.security-txt",
    title: "Поиск security.txt",
    description:
        "Проверяет наличие /.well-known/security.txt и поля Contact.",
    category: "checks",
    severity: "info",
    passive: true,
    active: false,
    async run(context) {
        const response = await context.request("/.well-known/security.txt", {
            responseType: "text",
            maxBodyBytes: 64 * 1024,
        });
        const body = String(response?.data ?? "");

        if (
            response?.status >= 200 &&
            response?.status < 300 &&
            /^[ \t]*contact[ \t]*:/im.test(body)
        ) {
            context.note(`security.txt найден (${response.status})`);
            return [
                {
                    id: "checks.security-txt",
                    title: "Опубликован security.txt",
                    severity: "info",
                    confidence: "high",
                    evidence:
                        `security.txt доступен: ${context.baseUrl}/.well-known/security.txt`,
                    remediation:
                        "Поддерживайте актуальные контакты и сроки раскрытия уязвимостей в security.txt.",
                    references: [
                        "https://www.rfc-editor.org/rfc/rfc9116",
                    ],
                },
            ];
        }

        context.note(
            response?.status
                ? `security.txt: HTTP ${response.status}`
                : "security.txt: пустой ответ"
        );
        return [];
    },
};

/**
 * Реестр по умолчанию: встроенная проверка C2.1, пассивные проверки C2.2,
 * активные инъекционные проверки C2.3, контроль доступа C2.4,
 * аутентификация/сессии C2.5, загрузка/гонки C2.6 и зависимости/CVE C2.7.
 * `options.ssrf` передаётся в SSRF-проверку (listenHost/callbackBase/port/waitMs),
 * `options.auth` — в default-creds, `options.upload` — в upload.probe,
 * `options.race` — в race.surface, `options.cve` — в CVE-проверки.
 */
export function createDefaultCheckRegistry(options = {}) {
    return createCheckRegistry([
        SECURITY_TXT_CHECK,
        ...HEADER_CHECKS,
        ...CORS_CHECKS,
        ...COOKIE_CHECKS,
        ...REDIRECT_CHECKS,
        ...CSRF_CHECKS,
        ...XSS_CHECKS,
        ...SQLI_CHECKS,
        ...LFI_CHECKS,
        createSsrfCheck(options?.ssrf),
        ...ACCESS_CONTROL_CHECKS,
        ...AUTH_CHECKS,
        createDefaultCredsCheck(options?.auth),
        UPLOAD_SURFACE_CHECK,
        createUploadProbeCheck(options?.upload),
        createRaceSurfaceCheck(options?.race),
        createCveInventoryCheck(options?.cve),
        createNucleiCheck(options?.cve),
    ]);
}
