/**
 * R3.4: уведомления о завершении скана.
 *
 * Каналы опциональные и выключены по умолчанию:
 * - webhook: POST JSON на указанный оператором URL;
 * - Telegram: sendMessage в указанный чат.
 *
 * В payload попадают только сводка и верхние находки (id/title/severity/
 * category/status). Evidence, request/response, PoC и учётные данные не
 * отправляются. Ошибки доставки не роняют скан и не раскрывают URL/токен.
 */

import { normalizeFinding } from "./finding.js";
import { redactText, redactUrl } from "./evidence.js";
import { sortFindings } from "./export/json.js";

export const NOTIFICATION_SCHEMA_VERSION = "1.0";
export const NOTIFY_POLICIES = ["blocking", "always"];
export const MAX_NOTIFICATION_TEXT = 3500;

export const DEFAULT_NOTIFY = {
    enabled: false,
    policy: "blocking",
    timeoutMs: 10 * 1000,
    maxFindings: 10,
    webhook: {
        url: "",
        headers: {},
    },
    telegram: {
        botToken: "",
        chatId: "",
    },
};

const USER_AGENT = "AutoSecRecon/1.1 (+ci-notify)";
const HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

function isPlainObject(value) {
    return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function clampInt(value, fallback, min, max) {
    const parsed = Number.parseInt(value, 10);
    if (!Number.isFinite(parsed)) return fallback;
    return Math.min(max, Math.max(min, parsed));
}

function cleanString(value, maxLength) {
    if (value === undefined || value === null) return "";
    const text = String(value).replace(/[\u0000-\u001f\u007f]/g, "").trim();
    return text.length > maxLength ? text.slice(0, maxLength) : text;
}

function isTruthyEnv(value) {
    return /^(?:1|true|yes|on)$/i.test(String(value ?? "").trim());
}

/**
 * Приводит заголовки webhook к безопасному виду: только валидные имена,
 * без CR/LF в значениях. Секреты не логируются, но и не маскируются —
 * они нужны для аутентификации на стороне получателя.
 */
export function normalizeNotifyHeaders(headers = {}) {
    if (!isPlainObject(headers)) return {};

    const result = {};

    for (const [rawName, rawValue] of Object.entries(headers)) {
        const name = String(rawName ?? "").trim();
        if (!HEADER_NAME_RE.test(name)) continue;

        const value = String(rawValue ?? "").trim();
        if (!value || /[\r\n\u0000]/.test(value)) continue;

        result[name] = value;
    }

    return result;
}

/**
 * Нормализует секцию notify конфига. Секреты сохраняются как есть
 * (они нужны для отправки), но никогда не попадают в отчёты и логи.
 */
export function normalizeNotifyConfig(notify = {}) {
    const source = isPlainObject(notify) ? notify : {};
    const webhook = isPlainObject(source.webhook) ? source.webhook : {};
    const telegram = isPlainObject(source.telegram) ? source.telegram : {};

    return {
        enabled: source.enabled === true,
        policy: NOTIFY_POLICIES.includes(source.policy)
            ? source.policy
            : DEFAULT_NOTIFY.policy,
        timeoutMs: clampInt(
            source.timeoutMs,
            DEFAULT_NOTIFY.timeoutMs,
            1000,
            60 * 1000
        ),
        maxFindings: clampInt(
            source.maxFindings,
            DEFAULT_NOTIFY.maxFindings,
            1,
            50
        ),
        webhook: {
            url: cleanString(webhook.url, 2048),
            headers: normalizeNotifyHeaders(webhook.headers),
        },
        telegram: {
            botToken: cleanString(telegram.botToken, 512),
            chatId: cleanString(telegram.chatId, 128),
        },
    };
}

function mergeEnvHeaders(baseHeaders, rawHeaders) {
    if (!rawHeaders) return baseHeaders;

    let parsed;
    try {
        parsed = JSON.parse(rawHeaders);
    } catch {
        return baseHeaders;
    }

    return {
        ...baseHeaders,
        ...normalizeNotifyHeaders(parsed),
    };
}

/**
 * Собирает настройки из конфига и переменных окружения.
 *
 * Переменные окружения имеют приоритет:
 * - AUTOSEC_NOTIFY=1 — включить уведомления;
 * - AUTOSEC_NOTIFY_POLICY=blocking|always;
 * - AUTOSEC_WEBHOOK_URL;
 * - AUTOSEC_WEBHOOK_HEADERS (JSON-объект);
 * - AUTOSEC_TELEGRAM_BOT_TOKEN, AUTOSEC_TELEGRAM_CHAT_ID.
 *
 * Включение без настроенного канала не приводит к отправке.
 */
export function resolveNotifySettings(notify = {}, env = process.env) {
    const base = normalizeNotifyConfig(notify);
    const environment = env || {};
    const policy = NOTIFY_POLICIES.includes(environment.AUTOSEC_NOTIFY_POLICY)
        ? environment.AUTOSEC_NOTIFY_POLICY
        : base.policy;

    const webhookUrl = cleanString(
        environment.AUTOSEC_WEBHOOK_URL ?? base.webhook.url,
        2048
    );
    const webhookHeaders = mergeEnvHeaders(
        base.webhook.headers,
        environment.AUTOSEC_WEBHOOK_HEADERS
    );
    const botToken = cleanString(
        environment.AUTOSEC_TELEGRAM_BOT_TOKEN ?? base.telegram.botToken,
        512
    );
    const chatId = cleanString(
        environment.AUTOSEC_TELEGRAM_CHAT_ID ?? base.telegram.chatId,
        128
    );

    const channels = [];
    if (webhookUrl) channels.push("webhook");
    if (botToken && chatId) channels.push("telegram");

    const enabled =
        (base.enabled || isTruthyEnv(environment.AUTOSEC_NOTIFY)) &&
        channels.length > 0;

    return {
        enabled,
        policy,
        timeoutMs: base.timeoutMs,
        maxFindings: base.maxFindings,
        webhook: {
            url: webhookUrl,
            headers: webhookHeaders,
        },
        telegram: {
            botToken,
            chatId,
        },
        channels,
    };
}

function countBySeverity(findings) {
    const counts = {
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        info: 0,
    };

    for (const finding of findings) {
        if (Object.hasOwn(counts, finding.severity)) {
            counts[finding.severity] += 1;
        }
    }

    return counts;
}

function retestStatusMap(retest) {
    const statuses = new Map();
    if (!retest || typeof retest !== "object") return statuses;

    for (const finding of retest.new || []) {
        statuses.set(normalizeFinding(finding).id, "new");
    }
    for (const finding of retest.regressed || []) {
        statuses.set(normalizeFinding(finding).id, "regressed");
    }
    for (const finding of retest.open || []) {
        statuses.set(normalizeFinding(finding).id, "open");
    }

    return statuses;
}

function baselineSummary(baseline) {
    if (!isPlainObject(baseline)) return null;

    return {
        created: baseline.created === true,
        generatedAt: baseline.generatedAt ?? null,
        known: Number.isInteger(baseline.known) ? baseline.known : 0,
        new: Number.isInteger(baseline.new) ? baseline.new : 0,
        regressed: Number.isInteger(baseline.regressed) ? baseline.regressed : 0,
        fixed: Number.isInteger(baseline.fixed) ? baseline.fixed : 0,
    };
}

function artifactSummary(artifacts) {
    const files = Array.isArray(artifacts?.files) ? artifacts.files : [];

    return files.map((file) => ({
        kind: String(file?.kind || "other"),
        path: String(file?.path || ""),
        bytes: Number.isInteger(file?.bytes) ? file.bytes : 0,
    }));
}

/**
 * Формирует безопасный payload для webhook/Telegram. Верхние находки
 * сортируются по критичности; в них нет evidence и тел запросов.
 */
export function buildNotificationPayload({
    summary = {},
    retest = null,
    blocking = false,
    baseline = null,
    artifacts = null,
    targetUrl = "",
    generatedAt = new Date().toISOString(),
    maxFindings = DEFAULT_NOTIFY.maxFindings,
} = {}) {
    const findings = sortFindings(
        (Array.isArray(summary.findings) ? summary.findings : []).map(
            normalizeFinding
        )
    );
    const statuses = retestStatusMap(retest);
    const limit = clampInt(
        maxFindings,
        DEFAULT_NOTIFY.maxFindings,
        1,
        50
    );
    const topFindings = findings.slice(0, limit).map((finding) => ({
        id: redactText(finding.id),
        title: redactText(finding.title),
        severity: finding.severity,
        category: finding.category,
        status: statuses.get(finding.id) || null,
    }));

    return {
        schemaVersion: NOTIFICATION_SCHEMA_VERSION,
        event: "scan.completed",
        generatedAt,
        target: {
            domain: summary.domain ?? null,
            url: targetUrl ? redactUrl(targetUrl) : null,
        },
        status: blocking ? "blocked" : "ok",
        blocking: blocking === true,
        counts: {
            total: findings.length,
            bySeverity: countBySeverity(findings),
        },
        retest:
            retest && typeof retest === "object"
                ? { ...(retest.counts || {}) }
                : null,
        baseline: baselineSummary(baseline),
        findings: topFindings,
        artifacts: artifactSummary(artifacts),
    };
}

function severityLabel(severity) {
    return String(severity || "info");
}

/**
 * Текст для Telegram/webhook-чата. Markdown не используется, чтобы
 * данные цели не интерпретировались как разметка.
 */
export function formatNotificationText(
    payload = {},
    { maxLength = MAX_NOTIFICATION_TEXT } = {}
) {
    const domain = payload.target?.domain || "target";
    const lines = [];

    lines.push(
        payload.blocking
            ? `[autosec] BLOCKED: ${domain} — новые critical/high`
            : `[autosec] OK: ${domain} — скан завершён`
    );

    const bySeverity = payload.counts?.bySeverity || {};
    lines.push(
        `Находок: ${payload.counts?.total ?? 0} (critical ${bySeverity.critical || 0}, high ${bySeverity.high || 0}, medium ${bySeverity.medium || 0}, low ${bySeverity.low || 0}, info ${bySeverity.info || 0})`
    );

    if (payload.retest) {
        lines.push(
            `Ретест: new ${payload.retest.new || 0}, open ${payload.retest.open || 0}, regressed ${payload.retest.regressed || 0}, fixed ${payload.retest.fixed || 0}`
        );
    }

    if (Array.isArray(payload.findings) && payload.findings.length > 0) {
        lines.push("", "Верхние находки:");
        for (const finding of payload.findings.slice(0, 5)) {
            const status = finding.status ? `, ${finding.status}` : "";
            lines.push(
                `- [${severityLabel(finding.severity)}${status}] ${finding.title || finding.id}`
            );
        }
    }

    if (Array.isArray(payload.artifacts) && payload.artifacts.length > 0) {
        lines.push(
            "",
            `Артефакты: ${payload.artifacts
                .map((artifact) => artifact.path || artifact.kind)
                .join(", ")}`
        );
    }

    const text = redactText(lines.join("\n"));
    const limit = clampInt(maxLength, MAX_NOTIFICATION_TEXT, 100, 4096);
    return text.length > limit ? `${text.slice(0, limit - 1)}…` : text;
}

function parseHttpUrl(rawUrl) {
    let url;
    try {
        url = new URL(String(rawUrl ?? "").trim());
    } catch {
        throw new Error("webhook: некорректный URL");
    }

    if (url.protocol !== "http:" && url.protocol !== "https:") {
        throw new Error("webhook: поддерживаются только http/https");
    }
    if (!url.hostname) throw new Error("webhook: некорректный URL");

    return url;
}

function timeoutSignal(timeoutMs) {
    if (typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function") {
        return AbortSignal.timeout(timeoutMs);
    }
    return undefined;
}

/**
 * Отправляет payload на webhook. Редиректы запрещены, чтобы URL не мог
 * увести запрос на другой хост. Ошибки не содержат сам URL.
 */
export async function sendWebhook(
    settings = {},
    payload = {},
    { fetchImpl = globalThis.fetch, timeoutMs = 10 * 1000 } = {}
) {
    if (typeof fetchImpl !== "function") {
        throw new Error("webhook: fetch недоступен");
    }

    const url = parseHttpUrl(settings.url);
    const headers = {
        "content-type": "application/json",
        "user-agent": USER_AGENT,
        ...normalizeNotifyHeaders(settings.headers),
    };

    let response;
    try {
        response = await fetchImpl(url.toString(), {
            method: "POST",
            headers,
            body: JSON.stringify(payload),
            redirect: "error",
            signal: timeoutSignal(timeoutMs),
        });
    } catch {
        throw new Error("webhook: ошибка соединения");
    }

    if (!response || typeof response.ok !== "boolean") {
        throw new Error("webhook: нет ответа");
    }
    if (!response.ok) {
        throw new Error(`webhook HTTP ${response.status || "error"}`);
    }

    return {
        channel: "webhook",
        ok: true,
        status: response.status ?? null,
    };
}

/**
 * Отправляет текст в Telegram. parse_mode не используется, чтобы
 * заголовки находок не ломали разметку. Токен не попадает в ошибки.
 */
export async function sendTelegram(
    settings = {},
    text = "",
    { fetchImpl = globalThis.fetch, timeoutMs = 10 * 1000 } = {}
) {
    if (typeof fetchImpl !== "function") {
        throw new Error("telegram: fetch недоступен");
    }

    const token = cleanString(settings.botToken, 512);
    const chatId = cleanString(settings.chatId, 128);
    if (!token || !chatId) {
        throw new Error("telegram: не настроены botToken/chatId");
    }

    const body = {
        chat_id: chatId,
        text: redactText(String(text || "")),
        disable_web_page_preview: true,
    };
    const url = `https://api.telegram.org/bot${encodeURIComponent(token)}/sendMessage`;

    let response;
    try {
        response = await fetchImpl(url, {
            method: "POST",
            headers: {
                "content-type": "application/json",
                "user-agent": USER_AGENT,
            },
            body: JSON.stringify(body),
            redirect: "error",
            signal: timeoutSignal(timeoutMs),
        });
    } catch {
        throw new Error("telegram: ошибка соединения");
    }

    if (!response || typeof response.ok !== "boolean") {
        throw new Error("telegram: нет ответа");
    }
    if (!response.ok) {
        throw new Error(`telegram HTTP ${response.status || "error"}`);
    }

    return {
        channel: "telegram",
        ok: true,
        status: response.status ?? null,
    };
}

function failure(channel, err) {
    return {
        channel,
        ok: false,
        error: String(err?.message || "ошибка отправки"),
    };
}

/**
 * Доставляет payload по всем настроенным каналам с учётом policy:
 * `blocking` — только при новых critical/high, `always` — каждый скан.
 * Ошибка одного канала не мешает остальным.
 */
export async function sendNotifications(
    settings = {},
    payload = {},
    { fetchImpl = globalThis.fetch, timeoutMs } = {}
) {
    const policy = NOTIFY_POLICIES.includes(settings.policy)
        ? settings.policy
        : DEFAULT_NOTIFY.policy;
    const results = [];
    const skipped = [];

    if (!settings.enabled) {
        return {
            enabled: false,
            policy,
            results,
            skipped: [{ channel: "all", reason: "disabled" }],
        };
    }

    if (policy === "blocking" && payload.blocking !== true) {
        return {
            enabled: true,
            policy,
            results,
            skipped: [{ channel: "all", reason: "policy" }],
        };
    }

    const effectiveTimeout = clampInt(
        timeoutMs ?? settings.timeoutMs,
        DEFAULT_NOTIFY.timeoutMs,
        1000,
        60 * 1000
    );
    const text = formatNotificationText(payload);

    if (settings.webhook?.url) {
        results.push(
            await sendWebhook(settings.webhook, payload, {
                fetchImpl,
                timeoutMs: effectiveTimeout,
            }).catch((err) => failure("webhook", err))
        );
    }

    if (settings.telegram?.botToken && settings.telegram?.chatId) {
        results.push(
            await sendTelegram(settings.telegram, text, {
                fetchImpl,
                timeoutMs: effectiveTimeout,
            }).catch((err) => failure("telegram", err))
        );
    }

    const delivered = results
        .filter((result) => result.ok)
        .map((result) => result.channel);
    const failed = results
        .filter((result) => !result.ok)
        .map((result) => result.channel);

    return {
        enabled: true,
        policy,
        text,
        delivered,
        failed,
        results,
        skipped,
    };
}

/**
 * Полный цикл уведомления после экспорта: настройки → payload → отправка.
 * Возвращает безопасную сводку без URL и токенов.
 */
export async function notifyRun({
    summary = {},
    exportResult = {},
    config = {},
    env = process.env,
    generatedAt = new Date().toISOString(),
    artifacts = null,
    targetUrl = "",
    fetchImpl = globalThis.fetch,
} = {}) {
    const settings = resolveNotifySettings(config, env);
    const payload = buildNotificationPayload({
        summary,
        retest: exportResult.retest ?? null,
        blocking: exportResult.blocking === true,
        baseline: exportResult.baseline ?? null,
        artifacts,
        targetUrl,
        generatedAt,
        maxFindings: settings.maxFindings,
    });
    const delivery = await sendNotifications(settings, payload, {
        fetchImpl,
        timeoutMs: settings.timeoutMs,
    });

    return {
        payload,
        delivery,
        settings: {
            enabled: settings.enabled,
            policy: settings.policy,
            channels: [...settings.channels],
        },
    };
}
