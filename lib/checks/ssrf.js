/**
 * C2.3c: SSRF с OOB-callback (safe mode).
 *
 * Активная проверка `ssrf.oob`:
 *   - поднимает локальный HTTP-listener (по умолчанию 127.0.0.1) и
 *     подставляет его URL с уникальным токеном в query-параметры из
 *     inventory;
 *   - если целевой сервер действительно выполняет запрос, listener
 *     получает обращение с токеном — это и есть подтверждение SSRF;
 *   - делает только GET-запросы к цели и требует явный `--active`.
 *
 * По умолчанию используется loopback, поэтому проверка безопасна и не
 * требует внешней сети. Для удалённой цели можно задать `callbackBase`
 * (адрес, доступный с целевого сервера) и `listenHost` (например, 0.0.0.0);
 * это явный opt-in через конфиг.
 */

import http from "node:http";
import { randomBytes } from "node:crypto";
import {
    collectQueryCandidates,
    stableId,
    withQueryValue,
} from "./helpers.js";

const MAX_BODY_BYTES = 64 * 1024;
const DEFAULT_OPTIONS = {
    listenHost: "127.0.0.1",
    callbackBase: "",
    port: 0,
    waitMs: 1500,
    pollIntervalMs: 50,
    maxCandidates: 3,
};

const URL_PARAM_PATTERN =
    /(?:^|[_\-.])(url|uri|link|href|dest|destination|redirect|return|next|target|callback|webhook|host|domain|feed|src|source|image|img|file|path|proxy|continue)(?:$|[_\-.\d])/i;

function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

function toPositiveInt(value, fallback, min, max) {
    const parsed = Number.parseInt(value, 10);
    if (!Number.isFinite(parsed)) return fallback;
    return Math.min(max, Math.max(min, parsed));
}

function normalizeOptions(options = {}) {
    const source =
        options && typeof options === "object" && !Array.isArray(options)
            ? options
            : {};
    return {
        listenHost:
            typeof source.listenHost === "string" && source.listenHost.trim()
                ? source.listenHost.trim()
                : DEFAULT_OPTIONS.listenHost,
        callbackBase:
            typeof source.callbackBase === "string"
                ? source.callbackBase.trim()
                : DEFAULT_OPTIONS.callbackBase,
        port: toPositiveInt(source.port, DEFAULT_OPTIONS.port, 0, 65535),
        waitMs: toPositiveInt(
            source.waitMs,
            DEFAULT_OPTIONS.waitMs,
            100,
            10_000
        ),
        pollIntervalMs: toPositiveInt(
            source.pollIntervalMs,
            DEFAULT_OPTIONS.pollIntervalMs,
            10,
            1000
        ),
        maxCandidates: toPositiveInt(
            source.maxCandidates,
            DEFAULT_OPTIONS.maxCandidates,
            1,
            10
        ),
    };
}

function rankCandidates(candidates, max) {
    return [...candidates]
        .map((candidate, index) => ({
            candidate,
            index,
            score: URL_PARAM_PATTERN.test(candidate.name) ? 1 : 0,
        }))
        .sort((a, b) => b.score - a.score || a.index - b.index)
        .slice(0, max)
        .map((entry) => entry.candidate);
}

function callbackBaseFor(options, actualPort) {
    if (options.callbackBase) {
        return options.callbackBase.replace(/\/+$/, "");
    }

    const host =
        options.listenHost === "0.0.0.0" || options.listenHost === "::"
            ? "127.0.0.1"
            : options.listenHost;
    return `http://${host}:${actualPort}`;
}

/**
 * Запускает listener и собирает обращения по токену из пути `/ssrf/<token>`.
 * Возвращает `{ server, hits, port, close }`.
 */
function startCallbackServer(options) {
    const hits = new Map();
    const server = http.createServer((req, res) => {
        const match = /\/ssrf\/([a-f0-9]{8,})\b/i.exec(String(req.url || ""));
        if (match) {
            const token = match[1].toLowerCase();
            const entries = hits.get(token) || [];
            entries.push({
                method: String(req.method || "GET").toUpperCase(),
                url: String(req.url || ""),
                remoteAddress: String(req.socket?.remoteAddress || ""),
            });
            hits.set(token, entries);
        }
        res.writeHead(204, { "Content-Length": "0" });
        res.end();
    });

    return new Promise((resolve, reject) => {
        const onError = (err) => {
            server.off("listening", onListening);
            reject(err);
        };
        const onListening = () => {
            server.off("error", onError);
            resolve({
                server,
                hits,
                port: server.address().port,
                async close() {
                    server.closeAllConnections?.();
                    await new Promise((done) => server.close(() => done()));
                },
            });
        };

        server.once("error", onError);
        server.once("listening", onListening);
        server.listen(options.port, options.listenHost);
    });
}

async function waitForHit(callback, token, waitMs, pollIntervalMs) {
    const deadline = Date.now() + waitMs;
    do {
        const entries = callback.hits.get(token);
        if (entries && entries.length > 0) return entries[0];
        if (Date.now() >= deadline) break;
        await sleep(Math.min(pollIntervalMs, Math.max(1, deadline - Date.now())));
    } while (Date.now() < deadline);

    return callback.hits.get(token)?.[0] || null;
}

function buildFinding(candidate, callbackUrl, response, hit) {
    return {
        id: stableId("checks.ssrf.oob", `${candidate.url}|${candidate.name}`),
        title: `Возможен SSRF через параметр ${candidate.name}`,
        severity: "high",
        confidence: "high",
        evidence: `${callbackUrl} → callback получен от ${hit.remoteAddress || "цели"} (${hit.method} ${hit.url}); цель ответила HTTP ${response.status}`,
        request: `GET ${withQueryValue(candidate.url, candidate.name, callbackUrl).toString()}`,
        response: `HTTP ${response.status}; OOB callback: ${hit.method} ${hit.url} (${hit.remoteAddress || "remote address неизвестен"})`,
        remediation:
            "Не передавайте пользовательский URL напрямую в HTTP-клиент. Применяйте allowlist схем/хостов/IP, блокируйте внутренние диапазоны и metadata-адреса, проверяйте URL после редиректов и DNS-резолвинга.",
        references: [
            "https://owasp.org/www-community/attacks/Server_Side_Request_Forgery",
            "https://cwe.mitre.org/data/definitions/918.html",
        ],
        tags: ["ssrf", "oob", "injection"],
    };
}

export function createSsrfCheck(options = {}) {
    const settings = normalizeOptions(options);

    return {
        id: "ssrf.oob",
        title: "SSRF (OOB callback)",
        description:
            "Подставляет URL локального OOB-listener'а с уникальным токеном в query-параметры из inventory и подтверждает SSRF по фактическому callback. Только GET; требует --active.",
        category: "checks",
        severity: "high",
        passive: false,
        active: true,
        async run(context) {
            const candidates = rankCandidates(
                collectQueryCandidates(context.inventory, { max: 20 }),
                settings.maxCandidates
            );

            if (candidates.length === 0) {
                context.note("Query-параметры в inventory не найдены");
                return [];
            }

            let callback;
            try {
                callback = await startCallbackServer(settings);
            } catch (err) {
                context.note(
                    `ssrf: не удалось запустить OOB-listener — ${err?.message || err}`
                );
                return [];
            }

            const base = callbackBaseFor(settings, callback.port);
            const findings = [];
            let tested = 0;
            let limitReached = false;

            try {
                for (const candidate of candidates) {
                    const token = randomBytes(6).toString("hex");
                    const callbackUrl = `${base}/ssrf/${token}`;
                    const target = withQueryValue(
                        candidate.url,
                        candidate.name,
                        callbackUrl
                    );

                    let response;
                    try {
                        response = await context.request(target.toString(), {
                            responseType: "text",
                            maxBodyBytes: MAX_BODY_BYTES,
                            // Callback-запрос делает сама цель, а не сканер;
                            // для ответа цели редиректы не нужны.
                            followRedirects: false,
                        });
                    } catch (err) {
                        if (err?.code === "ERR_CHECK_REQUEST_LIMIT") {
                            limitReached = true;
                            break;
                        }
                        context.note(
                            `ssrf: ${candidate.name} — ${err?.message || err}`
                        );
                        continue;
                    }

                    tested += 1;
                    const hit = await waitForHit(
                        callback,
                        token,
                        settings.waitMs,
                        settings.pollIntervalMs
                    );
                    if (!hit) continue;

                    context.note(
                        `SSRF через ${candidate.name}: callback ${hit.method} ${hit.url}`
                    );
                    findings.push(
                        buildFinding(candidate, callbackUrl, response, hit)
                    );
                }
            } finally {
                await callback.close().catch(() => {});
            }

            if (findings.length === 0 && !limitReached) {
                context.note(`Проверено параметров: ${tested}, callback'ов: 0`);
            }
            return findings;
        },
    };
}

export const SSRF_CHECK = createSsrfCheck();
export const SSRF_CHECKS = [SSRF_CHECK];
