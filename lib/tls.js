import https from "node:https";
import { normalizeFinding } from "./finding.js";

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

const EXPIRY_WARNING_DAYS = 30;
const DAY_MS = 24 * 60 * 60 * 1000;

/**
 * Собирает HTTPS-цели для всех живых хостов.
 * Схема http заменяется на https, порт сохраняется (кроме 80).
 * Если передан scope, хосты вне allowlist отбрасываются до применения лимита.
 */
export function buildTlsTargets(baseUrl, liveHosts = [], limit = 25, scope = null) {
    const targets = [];
    const seen = new Set();
    const max = Number.isFinite(limit) ? Math.max(0, limit) : 25;

    if (max === 0) return targets;

    const inScope = (url) =>
        !scope ||
        typeof scope.allowsUrl !== "function" ||
        scope.allowsUrl(url);

    const add = (rawUrl) => {
        let parsed;
        try {
            parsed = new URL(rawUrl);
        } catch {
            return;
        }
        if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
            return;
        }

        const port = parsed.port && parsed.port !== "80" ? parsed.port : "";
        const url = `https://${parsed.hostname}${port ? `:${port}` : ""}`;
        if (!inScope(url)) return;
        if (seen.has(url)) return;
        seen.add(url);
        targets.push({
            host: parsed.host,
            hostname: parsed.hostname,
            url,
        });
    };

    add(baseUrl);

    for (const line of liveHosts) {
        const match = String(line).match(/https?:\/\/[^\s]+/);
        if (!match) continue;
        add(match[0]);
        if (targets.length >= max) break;
    }

    return targets.slice(0, max);
}

export function classifyTlsError(error) {
    const text = String(error || "");
    if (
        CERT_ERRORS.has(text) ||
        /certificate|self[- ]signed|altname|hostname/i.test(text)
    ) {
        return "certificate";
    }
    if (NETWORK_ERRORS.has(text)) return "network";
    return "other";
}

function certificateDetails(socket) {
    const cert = socket.getPeerCertificate?.() || {};
    const issuer = cert.issuer?.O || cert.issuer?.CN || null;
    const subject = cert.subject?.CN || null;
    const validFrom = cert.valid_from ? new Date(cert.valid_from) : null;
    const validTo = cert.valid_to ? new Date(cert.valid_to) : null;

    return {
        issuer,
        subject,
        validFrom:
            validFrom && !Number.isNaN(validFrom.getTime())
                ? validFrom.toISOString()
                : null,
        validTo:
            validTo && !Number.isNaN(validTo.getTime())
                ? validTo.toISOString()
                : null,
        daysRemaining:
            validTo && !Number.isNaN(validTo.getTime())
                ? Math.floor((validTo.getTime() - Date.now()) / DAY_MS)
                : null,
        protocol: socket.getProtocol?.() || null,
    };
}

/**
 * Проверяет TLS-соединение с валидацией сертификата.
 * Разрешает результат сразу после успешного handshake, не дожидаясь HTTP-ответа.
 */
export function checkTlsHost(target, options = {}) {
    const timeout = Number.isFinite(options?.timeout) ? options.timeout : 8000;
    const host = typeof target === "string" ? target : target.host;
    const hostname =
        typeof target === "string" ? target : target.hostname || target.host;
    const url = typeof target === "string" ? target : target.url;

    return new Promise((resolve) => {
        let settled = false;
        let request;

        const finish = (result) => {
            if (settled) return;
            settled = true;
            resolve({ host, hostname, url, ...result });
            request?.destroy();
        };

        try {
            request = https.request(
                url,
                {
                    method: "HEAD",
                    timeout,
                    rejectUnauthorized: true,
                    headers: {
                        "User-Agent":
                            "Mozilla/5.0 (compatible; AutoSecRecon/1.1; TLS audit)",
                    },
                },
                (response) => {
                    response.resume();
                    finish({ valid: true, error: null });
                }
            );
        } catch (err) {
            resolve({
                host,
                hostname,
                url,
                valid: false,
                error: err?.code || err?.message || "UNKNOWN_ERROR",
            });
            return;
        }

        request.on("socket", (socket) => {
            socket.once("secureConnect", () => {
                if (socket.authorized === false) {
                    finish({
                        valid: false,
                        error: socket.authorizationError || "CERT_REJECTED",
                    });
                    return;
                }
                finish({ valid: true, error: null, ...certificateDetails(socket) });
            });
        });

        request.on("timeout", () => {
            const err = new Error("TLS handshake timeout");
            err.code = "ETIMEDOUT";
            finish({ valid: false, error: err.code });
        });

        request.on("error", (err) => {
            finish({
                valid: false,
                error: err?.code || err?.message || "UNKNOWN_ERROR",
            });
        });

        request.end();
    });
}

export function buildTlsFindings(results = []) {
    const findings = [];

    for (const result of results) {
        if (!result) continue;

        if (!result.valid) {
            const kind = classifyTlsError(result.error);

            if (kind === "certificate") {
                findings.push({
                    id: `tls.invalid:${result.host}`,
                    title: "Невалидный TLS-сертификат",
                    severity: "high",
                    category: "tls",
                    evidence: `${result.host}: ${result.error}`,
                    recommendation:
                        "Проверьте цепочку сертификатов, срок действия и соответствие имени хоста.",
                });
            } else if (kind === "network") {
                findings.push({
                    id: `web.https.unavailable:${result.host}`,
                    title: "HTTPS недоступен",
                    severity: "high",
                    category: "tls",
                    evidence: `${result.host}: ${result.error}`,
                    recommendation:
                        "Включите HTTPS с валидным сертификатом и перенаправлением с HTTP.",
                });
            } else {
                findings.push({
                    id: `tls.error:${result.host}`,
                    title: "Ошибка TLS-проверки",
                    severity: "low",
                    category: "tls",
                    evidence: `${result.host}: ${result.error}`,
                    recommendation:
                        "Проверьте доступность HTTPS и настройки TLS на этом хосте.",
                });
            }
            continue;
        }

        if (
            Number.isFinite(result.daysRemaining) &&
            result.daysRemaining >= 0 &&
            result.daysRemaining <= EXPIRY_WARNING_DAYS
        ) {
            findings.push({
                id: `tls.expiring:${result.host}`,
                title: "TLS-сертификат скоро истекает",
                severity: "medium",
                category: "tls",
                evidence: `${result.host}: осталось ${result.daysRemaining} дн. (до ${result.validTo || "неизвестно"})`,
                recommendation:
                    "Настройте автоматическое продление сертификата до истечения срока действия.",
            });
        }
    }

    return findings.map((finding) =>
        normalizeFinding({ source: "tls", ...finding })
    );
}
