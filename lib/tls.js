import https from "node:https";
import tls from "node:tls";
import { isIP } from "node:net";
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

const MAX_SAN_NAMES = 50;
const MAX_SAN_NAME_LENGTH = 253;
const DNS_NAME_PATTERN =
    /^(?:\*\.)?[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$/;

/**
 * Разбирает строку `subjectaltname` сертификата (формат OpenSSL:
 * `DNS:a.example.com, DNS:*.example.com, IP Address:...`) и возвращает
 * уникальные DNS-имена в lower-case (wildcard `*.` сохраняется).
 */
export function parseSubjectAltNames(value) {
    if (typeof value !== "string" || !value.trim()) return [];

    const result = [];
    const seen = new Set();
    for (const part of value.split(",")) {
        const match = part.trim().match(/^DNS:\s*(.+)$/i);
        if (!match) continue;
        let name = match[1].trim().toLowerCase().replace(/\.+$/, "");
        if (!name) continue;
        if (name.length > MAX_SAN_NAME_LENGTH) {
            name = name.slice(0, MAX_SAN_NAME_LENGTH).replace(/\.+$/, "");
        }
        if (!name || !DNS_NAME_PATTERN.test(name)) continue;
        if (isIP(name.replace(/^\*\./, "")) !== 0) continue;
        if (seen.has(name)) continue;
        seen.add(name);
        result.push(name);
        if (result.length >= MAX_SAN_NAMES) break;
    }
    return result;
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
        san: parseSubjectAltNames(cert.subjectaltname),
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

const WEAK_TLS_PROTOCOLS = [
    { name: "TLSv1", nodeVersion: "TLSv1" },
    { name: "TLSv1.1", nodeVersion: "TLSv1.1" },
];
const WEAK_PROBE_TIMEOUT_MS = 2500;

function normalizePort(value, fallback = 443) {
    if (value === undefined || value === null || value === "") return fallback;
    const port = Number(value);
    return Number.isInteger(port) && port > 0 && port <= 65535
        ? port
        : fallback;
}

function stripIpv6Brackets(hostname) {
    const text = String(hostname || "").trim();
    return text.startsWith("[") && text.endsWith("]")
        ? text.slice(1, -1)
        : text;
}

function prepareHostname(hostname) {
    return stripIpv6Brackets(hostname)
        .trim()
        .replace(/\.$/, "")
        .toLowerCase();
}

function parseHostPort(value, defaultPort = 443) {
    if (typeof value !== "string") return null;
    const raw = value.trim();
    if (!raw) return null;

    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) {
        try {
            const parsed = new URL(raw);
            if (!parsed.hostname) return null;
            return {
                hostname: parsed.hostname,
                port: normalizePort(parsed.port, defaultPort),
            };
        } catch {
            return null;
        }
    }

    if (raw.startsWith("[")) {
        const match = raw.match(/^\[([^\]]+)\](?::(\d+))?(?:\/.*)?$/);
        if (!match) return null;
        return {
            hostname: match[1],
            port: normalizePort(match[2], defaultPort),
        };
    }

    const colons = (raw.match(/:/g) || []).length;
    if (colons === 1) {
        const [host, maybePort] = raw.split(":");
        if (host && /^\d+$/.test(maybePort)) {
            return {
                hostname: host,
                port: normalizePort(maybePort, defaultPort),
            };
        }
    }

    return { hostname: raw, port: defaultPort };
}

function parseProbeTarget(target) {
    let parsed = null;

    if (typeof target === "string") {
        parsed = parseHostPort(target, 443);
    } else if (target && typeof target === "object") {
        const explicitPort =
            target.port !== undefined && target.port !== null && target.port !== ""
                ? normalizePort(target.port, 443)
                : null;
        if (typeof target.url === "string" && target.url.trim()) {
            parsed = parseHostPort(target.url, explicitPort ?? 443);
            if (parsed && explicitPort !== null && !/:\/\/[^/?#]*:\d+/.test(target.url)) {
                parsed.port = explicitPort;
            }
        } else {
            const hostText =
                typeof target.host === "string"
                    ? target.host
                    : typeof target.hostname === "string"
                    ? target.hostname
                    : "";
            parsed = parseHostPort(hostText, explicitPort ?? 443);
        }
    }

    if (!parsed) return null;
    const hostname = prepareHostname(parsed.hostname);
    if (!hostname) return null;
    return {
        hostname,
        port: normalizePort(parsed.port, 443),
    };
}

function probeProtocol(connect, target, protocol, timeout) {
    return new Promise((resolve) => {
        let settled = false;
        let socket;
        let timer;

        const finish = (supported, error) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            try {
                socket?.destroy?.();
            } catch {
                // destroy() не должен ломать probe
            }
            resolve({ version: protocol.name, supported, error });
        };

        // Таймер должен удерживать event loop: иначе при зависшем сокете
        // без других активных handle процесс может завершиться до probe.
        timer = setTimeout(() => finish(false, "ETIMEDOUT"), timeout);

        try {
            socket = connect({
                host: target.hostname,
                port: target.port,
                servername: target.hostname,
                minVersion: protocol.nodeVersion,
                maxVersion: protocol.nodeVersion,
                rejectUnauthorized: false,
                timeout,
            });
        } catch (err) {
            finish(false, err?.code || err?.message || "CONNECT_ERROR");
            return;
        }

        if (!socket || typeof socket.once !== "function") {
            finish(false, "INVALID_SOCKET");
            return;
        }

        socket.once("secureConnect", () => finish(true, null));
        socket.once("error", (err) =>
            finish(false, err?.code || err?.message || "TLS_ERROR")
        );
        socket.once("timeout", () => finish(false, "ETIMEDOUT"));
        socket.once("close", () => finish(false, "ECONNRESET"));
    });
}

/**
 * Проверяет поддержку устаревших TLS 1.0/1.1 отдельными рукопожатиями.
 * Сертификат не валидируется (rejectUnauthorized: false), HTTP-данные не
 * отправляются. Любая ошибка/таймаут считаются отсутствием поддержки.
 */
export async function probeWeakProtocols(target, options = {}) {
    const parsed = parseProbeTarget(target);
    if (!parsed) return { supported: [] };

    const timeout =
        Number.isFinite(options?.timeout) && options.timeout > 0
            ? options.timeout
            : WEAK_PROBE_TIMEOUT_MS;
    const connect =
        typeof options?.connect === "function" ? options.connect : tls.connect;

    const outcomes = await Promise.all(
        WEAK_TLS_PROTOCOLS.map((protocol) =>
            probeProtocol(connect, parsed, protocol, timeout)
        )
    );
    const supported = outcomes
        .filter((outcome) => outcome.supported)
        .map((outcome) => outcome.version);

    return {
        supported,
        host: parsed.hostname,
        port: parsed.port,
    };
}

function fallbackDomainForHost(value) {
    if (typeof value !== "string") return "";
    let host = value.trim().toLowerCase();
    if (!host) return "";
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(host)) {
        try {
            host = new URL(host).hostname;
        } catch {
            return "";
        }
    } else {
        host = stripIpv6Brackets(host).replace(/:\d+$/, "");
    }
    host = host.replace(/\.+$/, "");
    if (!host || isIP(host) !== 0) return "";
    const labels = host.split(".").filter(Boolean);
    if (labels.length < 2) return "";
    return labels.slice(-2).join(".");
}

/**
 * Собирает конкретные same-scope DNS-имена из `san` результатов TLS-проверки.
 * Wildcard `*.` и IP-адреса исключаются; результат дедуплицирован и отсортирован.
 */
export function collectCertSubdomains(
    results = [],
    scope = null,
    { max = 100 } = {}
) {
    if (!Array.isArray(results)) return [];
    const limit = Number.isFinite(max)
        ? Math.max(0, Math.floor(max))
        : 100;
    if (limit === 0) return [];

    const fallbackDomains = new Set();
    for (const result of results) {
        if (!result || typeof result !== "object") continue;
        for (const key of ["hostname", "host", "url"]) {
            const domain = fallbackDomainForHost(result[key]);
            if (domain) fallbackDomains.add(domain);
        }
    }

    const hasScopeAllowsUrl =
        scope && typeof scope.allowsUrl === "function"
            ? scope.allowsUrl.bind(scope)
            : null;
    const hasScopeAllows =
        !hasScopeAllowsUrl && scope && typeof scope.allows === "function"
            ? scope.allows.bind(scope)
            : null;
    const scopeDomain =
        !hasScopeAllowsUrl && !hasScopeAllows && typeof scope === "string"
            ? scope.trim().toLowerCase().replace(/^\.+|\.+$/g, "")
            : "";

    const inScope = (name) => {
        if (hasScopeAllowsUrl) {
            try {
                return Boolean(hasScopeAllowsUrl(`https://${name}/`));
            } catch {
                return false;
            }
        }
        if (hasScopeAllows) {
            try {
                return Boolean(hasScopeAllows(name));
            } catch {
                return false;
            }
        }
        if (scopeDomain) {
            return name === scopeDomain || name.endsWith(`.${scopeDomain}`);
        }
        for (const domain of fallbackDomains) {
            if (name === domain || name.endsWith(`.${domain}`)) return true;
        }
        return false;
    };

    const found = new Set();
    for (const result of results) {
        if (!result || typeof result !== "object" || !Array.isArray(result.san)) {
            continue;
        }
        for (const rawName of result.san) {
            if (typeof rawName !== "string") continue;
            const name = rawName.trim().toLowerCase().replace(/\.+$/, "");
            if (!name || name.startsWith("*.")) continue;
            if (name.length > MAX_SAN_NAME_LENGTH) continue;
            if (!DNS_NAME_PATTERN.test(name)) continue;
            if (isIP(name) !== 0) continue;
            if (!inScope(name)) continue;
            found.add(name);
        }
    }

    return [...found].sort().slice(0, limit);
}

function normalizeWeakProtocols(value) {
    if (!Array.isArray(value)) return [];
    const found = new Set();
    for (const item of value) {
        if (typeof item !== "string") continue;
        const key = item.trim().toLowerCase();
        if (key === "tlsv1") found.add("TLSv1");
        if (key === "tlsv1.1") found.add("TLSv1.1");
    }
    return WEAK_TLS_PROTOCOLS.map((protocol) => protocol.name).filter(
        (name) => found.has(name)
    );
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

        const weakProtocols = normalizeWeakProtocols(result.weakProtocols);
        if (weakProtocols.length > 0) {
            findings.push({
                id: `tls.weak-protocol:${result.host}`,
                title: "Поддерживаются устаревшие версии TLS (1.0/1.1)",
                severity: "medium",
                confidence: "medium",
                category: "tls",
                evidence: `${result.host}: поддерживаются ${weakProtocols.join(", ")}`,
                recommendation:
                    "Отключите TLS 1.0 и TLS 1.1, разрешив только TLS 1.2 и TLS 1.3.",
            });
        }
    }

    return findings.map((finding) =>
        normalizeFinding({ source: "tls", ...finding })
    );
}
