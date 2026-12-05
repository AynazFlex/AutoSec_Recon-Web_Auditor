import { isIP } from "node:net";

/**
 * Scope guard: allowlist доменов/IP, за пределами которого сканер
 * не делает запросов и не отправляет учётные данные.
 *
 * Правила:
 * - разрешён сам домен цели и все его поддомены;
 * - явные записи из `allow` разрешены точно (и как домены — с поддоменами);
 * - для IP суффикс-матчинг не применяется: `evil.127.0.0.1` не должен
 *   считаться находящимся в scope вместе с `127.0.0.1`;
 * - принимаются только http/https-URL, hostname приводится к нижнему
 *   регистру, убирается завершающая точка и скобки IPv6.
 */

function normalizeHost(value) {
    if (typeof value !== "string") return null;
    let host = value.trim().toLowerCase();
    if (!host) return null;
    if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
    host = host.replace(/\.$/, "");
    return host || null;
}

export function createScope({ domain = "", allow = [] } = {}) {
    const entries = new Set();

    const normalizedDomain = normalizeHost(domain);
    if (normalizedDomain) entries.add(normalizedDomain);

    const allowList = Array.isArray(allow) ? allow : [allow];
    for (const item of allowList) {
        const host = normalizeHost(item);
        if (host) entries.add(host);
    }

    function allows(hostname) {
        const host = normalizeHost(hostname);
        if (!host) return false;
        if (entries.has(host)) return true;

        for (const entry of entries) {
            // Суффикс-матчинг только для доменов, не для IP.
            if (isIP(entry) !== 0) continue;
            if (host.endsWith(`.${entry}`)) return true;
        }
        return false;
    }

    function allowsUrl(url) {
        let parsed;
        try {
            parsed = new URL(url);
        } catch {
            return false;
        }
        if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
            return false;
        }
        return allows(parsed.hostname);
    }

    return {
        domain: normalizedDomain || "",
        entries: [...entries],
        allows,
        allowsUrl,
    };
}
