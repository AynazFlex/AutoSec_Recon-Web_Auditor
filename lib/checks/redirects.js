/**
 * C2.2: пассивный поиск open redirect.
 *
 * Берёт redirect-подобные query-параметры из inventory, подставляет
 * заведомо внешний адрес и смотрит на Location без перехода по редиректу.
 * Запросы остаются в scope цели, внешний хост не вызывается.
 */

import { headerValue, stableId } from "./helpers.js";

const REDIRECT_PARAM =
    /^(?:redirect|redirect_uri|redirect_url|redirecturl|redirect_to|return|return_to|return_url|returnurl|returnto|next|url|target|dest|destination|continue|callback|callbackurl|goto|out|link|back)$/i;

const PAYLOADS = ["https://outside.invalid/", "//outside.invalid/"];
const EXTERNAL_HOST = "outside.invalid";
const MAX_CANDIDATES = 6;

function collectCandidates(inventory) {
    const candidates = [];
    const seen = new Set();
    const entries = [];

    if (Array.isArray(inventory?.parameters)) entries.push(...inventory.parameters);
    if (Array.isArray(inventory?.urls)) entries.push(...inventory.urls);

    for (const entry of entries) {
        if (!entry || typeof entry !== "object" || !entry.url) continue;
        const names = Array.isArray(entry.names)
            ? entry.names
            : Array.isArray(entry.parameters)
              ? entry.parameters
              : [];

        for (const rawName of names) {
            const name = String(rawName || "").trim();
            if (!REDIRECT_PARAM.test(name)) continue;

            const key = `${entry.url}|${name.toLowerCase()}`;
            if (seen.has(key)) continue;
            seen.add(key);
            candidates.push({ url: String(entry.url), name });
            if (candidates.length >= MAX_CANDIDATES) return candidates;
        }
    }

    return candidates;
}

function isExternalLocation(location) {
    try {
        const host = new URL(location).hostname.toLowerCase();
        return host === EXTERNAL_HOST || host.endsWith(`.${EXTERNAL_HOST}`);
    } catch {
        return false;
    }
}

async function probe(context, candidate, payload) {
    const target = new URL(candidate.url);
    target.hash = "";
    target.searchParams.set(candidate.name, payload);

    const response = await context.request(target.toString(), {
        followRedirects: false,
        responseType: "text",
        maxBodyBytes: 64 * 1024,
    });

    if (!(response.status >= 300 && response.status < 400)) return null;

    const location = headerValue(response.headers, "location");
    if (!location || !isExternalLocation(location)) return null;

    return {
        status: response.status,
        location,
        probeUrl: target.toString(),
    };
}

export const OPEN_REDIRECT_CHECK = {
    id: "redirects.open",
    title: "Open redirect",
    description:
        "Ищет redirect-параметры в inventory и проверяет, уводит ли подставленный внешний URL в Location.",
    category: "checks",
    severity: "medium",
    passive: true,
    active: false,
    async run(context) {
        const candidates = collectCandidates(context.inventory);

        if (candidates.length === 0) {
            context.note("Redirect-параметры в inventory не найдены");
            return [];
        }

        const findings = [];
        let limitReached = false;

        for (const candidate of candidates) {
            if (limitReached) break;

            for (const payload of PAYLOADS) {
                let result;
                try {
                    result = await probe(context, candidate, payload);
                } catch (err) {
                    if (err?.code === "ERR_CHECK_REQUEST_LIMIT") {
                        limitReached = true;
                        break;
                    }
                    context.note(
                        `open redirect: ${candidate.name} — ${err?.message || err}`
                    );
                    break;
                }

                if (!result) continue;

                context.note(
                    `open redirect через ${candidate.name} (${result.status})`
                );
                findings.push({
                    id: stableId(
                        "checks.open-redirect",
                        `${candidate.url}|${candidate.name}`
                    ),
                    title: `Open redirect через параметр ${candidate.name}`,
                    severity: "medium",
                    confidence: "high",
                    evidence: `${result.probeUrl} → HTTP ${result.status} Location: ${result.location}`,
                    remediation:
                        "Не принимайте произвольные URL в redirect-параметрах. Разрешайте только относительные пути или allowlist доменов.",
                    tags: ["redirect", "headers"],
                });
                break;
            }
        }

        if (findings.length === 0) {
            context.note(`Проверено redirect-параметров: ${candidates.length}`);
        }
        return findings;
    },
};

export const REDIRECT_CHECKS = [OPEN_REDIRECT_CHECK];
