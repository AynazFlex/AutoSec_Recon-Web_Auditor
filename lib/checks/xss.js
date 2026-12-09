/**
 * C2.3a: reflected XSS (safe mode).
 *
 * Активная проверка: подставляет уникальный HTML/JS payload в query-параметры
 * из inventory и делает только GET. Находка создаётся лишь тогда, когда
 * payload возвращается в HTML-теле ответа без экранирования.
 *
 * По умолчанию не запускается: требуется явный `--active`.
 */

import { randomBytes } from "node:crypto";
import { isHtmlResponse, stableId } from "./helpers.js";

const MAX_CANDIDATES = 10;
const MAX_BODY_BYTES = 512 * 1024;

function buildPayload(token) {
    // Выходит из кавычек/атрибута, закрывает возможный script и создаёт SVG
    // с обработчиком. Уникальный маркер помогает отличить отражение от
    // заранее существующей разметки.
    return `autosec_${token}'"></script><svg/onload=alert(1)>`;
}

function collectCandidates(inventory) {
    const candidates = [];
    const seen = new Set();
    const entries = [];

    if (Array.isArray(inventory?.parameters)) {
        entries.push(...inventory.parameters);
    }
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
            if (!name || name.length > 64) continue;

            let url;
            try {
                url = new URL(String(entry.url));
            } catch {
                continue;
            }
            if (url.protocol !== "http:" && url.protocol !== "https:") continue;

            const key = `${url.origin}${url.pathname}|${name}`;
            if (seen.has(key)) continue;
            seen.add(key);
            candidates.push({ url: url.toString(), name });
            if (candidates.length >= MAX_CANDIDATES) return candidates;
        }
    }

    return candidates;
}

function evidenceSnippet(body, index, payloadLength) {
    const start = Math.max(0, index - 80);
    const end = Math.min(body.length, index + payloadLength + 80);
    return body.slice(start, end).replace(/\s+/g, " ").trim();
}

export const XSS_CHECK = {
    id: "xss.reflected",
    title: "Reflected XSS",
    description:
        "Подставляет уникальный HTML/JS payload в query-параметры из inventory и подтверждает неэкранированное отражение в HTML. Только GET; требует --active.",
    category: "checks",
    severity: "high",
    passive: false,
    active: true,
    async run(context) {
        const candidates = collectCandidates(context.inventory);

        if (candidates.length === 0) {
            context.note("Query-параметры в inventory не найдены");
            return [];
        }

        const token = randomBytes(4).toString("hex");
        const payload = buildPayload(token);
        const findings = [];
        let tested = 0;
        let skipped = 0;

        for (const candidate of candidates) {
            const target = new URL(candidate.url);
            target.hash = "";
            target.searchParams.set(candidate.name, payload);

            let response;
            try {
                response = await context.request(target.toString(), {
                    responseType: "text",
                    maxBodyBytes: MAX_BODY_BYTES,
                });
            } catch (err) {
                if (err?.code === "ERR_CHECK_REQUEST_LIMIT") break;
                context.note(
                    `xss: ${candidate.name} — ${err?.message || err}`
                );
                continue;
            }

            tested += 1;

            if (!isHtmlResponse(response?.headers)) {
                skipped += 1;
                continue;
            }

            const body =
                typeof response.data === "string"
                    ? response.data
                    : String(response.data ?? "");
            const index = body.indexOf(payload);
            if (index === -1) continue;

            context.note(
                `reflected XSS через ${candidate.name} (HTTP ${response.status})`
            );
            findings.push({
                id: stableId(
                    "checks.xss",
                    `${candidate.url}|${candidate.name}`
                ),
                title: `Reflected XSS через параметр ${candidate.name}`,
                severity: "high",
                confidence: "high",
                evidence: `${target.toString()} → HTTP ${response.status}; отражено: ${evidenceSnippet(body, index, payload.length)}`,
                request: `GET ${target.toString()}`,
                response: `HTTP ${response.status}; matched: ${payload}`,
                remediation:
                    "Экранируйте вывод в контексте HTML/атрибутов/JS и не доверяйте query-параметрам. Используйте шаблонизаторы с автоэкранированием и CSP без unsafe-inline.",
                references: [
                    "https://owasp.org/www-community/attacks/xss/",
                    "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
                ],
                tags: ["xss", "injection", "reflected"],
            });
        }

        if (findings.length === 0) {
            context.note(
                `Проверено параметров: ${tested}, пропущено не-HTML: ${skipped}`
            );
        }
        return findings;
    },
};

export const XSS_CHECKS = [XSS_CHECK];
