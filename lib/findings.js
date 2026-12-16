import { normalizeFinding } from "./finding.js";
import { FINDING_ID_ALIASES } from "./diff.js";

const HEADER_SEVERITY = {
    "strict-transport-security": "medium",
    "content-security-policy": "medium",
    "x-frame-options": "medium",
    "x-content-type-options": "low",
    "referrer-policy": "low",
};

const HEADER_RECOMMENDATION = {
    "strict-transport-security":
        "Добавьте Strict-Transport-Security: max-age=31536000; includeSubDomains.",
    "content-security-policy":
        "Внедрите Content-Security-Policy с минимально необходимыми источниками.",
    "x-frame-options": "Добавьте X-Frame-Options: DENY или SAMEORIGIN.",
    "x-content-type-options": "Добавьте X-Content-Type-Options: nosniff.",
    "referrer-policy":
        "Добавьте Referrer-Policy: strict-origin-when-cross-origin.",
};

const CRITICAL_PATH_MARKERS = [
    ".env",
    ".git",
    ".svn",
    "wp-config",
    "config.php",
    "backup",
    ".sql",
    ".bak",
    "id_rsa",
    ".htpasswd",
];

const MEDIUM_PATH_MARKERS = [
    "admin",
    "phpmyadmin",
    "server-status",
    "actuator",
    "swagger",
    "graphql",
    "debug",
    "console",
    "upload",
];

/**
 * Группирует проверки заголовков по имени и создаёт находки для отсутствующих.
 */
export function buildHeaderFindings(securityHeaders = []) {
    const groups = new Map();
    const findings = [];

    for (const header of securityHeaders) {
        if (!groups.has(header.header)) {
            groups.set(header.header, { total: 0, missing: [] });
        }
        const group = groups.get(header.header);
        group.total += 1;
        if (!header.present) group.missing.push(header.host);
    }

    for (const [header, group] of groups) {
        if (group.missing.length === 0) continue;

        const preview = group.missing.slice(0, 5).join(", ");
        const suffix =
            group.missing.length > 5
                ? ` и ещё ${group.missing.length - 5}`
                : "";

        findings.push({
            id: `header.${header}`,
            title: `Отсутствует заголовок ${header}`,
            severity: HEADER_SEVERITY[header] || "low",
            category: "headers",
            evidence: `Нет на ${group.missing.length} из ${group.total} хостов: ${preview}${suffix}`,
            recommendation: HEADER_RECOMMENDATION[header] || "Добавьте заголовок.",
        });
    }

    return findings.map((finding) =>
        normalizeFinding({ source: "headers", ...finding })
    );
}

const HEADER_ALIAS_IDS = new Set(Object.values(FINDING_ID_ALIASES));

function uniqueStrings(...lists) {
    const seen = new Set();
    const result = [];
    for (const list of lists) {
        for (const value of Array.isArray(list) ? list : []) {
            if (typeof value !== "string" || !value.trim()) continue;
            if (seen.has(value)) continue;
            seen.add(value);
            result.push(value);
        }
    }
    return result;
}

/**
 * T2: объединяет дублирующиеся находки этапа headers (`header.*`) с
 * каноническими находками пассивных проверок (`checks.*`).
 *
 * Для каждой пары старая `header.*` находка удаляется из `summary.findings`,
 * а её evidence (включая список хостов) добавляется в соответствующую
 * `checks.*` находку — и в summary, и в результате проверок (`checks.json`).
 * Если канонической находки нет (проверка не запускалась или не дала
 * находку), старая `header.*` остаётся без изменений.
 */
export function mergeHeaderCheckFindings(summary, checksResult) {
    const results = Array.isArray(checksResult?.results)
        ? checksResult.results
        : [];
    const targets = new Map();

    for (const checkResult of results) {
        if (!Array.isArray(checkResult?.findings)) continue;
        for (const finding of checkResult.findings) {
            if (!HEADER_ALIAS_IDS.has(finding?.id)) continue;
            if (!targets.has(finding.id)) {
                targets.set(finding.id, { finding, checkResult });
            }
        }
    }

    const merged = [];
    if (
        targets.size === 0 ||
        !summary ||
        !Array.isArray(summary.findings)
    ) {
        return merged;
    }

    const oldByCanonical = new Map();
    for (const finding of summary.findings) {
        const canonicalId = FINDING_ID_ALIASES[finding?.id];
        if (!canonicalId || !targets.has(canonicalId)) continue;
        if (!oldByCanonical.has(canonicalId)) {
            oldByCanonical.set(canonicalId, []);
        }
        oldByCanonical.get(canonicalId).push(finding);
    }
    if (oldByCanonical.size === 0) return merged;

    const mergedByCanonical = new Map();
    for (const [canonicalId, oldFindings] of oldByCanonical) {
        const target = targets.get(canonicalId);
        let canonical = normalizeFinding(target.finding);

        for (const old of oldFindings) {
            const oldEvidence =
                typeof old.evidence === "string" ? old.evidence.trim() : "";
            const newEvidence =
                typeof canonical.evidence === "string"
                    ? canonical.evidence.trim()
                    : "";
            const evidence =
                oldEvidence && !newEvidence.includes(oldEvidence)
                    ? newEvidence
                        ? `${newEvidence}; ${oldEvidence}`
                        : oldEvidence
                    : newEvidence;

            canonical = normalizeFinding({
                ...canonical,
                evidence,
                tags: uniqueStrings(canonical.tags, old.tags),
                references: uniqueStrings(
                    canonical.references,
                    old.references
                ),
            });
        }

        target.finding = canonical;
        const index = target.checkResult.findings.findIndex(
            (entry) => entry?.id === canonicalId
        );
        if (index >= 0) {
            target.checkResult.findings[index] = canonical;
        }
        mergedByCanonical.set(canonicalId, canonical);
        merged.push(canonical);
    }

    const seenCanonical = new Set();
    const next = [];
    for (const finding of summary.findings) {
        const oldCanonicalId = FINDING_ID_ALIASES[finding?.id];
        if (oldCanonicalId && mergedByCanonical.has(oldCanonicalId)) {
            continue;
        }
        if (mergedByCanonical.has(finding?.id)) {
            if (!seenCanonical.has(finding.id)) {
                seenCanonical.add(finding.id);
                next.push(mergedByCanonical.get(finding.id));
            }
            continue;
        }
        next.push(finding);
    }
    for (const [canonicalId, canonical] of mergedByCanonical) {
        if (!seenCanonical.has(canonicalId)) next.push(canonical);
    }
    summary.findings = next;

    return merged;
}

/**
 * Преобразует результаты ffuf в находки по чувствительности пути и коду ответа.
 */
export function buildFuzzFindings(fuzzResults = []) {
    const findings = [];

    for (const result of fuzzResults) {
        let pathname = "";
        try {
            pathname = new URL(result.url).pathname.toLowerCase();
        } catch {
            continue;
        }

        const critical = CRITICAL_PATH_MARKERS.some((marker) =>
            pathname.includes(marker)
        );
        const medium = MEDIUM_PATH_MARKERS.some((marker) =>
            pathname.includes(marker)
        );

        if (result.status === 200 && critical) {
            findings.push({
                id: `fuzz.${result.url}`,
                title: `Доступен чувствительный файл: ${pathname}`,
                severity: "critical",
                category: "fuzz",
                evidence: `${result.url} → HTTP ${result.status}`,
                recommendation:
                    "Закройте файл на уровне веб-сервера, удалите секреты и смените скомпрометированные ключи.",
            });
        } else if (result.status === 200 && medium) {
            findings.push({
                id: `fuzz.${result.url}`,
                title: `Обнаружен служебный интерфейс: ${pathname}`,
                severity: "medium",
                category: "fuzz",
                evidence: `${result.url} → HTTP ${result.status}`,
                recommendation:
                    "Ограничьте доступ по IP/VPN и включите аутентификацию.",
            });
        } else if (
            (result.status === 401 || result.status === 403) &&
            medium
        ) {
            findings.push({
                id: `fuzz.${result.url}`,
                title: `Защищённый служебный интерфейс: ${pathname}`,
                severity: "info",
                category: "fuzz",
                evidence: `${result.url} → HTTP ${result.status}`,
                recommendation:
                    "Убедитесь, что доступ ограничен и используются надёжные пароли/MFA.",
            });
        }
    }

    return findings.map((finding) =>
        normalizeFinding({ source: "ffuf", ...finding })
    );
}
