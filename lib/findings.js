import { normalizeFinding } from "./finding.js";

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
