/**
 * Чистые функции DNS-аудита почтовой безопасности (SPF/DMARC).
 *
 * Никаких сетевых вызовов: функции получают уже разрешённые TXT-записи
 * (как от `dns.resolveTxt`) и возвращают нормализованный статус, детали и
 * находки. Сетевые запросы остаются в `scanner.js` (`auditMailDns`).
 */

const SPF_LOOKUP_MECHANISMS = new Set([
    "include",
    "a",
    "mx",
    "ptr",
    "exists",
]);

/**
 * Приводит результат `dns.resolveTxt` (массив массивов строк) или плоский
 * массив строк к плоскому массиву непустых строк.
 */
export function flattenTxtRecords(value) {
    const out = [];

    const visit = (item) => {
        if (typeof item === "string") {
            const trimmed = item.trim();
            if (trimmed !== "") out.push(trimmed);
            return;
        }
        if (Array.isArray(item)) {
            for (const child of item) visit(child);
        }
    };

    if (Array.isArray(value)) visit(value);
    return out;
}

function countSpfLookups(record) {
    if (typeof record !== "string") return 0;
    const tokens = record.trim().split(/\s+/).slice(1);
    let lookups = 0;

    for (const token of tokens) {
        if (!token) continue;
        const term = token.replace(/^[+\-~?]/, "");
        const lower = term.toLowerCase();

        if (lower.startsWith("redirect=")) {
            lookups += 1;
            continue;
        }
        if (lower.startsWith("exp=")) continue;

        const mechanism = lower.split(/[:/=]/, 1)[0];
        if (SPF_LOOKUP_MECHANISMS.has(mechanism)) lookups += 1;
    }

    return lookups;
}

/**
 * Оценивает SPF-записи домена.
 * Возвращает `{ status, detail, lookups, findings }`, где status —
 * `missing | critical | warning | ok`.
 */
export function evaluateSpf(rawRecords, domain = "") {
    const records = flattenTxtRecords(rawRecords);
    const spfRecords = records.filter((record) => /^v=spf1\b/i.test(record));
    const findings = [];

    if (spfRecords.length === 0) {
        findings.push({
            id: "dns.spf.missing",
            title: "SPF-запись отсутствует",
            severity: "high",
            category: "dns",
            evidence: domain,
            recommendation:
                "Добавьте TXT-запись v=spf1 с перечнем легитимных отправителей и механизмом -all.",
        });
        return {
            status: "missing",
            detail: "Запись отсутствует",
            lookups: 0,
            findings,
        };
    }

    if (spfRecords.length > 1) {
        findings.push({
            id: "dns.spf.multiple",
            title: "Несколько SPF-записей",
            severity: "high",
            category: "dns",
            evidence: spfRecords.join(" | "),
            recommendation:
                "Оставьте одну SPF-запись и объедините механизмы include/ip4/ip6.",
        });
    }

    const spfRecord = spfRecords[0];
    const qualifier = spfRecord.match(/([+\-~?])all\b/i)?.[1] ?? null;
    let status = "ok";

    if (qualifier === "+") {
        status = "critical";
        findings.push({
            id: "dns.spf.plus-all",
            title: "SPF разрешает отправку от любого сервера (+all)",
            severity: "critical",
            category: "dns",
            evidence: spfRecord,
            recommendation:
                "Замените +all на -all и перечислите только доверенные отправители.",
        });
    } else if (qualifier === "~" || qualifier === "?") {
        status = "warning";
        findings.push({
            id: "dns.spf.softfail",
            title: "SPF использует мягкую политику (~all/?all)",
            severity: "medium",
            category: "dns",
            evidence: spfRecord,
            recommendation:
                "После проверки легитимных отправителей перейдите на -all.",
        });
    } else if (qualifier === null) {
        status = "warning";
        findings.push({
            id: "dns.spf.no-all",
            title: "В SPF отсутствует механизм all",
            severity: "medium",
            category: "dns",
            evidence: spfRecord,
            recommendation: "Добавьте завершающий механизм -all.",
        });
    }

    const lookups = countSpfLookups(spfRecord);
    if (lookups > 10) {
        findings.push({
            id: "dns.spf.lookup-limit",
            title: "SPF превышает лимит 10 DNS-lookup",
            severity: "medium",
            category: "dns",
            evidence: `DNS-lookup: ${lookups} > 10; ${spfRecord}`,
            recommendation:
                "Сократите число механизмов include/a/mx/ptr/exists/redirect до 10 или меньше (например, объедините include или используйте SPF flattening у провайдера).",
        });
    }

    return {
        status,
        detail: spfRecord,
        lookups,
        findings,
    };
}

function parseDmarcTags(record) {
    const tags = {};
    for (const part of String(record).split(";")) {
        const index = part.indexOf("=");
        if (index < 0) continue;
        const key = part.slice(0, index).trim().toLowerCase();
        const value = part.slice(index + 1).trim();
        if (key && !(key in tags)) tags[key] = value;
    }
    return tags;
}

/**
 * Оценивает DMARC-записи домена.
 * Возвращает `{ status, detail, policy, pct, rua, findings }`.
 */
export function evaluateDmarc(rawRecords, domain = "") {
    const records = flattenTxtRecords(rawRecords);
    const dmarcRecord = records.find((record) => /^v=DMARC1\b/i.test(record));
    const dmarcDomain =
        typeof domain === "string" && domain
            ? domain.toLowerCase().startsWith("_dmarc.")
                ? domain
                : `_dmarc.${domain}`
            : "_dmarc";

    if (!dmarcRecord) {
        return {
            status: "missing",
            detail: "Запись отсутствует",
            policy: null,
            pct: null,
            rua: null,
            findings: [
                {
                    id: "dns.dmarc.missing",
                    title: "DMARC-запись отсутствует",
                    severity: "high",
                    category: "dns",
                    evidence: dmarcDomain,
                    recommendation:
                        "Добавьте TXT-запись _dmarc с политикой p=quarantine или p=reject и адресом rua.",
                },
            ],
        };
    }

    const tags = parseDmarcTags(dmarcRecord);
    const rawPolicy = String(tags.p ?? "").trim().toLowerCase();
    const policy = ["none", "quarantine", "reject"].includes(rawPolicy)
        ? rawPolicy
        : null;

    let pct = null;
    if (typeof tags.pct === "string" && /^\d+$/.test(tags.pct.trim())) {
        const value = Number(tags.pct.trim());
        if (Number.isInteger(value) && value >= 0 && value <= 100) {
            pct = value;
        }
    }

    const rua =
        typeof tags.rua === "string" && tags.rua.trim() !== ""
            ? tags.rua.trim()
            : null;

    const findings = [];
    const isWeak = !policy || policy === "none";

    if (isWeak) {
        findings.push({
            id: "dns.dmarc.none",
            title: "DMARC не блокирует поддельные письма (p=none)",
            severity: "medium",
            category: "dns",
            evidence: dmarcRecord,
            recommendation:
                "Переведите политику на p=quarantine, затем p=reject после анализа отчётов.",
        });
    }

    if (pct !== null && pct < 100) {
        findings.push({
            id: "dns.dmarc.pct",
            title: `DMARC применяется только к ${pct}% писем (pct=${pct})`,
            severity: "low",
            category: "dns",
            evidence: `${dmarcRecord} (pct=${pct})`,
            recommendation:
                "После анализа отчётов увеличьте pct до 100, чтобы политика применялась ко всему трафику.",
        });
    }

    if (!rua) {
        findings.push({
            id: "dns.dmarc.no-rua",
            title: "DMARC без адреса для агрегированных отчётов (rua)",
            severity: "info",
            category: "dns",
            evidence: dmarcRecord,
            recommendation:
                "Добавьте тег rua=mailto:... для получения отчётов о доставке и подделках.",
        });
    }

    return {
        status: isWeak ? "warning" : "ok",
        detail: dmarcRecord,
        policy,
        pct,
        rua,
        findings,
    };
}
