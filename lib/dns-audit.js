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
 * Приводит результат `dns.resolveTxt` к списку TXT-записей: каждый вложенный
 * массив — одна запись, её строковые чанки склеиваются без разделителя.
 * Плоский массив строк тоже принимается (каждый элемент — отдельная запись).
 * Пустые и нестроковые значения отбрасываются, результат обрезается по краям.
 */
export function flattenTxtRecords(value) {
    if (!Array.isArray(value)) return [];
    const out = [];

    for (const item of value) {
        let text = null;
        if (typeof item === "string") {
            text = item;
        } else if (Array.isArray(item)) {
            text = "";
            for (const chunk of item) {
                if (typeof chunk === "string") text += chunk;
            }
        }
        if (text === null) continue;
        const trimmed = text.trim();
        if (trimmed !== "") out.push(trimmed);
    }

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

function truncateText(value, maxLength = 120) {
    const text = String(value);
    return text.length > maxLength
        ? `${text.slice(0, maxLength - 1)}…`
        : text;
}

function joinDnsPrefix(prefix, domain) {
    if (typeof domain !== "string" || domain.trim() === "") return prefix;
    const clean = domain.trim();
    return clean.toLowerCase().startsWith(prefix.toLowerCase())
        ? clean
        : `${prefix}${clean}`;
}

function describeCaaEntry(entry) {
    if (typeof entry === "string") {
        const text = entry.trim().replace(/\s+/g, " ");
        return text === "" ? null : truncateText(text);
    }
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
        return null;
    }

    const parts = [];
    for (const tag of ["issue", "issuewild", "iodef"]) {
        const value = entry[tag];
        if (typeof value === "string" && value.trim() !== "") {
            parts.push(`${tag}=${truncateText(value.trim(), 100)}`);
        }
    }
    if (parts.length === 0) return null;

    const critical = Number(entry.critical);
    if (Number.isFinite(critical) && critical > 0) {
        parts.push(`critical=${critical}`);
    }
    return parts.join("; ");
}

/**
 * Оценивает CAA-записи домена (объекты `dns.resolveCaa` или строки).
 */
export function evaluateCaa(records, domain = "") {
    const entries = Array.isArray(records) ? records : [];
    const described = entries
        .map((entry) => describeCaaEntry(entry))
        .filter(Boolean);

    if (described.length === 0) {
        return {
            status: "missing",
            detail: "Запись отсутствует",
            findings: [
                {
                    id: "dns.caa.missing",
                    title: "CAA-запись отсутствует",
                    severity: "low",
                    category: "dns",
                    evidence: domain,
                    recommendation:
                        "Опубликуйте CAA-запись (issue/issuewild), чтобы ограничить список удостоверяющих центров, которым разрешён выпуск сертификатов для домена.",
                },
            ],
        };
    }

    return {
        status: "ok",
        detail: truncateText(described.join(" | "), 400),
        findings: [],
    };
}

/**
 * Проверяет наличие DNS-записи MTA-STS (`_mta-sts.<domain>`).
 * Сама HTTPS-политика не запрашивается и не проверяется.
 */
export function evaluateMtaSts(rawTxt, domain = "") {
    const records = flattenTxtRecords(rawTxt);
    const record = records.find((entry) => /^v\s*=\s*STSv1\b/i.test(entry));

    if (!record) {
        return {
            status: "missing",
            detail: "Запись отсутствует",
            findings: [
                {
                    id: "dns.mta-sts.missing",
                    title: "MTA-STS DNS-запись отсутствует",
                    severity: "low",
                    category: "dns",
                    evidence: joinDnsPrefix("_mta-sts.", domain),
                    recommendation:
                        "Опубликуйте TXT-запись _mta-sts.<domain> с v=STSv1 и проверьте HTTPS-политику вручную по адресу https://mta-sts.<domain>/.well-known/mta-sts.txt.",
                },
            ],
        };
    }

    return {
        status: "ok",
        detail: `DNS-запись есть, HTTPS-политика не проверялась (${truncateText(record, 300)})`,
        findings: [],
    };
}

/**
 * Проверяет наличие DNS-записи TLS-RPT (`_smtp._tls.<domain>`).
 */
export function evaluateTlsRpt(rawTxt, domain = "") {
    const records = flattenTxtRecords(rawTxt);
    const record = records.find((entry) => /^v\s*=\s*TLSRPTv1\b/i.test(entry));

    if (!record) {
        return {
            status: "missing",
            detail: "Запись отсутствует",
            findings: [
                {
                    id: "dns.tls-rpt.missing",
                    title: "TLS-RPT DNS-запись отсутствует",
                    severity: "info",
                    category: "dns",
                    evidence: joinDnsPrefix("_smtp._tls.", domain),
                    recommendation:
                        "Добавьте TXT-запись _smtp._tls.<domain> с v=TLSRPTv1; rua=mailto:... для получения отчётов о TLS-доставке.",
                },
            ],
        };
    }

    return {
        status: "ok",
        detail: truncateText(record, 300),
        findings: [],
    };
}

/**
 * Безопасно запрашивает CAA через переданный DNS-резолвер: отсутствие
 * метода, ошибка или неожиданный ответ возвращают пустой массив.
 */
export async function resolveCaaSafe(resolver, domain) {
    if (!resolver || typeof resolver.resolveCaa !== "function") return [];
    try {
        const records = await resolver.resolveCaa(domain);
        return Array.isArray(records) ? records : [];
    } catch {
        return [];
    }
}
