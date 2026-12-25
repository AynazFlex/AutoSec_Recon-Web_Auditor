/**
 * Subdomain takeover: цепочки CNAME, fingerprint'ы облачных провайдеров и
 * консервативная оценка «висячей» цели.
 *
 * Список fingerprint'ов требует сопровождения: провайдеры меняют домены и
 * добавляют новые сервисы. Паттерны намеренно узкие, чтобы не давать
 * ложных срабатываний на обычные CNAME.
 */

export const CLOUD_FINGERPRINTS = [
    { name: "GitHub Pages", pattern: /\.github\.io$/i },
    { name: "Heroku", pattern: /\.herokuapp\.com$/i },
    {
        name: "Amazon S3 Website",
        pattern: /\.s3[.-]website[.-][a-z0-9-]+\.amazonaws\.com$/i,
    },
    {
        name: "Amazon S3",
        pattern: /\.s3[.-][a-z0-9-]*\.amazonaws\.com$/i,
    },
    { name: "Amazon S3 (legacy)", pattern: /\.s3\.amazonaws\.com$/i },
    { name: "Azure", pattern: /\.azurewebsites\.net$/i },
    { name: "Zendesk", pattern: /\.zendesk\.com$/i },
    { name: "Shopify", pattern: /\.myshopify\.com$/i },
    { name: "Bitbucket", pattern: /\.bitbucket\.io$/i },
    { name: "Netlify", pattern: /\.netlify\.app$/i },
    { name: "Vercel", pattern: /\.vercel\.app$/i },
    { name: "Surge", pattern: /\.surge\.sh$/i },
    { name: "Unbounce", pattern: /\.unbouncepages\.com$/i },
    { name: "Fastly", pattern: /\.(?:fastly\.net|fastly-edge\.com)$/i },
    { name: "Pantheon", pattern: /\.pantheonsite\.io$/i },
    { name: "Ghost", pattern: /\.ghost\.io$/i },
    { name: "Readme.io", pattern: /\.readme\.io$/i },
    { name: "Statuspage", pattern: /\.statuspage\.io$/i },
];

const PERMANENT_DNS_ERRORS = new Set(["ENOTFOUND", "ENODATA", "NXDOMAIN"]);

function normalizeHost(value) {
    if (typeof value !== "string") return "";
    return value.trim().toLowerCase().replace(/\.$/, "");
}

function normalizeHostList(value) {
    const list = Array.isArray(value) ? value : [value];
    return [...new Set(list.map(normalizeHost).filter(Boolean))];
}

function matchProvider(host) {
    if (!host) return null;
    return (
        CLOUD_FINGERPRINTS.find((fingerprint) =>
            fingerprint.pattern.test(host)
        ) ?? null
    );
}

async function fetchCnames(resolveCname, host) {
    if (typeof resolveCname !== "function") return { ok: false, hosts: [] };
    try {
        const value = await resolveCname(host);
        return { ok: true, hosts: normalizeHostList(value) };
    } catch {
        return { ok: false, hosts: [] };
    }
}

async function traceChain(subdomain, firstTarget, resolveCname, maxDepth) {
    const chain = [normalizeHost(subdomain), normalizeHost(firstTarget)];
    const seen = new Set(chain);
    let current = chain[1];
    let cycle = false;
    let links = 1;

    while (links < maxDepth) {
        const next = await fetchCnames(resolveCname, current);
        if (!next.ok || next.hosts.length === 0) break;

        const target = next.hosts[0];
        if (seen.has(target)) {
            chain.push(target);
            cycle = true;
            break;
        }
        chain.push(target);
        seen.add(target);
        current = target;
        links += 1;
    }

    return { chain, cycle };
}

async function probeAddresses(resolver, host) {
    if (typeof resolver !== "function") return { state: "transient" };
    try {
        const value = await resolver(host);
        const addresses = normalizeHostList(value);
        return addresses.length > 0
            ? { state: "resolved" }
            : { state: "permanent", code: "ENODATA" };
    } catch (err) {
        const code = String(err?.code || err?.errno || "").toUpperCase();
        return PERMANENT_DNS_ERRORS.has(code)
            ? { state: "permanent", code }
            : { state: "transient", code };
    }
}

async function assessTarget({ resolve4, resolve6 }, host) {
    const [ipv4, ipv6] = await Promise.all([
        probeAddresses(resolve4, host),
        probeAddresses(resolve6, host),
    ]);

    if (ipv4.state === "resolved" || ipv6.state === "resolved") {
        return { takeoverRisk: false, reason: "resolved" };
    }
    if (ipv4.state === "permanent" && ipv6.state === "permanent") {
        return { takeoverRisk: true, reason: "unresolved" };
    }
    return { takeoverRisk: false, reason: "unresolved-transient" };
}

/**
 * Разрешает CNAME-цепочку поддомена до 5 шагов и оценивает риск takeover.
 * Возвращает массив записей `{ subdomain, cname, provider, takeoverRisk,
 * chain, reason }` только для цепочек, где найден fingerprint провайдера.
 */
export async function resolveTakeover(
    subdomain,
    {
        resolveCname,
        resolve4,
        resolve6,
        maxDepth = 5,
    } = {}
) {
    if (!subdomain || typeof subdomain !== "string") return [];
    const limit =
        Number.isInteger(maxDepth) && maxDepth > 0 ? maxDepth : 5;
    const lookupSubdomain = normalizeHost(subdomain);
    if (!lookupSubdomain) return [];

    const initial = await fetchCnames(resolveCname, lookupSubdomain);
    if (!initial.ok || initial.hosts.length === 0) return [];

    const entries = [];
    for (const firstTarget of initial.hosts) {
        const { chain, cycle } = await traceChain(
            lookupSubdomain,
            firstTarget,
            resolveCname,
            limit
        );

        let matchedHost = null;
        let matched = null;
        for (let index = chain.length - 1; index >= 1; index -= 1) {
            const provider = matchProvider(chain[index]);
            if (provider) {
                matchedHost = chain[index];
                matched = provider;
                break;
            }
        }
        if (!matched) continue;

        if (cycle) {
            entries.push({
                subdomain,
                cname: matchedHost,
                provider: matched.name,
                takeoverRisk: false,
                chain,
                reason: "cycle",
            });
            continue;
        }

        const assessment = await assessTarget(
            { resolve4, resolve6 },
            matchedHost
        );
        entries.push({
            subdomain,
            cname: matchedHost,
            provider: matched.name,
            takeoverRisk: assessment.takeoverRisk,
            chain,
            reason: assessment.reason,
        });
    }

    return entries;
}

/**
 * Строит finding для подтверждённого takeover; для безопасных записей
 * возвращает null.
 */
export function buildTakeoverFinding(entry) {
    if (!entry || entry.takeoverRisk !== true) return null;

    const subdomain = entry.subdomain;
    const chain =
        Array.isArray(entry.chain) && entry.chain.length > 0
            ? entry.chain.filter(Boolean).join(" → ")
            : `${subdomain} → ${entry.cname}`;

    return {
        id: `takeover.${subdomain}`,
        title: `Возможен subdomain takeover: ${subdomain}`,
        severity: "critical",
        category: "takeover",
        evidence: `CNAME ${chain} (${entry.provider}); цель не резолвится`,
        recommendation:
            "Удалите CNAME или займите имя у провайдера. Проверьте домен в панели облака.",
    };
}
