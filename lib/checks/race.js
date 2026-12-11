/**
 * C2.6: race conditions и бизнес-логика (safe mode).
 *
 * `race.surface` — пассивная эвристика: находит state-changing endpoint'ы
 * с признаками одноразовых/балансовых операций (купон, перевод, оплата,
 * голос, приглашение, лимит и т.п.) и помечает их для **ручной** проверки
 * гонок. Активные параллельные запросы намеренно не отправляются: они
 * меняют состояние цели и могут привести к двойному списанию/выдаче.
 *
 * Находка содержит явное предупреждение, что гонки автоматически не
 * тестировались.
 */

import { stableId } from "./helpers.js";

const STATE_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
const MAX_FINDINGS = 3;

const RACE_PATH =
    /(?:^|[/._-])(?:coupon|promo|voucher|gift|redeem|transfer|withdraw|payment|checkout|purchase|order|vote|like|follow|invite|referral|claim|reward|points|balance|credit|quota|limit|apply|discount|refund|reserve|booking)(?:$|[/._-])/i;

function isPlainObject(value) {
    return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function clampInt(value, fallback, min, max) {
    const number = Number(value);
    if (!Number.isFinite(number)) return fallback;
    return Math.min(max, Math.max(min, Math.trunc(number)));
}

function parseUrl(raw, baseUrl) {
    try {
        const url = new URL(String(raw), baseUrl);
        if (url.protocol !== "http:" && url.protocol !== "https:") return null;
        url.hash = "";
        return url;
    } catch {
        return null;
    }
}

function pathOf(raw, baseUrl) {
    try {
        return new URL(String(raw), baseUrl).pathname || "/";
    } catch {
        return String(raw ?? "").split("?")[0] || "/";
    }
}

function formFields(form) {
    return (Array.isArray(form?.parameters) ? form.parameters : [])
        .map((parameter) =>
            typeof parameter === "string"
                ? parameter
                : String(parameter?.name || "")
        )
        .map((name) => name.trim())
        .filter(Boolean);
}

function methodList(entry) {
    return (Array.isArray(entry?.methods) ? entry.methods : [])
        .map((method) => String(method || "").toUpperCase())
        .filter(Boolean);
}

function collectCandidates(inventory, baseUrl, max) {
    const candidates = [];
    const seen = new Set();

    const add = (method, rawUrl, fields, source) => {
        const url = parseUrl(rawUrl, baseUrl);
        if (!url) return;
        const path = url.pathname || "/";
        if (!RACE_PATH.test(path)) return;

        const key = `${method}|${path}`;
        if (seen.has(key)) return;
        seen.add(key);

        candidates.push({
            method,
            path,
            fields: fields.slice(0, 10),
            source,
        });
    };

    const forms = Array.isArray(inventory?.forms)
        ? inventory.forms
        : [];
    for (const form of forms) {
        if (!isPlainObject(form)) continue;
        const method = String(form.method || "GET").toUpperCase();
        if (!STATE_METHODS.has(method)) continue;
        const action = form.action || form.page || baseUrl;
        add(method, action, formFields(form), "form");
        if (candidates.length >= max) return candidates;
    }

    const urls = Array.isArray(inventory?.urls) ? inventory.urls : [];
    for (const entry of urls) {
        if (!isPlainObject(entry) || !entry.url) continue;
        const methods = methodList(entry);
        for (const method of methods) {
            if (!STATE_METHODS.has(method)) continue;
            add(
                method,
                entry.url,
                Array.isArray(entry.parameters) ? entry.parameters : [],
                entry.source || "inventory"
            );
            if (candidates.length >= max) return candidates;
        }
    }

    return candidates;
}

function raceFinding(candidate) {
    const fields =
        candidate.fields.length > 0
            ? candidate.fields.join(", ")
            : "не определены";

    return {
        id: stableId(
            "checks.race.surface",
            `${candidate.method}|${candidate.path}`
        ),
        title: `Потенциально гоночный endpoint: ${candidate.path}`,
        severity: "info",
        confidence: "low",
        evidence:
            `${candidate.method} ${candidate.path} (source: ${candidate.source}); ` +
            `поля: ${fields}; активные параллельные запросы не отправлялись`,
        request: `${candidate.method} ${candidate.path}`,
        response:
            "только анализ inventory; гонки не тестировались автоматически",
        remediation:
            "⚠ Активная проверка гонок намеренно не выполнялась: параллельные state-changing запросы меняют состояние цели. Проверьте вручную на тестовом стенде: одновременные запросы на погашение купона/бонуса, перевод баланса, голосование, приглашение или резервирование; идемпотентность, транзакции/блокировки, unique-constraints, лимиты и rate limit. Не запускайте такие тесты на production без письменного разрешения.",
        references: [
            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/08-Testing_for_race_conditions",
            "https://cwe.mitre.org/data/definitions/362.html",
            "https://cwe.mitre.org/data/definitions/841.html",
        ],
        tags: ["race", "business-logic", "manual"],
    };
}

export function createRaceSurfaceCheck(options = {}) {
    const maxFindings = clampInt(
        options.maxFindings,
        MAX_FINDINGS,
        1,
        20
    );

    return {
        id: "race.surface",
        title: "Поверхность race conditions",
        description:
            "Пассивно ищет state-changing endpoint'ы одноразовых/балансовых операций (купон, перевод, оплата, голос, приглашение) и добавляет предупреждение для ручной проверки гонок.",
        category: "checks",
        severity: "info",
        passive: true,
        active: false,
        async run(context) {
            const candidates = collectCandidates(
                context.inventory,
                context.baseUrl,
                maxFindings
            );

            if (candidates.length === 0) {
                context.note(
                    "race.surface: state-changing endpoint'ов с признаками гонок не найдено"
                );
                return [];
            }

            const findings = [];
            for (const candidate of candidates) {
                context.note(
                    `race.surface: ${candidate.method} ${candidate.path} — ручная проверка`
                );
                findings.push(raceFinding(candidate));
            }

            context.note(
                "race.surface: активные параллельные запросы не отправлялись (manual-only)"
            );
            return findings;
        },
    };
}

export const RACE_SURFACE_CHECK = createRaceSurfaceCheck();
