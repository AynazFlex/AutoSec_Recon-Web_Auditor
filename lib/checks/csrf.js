/**
 * C2.2: пассивная эвристика CSRF-токенов в формах.
 *
 * Формы не отправляются. Проверка смотрит только inventory краулера:
 * state-changing метод без поля, похожего на CSRF-токен. Логин-формы
 * (с паролем) пропускаются, чтобы не шуметь на pre-auth страницах.
 */

import { stableId } from "./helpers.js";

const STATEFUL_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
const SENSITIVE_ACTION =
    /(?:delete|remove|update|edit|create|save|transfer|admin|setting|profile|password|email|account|checkout|order|payment|upload|invite|user|role|permission)/i;

export const CSRF_CHECK = {
    id: "csrf.tokens",
    title: "CSRF-токены форм",
    description:
        "Ищет POST/PUT/PATCH/DELETE-формы без поля CSRF-токена; формы не отправляются.",
    category: "checks",
    severity: "medium",
    passive: true,
    active: false,
    async run(context) {
        const forms = Array.isArray(context.inventory?.forms)
            ? context.inventory.forms
            : [];

        if (forms.length === 0) {
            context.note("Формы в inventory не найдены");
            return [];
        }

        const findings = [];
        const seen = new Set();
        let checked = 0;
        let skippedLogin = 0;

        for (const form of forms) {
            const method = String(form?.method || "GET").toUpperCase();
            if (!STATEFUL_METHODS.has(method)) continue;

            checked += 1;
            if (form.hasCsrfToken === true) continue;
            if (form.hasPassword === true) {
                skippedLogin += 1;
                continue;
            }

            const action = String(form.action || form.page || "");
            const fields = (Array.isArray(form.parameters)
                ? form.parameters
                : []
            )
                .map((parameter) => String(parameter?.name || ""))
                .filter(Boolean);

            if (fields.length === 0) continue;

            const key = `${method}|${action}|${fields.join(",")}`;
            if (seen.has(key)) continue;
            seen.add(key);

            const sensitive = SENSITIVE_ACTION.test(action);
            findings.push({
                id: stableId("checks.csrf", key),
                title: "Форма без CSRF-токена",
                severity: sensitive ? "medium" : "low",
                confidence: sensitive ? "medium" : "low",
                evidence: `${method} ${action}: поля ${fields.slice(0, 10).join(", ")}; CSRF-поле не найдено`,
                remediation:
                    "Добавьте одноразовый CSRF-токен, привязанный к сессии, и проверяйте его на сервере для state-changing запросов. Если токен передаётся заголовком из JS, подтвердите это вручную.",
                tags: ["csrf", "forms"],
            });
        }

        if (findings.length === 0) {
            context.note(
                `State-changing форм: ${checked}, логин-форм пропущено: ${skippedLogin}`
            );
        }
        return findings;
    },
};

export const CSRF_CHECKS = [CSRF_CHECK];
