/**
 * C2.2: пассивная проверка CORS.
 *
 * Один GET с произвольным Origin. Проверка не отправляет preflight и не
 * меняет состояние; важно только, как сервер отражает Origin и credentials.
 */

import { headerValue, isHtmlResponse } from "./helpers.js";

export const CORS_ORIGIN = "https://cors-check.invalid";

function finding(id, title, severity, evidence, remediation) {
    return {
        id,
        title,
        severity,
        confidence: "high",
        evidence,
        remediation,
        tags: ["cors", "headers"],
    };
}

export const CORS_CHECK = {
    id: "cors.policy",
    title: "CORS-политика",
    description:
        "Проверяет отражение произвольного Origin, wildcard и сочетание с Access-Control-Allow-Credentials.",
    category: "checks",
    severity: "high",
    passive: true,
    active: false,
    async run(context) {
        const response = await context.request(context.baseUrl, {
            responseType: "text",
            maxBodyBytes: 128 * 1024,
            headers: { Origin: CORS_ORIGIN },
        });

        const headers = response?.headers || {};
        const allowOrigin = headerValue(
            headers,
            "access-control-allow-origin"
        ).trim();
        const allowCredentials = /^true$/i.test(
            headerValue(headers, "access-control-allow-credentials").trim()
        );
        const html = isHtmlResponse(headers);
        const origin = allowOrigin.toLowerCase();
        const reflect = origin === CORS_ORIGIN;
        const evidence = `Origin: ${CORS_ORIGIN} → Access-Control-Allow-Origin: ${
            allowOrigin || "(нет)"
        }${allowCredentials ? "; Access-Control-Allow-Credentials: true" : ""}`;

        if (!allowOrigin) {
            context.note("CORS-заголовки отсутствуют");
            return [];
        }

        if (reflect && allowCredentials) {
            context.note("CORS отражает Origin с credentials");
            return [
                finding(
                    "checks.cors.reflected-credentials",
                    "CORS отражает произвольный Origin с credentials",
                    "high",
                    evidence,
                    "Не отражайте произвольный Origin. Используйте allowlist доверенных источников; credentials — только для них."
                ),
            ];
        }

        if (reflect) {
            if (html && !allowCredentials) {
                context.note(
                    "CORS отражает Origin, но без credentials на HTML-странице"
                );
                return [];
            }
            context.note("CORS отражает произвольный Origin");
            return [
                finding(
                    "checks.cors.reflected-origin",
                    "CORS отражает произвольный Origin",
                    "medium",
                    evidence,
                    "Замените отражение Origin на allowlist доверенных доменов."
                ),
            ];
        }

        if (origin === "null") {
            context.note("CORS разрешает Origin: null");
            return [
                finding(
                    "checks.cors.null-origin",
                    "CORS разрешает Origin: null",
                    "medium",
                    evidence,
                    "Не разрешайте Origin: null — его можно получить из sandbox-iframe и data:-URL."
                ),
            ];
        }

        if (origin === "*") {
            if (allowCredentials) {
                context.note("CORS: wildcard вместе с credentials");
                return [
                    finding(
                        "checks.cors.wildcard-credentials",
                        "CORS: wildcard вместе с credentials",
                        "medium",
                        evidence,
                        "Сочетание ACAO: * и allow-credentials некорректно; используйте явный allowlist."
                    ),
                ];
            }
            if (html) {
                context.note("CORS: wildcard на HTML-странице");
                return [];
            }
            context.note("CORS разрешает любой Origin");
            return [
                finding(
                    "checks.cors.wildcard",
                    "CORS разрешает запросы с любого Origin",
                    "low",
                    evidence,
                    "Ограничьте CORS конкретными доверенными источниками, если ответ содержит чувствительные данные."
                ),
            ];
        }

        context.note(`CORS разрешает конкретный Origin: ${allowOrigin}`);
        return [];
    },
};

export const CORS_CHECKS = [CORS_CHECK];
