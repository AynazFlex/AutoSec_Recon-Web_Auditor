/**
 * C2.2: пассивная проверка cookie-флагов.
 *
 * Запрашивает базовую страницу и разбирает Set-Cookie. Значения cookie
 * никогда не попадают в находки/evidence — только имена и список флагов.
 */

import {
    finalUrl,
    parseSetCookies,
    stableId,
} from "./helpers.js";

const SESSION_COOKIE = /(?:^|[._-])(?:sess|session|sid|auth|token|jwt|remember|login|csrf|xsrf)(?:$|[._-])/i;
const KNOWN_SESSION_COOKIES =
    /^(?:jsessionid|phpsessid|asp\.net_sessionid|connect\.sid|laravel_session|ci_session|django_session|sessionid)$/i;

function isSessionCookie(name) {
    return (
        SESSION_COOKIE.test(name) ||
        KNOWN_SESSION_COOKIES.test(name) ||
        /^(?:sid|sess|session|auth|token|jwt)$/i.test(name)
    );
}

function severityRank(values) {
    const order = ["info", "low", "medium", "high", "critical"];
    return values.reduce(
        (top, value) =>
            order.indexOf(value) > order.indexOf(top) ? value : top,
        "info"
    );
}

export const COOKIE_FLAGS_CHECK = {
    id: "cookies.flags",
    title: "Флаги cookie",
    description:
        "Проверяет Secure, HttpOnly и SameSite у Set-Cookie, а также префиксы __Host-/__Secure-.",
    category: "checks",
    severity: "medium",
    passive: true,
    active: false,
    async run(context) {
        const response = await context.request(context.baseUrl, {
            responseType: "text",
            maxBodyBytes: 64 * 1024,
        });

        const url = finalUrl(response, context.baseUrl);
        let isHttps = false;
        try {
            isHttps = new URL(url).protocol === "https:";
        } catch {
            isHttps = false;
        }

        const cookies = parseSetCookies(response?.headers || {});
        if (cookies.length === 0) {
            context.note("Set-Cookie отсутствует");
            return [];
        }

        const findings = [];

        for (const cookie of cookies) {
            const sessionCookie = isSessionCookie(cookie.name);
            const issues = [];
            const severities = [];

            if (!cookie.httpOnly) {
                issues.push("HttpOnly отсутствует");
                severities.push(sessionCookie ? "medium" : "low");
            }

            if (isHttps && !cookie.secure) {
                issues.push("Secure отсутствует");
                severities.push(sessionCookie ? "high" : "low");
            }

            if (!cookie.sameSite) {
                issues.push("SameSite отсутствует");
                severities.push("low");
            } else if (
                cookie.sameSite.toLowerCase() === "none" &&
                !cookie.secure
            ) {
                issues.push("SameSite=None без Secure");
                severities.push("medium");
            }

            const lowerName = cookie.name.toLowerCase();
            if (lowerName.startsWith("__host-")) {
                if (
                    !cookie.secure ||
                    cookie.path !== "/" ||
                    cookie.domain
                ) {
                    issues.push("нарушены требования префикса __Host-");
                    severities.push("medium");
                }
            } else if (lowerName.startsWith("__secure-") && !cookie.secure) {
                issues.push("нарушены требования префикса __Secure-");
                severities.push("medium");
            }

            if (issues.length === 0) continue;

            findings.push({
                id: stableId("checks.cookies", cookie.name),
                title: `Cookie ${cookie.name} без защитных флагов`,
                severity: severityRank(severities),
                confidence: "high",
                evidence: `${cookie.name}: ${issues.join("; ")}`,
                remediation:
                    "Для сессионных cookie используйте Secure, HttpOnly и SameSite=Lax/Strict; SameSite=None — только вместе с Secure.",
                tags: [
                    "cookies",
                    "headers",
                    ...(sessionCookie ? ["session"] : []),
                ],
            });
        }

        if (findings.length === 0) {
            context.note(`Cookie проверены: ${cookies.length}`);
        }
        return findings;
    },
};

export const COOKIE_CHECKS = [COOKIE_FLAGS_CHECK];
