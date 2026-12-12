/**
 * Единая модель находки (Finding v2).
 *
 * Все генераторы находок проходят через `normalizeFinding`, поэтому отчёт,
 * diff и будущий экспорт работают с одним набором полей. Обратная
 * совместимость: старое поле `recommendation` преобразуется в `remediation`.
 *
 * Разница между функциями:
 * - `normalizeFinding` терпимо чинит вход до безопасных значений по умолчанию;
 * - `validateFinding` строго проверяет уже заданные поля (канонические
 *   severity/confidence/category) и возвращает список ошибок.
 */

import {
    normalizePoc,
    normalizeScreenshots,
    redactText,
} from "./evidence.js";

export const SEVERITIES = ["critical", "high", "medium", "low", "info"];
export const CONFIDENCE_LEVELS = ["high", "medium", "low"];

const SEVERITY_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const CATEGORY_PATTERN = /^[a-z0-9][a-z0-9._-]*$/i;

/**
 * Порядок критичности: меньше число — серьёзнее находка.
 * Неизвестная критичность считается info.
 */
export function severityRank(severity) {
    return SEVERITY_RANK[severity] ?? SEVERITY_RANK.info;
}

function isPlainObject(value) {
    return typeof value === "object" && value !== null && !Array.isArray(value);
}

function optionalString(value) {
    return typeof value === "string" && value.trim() !== "" ? value : null;
}

function redactedOptionalString(value) {
    const text = optionalString(value);
    return text === null ? null : redactText(text);
}

function stringArray(value) {
    if (!Array.isArray(value)) return [];
    return value
        .filter((item) => typeof item === "string" && item.trim() !== "")
        .map((item) => item.trim());
}

function normalizeCvss(value) {
    if (value === null || value === undefined) return null;

    let score;
    if (typeof value === "number") {
        score = value;
    } else if (typeof value === "string" && value.trim() !== "") {
        score = Number(value);
    } else {
        return null;
    }

    if (!Number.isFinite(score) || score < 0 || score > 10) return null;
    return score;
}

function normalizeIsoDate(value) {
    if (value === null || value === undefined || value === "") return null;
    const date = value instanceof Date ? value : new Date(value);
    if (Number.isNaN(date.getTime())) return null;
    return date.toISOString();
}

function normalizeCategory(value) {
    const category = typeof value === "string" ? value.trim().toLowerCase() : "";
    return CATEGORY_PATTERN.test(category) ? category : "other";
}

function normalizeSeverity(value) {
    const severity = typeof value === "string" ? value.trim().toLowerCase() : "";
    return SEVERITIES.includes(severity) ? severity : "info";
}

function normalizeConfidence(value) {
    const confidence =
        typeof value === "string" ? value.trim().toLowerCase() : "";
    return CONFIDENCE_LEVELS.includes(confidence) ? confidence : "medium";
}

function pickRemediation(finding) {
    const candidate =
        typeof finding.remediation === "string" && finding.remediation.trim()
            ? finding.remediation
            : finding.recommendation;
    return typeof candidate === "string" ? candidate : "";
}

function generateId(category, title) {
    const parts = [category, title].filter((part) => part && part.trim());
    return parts.length > 0 ? parts.join(":") : "finding";
}

/**
 * Приводит находку к модели Finding v2.
 * Невалидные значения заменяются безопасными по умолчанию, старое
 * `recommendation` становится `remediation`. Evidence, request/response,
 * PoC и скриншоты проходят redaction/валидацию. Функция идемпотентна:
 * повторная нормализация не меняет результат.
 */
export function normalizeFinding(finding = {}) {
    const source = isPlainObject(finding) ? finding : {};

    const severity = normalizeSeverity(source.severity);
    const category = normalizeCategory(source.category);
    const title = typeof source.title === "string" ? source.title : "";
    const evidence =
        typeof source.evidence === "string" ? redactText(source.evidence) : "";
    const id =
        typeof source.id === "string" && source.id.trim()
            ? source.id.trim()
            : generateId(category, title);

    return {
        id,
        title,
        severity,
        category,
        confidence: normalizeConfidence(source.confidence),
        cvss: normalizeCvss(source.cvss),
        evidence,
        request: redactedOptionalString(source.request),
        response: redactedOptionalString(source.response),
        poc: normalizePoc(source.poc),
        screenshots: normalizeScreenshots(source.screenshots),
        remediation: pickRemediation(source),
        references: stringArray(source.references),
        tags: stringArray(source.tags),
        source: optionalString(source.source),
        firstSeen: normalizeIsoDate(source.firstSeen),
        lastSeen: normalizeIsoDate(source.lastSeen),
    };
}

/**
 * Проверяет поля находки на соответствие модели.
 * Проверяются только заданные поля: отсутствующие заполняет
 * `normalizeFinding`. Возвращает `{ valid, errors }`.
 */
export function validateFinding(finding) {
    if (!isPlainObject(finding)) {
        return { valid: false, errors: ["находка должна быть объектом"] };
    }

    const errors = [];

    if (
        finding.id !== undefined &&
        finding.id !== null &&
        !(typeof finding.id === "string" && finding.id.trim())
    ) {
        errors.push("id должен быть непустой строкой");
    }

    if (
        finding.title !== undefined &&
        finding.title !== null &&
        typeof finding.title !== "string"
    ) {
        errors.push("title должен быть строкой");
    }

    if (
        finding.severity !== undefined &&
        finding.severity !== null &&
        !SEVERITIES.includes(finding.severity)
    ) {
        errors.push(
            `недопустимый severity: ${JSON.stringify(finding.severity)}`
        );
    }

    if (
        finding.confidence !== undefined &&
        finding.confidence !== null &&
        !CONFIDENCE_LEVELS.includes(finding.confidence)
    ) {
        errors.push(
            `недопустимый confidence: ${JSON.stringify(finding.confidence)}`
        );
    }

    if (
        finding.cvss !== undefined &&
        finding.cvss !== null &&
        finding.cvss !== ""
    ) {
        if (
            typeof finding.cvss !== "number" &&
            typeof finding.cvss !== "string"
        ) {
            errors.push(`недопустимый cvss: ${JSON.stringify(finding.cvss)}`);
        } else if (
            typeof finding.cvss === "string" &&
            finding.cvss.trim() === ""
        ) {
            errors.push(`недопустимый cvss: ${JSON.stringify(finding.cvss)}`);
        } else {
            const score = Number(finding.cvss);
            if (!Number.isFinite(score) || score < 0 || score > 10) {
                errors.push(
                    `недопустимый cvss: ${JSON.stringify(finding.cvss)}`
                );
            }
        }
    }

    if (
        finding.category !== undefined &&
        finding.category !== null &&
        !(
            typeof finding.category === "string" &&
            CATEGORY_PATTERN.test(finding.category.trim())
        )
    ) {
        errors.push(
            `недопустимый category: ${JSON.stringify(finding.category)}`
        );
    }

    for (const field of [
        "evidence",
        "request",
        "response",
        "poc",
        "remediation",
        "source",
    ]) {
        const value = finding[field];
        if (value !== undefined && value !== null && typeof value !== "string") {
            errors.push(`${field} должен быть строкой`);
        }
    }

    if (finding.screenshots !== undefined && finding.screenshots !== null) {
        if (!Array.isArray(finding.screenshots)) {
            errors.push("screenshots должен быть массивом");
        } else if (
            finding.screenshots.some(
                (item) =>
                    !isPlainObject(item) ||
                    typeof item.mediaType !== "string" ||
                    typeof item.data !== "string"
            )
        ) {
            errors.push(
                "screenshots должен содержать объекты с mediaType и data"
            );
        }
    }

    for (const field of ["references", "tags"]) {
        const value = finding[field];
        if (value === undefined || value === null) continue;
        if (
            !Array.isArray(value) ||
            value.some((item) => typeof item !== "string")
        ) {
            errors.push(`${field} должен быть массивом строк`);
        }
    }

    for (const field of ["firstSeen", "lastSeen"]) {
        const value = finding[field];
        if (value === undefined || value === null || value === "") continue;
        const date = value instanceof Date ? value : new Date(value);
        if (Number.isNaN(date.getTime())) {
            errors.push(
                `недопустимая дата ${field}: ${JSON.stringify(value)}`
            );
        }
    }

    return { valid: errors.length === 0, errors };
}
