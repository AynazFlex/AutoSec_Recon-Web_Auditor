/**
 * C2.6: загрузка файлов (safe mode).
 *
 * Две проверки:
 *   - `upload.surface` — пассивный анализ форм с `type=file` и upload-
 *     endpoint'ов из inventory. Запросы не отправляются;
 *   - `upload.probe` — активная и **двойная opt-in** проверка
 *     (`checks.upload.probe=true` + `--active`). Загружает только
 *     безвредный `text/plain` `.txt` с уникальным маркером и не пытается
 *     загрузить исполняемые форматы. Файл не удаляется: в находке есть
 *     явное предупреждение для ручной очистки.
 */

import { randomBytes } from "node:crypto";
import { headerValue, stableId } from "./helpers.js";

const MAX_BODY_BYTES = 256 * 1024;
const MAX_SURFACE_FORMS = 5;
const MAX_ENDPOINT_SURFACE = 3;
const DEFAULT_MAX_FORMS = 2;
const DEFAULT_MAX_BYTES = 32 * 1024;

const UPLOAD_PATH =
    /(?:^|\/)(?:upload|uploads|file|files|media|attachments?|avatar|import|image|images)(?:\/|$)/i;

// Внутреннее пространство Next.js: не upload-endpoint, даже если путь содержит
// сегмент `image` (`/_next/image`, `/_next/static/image/...`).
const NEXT_INTERNAL_PATH = /^\/_next(?:\/|$)/i;
const NEXT_IMAGE_PATH = /^\/_next\/image\/?$/i;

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

function displayPath(raw, baseUrl) {
    try {
        return new URL(String(raw), baseUrl).pathname || "/";
    } catch {
        return String(raw ?? "").split("?")[0] || "/";
    }
}

function parameterList(form) {
    return (Array.isArray(form?.parameters) ? form.parameters : [])
        .map((parameter) =>
            typeof parameter === "string"
                ? { name: parameter, type: "text" }
                : {
                      name: String(parameter?.name || ""),
                      type: String(parameter?.type || "text").toLowerCase(),
                  }
        )
        .filter((parameter) => parameter.name);
}

function fileFields(form) {
    return parameterList(form)
        .filter((parameter) => parameter.type === "file")
        .map((parameter) => parameter.name);
}

/**
 * Формы, которые действительно загружают файлы: `hasFile`, multipart или
 * поле с type=file. Значения полей не используются.
 */
function collectUploadForms(inventory, baseUrl, max) {
    const forms = Array.isArray(inventory?.forms)
        ? inventory.forms
        : [];
    const result = [];
    const seen = new Set();

    for (const form of forms) {
        if (!isPlainObject(form)) continue;
        const fields = fileFields(form);
        const enctype = String(form.enctype || "").toLowerCase();
        const isUpload =
            form.hasFile === true ||
            fields.length > 0 ||
            enctype.includes("multipart/form-data");
        if (!isUpload) continue;

        const action = parseUrl(
            form.action || form.page || baseUrl,
            baseUrl
        );
        if (!action) continue;

        const method = String(form.method || "GET").toUpperCase();
        const key = `${method}|${action.toString()}`;
        if (seen.has(key)) continue;
        seen.add(key);

        result.push({
            action: action.toString(),
            method,
            enctype:
                enctype || "application/x-www-form-urlencoded",
            page: String(form.page || baseUrl),
            fields,
            allFields: parameterList(form),
        });
        if (result.length >= max) break;
    }

    return result;
}

function invalidActionFinding(form, context) {
    const page = String(form.page || "");
    const action = String(form.action || "");
    if (!page.startsWith("https://") || !action.startsWith("http://")) {
        return null;
    }

    const path = displayPath(action, context.baseUrl);
    context.note(`upload.surface: HTTP-action формы загрузки ${path}`);
    return {
        id: stableId("checks.upload.insecure-action", `${path}|${action}`),
        title: `Форма загрузки отправляет файл по HTTP: ${path}`,
        severity: "high",
        confidence: "high",
        evidence: `${page}: action ${action}`,
        request: `GET ${displayPath(page, context.baseUrl)}`,
        response: "action формы из inventory",
        remediation:
            "Отправляйте файлы только по HTTPS и включите HSTS. По HTTP файл и cookie сессии передаются открытым текстом и могут быть перехвачены.",
        references: [
            "https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/319.html",
        ],
        tags: ["upload", "tls"],
    };
}

function surfaceFinding(form, context) {
    const path = displayPath(form.action, context.baseUrl);
    const fields =
        form.fields.length > 0
            ? form.fields.join(", ")
            : form.allFields.map((field) => field.name).join(", ");
    context.note(`upload.surface: ${form.method} ${path}`);
    return {
        id: stableId("checks.upload.surface", `${form.method}|${path}`),
        title: `Форма загрузки файлов: ${path}`,
        severity: "info",
        confidence: "high",
        evidence: `${form.method} ${path}; enctype=${form.enctype}; поля: ${
            fields || "не определены"
        }`,
        request: `GET ${displayPath(form.page, context.baseUrl)}`,
        response: "анализ формы из inventory; запрос не отправлялся",
        remediation:
            "Проверьте серверную валидацию расширения/MIME/магических байтов, ограничение размера, хранение вне webroot, случайные имена, антивирус, авторизацию и CSRF. Не полагайтесь на client-side accept и скрытые поля.",
        references: [
            "https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html",
            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/09-Test_Upload_of_Malicious_Files",
        ],
        tags: ["upload", "surface", "manual"],
    };
}

function endpointFinding(entry, context) {
    const path = displayPath(entry.url, context.baseUrl);
    const methods = (Array.isArray(entry.methods) ? entry.methods : [])
        .map((method) => String(method || "").toUpperCase())
        .filter(Boolean);
    context.note(`upload.surface: endpoint ${methods.join("/")} ${path}`);
    return {
        id: stableId("checks.upload.endpoint", `${methods.join(",")}|${path}`),
        title: `Upload-endpoint в inventory: ${path}`,
        severity: "info",
        confidence: "low",
        evidence: `${methods.join("/") || "метод неизвестен"} ${path} (source: ${
            entry.source || "inventory"
        })`,
        request: `GET ${path}`,
        response: "анализ inventory; запрос не отправлялся",
        remediation:
            "Убедитесь, что endpoint требует аутентификацию, проверяет тип и размер файла на сервере, хранит файлы вне webroot и не исполняет загруженное содержимое.",
        references: [
            "https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html",
        ],
        tags: ["upload", "endpoint", "manual"],
    };
}

/**
 * Info об image optimizer Next.js: `/_next/image` не является upload-endpoint.
 * Только pathname из inventory, без query и внешних URL; запросы не отправляются.
 */
function nextImageOptimizerFinding(entry, context) {
    const path = displayPath(entry.url, context.baseUrl);
    const status = Number(entry.status);
    context.note(
        `upload.surface: ${path} — image optimizer Next.js (HTTP ${status})`
    );
    return {
        id: "next.image-optimizer",
        title: "Image optimizer Next.js: /_next/image",
        severity: "info",
        confidence: "low",
        evidence: `${path} отвечает HTTP ${status} (статус из inventory; запрос не отправлялся)`,
        request: `GET ${path}`,
        response: `HTTP ${status} (из inventory); query-параметры и внешние URL не сохраняются`,
        remediation:
            "Это встроенный image optimizer Next.js, а не upload-endpoint. Проверьте images.remotePatterns/images.domains в next.config.js: при пустом или отсутствующем конфиге внешние URL отклоняются, а широкий allowlist/wildcard допускает SSRF через параметр url. SSRF не подтверждён — нужна ручная проверка конфигурации.",
        references: [
            "https://nextjs.org/docs/pages/api-reference/components/image#remotepatterns",
        ],
        tags: ["upload", "nextjs", "info", "manual"],
    };
}

export const UPLOAD_SURFACE_CHECK = {
    id: "upload.surface",
    title: "Поверхность загрузки файлов",
    description:
        "Пассивно ищет формы с file-полем, multipart-enctype и upload-endpoint'ы в URL/JS/API inventory. Запросы не отправляются.",
    category: "checks",
    severity: "info",
    passive: true,
    active: false,
    async run(context) {
        const forms = collectUploadForms(
            context.inventory,
            context.baseUrl,
            MAX_SURFACE_FORMS
        );
        const findings = [];
        const seenPaths = new Set();
        const seenInsecure = new Set();

        for (const form of forms) {
            const path = displayPath(form.action, context.baseUrl);
            const insecure = invalidActionFinding(form, context);
            if (
                insecure &&
                !seenInsecure.has(`${form.action}`)
            ) {
                seenInsecure.add(`${form.action}`);
                findings.push(insecure);
            }

            if (seenPaths.has(path)) continue;
            seenPaths.add(path);
            findings.push(surfaceFinding(form, context));
        }

        const urls = Array.isArray(context.inventory?.urls)
            ? context.inventory.urls
            : [];
        const nextImage = urls.find((entry) => {
            if (!isPlainObject(entry) || !entry.url) return false;
            const path = displayPath(entry.url, context.baseUrl);
            if (!NEXT_IMAGE_PATH.test(path)) return false;
            const status = Number(entry.status);
            return status >= 200 && status < 300;
        });
        if (nextImage) {
            findings.push(nextImageOptimizerFinding(nextImage, context));
        }

        let endpointCount = 0;

        for (const entry of urls) {
            if (!isPlainObject(entry) || !entry.url) continue;
            const path = displayPath(entry.url, context.baseUrl);
            if (NEXT_INTERNAL_PATH.test(path)) continue;
            if (!UPLOAD_PATH.test(path)) continue;
            if (seenPaths.has(path)) continue;

            const methods = (Array.isArray(entry.methods) ? entry.methods : [])
                .map((method) => String(method || "").toUpperCase())
                .filter(Boolean);
            if (
                methods.length > 0 &&
                !methods.some((method) =>
                    ["POST", "PUT", "PATCH"].includes(method)
                )
            ) {
                continue;
            }

            seenPaths.add(path);
            findings.push(endpointFinding(entry, context));
            endpointCount += 1;
            if (endpointCount >= MAX_ENDPOINT_SURFACE) break;
        }

        if (findings.length === 0) {
            context.note(
                `upload.surface: форм с файлом ${forms.length}, upload-endpoint'ов не найдено`
            );
        }
        return findings;
    },
};

function escapeQuoted(value) {
    return String(value).replace(/["\\\r\n]/g, "_");
}

/**
 * Собирает multipart тело с одним безопасным файлом. Экспортируется для
 * тестов; поля формы кроме файла не отправляются.
 */
export function buildUploadBody(options = {}) {
    const {
        fieldName = "file",
        filename,
        content,
        boundary = `----autosec-${randomBytes(12).toString("hex")}`,
    } = options;
    const name = escapeQuoted(fieldName);
    const file = escapeQuoted(filename);
    const body = Buffer.from(
        `--${boundary}\r\n` +
            `Content-Disposition: form-data; name="${name}"; filename="${file}"\r\n` +
            "Content-Type: text/plain\r\n\r\n" +
            `${content}\r\n` +
            `--${boundary}--\r\n`,
        "utf-8"
    );

    return { body, boundary };
}

function uploadProbeFinding(options) {
    const {
        form,
        status,
        location,
        marker,
        filename,
        reflected,
        context,
    } = options;
    const path = displayPath(form.action, context.baseUrl);

    return {
        id: stableId(
            "checks.upload.probe-accepted",
            `${form.action}|${filename}`
        ),
        title: `Upload endpoint принял тестовый файл: ${path}`,
        severity: "info",
        confidence: "medium",
        evidence:
            `POST ${path}: HTTP ${status}; файл ${filename}; ` +
            `${reflected ? "маркер отражён в ответе" : "маркер в ответе не найден"}; ` +
            `содержимое безопасное (text/plain, ${String(marker).length} байт)`,
        request: `POST ${path} (multipart/form-data, один файл)`,
        response: `HTTP ${status}${
            location ? `; Location: ${displayPath(location, context.baseUrl)}` : ""
        }; тело не сохраняется`,
        remediation:
            "⚠ Сканер загрузил безвредный .txt-файл с уникальным маркером; удалите его вручную после проверки. Убедитесь, что сервер проверяет расширение, MIME и магические байты, ограничивает размер, хранит файлы вне webroot, переименовывает их и не исполняет загруженное содержимое. Активные форматы (php/jsp/svg/html) намеренно не загружались.",
        references: [
            "https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/434.html",
            "https://cwe.mitre.org/data/definitions/646.html",
        ],
        tags: ["upload", "probe", "manual"],
    };
}

/**
 * Опциональная активная проверка `upload.probe`.
 *
 * Включается только через `checks.upload.probe=true` и `--active`.
 * Загружает ровно один безопасный `.txt` на форму (до `maxForms`),
 * не пытается обойти фильтры и не удаляет файл.
 */
export function createUploadProbeCheck(options = {}) {
    const probe = options.probe === true;
    const maxForms = clampInt(
        options.maxForms,
        DEFAULT_MAX_FORMS,
        1,
        5
    );
    const maxBytes = clampInt(
        options.maxBytes,
        DEFAULT_MAX_BYTES,
        256,
        256 * 1024
    );

    return {
        id: "upload.probe",
        title: "Безопасная проверка загрузки файла",
        description:
            "Opt-in загрузка безвредного text/plain .txt с маркером на формы из inventory. Исполняемые форматы не отправляются; файл не удаляется.",
        category: "checks",
        severity: "info",
        passive: false,
        active: true,
        async run(context) {
            if (!probe) {
                context.note(
                    "upload.probe отключён (checks.upload.probe=false)"
                );
                return [];
            }
            if (!context.writeEnabled) {
                context.note(
                    "upload.probe: write-клиент не сконфигурирован, POST пропущен"
                );
                return [];
            }

            const forms = collectUploadForms(
                context.inventory,
                context.baseUrl,
                maxForms
            ).filter((form) => form.method === "POST");

            if (forms.length === 0) {
                context.note(
                    "upload.probe: POST-форм с file-полем не найдено"
                );
                return [];
            }

            const findings = [];

            for (const form of forms) {
                const fieldName = form.fields[0] || "file";
                const token = randomBytes(8).toString("hex");
                const filename = `autosec-${token}.txt`;
                const content =
                    "autosec upload probe\n" +
                    `token=${token}\n` +
                    "This file contains no executable content.\n";

                const { body, boundary } = buildUploadBody({
                    fieldName,
                    filename,
                    content,
                });

                if (body.length > maxBytes) {
                    context.note(
                        `upload.probe: тело ${body.length} байт превышает maxBytes=${maxBytes}`
                    );
                    continue;
                }

                let response;
                try {
                    response = await context.requestWrite(form.action, {
                        method: "POST",
                        headers: {
                            "Content-Type": `multipart/form-data; boundary=${boundary}`,
                            "Content-Length": String(body.length),
                        },
                        data: body,
                        responseType: "text",
                        maxBodyBytes: MAX_BODY_BYTES,
                        followRedirects: false,
                    });
                } catch (err) {
                    if (err?.code === "ERR_CHECK_REQUEST_LIMIT") break;
                    if (err?.code === "ERR_METHOD_NOT_ALLOWED") {
                        context.note(
                            "upload.probe: POST запрещён safe mode, проверка остановлена"
                        );
                        break;
                    }
                    context.note(
                        `upload.probe: ${displayPath(
                            form.action,
                            context.baseUrl
                        )} — ${err?.message || err}`
                    );
                    continue;
                }

                const status = Number(response?.status) || 0;
                const location = headerValue(response?.headers, "location") || "";
                const bodyText =
                    typeof response?.data === "string"
                        ? response.data
                        : String(response?.data ?? "");
                const accepted = status >= 200 && status < 400;
                const redirectedToLogin =
                    status >= 300 &&
                    status < 400 &&
                    /login|signin|sign-in|auth|error|failed|denied/i.test(
                        location
                    );

                if (!accepted || redirectedToLogin) {
                    context.note(
                        `upload.probe: ${displayPath(
                            form.action,
                            context.baseUrl
                        )} отклонил файл (HTTP ${status}${
                            location ? `, Location ${displayPath(location, context.baseUrl)}` : ""
                        })`
                    );
                    continue;
                }

                const reflected =
                    bodyText.includes(token) || bodyText.includes(filename);
                context.note(
                    `upload.probe: ${displayPath(
                        form.action,
                        context.baseUrl
                    )} принял ${filename} (HTTP ${status}${
                        reflected ? ", маркер отражён" : ""
                    })`
                );
                findings.push(
                    uploadProbeFinding({
                        form,
                        status,
                        location,
                        marker: content,
                        filename,
                        reflected,
                        context,
                    })
                );
            }

            return findings;
        },
    };
}

export const UPLOAD_CHECKS = [UPLOAD_SURFACE_CHECK];
