/**
 * C2.3c: path traversal/LFI (safe mode).
 *
 * Активная проверка `lfi.traversal`:
 *   - берёт query-параметры из inventory (с приоритетом файловых имён);
 *   - подставляет относительные/абсолютные traversal-payload'ы;
 *   - ищет сигнатуры известных файлов (`/etc/passwd`, `win.ini`);
 *   - подтверждает находку повторным запросом;
 *   - делает только GET и требует явный `--active`.
 *
 * Baseline защищает от страниц, которые и так показывают содержимое
 * файла (документация, примеры), а подтверждение — от случайного
 * совпадения сигнатуры в ответе.
 */

import {
    collectQueryCandidates,
    stableId,
    withQueryValue,
} from "./helpers.js";

const MAX_CANDIDATES = 3;
const MAX_BODY_BYTES = 512 * 1024;

const TRAVERSAL_PAYLOADS = [
    {
        name: "unix-relative",
        payload: "../../../../../../etc/passwd",
    },
    {
        name: "unix-absolute",
        payload: "/etc/passwd",
    },
    {
        name: "unix-nested",
        payload: "....//....//....//....//etc/passwd",
    },
    {
        name: "windows-relative",
        payload: "..\\..\\..\\..\\..\\windows\\win.ini",
    },
];

// Достаточно специфичные строки: имя файла в тексте страницы само по себе
// находкой не считается.
const FILE_SIGNATURES = [
    {
        name: "unix-passwd",
        pattern: /root:[^:\r\n]*:0:0:[^\r\n]{0,160}/,
    },
    {
        name: "win-ini",
        pattern: /for 16-bit app support/i,
    },
    {
        name: "boot-ini",
        pattern: /\[boot loader\][^\r\n]{0,160}/i,
    },
];

const FILE_PARAM_PATTERN =
    /(?:^|[_\-.])(file|filename|path|filepath|template|tpl|page|view|include|inc|doc|document|download|dir|folder|lang|locale|load|read|src|source)(?:$|[_\-.\d])/i;

function bodyText(response) {
    if (typeof response?.data === "string") return response.data;
    return String(response?.data ?? "");
}

function findFileSignature(text) {
    for (const { name, pattern } of FILE_SIGNATURES) {
        const match = pattern.exec(text);
        if (match) {
            return { name, value: match[0], index: match.index };
        }
    }
    return null;
}

function snippet(text, index, length, max = 220) {
    const start = Math.max(0, index - 70);
    const end = Math.min(text.length, index + length + 70);
    return text
        .slice(start, end)
        .replace(/\s+/g, " ")
        .trim()
        .slice(0, max);
}

function rankCandidates(candidates, max) {
    return [...candidates]
        .map((candidate, index) => ({
            candidate,
            index,
            score: FILE_PARAM_PATTERN.test(candidate.name) ? 1 : 0,
        }))
        .sort((a, b) => b.score - a.score || a.index - b.index)
        .slice(0, max)
        .map((entry) => entry.candidate);
}

async function fetchBaseline(context, url, cache) {
    if (cache.has(url)) return cache.get(url);

    const response = await context.request(url, {
        responseType: "text",
        maxBodyBytes: MAX_BODY_BYTES,
    });
    const baseline = {
        status: response.status,
        body: bodyText(response),
    };
    cache.set(url, baseline);
    return baseline;
}

function buildFinding(candidate, payload, target, response, signature, body) {
    return {
        id: stableId(
            "checks.lfi.traversal",
            `${candidate.url}|${candidate.name}`
        ),
        title: `Возможен path traversal/LFI через параметр ${candidate.name}`,
        severity: "high",
        confidence: "high",
        evidence: `${target.toString()} → HTTP ${response.status}; payload ${payload.name}, signature ${signature.name}: ${snippet(
            body,
            signature.index,
            signature.value.length
        )}`,
        request: `GET ${target.toString()}`,
        response: `HTTP ${response.status}; signature ${signature.name}: ${signature.value}`,
        remediation:
            "Не используйте пользовательский ввод как путь к файлу. Применяйте allowlist имён/каталогов, канонизацию пути и проверку, что результат остаётся внутри разрешённого каталога.",
        references: [
            "https://owasp.org/www-community/attacks/Path_Traversal",
            "https://cwe.mitre.org/data/definitions/22.html",
            "https://cwe.mitre.org/data/definitions/98.html",
        ],
        tags: ["lfi", "path-traversal", "injection"],
    };
}

export const LFI_TRAVERSAL_CHECK = {
    id: "lfi.traversal",
    title: "Path traversal/LFI",
    description:
        "Подставляет traversal-payload'ы в query-параметры из inventory и подтверждает чтение известных файлов (/etc/passwd, win.ini) относительно baseline. Только GET; требует --active.",
    category: "checks",
    severity: "high",
    passive: false,
    active: true,
    async run(context) {
        const candidates = rankCandidates(
            collectQueryCandidates(context.inventory, { max: 20 }),
            MAX_CANDIDATES
        );

        if (candidates.length === 0) {
            context.note("Query-параметры в inventory не найдены");
            return [];
        }

        const baselineCache = new Map();
        const findings = [];
        let tested = 0;
        let skipped = 0;
        let limitReached = false;

        outer: for (const candidate of candidates) {
            let baseline;
            try {
                baseline = await fetchBaseline(
                    context,
                    candidate.url,
                    baselineCache
                );
            } catch (err) {
                if (err?.code === "ERR_CHECK_REQUEST_LIMIT") break;
                context.note(
                    `lfi: baseline ${candidate.name} — ${err?.message || err}`
                );
                continue;
            }

            if (findFileSignature(baseline.body)) {
                skipped += 1;
                context.note(
                    `lfi: baseline ${candidate.name} уже содержит сигнатуру файла`
                );
                continue;
            }

            for (const payload of TRAVERSAL_PAYLOADS) {
                const target = withQueryValue(
                    candidate.url,
                    candidate.name,
                    payload.payload
                );

                let response;
                try {
                    response = await context.request(target.toString(), {
                        responseType: "text",
                        maxBodyBytes: MAX_BODY_BYTES,
                    });
                } catch (err) {
                    if (err?.code === "ERR_CHECK_REQUEST_LIMIT") {
                        limitReached = true;
                        break outer;
                    }
                    context.note(
                        `lfi: ${candidate.name} — ${err?.message || err}`
                    );
                    continue;
                }

                tested += 1;
                const body = bodyText(response);
                const signature = findFileSignature(body);
                if (!signature) continue;

                let confirmation;
                try {
                    confirmation = await context.request(target.toString(), {
                        responseType: "text",
                        maxBodyBytes: MAX_BODY_BYTES,
                    });
                } catch (err) {
                    if (err?.code === "ERR_CHECK_REQUEST_LIMIT") {
                        limitReached = true;
                        break outer;
                    }
                    context.note(
                        `lfi: подтверждение ${candidate.name} — ${err?.message || err}`
                    );
                    continue;
                }

                const confirmSignature = findFileSignature(
                    bodyText(confirmation)
                );
                if (!confirmSignature) continue;

                context.note(
                    `path traversal/LFI через ${candidate.name} (${signature.name})`
                );
                findings.push(
                    buildFinding(
                        candidate,
                        payload,
                        target,
                        response,
                        signature,
                        body
                    )
                );
                break;
            }
        }

        if (findings.length === 0 && !limitReached) {
            context.note(
                `Проверено payload'ов: ${tested}, baseline с сигнатурой: ${skipped}`
            );
        }
        return findings;
    },
};

export const LFI_CHECKS = [LFI_TRAVERSAL_CHECK];
