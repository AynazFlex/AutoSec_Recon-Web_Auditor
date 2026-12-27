import { escapeHtml } from "./tools.js";
import { severityRank } from "./finding.js";
import { findingKey } from "./diff.js";
import {
    normalizeScreenshots,
    redactFinding,
    redactText,
    redactUrl,
} from "./evidence.js";

const SEVERITY_META = {
    critical: { label: "Critical", className: "sev-critical", color: "#f43f5e" },
    high: { label: "High", className: "sev-high", color: "#f59e0b" },
    medium: { label: "Medium", className: "sev-medium", color: "#6366f1" },
    low: { label: "Low", className: "sev-low", color: "#0ea5e9" },
    info: { label: "Info", className: "sev-info", color: "#10b981" },
};

const DNS_STATUS_META = {
    ok: { label: "OK", className: "status-ok" },
    warning: { label: "WARNING", className: "status-warning" },
    critical: { label: "CRITICAL", className: "status-critical" },
    missing: { label: "MISSING", className: "status-critical" },
};

const CATEGORY_LABELS = {
    dns: "DNS / почта",
    takeover: "Subdomain takeover",
    tls: "TLS",
    headers: "HTTP-заголовки",
    ports: "Сетевые порты",
    fuzz: "Файлы / FFUF",
    crawl: "Краулер",
    api: "API discovery",
    checks: "Проверки",
    inventory: "Инвентарь технологий",
    js: "JS-OSINT",
    auth: "Auth / роли",
    other: "Прочее",
};

const CATEGORY_ORDER = [
    "dns",
    "takeover",
    "tls",
    "headers",
    "ports",
    "fuzz",
    "crawl",
    "api",
    "checks",
    "inventory",
    "js",
    "auth",
    "other",
];

const RETEST_META = {
    new: {
        label: "Новая",
        className: "retest-new",
        description: "появилась в этом прогоне",
    },
    open: {
        label: "Открыта",
        className: "retest-open",
        description: "сохраняется с прошлого прогона или baseline",
    },
    fixed: {
        label: "Исправлена",
        className: "retest-fixed",
        description: "исчезла после прошлого прогона или baseline",
    },
    regressed: {
        label: "Регрессия",
        className: "retest-regressed",
        description: "известная находка стала опаснее baseline",
    },
    unknown: {
        label: "Нет сравнения",
        className: "retest-unknown",
        description: "предыдущий прогон не найден",
    },
};

/**
 * Бизнес-влияние в терминах, понятных заказчику. Текст не зависит от
 * конкретного target, поэтому его можно безопасно показывать в отчёте.
 */
const CATEGORY_IMPACT = {
    dns: "Письма от имени домена могут попадать в спам или быть подделаны — это риск фишинга и потери доверия к бренду.",
    takeover: "Поддомен может быть захвачен третьей стороной для фишинга, вредоносного контента и кражи пользовательских сессий.",
    tls: "Пользователи могут увидеть предупреждение браузера или стать жертвой перехвата трафика; снижается доверие и позиции в поиске.",
    headers: "Браузер не ограничивает опасные сценарии (кликджекинг, XSS, утечку referrer), повышая риск атак на пользователей.",
    ports: "Каждый открытый сервис расширяет периметр атаки и может содержать устаревшее или неверно настроенное ПО.",
    fuzz: "Открытые служебные файлы и панели раскрывают конфигурацию, учётные данные или дают точку входа для атаки.",
    crawl: "Обнаруженные формы и параметры увеличивают поверхность атаки и требуют проверки на инъекции и CSRF.",
    api: "Публичное API или его схема раскрывают бизнес-логику и данные; возможны несанкционированные вызовы.",
    checks: "Нарушена политика безопасности приложения; конкретное влияние зависит от проверки и требует ручного подтверждения.",
    inventory: "Устаревшие компоненты содержат известные уязвимости, которые могут привести к компрометации приложения.",
    js: "В клиентском коде могут утекать ключи и внутренние endpoint'ы, что упрощает атаку на API и инфраструктуру.",
    auth: "Возможен несанкционированный доступ к аккаунтам и данным пользователей, включая привилегированные роли.",
    other: "Находка требует ручной оценки влияния на бизнес-процессы и защищаемые данные.",
};

const SEVERITY_IMPACT = {
    critical: "Критическое влияние: возможна прямая компрометация данных или инфраструктуры.",
    high: "Высокое влияние: находка существенно упрощает атаку или раскрывает чувствительные данные.",
    medium: "Среднее влияние: требует устранения в плановом порядке, сама по себе не даёт полного доступа.",
    low: "Низкое влияние: повышает общий уровень риска или качество защиты.",
    info: "Информационное наблюдение: влияния на бизнес-процессы не подтверждено.",
};

function formatDate(value) {
    if (!value) return "—";
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return String(value);
    return date.toISOString().slice(0, 10);
}

function severityBadge(severity) {
    const meta = SEVERITY_META[severity] || SEVERITY_META.info;
    return `<span class="badge ${meta.className}">${escapeHtml(meta.label)}</span>`;
}

function renderDiffList(findings, emptyText) {
    if (!Array.isArray(findings) || findings.length === 0) {
        return `<p class="muted">${escapeHtml(emptyText)}</p>`;
    }

    const rows = findings
        .slice(0, 50)
        .map((rawFinding) => {
            const finding = redactFinding(rawFinding);
            const countSuffix =
                Number.isInteger(rawFinding?.count) && rawFinding.count > 1
                    ? ` ×${rawFinding.count}`
                    : "";
            return `<li>${severityBadge(finding.severity)} <span class="diff-title">${escapeHtml(
                finding.title || finding.id || "без названия"
            )}${escapeHtml(countSuffix)}</span> <span class="diff-evidence">${escapeHtml(
                finding.evidence || ""
            )}</span></li>`;
        })
        .join("");
    const suffix =
        findings.length > 50
            ? `<p class="muted">… и ещё ${findings.length - 50}</p>`
            : "";

    return `<ul class="diff-list">${rows}</ul>${suffix}`;
}

const EVIDENCE_PREVIEW_BYTES = 4096;

function renderEvidenceText(label, value) {
    if (typeof value !== "string" || value.trim() === "") return "";
    const redacted = redactText(value.trim());
    const text =
        redacted.length > EVIDENCE_PREVIEW_BYTES
            ? `${redacted.slice(0, EVIDENCE_PREVIEW_BYTES)}…[truncated]`
            : redacted;
    return `
            <div class="evidence-item">
              <span class="evidence-label">${escapeHtml(label)}</span>
              <pre class="evidence-pre">${escapeHtml(text)}</pre>
            </div>`;
}

/**
 * Блок доказательств находки: request/response, PoC и скриншоты.
 * Все текстовые поля повторно маскируются, изображения проходят
 * валидацию типа/размера в `lib/evidence.js`.
 */
function renderFindingEvidence(finding) {
    const request = renderEvidenceText("Request", finding.request);
    const response = renderEvidenceText("Response", finding.response);
    const poc = renderEvidenceText("PoC", finding.poc);
    const screenshots = normalizeScreenshots(finding.screenshots)
        .map(
            (shot) => `
            <figure class="screenshot">
              <img src="data:${escapeHtml(shot.mediaType)};base64,${shot.data}" alt="${escapeHtml(
                  shot.name
              )}" loading="lazy">
              <figcaption>${escapeHtml(shot.name)} · ${shot.bytes} B</figcaption>
            </figure>`
        )
        .join("");

    if (!request && !response && !poc && !screenshots) return "";

    return `
          <details class="evidence-block">
            <summary>Доказательства</summary>${request}${response}${poc}${screenshots}
          </details>`;
}

function dnsStatusBadge(status) {
    const meta = DNS_STATUS_META[status] || DNS_STATUS_META.missing;
    return `<span class="badge ${meta.className}">${escapeHtml(meta.label)}</span>`;
}

function renderDnsMeta(fields) {
    const parts = fields
        .filter(
            ([label, value]) =>
                value !== undefined && value !== null && value !== "" && label
        )
        .map(
            ([label, value]) =>
                `<span class="mono">${escapeHtml(label)}:</span> ${escapeHtml(
                    value
                )}`
        );
    return parts.length > 0 ? `<p class="muted">${parts.join(" · ")}</p>` : "";
}

function renderDnsRecord(label, record) {
    if (!record || typeof record !== "object") return "";
    return `
      <div class="record">
        <div class="record-head">
          <span class="mono">${escapeHtml(label)}</span>
          ${dnsStatusBadge(record.status)}
        </div>
        <p>${escapeHtml(record.detail || "Запись отсутствует")}</p>
      </div>`;
}

function groupHeaders(headers) {
    const groups = new Map();

    for (const header of headers) {
        if (!groups.has(header.header)) {
            groups.set(header.header, {
                header: header.header,
                description: header.description,
                total: 0,
                presentCount: 0,
                missingHosts: [],
            });
        }
        const group = groups.get(header.header);
        group.total += 1;
        if (header.present) {
            group.presentCount += 1;
        } else {
            group.missingHosts.push(header.host);
        }
    }

    return [...groups.values()];
}

/**
 * Рисует кольцевую диаграмму распределения находок без внешних библиотек.
 * SVG генерируется на сервере, поэтому отчёт работает офлайн.
 */
function severityChart(counts) {
    const entries = Object.keys(SEVERITY_META).map((severity) => ({
        ...SEVERITY_META[severity],
        value: counts[severity],
    }));
    const total = entries.reduce((sum, entry) => sum + entry.value, 0);
    const radius = 54;
    const circumference = 2 * Math.PI * radius;

    if (total === 0) {
        return `
      <div class="donut">
        <svg viewBox="0 0 140 140" role="img" aria-label="Находок нет">
          <circle cx="70" cy="70" r="${radius}" fill="none" stroke="#334155" stroke-width="18"></circle>
        </svg>
        <div class="donut-center"><strong>0</strong><span>находок</span></div>
      </div>`;
    }

    let offset = 0;
    const segments = entries
        .filter((entry) => entry.value > 0)
        .map((entry) => {
            const length = (entry.value / total) * circumference;
            const segment = `<circle cx="70" cy="70" r="${radius}" fill="none" stroke="${entry.color}" stroke-width="18" stroke-dasharray="${length.toFixed(
                2
            )} ${(circumference - length).toFixed(
                2
            )}" stroke-dashoffset="${(-offset).toFixed(2)}"></circle>`;
            offset += length;
            return segment;
        })
        .join("");

    const legend = entries
        .map(
            (entry) => `<li><span class="legend-dot" style="background:${entry.color}"></span>${escapeHtml(
                entry.label
            )}<span class="legend-value">${entry.value}</span></li>`
        )
        .join("");

    return `
      <div class="donut">
        <svg viewBox="0 0 140 140" role="img" aria-label="Распределение находок по критичности">
          <g transform="rotate(-90 70 70)">${segments}</g>
        </svg>
        <div class="donut-center"><strong>${total}</strong><span>находок</span></div>
      </div>
      <ul class="legend">${legend}</ul>`;
}

/**
 * Горизонтальная столбчатая диаграмма по категориям на чистом CSS.
 */
function categoryChart(categoryCounts) {
    const max = Math.max(1, ...categoryCounts);
    return CATEGORY_ORDER.map((category, index) => {
        const value = categoryCounts[index];
        const width = (value / max) * 100;
        return `
        <div class="bar-row">
          <span class="bar-label">${escapeHtml(CATEGORY_LABELS[category])}</span>
          <span class="bar-track"><span class="bar-fill" style="width:${width.toFixed(
              1
          )}%"></span></span>
          <span class="bar-value">${value}</span>
        </div>`;
    }).join("");
}

function totalFindings(counts) {
    return Object.values(counts).reduce((sum, value) => sum + value, 0);
}

/**
 * Общая оценка риска по самому серьёзному классу находок.
 * Info-находки не поднимают оценку выше «информационной».
 */
function overallRisk(counts) {
    if (counts.critical > 0) {
        return {
            severity: "critical",
            label: "Критический риск",
            description:
                "Обнаружены находки, которые могут напрямую привести к компрометации данных или инфраструктуры. Исправление нужно начинать немедленно.",
        };
    }
    if (counts.high > 0) {
        return {
            severity: "high",
            label: "Высокий риск",
            description:
                "Есть находки с высоким влиянием: они существенно упрощают атаку. Приоритет исправления — высокий.",
        };
    }
    if (counts.medium > 0) {
        return {
            severity: "medium",
            label: "Средний риск",
            description:
                "Находки требуют планового исправления. Отдельные из них могут усиливать друг друга.",
        };
    }
    if (counts.low > 0) {
        return {
            severity: "low",
            label: "Низкий риск",
            description:
                "Существенных проблем не выявлено; находки носят рекомендательный характер.",
        };
    }
    if (counts.info > 0) {
        return {
            severity: "info",
            label: "Информационный уровень",
            description:
                "Найдены только информационные наблюдения. Они полезны для ручной проверки, но не подтверждают риск.",
        };
    }
    return {
        severity: "info",
        label: "Риск не выявлен",
        description:
            "Автоматические проверки не обнаружили находок. Это не гарантирует отсутствие уязвимостей: отчёт не заменяет ручной пентест.",
    };
}

function cvssInfo(finding) {
    const raw = finding?.cvss;
    if (raw === null || raw === undefined) return null;
    if (typeof raw === "string" && raw.trim() === "") return null;
    const score = Number(raw);
    if (!Number.isFinite(score) || score < 0 || score > 10) return null;
    const rating =
        score >= 9
            ? "Critical"
            : score >= 7
              ? "High"
              : score >= 4
                ? "Medium"
                : score > 0
                  ? "Low"
                  : "None";
    return {
        score,
        text: `CVSS ${score.toFixed(1)} (${rating})`,
    };
}

function businessImpact(finding) {
    const severity = SEVERITY_META[finding?.severity]
        ? finding.severity
        : "info";
    const category = Object.hasOwn(CATEGORY_IMPACT, finding?.category)
        ? finding.category
        : "other";
    return `${SEVERITY_IMPACT[severity]} ${CATEGORY_IMPACT[category]}`;
}

function buildRetestMap(diff) {
    const map = new Map();
    if (!diff || typeof diff !== "object") return map;

    for (const [status, findings] of [
        ["new", diff.added],
        ["open", diff.persisting],
        ["fixed", diff.fixed],
    ]) {
        if (!Array.isArray(findings)) continue;
        for (const finding of findings) {
            map.set(findingKey(finding), status);
        }
    }

    return map;
}

/**
 * Статусы относительно baseline важнее динамики с прошлого прогона:
 * baseline фиксирует согласованный набор известных находок, а diff
 * показывает только разницу между двумя последними запусками.
 */
function buildBaselineStatusMap(retest) {
    const map = new Map();
    if (!retest || typeof retest !== "object") return map;

    for (const [status, findings] of [
        ["new", retest.new],
        ["open", retest.open],
        ["regressed", retest.regressed],
    ]) {
        if (!Array.isArray(findings)) continue;
        for (const finding of findings) {
            map.set(findingKey(finding), status);
        }
    }

    return map;
}

function renderBaselineRetest(retest) {
    if (!retest || typeof retest !== "object") return "";

    const generatedAt = retest.baseline?.generatedAt;
    const domain = retest.baseline?.domain;

    return `
      ${generatedAt ? `<p class="muted diff-source">Baseline от ${escapeHtml(formatDate(generatedAt))}${domain ? ` · ${escapeHtml(domain)}` : ""}</p>` : ""}
      <p class="muted">Статус относительно baseline: «Новая» — находки не было в baseline, «Открыта» — известна и не изменилась, «Регрессия» — стала опаснее, «Исправлена» — исчезла.</p>
      <div class="diff-grid">
        <div class="diff-card diff-added">
          <h3>🆕 Новые <span class="badge neutral">${escapeHtml(retest.counts?.new ?? 0)}</span></h3>
          ${renderDiffList(retest.new, "Новых находок нет.")}
        </div>
        <div class="diff-card">
          <h3>⚠️ Открыты <span class="badge neutral">${escapeHtml(retest.counts?.open ?? 0)}</span></h3>
          ${renderDiffList(retest.open, "Открытых находок нет.")}
        </div>
        <div class="diff-card diff-regressed">
          <h3>📈 Регрессии <span class="badge neutral">${escapeHtml(retest.counts?.regressed ?? 0)}</span></h3>
          ${renderDiffList(retest.regressed, "Регрессий нет.")}
        </div>
        <div class="diff-card diff-fixed">
          <h3>✅ Исправлены <span class="badge neutral">${escapeHtml(retest.counts?.fixed ?? 0)}</span></h3>
          ${renderDiffList(retest.fixed, "Исправленных находок нет.")}
        </div>
      </div>`;
}

function retestInfo(finding, retestMap, hasDiff) {
    const status = hasDiff ? retestMap.get(findingKey(finding)) : null;
    return RETEST_META[status] || RETEST_META.unknown;
}

function retestBadge(retest) {
    return `<span class="badge ${retest.className}" title="${escapeHtml(
        retest.description
    )}">Повторная проверка: ${escapeHtml(retest.label)}</span>`;
}

function renderFindingReferences(references) {
    if (!Array.isArray(references) || references.length === 0) return "";
    const items = references
        .filter((reference) => typeof reference === "string" && reference.trim())
        .slice(0, 10)
        .map((reference) => {
            const value = reference.trim();
            const label = escapeHtml(redactText(value));
            return /^https?:\/\//i.test(value)
                ? `<li><a href="${escapeHtml(value)}" rel="noopener noreferrer">${label}</a></li>`
                : `<li>${label}</li>`;
        })
        .join("");
    return items
        ? `<div class="references"><span>Ссылки:</span><ul>${items}</ul></div>`
        : "";
}

function reproductionText(value) {
    if (typeof value !== "string" || value.trim() === "") return "";
    const redacted = redactText(value.trim());
    return redacted.length > EVIDENCE_PREVIEW_BYTES
        ? `${redacted.slice(0, EVIDENCE_PREVIEW_BYTES)}…[truncated]`
        : redacted;
}

/**
 * Короткая инструкция по воспроизведению, собранная из уже имеющихся
 * evidence-полей. Полные request/response остаются в блоке «Доказательства».
 */
function renderReproduction(finding) {
    const steps = [];
    const explicit = reproductionText(finding.reproduction);
    const poc = reproductionText(finding.poc);
    const request = reproductionText(finding.request);
    const response = reproductionText(finding.response);
    const evidence = reproductionText(finding.evidence);

    if (explicit) {
        steps.push({ label: "Шаги", text: explicit });
    } else {
        if (poc) steps.push({ label: "Выполнить PoC", text: poc });
        if (request) steps.push({ label: "Повторить запрос", text: request });
        if (evidence) {
            steps.push({ label: "Проверить наблюдаемый признак", text: evidence });
        } else if (response) {
            steps.push({ label: "Сравнить ответ", text: response });
        }
    }

    if (steps.length === 0) return "";

    return `
          <details class="repro-block">
            <summary>Воспроизведение</summary>
            <ol class="repro-steps">${steps
                .map(
                    (step) => `
              <li>
                <span class="repro-label">${escapeHtml(step.label)}</span>
                <pre class="repro-pre">${escapeHtml(step.text)}</pre>
              </li>`
                )
                .join("")}</ol>
          </details>`;
}

function describeCoverage(summary) {
    const items = [];
    const pages = Number(summary.crawl?.stats?.pagesFetched);
    const apiEndpoints = Number(summary.api?.stats?.endpointsProbed);
    const components = Number(summary.tech?.stats?.components);
    const checks = Number(summary.checks?.stats?.completed);
    const tlsHosts = Array.isArray(summary.tlsHosts)
        ? summary.tlsHosts.length
        : 0;

    if (pages > 0) items.push(`страниц: ${pages}`);
    if (apiEndpoints > 0) items.push(`API-кандидатов: ${apiEndpoints}`);
    if (components > 0) items.push(`компонентов: ${components}`);
    if (checks > 0) items.push(`проверок: ${checks}`);
    if (tlsHosts > 0) items.push(`TLS-хостов: ${tlsHosts}`);

    return items.length > 0 ? items.join(" · ") : "базовые HTTP-проверки";
}

function renderExecutiveSummary({ summary, counts, sortedFindings, diff, retest }) {
    const total = totalFindings(counts);
    const risk = overallRisk(counts);
    const riskMeta = SEVERITY_META[risk.severity] || SEVERITY_META.info;
    const priority = counts.critical + counts.high;
    const topRisks = sortedFindings
        .filter((finding) => finding.severity !== "info")
        .slice(0, 5);
    const risksForActions = topRisks.length > 0 ? topRisks : sortedFindings;
    const seenActions = new Set();
    const actions = [];

    for (const finding of risksForActions) {
        const action = String(
            finding.remediation || finding.recommendation || ""
        ).trim();
        if (!action || seenActions.has(action)) continue;
        seenActions.add(action);
        actions.push(action);
    }

    if (actions.length === 0) {
        actions.push(
            total === 0
                ? "Провести ручную проверку бизнес-логики и прав доступа: автоматический отчёт не заменяет пентест."
                : "Уточнить рекомендации по находкам и проверить их вручную: автоматическая оценка не заменяет пентест."
        );
    }

    const topRisksHtml =
        (topRisks.length > 0 ? topRisks : sortedFindings).length === 0
            ? '<p class="muted">Находок, требующих первоочередного внимания, нет.</p>'
            : `<ol class="risk-list">${(topRisks.length > 0
                  ? topRisks
                  : sortedFindings
              )
                  .slice(0, 5)
                  .map((finding) => {
                      const cvss = cvssInfo(finding);
                      const category = Object.hasOwn(
                          CATEGORY_LABELS,
                          finding.category
                      )
                          ? CATEGORY_LABELS[finding.category]
                          : "Прочее";
                      return `
            <li class="risk-item">
              <div class="risk-head">
                ${severityBadge(finding.severity)}
                <strong>${escapeHtml(
                    finding.title || finding.id || "без названия"
                )}</strong>
                <span class="muted">${escapeHtml(category)}</span>
                ${cvss ? `<span class="badge neutral">${escapeHtml(cvss.text)}</span>` : ""}
              </div>
              <p class="risk-impact">${escapeHtml(businessImpact(finding))}</p>
            </li>`;
                  })
                  .join("")}</ol>`;

    const actionsHtml = `<ol class="action-list">${actions
        .slice(0, 5)
        .map((action) => `<li>${escapeHtml(action)}</li>`)
        .join("")}</ol>`;

    const verdict =
        total === 0
            ? "Находок нет. Продолжайте регулярные проверки и ручной анализ критичных бизнес-сценариев."
            : `Находок всего: ${total}; критичных: ${counts.critical}; высоких: ${counts.high}. Первоочередного внимания требуют: ${priority}.`;

    const retestParts = [];

    if (retest) {
        retestParts.push(
            `Baseline: новых ${retest.counts?.new ?? 0}, открыто ${
                retest.counts?.open ?? 0
            }, регрессий ${retest.counts?.regressed ?? 0}, исправлено ${
                retest.counts?.fixed ?? 0
            }`
        );
    }
    if (diff) {
        retestParts.push(
            `с прошлого прогона: новых ${diff.counts?.added ?? 0}, открыто ${
                diff.counts?.persisting ?? 0
            }, исправлено ${diff.counts?.fixed ?? 0}`
        );
    }

    const retestLine =
        retestParts.length > 0
            ? `Повторная проверка — ${retestParts.join("; ")}.`
            : "Повторная проверка: baseline и предыдущий прогон не найдены, поэтому статусы изменений недоступны.";

    return `
  <section class="card section exec-summary">
    <h2>🧭 Executive summary</h2>
    <div class="exec-grid">
      <div class="exec-risk ${riskMeta.className}">
        <span class="exec-risk-label">Итоговая оценка</span>
        <strong>${escapeHtml(risk.label)}</strong>
        <p>${escapeHtml(risk.description)}</p>
      </div>
      <div class="exec-metrics">
        <div class="exec-metric"><strong>${counts.critical}</strong><span>critical</span></div>
        <div class="exec-metric"><strong>${counts.high}</strong><span>high</span></div>
        <div class="exec-metric"><strong>${counts.medium}</strong><span>medium</span></div>
        <div class="exec-metric"><strong>${counts.low + counts.info}</strong><span>low / info</span></div>
      </div>
    </div>
    <p class="exec-verdict">${escapeHtml(verdict)}</p>
    <p class="muted">${escapeHtml(retestLine)}</p>
    <p class="muted">Охват: ${escapeHtml(describeCoverage(summary))}.</p>
    <h3 class="exec-subtitle">Главные риски</h3>
    ${topRisksHtml}
    <h3 class="exec-subtitle">Что делать в первую очередь</h3>
    ${actionsHtml}
  </section>`;
}

export function renderReport(summary) {
    const findings = (Array.isArray(summary.findings) ? summary.findings : []).map(
        (finding) => redactFinding(finding)
    );
    const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };

    for (const finding of findings) {
        const severity = SEVERITY_META[finding.severity]
            ? finding.severity
            : "info";
        counts[severity] += 1;
    }

    const sortedFindings = [...findings].sort(
        (a, b) => severityRank(a.severity) - severityRank(b.severity)
    );

    const categoryCounts = CATEGORY_ORDER.map((category) =>
        findings.filter((finding) => (finding.category || "other") === category).length
    );

    const diff =
        summary.diff && typeof summary.diff === "object" ? summary.diff : null;
    const baselineRetest =
        summary.retest && typeof summary.retest === "object"
            ? summary.retest
            : null;
    const retestMap = baselineRetest
        ? buildBaselineStatusMap(baselineRetest)
        : buildRetestMap(diff);
    const hasRetestComparison = Boolean(baselineRetest || diff);

    const findingsHtml =
        sortedFindings.length === 0
            ? '<p class="muted">Находок не обнаружено.</p>'
            : sortedFindings
                  .map((finding) => {
                      const meta =
                          SEVERITY_META[finding.severity] || SEVERITY_META.info;
                      const remediation =
                          finding.remediation || finding.recommendation || "";
                      const cvss = cvssInfo(finding);
                      const retest = retestInfo(
                          finding,
                          retestMap,
                          hasRetestComparison
                      );
                      const modelBadges = [
                          finding.confidence
                              ? `<span class="badge neutral">Уверенность: ${escapeHtml(
                                    finding.confidence
                                )}</span>`
                              : "",
                          cvss
                              ? `<span class="badge neutral">${escapeHtml(
                                    cvss.text
                                )}</span>`
                              : "",
                      ].join("");
                      const evidenceHtml = renderFindingEvidence(finding);
                      const reproductionHtml = renderReproduction(finding);
                      const referencesHtml = renderFindingReferences(
                          finding.references
                      );
                      const remediationText =
                          String(remediation).trim() ||
                          "Рекомендация не указана — требуется ручная оценка.";
                      return `
        <div class="finding ${meta.className}">
          <div class="finding-meta">
            ${severityBadge(finding.severity)}
            <span class="finding-category">${escapeHtml(finding.category || "other")}</span>
            ${modelBadges}
            ${retestBadge(retest)}
          </div>
          <h3>${escapeHtml(finding.title)}</h3>
          <p class="impact"><span>Бизнес-влияние:</span> ${escapeHtml(
              businessImpact(finding)
          )}</p>
          <p class="evidence">${escapeHtml(finding.evidence)}</p>${evidenceHtml}${reproductionHtml}
          <p class="recommendation"><span>Рекомендация:</span> ${escapeHtml(
              remediationText
          )}</p>${referencesHtml}
        </div>`;
                  })
                  .join("");

    const diffHtml = diff
        ? `
      ${diff.previousRun ? `<p class="muted diff-source">Предыдущий прогон: ${escapeHtml(diff.previousRun)}</p>` : ""}
      <p class="muted">Статус retest: «Новая» — появилась в этом прогоне, «Открыта» — сохраняется, «Исправлена» — исчезла после прошлого прогона.</p>
      <div class="diff-grid">
        <div class="diff-card diff-added">
          <h3>🆕 Новые <span class="badge neutral">${escapeHtml(diff.counts?.added ?? 0)}</span></h3>
          ${renderDiffList(diff.added, "Новых находок нет.")}
        </div>
        <div class="diff-card diff-fixed">
          <h3>✅ Исчезли / исправлены <span class="badge neutral">${escapeHtml(diff.counts?.fixed ?? 0)}</span></h3>
          ${renderDiffList(diff.fixed, "Исчезнувших находок нет.")}
        </div>
        <div class="diff-card">
          <h3>♻️ Сохранились <span class="badge neutral">${escapeHtml(diff.counts?.persisting ?? 0)}</span></h3>
          ${renderDiffList(diff.persisting, "Сохранившихся находок нет.")}
        </div>
      </div>`
        : '<p class="muted">Предыдущий прогон не найден — сравнивать не с чем.</p>';

    const dnsAudit = summary.dnsAudit || {};
    const spf = dnsAudit.spf;
    const dmarc = dnsAudit.dmarc;
    const cnames = Array.isArray(dnsAudit.cnames) ? dnsAudit.cnames : [];

    const cnameRows =
        cnames.length === 0
            ? '<tr><td colspan="4" class="muted">Подозрительных CNAME не найдено</td></tr>'
            : cnames
                  .map((entry) => {
                      const chainText =
                          Array.isArray(entry.chain) && entry.chain.length > 0
                              ? entry.chain.filter(Boolean).join(" → ")
                              : "";
                      const reasonText =
                          entry.reason !== undefined &&
                          entry.reason !== null &&
                          entry.reason !== ""
                              ? String(entry.reason)
                              : "";
                      return `
        <tr>
          <td class="mono accent">${escapeHtml(entry.subdomain)}</td>
          <td class="mono">${escapeHtml(entry.cname)}${
              chainText
                  ? `<br><span class="hint">${escapeHtml(chainText)}</span>`
                  : ""
          }</td>
          <td>${escapeHtml(entry.provider)}</td>
          <td>${
              entry.takeoverRisk
                  ? '<span class="badge sev-critical">RISK</span>'
                  : '<span class="badge neutral">OK</span>'
          }${
              reasonText
                  ? ` <span class="hint">${escapeHtml(reasonText)}</span>`
                  : ""
          }</td>
        </tr>`;
                  })
                  .join("");

    const headerGroups = groupHeaders(summary.securityHeaders || []);
    const headerRows =
        headerGroups.length === 0
            ? '<tr><td colspan="3" class="muted">Заголовки не проверялись</td></tr>'
            : headerGroups
                  .map((group) => {
                      const complete = group.presentCount === group.total;
                      const missing = group.missingHosts.slice(0, 5).join(", ");
                      const suffix =
                          group.missingHosts.length > 5
                              ? ` и ещё ${group.missingHosts.length - 5}`
                              : "";
                      return `
        <tr>
          <td>
            <span class="mono">${escapeHtml(group.header)}</span>
            <span class="hint">${escapeHtml(group.description)}</span>
          </td>
          <td class="mono">${group.presentCount}/${group.total}</td>
          <td class="${complete ? "ok-text" : "risk-text"}">${
              complete ? "на всех хостах" : escapeHtml(missing + suffix)
          }</td>
        </tr>`;
                  })
                  .join("");

    const hosts = Array.isArray(summary.hosts) ? summary.hosts : [];
    const hostsSection =
        hosts.length === 0
            ? ""
            : `
    <div class="card span-2">
      <h2>🌐 Живые хосты</h2>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>URL</th>
              <th>STATUS</th>
              <th>TITLE</th>
              <th>TECH</th>
              <th>WEBSERVER</th>
              <th>CDN</th>
            </tr>
          </thead>
          <tbody class="mono">
            ${hosts
                .map(
                    (host) => `
            <tr>
              <td class="accent">${escapeHtml(host.url)}</td>
              <td class="warn-text">${escapeHtml(host.status)}</td>
              <td>${escapeHtml(host.title || "—")}</td>
              <td>${escapeHtml(
                  Array.isArray(host.tech)
                      ? host.tech.join(", ")
                      : host.tech || "—"
              )}</td>
              <td>${escapeHtml(host.webserver || "—")}</td>
              <td>${escapeHtml(host.cdn || "—")}</td>
            </tr>`
                )
                .join("")}
          </tbody>
        </table>
      </div>
    </div>`;

    const ports = Array.isArray(summary.openPorts) ? summary.openPorts : [];
    const portListText = (value) =>
        Array.isArray(value)
            ? value.map((item) => String(item)).join(", ")
            : value == null
              ? ""
              : String(value);
    const hasPortList = (value) =>
        Array.isArray(value) ? value.length > 0 : Boolean(value);
    const portsHaveDetails = ports.some(
        (port) => hasPortList(port?.hostnames) || hasPortList(port?.cpe)
    );
    const portDetailHeader = portsHaveDetails
        ? `
              <th>HOSTNAMES</th>
              <th>CPE</th>`
        : "";
    const portDetailCells = (port) =>
        portsHaveDetails
            ? `
          <td class="muted">${escapeHtml(portListText(port?.hostnames))}</td>
          <td class="muted">${escapeHtml(portListText(port?.cpe))}</td>`
            : "";
    const portRows =
        ports.length === 0
            ? `<tr><td colspan="${portsHaveDetails ? "6" : "4"}" class="muted">Открытые порты не найдены</td></tr>`
            : ports
                  .map(
                      (port) => `
        <tr>
          <td class="accent">${escapeHtml(port.ip)}</td>
          <td class="warn-text">${escapeHtml(port.port)}</td>
          <td>${escapeHtml(port.service)}</td>
          <td class="muted">${escapeHtml(port.product)} ${escapeHtml(port.version)}</td>${portDetailCells(port)}
        </tr>`
                  )
                  .join("");

    const fuzzResults = Array.isArray(summary.fuzzResults)
        ? summary.fuzzResults
        : [];
    const fuzzRows =
        fuzzResults.length === 0
            ? '<tr><td colspan="4" class="muted">Результатов фаззинга нет</td></tr>'
            : fuzzResults
                  .slice(0, 100)
                  .map(
                      (result) => `
        <tr>
          <td class="accent">${escapeHtml(result.url)}</td>
          <td class="warn-text">${escapeHtml(result.status)}</td>
          <td class="muted">${escapeHtml(result.length)}</td>
          <td class="muted">${escapeHtml(result.redirectLocation || "—")}</td>
        </tr>`
                  )
                  .join("");

    const jsSecrets = Array.isArray(summary.jsSecrets) ? summary.jsSecrets : [];
    const jsRows =
        jsSecrets.length === 0
            ? '<p class="muted">Скрытые токены или API-пути в JS-скриптах не обнаружены.</p>'
            : jsSecrets
                  .map(
                      (secret) => `
        <div class="secret">
          <span class="secret-type">[${escapeHtml(secret.type)}]</span>
          <span class="muted">${escapeHtml(redactUrl(secret.script))}</span>
          <div class="secret-value">${escapeHtml(
              (Array.isArray(secret.matches) ? secret.matches : [])
                  .map((match) => redactText(String(match)))
                  .join(", ")
          )}</div>
        </div>`
                  )
                  .join("");

    const jsEndpoints = Array.isArray(summary.jsEndpoints)
        ? summary.jsEndpoints
        : [];
    const jsEndpointRows =
        jsEndpoints.length === 0
            ? '<tr><td colspan="4" class="muted">Endpoint\'ы в JavaScript не обнаружены</td></tr>'
            : jsEndpoints
                  .slice(0, 150)
                  .map(
                      (endpoint) => `
        <tr>
          <td class="warn-text">${escapeHtml(endpoint.method || "—")}</td>
          <td class="mono accent">${escapeHtml(endpoint.url)}</td>
          <td class="mono">${escapeHtml(
              (endpoint.parameters || []).join(", ") || "—"
          )}</td>
          <td class="muted mono">${escapeHtml(endpoint.source || "—")}</td>
        </tr>`
                  )
                  .join("");

    const crawl =
        summary.crawl && typeof summary.crawl === "object" ? summary.crawl : null;
    const crawlForms = Array.isArray(crawl?.forms) ? crawl.forms : [];
    const crawlParameters = Array.isArray(crawl?.parameters)
        ? crawl.parameters
        : [];
    const crawlStats = crawl?.stats || {};

    const crawlFormsRows =
        crawlForms.length === 0
            ? '<tr><td colspan="4" class="muted">Формы не обнаружены</td></tr>'
            : crawlForms
                  .slice(0, 50)
                  .map((form) => {
                      const params = (form.parameters || [])
                          .map((parameter) =>
                              parameter.type && parameter.type !== "text"
                                  ? `${parameter.name}:${parameter.type}`
                                  : parameter.name
                          )
                          .join(", ");
                      return `
        <tr>
          <td class="mono">${escapeHtml(form.page || "—")}</td>
          <td class="mono accent">${escapeHtml(form.action || "—")}</td>
          <td class="warn-text">${escapeHtml(form.method || "GET")}</td>
          <td class="mono">${escapeHtml(params || "—")}</td>
        </tr>`;
                  })
                  .join("");

    const crawlParametersHtml =
        crawlParameters.length === 0
            ? '<p class="muted">Query-параметры не обнаружены.</p>'
            : crawlParameters
                  .slice(0, 40)
                  .map(
                      (entry) => `
        <div class="record">
          <div class="record-head">
            <span class="mono">${escapeHtml(entry.url)}</span>
            <span class="badge neutral">${escapeHtml(
                String((entry.names || []).length)
            )}</span>
          </div>
          <p class="mono">${escapeHtml((entry.names || []).join(", "))}</p>
        </div>`
                  )
                  .join("");

    const crawlDisallow = Array.isArray(crawl?.robots?.disallow)
        ? crawl.robots.disallow
              .map((path) => String(path ?? "").trim())
              .filter(Boolean)
              .slice(0, 50)
        : [];
    const crawlDisallowHtml =
        crawlDisallow.length === 0
            ? ""
            : `
      <h3 style="margin-top: 1rem;">robots.txt: запрещённые пути (Disallow)</h3>
      <p class="muted">Владелец сайта считает эти пути чувствительными и закрыл их от краулеров. robots.txt не защищает от прямого доступа — проверьте пути вручную.</p>
      <ul class="mono">${crawlDisallow
          .map((path) => `<li>${escapeHtml(path)}</li>`)
          .join("")}</ul>`;

    let crawlHtml = '<p class="muted">Краулер не запускался.</p>';
    if (crawl) {
        const robots = crawl.robots || {};
        const robotsText = robots.fetched
            ? `robots.txt: ${escapeHtml(robots.status ?? "—")}, запретов: ${
                  (robots.disallow || []).length
              }`
            : "robots.txt не найден";
        crawlHtml = `
      <p class="muted">
        Страниц: <strong>${escapeHtml(String(crawlStats.pagesFetched ?? 0))}</strong>
        · ссылок: <strong>${escapeHtml(String(crawlStats.linksFound ?? 0))}</strong>
        · форм: <strong>${escapeHtml(String(crawlStats.formsFound ?? 0))}</strong>
        · параметров: <strong>${escapeHtml(String(crawlStats.parametersFound ?? 0))}</strong>
        · ${robotsText}
      </p>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>СТРАНИЦА</th>
              <th>ACTION</th>
              <th>МЕТОД</th>
              <th>ПАРАМЕТРЫ</th>
            </tr>
          </thead>
          <tbody class="mono">${crawlFormsRows}</tbody>
        </table>
      </div>
      <h3 style="margin-top: 1rem;">Query-параметры</h3>
      ${crawlParametersHtml}${crawlDisallowHtml}`;
    }

    const api =
        summary.api && typeof summary.api === "object" ? summary.api : null;
    const apiStats = api?.stats || {};
    const openapiSpecs = Array.isArray(api?.openapi) ? api.openapi : [];
    const graphqlEndpoints = Array.isArray(api?.graphql) ? api.graphql : [];
    const apiEndpoints = Array.isArray(api?.endpoints) ? api.endpoints : [];

    const openapiRows =
        openapiSpecs.length === 0
            ? '<tr><td colspan="7" class="muted">OpenAPI/Swagger не обнаружен</td></tr>'
            : openapiSpecs
                  .slice(0, 20)
                  .map((spec) => {
                      const security = (spec.securitySchemes || [])
                          .map((scheme) => scheme.name)
                          .join(", ");
                      return `
        <tr>
          <td class="mono accent">${escapeHtml(spec.url || "—")}</td>
          <td>${escapeHtml(
              [spec.title, spec.version].filter(Boolean).join(" ") || "—"
          )}</td>
          <td class="mono">${escapeHtml(spec.specVersion || "—")}</td>
          <td>${escapeHtml(String(spec.stats?.paths ?? 0))}</td>
          <td>${escapeHtml(String(spec.stats?.operations ?? 0))}</td>
          <td class="mono">${escapeHtml(security || "—")}</td>
          <td class="mono">${escapeHtml(spec.source || "—")}</td>
        </tr>`;
                  })
                  .join("");

    const graphqlHasSource = graphqlEndpoints.some(
        (endpoint) =>
            endpoint &&
            endpoint.source !== undefined &&
            endpoint.source !== null
    );
    const graphqlRows =
        graphqlEndpoints.length === 0
            ? '<tr><td colspan="5" class="muted">GraphQL не обнаружен</td></tr>'
            : graphqlEndpoints
                  .slice(0, 20)
                  .map(
                      (endpoint) => `
        <tr>
          <td class="mono accent">${escapeHtml(endpoint.url || "—")}</td>
          <td>${
              endpoint.introspection
                  ? '<span class="badge sev-low">включён</span>'
                  : '<span class="badge neutral">выключен</span>'
          }</td>
          <td class="mono">${escapeHtml(endpoint.queryType || "—")}</td>
          <td>${escapeHtml(
              String((endpoint.queries || []).length)
          )} / ${escapeHtml(String((endpoint.mutations || []).length))}</td>
          <td>${escapeHtml(String(endpoint.types ?? 0))}</td>${
              graphqlHasSource
                  ? `\n          <td class="muted mono">${escapeHtml(
                        endpoint.source || "—"
                    )}</td>`
                  : ""
          }
        </tr>`
                  )
                  .join("");

    const apiEndpointRows =
        apiEndpoints.length === 0
            ? '<tr><td colspan="5" class="muted">Endpoint\'ы не проверялись</td></tr>'
            : apiEndpoints
                  .slice(0, 60)
                  .map(
                      (endpoint) => `
        <tr>
          <td class="mono accent">${escapeHtml(endpoint.url || "—")}</td>
          <td class="muted">${escapeHtml(endpoint.source || "—")}</td>
          <td class="mono">${escapeHtml(String(endpoint.status ?? "—"))}</td>
          <td class="warn-text">${escapeHtml(
              (endpoint.methods || []).join(", ") || "—"
          )}</td>
          <td class="mono">${escapeHtml(
              endpoint.json ? "JSON" : endpoint.contentType || "—"
          )}</td>
        </tr>`
                  )
                  .join("");

    let apiHtml = '<p class="muted">API discovery не запускался.</p>';
    if (api) {
        apiHtml = `
      <p class="muted">
        OpenAPI/Swagger: <strong>${escapeHtml(
            String(apiStats.specsFound ?? 0)
        )}</strong>
        · GraphQL: <strong>${escapeHtml(
            String(apiStats.graphqlFound ?? 0)
        )}</strong>
        (introspection: <strong>${escapeHtml(
            String(apiStats.graphqlIntrospection ?? 0)
        )}</strong>)
        · endpoint'ов проверено: <strong>${escapeHtml(
            String(apiStats.endpointsProbed ?? 0)
        )}</strong>
      </p>
      <h3 style="margin-top: 1rem;">OpenAPI / Swagger</h3>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>URL</th>
              <th>СХЕМА</th>
              <th>ВЕРСИЯ</th>
              <th>ПУТИ</th>
              <th>ОПЕРАЦИИ</th>
              <th>SECURITY</th>
              <th>ИСТОЧНИК</th>
            </tr>
          </thead>
          <tbody class="mono">${openapiRows}</tbody>
        </table>
      </div>
      <h3 style="margin-top: 1rem;">GraphQL</h3>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>URL</th>
              <th>INTROSPECTION</th>
              <th>QUERY TYPE</th>
              <th>QUERIES / MUTATIONS</th>
              <th>ТИПЫ</th>${
                  graphqlHasSource ? "\n              <th>ИСТОЧНИК</th>" : ""
              }
            </tr>
          </thead>
          <tbody class="mono">${graphqlRows}</tbody>
        </table>
      </div>
      <h3 style="margin-top: 1rem;">Проверенные API-кандидаты</h3>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>URL</th>
              <th>ИСТОЧНИК</th>
              <th>STATUS</th>
              <th>МЕТОДЫ</th>
              <th>ОТВЕТ</th>
            </tr>
          </thead>
          <tbody class="mono">${apiEndpointRows}</tbody>
        </table>
      </div>`;
    }

    const tech =
        summary.tech && typeof summary.tech === "object" ? summary.tech : null;
    const techStats = tech?.stats || {};
    const techComponents = Array.isArray(tech?.components)
        ? tech.components
        : [];
    const techAdvisories = Array.isArray(tech?.advisories)
        ? tech.advisories
        : [];
    const techChunks = Array.isArray(tech?.chunks) ? tech.chunks : [];
    const techManifests = Array.isArray(tech?.manifests)
        ? tech.manifests
        : [];
    const npmVulnerabilities = Array.isArray(tech?.npm?.vulnerabilities)
        ? tech.npm.vulnerabilities
        : [];
    const nextData = tech?.next || null;
    const npmSeverity = (value) =>
        String(value || "").toLowerCase() === "moderate"
            ? "medium"
            : String(value || "info").toLowerCase();

    const techComponentRows =
        techComponents.length === 0
            ? '<tr><td colspan="4" class="muted">Компоненты не обнаружены</td></tr>'
            : techComponents
                  .slice(0, 80)
                  .map(
                      (component) => `
        <tr>
          <td>${escapeHtml(component.name || "—")}</td>
          <td class="mono">${escapeHtml(component.version || "—")}</td>
          <td class="muted mono">${escapeHtml(component.source || "—")}</td>
          <td>${escapeHtml(component.confidence || "—")}</td>
        </tr>`
                  )
                  .join("");

    const techManifestRows =
        techManifests.length === 0
            ? '<tr><td colspan="4" class="muted">Манифесты не обнаружены</td></tr>'
            : techManifests
                  .slice(0, 20)
                  .map(
                      (manifest) => `
        <tr>
          <td class="mono accent">${escapeHtml(manifest.url || "—")}</td>
          <td>${escapeHtml(manifest.type || "—")}</td>
          <td class="mono">${escapeHtml(String(manifest.status ?? "—"))}</td>
          <td>${escapeHtml(String(manifest.chunks ?? 0))}</td>
        </tr>`
                  )
                  .join("");

    const techChunkRows =
        techChunks.length === 0
            ? '<tr><td colspan="3" class="muted">JS-чанки не обнаружены</td></tr>'
            : techChunks
                  .slice(0, 40)
                  .map(
                      (chunk) => `
        <tr>
          <td class="mono">${escapeHtml(chunk.file || "—")}</td>
          <td class="mono accent">${escapeHtml(chunk.url || "—")}</td>
          <td class="muted">${escapeHtml(chunk.source || "—")}</td>
        </tr>`
                  )
                  .join("");

    const techAdvisoryRows =
        techAdvisories.length === 0
            ? '<tr><td colspan="5" class="muted">Совпадений с офлайн-кэшем нет</td></tr>'
            : techAdvisories
                  .slice(0, 50)
                  .map(
                      (match) => `
        <tr>
          <td>${escapeHtml(match.component?.name || "—")}</td>
          <td class="mono">${escapeHtml(match.component?.version || "—")}</td>
          <td class="mono">${escapeHtml(match.advisoryId || "—")}</td>
          <td>${severityBadge(match.severity)}</td>
          <td class="muted">${escapeHtml(match.summary || "—")}</td>
        </tr>`
                  )
                  .join("");

    const npmRows =
        npmVulnerabilities.length === 0
            ? '<tr><td colspan="5" class="muted">Уязвимых зависимостей нет</td></tr>'
            : npmVulnerabilities
                  .slice(0, 50)
                  .map((vuln) => {
                      const fix =
                          vuln.fixAvailable === true
                              ? "audit fix"
                              : vuln.fixAvailable?.version
                                ? `${vuln.fixAvailable.name || vuln.name}@${vuln.fixAvailable.version}`
                                : "—";
                      return `
        <tr>
          <td>${escapeHtml(vuln.name || "—")}</td>
          <td class="mono">${escapeHtml(vuln.version || "—")}</td>
          <td>${severityBadge(npmSeverity(vuln.severity))}</td>
          <td class="mono">${escapeHtml(fix)}</td>
          <td class="muted">${escapeHtml(
              (vuln.titles || []).join("; ") || vuln.range || "—"
          )}</td>
        </tr>`;
                  })
                  .join("");

    let techHtml = '<p class="muted">Инвентарь технологий не собирался.</p>';
    if (tech) {
        const nextText = nextData
            ? `<p class="muted">Next.js build: <span class="mono">${escapeHtml(
                  nextData.buildId || "—"
              )}</span>, page: <span class="mono">${escapeHtml(
                  nextData.page || "—"
              )}</span></p>`
            : "";
        const npmError = tech.npm?.error
            ? `<p class="risk-text">npm audit: <span class="mono">${escapeHtml(
                  tech.npm.error
              )}</span></p>`
            : "";
        techHtml = `
      <p class="muted">
        Компонентов: <strong>${escapeHtml(
            String(techStats.components ?? 0)
        )}</strong>
        (с версией: <strong>${escapeHtml(
            String(techStats.versionedComponents ?? 0)
        )}</strong>)
        · чанков: <strong>${escapeHtml(String(techStats.chunks ?? 0))}</strong>
        · advisories: <strong>${escapeHtml(
            String(techStats.advisories ?? 0)
        )}</strong>
        · npm-уязвимостей: <strong>${escapeHtml(
            String(techStats.npmVulnerabilities ?? 0)
        )}</strong>
      </p>
      ${nextText}
      <h3 style="margin-top: 1rem;">Компоненты</h3>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>КОМПОНЕНТ</th>
              <th>ВЕРСИЯ</th>
              <th>ИСТОЧНИК</th>
              <th>УВЕРЕННОСТЬ</th>
            </tr>
          </thead>
          <tbody>${techComponentRows}</tbody>
        </table>
      </div>
      <h3 style="margin-top: 1rem;">JS-чанки и манифесты</h3>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>URL</th>
              <th>ТИП</th>
              <th>STATUS</th>
              <th>ЧАНКОВ</th>
            </tr>
          </thead>
          <tbody class="mono">${techManifestRows}</tbody>
        </table>
      </div>
      <div class="table-wrap" style="margin-top: 0.75rem;">
        <table>
          <thead>
            <tr>
              <th>ФАЙЛ</th>
              <th>URL</th>
              <th>ИСТОЧНИК</th>
            </tr>
          </thead>
          <tbody class="mono">${techChunkRows}</tbody>
        </table>
      </div>
      <h3 style="margin-top: 1rem;">Advisories (CVE/OSV)</h3>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>КОМПОНЕНТ</th>
              <th>ВЕРСИЯ</th>
              <th>ADVISORY</th>
              <th>УРОВЕНЬ</th>
              <th>ОПИСАНИЕ</th>
            </tr>
          </thead>
          <tbody>${techAdvisoryRows}</tbody>
        </table>
      </div>
      ${npmError}
      <h3 style="margin-top: 1rem;">npm audit</h3>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>ПАКЕТ</th>
              <th>ВЕРСИЯ</th>
              <th>УРОВЕНЬ</th>
              <th>ИСПРАВЛЕНИЕ</th>
              <th>ОПИСАНИЕ</th>
            </tr>
          </thead>
          <tbody>${npmRows}</tbody>
        </table>
      </div>`;
    }

    const tls = summary.tls;
    let tlsHtml =
        '<p class="muted">TLS-соединение не проверялось.</p>';
    if (tls) {
        tlsHtml = tls.valid
            ? '<p class="ok-text">Сертификат валиден.</p>'
            : `<p class="risk-text">Ошибка проверки: <span class="mono">${escapeHtml(
                  tls.error || "unknown"
              )}</span></p>`;
    }

    const certSubdomains = Array.isArray(summary.certSubdomains)
        ? summary.certSubdomains.filter(Boolean)
        : [];
    const certSubdomainsSection =
        certSubdomains.length === 0
            ? ""
            : `
    <div class="card span-2">
      <h2>🧾 SAN-кандидаты (${escapeHtml(certSubdomains.length)})</h2>
      <p class="muted">Имена из SAN сертификатов в пределах scope; в этом прогоне автоматически не проверяются.</p>
      <ul class="mono">
        ${certSubdomains
            .map((name) => `<li>${escapeHtml(name)}</li>`)
            .join("")}
      </ul>
    </div>`;

    const tlsHosts = Array.isArray(summary.tlsHosts) ? summary.tlsHosts : [];
    const tlsRows =
        tlsHosts.length === 0
            ? '<tr><td colspan="5" class="muted">TLS по хостам не проверялся</td></tr>'
            : tlsHosts
                  .map((entry) => {
                      const status = entry.valid
                          ? '<span class="badge status-ok">OK</span>'
                          : '<span class="badge status-critical">ERROR</span>';
                      const issuer =
                          [entry.issuer, entry.protocol]
                              .filter(Boolean)
                              .join(" · ") || "—";
                      const weakProtocols = Array.isArray(entry.weakProtocols)
                          ? entry.weakProtocols.filter(Boolean)
                          : [];
                      const weakHtml =
                          weakProtocols.length > 0
                              ? `<br><span class="risk-text">Weak: ${escapeHtml(
                                    weakProtocols.join(", ")
                                )}</span>`
                              : "";
                      const expires = entry.validTo
                          ? `${formatDate(entry.validTo)}${
                                Number.isFinite(entry.daysRemaining)
                                    ? ` (${entry.daysRemaining} дн.)`
                                    : ""
                            }`
                          : "—";
                      return `
        <tr>
          <td class="mono accent">${escapeHtml(entry.host)}</td>
          <td>${status}</td>
          <td>${escapeHtml(issuer)}${weakHtml}</td>
          <td class="mono">${escapeHtml(expires)}</td>
          <td class="mono ${entry.valid ? "muted" : "risk-text"}">${escapeHtml(
                          entry.valid ? entry.subject || "—" : entry.error || "unknown"
                      )}</td>
        </tr>`;
                  })
                  .join("");

    const domain = escapeHtml(summary.domain);
    const timestamp = escapeHtml(summary.timestamp);
    const cmsDetails = Array.isArray(summary.cmsDetails)
        ? summary.cmsDetails
        : [];
    const cmsDetailsBlock =
        cmsDetails.length > 0
            ? `
      <p class="muted">CMS-признаки: ${cmsDetails
          .map(
              (entry) =>
                  `<strong>${escapeHtml(entry?.name ?? "")}</strong> ` +
                  `(${escapeHtml(entry?.source ?? "—")}, ${escapeHtml(
                      entry?.confidence ?? "—"
                  )})`
          )
          .join(" · ")}</p>`
            : "";

    return `<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Pentest Dashboard: ${domain}</title>
  <style>
    :root { color-scheme: dark; }
    * { box-sizing: border-box; }
    body {
      margin: 0 auto;
      padding: 2.5rem 1.5rem;
      max-width: 80rem;
      background: #0f172a;
      color: #f8fafc;
      font: 16px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif;
    }
    h1, h2, h3, p { margin: 0; }
    h1 { font-size: 1.9rem; color: #34d399; display: flex; align-items: center; gap: .5rem; }
    h2 { font-size: 1.2rem; margin-bottom: 1rem; }
    h3 { font-size: 1rem; }
    a { color: #7dd3fc; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: .8rem; }
    .muted { color: #94a3b8; font-size: .875rem; }
    .hint { display: block; color: #64748b; font-size: .75rem; }
    .accent { color: #a5b4fc; }
    .ok-text { color: #34d399; }
    .warn-text { color: #fbbf24; }
    .risk-text { color: #fb7185; }
    .page-header {
      display: flex; flex-wrap: wrap; justify-content: space-between;
      align-items: flex-start; gap: 1rem;
      margin-bottom: 2rem; padding-bottom: 1.5rem; border-bottom: 1px solid #334155;
    }
    .page-header p { color: #94a3b8; margin-top: .25rem; }
    .page-header p strong { color: #fff; font-family: ui-monospace, monospace; }
    .stamp {
      display: inline-block; padding: .5rem 1rem; border: 1px solid #334155;
      border-radius: 999px; background: #1e293b; color: #cbd5e1; font-size: .75rem;
      font-family: ui-monospace, monospace;
    }
    .card {
      background: #1e293b; border: 1px solid #334155; border-radius: .75rem; padding: 1.5rem;
    }
    .stats { display: grid; grid-template-columns: repeat(2, 1fr); gap: 1rem; margin-bottom: 2rem; }
    .stat { text-align: center; border-left: 4px solid; padding: 1rem; }
    .stat-label { color: #94a3b8; font-size: .7rem; text-transform: uppercase; letter-spacing: .08em; }
    .stat-value { font-size: 1.9rem; font-weight: 700; margin-top: .25rem; }
    .stat.critical { border-color: #f43f5e; } .stat.critical .stat-value { color: #fb7185; }
    .stat.high { border-color: #f59e0b; } .stat.high .stat-value { color: #fbbf24; }
    .stat.medium { border-color: #6366f1; } .stat.medium .stat-value { color: #818cf8; }
    .stat.low { border-color: #10b981; } .stat.low .stat-value { color: #34d399; }
    .charts { display: grid; grid-template-columns: 1fr; gap: 1.5rem; margin-bottom: 2rem; }
    .chart-title { font-size: 1.05rem; font-weight: 600; margin-bottom: 1rem; }
    .donut-wrap { display: flex; flex-wrap: wrap; align-items: center; gap: 1.5rem; }
    .donut { position: relative; width: 9rem; height: 9rem; flex: none; }
    .donut svg { width: 100%; height: 100%; }
    .donut-center {
      position: absolute; inset: 0; display: flex; flex-direction: column;
      align-items: center; justify-content: center; pointer-events: none;
    }
    .donut-center strong { font-size: 1.6rem; line-height: 1.1; }
    .donut-center span { color: #94a3b8; font-size: .7rem; }
    .legend { list-style: none; margin: 0; padding: 0; display: grid; gap: .35rem; }
    .legend li { display: flex; align-items: center; gap: .5rem; font-size: .8rem; color: #cbd5e1; }
    .legend-dot { width: .6rem; height: .6rem; border-radius: 999px; }
    .legend-value { margin-left: auto; padding-left: 1rem; color: #94a3b8; font-family: ui-monospace, monospace; }
    .bar-row { display: grid; grid-template-columns: minmax(7rem, 11rem) 1fr 2rem; align-items: center; gap: .65rem; margin-bottom: .5rem; }
    .bar-label { color: #cbd5e1; font-size: .8rem; }
    .bar-track { height: .55rem; border-radius: 999px; background: #0f172a; overflow: hidden; }
    .bar-fill { display: block; height: 100%; border-radius: inherit; background: #38bdf8; min-width: 0; }
    .bar-value { color: #94a3b8; font-family: ui-monospace, monospace; font-size: .8rem; text-align: right; }
    .section { margin-bottom: 2rem; }
    .diff-source { margin-top: -.5rem; margin-bottom: .75rem; }
    .diff-grid { display: grid; grid-template-columns: 1fr; gap: .75rem; }
    .diff-card { background: #0f172a99; border: 1px solid #1e293b; border-radius: .5rem; padding: .75rem; }
    .diff-card.diff-added { border-color: rgba(244, 63, 94, .35); }
    .diff-card.diff-fixed { border-color: rgba(16, 185, 129, .35); }
    .diff-card.diff-regressed { border-color: rgba(244, 63, 94, .45); }
    .diff-card h3 { font-size: .85rem; margin-bottom: .5rem; display: flex; align-items: center; gap: .4rem; }
    .diff-list { list-style: none; margin: 0; padding: 0; display: grid; gap: .4rem; }
    .diff-list li { font-size: .75rem; line-height: 1.4; }
    .diff-title { color: #e2e8f0; }
    .diff-evidence { display: block; color: #64748b; font-family: ui-monospace, monospace; font-size: .68rem; overflow-wrap: anywhere; }
    .exec-grid { display: grid; grid-template-columns: 1fr; gap: 1rem; margin-bottom: 1rem; }
    .exec-risk { border: 1px solid #334155; border-left: 4px solid #64748b; border-radius: .5rem; padding: 1rem; background: #0f172a99; }
    .exec-risk.sev-critical { border-left-color: #f43f5e; }
    .exec-risk.sev-high { border-left-color: #f59e0b; }
    .exec-risk.sev-medium { border-left-color: #6366f1; }
    .exec-risk.sev-low { border-left-color: #0ea5e9; }
    .exec-risk.sev-info { border-left-color: #10b981; }
    .exec-risk-label { display: block; color: #94a3b8; font-size: .7rem; text-transform: uppercase; letter-spacing: .08em; margin-bottom: .25rem; }
    .exec-risk strong { display: block; font-size: 1.5rem; color: #f8fafc; margin-bottom: .25rem; }
    .exec-risk p { color: #cbd5e1; font-size: .85rem; }
    .exec-metrics { display: grid; grid-template-columns: repeat(2, 1fr); gap: .5rem; }
    .exec-metric { background: #0f172a99; border: 1px solid #1e293b; border-radius: .5rem; padding: .75rem; text-align: center; }
    .exec-metric strong { display: block; font-size: 1.35rem; color: #f8fafc; }
    .exec-metric span { color: #94a3b8; font-size: .68rem; text-transform: uppercase; letter-spacing: .04em; }
    .exec-verdict { color: #e2e8f0; font-size: .9rem; margin-bottom: .25rem; }
    .exec-subtitle { margin: 1.25rem 0 .5rem; }
    .risk-list, .action-list { margin: 0; padding-left: 1.25rem; display: grid; gap: .5rem; }
    .risk-item { padding: .5rem .6rem; border-left: 2px solid #334155; background: #0f172a99; }
    .risk-head { display: flex; flex-wrap: wrap; align-items: center; gap: .4rem; }
    .risk-head strong { color: #f1f5f9; font-size: .88rem; }
    .risk-impact { margin-top: .25rem; color: #94a3b8; font-size: .78rem; }
    .action-list li { color: #cbd5e1; font-size: .82rem; }
    .finding { background: #1e293b; border: 1px solid #334155; border-left: 4px solid #64748b; border-radius: .75rem; padding: 1rem; margin-bottom: .75rem; }
    .finding.sev-critical { border-left-color: #f43f5e; }
    .finding.sev-high { border-left-color: #f59e0b; }
    .finding.sev-medium { border-left-color: #6366f1; }
    .finding.sev-low { border-left-color: #0ea5e9; }
    .finding.sev-info { border-left-color: #10b981; }
    .finding-meta { display: flex; align-items: center; gap: .5rem; margin-bottom: .5rem; }
    .finding-category { color: #64748b; font-size: .72rem; font-family: ui-monospace, monospace; }
    .evidence { margin-top: .5rem; color: #94a3b8; font-family: ui-monospace, monospace; font-size: .75rem; overflow-wrap: anywhere; }
    .evidence-block { margin-top: .6rem; border: 1px solid #334155; border-radius: .5rem; background: #0f172a99; }
    .evidence-block > summary { cursor: pointer; padding: .45rem .65rem; color: #cbd5e1; font-size: .75rem; font-weight: 600; }
    .evidence-item { padding: 0 .65rem .55rem; }
    .evidence-label { display: block; color: #64748b; font-family: ui-monospace, monospace; font-size: .65rem; text-transform: uppercase; letter-spacing: .04em; margin-bottom: .2rem; }
    .evidence-pre { margin: 0; color: #cbd5e1; font-family: ui-monospace, monospace; font-size: .7rem; line-height: 1.45; white-space: pre-wrap; overflow-wrap: anywhere; }
    .screenshot { margin: 0 .65rem .65rem; }
    .screenshot img { max-width: 100%; border: 1px solid #334155; border-radius: .35rem; display: block; }
    .screenshot figcaption { margin-top: .2rem; color: #64748b; font-size: .68rem; }
    .impact { margin-top: .4rem; color: #cbd5e1; font-size: .8rem; }
    .impact span { color: #64748b; }
    .recommendation { margin-top: .5rem; color: #cbd5e1; font-size: .8rem; }
    .recommendation span { color: #64748b; }
    .repro-block { margin-top: .6rem; border: 1px solid #334155; border-radius: .5rem; background: #0f172a99; }
    .repro-block > summary { cursor: pointer; padding: .45rem .65rem; color: #cbd5e1; font-size: .75rem; font-weight: 600; }
    .repro-steps { margin: 0; padding: 0 .9rem .65rem 1.8rem; display: grid; gap: .45rem; }
    .repro-steps li { color: #cbd5e1; font-size: .75rem; }
    .repro-label { display: block; color: #94a3b8; font-size: .68rem; margin-bottom: .15rem; }
    .repro-pre { margin: 0; color: #cbd5e1; font-family: ui-monospace, monospace; font-size: .7rem; line-height: 1.45; white-space: pre-wrap; overflow-wrap: anywhere; }
    .references { margin-top: .5rem; color: #94a3b8; font-size: .75rem; }
    .references span { color: #64748b; }
    .references ul { margin: .2rem 0 0; padding-left: 1.1rem; }
    .references li { overflow-wrap: anywhere; }
    .badge { display: inline-block; padding: .1rem .5rem; border-radius: .25rem; font-size: .7rem; font-weight: 700; }
    .badge.sev-critical { background: rgba(244, 63, 94, .2); color: #fda4af; }
    .badge.sev-high { background: rgba(245, 158, 11, .2); color: #fcd34d; }
    .badge.sev-medium { background: rgba(99, 102, 241, .2); color: #a5b4fc; }
    .badge.sev-low { background: rgba(14, 165, 233, .2); color: #7dd3fc; }
    .badge.sev-info { background: rgba(16, 185, 129, .2); color: #6ee7b7; }
    .badge.status-ok { background: rgba(16, 185, 129, .2); color: #34d399; }
    .badge.status-warning { background: rgba(245, 158, 11, .2); color: #fbbf24; }
    .badge.status-critical { background: rgba(244, 63, 94, .2); color: #fb7185; }
    .badge.retest-new { background: rgba(14, 165, 233, .2); color: #7dd3fc; }
    .badge.retest-open { background: rgba(245, 158, 11, .2); color: #fcd34d; }
    .badge.retest-fixed { background: rgba(16, 185, 129, .2); color: #6ee7b7; }
    .badge.retest-regressed { background: rgba(244, 63, 94, .2); color: #fda4af; }
    .badge.retest-unknown { background: #334155; color: #cbd5e1; }
    .neutral { background: #334155; color: #cbd5e1; }
    .grid { display: grid; grid-template-columns: 1fr; gap: 1.5rem; }
    .span-2 { grid-column: 1 / -1; }
    .record { background: #0f172a99; border: 1px solid #1e293b; border-radius: .5rem; padding: .75rem; margin-bottom: .75rem; }
    .record-head { display: flex; justify-content: space-between; align-items: center; gap: .5rem; margin-bottom: .25rem; }
    .record p { color: #94a3b8; font-family: ui-monospace, monospace; font-size: .72rem; overflow-wrap: anywhere; }
    .table-wrap { overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; text-align: left; font-size: .8rem; }
    th { padding: .5rem 0; border-bottom: 1px solid #334155; color: #94a3b8; font-family: ui-monospace, monospace; font-size: .68rem; }
    td { padding: .5rem .5rem .5rem 0; border-bottom: 1px solid #1e293b; overflow-wrap: anywhere; }
    tbody tr:last-child td { border-bottom: 0; }
    .secret { background: #0f172a99; border: 1px solid #1e293b; border-radius: .5rem; padding: .75rem; margin-bottom: .75rem; font-family: ui-monospace, monospace; font-size: .75rem; }
    .secret-type { color: #fb7185; font-weight: 700; }
    .secret-value { margin-top: .5rem; padding: .5rem; border-radius: .35rem; background: #020617; color: #e2e8f0; overflow-wrap: anywhere; }
    footer { margin-top: 2rem; color: #475569; font-size: .72rem; text-align: center; }
    @media (min-width: 768px) {
      body { padding: 2.5rem; }
      .stats { grid-template-columns: repeat(4, 1fr); }
      .charts { grid-template-columns: 1fr 1fr; }
      .diff-grid { grid-template-columns: repeat(3, 1fr); }
      .exec-grid { grid-template-columns: 1.4fr 1fr; align-items: stretch; }
      .exec-metrics { grid-template-columns: repeat(4, 1fr); }
      .grid { grid-template-columns: 1fr 1fr; }
      .span-2 { grid-column: 1 / -1; }
    }
    @media print {
      body { background: #fff; color: #0f172a; max-width: none; }
      .card, .finding, .record, .secret, .exec-risk, .exec-metric, .risk-item, .repro-block { background: #fff; border-color: #cbd5e1; }
      .muted, .hint, .bar-label, .bar-value, .legend li, .risk-impact { color: #475569; }
      .exec-risk strong, .exec-metric strong, .exec-verdict, .risk-head strong, .action-list li { color: #0f172a; }
      .bar-track { background: #e2e8f0; }
      .secret-value { background: #f1f5f9; color: #0f172a; }
    }
  </style>
</head>
<body>

  <header class="page-header">
    <div>
      <h1><span aria-hidden="true">🛡️</span> Дашборд безопасности</h1>
      <p>Целевой домен: <strong>${domain}</strong></p>
      <p>Стек: <strong>${escapeHtml(summary.cms)}</strong> · Сервер: <strong>${escapeHtml(
          summary.server
      )}</strong></p>${cmsDetailsBlock}
    </div>
    <span class="stamp">Сгенерировано: ${timestamp}</span>
  </header>

  ${renderExecutiveSummary({ summary, counts, sortedFindings, diff, retest: baselineRetest })}

  <div class="stats">
    <div class="card stat critical">
      <div class="stat-label">Critical</div>
      <div class="stat-value">${counts.critical}</div>
    </div>
    <div class="card stat high">
      <div class="stat-label">High</div>
      <div class="stat-value">${counts.high}</div>
    </div>
    <div class="card stat medium">
      <div class="stat-label">Medium</div>
      <div class="stat-value">${counts.medium}</div>
    </div>
    <div class="card stat low">
      <div class="stat-label">Low / Info</div>
      <div class="stat-value">${counts.low + counts.info}</div>
    </div>
  </div>

  <div class="charts">
    <div class="card">
      <h2 class="chart-title">📊 Распределение по критичности</h2>
      <div class="donut-wrap">${severityChart(counts)}</div>
    </div>
    <div class="card">
      <h2 class="chart-title">📈 Находки по категориям</h2>
      ${categoryChart(categoryCounts)}
    </div>
  </div>

  <section class="card section">
    <h2>🧾 Находки (${sortedFindings.length})</h2>
    ${findingsHtml}
  </section>

  ${
      baselineRetest
          ? `<section class="card section">
    <h2>🎯 Ретест по baseline</h2>
    ${renderBaselineRetest(baselineRetest)}
  </section>`
          : ""
  }

  <section class="card section">
    <h2>🔄 Динамика с прошлого прогона</h2>
    ${diffHtml}
  </section>

  <div class="grid">
    <div class="card">
      <h2>📧 Почтовая безопасность (DNS)</h2>
      <div class="record">
        <div class="record-head">
          <span class="mono">SPF Record</span>
          ${dnsStatusBadge(spf?.status)}
        </div>
        <p>${escapeHtml(spf?.detail || "Запись отсутствует")}</p>
        ${renderDnsMeta([["DNS-lookup", spf?.lookups]])}
      </div>
      <div class="record">
        <div class="record-head">
          <span class="mono">DMARC Record</span>
          ${dnsStatusBadge(dmarc?.status)}
        </div>
        <p>${escapeHtml(dmarc?.detail || "Запись отсутствует")}</p>
        ${renderDnsMeta([
            ["policy", dmarc?.policy],
            ["pct", dmarc?.pct],
            ["rua", dmarc?.rua],
        ])}
      </div>
      ${renderDnsRecord("CAA Record", dnsAudit.caa)}
      ${renderDnsRecord("MTA-STS Record", dnsAudit.mtaSts)}
      ${renderDnsRecord("TLS-RPT Record", dnsAudit.tlsRpt)}
      <div class="record">
        <div class="record-head"><span class="mono">TLS</span></div>
        ${tlsHtml}
      </div>
    </div>

    <div class="card">
      <h2>🔒 HTTP-заголовки</h2>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>HEADER</th>
              <th>ЕСТЬ</th>
              <th>ОТСУТСТВУЕТ НА</th>
            </tr>
          </thead>
          <tbody>${headerRows}</tbody>
        </table>
      </div>
    </div>

    ${hostsSection}

    <div class="card span-2">
      <h2>🔐 TLS по хостам</h2>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>HOST</th>
              <th>STATUS</th>
              <th>ISSUER / PROTOCOL</th>
              <th>ДЕЙСТВИТЕЛЕН ДО</th>
              <th>SUBJECT / ERROR</th>
            </tr>
          </thead>
          <tbody>${tlsRows}</tbody>
        </table>
      </div>
    </div>

    ${certSubdomainsSection}

    <div class="card span-2">
      <h2>⚡ Открытые сетевые порты (Nmap)</h2>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>IP ADDR</th>
              <th>PORT</th>
              <th>SERVICE</th>
              <th>PRODUCT / VERSION</th>${portDetailHeader}
            </tr>
          </thead>
          <tbody class="mono">${portRows}</tbody>
        </table>
      </div>
    </div>

    <div class="card span-2">
      <h2>🔎 CNAME / Subdomain Takeover</h2>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>SUBDOMAIN</th>
              <th>CNAME</th>
              <th>PROVIDER</th>
              <th>RISK</th>
            </tr>
          </thead>
          <tbody class="mono">${cnameRows}</tbody>
        </table>
      </div>
    </div>

    <div class="card span-2">
      <h2>🗂️ Результаты FFUF</h2>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>URL</th>
              <th>STATUS</th>
              <th>LENGTH</th>
              <th>REDIRECT</th>
            </tr>
          </thead>
          <tbody class="mono">${fuzzRows}</tbody>
        </table>
      </div>
    </div>

    <div class="card span-2">
      <h2>🕸️ Краулер: страницы, формы и параметры</h2>
      ${crawlHtml}
    </div>

    <div class="card span-2">
      <h2>🔌 API discovery</h2>
      ${apiHtml}
    </div>

    <div class="card span-2">
      <h2>🧱 Технологии и зависимости</h2>
      ${techHtml}
    </div>

    <div class="card span-2">
      <h2>🧭 JS endpoints (${jsEndpoints.length})</h2>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>МЕТОД</th>
              <th>URL</th>
              <th>ПАРАМЕТРЫ</th>
              <th>ИСТОЧНИК</th>
            </tr>
          </thead>
          <tbody class="mono">${jsEndpointRows}</tbody>
        </table>
      </div>
    </div>

    <div class="card span-2">
      <h2>🗝️ Находки JS-OSINT</h2>
      ${jsRows}
    </div>
  </div>

  <footer>Отчёт самодостаточен и не требует доступа к сети.</footer>
</body>
</html>`;
}
