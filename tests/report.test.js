import test from "node:test";
import assert from "node:assert/strict";
import { renderReport } from "../lib/report.js";

const XSS = '<script>alert(1)</script>';

function maliciousSummary() {
    return {
        domain: XSS,
        timestamp: XSS,
        cms: XSS,
        server: XSS,
        tls: { valid: false, error: XSS },
        tlsHosts: [
            {
                host: XSS,
                valid: false,
                error: XSS,
                issuer: XSS,
                subject: XSS,
                protocol: XSS,
                validTo: XSS,
                daysRemaining: null,
            },
        ],
        dnsAudit: {
            spf: { status: "missing", detail: XSS },
            dmarc: { status: "missing", detail: XSS },
            cnames: [
                {
                    subdomain: XSS,
                    cname: XSS,
                    provider: XSS,
                    takeoverRisk: true,
                },
            ],
        },
        securityHeaders: [
            {
                host: XSS,
                header: XSS,
                description: XSS,
                present: false,
            },
        ],
        openPorts: [
            {
                ip: XSS,
                port: "80",
                service: XSS,
                product: XSS,
                version: XSS,
            },
        ],
        fuzzResults: [
            {
                url: `https://example.com/${XSS}`,
                status: 200,
                length: 10,
                redirectLocation: XSS,
            },
        ],
        jsSecrets: [{ script: XSS, type: XSS, matches: [XSS] }],
        jsEndpoints: [
            {
                url: `/api/${XSS}`,
                kind: XSS,
                method: XSS,
                parameters: [XSS],
                source: XSS,
            },
        ],
        crawl: {
            stats: {
                pagesFetched: 1,
                linksFound: 1,
                formsFound: 1,
                parametersFound: 1,
            },
            robots: { fetched: true, status: 200, disallow: [XSS] },
            forms: [
                {
                    page: XSS,
                    action: XSS,
                    method: XSS,
                    parameters: [{ name: XSS, type: XSS }],
                },
            ],
            parameters: [{ url: XSS, names: [XSS] }],
        },
        api: {
            stats: {
                specsFound: 1,
                graphqlFound: 1,
                graphqlIntrospection: 1,
                endpointsProbed: 1,
            },
            openapi: [
                {
                    url: XSS,
                    title: XSS,
                    version: XSS,
                    specVersion: XSS,
                    stats: { paths: 1, operations: 1 },
                    securitySchemes: [{ name: XSS }],
                },
            ],
            graphql: [
                {
                    url: XSS,
                    introspection: true,
                    queryType: XSS,
                    queries: [{ name: XSS }],
                    mutations: [],
                    types: 1,
                },
            ],
            endpoints: [
                {
                    url: XSS,
                    source: XSS,
                    status: 200,
                    methods: [XSS],
                    json: true,
                    contentType: XSS,
                },
            ],
        },
        tech: {
            stats: {
                components: 1,
                versionedComponents: 1,
                chunks: 1,
                manifests: 1,
                advisories: 1,
                npmVulnerabilities: 1,
            },
            components: [
                {
                    name: XSS,
                    version: XSS,
                    source: XSS,
                    confidence: XSS,
                },
            ],
            next: { buildId: XSS, page: XSS },
            chunks: [{ url: XSS, file: XSS, source: XSS }],
            manifests: [{ url: XSS, type: XSS, status: 200, chunks: 1 }],
            advisories: [
                {
                    advisoryId: XSS,
                    severity: "high",
                    summary: XSS,
                    component: { name: XSS, version: XSS },
                },
            ],
            npm: {
                vulnerabilities: [
                    {
                        name: XSS,
                        version: XSS,
                        severity: "moderate",
                        range: XSS,
                        titles: [XSS],
                        fixAvailable: { name: XSS, version: XSS },
                    },
                ],
            },
        },
        diff: {
            previousRun: XSS,
            counts: { added: 1, fixed: 0, persisting: 0 },
            added: [
                {
                    id: XSS,
                    title: XSS,
                    severity: XSS,
                    evidence: XSS,
                },
            ],
            fixed: [],
            persisting: [],
        },
        findings: [
            {
                id: "xss",
                title: XSS,
                severity: "critical",
                category: "js",
                evidence: XSS,
                recommendation: XSS,
            },
        ],
    };
}

test("renderReport экранирует данные, контролируемые целью", () => {
    const html = renderReport(maliciousSummary());

    assert.ok(!html.includes(XSS), "сырой payload не должен попадать в отчёт");
    assert.ok(
        html.includes("&lt;script&gt;alert(1)&lt;/script&gt;"),
        "payload должен быть экранирован"
    );
});

test("renderReport считает находки по критичности", () => {
    const html = renderReport(maliciousSummary());

    assert.ok(html.includes("Находки (1)"));
    assert.ok(html.includes(">1</div>"), "critical-счётчик должен быть равен 1");
});

test("renderReport показывает динамику с предыдущим прогоном", () => {
    const html = renderReport(maliciousSummary());

    assert.ok(html.includes("Динамика с прошлого прогона"));
    assert.ok(html.includes("Новые"));
    assert.ok(html.includes("Исчезли / исправлены"));
});

test("renderReport показывает инвентарь краулера", () => {
    const html = renderReport(maliciousSummary());

    assert.ok(html.includes("Краулер: страницы, формы и параметры"));
    assert.ok(html.includes("Query-параметры"));
    assert.ok(!html.includes("Формы не обнаружены"));
});

test("renderReport показывает JS endpoints", () => {
    const html = renderReport(maliciousSummary());

    assert.ok(html.includes("JS endpoints (1)"));
    assert.ok(html.includes("ИСТОЧНИК"));
});

test("renderReport показывает API discovery", () => {
    const html = renderReport(maliciousSummary());

    assert.ok(html.includes("API discovery"));
    assert.ok(html.includes("OpenAPI / Swagger"));
    assert.ok(html.includes("GraphQL"));
    assert.ok(html.includes("Проверенные API-кандидаты"));
});

test("renderReport показывает инвентарь технологий", () => {
    const html = renderReport(maliciousSummary());

    assert.ok(html.includes("Технологии и зависимости"));
    assert.ok(html.includes("Компоненты"));
    assert.ok(html.includes("JS-чанки и манифесты"));
    assert.ok(html.includes("Advisories (CVE/OSV)"));
    assert.ok(html.includes("npm audit"));
});

test("renderReport маскирует legacy-секреты JS-OSINT и query-токены скриптов", () => {
    const key = "aZ9xQ2mN7pL4kR8tW1vB6yC3";
    const telegram = "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi";
    const html = renderReport({
        domain: "example.test",
        timestamp: "2026-01-01T00:00:00.000Z",
        findings: [],
        jsSecrets: [
            {
                script: "https://example.test/app.js?token=script-secret",
                type: "Potential Key",
                matches: [`apiKey": "${key}"`, `bot = "${telegram}"`],
            },
        ],
        jsEndpoints: [],
    });

    assert.ok(!html.includes(key));
    assert.ok(!html.includes(telegram));
    assert.ok(!html.includes("script-secret"));
    assert.ok(html.includes("[redacted]"));
    assert.ok(html.includes("[redacted-telegram-token]"));
});

test("renderReport корректно работает с пустым summary", () => {
    const html = renderReport({ domain: "example.com", findings: [] });

    assert.ok(html.includes("Находок не обнаружено"));
    assert.ok(html.includes("example.com"));
});

test("renderReport показывает Disallow-пути robots.txt с пояснением и без изменения счётчиков", () => {
    const paths = [
        "/admin/",
        "/private",
        "/backup.zip",
        "/api/internal",
        "/secret/",
    ];
    const html = renderReport({
        domain: "example.com",
        findings: [],
        crawl: {
            stats: {
                pagesFetched: 1,
                linksFound: 0,
                formsFound: 0,
                parametersFound: 0,
            },
            robots: { fetched: true, status: 200, disallow: paths },
        },
    });

    for (const path of paths) {
        assert.ok(
            html.includes(`<li>${path}</li>`),
            `в отчёте должен быть Disallow-путь ${path}`
        );
    }
    assert.ok(html.includes("Disallow"));
    assert.ok(/чувствительн/i.test(html));
    assert.ok(/проверьте.*вручную/i.test(html));

    assert.ok(html.includes("Находок не обнаружено"));
    assert.ok(html.includes("<strong>0</strong><span>critical</span>"));
    assert.ok(html.includes("<strong>0</strong><span>high</span>"));
    assert.ok(html.includes("<strong>0</strong><span>low / info</span>"));
});

test("renderReport экранирует Disallow-пути robots.txt", () => {
    const html = renderReport({
        domain: "example.com",
        findings: [],
        crawl: {
            stats: {},
            robots: {
                fetched: true,
                status: 200,
                disallow: ['/x"><script>alert(1)</script>', "/normal"],
            },
        },
    });

    assert.ok(!html.includes("<script>alert(1)</script>"));
    assert.ok(html.includes("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert.ok(html.includes("<li>/normal</li>"));
});

test("renderReport без robots или с пустым Disallow не рисует секцию и не падает", () => {
    const cases = [
        { crawl: { stats: {}, robots: { fetched: false, disallow: [] } } },
        { crawl: { stats: {}, robots: { fetched: true, status: 200, disallow: [] } } },
        { crawl: { stats: {} } },
        {},
    ];

    for (const extra of cases) {
        const html = renderReport({
            domain: "example.com",
            findings: [],
            ...extra,
        });

        assert.ok(!html.includes("Disallow"));
        assert.ok(!html.includes("<li></li>"));
        assert.ok(html.includes("Находок не обнаружено"));
        assert.ok(html.includes("<strong>0</strong><span>critical</span>"));
    }
});

test("renderReport не зависит от внешних ресурсов", () => {
    const html = renderReport(maliciousSummary());

    assert.ok(!/<script/i.test(html), "не должно быть тегов script");
    assert.ok(!/<link\b/i.test(html), "не должно быть внешних стилей");
    assert.ok(!html.includes("cdn.tailwindcss.com"));
    assert.ok(!html.includes("cdn.jsdelivr.net"));
    assert.ok(!html.includes("https://cdn."));
});

test("renderReport рисует диаграммы на основе находок", () => {
    const html = renderReport(maliciousSummary());

    assert.ok(html.includes("<svg"), "должна быть SVG-диаграмма");
    assert.ok(html.includes("legend-value\">1</span>"));
    assert.ok(html.includes("bar-fill"));
});

test("renderReport v2 строит executive summary с рисками и действиями", () => {
    const html = renderReport(maliciousSummary());

    assert.ok(html.includes("Executive summary"));
    assert.ok(html.includes("Итоговая оценка"));
    assert.ok(html.includes("Критический риск"));
    assert.ok(html.includes("Главные риски"));
    assert.ok(html.includes("Что делать в первую очередь"));
    assert.ok(html.includes("Охват:"));
});

test("renderReport v2 показывает бизнес-влияние, CVSS и воспроизведение", () => {
    const html = renderReport({
        domain: "example.com",
        findings: [
            {
                id: "tls.expired",
                title: "Истёк сертификат",
                severity: "high",
                category: "tls",
                cvss: 8.1,
                evidence: "https://example.com: сертификат истёк",
                request: "GET https://example.com/",
                remediation: "Обновите сертификат.",
            },
        ],
    });

    assert.ok(html.includes("Бизнес-влияние:"));
    assert.ok(html.includes("Высокое влияние"));
    assert.ok(html.includes("перехвата трафика"));
    assert.ok(html.includes("CVSS 8.1 (High)"));
    assert.ok(html.includes("Воспроизведение"));
    assert.ok(html.includes("Повторить запрос"));
    assert.ok(html.includes("Обновите сертификат."));
});

function findingWithCvss(cvss) {
    const finding = {
        id: "headers.csp",
        title: "Нет CSP",
        severity: "high",
        category: "headers",
        evidence: "CSP отсутствует",
    };
    if (cvss !== undefined) finding.cvss = cvss;
    return finding;
}

test("renderReport v2 показывает CVSS-бейдж для явной оценки 7.5", () => {
    const html = renderReport({
        domain: "example.com",
        findings: [findingWithCvss(7.5)],
    });

    assert.ok(html.includes("CVSS 7.5 (High)"));
});

test("renderReport v2 показывает CVSS 0.0 (None) для явного нуля", () => {
    const html = renderReport({
        domain: "example.com",
        findings: [findingWithCvss(0)],
    });

    assert.ok(html.includes("CVSS 0.0 (None)"));
});

test("renderReport v2 не показывает CVSS-бейдж для null и пустых значений", () => {
    for (const cvss of [null, undefined, "", "   "]) {
        const html = renderReport({
            domain: "example.com",
            findings: [findingWithCvss(cvss)],
        });

        assert.ok(
            !html.includes("CVSS"),
            `не должно быть CVSS-бейджа для cvss=${JSON.stringify(cvss)}`
        );
    }

    const withoutField = renderReport({
        domain: "example.com",
        findings: [findingWithCvss(undefined)],
    });
    assert.ok(!withoutField.includes("CVSS"));
});

test("renderReport v2 не показывает CVSS-бейдж в главных рисках без оценки", () => {
    const html = renderReport({
        domain: "example.com",
        findings: [
            findingWithCvss(null),
            { ...findingWithCvss(9.8), id: "tls.expired", title: "Истёк сертификат" },
        ],
    });

    assert.ok(html.includes("CVSS 9.8 (Critical)"));
    assert.ok(!html.includes("CVSS 0.0"));
});

test("renderReport v2 честно считает счётчики после объединения headers и checks", () => {
    const html = renderReport({
        domain: "example.com",
        findings: [
            {
                id: "checks.csp.missing",
                title: "Отсутствует Content-Security-Policy",
                severity: "medium",
                category: "checks",
                confidence: "high",
                evidence:
                    "Ответ https://example.com не содержит Content-Security-Policy; Нет на 2 из 2 хостов: example.com, www.example.com",
                remediation: "Внедрите Content-Security-Policy.",
            },
            {
                id: "checks.hsts.missing",
                title: "Отсутствует Strict-Transport-Security",
                severity: "medium",
                category: "checks",
                confidence: "high",
                evidence:
                    "HTTPS-ответ https://example.com не содержит HSTS; Нет на 2 из 2 хостов: example.com, www.example.com",
                remediation: "Добавьте HSTS.",
            },
            {
                id: "checks.clickjacking.missing",
                title: "Страница не защищена от clickjacking",
                severity: "medium",
                category: "checks",
                confidence: "high",
                evidence:
                    "Ответ https://example.com не содержит X-Frame-Options и CSP frame-ancestors; Нет на 2 из 2 хостов: example.com, www.example.com",
                remediation: "Добавьте X-Frame-Options.",
            },
        ],
    });

    assert.ok(html.includes("Находок всего: 3"));
    assert.ok(html.includes("<strong>3</strong><span>medium</span>"));
    assert.ok(html.includes("<strong>0</strong><span>critical</span>"));
    assert.ok(html.includes("<strong>0</strong><span>high</span>"));
    assert.equal((html.match(/class="finding /g) || []).length, 3);
    assert.ok(!html.includes("header.content-security-policy"));
    assert.ok(html.includes("example.com, www.example.com"));
});

test("renderReport v2 показывает retest-статусы новой, открытой и исправленной находки", () => {
    const finding = {
        id: "headers.csp",
        title: "Нет CSP",
        severity: "medium",
        category: "headers",
        evidence: "CSP отсутствует",
    };
    const diff = {
        counts: { added: 1, fixed: 1, persisting: 1 },
        added: [finding],
        fixed: [{ ...finding, id: "headers.hsts", title: "Нет HSTS" }],
        persisting: [],
    };

    const html = renderReport({
        domain: "example.com",
        findings: [finding],
        diff,
    });

    assert.ok(html.includes("Повторная проверка: Новая"));
    assert.ok(html.includes("Исчезли / исправлены"));
    assert.ok(html.includes("Статус retest"));
});

test("renderReport v2 помечает находку как открытую при совпадении с прошлым прогоном", () => {
    const finding = {
        id: "headers.csp",
        title: "Нет CSP",
        severity: "medium",
        category: "headers",
        evidence: "CSP отсутствует",
    };
    const html = renderReport({
        domain: "example.com",
        findings: [finding],
        diff: {
            counts: { added: 0, fixed: 0, persisting: 1 },
            added: [],
            fixed: [],
            persisting: [finding],
        },
    });

    assert.ok(html.includes("Повторная проверка: Открыта"));
});

test("renderReport v2 показывает ретест по baseline со статусами и регрессией", () => {
    const regressed = {
        id: "headers.csp",
        title: "Нет CSP",
        severity: "high",
        category: "headers",
        evidence: "CSP отсутствует",
    };
    const open = {
        id: "headers.hsts",
        title: "Нет HSTS",
        severity: "medium",
        category: "headers",
        evidence: "HSTS отсутствует",
    };

    const html = renderReport({
        domain: "example.com",
        findings: [regressed, open],
        retest: {
            baseline: {
                generatedAt: "2026-01-01T00:00:00.000Z",
                domain: "example.com",
                version: 1,
            },
            new: [],
            open: [open],
            regressed: [regressed],
            fixed: [
                {
                    id: "headers.x-frame-options",
                    title: "Нет X-Frame-Options",
                    severity: "low",
                    category: "headers",
                    count: 2,
                },
            ],
            counts: {
                new: 0,
                open: 1,
                regressed: 1,
                fixed: 2,
                baseline: 3,
                current: 2,
            },
        },
    });

    assert.ok(html.includes("Повторная проверка: Регрессия"));
    assert.ok(html.includes("Повторная проверка: Открыта"));
    assert.ok(html.includes("Ретест по baseline"));
    assert.ok(html.includes("📈 Регрессии"));
    assert.ok(html.includes("Baseline: новых 0, открыто 1, регрессий 1, исправлено 2"));
    assert.ok(html.includes("Нет X-Frame-Options"));
    assert.ok(html.includes("×2"));
});

test("renderReport v2 без diff помечает retest как «нет сравнения»", () => {
    const html = renderReport({
        domain: "example.com",
        findings: [
            {
                id: "x",
                title: "X",
                severity: "low",
                category: "other",
                evidence: "e",
            },
        ],
    });

    assert.ok(html.includes("Повторная проверка: Нет сравнения"));
    assert.ok(html.includes("предыдущий прогон не найден"));
});

test("renderReport v2 экранирует reproduction и не делает ссылки из javascript:", () => {
    const payload = '<img src=x onerror=alert(1)>';
    const html = renderReport({
        domain: "example.com",
        findings: [
            {
                id: "x",
                title: "X",
                severity: "high",
                category: "other",
                reproduction: payload,
                references: ["javascript:alert(1)"],
            },
        ],
    });

    assert.ok(!html.includes(payload));
    assert.ok(html.includes("&lt;img src=x onerror=alert(1)&gt;"));
    assert.ok(!html.includes('href="javascript:'));
});

test("renderReport v2 для пустого отчёта объясняет отсутствие находок", () => {
    const html = renderReport({ domain: "example.com", findings: [] });

    assert.ok(html.includes("Риск не выявлен"));
    assert.ok(html.includes("ручной пентест"));
});

test("renderReport показывает новые поля DNS-аудита SPF/DMARC и экранирует их", () => {
    const xss = '<img src=x onerror=alert(1)>';
    const html = renderReport({
        domain: "example.com",
        findings: [],
        dnsAudit: {
            spf: {
                status: "ok",
                detail: "v=spf1 -all",
                lookups: xss,
            },
            dmarc: {
                status: "ok",
                detail: "v=DMARC1; p=reject",
                policy: xss,
                pct: xss,
                rua: xss,
            },
            cnames: [],
        },
    });

    assert.ok(html.includes("DNS-lookup:"));
    assert.ok(html.includes("policy:"));
    assert.ok(html.includes("pct:"));
    assert.ok(html.includes("rua:"));
    assert.ok(!html.includes(xss));
    assert.ok(html.includes("&lt;img src=x onerror=alert(1)&gt;"));
});

test("renderReport старый dnsAudit без новых полей безопасен", () => {
    const html = renderReport({
        domain: "example.com",
        findings: [],
        dnsAudit: {
            spf: { status: "missing", detail: "Запись отсутствует" },
            dmarc: { status: "ok", detail: "v=DMARC1; p=reject" },
            cnames: [],
        },
    });

    assert.ok(html.includes("Почтовая безопасность (DNS)"));
    assert.ok(!html.includes("DNS-lookup:"));
    assert.ok(!html.includes("policy:"));
    assert.ok(!html.includes("pct:"));
    assert.ok(!html.includes("rua:"));
});

test("renderReport показывает CAA, MTA-STS и TLS-RPT и экранирует их", () => {
    const xss = '<img src=x onerror=alert(1)>';
    const html = renderReport({
        domain: "example.com",
        findings: [],
        dnsAudit: {
            spf: { status: "ok", detail: "v=spf1 -all", lookups: 1 },
            dmarc: { status: "ok", detail: "v=DMARC1; p=reject" },
            caa: { status: "ok", detail: xss },
            mtaSts: { status: "missing", detail: xss },
            tlsRpt: { status: "ok", detail: xss },
            cnames: [],
        },
    });

    assert.ok(html.includes("CAA Record"));
    assert.ok(html.includes("MTA-STS Record"));
    assert.ok(html.includes("TLS-RPT Record"));
    assert.ok(!html.includes(xss));
    assert.ok(html.includes("&lt;img src=x onerror=alert(1)&gt;"));
});

test("renderReport пустой/старый dnsAudit без CAA/MTA-STS/TLS-RPT безопасен", () => {
    for (const dnsAudit of [
        undefined,
        {},
        { spf: null, dmarc: null, cnames: [] },
        {
            spf: { status: "missing", detail: "Запись отсутствует" },
            dmarc: { status: "missing", detail: "Запись отсутствует" },
            caa: null,
            mtaSts: null,
            tlsRpt: null,
            cnames: [],
        },
    ]) {
        const html = renderReport({
            domain: "example.com",
            findings: [],
            dnsAudit,
        });
        assert.ok(html.includes("Почтовая безопасность (DNS)"));
        assert.ok(!html.includes("CAA Record"));
        assert.ok(!html.includes("MTA-STS Record"));
        assert.ok(!html.includes("TLS-RPT Record"));
    }
});

test("renderReport показывает chain/reason CNAME и экранирует их", () => {
    const xss = '<img src=x onerror=alert(1)>';
    const html = renderReport({
        domain: "example.com",
        findings: [],
        dnsAudit: {
            spf: null,
            dmarc: null,
            cnames: [
                {
                    subdomain: "sub.example.com",
                    cname: xss,
                    provider: "GitHub Pages",
                    takeoverRisk: true,
                    chain: ["sub.example.com", "mid.example.com", xss],
                    reason: xss,
                },
            ],
        },
    });

    assert.ok(html.includes("sub.example.com"));
    assert.ok(html.includes("GitHub Pages"));
    assert.ok(html.includes("RISK"));
    assert.ok(!html.includes(xss));
    assert.ok(html.includes("&lt;img src=x onerror=alert(1)&gt;"));
    assert.ok(html.includes("sub.example.com → mid.example.com"));
});

test("renderReport старый формат cnames без chain/reason не ломается", () => {
    const html = renderReport({
        domain: "example.com",
        findings: [],
        dnsAudit: {
            spf: null,
            dmarc: null,
            cnames: [
                {
                    subdomain: "old.example.com",
                    cname: "old.github.io",
                    provider: "GitHub Pages",
                    takeoverRisk: false,
                },
            ],
        },
    });

    assert.ok(html.includes("old.example.com"));
    assert.ok(html.includes("old.github.io"));
    assert.ok(html.includes("GitHub Pages"));
    assert.ok(!html.includes("undefined"));
    assert.ok(!html.includes("[object Object]"));
});

test("renderReport показывает таблицу живых хостов из hosts и экранирует поля", () => {
    const xss = '<img src=x onerror=alert(1)>';
    const html = renderReport({
        domain: "example.com",
        findings: [],
        hosts: [
            {
                url: `https://app.example.com/${xss}`,
                status: 200,
                title: xss,
                tech: [xss, "Nginx"],
                webserver: xss,
                cdn: xss,
                host: "app.example.com",
                ip: "203.0.113.5",
            },
        ],
    });

    assert.ok(html.includes("Живые хосты"));
    assert.ok(html.includes("app.example.com"));
    assert.ok(html.includes("Nginx"));
    assert.ok(!html.includes(xss));
    assert.ok(html.includes("&lt;img src=x onerror=alert(1)&gt;"));
});

test("renderReport без hosts не рисует таблицу живых хостов", () => {
    for (const hosts of [undefined, [], null]) {
        const html = renderReport({
            domain: "example.com",
            findings: [],
            ...(hosts === undefined ? {} : { hosts }),
        });
        assert.ok(!html.includes("Живые хосты"));
        assert.ok(html.includes("Находок не обнаружено"));
    }
});


test("renderReport показывает weakProtocols TLS и экранирует их", () => {
    const xss = '<img src=x onerror=alert(1)>';
    const html = renderReport({
        domain: "example.com",
        findings: [],
        tlsHosts: [
            {
                host: "weak.example.com",
                valid: true,
                issuer: "LE",
                protocol: "TLSv1.3",
                validTo: "2027-01-01T00:00:00.000Z",
                daysRemaining: 90,
                subject: "weak.example.com",
                weakProtocols: ["TLSv1", xss],
            },
        ],
    });

    assert.ok(html.includes("weak.example.com"));
    assert.ok(html.includes("TLSv1"));
    assert.ok(html.includes("Weak:"));
    assert.ok(!html.includes(xss));
    assert.ok(html.includes("&lt;img src=x onerror=alert(1)&gt;"));
});

test("renderReport старый tlsHosts без weakProtocols рендерится как раньше", () => {
    const html = renderReport({
        domain: "example.com",
        findings: [],
        tlsHosts: [
            {
                host: "old.example.com",
                valid: true,
                issuer: "LE",
                protocol: "TLSv1.3",
                validTo: "2027-01-01T00:00:00.000Z",
                daysRemaining: 90,
                subject: "old.example.com",
            },
        ],
    });

    assert.ok(html.includes("old.example.com"));
    assert.ok(html.includes("TLSv1.3"));
    assert.ok(!html.includes("Weak:"));
    assert.ok(!html.includes("undefined"));
});


test("renderReport показывает SAN-кандидатов certSubdomains и экранирует их", () => {
    const xss = '<img src=x onerror=alert(1)>';
    const html = renderReport({
        domain: "example.com",
        findings: [],
        tlsHosts: [
            {
                host: "old.example.com",
                valid: true,
                issuer: "LE",
                protocol: "TLSv1.3",
                validTo: "2027-01-01T00:00:00.000Z",
                daysRemaining: 90,
                subject: "old.example.com",
            },
        ],
        certSubdomains: ["a.example.com", xss],
    });

    assert.ok(html.includes("SAN"));
    assert.ok(html.includes("a.example.com"));
    assert.ok(html.includes("<li>a.example.com</li>"));
    assert.ok(!html.includes(xss));
    assert.ok(html.includes("&lt;img src=x onerror=alert(1)&gt;"));
});

test("renderReport без certSubdomains и старый tlsHosts без san не ломается", () => {
    for (const certSubdomains of [undefined, [], null]) {
        const html = renderReport({
            domain: "example.com",
            findings: [],
            ...(certSubdomains === undefined ? {} : { certSubdomains }),
            tlsHosts: [
                {
                    host: "old.example.com",
                    valid: true,
                    issuer: "LE",
                    protocol: "TLSv1.3",
                    validTo: "2027-01-01T00:00:00.000Z",
                    daysRemaining: 90,
                    subject: "old.example.com",
                },
            ],
        });
        assert.ok(html.includes("old.example.com"));
        assert.ok(!html.includes("SAN-кандидаты"));
        assert.ok(!html.includes("undefined"));
        assert.ok(!html.includes("[object Object]"));
    }
});


test("renderReport показывает маскированные jsSecrets новых форматов и экранирует их", () => {
    const xss = '<img src=x onerror=alert(1)>';
    const html = renderReport({
        domain: "example.com",
        findings: [],
        jsSecrets: [
            { script: "https://example.com/app.js", type: "AWS Access Key", matches: ["[redacted-aws]", xss] },
            { script: "https://example.com/app.js", type: "GitHub Token", matches: ["[redacted-github]"] },
            { script: "https://example.com/app.js", type: "Google API Key", matches: ["[redacted-google]"] },
            { script: "https://example.com/app.js", type: "Slack Token", matches: ["[redacted-slack]"] },
            { script: "https://example.com/app.js", type: "Private Key", matches: ["[redacted-private-key]"] },
        ],
    });

    for (const marker of [
        "[redacted-aws]",
        "[redacted-github]",
        "[redacted-google]",
        "[redacted-slack]",
        "[redacted-private-key]",
    ]) {
        assert.ok(html.includes(marker), `маркер ${marker} должен быть в отчёте`);
    }
    assert.ok(html.includes("AWS Access Key"));
    assert.ok(html.includes("Private Key"));
    assert.ok(!html.includes(xss));
    assert.ok(html.includes("&lt;img src=x onerror=alert(1)&gt;"));
    assert.ok(!html.includes("undefined"));
});


test("renderReport показывает source OpenAPI и экранирует его", () => {
    const xss = '<img src=x onerror=alert(1)>';
    const html = renderReport({
        domain: "example.com",
        findings: [],
        api: {
            stats: { specsFound: 1, graphqlFound: 0, graphqlIntrospection: 0, endpointsProbed: 0 },
            openapi: [
                {
                    url: "https://example.com/api/openapi.json",
                    title: "Demo",
                    version: "1.0",
                    specVersion: "3.0.3",
                    stats: { paths: 1, operations: 2 },
                    securitySchemes: [],
                    source: xss,
                },
            ],
            graphql: [],
            endpoints: [],
        },
    });
    assert.ok(html.includes("ИСТОЧНИК"));
    assert.ok(!html.includes(xss));
    assert.ok(html.includes("&lt;img src=x onerror=alert(1)&gt;"));
});

test("renderReport показывает source GraphQL и экранирует его", () => {
    const xss = '<img src=x onerror=alert(1)>';
    const html = renderReport({
        domain: "example.com",
        findings: [],
        api: {
            stats: {
                specsFound: 0,
                graphqlFound: 1,
                graphqlIntrospection: 1,
                endpointsProbed: 0,
            },
            openapi: [],
            graphql: [
                {
                    url: "https://example.com/api/graphql/v2",
                    introspection: true,
                    queryType: "Query",
                    queries: [{ name: "me" }],
                    mutations: [],
                    types: 1,
                    source: xss,
                },
            ],
            endpoints: [],
        },
    });
    const graphqlSection = html.slice(
        html.indexOf('<h3 style="margin-top: 1rem;">GraphQL</h3>'),
        html.indexOf(
            '<h3 style="margin-top: 1rem;">Проверенные API-кандидаты</h3>'
        )
    );
    assert.ok(graphqlSection.includes("ИСТОЧНИК"));
    assert.ok(!graphqlSection.includes(xss));
    assert.ok(graphqlSection.includes("&lt;img src=x onerror=alert(1)&gt;"));
});

test("renderReport рендерит GraphQL старого формата без source как раньше", () => {
    const html = renderReport({
        domain: "example.com",
        findings: [],
        api: {
            stats: {
                specsFound: 0,
                graphqlFound: 1,
                graphqlIntrospection: 1,
                endpointsProbed: 0,
            },
            openapi: [],
            graphql: [
                {
                    url: "https://example.com/graphql",
                    introspection: true,
                    queryType: "Query",
                    queries: [{ name: "me" }],
                    mutations: [],
                    types: 1,
                },
            ],
            endpoints: [],
        },
    });
    const graphqlSection = html.slice(
        html.indexOf('<h3 style="margin-top: 1rem;">GraphQL</h3>'),
        html.indexOf(
            '<h3 style="margin-top: 1rem;">Проверенные API-кандидаты</h3>'
        )
    );
    assert.ok(graphqlSection.includes("https://example.com/graphql"));
    assert.ok(graphqlSection.includes("включён"));
    assert.ok(!graphqlSection.includes("ИСТОЧНИК"));
    assert.ok(!graphqlSection.includes("undefined"));
});

test("renderReport показывает версии и source клиентских JS-библиотек с экранированием", () => {
    const html = renderReport({
        domain: "example.com",
        findings: [],
        tech: {
            stats: { components: 2 },
            components: [
                {
                    name: "jquery",
                    version: "3.5.1",
                    source: "script-url",
                    confidence: "medium",
                },
                {
                    name: 'lib<img src=x onerror="alert(1)">',
                    version: '9.9.9<script>alert(1)</script>',
                    source: "script-url",
                    confidence: "medium",
                },
            ],
        },
    });

    assert.ok(html.includes("jquery"));
    assert.ok(html.includes("3.5.1"));
    assert.ok(html.includes("script-url"));
    assert.ok(!html.includes("<script>alert(1)</script>"));
    assert.ok(!html.includes('<img src=x onerror="alert(1)">'));
    assert.ok(html.includes("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert.ok(html.includes("lib&lt;img src=x onerror=&quot;alert(1)&quot;&gt;"));
});

test("renderReport показывает hostnames и CPE портов с экранированием", () => {
    const xss = '<img src=x onerror=alert(1)>';
    const html = renderReport({
        domain: "example.com",
        findings: [],
        openPorts: [
            {
                ip: "192.0.2.10",
                port: "443",
                service: "https",
                product: "nginx",
                version: "1.25.1",
                hostnames: ["web.example.test", xss],
                cpe: ["cpe:/a:nginx:nginx:1.25.1", xss],
                tunnel: "ssl",
            },
        ],
    });

    assert.ok(html.includes("HOSTNAMES"));
    assert.ok(html.includes("CPE"));
    assert.ok(html.includes("web.example.test"));
    assert.ok(html.includes("cpe:/a:nginx:nginx:1.25.1"));
    assert.ok(!html.includes(xss));
    assert.ok(html.includes("&lt;img src=x onerror=alert(1)&gt;"));
});

test("renderReport старый openPorts без hostnames/CPE рендерится как раньше", () => {
    const html = renderReport({
        domain: "example.com",
        findings: [],
        openPorts: [
            {
                ip: "192.0.2.10",
                port: "80",
                service: "http",
                product: "nginx",
                version: "1.25.1",
            },
        ],
    });

    assert.ok(html.includes("Открытые сетевые порты (Nmap)"));
    assert.ok(html.includes("192.0.2.10"));
    assert.ok(html.includes("nginx"));
    assert.ok(!html.includes("HOSTNAMES"));
    assert.ok(!html.includes("<th>CPE</th>"));
});

test("renderReport показывает cmsDetails с уверенностью и экранирует их", () => {
    const xss = '<img src=x onerror=alert(1)>';
    const html = renderReport({
        domain: "example.com",
        findings: [],
        cms: "WordPress",
        server: "nginx",
        cmsDetails: [
            {
                name: xss,
                confidence: xss,
                source: xss,
            },
            {
                name: "Shopify",
                confidence: "high",
                source: "header",
            },
        ],
    });

    assert.ok(html.includes("Shopify"));
    assert.ok(html.includes("high"));
    assert.ok(html.includes("header"));
    assert.ok(!html.includes(xss));
    assert.ok(html.includes("&lt;img src=x onerror=alert(1)&gt;"));
});

test("renderReport старый summary без cmsDetails не ломается", () => {
    const html = renderReport({
        domain: "example.com",
        findings: [],
        cms: "WordPress",
        server: "nginx",
    });

    assert.ok(html.includes("WordPress"));
    assert.ok(html.includes("nginx"));
    assert.ok(!html.includes("undefined"));
});
