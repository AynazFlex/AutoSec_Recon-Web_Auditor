import test from "node:test";
import assert from "node:assert/strict";
import {
    parseRobotsTxt,
    isAllowedByRobots,
    extractLinks,
    extractForms,
    extractScripts,
    extractJsEndpoints,
    extractQueryParameters,
    parseSitemapUrls,
    normalizeCrawlUrl,
    crawlSite,
    buildCrawlFindings,
} from "../lib/crawl.js";

test("parseRobotsTxt учитывает группы User-agent и Sitemap", () => {
    const text = `
User-agent: *
Disallow: /private
Allow: /private/public
Sitemap: https://example.com/sitemap.xml

User-agent: BadBot
Disallow: /
`;

    const generic = parseRobotsTxt(text, "*");
    assert.deepEqual(
        generic.rules.map((rule) => `${rule.type}:${rule.path}`),
        ["disallow:/private", "allow:/private/public"]
    );
    assert.deepEqual(generic.sitemaps, ["https://example.com/sitemap.xml"]);

    const bot = parseRobotsTxt(text, "Mozilla/5.0 BadBot/1.0");
    assert.deepEqual(
        bot.rules.map((rule) => `${rule.type}:${rule.path}`),
        ["disallow:/"]
    );
});

test("isAllowedByRobots: самое длинное правило и wildcard", () => {
    const robots = parseRobotsTxt(`
User-agent: *
Disallow: /private
Allow: /private/public
Disallow: /*.pdf$
`);

    assert.equal(isAllowedByRobots("/private/secret", robots), false);
    assert.equal(isAllowedByRobots("/private/public/page", robots), true);
    assert.equal(isAllowedByRobots("/public", robots), true);
    assert.equal(isAllowedByRobots("/docs/report.pdf", robots), false);
    assert.equal(isAllowedByRobots("/docs/report.pdf?download=1", robots), true);
    assert.equal(isAllowedByRobots("/anything", null), true);
});

test("extractLinks разрешает относительные ссылки и убирает дубли", () => {
    const html = `
<a href="/a">A</a>
<a href='a?x=1#frag'>A query</a>
<a href="#top">Top</a>
<a href="mailto:test@example.com">Mail</a>
<a href="javascript:void(0)">JS</a>
<area href="https://cdn.example.net/x">
<a href="/a">Duplicate</a>
`;

    const links = extractLinks(html, "https://example.com/dir/page");

    assert.deepEqual(links, [
        "https://example.com/a",
        "https://example.com/dir/a?x=1",
        "https://cdn.example.net/x",
    ]);
});

test("extractLinks понимает base href, iframe/frame/embed/object и meta refresh", () => {
    const html = `
<base href="/app/">
<a href="page">Page</a>
<iframe src="frame.html"></iframe>
<frame src="/legacy/frame">
<embed src="doc.pdf">
<object data="movie.swf"></object>
<meta http-equiv="refresh" content="0; url=next">
`;

    const links = extractLinks(html, "https://example.com/dir/page");

    assert.deepEqual(links, [
        "https://example.com/app/page",
        "https://example.com/app/frame.html",
        "https://example.com/legacy/frame",
        "https://example.com/app/doc.pdf",
        "https://example.com/app/movie.swf",
        "https://example.com/app/next",
    ]);
});

test("extractLinks использует первый валидный base и не делает base ссылкой", () => {
    const html = `
<base href="">
<base href="javascript:alert(1)">
<base href="/sub/">
<base href="/ignored/">
<a href="relative">Relative</a>
`;

    assert.deepEqual(
        extractLinks(html, "https://example.com/dir/page"),
        ["https://example.com/sub/relative"]
    );
});

test("extractLinks разбирает варианты meta refresh и дедуплицирует ссылки", () => {
    const html = `
<meta http-equiv="Refresh" content="0;URL=/upper">
<meta http-equiv='refresh' content="3; url='/quoted?x=1#frag'">
<meta http-equiv="refresh" content="0; url = /spaced">
<meta http-equiv="refresh" content="5; url=/upper">
<meta http-equiv="refresh" content="not-a-refresh">
<meta name="description" content="0; url=/not-refresh">
<a href="/upper">Duplicate</a>
<iframe src="/upper"></iframe>
`;

    assert.deepEqual(
        extractLinks(html, "https://example.com/dir/"),
        [
            "https://example.com/upper",
            "https://example.com/quoted?x=1",
            "https://example.com/spaced",
        ]
    );
});

test("extractLinks пропускает опасные схемы, битый refresh и пустой base", () => {
    const html = `
<base href="">
<a href="javascript:alert(1)">JS</a>
<a href="mailto:test@example.com">Mail</a>
<a href="tel:+100000">Tel</a>
<a href="blob:https://example.com/uuid">Blob</a>
<iframe src="javascript:alert(1)"></iframe>
<iframe src="data:text/html,hi"></iframe>
<object data="mailto:test@example.com"></object>
<meta http-equiv="refresh" content="5">
<meta http-equiv="refresh" content="0; url=javascript:alert(1)">
<meta http-equiv="refresh" content="0; url=data:text/html,hi">
<a href="/ok">OK</a>
`;

    assert.deepEqual(
        extractLinks(html, "https://example.com/page"),
        ["https://example.com/ok"]
    );
});

test("extractForms собирает action, метод и поля без значений", () => {
    const html = `
<form action="/login" method="post">
  <input name="user">
  <input type="password" name="pass" value="super-secret">
  <input type="hidden" name="csrf_token" value="token-value">
  <input type="file" name="avatar">
  <select name="role"><option>admin</option></select>
</form>
<form>
  <input name="q">
</form>
`;

    const forms = extractForms(html, "https://example.com/page");

    assert.equal(forms.length, 2);
    assert.equal(forms[0].action, "https://example.com/login");
    assert.equal(forms[0].method, "POST");
    assert.deepEqual(
        forms[0].parameters.map((parameter) => parameter.name),
        ["user", "pass", "csrf_token", "avatar", "role"]
    );
    assert.equal(forms[0].hasPassword, true);
    assert.equal(forms[0].hasFile, true);
    assert.equal(forms[0].hasCsrfToken, true);
    assert.equal(forms[1].action, "https://example.com/page");
    assert.equal(forms[1].method, "GET");

    const serialized = JSON.stringify(forms);
    assert.ok(!serialized.includes("super-secret"));
    assert.ok(!serialized.includes("token-value"));
});

test("extractForms и extractScripts учитывают base href для относительных action/src", () => {
    const html = `
<base href="/app/">
<form action="login" method="post">
  <input name="user">
</form>
<script src="js/main.js"></script>
<script>window.boot = true;</script>
`;

    const forms = extractForms(html, "https://example.com/dir/page");
    assert.equal(forms.length, 1);
    assert.equal(forms[0].action, "https://example.com/app/login");
    assert.equal(forms[0].page, "https://example.com/dir/page");

    const scripts = extractScripts(html, "https://example.com/dir/page");
    assert.deepEqual(scripts.external, ["https://example.com/app/js/main.js"]);
    assert.deepEqual(scripts.inline, ["window.boot = true;"]);
});

test("extractForms и extractScripts: без base, с невалидным/javascript base и абсолютными URL", () => {
    const relativeHtml = `
<form action="login"></form>
<script src="js/main.js"></script>
`;
    const noBase = extractForms(relativeHtml, "https://example.com/dir/page");
    assert.equal(noBase[0].action, "https://example.com/dir/login");
    assert.deepEqual(
        extractScripts(relativeHtml, "https://example.com/dir/page").external,
        ["https://example.com/dir/js/main.js"]
    );

    const invalidBaseHtml = `
<base href="http://[">
<base href="javascript:alert(1)">
<base href="">
<form action="login"></form>
<script src="js/main.js"></script>
`;
    const invalidBase = extractForms(invalidBaseHtml, "https://example.com/dir/page");
    assert.equal(invalidBase[0].action, "https://example.com/dir/login");
    assert.deepEqual(
        extractScripts(invalidBaseHtml, "https://example.com/dir/page").external,
        ["https://example.com/dir/js/main.js"]
    );

    const absoluteHtml = `
<base href="/app/">
<form action="https://other.test/submit"></form>
<script src="https://cdn.example.net/lib.js"></script>
<script src="/fixed.js"></script>
`;
    const absoluteForm = extractForms(absoluteHtml, "https://example.com/dir/page");
    assert.equal(absoluteForm[0].action, "https://other.test/submit");
    assert.deepEqual(
        extractScripts(absoluteHtml, "https://example.com/dir/page").external,
        ["https://cdn.example.net/lib.js", "https://example.com/fixed.js"]
    );
});

test("extractForms и extractScripts: несколько base, base без завершающего /", () => {
    const multiple = `
<base href="http://[">
<base href="/first/">
<base href="/second/">
<form action="save"></form>
<script src="app.js"></script>
`;
    const multiForms = extractForms(multiple, "https://example.com/dir/page");
    assert.equal(multiForms[0].action, "https://example.com/first/save");
    assert.deepEqual(
        extractScripts(multiple, "https://example.com/dir/page").external,
        ["https://example.com/first/app.js"]
    );

    const noSlash = `
<base href="/app">
<form action="login"></form>
<script src="app.js"></script>
`;
    const noSlashForms = extractForms(noSlash, "https://example.com/dir/page");
    assert.equal(noSlashForms[0].action, "https://example.com/login");
    assert.deepEqual(
        extractScripts(noSlash, "https://example.com/dir/page").external,
        ["https://example.com/app.js"]
    );
});

test("extractScripts разделяет внешние и inline-скрипты", () => {
    const html = `
<script src="/app.js"></script>
<script src="/app.js"></script>
<script src="https://cdn.example.net/lib.js"></script>
<script>window.boot = true;</script>
<script type="application/json">{"a":1}</script>
`;

    const scripts = extractScripts(html, "https://example.com/page");

    assert.deepEqual(scripts.external, [
        "https://example.com/app.js",
        "https://cdn.example.net/lib.js",
    ]);
    assert.deepEqual(scripts.inline, [
        "window.boot = true;",
        '{"a":1}',
    ]);
});

test("extractJsEndpoints находит API-вызовы и отбрасывает чужое/статику", () => {
    const content = `
fetch("/api/v1/users?page=1&limit=20", { method: "POST" });
axios.get('/api/v1/items');
axios({ method: 'PUT', url: "/api/v2/orders" });
$.post("/api/v1/login", {});
$.ajax({ url: "/internal/stats" });
const xhr = new XMLHttpRequest();
xhr.open("DELETE", "/api/v1/session");
const baseURL = "/api/v3";
const user = "/api/v1/users/:id";
const team = \`/api/v1/teams/\${teamId}\`;
const external = "https://other.test/api/x";
const asset = "/static/app.js";
`;

    const endpoints = extractJsEndpoints(
        content,
        "https://example.com/dashboard"
    );
    const byUrl = Object.fromEntries(
        endpoints.map((endpoint) => [endpoint.url, endpoint])
    );

    assert.equal(byUrl["/api/v1/users?page=1&limit=20"].method, "POST");
    assert.deepEqual(byUrl["/api/v1/users?page=1&limit=20"].parameters, [
        "page",
        "limit",
    ]);
    assert.equal(byUrl["/api/v1/items"].method, "GET");
    assert.equal(byUrl["/api/v2/orders"].method, "PUT");
    assert.equal(byUrl["/api/v1/login"].method, "POST");
    assert.ok(byUrl["/internal/stats"]);
    assert.equal(byUrl["/api/v1/session"].method, "DELETE");
    assert.ok(byUrl["/api/v3"]);
    assert.ok(byUrl["/api/v1/users/:id"]);
    assert.ok(byUrl["/api/v1/teams/${teamId}"]);
    assert.equal(byUrl["https://other.test/api/x"], undefined);
    assert.equal(byUrl["/static/app.js"], undefined);
});

test("extractQueryParameters и parseSitemapUrls", () => {
    assert.deepEqual(
        extractQueryParameters("https://example.com/?a=1&b=2&a=3"),
        ["a", "b"]
    );
    assert.deepEqual(extractQueryParameters("not a url"), []);

    assert.deepEqual(
        parseSitemapUrls(
            "<urlset><url><loc>https://example.com/a?x=1&amp;y=2</loc></url>" +
                "<url><loc> /b </loc></url><url><loc>https://example.com/a?x=1&amp;y=2</loc></url></urlset>"
        ),
        ["https://example.com/a?x=1&y=2", "/b"]
    );
});

test("normalizeCrawlUrl отбрасывает fragment и чужой origin", () => {
    assert.equal(
        normalizeCrawlUrl("https://example.com/a#x", "https://example.com"),
        "https://example.com/a"
    );
    assert.equal(
        normalizeCrawlUrl("https://other.example/a", "https://example.com"),
        null
    );
    assert.equal(normalizeCrawlUrl("javascript:alert(1)"), null);
});

function page(body, contentType = "text/html; charset=utf-8", status = 200) {
    return { status, contentType, body };
}

test("crawlSite обходит same-origin, уважает robots, глубину и sitemap", async () => {
    const origin = "https://site.test";
    const requests = [];
    const pages = new Map([
        [
            `${origin}/robots.txt`,
            page(
                "User-agent: *\nDisallow: /private\nSitemap: /sitemap.xml\n",
                "text/plain"
            ),
        ],
        [
            `${origin}/sitemap.xml`,
            page(
                `<urlset><url><loc>${origin}/from-sitemap</loc></url></urlset>`,
                "application/xml"
            ),
        ],
        [
            `${origin}/`,
            page(
                `<html><head><title>Home</title>
                 <script src="/app.js"></script>
                 <script src="https://cdn.other/app.js"></script>
                 <script>boot("/api/v1/boot");</script>
                 </head><body>
                 <a href="/about">About</a>
                 <a href="/about#frag">About again</a>
                 <a href="/private/secret">Private</a>
                 <a href="https://other.test/x">External</a>
                 </body></html>`
            ),
        ],
        [
            `${origin}/about`,
            page(
                `<html><head><title>About</title></head><body>
                 <a href="/login?ref=about">Login</a>
                 <a href="/deep">Deep</a>
                 </body></html>`
            ),
        ],
        [
            `${origin}/login?ref=about`,
            page(
                `<html><head><title>Login</title></head><body>
                 <form action="/login" method="get">
                   <input name="user">
                   <input type="password" name="pass">
                 </form>
                 </body></html>`
            ),
        ],
        [
            `${origin}/deep`,
            page(`<html><body><a href="/too-deep">Too deep</a></body></html>`),
        ],
        [
            `${origin}/from-sitemap`,
            page(`<html><head><title>Sitemap page</title></head></html>`),
        ],
    ]);

    const fetchPage = async (url) => {
        requests.push(url);
        if (!pages.has(url)) {
            return page("not found", "text/plain", 404);
        }
        return pages.get(url);
    };

    const inlineScripts = [];
    const inventory = await crawlSite({
        startUrl: `${origin}/`,
        fetchPage,
        maxDepth: 2,
        maxPages: 20,
        onInlineScript: (pageUrl, content) => {
            inlineScripts.push({ pageUrl, content });
        },
        now: () => new Date("2026-01-01T00:00:00Z"),
    });

    const urls = inventory.pages.map((entry) => entry.url);
    assert.ok(urls.includes(`${origin}/`));
    assert.ok(urls.includes(`${origin}/about`));
    assert.ok(urls.includes(`${origin}/login?ref=about`));
    assert.ok(urls.includes(`${origin}/deep`));
    assert.ok(urls.includes(`${origin}/from-sitemap`));
    assert.ok(!urls.includes(`${origin}/private/secret`));
    assert.ok(!urls.includes(`${origin}/too-deep`));
    assert.ok(!requests.includes(`${origin}/private/secret`));

    assert.equal(inventory.robots.fetched, true);
    assert.deepEqual(inventory.robots.disallow, ["/private"]);
    assert.deepEqual(inventory.sitemapUrls, [`${origin}/from-sitemap`]);
    assert.equal(inventory.forms.length, 1);
    assert.equal(inventory.forms[0].hasPassword, true);
    assert.equal(inventory.stats.skippedRobots, 1);
    assert.ok(inventory.stats.externalLinks >= 1);
    assert.deepEqual(inventory.scripts, [
        { url: `${origin}/app.js`, page: `${origin}/` },
    ]);
    assert.equal(inventory.stats.scriptsFound, 1);
    assert.equal(inventory.stats.inlineScriptsFound, 1);
    assert.equal(inventory.stats.externalScripts, 1);
    assert.equal(inlineScripts.length, 1);
    assert.equal(inlineScripts[0].pageUrl, `${origin}/`);
    assert.equal(inlineScripts[0].content, 'boot("/api/v1/boot");');
    assert.ok(
        inventory.links.some(
            (link) =>
                link.from === `${origin}/about` &&
                link.to === `${origin}/deep`
        )
    );
    const loginParams = inventory.parameters.find(
        (entry) => entry.url === `${origin}/login?ref=about`
    );
    assert.deepEqual(loginParams.names, ["ref"]);
    assert.equal(inventory.generatedAt, "2026-01-01T00:00:00.000Z");
});

test("crawlSite обходит iframe/object/embed/meta refresh и соблюдает robots для iframe", async () => {
    const origin = "https://frames.test";
    const requests = [];
    const pages = new Map([
        [
            `${origin}/robots.txt`,
            page("User-agent: *\nDisallow: /private-frame\n", "text/plain"),
        ],
        [
            `${origin}/`,
            page(
                `<html><head><title>Frames</title>
                 <base href="/portal/">
                 <meta http-equiv="refresh" content="0;URL=/portal/refresh">
                 <iframe src="/portal/frame"></iframe>
                 <object data="/portal/object"></object>
                 <embed src="/portal/embed">
                 <iframe src="/private-frame"></iframe>
                 <iframe src="https://other.test/external"></iframe>
                 </head><body><a href="/about">About</a></body></html>`
            ),
        ],
        [
            `${origin}/portal/refresh`,
            page(`<html><body><a href="/refresh-child">Child</a></body></html>`),
        ],
        [
            `${origin}/portal/frame`,
            page(`<html><head><title>Frame</title></head></html>`),
        ],
        [
            `${origin}/portal/object`,
            page(`<html><head><title>Object</title></head></html>`),
        ],
        [
            `${origin}/portal/embed`,
            page(`<html><head><title>Embed</title></head></html>`),
        ],
        [
            `${origin}/about`,
            page(`<html><head><title>About</title></head></html>`),
        ],
        [
            `${origin}/refresh-child`,
            page(`<html><head><title>Child</title></head></html>`),
        ],
    ]);

    const fetchPage = async (url) => {
        requests.push(url);
        if (!pages.has(url)) {
            return page("not found", "text/plain", 404);
        }
        return pages.get(url);
    };

    const inventory = await crawlSite({
        startUrl: `${origin}/`,
        fetchPage,
        maxDepth: 2,
        maxPages: 20,
        now: () => new Date("2026-01-01T00:00:00Z"),
    });

    const urls = inventory.pages.map((entry) => entry.url);
    assert.ok(urls.includes(`${origin}/portal/refresh`));
    assert.ok(urls.includes(`${origin}/portal/frame`));
    assert.ok(urls.includes(`${origin}/portal/object`));
    assert.ok(urls.includes(`${origin}/portal/embed`));
    assert.ok(urls.includes(`${origin}/about`));
    assert.ok(urls.includes(`${origin}/refresh-child`));

    assert.ok(!urls.includes(`${origin}/private-frame`));
    assert.ok(!requests.includes(`${origin}/private-frame`));
    assert.ok(!requests.some((url) => url.startsWith("https://other.test/")));
    assert.equal(inventory.stats.skippedRobots, 1);
    assert.ok(inventory.stats.externalLinks >= 1);
    assert.ok(
        inventory.links.some(
            (link) =>
                link.from === `${origin}/` &&
                link.to === `${origin}/portal/frame`
        )
    );
});

test("crawlSite разрешает формы и скрипты вложенных страниц относительно base href и не выходит за origin", async () => {
    const origin = "https://base.test";
    const requests = [];
    const pages = new Map([
        [
            `${origin}/robots.txt`,
            page("User-agent: *\n", "text/plain"),
        ],
        [
            `${origin}/sitemap.xml`,
            page("not found", "text/plain", 404),
        ],
        [
            `${origin}/dir/`,
            page(
                `<html><head>
                 <base href="/app/">
                 <script src="js/main.js"></script>
                 <script src="https://cdn.other/lib.js"></script>
                 </head><body>
                 <a href="next">Next</a>
                 <a href="https://other.test/x">External</a>
                 <form action="submit" method="post"><input name="q"></form>
                 </body></html>`
            ),
        ],
        [
            `${origin}/app/next`,
            page(
                `<html><head>
                 <base href="sub/">
                 <script src="./x.js"></script>
                 </head><body>
                 <form action="save" method="post"><input name="q"></form>
                 </body></html>`
            ),
        ],
    ]);

    const fetchPage = async (url) => {
        requests.push(url);
        if (!pages.has(url)) {
            return page("not found", "text/plain", 404);
        }
        return pages.get(url);
    };

    const inventory = await crawlSite({
        startUrl: `${origin}/dir/`,
        fetchPage,
        maxDepth: 2,
        maxPages: 20,
        now: () => new Date("2026-01-01T00:00:00Z"),
    });

    const urls = inventory.pages.map((entry) => entry.url);
    assert.ok(urls.includes(`${origin}/dir/`));
    assert.ok(urls.includes(`${origin}/app/next`));
    assert.ok(inventory.links.some(
        (link) =>
            link.from === `${origin}/dir/` &&
            link.to === `${origin}/app/next`
    ));
    assert.deepEqual(
        inventory.forms.map((form) => form.action),
        [`${origin}/app/submit`, `${origin}/app/sub/save`]
    );
    assert.deepEqual(inventory.scripts, [
        { url: `${origin}/app/js/main.js`, page: `${origin}/dir/` },
        { url: `${origin}/app/sub/x.js`, page: `${origin}/app/next` },
    ]);
    assert.equal(inventory.stats.externalScripts, 1);
    assert.ok(inventory.stats.externalLinks >= 1);
    assert.ok(!requests.some((url) => !url.startsWith(`${origin}/`)));
    assert.ok(!requests.includes(`${origin}/app/js/main.js`));
});

test("crawlSite ограничивает число страниц", async () => {
    const origin = "https://limit.test";
    let hits = 0;

    const inventory = await crawlSite({
        startUrl: `${origin}/`,
        maxDepth: 3,
        maxPages: 1,
        respectRobots: false,
        fetchPage: async (url) => {
            if (!url.endsWith("/sitemap.xml")) hits += 1;
            return page(`<a href="/next">next</a>`);
        },
    });

    assert.equal(hits, 1);
    assert.equal(inventory.pages.length, 1);
    assert.equal(inventory.truncated.pages, true);
});

test("buildCrawlFindings: пароль в GET и HTTP-action", () => {
    const findings = buildCrawlFindings({
        forms: [
            {
                page: "https://example.com/login",
                action: "https://example.com/login",
                method: "GET",
                hasPassword: true,
                parameters: [
                    { name: "user", type: "text" },
                    { name: "pass", type: "password" },
                ],
            },
            {
                page: "https://example.com/account",
                action: "http://example.com/account",
                method: "POST",
                hasPassword: true,
                parameters: [{ name: "pass", type: "password" }],
            },
            {
                page: "https://example.com/safe",
                action: "https://example.com/safe",
                method: "POST",
                hasPassword: true,
                parameters: [{ name: "pass", type: "password" }],
            },
        ],
    });

    assert.equal(findings.length, 2);
    assert.equal(findings[0].severity, "medium");
    assert.equal(findings[0].category, "crawl");
    assert.match(findings[0].id, /^crawl\.password-get\./);
    assert.equal(findings[1].severity, "high");
    assert.match(findings[1].id, /^crawl\.password-http\./);
});
