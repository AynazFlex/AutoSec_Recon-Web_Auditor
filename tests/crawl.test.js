import test from "node:test";
import assert from "node:assert/strict";
import {
    parseRobotsTxt,
    isAllowedByRobots,
    extractLinks,
    extractForms,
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
                `<html><head><title>Home</title></head><body>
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

    const inventory = await crawlSite({
        startUrl: `${origin}/`,
        fetchPage,
        maxDepth: 2,
        maxPages: 20,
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
