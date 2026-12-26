import test from "node:test";
import assert from "node:assert/strict";
import { detectCms } from "../lib/cms.js";

test("detectCms узнаёт Next.js, WordPress, 1C-Bitrix и Drupal по разным источникам", () => {
    const next = detectCms({
        html: '<script src="/_next/static/chunks/app.js"></script>',
    });
    assert.equal(next.primary, "Next.js (React)");
    assert.ok(
        next.detected.some(
            (entry) =>
                entry.name === "Next.js (React)" &&
                entry.source === "html" &&
                entry.confidence === "high"
        )
    );

    const wordpressHtml = detectCms({
        html: '<link rel="stylesheet" href="/wp-content/themes/demo/style.css">',
    });
    assert.equal(wordpressHtml.primary, "WordPress");

    const wordpressMeta = detectCms({
        html: '<meta name="generator" content="WordPress 6.5.2">',
    });
    assert.equal(wordpressMeta.primary, "WordPress");
    assert.ok(wordpressMeta.detected.some((entry) => entry.source === "meta"));

    const wordpressHeader = detectCms({
        headers: { "X-Powered-By": "WordPress" },
    });
    assert.equal(wordpressHeader.primary, "WordPress");
    assert.ok(wordpressHeader.detected.some((entry) => entry.source === "header"));

    const wordpressCookie = detectCms({
        cookies: "wordpress_test_cookie=WP%20Cookie%20check; wordpress_logged_in_x=1",
    });
    assert.equal(wordpressCookie.primary, "WordPress");
    assert.ok(wordpressCookie.detected.some((entry) => entry.source === "cookie"));

    const bitrix = detectCms({
        html: '<script src="/bitrix/js/main/core.js"></script>',
    });
    assert.equal(bitrix.primary, "1C-Bitrix");

    const bitrixMeta = detectCms({
        html: '<meta content="1C-Bitrix" name="generator">',
    });
    assert.equal(bitrixMeta.primary, "1C-Bitrix");

    const drupalHeader = detectCms({
        headers: { "x-drupal-cache": "HIT" },
    });
    assert.equal(drupalHeader.primary, "Drupal");
    assert.ok(drupalHeader.detected.some((entry) => entry.source === "header"));

    const drupalHtml = detectCms({
        html: '<img src="/sites/default/files/logo.png">',
    });
    assert.equal(drupalHtml.primary, "Drupal");

    const drupalMeta = detectCms({
        html: '<meta name="generator" content="Drupal 10 (https://www.drupal.org)">',
    });
    assert.equal(drupalMeta.primary, "Drupal");
});

test("detectCms узнаёт Joomla, Shopify, Nuxt и Tilda", () => {
    assert.equal(
        detectCms({ html: '<link href="/media/jui/css/bootstrap.css">' }).primary,
        "Joomla"
    );
    assert.equal(
        detectCms({
            html: '<meta name="generator" content="Joomla! - Open Source Content Management">',
        }).primary,
        "Joomla"
    );
    assert.equal(
        detectCms({
            html: '<script src="https://cdn.shopify.com/s/files/theme.js"></script>',
        }).primary,
        "Shopify"
    );
    const shopifyHeader = detectCms({
        headers: { "X-Shopify-Stage": "production" },
    });
    assert.equal(shopifyHeader.primary, "Shopify");
    assert.ok(shopifyHeader.detected.some((entry) => entry.source === "header"));

    assert.equal(
        detectCms({ html: '<script src="/_nuxt/entry.js"></script>' }).primary,
        "Nuxt"
    );
    assert.equal(
        detectCms({ html: "<script>window.__NUXT__={};</script>" }).primary,
        "Nuxt"
    );
    assert.equal(
        detectCms({
            html: '<img src="https://static.tildacdn.com/images/logo.png">',
        }).primary,
        "Tilda"
    );
    assert.equal(
        detectCms({
            html: '<meta name="generator" content="Tilda">',
        }).primary,
        "Tilda"
    );
});

test("detectCms не угадывает CMS по обычному HTML и мусорным данным", () => {
    const plain = detectCms({
        html: "<html><body><div id=\"root\"></div><p>Обычная страница</p></body></html>",
        headers: { Server: "nginx", "X-Powered-By": "ASP.NET" },
        cookies: "session=abc; theme=dark",
    });
    assert.equal(plain.primary, "Custom / Static HTML");
    assert.deepEqual(plain.detected, []);

    const react = detectCms({
        html: '<div data-reactroot=""></div><script src="/static/app.js"></script>',
    });
    assert.equal(react.primary, "Custom / Static HTML");
    assert.deepEqual(react.detected, []);

    for (const garbage of [
        {},
        { html: null, headers: null, cookies: null },
        { html: { bad: true }, headers: ["not", "an", "object"], cookies: 42 },
        { headers: { "X-Powered-By": [null, 12, { bad: true }] }, cookies: [] },
    ]) {
        assert.doesNotThrow(() => detectCms(garbage));
        const result = detectCms(garbage);
        assert.equal(result.primary, "Custom / Static HTML");
        assert.deepEqual(result.detected, []);
    }
});

test("detectCms соблюдает приоритет, регистр заголовков и массивы значений", () => {
    const html = `
<meta name="GENERATOR" content="WordPress 6.0">
<link href="/media/jui/css/x.css">
<script src="/_next/static/app.js"></script>
<script src="https://cdn.shopify.com/app.js"></script>
`;
    const result = detectCms({
        html,
        headers: { "x-powered-by": ["Express", "WordPress"], "X-SHOPIFY-STAGE": "live" },
    });

    assert.equal(result.primary, "Next.js (React)");
    assert.deepEqual(
        result.detected.map((entry) => entry.name),
        ["Next.js (React)", "WordPress", "Joomla", "Shopify"]
    );
    assert.ok(result.detected.every((entry) => typeof entry.confidence === "string"));
    assert.ok(result.detected.every((entry) => typeof entry.source === "string"));

    const turbopack = detectCms({ html: "<script>turbopack: true</script>" });
    assert.equal(turbopack.primary, "Next.js (React)");
    assert.equal(turbopack.detected[0].confidence, "medium");

    const arrayHeader = detectCms({
        headers: { "X-POWERED-BY": ["Express", "WordPress"] },
    });
    assert.equal(arrayHeader.primary, "WordPress");

    const empty = detectCms({ html: "" });
    assert.equal(empty.primary, "Custom / Static HTML");
    assert.deepEqual(empty.detected, []);
});
