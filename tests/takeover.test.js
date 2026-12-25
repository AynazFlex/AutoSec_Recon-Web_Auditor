import test from "node:test";
import assert from "node:assert/strict";
import {
    CLOUD_FINGERPRINTS,
    resolveTakeover,
    buildTakeoverFinding,
} from "../lib/takeover.js";

function dnsError(code) {
    const err = new Error(code);
    err.code = code;
    return err;
}

function rejectCode(code) {
    return async () => {
        throw dnsError(code);
    };
}

const noMoreCnames = async () => [];

test("CLOUD_FINGERPRINTS сохраняет прежние и добавляет новые SaaS-паттерны", () => {
    const names = CLOUD_FINGERPRINTS.map((entry) => entry.name);
    for (const name of [
        "GitHub Pages",
        "Heroku",
        "Amazon S3",
        "Amazon S3 (legacy)",
        "Azure",
        "Zendesk",
        "Shopify",
        "Bitbucket",
        "Netlify",
        "Vercel",
        "Surge",
        "Unbounce",
        "Amazon S3 Website",
        "Fastly",
        "Pantheon",
        "Ghost",
        "Readme.io",
        "Statuspage",
    ]) {
        assert.ok(names.includes(name), `нет fingerprint ${name}`);
    }

    const providerFor = (host) =>
        CLOUD_FINGERPRINTS.find((entry) => entry.pattern.test(host))?.name;

    assert.equal(providerFor("dangling.github.io"), "GitHub Pages");
    assert.equal(
        providerFor("bucket.s3-website-us-east-1.amazonaws.com"),
        "Amazon S3 Website"
    );
    assert.equal(providerFor("app.fastly.net"), "Fastly");
    assert.equal(providerFor("site.pantheonsite.io"), "Pantheon");
    assert.equal(providerFor("blog.ghost.io"), "Ghost");
    assert.equal(providerFor("docs.readme.io"), "Readme.io");
    assert.equal(providerFor("status.statuspage.io"), "Statuspage");
});

test("resolveTakeover: прямой CNAME на GitHub Pages с NXDOMAIN → подтверждённый takeover", async () => {
    const calls = [];
    const entries = await resolveTakeover("sub.example.com", {
        resolveCname: async (host) => {
            calls.push(["cname", host]);
            return host === "sub.example.com" ? ["dangling.github.io"] : [];
        },
        resolve4: rejectCode("NXDOMAIN"),
        resolve6: rejectCode("ENOTFOUND"),
    });

    assert.equal(entries.length, 1);
    const entry = entries[0];
    assert.equal(entry.subdomain, "sub.example.com");
    assert.equal(entry.cname, "dangling.github.io");
    assert.equal(entry.provider, "GitHub Pages");
    assert.equal(entry.takeoverRisk, true);
    assert.equal(entry.reason, "unresolved");
    assert.deepEqual(entry.chain, ["sub.example.com", "dangling.github.io"]);

    const finding = buildTakeoverFinding(entry);
    assert.equal(finding.id, "takeover.sub.example.com");
    assert.equal(finding.severity, "critical");
    assert.equal(finding.category, "takeover");
    assert.ok(finding.evidence.includes("sub.example.com"));
    assert.ok(finding.evidence.includes("dangling.github.io"));
    assert.ok(finding.evidence.includes("GitHub Pages"));
    assert.ok(finding.evidence.includes("→"));
    assert.ok(finding.recommendation.includes("Удалите CNAME"));
});

test("resolveTakeover: валидный CNAME с A-записью не считается takeover", async () => {
    const entries = await resolveTakeover("sub.example.com", {
        resolveCname: async (host) =>
            host === "sub.example.com" ? ["app.github.io"] : [],
        resolve4: async (host) =>
            host === "app.github.io" ? ["185.199.108.153"] : [],
        resolve6: rejectCode("ENODATA"),
    });

    assert.equal(entries.length, 1);
    assert.equal(entries[0].provider, "GitHub Pages");
    assert.equal(entries[0].takeoverRisk, false);
    assert.equal(entries[0].reason, "resolved");
    assert.equal(buildTakeoverFinding(entries[0]), null);
});

test("resolveTakeover: неизвестный провайдер и CNAME без fingerprint → нет находки", async () => {
    let resolved = false;
    const entries = await resolveTakeover("sub.example.com", {
        resolveCname: async (host) =>
            host === "sub.example.com" ? ["edge.unknown-provider.tld"] : [],
        resolve4: async () => {
            resolved = true;
            return ["203.0.113.10"];
        },
        resolve6: noMoreCnames,
    });

    assert.deepEqual(entries, []);
    assert.equal(resolved, false);
    assert.equal(
        buildTakeoverFinding({ subdomain: "sub.example.com", takeoverRisk: false }),
        null
    );
});

test("resolveTakeover: цепочка из 3 CNAME с NXDOMAIN в конце", async () => {
    const cnameMap = {
        "sub.example.com": ["mid.example.com"],
        "mid.example.com": ["cdn.github.io"],
        "cdn.github.io": [],
    };
    const entries = await resolveTakeover("sub.example.com", {
        resolveCname: async (host) => cnameMap[host] ?? [],
        resolve4: rejectCode("ENOTFOUND"),
        resolve6: rejectCode("ENODATA"),
    });

    assert.equal(entries.length, 1);
    const entry = entries[0];
    assert.deepEqual(entry.chain, [
        "sub.example.com",
        "mid.example.com",
        "cdn.github.io",
    ]);
    assert.equal(entry.cname, "cdn.github.io");
    assert.equal(entry.provider, "GitHub Pages");
    assert.equal(entry.takeoverRisk, true);
    assert.equal(entry.reason, "unresolved");
    const finding = buildTakeoverFinding(entry);
    assert.equal(finding.id, "takeover.sub.example.com");
    assert.ok(
        finding.evidence.includes("sub.example.com → mid.example.com → cdn.github.io")
    );
});

test("resolveTakeover: цикл CNAME обнаруживается и не даёт takeover", async () => {
    const entries = await resolveTakeover("sub.example.com", {
        resolveCname: async (host) => {
            if (host === "sub.example.com") return ["site.github.io"];
            if (host === "site.github.io") return ["sub.example.com"];
            return [];
        },
        resolve4: rejectCode("NXDOMAIN"),
        resolve6: rejectCode("NXDOMAIN"),
    });

    assert.equal(entries.length, 1);
    assert.equal(entries[0].takeoverRisk, false);
    assert.equal(entries[0].reason, "cycle");
    assert.deepEqual(entries[0].chain, [
        "sub.example.com",
        "site.github.io",
        "sub.example.com",
    ]);
    assert.equal(buildTakeoverFinding(entries[0]), null);
});

test("resolveTakeover: временные ошибки SERVFAIL/ETIMEDOUT/ECONNREFUSED → не takeover", async () => {
    for (const [code4, code6] of [
        ["SERVFAIL", "SERVFAIL"],
        ["ETIMEDOUT", "ETIMEOUT"],
        ["ECONNREFUSED", "ECONNREFUSED"],
        ["EAI_AGAIN", "SERVFAIL"],
        ["ENOTFOUND", "SERVFAIL"],
    ]) {
        const entries = await resolveTakeover("sub.example.com", {
            resolveCname: async (host) =>
                host === "sub.example.com" ? ["down.github.io"] : [],
            resolve4: rejectCode(code4),
            resolve6: rejectCode(code6),
        });

        assert.equal(entries.length, 1);
        assert.equal(entries[0].takeoverRisk, false);
        assert.equal(entries[0].reason, "unresolved-transient");
        assert.equal(buildTakeoverFinding(entries[0]), null);
    }
});

test("resolveTakeover: ENODATA/ENOTFOUND/NXDOMAIN без A/AAAA → подтверждённый takeover", async () => {
    for (const [code4, code6] of [
        ["ENODATA", "ENODATA"],
        ["ENOTFOUND", "ENOTFOUND"],
        ["NXDOMAIN", "ENODATA"],
    ]) {
        const entries = await resolveTakeover("sub.example.com", {
            resolveCname: async (host) =>
                host === "sub.example.com" ? ["ghost.github.io"] : [],
            resolve4: rejectCode(code4),
            resolve6: rejectCode(code6),
        });

        assert.equal(entries[0].takeoverRisk, true);
        assert.equal(entries[0].reason, "unresolved");
    }
});

test("resolveTakeover: пустой список CNAME и ошибка resolveCname → пустой результат без исключения", async () => {
    const empty = await resolveTakeover("sub.example.com", {
        resolveCname: async () => [],
        resolve4: rejectCode("ENOTFOUND"),
        resolve6: rejectCode("ENOTFOUND"),
    });
    assert.deepEqual(empty, []);

    const broken = await resolveTakeover("sub.example.com", {
        resolveCname: rejectCode("SERVFAIL"),
        resolve4: rejectCode("ENOTFOUND"),
        resolve6: rejectCode("ENOTFOUND"),
    });
    assert.deepEqual(broken, []);
});

test("resolveTakeover: лимит глубины ограничивает цепочку и не уходит дальше maxDepth", async () => {
    const resolvedHosts = [];
    const cnameMap = {
        "sub.example.com": ["a1.example.com"],
        "a1.example.com": ["a2.example.com"],
        "a2.example.com": ["a3.example.com"],
        "a3.example.com": ["deep.github.io"],
        "deep.github.io": [],
    };

    const capped = await resolveTakeover("sub.example.com", {
        maxDepth: 2,
        resolveCname: async (host) => {
            resolvedHosts.push(host);
            return cnameMap[host] ?? [];
        },
        resolve4: rejectCode("NXDOMAIN"),
        resolve6: rejectCode("NXDOMAIN"),
    });
    // Провайдер за пределами лимита не достигается — находки нет.
    assert.deepEqual(capped, []);
    assert.ok(!resolvedHosts.includes("a3.example.com"));

    const full = await resolveTakeover("sub.example.com", {
        maxDepth: 5,
        resolveCname: async (host) => cnameMap[host] ?? [],
        resolve4: rejectCode("NXDOMAIN"),
        resolve6: rejectCode("NXDOMAIN"),
    });
    assert.equal(full.length, 1);
    assert.deepEqual(full[0].chain, [
        "sub.example.com",
        "a1.example.com",
        "a2.example.com",
        "a3.example.com",
        "deep.github.io",
    ]);
    assert.equal(full[0].takeoverRisk, true);
});

test("resolveTakeover: нормализует регистр/точку и принимает строку вместо массива CNAME", async () => {
    const entries = await resolveTakeover("Sub.Example.COM", {
        resolveCname: async (host) =>
            host === "sub.example.com" ? "Dangling.GitHub.IO." : [],
        resolve4: rejectCode("NXDOMAIN"),
        resolve6: rejectCode("NXDOMAIN"),
    });

    assert.equal(entries.length, 1);
    assert.equal(entries[0].subdomain, "Sub.Example.COM");
    assert.equal(entries[0].cname, "dangling.github.io");
    assert.equal(entries[0].provider, "GitHub Pages");
    assert.equal(entries[0].takeoverRisk, true);
});
