import test from "node:test";
import assert from "node:assert/strict";
import {
    flattenTxtRecords,
    evaluateSpf,
    evaluateDmarc,
    evaluateCaa,
    evaluateMtaSts,
    evaluateTlsRpt,
    resolveCaaSafe,
} from "../lib/dns-audit.js";

const ids = (result) => result.findings.map((finding) => finding.id);

test("flattenTxtRecords склеивает чанки одной TXT-записи и отбрасывает пустые/нестроковые", () => {
    assert.deepEqual(
        flattenTxtRecords([
            ["v=spf1 ", "include:_spf.example.com ~all"],
            [],
            ["", "  "],
            ["partial", null, 42, " record "],
            "v=DMARC1; p=reject",
            null,
        ]),
        [
            "v=spf1 include:_spf.example.com ~all",
            "partial record",
            "v=DMARC1; p=reject",
        ]
    );
    assert.deepEqual(flattenTxtRecords(null), []);
    assert.deepEqual(flattenTxtRecords([]), []);
    assert.deepEqual(flattenTxtRecords(["a", "", "b"]), ["a", "b"]);
    assert.deepEqual(flattenTxtRecords([["v=DMARC1;", " p=reject"]]), [
        "v=DMARC1; p=reject",
    ]);
});

test("evaluateSpf: chunked SPF c include и -all склеивается в одну запись", () => {
    const result = evaluateSpf(
        [["v=spf1 include:_spf.exa", "mple.com -all"]],
        "example.com"
    );
    assert.equal(result.status, "ok");
    assert.equal(result.lookups, 1);
    assert.equal(result.detail, "v=spf1 include:_spf.example.com -all");
    assert.deepEqual(ids(result), []);
});

test("evaluateDmarc: chunked DMARC c p=reject и rua разбирается после склейки", () => {
    const record = "v=DMARC1; p=reject; rua=mailto:dmarc@example.com";
    const result = evaluateDmarc(
        [["v=DMARC1; p=rej", "ect; rua=mailto:dmarc@", "example.com"]],
        "example.com"
    );
    assert.equal(result.status, "ok");
    assert.equal(result.detail, record);
    assert.equal(result.policy, "reject");
    assert.equal(result.rua, "mailto:dmarc@example.com");
    assert.deepEqual(ids(result), []);
});

test("evaluateSpf: пустые чанки, не-SPF запись и запись без ведущего v=spf1 игнорируются", () => {
    const empty = evaluateSpf([["", "  "], [null, 7]], "example.com");
    assert.equal(empty.status, "missing");
    assert.deepEqual(ids(empty), ["dns.spf.missing"]);

    const nonSpf = evaluateSpf([["unrelated TXT"], ["v=DMARC1; p=reject"]], "example.com");
    assert.equal(nonSpf.status, "missing");
    assert.deepEqual(ids(nonSpf), ["dns.spf.missing"]);

    const noPrefix = evaluateSpf([["spf1 include:_spf.example.com -all"]], "example.com");
    assert.equal(noPrefix.status, "missing");
    assert.deepEqual(ids(noPrefix), ["dns.spf.missing"]);
});

test("evaluateSpf: отсутствие записи даёт dns.spf.missing", () => {
    const result = evaluateSpf([], "example.com");
    assert.equal(result.status, "missing");
    assert.equal(result.lookups, 0);
    assert.deepEqual(ids(result), ["dns.spf.missing"]);
    assert.equal(result.findings[0].evidence, "example.com");
});

test("evaluateSpf: несколько SPF-записей дают dns.spf.multiple и сохраняют разбор первой", () => {
    const result = evaluateSpf(
        [
            "v=spf1 include:_spf.example.com -all",
            "v=spf1 ip4:192.0.2.1 ~all",
        ],
        "example.com"
    );
    assert.equal(result.status, "ok");
    assert.deepEqual(ids(result), ["dns.spf.multiple"]);
    assert.equal(result.lookups, 1);
});

test("evaluateSpf: квалификаторы +all/~all/?all и отсутствие all", () => {
    const plus = evaluateSpf(["v=spf1 ip4:192.0.2.1 +all"], "example.com");
    assert.equal(plus.status, "critical");
    assert.deepEqual(ids(plus), ["dns.spf.plus-all"]);

    for (const qualifier of ["~", "?"]) {
        const soft = evaluateSpf(
            [`v=spf1 ip4:192.0.2.1 ${qualifier}all`],
            "example.com"
        );
        assert.equal(soft.status, "warning");
        assert.deepEqual(ids(soft), ["dns.spf.softfail"]);
    }

    const noAll = evaluateSpf(["v=spf1 include:_spf.example.com"], "example.com");
    assert.equal(noAll.status, "warning");
    assert.deepEqual(ids(noAll), ["dns.spf.no-all"]);
});

test("evaluateSpf: лимит 10 DNS-lookup — ровно 10 без находки, 11 с находкой", () => {
    const ten = evaluateSpf(
        [
            "v=spf1 include:_spf1.example.com include:_spf2.example.com include:_spf3.example.com " +
                "a mx ptr exists:%{i}.x.example.com redirect=_spf.example.com " +
                "include:_spf4.example.com include:_spf5.example.com -all",
        ],
        "example.com"
    );
    assert.equal(ten.lookups, 10);
    assert.equal(ten.status, "ok");
    assert.deepEqual(ids(ten), []);

    const eleven = evaluateSpf(
        [
            "v=spf1 include:_spf1.example.com include:_spf2.example.com include:_spf3.example.com " +
                "a mx ptr exists:%{i}.x.example.com redirect=_spf.example.com " +
                "include:_spf4.example.com include:_spf5.example.com include:_spf6.example.com -all",
        ],
        "example.com"
    );
    assert.equal(eleven.lookups, 11);
    assert.equal(eleven.status, "ok");
    assert.deepEqual(ids(eleven), ["dns.spf.lookup-limit"]);
    assert.equal(eleven.findings[0].severity, "medium");
    assert.ok(eleven.findings[0].evidence.includes("11"));
    assert.ok(
        eleven.findings[0].evidence.includes("include:_spf6.example.com")
    );
});

test("evaluateSpf: ip4/ip6/all/exp= не считаются lookup, варианты a/mx/ptr/exists/redirect считаются", () => {
    const result = evaluateSpf(
        [
            "v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 a:host.example.com/24 " +
                "mx:mail.example.com/24 ptr:example.com exists:%{i}.x.example.com " +
                "redirect=_spf.example.com exp=explain.example.com -all",
        ],
        "example.com"
    );
    assert.equal(result.lookups, 5);
    assert.deepEqual(ids(result), []);

    const bareA = evaluateSpf(["v=spf1 a/24 mx ~all"], "example.com");
    assert.equal(bareA.lookups, 2);
});

test("evaluateSpf: принимает массив массивов как от dns.resolveTxt", () => {
    const result = evaluateSpf(
        [["v=spf1 include:_spf.example.com -all"]],
        "example.com"
    );
    assert.equal(result.status, "ok");
    assert.equal(result.lookups, 1);
    assert.equal(result.detail, "v=spf1 include:_spf.example.com -all");
});

test("evaluateDmarc: отсутствие записи даёт dns.dmarc.missing", () => {
    const result = evaluateDmarc([["v=spf1 -all"]], "example.com");
    assert.equal(result.status, "missing");
    assert.equal(result.policy, null);
    assert.equal(result.pct, null);
    assert.equal(result.rua, null);
    assert.deepEqual(ids(result), ["dns.dmarc.missing"]);
    assert.equal(result.findings[0].evidence, "_dmarc.example.com");
});

test("evaluateDmarc: p=quarantine/reject с pct=100 и rua дают ok без новых находок", () => {
    for (const policy of ["quarantine", "reject"]) {
        const record = `v=DMARC1; p=${policy}; pct=100; rua=mailto:dmarc@example.com`;
        const result = evaluateDmarc([record], "example.com");
        assert.equal(result.status, "ok");
        assert.equal(result.detail, record);
        assert.equal(result.policy, policy);
        assert.equal(result.pct, 100);
        assert.equal(result.rua, "mailto:dmarc@example.com");
        assert.deepEqual(ids(result), []);
    }
});

test("evaluateDmarc: p=none, отсутствие p и pct без p дают dns.dmarc.none", () => {
    const none = evaluateDmarc(
        ["v=DMARC1; p=none; rua=mailto:dmarc@example.com"],
        "example.com"
    );
    assert.equal(none.status, "warning");
    assert.equal(none.policy, "none");
    assert.deepEqual(ids(none), ["dns.dmarc.none"]);

    const noPolicy = evaluateDmarc(["v=DMARC1; pct=50"], "example.com");
    assert.equal(noPolicy.status, "warning");
    assert.equal(noPolicy.policy, null);
    assert.deepEqual(ids(noPolicy).sort(), ["dns.dmarc.no-rua", "dns.dmarc.none", "dns.dmarc.pct"]);
});

test("evaluateDmarc: pct<100 даёт low-находку dns.dmarc.pct, pct=100/отсутствует — нет", () => {
    const half = evaluateDmarc(
        ["v=DMARC1; p=reject; pct=50; rua=mailto:dmarc@example.com"],
        "example.com"
    );
    assert.equal(half.status, "ok");
    assert.equal(half.pct, 50);
    assert.deepEqual(ids(half), ["dns.dmarc.pct"]);
    assert.equal(half.findings[0].severity, "low");

    const zero = evaluateDmarc(
        ["v=DMARC1; p=reject; pct=0; rua=mailto:dmarc@example.com"],
        "example.com"
    );
    assert.equal(zero.pct, 0);
    assert.deepEqual(ids(zero), ["dns.dmarc.pct"]);

    const absent = evaluateDmarc(
        ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
        "example.com"
    );
    assert.equal(absent.pct, null);
    assert.deepEqual(ids(absent), []);
});

test("evaluateDmarc: отсутствующий или пустой rua даёт info dns.dmarc.no-rua", () => {
    const missing = evaluateDmarc(
        ["v=DMARC1; p=reject; pct=100"],
        "example.com"
    );
    assert.equal(missing.status, "ok");
    assert.equal(missing.rua, null);
    assert.deepEqual(ids(missing), ["dns.dmarc.no-rua"]);
    assert.equal(missing.findings[0].severity, "info");

    const empty = evaluateDmarc(
        ["v=DMARC1; p=quarantine; rua=; pct=100"],
        "example.com"
    );
    assert.equal(empty.status, "ok");
    assert.equal(empty.rua, null);
    assert.deepEqual(ids(empty), ["dns.dmarc.no-rua"]);
});

test("evaluateDmarc: регистр, пробелы и массив массивов TXT", () => {
    const record = "  v=DMARC1 ; P = Reject ; PCT = 75 ; RUA = mailto:a@example.com ";
    const result = evaluateDmarc([[record]], "example.com");
    assert.equal(result.status, "ok");
    assert.equal(result.policy, "reject");
    assert.equal(result.pct, 75);
    assert.equal(result.rua, "mailto:a@example.com");
    assert.deepEqual(ids(result), ["dns.dmarc.pct"]);
});

test("evaluateCaa: issue/issuewild/iodef в объектах и строках → ok без находок", () => {
    const objects = evaluateCaa(
        [
            { critical: 0, issue: "letsencrypt.org" },
            { critical: 0, issuewild: "example.org" },
            { critical: 128, iodef: "mailto:security@example.com" },
        ],
        "example.com"
    );
    assert.equal(objects.status, "ok");
    assert.deepEqual(ids(objects), []);
    assert.ok(objects.detail.includes("issue"));
    assert.ok(objects.detail.includes("letsencrypt.org"));
    assert.ok(objects.detail.includes("issuewild"));
    assert.ok(objects.detail.includes("iodef"));

    const strings = evaluateCaa(
        ['0 issue "pki.goog"', "issuewild ;"],
        "example.com"
    );
    assert.equal(strings.status, "ok");
    assert.deepEqual(ids(strings), []);
    assert.ok(strings.detail.includes("pki.goog"));
});

test("evaluateCaa: отсутствие записей/пустые/мусорные значения → dns.caa.missing (low)", () => {
    for (const value of [[], null, undefined, [null], [""], ["   "], [{}]]) {
        const result = evaluateCaa(value, "example.com");
        assert.equal(result.status, "missing");
        assert.deepEqual(ids(result), ["dns.caa.missing"]);
        assert.equal(result.findings[0].severity, "low");
        assert.equal(result.findings[0].evidence, "example.com");
    }
});

test("evaluateCaa: записи без issue всё равно считаются наличием", () => {
    const wildcard = evaluateCaa([{ issuewild: "ca.example" }], "example.com");
    assert.equal(wildcard.status, "ok");
    assert.deepEqual(ids(wildcard), []);
    assert.ok(wildcard.detail.includes("issuewild"));

    const iodef = evaluateCaa(
        [{ critical: 128, iodef: "mailto:sec@example.com" }],
        "example.com"
    );
    assert.equal(iodef.status, "ok");
    assert.deepEqual(ids(iodef), []);

    const criticalOnly = evaluateCaa(
        [{ critical: 128, issue: "" }],
        "example.com"
    );
    assert.equal(criticalOnly.status, "missing");
});

test("evaluateMtaSts: v=STSv1 с регистром/пробелами и массивом массивов → ok", () => {
    const flat = evaluateMtaSts(["v=STSv1; id=20260101"], "example.com");
    assert.equal(flat.status, "ok");
    assert.deepEqual(ids(flat), []);
    assert.ok(flat.detail.includes("HTTPS-политика не проверялась"));
    assert.ok(flat.detail.includes("v=STSv1"));

    const nested = evaluateMtaSts(
        [["unrelated TXT"], ["  V = STSv1 ; ID=abc123  "]],
        "example.com"
    );
    assert.equal(nested.status, "ok");
    assert.deepEqual(ids(nested), []);
    assert.ok(nested.detail.includes("V = STSv1"));
});

test("evaluateMtaSts: пустые/мусорные TXT и v=spf1 → dns.mta-sts.missing (low)", () => {
    for (const value of [
        [],
        null,
        undefined,
        ["", "   "],
        ["v=spf1 include:_spf.example.com -all"],
        ["garbage"],
        [["v=spf1 -all"]],
    ]) {
        const result = evaluateMtaSts(value, "example.com");
        assert.equal(result.status, "missing");
        assert.deepEqual(ids(result), ["dns.mta-sts.missing"]);
        assert.equal(result.findings[0].severity, "low");
        assert.equal(result.findings[0].evidence, "_mta-sts.example.com");
    }
});

test("evaluateTlsRpt: v=TLSRPTv1 с rua, регистром и вложенным массивом → ok", () => {
    const flat = evaluateTlsRpt(
        ["v=TLSRPTv1; rua=mailto:tlsrpt@example.com"],
        "example.com"
    );
    assert.equal(flat.status, "ok");
    assert.deepEqual(ids(flat), []);
    assert.ok(flat.detail.includes("TLSRPTv1"));

    const nested = evaluateTlsRpt(
        [["  v = tlsrptv1 ; RUA=mailto:reports@example.com "]],
        "example.com"
    );
    assert.equal(nested.status, "ok");
    assert.deepEqual(ids(nested), []);
});

test("evaluateTlsRpt: пустые/мусорные TXT и v=STSv1/v=spf1 → dns.tls-rpt.missing (info)", () => {
    for (const value of [
        [],
        null,
        undefined,
        ["", "   "],
        ["v=STSv1; id=1"],
        ["v=spf1 -all"],
        ["garbage"],
        [["v=spf1 -all"]],
    ]) {
        const result = evaluateTlsRpt(value, "example.com");
        assert.equal(result.status, "missing");
        assert.deepEqual(ids(result), ["dns.tls-rpt.missing"]);
        assert.equal(result.findings[0].severity, "info");
        assert.equal(result.findings[0].evidence, "_smtp._tls.example.com");
    }
});

test("resolveCaaSafe: отсутствие resolveCaa и ошибки не роняют скан", async () => {
    assert.deepEqual(await resolveCaaSafe({}, "example.com"), []);
    assert.deepEqual(await resolveCaaSafe(null, "example.com"), []);
    assert.deepEqual(
        await resolveCaaSafe(
            {
                resolveCaa: async () => {
                    throw new Error("ENODATA");
                },
            },
            "example.com"
        ),
        []
    );
    assert.deepEqual(
        await resolveCaaSafe(
            {
                resolveCaa: async () => [{ issue: "letsencrypt.org" }],
            },
            "example.com"
        ),
        [{ issue: "letsencrypt.org" }]
    );
});
