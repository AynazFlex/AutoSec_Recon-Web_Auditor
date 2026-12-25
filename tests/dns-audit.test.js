import test from "node:test";
import assert from "node:assert/strict";
import {
    flattenTxtRecords,
    evaluateSpf,
    evaluateDmarc,
} from "../lib/dns-audit.js";

const ids = (result) => result.findings.map((finding) => finding.id);

test("flattenTxtRecords разворачивает dns.resolveTxt и отбрасывает пустые", () => {
    assert.deepEqual(
        flattenTxtRecords([
            ["v=spf1 ", "include:_spf.example.com ~all"],
            [],
            ["", "  "],
            "v=DMARC1; p=reject",
            null,
        ]),
        [
            "v=spf1",
            "include:_spf.example.com ~all",
            "v=DMARC1; p=reject",
        ]
    );
    assert.deepEqual(flattenTxtRecords(null), []);
    assert.deepEqual(flattenTxtRecords(["a", "", "b"]), ["a", "b"]);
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
