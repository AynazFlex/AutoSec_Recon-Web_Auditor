import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { EventEmitter } from "node:events";
import {
    buildTlsTargets,
    classifyTlsError,
    buildTlsFindings,
    probeWeakProtocols,
    parseSubjectAltNames,
    collectCertSubdomains,
} from "../lib/tls.js";
import { createScope } from "../lib/scope.js";

test("buildTlsTargets добавляет apex и дедуплицирует живые хосты", () => {
    const targets = buildTlsTargets(
        "https://example.com",
        [
            "https://api.example.com [200]",
            "http://api.example.com [301]",
            "http://shop.example.com:8080/path [200]",
            "некорректная строка",
        ],
        25
    );

    assert.deepEqual(
        targets.map((target) => target.url),
        [
            "https://example.com",
            "https://api.example.com",
            "https://shop.example.com:8080",
        ]
    );
    assert.equal(targets[1].hostname, "api.example.com");
    assert.equal(targets[2].host, "shop.example.com:8080");
});

test("buildTlsTargets соблюдает лимит хостов", () => {
    const targets = buildTlsTargets(
        "https://example.com",
        [
            "https://a.example.com",
            "https://b.example.com",
            "https://c.example.com",
        ],
        2
    );

    assert.equal(targets.length, 2);
    assert.deepEqual(
        targets.map((target) => target.hostname),
        ["example.com", "a.example.com"]
    );
});

test("buildTlsTargets отбрасывает хосты вне scope до лимита", () => {
    const scope = createScope({ domain: "example.com" });
    const targets = buildTlsTargets(
        "https://example.com",
        [
            "https://evil.com",
            "https://api.example.com",
            "https://example.com.evil.com",
            "https://b.example.com",
        ],
        2,
        scope
    );

    assert.deepEqual(
        targets.map((target) => target.url),
        ["https://example.com", "https://api.example.com"]
    );
});

test("classifyTlsError различает сертификат, сеть и прочие ошибки", () => {
    assert.equal(classifyTlsError("CERT_HAS_EXPIRED"), "certificate");
    assert.equal(
        classifyTlsError("ERR_TLS_CERT_ALTNAME_INVALID"),
        "certificate"
    );
    assert.equal(classifyTlsError("ECONNREFUSED"), "network");
    assert.equal(classifyTlsError("ERR_STREAM_PREMATURE_CLOSE"), "other");
});

test("buildTlsFindings формирует находки по каждому проблемному хосту", () => {
    const findings = buildTlsFindings([
        { host: "a.example.com", valid: false, error: "CERT_HAS_EXPIRED" },
        { host: "b.example.com", valid: false, error: "ECONNREFUSED" },
        {
            host: "c.example.com",
            valid: true,
            daysRemaining: 12,
            validTo: "2026-12-17T00:00:00.000Z",
        },
        { host: "d.example.com", valid: true, daysRemaining: 120 },
    ]);

    assert.equal(findings.length, 3);
    assert.ok(
        findings.some(
            (finding) =>
                finding.id === "tls.invalid:a.example.com" &&
                finding.severity === "high"
        )
    );
    assert.ok(
        findings.some(
            (finding) => finding.id === "web.https.unavailable:b.example.com"
        )
    );
    assert.ok(
        findings.some(
            (finding) =>
                finding.id === "tls.expiring:c.example.com" &&
                finding.severity === "medium" &&
                finding.evidence.includes("12")
        )
    );
    assert.ok(!findings.some((finding) => finding.id.includes("d.example.com")));
});


function createMockConnect(behavior) {
    const calls = [];
    const connect = (options) => {
        calls.push(options);
        const socket = new EventEmitter();
        socket.destroy = () => {
            socket.destroyed = true;
        };
        const action =
            typeof behavior === "function"
                ? behavior(options)
                : behavior[options.minVersion];

        if (action === "success") {
            process.nextTick(() => socket.emit("secureConnect"));
        } else if (action === "hang") {
            // Ничего не эмитим — сработает таймаут probe.
        } else {
            const code = action || "ECONNREFUSED";
            process.nextTick(() => {
                const err = new Error(code);
                err.code = code;
                socket.emit("error", err);
            });
        }
        return socket;
    };
    return { connect, calls };
}

test("probeWeakProtocols: mock handshake TLSv1.1 → supported содержит TLSv1.1 и finding medium", async () => {
    const { connect, calls } = createMockConnect({ TLSv1: "UNSUPPORTED", "TLSv1.1": "success" });
    const result = await probeWeakProtocols(
        { host: "a.example.com", hostname: "a.example.com", url: "https://a.example.com/" },
        { connect, timeout: 200 }
    );

    assert.deepEqual(result.supported, ["TLSv1.1"]);
    assert.equal(calls.length, 2);
    assert.deepEqual(
        calls.map((call) => [call.minVersion, call.maxVersion]),
        [
            ["TLSv1", "TLSv1"],
            ["TLSv1.1", "TLSv1.1"],
        ]
    );
    for (const call of calls) {
        assert.equal(call.host, "a.example.com");
        assert.equal(call.port, 443);
        assert.equal(call.servername, "a.example.com");
        assert.equal(call.rejectUnauthorized, false);
    }

    const findings = buildTlsFindings([
        {
            host: "a.example.com",
            valid: true,
            daysRemaining: 200,
            weakProtocols: result.supported,
        },
    ]);
    assert.equal(findings.length, 1);
    const finding = findings[0];
    assert.equal(finding.id, "tls.weak-protocol:a.example.com");
    assert.equal(finding.severity, "medium");
    assert.equal(finding.confidence, "medium");
    assert.ok(finding.evidence.includes("a.example.com"));
    assert.ok(finding.evidence.includes("TLSv1.1"));
    assert.ok(/1\.2/.test(finding.remediation));
});

test("probeWeakProtocols: ошибки/таймаут всех попыток → пустой список, без weak-находки", async () => {
    for (const [behavior, timeout] of [
        [{ TLSv1: "ECONNREFUSED", "TLSv1.1": "ECONNREFUSED" }, 200],
        [{ TLSv1: "ERR_SSL_UNSUPPORTED_PROTOCOL", "TLSv1.1": "ERR_SSL_UNSUPPORTED_PROTOCOL" }, 200],
        [{ TLSv1: "ECONNRESET", "TLSv1.1": "ETIMEDOUT" }, 200],
        [{ TLSv1: "hang", "TLSv1.1": "hang" }, 20],
    ]) {
        const { connect } = createMockConnect(behavior);
        const result = await probeWeakProtocols("https://a.example.com/", {
            connect,
            timeout,
        });
        assert.deepEqual(result.supported, []);

        const findings = buildTlsFindings([
            {
                host: "a.example.com",
                valid: true,
                daysRemaining: 200,
                weakProtocols: result.supported,
            },
        ]);
        assert.deepEqual(findings, []);
    }
});

test("probeWeakProtocols: таймаут удерживает event loop до разрешения probe", () => {
    const tlsModule = new URL("../lib/tls.js", import.meta.url).href;
    const script = `
        import { EventEmitter } from "node:events";
        import { probeWeakProtocols } from ${JSON.stringify(tlsModule)};
        const connect = () => {
            const socket = new EventEmitter();
            socket.destroy = () => {};
            return socket;
        };
        const result = await probeWeakProtocols("https://a.example.com/", {
            connect,
            timeout: 20,
        });
        console.log("resolved", result.supported.length);
    `;
    const child = spawnSync(
        process.execPath,
        ["--input-type=module", "-e", script],
        { encoding: "utf8", timeout: 5000 }
    );

    assert.equal(child.status, 0, child.stderr);
    assert.match(child.stdout, /resolved 0/);
});

test("buildTlsFindings: weakProtocols []/отсутствует и TLSv1.2/1.3 не дают находку", () => {
    const cases = [
        undefined,
        [],
        ["TLSv1.2"],
        ["TLSv1.3"],
        ["TLSv1.2", "TLSv1.3"],
    ];
    for (const weakProtocols of cases) {
        const findings = buildTlsFindings([
            { host: "a.example.com", valid: true, daysRemaining: 200, weakProtocols },
        ]);
        assert.deepEqual(findings, []);
    }
});

test("buildTlsFindings: поддержка только TLSv1.0, только TLSv1.1 или обоих + дубли", () => {
    const cases = [
        [["TLSv1"], ["TLSv1"]],
        [["TLSv1.1"], ["TLSv1.1"]],
        [["TLSv1", "TLSv1.1"], ["TLSv1", "TLSv1.1"]],
        [["TLSv1", "TLSv1", "TLSv1.1"], ["TLSv1", "TLSv1.1"]],
    ];
    for (const [input, expected] of cases) {
        const findings = buildTlsFindings([
            { host: "a.example.com", valid: true, daysRemaining: 200, weakProtocols: input },
        ]);
        assert.equal(findings.length, 1);
        assert.ok(findings[0].id.startsWith("tls.weak-protocol:"));
        for (const protocol of expected) {
            assert.ok(findings[0].evidence.includes(protocol));
        }
    }
});

test("probeWeakProtocols: IPv6 и нестандартный порт в target", async () => {
    const fromUrl = createMockConnect({ TLSv1: "UNSUPPORTED", "TLSv1.1": "success" });
    await probeWeakProtocols("https://[2001:db8::1]:8443/app", {
        connect: fromUrl.connect,
        timeout: 200,
    });
    for (const call of fromUrl.calls) {
        assert.equal(call.host, "2001:db8::1");
        assert.equal(call.port, 8443);
        assert.equal(call.servername, "2001:db8::1");
    }

    const fromObject = createMockConnect({ TLSv1: "success", "TLSv1.1": "UNSUPPORTED" });
    const result = await probeWeakProtocols(
        { host: "[2001:db8::1]:9443", hostname: "[2001:db8::1]", url: "https://[2001:db8::1]:9443" },
        { connect: fromObject.connect, timeout: 200 }
    );
    assert.deepEqual(result.supported, ["TLSv1"]);
    assert.equal(fromObject.calls[0].host, "2001:db8::1");
    assert.equal(fromObject.calls[0].port, 9443);

    const fromHostPort = createMockConnect({ TLSv1: "UNSUPPORTED", "TLSv1.1": "UNSUPPORTED" });
    await probeWeakProtocols("shop.example.com:8443", {
        connect: fromHostPort.connect,
        timeout: 200,
    });
    assert.equal(fromHostPort.calls[0].host, "shop.example.com");
    assert.equal(fromHostPort.calls[0].port, 8443);
});

test("probeWeakProtocols: синхронная ошибка connect/невалидный target не роняют probe", async () => {
    const throwingConnect = () => {
        throw new Error("sync connect failure");
    };
    const result = await probeWeakProtocols("https://a.example.com/", {
        connect: throwingConnect,
        timeout: 50,
    });
    assert.deepEqual(result.supported, []);

    const empty = await probeWeakProtocols("", { timeout: 50 });
    assert.deepEqual(empty.supported, []);
});


test("parseSubjectAltNames: DNS-имена, wildcard сохраняется, IP/email отбрасываются", () => {
    assert.deepEqual(
        parseSubjectAltNames(
            "DNS:A.Example.com, DNS:*.example.com, IP Address:127.0.0.1, email:admin@example.com"
        ),
        ["a.example.com", "*.example.com"]
    );
});

test("parseSubjectAltNames: отсутствующий/пустой SAN и только IP/email → пустой список", () => {
    for (const input of [
        undefined,
        null,
        "",
        "   ",
        "IP Address:127.0.0.1, IP Address:::1",
        "email:user@example.com",
        "URI:https://example.com/",
        123,
        { dns: ["example.com"] },
        "DNS:bad name, DNS:, DNS:a@example.com",
    ]) {
        assert.deepEqual(parseSubjectAltNames(input), []);
    }
});

test("parseSubjectAltNames: пробелы/дубли/верхний регистр нормализуются, >50 имён обрезаются", () => {
    const input = [
        " DNS: Example.COM ",
        "DNS:example.com.",
        "DNS:EXAMPLE.COM",
        "DNS: api.example.com ",
        ...Array.from({ length: 70 }, (_, index) => `DNS:h${index}.example.com`),
    ].join(", ");

    const names = parseSubjectAltNames(input);
    assert.equal(names.length, 50);
    assert.equal(names[0], "example.com");
    assert.equal(names[1], "api.example.com");
    assert.equal(names[2], "h0.example.com");
    assert.equal(new Set(names).size, names.length);
    assert.ok(names.every((name) => name === name.toLowerCase()));
    assert.ok(!names.some((name) => name.includes(" ")));
});

test("collectCertSubdomains: scope оставляет same-scope SAN, исключает wildcard и внешние домены", () => {
    const scope = createScope({ domain: "example.com" });
    const results = [
        { host: "a.example.com", san: ["a.example.com", "*.example.com", "b.example.com", "evil.com"] },
        { host: "b.example.com", san: ["API.Example.COM", "api.example.com", "127.0.0.1"] },
        { host: "c.example.com" },
    ];

    assert.deepEqual(
        collectCertSubdomains(results, scope),
        ["a.example.com", "api.example.com", "b.example.com"]
    );
    assert.deepEqual(collectCertSubdomains([], scope), []);
    assert.deepEqual(collectCertSubdomains(results, scope, { max: 1 }), ["a.example.com"]);
    assert.deepEqual(collectCertSubdomains(results, scope, { max: 0 }), []);
});

test("collectCertSubdomains: без scope фильтрует по домену результатов; невалидный/бросающий scope безопасен", () => {
    const results = [
        { host: "a.example.com", hostname: "a.example.com", san: ["a.example.com", "www.example.com", "evil.com", "*.example.com"] },
        { host: "b.other.org", san: ["b.other.org", "x.other.org", "a.example.com.evil.com"] },
    ];

    assert.deepEqual(
        collectCertSubdomains(results, null),
        ["a.example.com", "b.other.org", "www.example.com", "x.other.org"]
    );

    assert.deepEqual(
        collectCertSubdomains(results, { allowsUrl: () => { throw new Error("bad scope"); } }),
        []
    );

    assert.deepEqual(
        collectCertSubdomains(results, { allowsUrl: (url) => url === "not a valid url" }),
        []
    );

    assert.deepEqual(
        collectCertSubdomains([{ host: "[2001:db8::1]", san: ["::1", "example.com"] }], null),
        []
    );
});
