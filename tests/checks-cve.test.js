import test from "node:test";
import assert from "node:assert/strict";
import {
    createCheckRegistry,
    runChecks,
} from "../lib/checks/index.js";
import {
    buildNucleiArgs,
    createCveInventoryCheck,
    createNucleiCheck,
    parseNucleiOutput,
} from "../lib/checks/cve.js";

const BASE = "https://checks.test";

function fakeClient(handler) {
    const requests = [];
    return {
        requests,
        async request(url, options = {}) {
            requests.push({ url, options });
            return handler(url, options);
        },
    };
}

async function runOne(check, options = {}) {
    const client = fakeClient(
        options.handler ||
            (() => {
                throw new Error("запрос не должен вызываться");
            })
    );
    const result = await runChecks({
        registry: createCheckRegistry([check]),
        httpClient: client,
        baseUrl: BASE,
        inventory: options.inventory ?? null,
        selected: options.selected,
        active: options.active !== false,
        maxRequestsPerCheck: options.maxRequestsPerCheck || 20,
        timeoutMs: options.timeoutMs || 15_000,
        rate: 0,
    });
    return { result, checkResult: result.results[0], client };
}

function technologies(overrides = {}) {
    return {
        components: [
            { name: "nginx", version: "1.24.0", source: "server-header" },
            { name: "lodash", version: "4.17.20", source: "manifest" },
        ],
        advisories: [
            {
                advisoryId: "CVE-2024-0001",
                aliases: ["GHSA-xxxx"],
                severity: "high",
                summary: "nginx issue",
                component: {
                    name: "nginx",
                    version: "1.24.0",
                    source: "server-header",
                },
                fixed: ["1.25.0"],
                references: ["https://example.com/cve"],
            },
        ],
        npm: {
            vulnerabilities: [
                {
                    name: "lodash",
                    version: "4.17.20",
                    severity: "moderate",
                    range: "<4.17.21",
                    titles: ["Prototype Pollution"],
                    references: ["https://example.com/npm"],
                    fixAvailable: { name: "lodash", version: "4.17.21" },
                },
            ],
        },
        settings: { advisoriesPath: "data/osv.json" },
        ...overrides,
    };
}

test("cve.inventory превращает advisories и npm audit в находки без запросов", async () => {
    const { checkResult, client } = await runOne(createCveInventoryCheck(), {
        inventory: { technologies: technologies() },
    });

    assert.equal(checkResult.status, "completed");
    assert.equal(client.requests.length, 0);
    assert.equal(checkResult.findings.length, 2);

    const advisory = checkResult.findings.find((finding) =>
        finding.id.startsWith("inventory.advisory.")
    );
    assert.equal(advisory.severity, "high");
    assert.equal(advisory.category, "inventory");
    assert.ok(advisory.evidence.includes("nginx 1.24.0"));
    assert.ok(advisory.evidence.includes("source: server-header"));
    assert.ok(advisory.evidence.includes("CVE-2024-0001"));
    assert.ok(advisory.evidence.includes("GHSA-xxxx"));

    const npm = checkResult.findings.find((finding) =>
        finding.id.startsWith("inventory.npm.")
    );
    assert.equal(npm.severity, "medium");
    assert.ok(npm.evidence.includes("lodash@4.17.20"));
    assert.ok(npm.evidence.includes("source: npm audit"));
});

test("cve.inventory не выдумывает CVE без кэша и npm audit", async () => {
    const { checkResult, client } = await runOne(createCveInventoryCheck(), {
        inventory: {
            technologies: {
                components: [{ name: "nginx", version: null }],
                advisories: [],
                npm: null,
                settings: {},
            },
        },
    });

    assert.equal(checkResult.findings.length, 0);
    assert.equal(client.requests.length, 0);
    assert.ok(
        checkResult.notes.some(
            (note) =>
                note.includes("компонентов: 1") &&
                note.includes("офлайн-кэш не задан") &&
                note.includes("npm audit не запускался")
        )
    );
});

test("cve.inventory без технологий в inventory пишет заметку", async () => {
    const { checkResult } = await runOne(createCveInventoryCheck(), {
        inventory: {},
    });
    assert.equal(checkResult.findings.length, 0);
    assert.ok(
        checkResult.notes.some((note) =>
            note.includes("нет технологий")
        )
    );
});

test("cve.inventory соблюдает maxFindings", async () => {
    const many = technologies({
        advisories: [
            technologies().advisories[0],
            {
                ...technologies().advisories[0],
                advisoryId: "CVE-2024-0002",
            },
            {
                ...technologies().advisories[0],
                advisoryId: "CVE-2024-0003",
            },
        ],
    });

    const { checkResult } = await runOne(
        createCveInventoryCheck({ maxFindings: 1 }),
        { inventory: { technologies: many } }
    );
    assert.equal(checkResult.findings.length, 1);
});

test("buildNucleiArgs включает только safe mode без interactsh и агрессивных тегов", () => {
    const args = buildNucleiArgs("https://target.test", {
        rateLimit: 5,
        severity: "critical,high",
        requestTimeout: 15,
    });

    assert.equal(args[0], "-u");
    assert.equal(args[1], "https://target.test");
    assert.ok(args.includes("-jsonl"));
    assert.ok(args.includes("-no-interactsh"));
    assert.ok(args.includes("-disable-update-check"));
    assert.equal(args[args.indexOf("-tags") + 1], "cve");
    assert.equal(
        args[args.indexOf("-exclude-tags") + 1],
        "intrusive,bruteforce,fuzz,dos"
    );
    assert.equal(args[args.indexOf("-severity") + 1], "critical,high");
    assert.equal(args[args.indexOf("-rate-limit") + 1], "5");
    assert.equal(args[args.indexOf("-timeout") + 1], "15");
});

test("parseNucleiOutput разбирает JSONL, чистит query и дедуплицирует", () => {
    const stdout = [
        JSON.stringify({
            "template-id": "CVE-2024-0001",
            info: {
                name: "Test CVE",
                severity: "high",
                classification: { "cve-id": ["CVE-2024-0001"] },
                reference: [
                    "https://nvd.nist.gov/vuln/detail/CVE-2024-0001",
                    "not-a-url",
                ],
            },
            "matched-at": "https://target.test/path?x=1#frag",
        }),
        "not json",
        JSON.stringify({
            "template-id": "CVE-2024-0002",
            info: { name: "Another", severity: "critical" },
            matched: "https://target.test/a",
        }),
        JSON.stringify({
            "template-id": "CVE-2024-0001",
            info: { name: "Dup" },
            "matched-at": "https://target.test/path?x=2",
        }),
    ].join("\n");

    const parsed = parseNucleiOutput(stdout);
    assert.equal(parsed.length, 2);
    assert.equal(parsed[0].templateId, "CVE-2024-0001");
    assert.equal(parsed[0].matchedAt, "https://target.test/path");
    assert.equal(parsed[0].cveId, "CVE-2024-0001");
    assert.deepEqual(parsed[0].references, [
        "https://nvd.nist.gov/vuln/detail/CVE-2024-0001",
    ]);
    assert.equal(parsed[1].severity, "critical");
});

test("cve.nuclei выключен по умолчанию и требует opt-in", async () => {
    let executed = false;
    const { checkResult } = await runOne(
        createNucleiCheck({
            exec: async () => {
                executed = true;
                return { stdout: "" };
            },
        }),
        {}
    );

    assert.equal(executed, false);
    assert.equal(checkResult.findings.length, 0);
    assert.ok(
        checkResult.notes.some((note) => note.includes("cve.nuclei=false"))
    );
});

test("cve.nuclei пропускается без nuclei и без --active", async () => {
    const missing = await runOne(
        createNucleiCheck({
            nuclei: true,
            resolveBinary: () => null,
            exec: async () => {
                throw new Error("не должен вызываться");
            },
        }),
        {}
    );
    assert.equal(missing.checkResult.findings.length, 0);
    assert.ok(
        missing.checkResult.notes.some((note) =>
            note.includes("nuclei не найден")
        )
    );

    let executed = false;
    const skipped = await runOne(
        createNucleiCheck({
            nuclei: true,
            resolveBinary: () => "/usr/local/bin/nuclei",
            exec: async () => {
                executed = true;
                return { stdout: "" };
            },
        }),
        { active: false }
    );
    assert.equal(executed, false);
    assert.equal(skipped.checkResult.status, "skipped");
});

test("cve.nuclei запускает safe-команду и создаёт кандидатов на подтверждение", async () => {
    const calls = [];
    const stdout = [
        JSON.stringify({
            "template-id": "CVE-2024-0001",
            info: {
                name: "Test CVE",
                severity: "high",
                classification: { "cve-id": ["CVE-2024-0001"] },
                reference: [
                    "https://nvd.nist.gov/vuln/detail/CVE-2024-0001",
                ],
            },
            "matched-at": "https://target.test/path?x=1",
        }),
        JSON.stringify({
            "template-id": "tech-detect",
            info: { name: "Tech detect", severity: "info" },
            "matched-at": "https://target.test/",
        }),
    ].join("\n");

    const { checkResult, client } = await runOne(
        createNucleiCheck({
            nuclei: true,
            resolveBinary: () => "/usr/local/bin/nuclei",
            exec: async (binary, args) => {
                calls.push({ binary, args });
                return { stdout };
            },
        }),
        {}
    );

    assert.equal(client.requests.length, 0);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].binary, "/usr/local/bin/nuclei");
    assert.ok(calls[0].args.includes("-no-interactsh"));

    assert.equal(checkResult.findings.length, 1);
    const finding = checkResult.findings[0];
    assert.ok(finding.id.startsWith("checks.cve.nuclei."));
    assert.equal(finding.severity, "high");
    assert.equal(finding.confidence, "high");
    assert.ok(finding.evidence.includes("CVE-2024-0001"));
    assert.ok(finding.evidence.includes("source: nuclei") || finding.evidence.includes("источник: nuclei"));
    assert.ok(finding.remediation.includes("вручную"));
});

test("cve.nuclei разбирает stdout при ненулевом коде и сообщает об ошибке", async () => {
    const stdout = JSON.stringify({
        "template-id": "CVE-2024-0002",
        info: { name: "Another", severity: "critical" },
        matched: "https://target.test/a",
    });
    const withStdout = new Error("exit 1");
    withStdout.stdout = stdout;

    const parsed = await runOne(
        createNucleiCheck({
            nuclei: true,
            resolveBinary: () => "nuclei",
            exec: async () => {
                throw withStdout;
            },
        }),
        {}
    );
    assert.equal(parsed.checkResult.findings.length, 1);

    const failed = await runOne(
        createNucleiCheck({
            nuclei: true,
            resolveBinary: () => "nuclei",
            exec: async () => {
                throw new Error("boom");
            },
        }),
        {}
    );
    assert.equal(failed.checkResult.findings.length, 0);
    assert.ok(
        failed.checkResult.notes.some((note) =>
            note.includes("ошибка nuclei")
        )
    );
});
