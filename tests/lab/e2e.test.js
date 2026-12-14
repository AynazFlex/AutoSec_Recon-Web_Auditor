import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
    SCENARIOS_PATH,
    evaluateExpectations,
    loadScenarios,
    runScenario,
    selectScenarios,
    validateScenarios,
} from "./e2e-runner.js";
import {
    close,
    createVulnerableFixtureServer,
    listen,
} from "./fixture-server.js";

test("lab/e2e-scenarios.json валиден и не выходит за loopback", () => {
    const document = loadScenarios(SCENARIOS_PATH);

    assert.equal(document.schemaVersion, "1.0");
    assert.deepEqual(validateScenarios(document), []);
    assert.ok(document.scenarios.length >= 4);

    const names = document.scenarios.map((scenario) => scenario.name);
    assert.equal(new Set(names).size, names.length);
    for (const scenario of document.scenarios) {
        const url = new URL(scenario.baseUrl);
        assert.equal(
            url.hostname,
            "127.0.0.1",
            `${scenario.name}: только loopback`
        );
        assert.ok(
            scenario.expect.findings.length > 0,
            `${scenario.name}: нет ожиданий`
        );
    }
});

test("валидатор сценариев ловит внешний URL, дубли и неизвестные проверки", () => {
    const document = {
        schemaVersion: "1.0",
        scenarios: [
            {
                name: "bad",
                domain: "bad.local",
                baseUrl: "https://example.com/",
                checks: ["unknown.check"],
                expect: { findings: [{ prefix: "checks." }] },
            },
            {
                name: "bad",
                domain: "bad.local",
                baseUrl: "http://127.0.0.1:3000",
                checks: ["headers.csp"],
                expect: { findings: [{ prefix: "checks.csp" }] },
            },
        ],
    };

    const errors = validateScenarios(document);
    assert.ok(errors.some((error) => error.includes("loopback")));
    assert.ok(errors.some((error) => error.includes("неизвестная проверка")));
    assert.ok(errors.some((error) => error.includes("повторяется")));
});

test("selectScenarios фильтрует профиль и явные имена", () => {
    const document = loadScenarios(SCENARIOS_PATH);

    const core = selectScenarios(document, { profile: "core" });
    assert.ok(core.length > 0);
    assert.ok(core.every((scenario) => (scenario.profile || "core") === "core"));

    const one = selectScenarios(document, {
        profile: "core",
        names: ["dvwa-reflected-xss"],
    });
    assert.deepEqual(
        one.map((scenario) => scenario.name),
        ["dvwa-reflected-xss"]
    );

    assert.throws(
        () =>
            selectScenarios(document, {
                profile: "core",
                names: ["nope"],
            }),
        /неизвестные E2E-сценарии/
    );
});

test("evaluateExpectations требует находку, severity и попадание в summary", () => {
    const finding = {
        id: "checks.xss.abc",
        severity: "high",
    };
    const summary = {
        checks: {
            results: [
                {
                    id: "xss.reflected",
                    status: "completed",
                    findings: [finding],
                },
            ],
        },
        findings: [finding],
    };

    const ok = evaluateExpectations(summary, {
        findings: [{ prefix: "checks.xss.", severity: "high" }],
    });
    assert.equal(ok.ok, true);
    assert.deepEqual(ok.matched, ["checks.xss.abc"]);

    const missing = evaluateExpectations(summary, {
        findings: [{ prefix: "checks.sqli.error." }],
    });
    assert.equal(missing.ok, false);
    assert.match(missing.failures[0], /найдено 0/);

    const severity = evaluateExpectations(summary, {
        findings: [{ prefix: "checks.xss.", severity: "critical" }],
    });
    assert.equal(severity.ok, false);
    assert.match(severity.failures[0], /severity critical/);

    const notExported = evaluateExpectations(
        { ...summary, findings: [] },
        { findings: [{ prefix: "checks.xss." }] }
    );
    assert.equal(notExported.ok, false);
    assert.match(notExported.failures[0], /summary\.findings/);

    const errored = evaluateExpectations(
        {
            checks: {
                results: [
                    {
                        id: "xss.reflected",
                        status: "error",
                        error: "boom",
                        findings: [],
                    },
                ],
            },
            findings: [],
        },
        { findings: [{ prefix: "checks.xss." }] }
    );
    assert.equal(errored.ok, false);
    assert.ok(errored.failures.some((failure) => failure.includes("boom")));
});

test(
    "E2E: сканер находит XSS, SQLi, CSP и cookie-флаги на офлайн-фикстуре",
    { timeout: 120000 },
    async () => {
        const server = createVulnerableFixtureServer();
        const port = await listen(server);
        const workspace = fs.mkdtempSync(
            path.join(os.tmpdir(), "autosec-e2e-fixture-")
        );

        try {
            const scenario = {
                name: "offline-fixture",
                target: "fixture",
                profile: "core",
                domain: "fixture.local",
                baseUrl: `http://127.0.0.1:${port}/`,
                active: true,
                crawl: true,
                crawlPages: 5,
                api: false,
                inventory: false,
                checks: [
                    "headers.csp",
                    "cookies.flags",
                    "xss.reflected",
                    "sqli.error",
                ],
                expect: {
                    findings: [
                        {
                            prefix: "checks.csp.missing",
                            severity: "medium",
                        },
                        {
                            prefix: "checks.cookies",
                            severity: "medium",
                        },
                        {
                            prefix: "checks.xss.",
                            severity: "high",
                        },
                        {
                            prefix: "checks.sqli.error.",
                            severity: "high",
                        },
                    ],
                },
            };

            const result = await runScenario(scenario, { workspace });
            assert.equal(result.timedOut, false);
            assert.equal(result.code, 0, result.stderr);
            assert.ok(result.runDir, "каталог прогона создан");
            assert.ok(result.summary, "summary.json создан");

            const evaluation = evaluateExpectations(
                result.summary,
                scenario.expect
            );
            assert.equal(
                evaluation.ok,
                true,
                evaluation.failures.join("; ")
            );
            assert.ok(
                evaluation.matched.some((id) => id.startsWith("checks.xss."))
            );
            assert.ok(
                evaluation.matched.some((id) =>
                    id.startsWith("checks.sqli.error.")
                )
            );

            assert.equal(result.files.summary, true);
            assert.equal(result.files.checks, true);
            assert.equal(result.files.findings, true);
            assert.equal(result.files.sarif, true);
            assert.equal(result.files.report, true);
            assert.equal(result.files.artifacts, true);

            for (const file of [
                "summary.json",
                "checks.json",
                "findings.json",
                "findings.sarif",
                "report.html",
                "artifacts.json",
            ]) {
                assert.ok(
                    fs.existsSync(path.join(result.runDir, file)),
                    `${file} существует`
                );
            }
        } finally {
            await close(server);
            fs.rmSync(workspace, { recursive: true, force: true });
        }
    }
);
