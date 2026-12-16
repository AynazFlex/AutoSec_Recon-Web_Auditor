import test from "node:test";
import assert from "node:assert/strict";
import {
    createCheckRegistry,
    runChecks,
} from "../lib/checks/index.js";
import {
    UPLOAD_SURFACE_CHECK,
    buildUploadBody,
    createUploadProbeCheck,
} from "../lib/checks/upload.js";
import { createRaceSurfaceCheck } from "../lib/checks/race.js";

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
                throw new Error("GET не должен вызываться");
            })
    );
    const writeClient = options.writeHandler
        ? fakeClient(options.writeHandler)
        : null;
    const result = await runChecks({
        registry: createCheckRegistry([check]),
        httpClient: client,
        writeClient,
        baseUrl: BASE,
        inventory: options.inventory ?? null,
        selected: options.selected,
        active: options.active !== false,
        maxRequestsPerCheck: options.maxRequestsPerCheck || 20,
        timeoutMs: options.timeoutMs || 15_000,
        rate: 0,
    });
    return { result, checkResult: result.results[0], client, writeClient };
}

function response(body = "", status = 200, headers = {}) {
    return { status, headers, data: body };
}

const uploadForm = {
    page: "https://checks.test/account",
    action: "https://checks.test/upload",
    method: "POST",
    enctype: "multipart/form-data",
    hasFile: true,
    parameters: [
        { name: "file", type: "file" },
        { name: "description", type: "text" },
    ],
};

test("upload.surface находит форму, HTTP-action и upload-endpoint", async () => {
    const inventory = {
        forms: [
            uploadForm,
            {
                page: "https://checks.test/account",
                action: "http://checks.test/upload",
                method: "POST",
                enctype: "multipart/form-data",
                hasFile: true,
                parameters: [{ name: "photo", type: "file" }],
            },
        ],
        urls: [
            {
                url: "https://checks.test/api/avatar",
                source: "js",
                methods: ["POST"],
                parameters: ["image"],
            },
            {
                url: "https://checks.test/about",
                source: "crawl",
                methods: ["GET"],
                parameters: [],
            },
        ],
    };

    const { checkResult, client } = await runOne(UPLOAD_SURFACE_CHECK, {
        inventory,
    });

    assert.equal(checkResult.status, "completed");
    const ids = checkResult.findings.map((finding) => finding.id);
    assert.ok(ids.some((id) => id.startsWith("checks.upload.insecure-action.")));
    assert.ok(ids.some((id) => id.startsWith("checks.upload.surface.")));
    assert.ok(ids.some((id) => id.startsWith("checks.upload.endpoint.")));
    assert.equal(client.requests.length, 0);

    const insecure = checkResult.findings.find((finding) =>
        finding.id.startsWith("checks.upload.insecure-action.")
    );
    assert.equal(insecure.severity, "high");
    assert.ok(insecure.evidence.includes("http://checks.test/upload"));
});

test("upload.surface без форм и endpoint'ов только пишет заметку", async () => {
    const { checkResult, client } = await runOne(UPLOAD_SURFACE_CHECK, {
        inventory: { forms: [], urls: [] },
    });

    assert.equal(checkResult.findings.length, 0);
    assert.equal(client.requests.length, 0);
    assert.ok(
        checkResult.notes.some((note) => note.includes("upload-endpoint'ов не найдено"))
    );
});

test("buildUploadBody формирует multipart с безопасным text/plain", () => {
    const { body, boundary } = buildUploadBody({
        fieldName: "file",
        filename: "autosec-test.txt",
        content: "hello",
    });
    const text = body.toString("utf-8");

    assert.ok(boundary.startsWith("----autosec-"));
    assert.ok(text.includes(`Content-Disposition: form-data; name="file"`));
    assert.ok(text.includes(`filename="autosec-test.txt"`));
    assert.ok(text.includes("Content-Type: text/plain"));
    assert.ok(text.includes("\r\n\r\nhello\r\n"));
    assert.ok(text.endsWith(`--${boundary}--\r\n`));
});

test("upload.probe выключен по умолчанию и требует write-клиент", async () => {
    const disabled = await runOne(createUploadProbeCheck(), {
        inventory: { forms: [uploadForm] },
    });
    assert.equal(disabled.checkResult.findings.length, 0);
    assert.equal(disabled.client.requests.length, 0);
    assert.ok(
        disabled.checkResult.notes.some((note) =>
            note.includes("upload.probe=false")
        )
    );

    const noClient = await runOne(
        createUploadProbeCheck({ probe: true }),
        { inventory: { forms: [uploadForm] } }
    );
    assert.equal(noClient.checkResult.findings.length, 0);
    assert.ok(
        noClient.checkResult.notes.some((note) =>
            note.includes("write-клиент не сконфигурирован")
        )
    );
});

test("upload.probe загружает только .txt и предупреждает об очистке", async () => {
    const check = createUploadProbeCheck({ probe: true, maxForms: 2 });

    const { checkResult, writeClient } = await runOne(check, {
        inventory: { forms: [uploadForm] },
        writeHandler: () => response("upload ok", 201),
    });

    assert.equal(checkResult.findings.length, 1);
    const finding = checkResult.findings[0];
    assert.ok(finding.id.startsWith("checks.upload.probe-accepted."));
    assert.equal(finding.severity, "info");
    assert.ok(finding.evidence.includes(".txt"));
    assert.ok(finding.remediation.includes("удалите его вручную"));

    assert.equal(writeClient.requests.length, 1);
    const request = writeClient.requests[0];
    assert.equal(request.options.method, "POST");
    assert.ok(
        request.options.headers["Content-Type"].startsWith(
            "multipart/form-data; boundary=----autosec-"
        )
    );
    assert.ok(Buffer.isBuffer(request.options.data));

    const body = request.options.data.toString("utf-8");
    assert.ok(body.includes('filename="autosec-'));
    assert.ok(body.includes(".txt"));
    assert.ok(body.includes("Content-Type: text/plain"));
    assert.ok(body.includes("no executable content"));
    assert.ok(!body.includes(".php"));
    assert.ok(!body.includes("image/svg"));
});

test("upload.probe соблюдает maxForms и обрабатывает отказ и safe mode", async () => {
    const check = createUploadProbeCheck({
        probe: true,
        maxForms: 1,
    });
    const secondForm = {
        ...uploadForm,
        action: "https://checks.test/avatar",
        parameters: [{ name: "avatar", type: "file" }],
    };

    const limited = await runOne(check, {
        inventory: { forms: [uploadForm, secondForm] },
        writeHandler: () => response("ok", 200),
    });
    assert.equal(limited.writeClient.requests.length, 1);
    assert.equal(limited.checkResult.findings.length, 1);

    const rejected = await runOne(
        createUploadProbeCheck({ probe: true }),
        {
            inventory: { forms: [uploadForm] },
            writeHandler: () => response("bad type", 415),
        }
    );
    assert.equal(rejected.checkResult.findings.length, 0);
    assert.ok(
        rejected.checkResult.notes.some((note) => note.includes("отклонил файл"))
    );

    const blocked = await runOne(
        createUploadProbeCheck({ probe: true }),
        {
            inventory: { forms: [uploadForm] },
            writeHandler: () => {
                const error = new Error("POST запрещён в safe mode");
                error.code = "ERR_METHOD_NOT_ALLOWED";
                throw error;
            },
        }
    );
    assert.equal(blocked.checkResult.status, "completed");
    assert.ok(
        blocked.checkResult.notes.some((note) =>
            note.includes("POST запрещён safe mode")
        )
    );
});

test("upload.surface не считает /_next/image upload-endpoint и даёт info об image optimizer", async () => {
    const inventory = {
        forms: [],
        urls: [
            {
                url: "https://checks.test/_next/image?url=https%3A%2F%2Fevil.example%2Fsecret.png&w=640",
                source: "crawl",
                status: 200,
                methods: [],
                parameters: [],
            },
            {
                url: "https://checks.test/upload",
                source: "crawl",
                status: 200,
                methods: ["POST"],
                parameters: [],
            },
        ],
    };

    const { checkResult, client } = await runOne(UPLOAD_SURFACE_CHECK, {
        inventory,
    });

    assert.equal(checkResult.status, "completed");
    assert.equal(client.requests.length, 0);

    const ids = checkResult.findings.map((finding) => finding.id);
    assert.ok(ids.includes("next.image-optimizer"));

    const nextInfo = checkResult.findings.find(
        (finding) => finding.id === "next.image-optimizer"
    );
    assert.equal(nextInfo.severity, "info");
    assert.ok(/image optimizer Next\.js/i.test(nextInfo.title));
    assert.ok(nextInfo.evidence.includes("/_next/image"));
    assert.ok(nextInfo.evidence.includes("200"));
    assert.ok(!nextInfo.evidence.includes("evil.example"));
    assert.ok(!nextInfo.evidence.includes("?"));
    assert.ok(!nextInfo.request.includes("evil.example"));
    assert.ok(/SSRF не подтверждён/i.test(nextInfo.remediation));
    assert.ok(/пуст/i.test(nextInfo.remediation));

    const endpointFindings = checkResult.findings.filter((finding) =>
        finding.id.startsWith("checks.upload.endpoint.")
    );
    assert.equal(endpointFindings.length, 1);
    assert.ok(endpointFindings[0].evidence.includes("/upload"));
    assert.ok(
        !endpointFindings.some((finding) => finding.evidence.includes("/_next/"))
    );
    assert.ok(
        ids.filter((id) => id.startsWith("checks.upload.")).every((id) =>
            !id.includes("_next")
        )
    );
});

test("upload.surface игнорирует /_next/static и /_next/data с сегментом image", async () => {
    const inventory = {
        forms: [],
        urls: [
            {
                url: "https://checks.test/_next/static/image/logo.png",
                source: "crawl",
                status: 200,
                methods: [],
                parameters: [],
            },
            {
                url: "https://checks.test/_next/data/image/list.json",
                source: "js",
                status: 200,
                methods: ["GET"],
                parameters: [],
            },
        ],
    };

    const { checkResult, client } = await runOne(UPLOAD_SURFACE_CHECK, {
        inventory,
    });

    assert.equal(checkResult.findings.length, 0);
    assert.equal(client.requests.length, 0);
    assert.ok(
        checkResult.notes.some((note) => note.includes("upload-endpoint'ов не найдено"))
    );
});

test("upload.surface без 2xx /_next/image не даёт info и не утекает query", async () => {
    const notFound = await runOne(UPLOAD_SURFACE_CHECK, {
        inventory: {
            forms: [],
            urls: [
                {
                    url: "https://checks.test/_next/image?url=https%3A%2F%2Fevil.example%2Fa.png",
                    source: "crawl",
                    status: 404,
                    methods: [],
                    parameters: [],
                },
                {
                    url: "https://checks.test/_next/image?url=https%3A%2F%2Fevil.example%2Fb.png",
                    source: "js",
                    status: null,
                    methods: [],
                    parameters: [],
                },
            ],
        },
    });
    assert.equal(notFound.checkResult.findings.length, 0);
    assert.equal(notFound.client.requests.length, 0);

    const empty = await runOne(UPLOAD_SURFACE_CHECK, {
        inventory: { forms: [], urls: [] },
    });
    assert.equal(empty.checkResult.findings.length, 0);

    const noInventory = await runOne(UPLOAD_SURFACE_CHECK, { inventory: null });
    assert.equal(noInventory.checkResult.findings.length, 0);
});

test("race.surface находит только state-changing race-prone endpoint'ы", async () => {
    const inventory = {
        forms: [
            {
                action: "https://checks.test/coupon/redeem",
                method: "POST",
                parameters: [{ name: "code" }],
            },
            {
                action: "https://checks.test/coupon/redeem",
                method: "GET",
                parameters: [{ name: "code" }],
            },
            {
                action: "https://checks.test/profile",
                method: "POST",
                parameters: [{ name: "email" }],
            },
        ],
        urls: [
            {
                url: "https://checks.test/api/transfer",
                source: "js",
                methods: ["POST"],
                parameters: ["amount", "to"],
            },
            {
                url: "https://checks.test/api/status",
                source: "api",
                methods: ["POST"],
                parameters: [],
            },
        ],
    };

    const { checkResult, client } = await runOne(createRaceSurfaceCheck(), {
        inventory,
    });

    assert.equal(checkResult.status, "completed");
    assert.equal(client.requests.length, 0);
    const paths = checkResult.findings.map((finding) => finding.title);
    assert.ok(paths.some((title) => title.includes("/coupon/redeem")));
    assert.ok(paths.some((title) => title.includes("/api/transfer")));
    assert.ok(!paths.some((title) => title.includes("/api/status")));

    const finding = checkResult.findings[0];
    assert.equal(finding.severity, "info");
    assert.ok(finding.evidence.includes("активные параллельные запросы не отправлялись"));
    assert.ok(finding.remediation.includes("Активная проверка гонок намеренно не выполнялась"));
});

test("race.surface соблюдает maxFindings и работает без кандидатов", async () => {
    const inventory = {
        forms: [
            { action: "/coupon/redeem", method: "POST", parameters: [] },
            { action: "/api/transfer", method: "POST", parameters: [] },
            { action: "/vote", method: "POST", parameters: [] },
        ],
    };

    const limited = await runOne(
        createRaceSurfaceCheck({ maxFindings: 2 }),
        { inventory }
    );
    assert.equal(limited.checkResult.findings.length, 2);

    const empty = await runOne(createRaceSurfaceCheck(), {
        inventory: { forms: [], urls: [] },
    });
    assert.equal(empty.checkResult.findings.length, 0);
    assert.ok(
        empty.checkResult.notes.some((note) => note.includes("не найдено"))
    );
});
