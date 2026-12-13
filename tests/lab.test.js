import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
    loadManifest,
    resolveProfile,
    runSmoke,
    selectServices,
    waitForService,
} from "../scripts/lab-smoke.js";

const ROOT_DIR = path.resolve(
    path.dirname(fileURLToPath(import.meta.url)),
    ".."
);
const COMPOSE_PATH = path.join(ROOT_DIR, "lab", "docker-compose.yml");
const CADDY_PATH = path.join(ROOT_DIR, "lab", "Caddyfile");
const MANIFEST_PATH = path.join(ROOT_DIR, "lab", "lab-manifest.json");

function readCompose() {
    return fs.readFileSync(COMPOSE_PATH, "utf-8");
}

function listen(server) {
    return new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(0, "127.0.0.1", () => resolve(server.address().port));
    });
}

function close(server) {
    return new Promise((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
    });
}

test("lab manifest описывает локальные endpoints и фиксированные версии", () => {
    const manifest = loadManifest(MANIFEST_PATH);

    assert.equal(manifest.schemaVersion, "1.0");
    assert.ok(Array.isArray(manifest.services));
    assert.ok(manifest.services.length >= 5);

    const names = manifest.services.map((service) => service.name);
    assert.deepEqual(new Set(names).size, names.length, "имена уникальны");
    for (const required of ["juice-shop", "https", "dvwa", "crapi"]) {
        assert.ok(names.includes(required), `нет сервиса ${required}`);
    }

    for (const service of manifest.services) {
        const url = new URL(service.url);
        assert.equal(url.hostname, "127.0.0.1");
        assert.ok(service.composeService, `${service.name}: нет composeService`);
        assert.ok(
            Array.isArray(service.expectStatus) &&
                service.expectStatus.length > 0,
            `${service.name}: нет expectStatus`
        );
        assert.ok(service.marker, `${service.name}: нет marker`);
        assert.match(
            service.version,
            /:[A-Za-z0-9._-]+$/,
            `${service.name}: версия не зафиксирована`
        );
        assert.doesNotMatch(service.version, /:latest$/);
    }

    const https = manifest.services.find((service) => service.name === "https");
    assert.equal(https.allowSelfSigned, true);
    assert.equal(new URL(https.url).protocol, "https:");
});

test("docker-compose закрепляет версии и публикует порты только на loopback", () => {
    const compose = readCompose();

    const images = [...compose.matchAll(/^\s{4}image:\s*(\S+)\s*$/gm)].map(
        (match) => match[1]
    );
    assert.ok(images.length >= 10, "ожидается не меньше 10 образов");

    for (const image of images) {
        assert.doesNotMatch(image, /:latest(@|$)/, `${image} использует latest`);
        assert.match(
            image,
            /:[A-Za-z0-9._-]+(@sha256:[a-f0-9]{64})?$/,
            `${image} без фиксированного тега`
        );
    }

    const portMappings = [
        ...compose.matchAll(/^\s{6}-\s*"([^"]*\d+:\d+[^"]*)"\s*$/gm),
    ].map((match) => match[1]);
    assert.ok(portMappings.length >= 5, "ожидаются опубликованные порты");
    for (const mapping of portMappings) {
        assert.match(
            mapping,
            /^127\.0\.0\.1:\d+:\d+$/,
            `порт ${mapping} опубликован не только на loopback`
        );
    }

    assert.doesNotMatch(compose, /privileged:\s*true/);
    assert.doesNotMatch(compose, /docker\.sock/);
    assert.doesNotMatch(compose, /0\.0\.0\.0:/);
    assert.match(compose, /internal:\s*true/);

    assert.match(compose, /^name:\s*autosec-lab$/m);
    assert.match(compose, /profiles:\s*\[\s*"crapi"\s*\]/);
    assert.match(compose, /127\.0\.0\.1:8443:8443/);

    const manifest = loadManifest(MANIFEST_PATH);
    for (const service of manifest.services) {
        assert.ok(
            compose.includes(`\n  ${service.composeService}:\n`),
            `в compose нет сервиса ${service.composeService}`
        );
        assert.ok(
            compose.includes(service.version),
            `версия ${service.version} не совпадает с compose`
        );
    }
});

test("Caddy отдаёт локальный HTTPS с внутренним сертификатом", () => {
    const caddyfile = fs.readFileSync(CADDY_PATH, "utf-8");

    assert.match(caddyfile, /local_certs/);
    assert.match(caddyfile, /https:\/\/127\.0\.0\.1:8443/);
    assert.match(caddyfile, /tls internal/);
    assert.match(caddyfile, /reverse_proxy juice-shop:3000/);
    assert.doesNotMatch(caddyfile, /^\s*(acme|email)\s/m);
});

test("профили lab-smoke выбирают core или полный набор", () => {
    const manifest = loadManifest(MANIFEST_PATH);

    assert.equal(resolveProfile("core"), "core");
    assert.equal(resolveProfile("full"), "full");
    assert.equal(resolveProfile("all"), "full");
    assert.equal(resolveProfile("crapi"), "full");
    assert.throws(() => resolveProfile("other"), /неизвестный профиль/);

    const core = selectServices(manifest, "core");
    const full = selectServices(manifest, "full");
    assert.ok(core.length >= 3);
    assert.ok(full.length > core.length);
    assert.ok(core.every((service) => service.profile === "core"));
    assert.ok(full.some((service) => service.profile === "crapi"));
});

test("lab-smoke подтверждает живой endpoint по статусу и маркеру", async () => {
    const server = http.createServer((req, res) => {
        if (req.url === "/ok") {
            res.writeHead(200, { "content-type": "text/html" });
            res.end("<html><title>lab target</title></html>");
            return;
        }
        res.writeHead(404, { "content-type": "text/plain" });
        res.end("not found");
    });
    const port = await listen(server);

    try {
        const manifest = {
            services: [
                {
                    name: "live",
                    composeService: "live",
                    profile: "core",
                    url: `http://127.0.0.1:${port}/ok`,
                    expectStatus: [200],
                    marker: "lab target",
                },
            ],
        };

        const summary = await runSmoke({
            manifest,
            profile: "core",
            timeoutMs: 3000,
            intervalMs: 100,
        });

        assert.equal(summary.ok, true);
        assert.equal(summary.results[0].status, 200);
        assert.equal(summary.results[0].attempts, 1);
    } finally {
        await close(server);
    }
});

test("lab-smoke падает, если маркер не совпал", async () => {
    const server = http.createServer((_req, res) => {
        res.writeHead(200, { "content-type": "text/html" });
        res.end("<html><title>wrong app</title></html>");
    });
    const port = await listen(server);

    try {
        const result = await waitForService(
            {
                name: "wrong-marker",
                url: `http://127.0.0.1:${port}/`,
                expectStatus: [200],
                marker: "expected app",
            },
            { timeoutMs: 900, intervalMs: 150 }
        );

        assert.equal(result.ok, false);
        assert.match(result.error, /маркер/);
        assert.ok(result.attempts >= 2);
    } finally {
        await close(server);
    }
});
