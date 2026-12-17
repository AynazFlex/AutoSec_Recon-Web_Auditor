import test from "node:test";
import assert from "node:assert/strict";
import {
    isTunnelInterface,
    parseRouteInterface,
    detectTunnelRoute,
} from "../lib/nmap-guard.js";

test("isTunnelInterface распознаёт TUN/TAP/WireGuard интерфейсы", () => {
    assert.equal(isTunnelInterface("utun6"), true);
    assert.equal(isTunnelInterface("tun0"), true);
    assert.equal(isTunnelInterface("tap0"), true);
    assert.equal(isTunnelInterface("wg0"), true);
    assert.equal(isTunnelInterface("tailscale0"), true);
    assert.equal(isTunnelInterface("en0"), false);
    assert.equal(isTunnelInterface("eth0"), false);
    assert.equal(isTunnelInterface("lo0"), false);
    assert.equal(isTunnelInterface(null), false);
    assert.equal(isTunnelInterface(""), false);
});

test("parseRouteInterface разбирает вывод macOS route -n get", () => {
    const output = `   route to: 111.88.118.220
destination: default
       mask: default
    gateway: 172.19.0.1
  interface: utun6
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>`;

    assert.equal(parseRouteInterface(output, "darwin"), "utun6");
    assert.equal(
        parseRouteInterface("   route to: 111.88.118.220\n  interface: en0\n", "darwin"),
        "en0"
    );
    assert.equal(parseRouteInterface("garbage", "darwin"), null);
});

test("parseRouteInterface разбирает вывод Linux ip route get", () => {
    assert.equal(
        parseRouteInterface(
            "111.88.118.220 via 192.168.0.1 dev wg0 src 192.168.0.10 uid 501\n    cache",
            "linux"
        ),
        "wg0"
    );
    assert.equal(
        parseRouteInterface(
            "111.88.118.220 via 192.168.0.1 dev enp0s3 src 192.168.0.10\n    cache",
            "linux"
        ),
        "enp0s3"
    );
    assert.equal(parseRouteInterface("", "linux"), null);
});

function fakeRoute(output) {
    const calls = [];
    const run = (ip, platform) => {
        calls.push({ ip, platform });
        return output;
    };
    run.calls = calls;
    return run;
}

test("detectTunnelRoute помечает трафик через utun и не трогает прямой маршрут", () => {
    const tunnelRun = fakeRoute("   route to: 111.88.118.220\n  interface: utun6\n");
    const tunnel = detectTunnelRoute("111.88.118.220", {
        platform: "darwin",
        runRoute: tunnelRun,
    });
    assert.equal(tunnel.isTunnel, true);
    assert.equal(tunnel.interface, "utun6");
    assert.equal(tunnel.ip, "111.88.118.220");
    assert.deepEqual(tunnelRun.calls, [{ ip: "111.88.118.220", platform: "darwin" }]);

    const directRun = fakeRoute("111.88.118.220 via 192.168.0.1 dev en0 src 192.168.0.10\n");
    const direct = detectTunnelRoute("111.88.118.220", {
        platform: "linux",
        runRoute: directRun,
    });
    assert.equal(direct.isTunnel, false);
    assert.equal(direct.interface, "en0");
});

test("detectTunnelRoute безопасен при ошибке команды и пустом IP", () => {
    const failingRun = () => {
        throw new Error("route: command failed");
    };
    const failed = detectTunnelRoute("111.88.118.220", {
        platform: "darwin",
        runRoute: failingRun,
    });
    assert.equal(failed.isTunnel, false);
    assert.equal(failed.interface, null);
    assert.match(failed.error, /command failed/);

    let called = false;
    const empty = detectTunnelRoute("", {
        platform: "linux",
        runRoute: () => {
            called = true;
            return "dev utun0";
        },
    });
    assert.equal(empty.isTunnel, false);
    assert.equal(called, false);

    const unsupported = detectTunnelRoute("111.88.118.220", {
        platform: "win32",
        runRoute: () => "dev utun0",
    });
    assert.equal(unsupported.isTunnel, false);
});
