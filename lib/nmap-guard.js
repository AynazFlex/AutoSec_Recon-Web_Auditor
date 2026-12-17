import { execFileSync } from "node:child_process";

const TUNNEL_INTERFACE_RE = /^(?:utun|tun|tap|wg|ppp|ipsec|tailscale|zt)/i;

/**
 * Проверяет, является ли сетевой интерфейс туннельным (VPN/TUN/TAP).
 */
export function isTunnelInterface(name) {
    if (typeof name !== "string") return false;
    return TUNNEL_INTERFACE_RE.test(name.trim());
}

/**
 * Извлекает имя интерфейса из вывода `route -n get <ip>` (macOS)
 * или `ip route get <ip>` (Linux).
 */
export function parseRouteInterface(output, platform = process.platform) {
    if (typeof output !== "string") return null;

    if (platform === "darwin") {
        const match = output.match(/^\s*interface:\s*(\S+)/m);
        return match ? match[1] : null;
    }

    if (platform === "linux") {
        const match = output.match(/\bdev\s+(\S+)/);
        return match ? match[1] : null;
    }

    return null;
}

function defaultRunRoute(ip, platform) {
    if (platform === "darwin") {
        return execFileSync("route", ["-n", "get", ip], {
            encoding: "utf-8",
            timeout: 3000,
        });
    }
    if (platform === "linux") {
        return execFileSync("ip", ["route", "get", ip], {
            encoding: "utf-8",
            timeout: 3000,
        });
    }
    return null;
}

/**
 * Определяет, идёт ли маршрут до IP через туннельный интерфейс.
 * При ошибке команды или неподдерживаемой ОС возвращает isTunnel: false
 * и не блокирует сканирование.
 */
export function detectTunnelRoute(ip, options = {}) {
    const { platform = process.platform, runRoute = null } = options;

    if (!ip || typeof ip !== "string") {
        return { isTunnel: false, interface: null, ip: null };
    }
    if (platform !== "darwin" && platform !== "linux") {
        return { isTunnel: false, interface: null, ip };
    }

    try {
        const output = runRoute
            ? runRoute(ip, platform)
            : defaultRunRoute(ip, platform);
        const iface = parseRouteInterface(output, platform);
        return {
            isTunnel: isTunnelInterface(iface),
            interface: iface,
            ip,
        };
    } catch (err) {
        return {
            isTunnel: false,
            interface: null,
            ip,
            error: err?.message || String(err),
        };
    }
}
