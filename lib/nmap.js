import xml2js from "xml2js";
import { safeForRc } from "./tools.js";

const DEFAULT_MAX_HOSTS = 500;
const DEFAULT_MAX_PORTS = 5000;

function toArray(value) {
    if (Array.isArray(value)) return value;
    return value == null ? [] : [value];
}

function elementText(value) {
    if (typeof value === "string") return value;
    if (value && typeof value === "object" && typeof value._ === "string") {
        return value._;
    }
    return "";
}

function normalizeLimit(value, fallback) {
    const numeric = Number(value);
    if (!Number.isFinite(numeric)) return fallback;
    return Math.max(0, Math.floor(numeric));
}

function parsePort(rawPort) {
    const portId = String(rawPort?.$?.portid ?? "").trim();
    if (!portId) return null;

    const stateNode = toArray(rawPort?.state)[0];
    const state = String(stateNode?.$?.state ?? "").trim().toLowerCase();
    if (state !== "open") return null;

    const serviceNode = toArray(rawPort?.service)[0];
    const serviceAttrs = serviceNode?.$ ?? {};
    const serviceName = String(serviceAttrs.name || "unknown").trim() || "unknown";
    const product =
        String(serviceAttrs.product || serviceAttrs.name || "Unknown").trim() ||
        "Unknown";
    const version = String(serviceAttrs.version ?? "").trim();
    const extraInfo = String(serviceAttrs.extrainfo ?? "").trim();
    const tunnel = String(serviceAttrs.tunnel ?? "").trim();
    const method = String(serviceAttrs.method ?? "").trim();
    const cpe = [];
    for (const cpeNode of toArray(serviceNode?.cpe)) {
        const value = elementText(cpeNode).trim();
        if (value) cpe.push(value);
    }

    return {
        port: portId,
        state,
        service: serviceName,
        product,
        version,
        extraInfo,
        tunnel,
        method,
        cpe,
    };
}

/**
 * Разбирает XML `nmap -oX` в нормализованную структуру.
 * Возвращает только хосты с открытыми портами; при ошибке парсинга —
 * пустые структуры без исключения.
 */
export async function parseNmapXml(xml, options = {}) {
    const empty = { hosts: [], openPorts: [] };
    const maxHosts = normalizeLimit(options?.maxHosts, DEFAULT_MAX_HOSTS);
    const maxPorts = normalizeLimit(options?.maxPorts, DEFAULT_MAX_PORTS);

    let result;
    try {
        const parser = new xml2js.Parser({ explicitArray: false });
        result = await parser.parseStringPromise(String(xml ?? ""));
    } catch {
        return empty;
    }

    const hosts = [];
    const openPorts = [];
    const rawHosts = toArray(result?.nmaprun?.host);

    for (const rawHost of rawHosts) {
        if (hosts.length >= maxHosts) break;

        const addresses = toArray(rawHost?.address);
        const ipv4 = addresses.find(
            (entry) =>
                String(entry?.$?.addrtype ?? "").toLowerCase() === "ipv4" &&
                String(entry?.$?.addr ?? "").trim()
        );
        const fallback = addresses.find((entry) =>
            String(entry?.$?.addr ?? "").trim()
        );
        const ip = String((ipv4 || fallback)?.$?.addr ?? "").trim();
        if (!ip) continue;

        const hostnames = [];
        const seenHostnames = new Set();
        for (const hostnamesNode of toArray(rawHost?.hostnames)) {
            for (const hostnameNode of toArray(hostnamesNode?.hostname)) {
                const name = String(hostnameNode?.$?.name ?? "").trim();
                if (!name || seenHostnames.has(name)) continue;
                seenHostnames.add(name);
                hostnames.push(name);
            }
        }

        const ports = [];
        const portGroups = toArray(rawHost?.ports);
        for (const group of portGroups) {
            for (const rawPort of toArray(group?.port)) {
                if (openPorts.length >= maxPorts) break;
                const parsedPort = parsePort(rawPort);
                if (!parsedPort) continue;

                ports.push(parsedPort);
                openPorts.push({
                    ip,
                    port: parsedPort.port,
                    service: parsedPort.service,
                    product: parsedPort.product,
                    version: parsedPort.version,
                    hostnames: [...hostnames],
                    cpe: [...parsedPort.cpe],
                    tunnel: parsedPort.tunnel,
                });
            }
            if (openPorts.length >= maxPorts) break;
        }

        if (ports.length === 0) continue;
        hosts.push({ ip, hostnames, ports });
    }

    return { hosts, openPorts };
}

/**
 * Собирает команды Metasploit RC для импорта XML и поиска эксплойтов.
 * Формат строк сохранён; продукт/версия санитизируются через safeForRc.
 */
export function buildMetasploitCommands(hosts, options = {}) {
    const settings =
        options && typeof options === "object" ? options : {};
    const targetDomain = String(settings.targetDomain ?? "")
        .replace(/[\r\n]+/g, " ")
        .trim();
    const xmlPath = String(settings.xmlPath ?? "").replace(/[\r\n"]/g, "");

    const rcCommands = [
        `# Автоматический скрипт импорта для ${targetDomain}`,
        `db_status`,
        `db_import "${xmlPath}"`,
        `hosts`,
        `services`,
    ];

    for (const host of toArray(hosts)) {
        for (const portInfo of toArray(host?.ports)) {
            if (portInfo?.state && portInfo.state !== "open") continue;

            const product = String(portInfo?.product ?? "");
            const version = String(portInfo?.version ?? "");
            const safeProduct = safeForRc(product.split(" ")[0]);
            const safeVersion = safeForRc(version);

            if (!safeProduct || safeProduct === "Unknown") continue;

            const searchTerm = safeVersion
                ? `${safeProduct} ${safeVersion}`
                : safeProduct;
            rcCommands.push(`search name:${searchTerm} type:exploit`);
        }
    }

    return rcCommands.join("\n");
}
