import test from "node:test";
import assert from "node:assert/strict";
import { parseNmapXml, buildMetasploitCommands } from "../lib/nmap.js";

const SAMPLE_XML = `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sT -sV -Pn -oA scan">
  <host>
    <status state="up"/>
    <address addr="2001:db8::10" addrtype="ipv6"/>
    <address addr="192.0.2.10" addrtype="ipv4"/>
    <hostnames>
      <hostname name="web.example.test" type="PTR"/>
      <hostname name="www.example.test" type="user"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="8.9p1" extrainfo="Ubuntu" tunnel="ssl" method="probed">
          <cpe>cpe:/a:openbsd:openssh:8.9p1</cpe>
          <cpe>cpe:/o:linux:linux_kernel</cpe>
        </service>
      </port>
      <port protocol="tcp" portid="80">
        <state state="closed" reason="reset"/>
        <service name="http"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open" reason="syn-ack"/>
        <service name="https" product="nginx" version="1.25.1" tunnel="ssl" method="probed"/>
      </port>
    </ports>
  </host>
  <host>
    <status state="up"/>
    <address addr="198.51.100.7" addrtype="ipv4"/>
    <hostnames>
      <hostname name="api.example.test" type="PTR"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="8080">
        <state state="open"/>
        <service name="http-proxy" product="tinyproxy" version="1.11.1"/>
      </port>
    </ports>
  </host>
</nmaprun>`;

test("parseNmapXml разбирает хосты, hostnames, CPE и открытые порты", async () => {
    const parsed = await parseNmapXml(SAMPLE_XML);

    assert.equal(parsed.hosts.length, 2);
    assert.deepEqual(parsed.hosts[0], {
        ip: "192.0.2.10",
        hostnames: ["web.example.test", "www.example.test"],
        ports: [
            {
                port: "22",
                state: "open",
                service: "ssh",
                product: "OpenSSH",
                version: "8.9p1",
                extraInfo: "Ubuntu",
                tunnel: "ssl",
                method: "probed",
                cpe: [
                    "cpe:/a:openbsd:openssh:8.9p1",
                    "cpe:/o:linux:linux_kernel",
                ],
            },
            {
                port: "443",
                state: "open",
                service: "https",
                product: "nginx",
                version: "1.25.1",
                extraInfo: "",
                tunnel: "ssl",
                method: "probed",
                cpe: [],
            },
        ],
    });
    assert.deepEqual(parsed.hosts[1], {
        ip: "198.51.100.7",
        hostnames: ["api.example.test"],
        ports: [
            {
                port: "8080",
                state: "open",
                service: "http-proxy",
                product: "tinyproxy",
                version: "1.11.1",
                extraInfo: "",
                tunnel: "",
                method: "",
                cpe: [],
            },
        ],
    });

    assert.deepEqual(parsed.openPorts, [
        {
            ip: "192.0.2.10",
            port: "22",
            service: "ssh",
            product: "OpenSSH",
            version: "8.9p1",
            hostnames: ["web.example.test", "www.example.test"],
            cpe: ["cpe:/a:openbsd:openssh:8.9p1", "cpe:/o:linux:linux_kernel"],
            tunnel: "ssl",
        },
        {
            ip: "192.0.2.10",
            port: "443",
            service: "https",
            product: "nginx",
            version: "1.25.1",
            hostnames: ["web.example.test", "www.example.test"],
            cpe: [],
            tunnel: "ssl",
        },
        {
            ip: "198.51.100.7",
            port: "8080",
            service: "http-proxy",
            product: "tinyproxy",
            version: "1.11.1",
            hostnames: ["api.example.test"],
            cpe: [],
            tunnel: "",
        },
    ]);
});

test("parseNmapXml на пустых, закрытых и битых данных возвращает пустые структуры", async () => {
    const empty = { hosts: [], openPorts: [] };

    assert.deepEqual(await parseNmapXml(""), empty);
    assert.deepEqual(await parseNmapXml("<nmaprun></nmaprun>"), empty);
    assert.deepEqual(await parseNmapXml("<not-xml"), empty);
    assert.deepEqual(
        await parseNmapXml(`
<nmaprun>
  <host>
    <address addr="192.0.2.20" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="closed"/>
        <service name="http"/>
      </port>
    </ports>
  </host>
  <host><address addr="192.0.2.21" addrtype="ipv4"/></host>
</nmaprun>`),
        empty
    );
});

test("parseNmapXml нормализует одиночные host/port и выбирает IPv4", async () => {
    const parsed = await parseNmapXml(`
<nmaprun>
  <host>
    <address addr="2001:db8::20" addrtype="ipv6"/>
    <address addr="192.0.2.30" addrtype="ipv4"/>
    <hostnames><hostname name="single.example.test"/></hostnames>
    <ports>
      <port protocol="tcp" portid="8443">
        <state state="open"/>
        <service name="https" product="Caddy" version="2.7.6">
          <cpe>cpe:/a:caddyserver:caddy:2.7.6</cpe>
        </service>
      </port>
    </ports>
  </host>
</nmaprun>`);

    assert.equal(parsed.hosts.length, 1);
    assert.equal(parsed.hosts[0].ip, "192.0.2.30");
    assert.deepEqual(parsed.hosts[0].hostnames, ["single.example.test"]);
    assert.equal(parsed.hosts[0].ports.length, 1);
    assert.equal(parsed.openPorts.length, 1);
    assert.equal(parsed.openPorts[0].port, "8443");
    assert.deepEqual(parsed.openPorts[0].cpe, [
        "cpe:/a:caddyserver:caddy:2.7.6",
    ]);
});

test("parseNmapXml соблюдает лимиты maxHosts и maxPorts", async () => {
    const parsed = await parseNmapXml(
        `
<nmaprun>
  <host>
    <address addr="192.0.2.1" addrtype="ipv4"/>
    <ports>
      <port portid="21"><state state="open"/><service name="ftp"/></port>
      <port portid="22"><state state="open"/><service name="ssh"/></port>
    </ports>
  </host>
  <host>
    <address addr="192.0.2.2" addrtype="ipv4"/>
    <ports>
      <port portid="80"><state state="open"/><service name="http"/></port>
      <port portid="443"><state state="open"/><service name="https"/></port>
    </ports>
  </host>
  <host>
    <address addr="192.0.2.3" addrtype="ipv4"/>
    <ports>
      <port portid="8080"><state state="open"/><service name="http"/></port>
    </ports>
  </host>
</nmaprun>`,
        { maxHosts: 2, maxPorts: 3 }
    );

    assert.deepEqual(
        parsed.hosts.map((host) => host.ip),
        ["192.0.2.1", "192.0.2.2"]
    );
    assert.equal(parsed.openPorts.length, 3);
    assert.deepEqual(
        parsed.openPorts.map((port) => port.port),
        ["21", "22", "80"]
    );
    assert.equal(parsed.hosts[1].ports.length, 1);
});

test("buildMetasploitCommands сохраняет формат RC и санитизирует строки", () => {
    const commands = buildMetasploitCommands(
        [
            {
                ip: "192.0.2.10",
                hostnames: ["web.example.test"],
                ports: [
                    {
                        port: "22",
                        state: "open",
                        service: "ssh",
                        product: "Open\nSSH",
                        version: '8.9"\np1',
                        extraInfo: "",
                        tunnel: "",
                        method: "",
                        cpe: [],
                    },
                    {
                        port: "80",
                        state: "open",
                        service: "http",
                        product: "Unknown",
                        version: "",
                        extraInfo: "",
                        tunnel: "",
                        method: "",
                        cpe: [],
                    },
                ],
            },
        ],
        {
            xmlPath: '/tmp/scan"\nreport.xml',
            targetDomain: "example.test\nsearch name:evil",
        }
    );

    const lines = commands.split("\n");
    assert.equal(lines.length, 6);
    assert.equal(lines[0], "# Автоматический скрипт импорта для example.test search name:evil");
    assert.equal(lines[1], "db_status");
    assert.equal(lines[2], 'db_import "/tmp/scanreport.xml"');
    assert.equal(lines[3], "hosts");
    assert.equal(lines[4], "services");
    assert.equal(lines[5], "search name:OpenSSH 8.9p1 type:exploit");
});
