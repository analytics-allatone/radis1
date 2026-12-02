import React, { useState } from "react";

import DrillHost from "../Xdr/DrillHost";
import "./ResponseActions.css";

/**
 * SIEM / XDR drill-down links — the ONE component every page uses to make an
 * entity clickable (v9.1, v9.3 ports and subnets):
 *
 *   process name / path     → ProcessDrillDown        file / sha256 → FileDrillDown
 *   10.0.1.237              → IP drill-down (+ a small "/24" link to its subnet when private)
 *   10.0.1.237:7001, 7001   → port drill-down (the IP part stays an IP link)
 *   10.0.1.0/24             → subnet drill-down
 *
 *   <EntityLink value={alert.entity} agentName={alert.agent_name} category={alert.category} />
 *   <AddrLink ip="10.0.1.237" port={7001} />     <PortLink port={7001} ip="10.0.1.237" />
 *   <SubnetLink cidr="10.0.1.0/24" />            <PortList ports={[80, 443]} ip={ip} />
 *
 * Inside a drill-down pass `onPivot` so the link pushes onto the same drawer's
 * stack (Back returns); elsewhere the link opens its own drawer.
 * `classify()` decides what a value is; anything else is rendered as plain text.
 */
const IPV4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const IPV6 = /^[0-9a-f:]+:[0-9a-f:]*$/i;
const IPV4_PORT = /^((?:\d{1,3}\.){3}\d{1,3}):(\d{1,5})$/;
const IPV6_PORT = /^\[([0-9a-f:]+)\]:(\d{1,5})$/i;
const CIDR4 = /^((?:\d{1,3}\.){3}\d{1,3})\/(\d{1,2})$/;
const CIDR6 = /^([0-9a-f:]+:[0-9a-f:]*)\/(\d{1,3})$/i;
const BARE_PORT = /^\d{1,5}$/;
const SHA256 = /^[0-9a-f]{64}$/i;
const PATH = /^(?:[a-zA-Z]:\\|\\\\|\/)[^\s]{1,}/;
const PROCESS = /^[\w.+-]{1,120}(?:\.exe|\.dll|\.com|\.bat|\.cmd|\.ps1|\.sh|\.py|\.pl|\.bin)?$/i;
const NO_PROCESS = new Set(["", "—", "-", "disk", "cpu", "memory", "unknown", "none", "null", "n/a"]);

const okOctets = (ip) => ip.split(".").every((o) => Number(o) <= 255);
const okPort = (p) => Number(p) >= 1 && Number(p) <= 65535;

/** RFC 1918 / CGNAT / loopback / link-local IPv4, or IPv6 ULA / link-local. */
export function isPrivateIp(ip) {
  const v = String(ip || "");
  if (IPV4.test(v)) {
    const [a, b] = v.split(".").map(Number);
    return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)
      || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254);
  }
  const l = v.toLowerCase();
  return l.startsWith("fc") || l.startsWith("fd") || l.startsWith("fe80");
}

/** The /24 an IPv4 address lives in ("10.0.1.0/24"); null for anything else. */
export function subnetOf(ip, prefix = 24) {
  const v = String(ip || "");
  if (!IPV4.test(v) || !okOctets(v)) return null;
  const n = v.split(".").map(Number).reduce((acc, o) => (acc * 256) + o, 0);
  const size = 2 ** (32 - prefix);
  const net = Math.floor(n / size) * size;
  return `${[3, 2, 1, 0].map((i) => Math.floor(net / 256 ** i) % 256).join(".")}/${prefix}`;
}

export function classify(value, { category, kind } = {}) {
  const v = String(value == null ? "" : value).trim();
  if (!v) return null;
  if (BARE_PORT.test(v)) return kind === "port" && okPort(v) ? { type: "port", port: Number(v) } : null;   // a bare number is never a process
  let m = v.match(CIDR4);
  if (m && okOctets(m[1]) && Number(m[2]) <= 32) return { type: "subnet", cidr: v };
  m = v.match(CIDR6);
  if (m && Number(m[2]) <= 128) return { type: "subnet", cidr: v.toLowerCase() };
  m = v.match(IPV4_PORT) || v.match(IPV6_PORT);
  if (m && okPort(m[2])) return { type: "port", ip: m[1], port: Number(m[2]) };
  if (IPV4.test(v) || (v.includes(":") && IPV6.test(v) && v.split(":").length > 2)) return { type: "ip", ip: v };
  if (SHA256.test(v)) return { type: "file", sha256: v.toLowerCase() };
  if (PATH.test(v)) {
    // an executable path in a process alert is still a process; a path in a file alert is a file
    return { type: category === "process" ? "process" : "file", path: v };
  }
  if (v.includes("@") || v.includes(" → ") || v.includes(" ") || v.includes(",")) return null;   // user@host, a → b, free text
  if (NO_PROCESS.has(v.toLowerCase())) return null;
  if (category && !["process", "network", "file", "", undefined, null].includes(category)) return null;
  if (category === "file" && !PATH.test(v)) return null;              // file alerts carry the user when no path
  if (PROCESS.test(v)) return { type: "process", process_name: v };
  return null;
}

/** The DrillHost target for a classified value. */
export function targetFor(c, agentName) {
  if (!c) return null;
  if (c.type === "ip") return { type: "ip", ip: c.ip };
  if (c.type === "port") return { type: "port", port: c.port, ip: c.ip };
  if (c.type === "subnet") return { type: "subnet", cidr: c.cidr };
  if (c.type === "file") return { type: "file", path: c.path, sha256: c.sha256, agent_name: agentName || undefined };
  if (c.type === "process") {
    if (!agentName) return c.path ? { type: "file", path: c.path } : null;     // a process is per agent
    const name = c.process_name || String(c.path).replace(/\\/g, "/").split("/").pop();
    return { type: "process", agent_name: agentName, process_name: name, process_executable: c.path };
  }
  return null;
}

function titleFor(t, agentName) {
  if (t.type === "ip") return `Drill into ${t.ip}`;
  if (t.type === "port") return t.ip ? `Drill into port ${t.port} on ${t.ip}` : `Drill into port ${t.port}`;
  if (t.type === "subnet") return `Drill into subnet ${t.cidr}`;
  if (t.type === "desktop") return `Open the desktop ${t.agent_name}`;
  if (t.type === "file") return "Drill into this file";
  return `Drill into ${t.process_name} on ${agentName}`;
}

/** One clickable entity: pushes `target` onto `onPivot`, or opens its own drill-down drawer. */
export function DrillLink({ target, children, title, className = "ra-entity", onPivot, agentName }) {
  const [drill, setDrill] = useState(null);
  return (
    <>
      <button type="button" className={className} title={title || titleFor(target, agentName)}
        onClick={(e) => {
          e.stopPropagation();
          if (onPivot) onPivot(target);
          else setDrill({ ...target, _at: Date.now() });
        }}>{children}</button>
      {drill && <DrillHost key={drill._at} initial={drill} onClose={() => setDrill(null)} />}
    </>
  );
}

/** An address; private IPv4 addresses also get a small link to their /24. */
export function IpLink({ ip, onPivot, subnet = true, className = "ra-entity", label }) {
  // loopback / link-local are no subnet anyone drills into
  const net = subnet && isPrivateIp(ip) && !/^(127\.|169\.254\.)/.test(String(ip)) ? subnetOf(ip) : null;
  return (
    <>
      <DrillLink target={{ type: "ip", ip }} onPivot={onPivot} className={className}>{label || ip}</DrillLink>
      {net && <> <DrillLink target={{ type: "subnet", cidr: net }} onPivot={onPivot} className="ra-entity ra-subnet"
        title={`${ip} is in ${net} — drill into the subnet`}>/{net.split("/")[1]}</DrillLink></>}
    </>
  );
}

export function PortLink({ port, ip, onPivot, className = "ra-entity", label }) {
  if (port == null || port === "" || !okPort(port)) return <span>{port ?? "—"}</span>;
  return <DrillLink target={{ type: "port", port: Number(port), ip: ip || undefined }} onPivot={onPivot} className={className}>{label || port}</DrillLink>;
}

export function SubnetLink({ cidr, onPivot, className = "ra-entity", label }) {
  if (!cidr) return <span>—</span>;
  return <DrillLink target={{ type: "subnet", cidr }} onPivot={onPivot} className={className}>{label || cidr}</DrillLink>;
}

/** ip:port with both halves clickable (IP → IP drill-down, port → that host's port). */
export function AddrLink({ ip, port, onPivot, subnet = false, className = "ra-entity" }) {
  if (!ip) return port ? <PortLink port={port} onPivot={onPivot} className={className} /> : <span>—</span>;
  return (
    <span className="ra-addr">
      <IpLink ip={ip} onPivot={onPivot} subnet={subnet} className={className} />
      {port ? <>:<PortLink port={port} ip={ip} onPivot={onPivot} className={className} /></> : null}
    </span>
  );
}

/** "80, 443, 7001" with every port a link (on `ip` when given). */
export function PortList({ ports, ip, onPivot, empty = "—", className = "ra-entity" }) {
  const list = (ports || []).filter((p) => p != null && p !== "");
  if (!list.length) return <span>{empty}</span>;
  return (
    <span className="ra-ports">
      {list.map((p, i) => <React.Fragment key={`${p}-${i}`}>{i > 0 ? ", " : ""}<PortLink port={p} ip={ip} onPivot={onPivot} className={className} /></React.Fragment>)}
    </span>
  );
}

/** A desktop (agent) name → the desktop drill-down. */
export function DesktopLink({ agentName, label, onPivot, className = "ra-entity" }) {
  if (!agentName) return <span>—</span>;
  return <DrillLink target={{ type: "desktop", agent_name: agentName }} onPivot={onPivot} className={className}>{label || agentName}</DrillLink>;
}

export default function EntityLink({ value, agentName, category, kind, className = "", title, onPivot, subnet = true }) {
  const c = classify(value, { category, kind });
  const t = targetFor(c, agentName);
  if (!t || (t.type === "file" && !t.path && !t.sha256)) return <span className={className}>{value || "—"}</span>;
  const cls = `ra-entity ${className}`.trim();
  if (t.type === "ip") return <IpLink ip={t.ip} onPivot={onPivot} subnet={subnet} className={cls} />;
  if (t.type === "port" && t.ip) return <AddrLink ip={t.ip} port={t.port} onPivot={onPivot} className={cls} />;
  return <DrillLink target={t} onPivot={onPivot} className={cls} title={title} agentName={agentName}>{value}</DrillLink>;
}
