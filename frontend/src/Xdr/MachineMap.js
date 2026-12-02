/*
 * MachineMap (v9.5) — XDR → Desktops → a machine → Map: the machine in the middle, the processes that
 * talked on the network around it, and the remote addresses they talked to on the outer ring, on an
 * infinite zoom canvas. Line width follows the connection count; red = denied / blocked, dashed =
 * inbound. A click on an address or a process opens its drill-down (the same pivots as the tables).
 * Built only from the connections and listening ports the machine view already loaded.
 */
import React, { useMemo, useState } from "react";

import ZoomCanvas from "../components/ZoomCanvas/ZoomCanvas";
import DrillHost from "./DrillHost";
import "./MachineMap.css";

const MAX_REMOTES = 120;
const MAX_PROCS = 40;

/** {nodes, edges, size} for the radial layout; pure, unit-tested. */
export function buildMap(connections, listening, hostLabel) {
  const procs = new Map();
  const remotes = new Map();
  (connections || []).forEach((c) => {
    if (!c.remote_ip) return;                      // nothing to draw a line to
    const p = c.process_name || "(unknown process)";
    const pr = procs.get(p) || { id: `p:${p}`, kind: "process", label: p, exe: c.process_executable, conns: 0, denied: 0, listen: [], remotes: new Set() };
    pr.conns += c.connections || 1;
    pr.denied += c.denied || 0;
    procs.set(p, pr);
    const r = remotes.get(c.remote_ip) || { id: `r:${c.remote_ip}`, kind: "remote", label: c.remote_ip, ip: c.remote_ip, ports: new Set(),
      conns: 0, denied: 0, bytes: 0, inbound: false, agent: c.remote_agent, procs: new Map() };
    if (c.remote_port) r.ports.add(c.remote_port);
    r.conns += c.connections || 1;
    r.denied += c.denied || 0;
    r.bytes += c.bytes || 0;
    r.inbound = r.inbound || c.direction === "inbound";
    r.procs.set(p, (r.procs.get(p) || 0) + (c.connections || 1));
    remotes.set(c.remote_ip, r);
    pr.remotes.add(c.remote_ip);
  });
  (listening || []).forEach((l) => {
    const p = l.process_name || "(unknown process)";
    const pr = procs.get(p) || { id: `p:${p}`, kind: "process", label: p, exe: l.process_executable, conns: 0, denied: 0, listen: [], remotes: new Set() };
    if (l.port && !pr.listen.includes(l.port)) pr.listen.push(l.port);
    procs.set(p, pr);
  });
  const P = [...procs.values()].sort((a, b) => b.conns - a.conns).slice(0, MAX_PROCS);
  const keep = new Set(P.map((p) => p.label));
  const R = [...remotes.values()].filter((r) => [...r.procs.keys()].some((p) => keep.has(p)))
    .sort((a, b) => b.conns - a.conns).slice(0, MAX_REMOTES);

  const r1 = 200 + P.length * 8;
  const r2 = r1 + 240 + R.length * 3;
  const nodes = [{ id: "host", kind: "host", label: hostLabel, x: 0, y: 0 }];
  const angle = {};
  P.forEach((p, i) => {
    const a = (i / Math.max(1, P.length)) * 2 * Math.PI - Math.PI / 2;
    angle[p.label] = a;
    nodes.push({ ...p, remotes: undefined, x: Math.cos(a) * r1, y: Math.sin(a) * r1 });
  });
  // outer ring: each address next to the process it talked to most, ordered by that angle
  const placed = R.map((r) => {
    const top = [...r.procs.entries()].filter(([p]) => keep.has(p)).sort((a, b) => b[1] - a[1])[0];
    return { r, a: angle[top[0]] };
  }).sort((x, y) => x.a - y.a);
  placed.forEach(({ r }, i) => {
    const a = (i / Math.max(1, placed.length)) * 2 * Math.PI - Math.PI / 2;
    nodes.push({ ...r, ports: [...r.ports].sort((x, y) => x - y), procs: undefined, x: Math.cos(a) * r2, y: Math.sin(a) * r2 });
  });
  const edges = [];
  P.forEach((p) => edges.push({ id: `h-${p.id}`, from: "host", to: p.id, w: p.conns, denied: p.denied > 0, inbound: false }));
  R.forEach((r) => r.procs.forEach((n, p) => {
    if (keep.has(p)) edges.push({ id: `${p}-${r.id}`, from: `p:${p}`, to: r.id, w: n, denied: r.denied > 0, inbound: r.inbound });
  }));
  return { nodes, edges, size: r2 + 160, truncated: { procs: procs.size - P.length, remotes: remotes.size - R.length } };
}

const width = (n, max) => 1.2 + 6 * Math.sqrt((n || 1) / Math.max(1, max));

export default function MachineMap({ connections, listening, hostLabel, agentName, onPivot }) {
  const [drill, setDrill] = useState(null);
  const [sel, setSel] = useState(null);
  const m = useMemo(() => buildMap(connections, listening, hostLabel), [connections, listening, hostLabel]);
  const byId = useMemo(() => Object.fromEntries(m.nodes.map((n) => [n.id, n])), [m]);
  const maxW = Math.max(1, ...m.edges.map((e) => e.w));
  const S = m.size;
  const pivot = (t) => { if (onPivot) onPivot(t); else setDrill({ ...t, _at: Date.now() }); };
  const open = (n) => {
    setSel(n.id);
    if (n.kind === "remote") pivot(n.agent?.agent_name ? { type: "desktop", agent_name: n.agent.agent_name } : { type: "ip", ip: n.ip });
    else if (n.kind === "process") pivot({ type: "process", agent_name: agentName, process_name: n.label, process_executable: n.exe || undefined });
  };
  // fit to the drawn nodes (+ room for their labels), not to the whole square
  const fitBox = useMemo(() => {
    const xs = m.nodes.map((n) => n.x); const ys = m.nodes.map((n) => n.y);
    const x0 = Math.min(...xs) - 110; const y0 = Math.min(...ys) - 70;
    return { x: S + x0, y: S + y0, w: Math.max(...xs) + 110 - x0, h: Math.max(...ys) + 80 - y0 };
  }, [m, S]);
  const linked = sel ? new Set(m.edges.filter((e) => e.from === sel || e.to === sel).flatMap((e) => [e.from, e.to])) : null;

  if (m.nodes.length === 1) {
    return <div className="ipd-empty">No connection or listening port in the window — the map draws the processes and the addresses they talked to.</div>;
  }
  return (
    <div className="mmap">
      <p className="cs-sub mmap-legend">
        <span><i className="mmap-sw mmap-sw-proc" /> process</span>
        <span><i className="mmap-sw mmap-sw-remote" /> address</span>
        <span><i className="mmap-sw mmap-sw-agent" /> another RADIS machine</span>
        <span><i className="mmap-ln" /> outbound</span><span><i className="mmap-ln mmap-ln-in" /> inbound</span>
        <span><i className="mmap-ln mmap-ln-deny" /> denied</span>
        {(m.truncated.procs > 0 || m.truncated.remotes > 0) && <span>· busiest {m.nodes.length - 1} shown</span>}
      </p>
      <ZoomCanvas label={`Network map of ${hostLabel}`} className="mmap-canvas" contentWidth={`${2 * S}px`} fitOnMount fitBox={fitBox}>
        <svg width={2 * S} height={2 * S} viewBox={`${-S} ${-S} ${2 * S} ${2 * S}`} className="mmap-svg" role="img"
          aria-label={`${hostLabel}: ${m.nodes.filter((n) => n.kind === "process").length} processes, ${m.nodes.filter((n) => n.kind === "remote").length} addresses`}>
          <g className="mmap-edges">
            {m.edges.map((e) => {
              const a = byId[e.from]; const b = byId[e.to];
              if (!a || !b) return null;
              const dim = linked && !(linked.has(e.from) && linked.has(e.to));
              return <line key={e.id} x1={a.x} y1={a.y} x2={b.x} y2={b.y} strokeWidth={width(e.w, maxW)}
                className={`mmap-edge${e.denied ? " is-denied" : ""}${e.inbound ? " is-in" : ""}${dim ? " is-dim" : ""}`} />;
            })}
          </g>
          {m.nodes.map((n) => {
            const dim = linked && !linked.has(n.id);
            const r = n.kind === "host" ? 46 : n.kind === "process" ? 26 : 16;
            const sub = n.kind === "remote" ? [n.agent?.host_name || n.agent?.agent_name, n.ports?.length ? `:${n.ports.slice(0, 4).join(", :")}${n.ports.length > 4 ? "…" : ""}` : null].filter(Boolean).join(" ")
              : n.kind === "process" ? [`${n.conns} conn`, n.listen?.length ? `listens ${n.listen.slice(0, 3).join(", ")}` : null].filter(Boolean).join(" · ") : null;
            return (
              <g key={n.id} transform={`translate(${n.x} ${n.y})`}
                className={`mmap-node mmap-${n.kind}${n.agent ? " is-agent" : ""}${n.denied ? " is-denied" : ""}${dim ? " is-dim" : ""}${sel === n.id ? " is-sel" : ""}`}
                role={n.kind === "host" ? undefined : "button"} tabIndex={n.kind === "host" ? undefined : 0}
                aria-label={n.kind === "host" ? undefined : `${n.kind === "remote" ? "Address" : "Process"} ${n.label}${sub ? ` (${sub})` : ""}`}
                onClick={() => n.kind !== "host" && open(n)}
                onKeyDown={(ev) => { if ((ev.key === "Enter" || ev.key === " ") && n.kind !== "host") { ev.preventDefault(); open(n); } }}
                onMouseEnter={() => n.kind !== "host" && setSel(n.id)} onMouseLeave={() => setSel(null)}>
                <circle r={r} />
                <text className="mmap-label" y={r + 16}>{n.label.length > 28 ? `${n.label.slice(0, 27)}…` : n.label}</text>
                {sub && <text className="mmap-sub" y={r + 30}>{sub}</text>}
                {n.kind === "host" && <text className="mmap-host-glyph" y={7}>⌂</text>}
              </g>);
          })}
        </svg>
      </ZoomCanvas>
      {drill && <DrillHost key={drill._at} initial={drill} onClose={() => setDrill(null)} />}
    </div>
  );
}
