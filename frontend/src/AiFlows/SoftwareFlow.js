import React, { useCallback, useEffect, useMemo, useState } from "react";
import { LuWorkflow, LuRefreshCw } from "react-icons/lu";

import api from "../api/api";

/*
 * AI & Data Flows → Software flow: for one workstation, every program on the
 * left and what it talks to on the right — AI providers (coloured by policy),
 * monitored data stores and other external servers — with one line per edge.
 * Pure SVG so it works in all three themes; nothing is loaded from outside.
 */

const KIND_ORDER = ["ai", "datastore", "external"];
const KIND_LABEL = { ai: "AI providers", datastore: "Data stores", external: "External servers" };

export function layout(nodes, edges, { width = 980, rowH = 30, gap = 46 } = {}) {
  const programs = nodes.filter((n) => n.kind === "program").sort((a, b) => (b.edges || 0) - (a.edges || 0) || a.label.localeCompare(b.label));
  const targets = KIND_ORDER.flatMap((k) => nodes.filter((n) => n.kind === k).sort((a, b) => a.label.localeCompare(b.label)));
  const height = Math.max(programs.length, targets.length + KIND_ORDER.length) * rowH + gap * 2;
  const pos = {};
  programs.forEach((n, i) => { pos[n.id] = { x: 24, y: gap + i * rowH + rowH / 2, side: "left" }; });
  let y = gap, lastKind = null;
  targets.forEach((n) => {
    if (n.kind !== lastKind) { y += rowH; lastKind = n.kind; }
    pos[n.id] = { x: width - 24, y: y + rowH / 2, side: "right", kind: n.kind, first: n.kind !== (targets[targets.indexOf(n) - 1]?.kind) };
    y += rowH;
  });
  return { programs, targets, pos, height, width };
}

export const fmtBytes = (n) => (n >= 1e9 ? `${(n / 1e9).toFixed(1)} GB` : n >= 1e6 ? `${(n / 1e6).toFixed(1)} MB` : n >= 1e3 ? `${(n / 1e3).toFixed(0)} kB` : `${n || 0} B`);

export default function SoftwareFlow({ hours, agents }) {
  const [agent, setAgent] = useState(agents[0] || "");
  const [data, setData] = useState(null);
  const [sel, setSel] = useState(null);     // selected node id
  const [err, setErr] = useState(null);
  useEffect(() => { if (!agent && agents.length) setAgent(agents[0]); }, [agents, agent]);

  const load = useCallback(async () => {
    if (!agent) return;
    try {
      const r = await api.get("/aiflows/software-flow", { params: { agent_name: agent, hours }, skipGlobalLoader: true });
      setData(r.data?.data?.workstations?.[0] || null); setErr(null);
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
  }, [agent, hours]);
  useEffect(() => { load(); }, [load]);

  const L = useMemo(() => (data ? layout(data.nodes, data.edges) : null), [data]);
  const maxHits = useMemo(() => Math.max(1, ...(data?.edges || []).map((e) => e.hits || 1)), [data]);
  const touching = (id) => (data?.edges || []).filter((e) => e.source === id || e.target === id);
  const selEdges = sel ? touching(sel) : [];
  const dim = (e) => sel && e.source !== sel && e.target !== sel;
  const color = (n) => (n.kind === "ai" ? (n.blocked ? "var(--danger)" : n.policy === "block" ? "var(--warning)" : n.sanctioned ? "var(--success)" : "var(--warning)")
    : n.kind === "datastore" ? "var(--accent)" : "var(--muted)");

  return (
    <div className="cs-card">
      <div className="cs-row"><h2><LuWorkflow aria-hidden="true" /> Software flow</h2>
        <div className="cs-filters">
          <select aria-label="Workstation" value={agent} onChange={(e) => { setAgent(e.target.value); setSel(null); }}>
            {agents.map((a) => <option key={a} value={a}>{a}</option>)}</select>
          <button type="button" className="cs-btn" onClick={load}><LuRefreshCw aria-hidden="true" /></button>
        </div></div>
      {err && <div className="cs-msg cs-msg-err" role="alert">{String(err)}</div>}
      <p className="cs-lede">Each program on <b>{agent || "the workstation"}</b> and where it sends data: AI providers
        (green sanctioned, amber shadow, red blocked by this workstation's policy), monitored data stores, other servers.
        Click a program or destination to highlight its flows.</p>
      {!agents.length ? <div className="cs-empty">No agents enrolled yet.</div>
        : !data || data.nodes.length === 0 ? <div className="cs-empty">No flows recorded for {agent} in the last {hours} h.</div> : (
        <>
          <div className="sf-legend">
            <span><i style={{ background: "var(--success)" }} />AI · sanctioned</span><span><i style={{ background: "var(--warning)" }} />AI · shadow / monitored</span>
            <span><i style={{ background: "var(--danger)" }} />AI · blocked here</span><span><i style={{ background: "var(--accent)" }} />data store</span><span><i style={{ background: "var(--muted)" }} />external</span>
            <span className="cs-sub">{data.counts.programs} programs · {data.counts.ai} AI · {data.counts.datastores} stores · {data.counts.external} external</span>
          </div>
          <div className="sf-wrap">
            <svg className="sf-svg" viewBox={`0 0 ${L.width} ${L.height}`} role="img" aria-label={`Software flow for ${agent}`}>
              {data.edges.map((e) => {
                const a = L.pos[e.source], b = L.pos[e.target]; if (!a || !b) return null;
                const t = data.nodes.find((n) => n.id === e.target);
                const w = 1 + 4 * Math.sqrt((e.hits || 1) / maxHits);
                const mx = (a.x + b.x) / 2;
                return <path key={`${e.source}>${e.target}`} className={`sf-edge ${dim(e) ? "dim" : ""}`}
                  d={`M${a.x + 150},${a.y} C${mx},${a.y} ${mx},${b.y} ${b.x - 160},${b.y}`} stroke={color(t)} strokeWidth={w}
                  ><title>{`${e.source.slice(5)} → ${t?.label}: ${e.hits} connections, ${fmtBytes(e.bytes_out)} out`}</title></path>;
              })}
              {L.programs.map((n) => { const p = L.pos[n.id]; return (
                <g key={n.id} className={`sf-node ${sel === n.id ? "sel" : ""} ${sel && !selEdges.some((e) => e.source === n.id || e.target === n.id) && sel !== n.id ? "dim" : ""}`}
                  transform={`translate(${p.x},${p.y})`} tabIndex={0} role="button" aria-label={n.label}
                  onClick={() => setSel(sel === n.id ? null : n.id)} onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); setSel(sel === n.id ? null : n.id); } }}>
                  <rect x="0" y="-12" width="150" height="24" rx="6" /><text x="8" y="4">{n.label.length > 20 ? `${n.label.slice(0, 19)}…` : n.label}</text>
                  <title>{`${n.label}${n.user ? ` · ${n.user}` : ""}${n.exe ? `\n${n.exe}` : ""}\n${n.edges} destinations`}</title></g>); })}
              {L.targets.map((n) => { const p = L.pos[n.id]; return (
                <g key={n.id} className={`sf-node right ${sel === n.id ? "sel" : ""} ${sel && !selEdges.some((e) => e.target === n.id) && sel !== n.id ? "dim" : ""}`}
                  transform={`translate(${p.x - 160},${p.y})`} tabIndex={0} role="button" aria-label={n.label}
                  onClick={() => setSel(sel === n.id ? null : n.id)} onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); setSel(sel === n.id ? null : n.id); } }}>
                  {p.first && <text className="sf-group" x="0" y="-18">{KIND_LABEL[n.kind]}</text>}
                  <rect x="0" y="-12" width="160" height="24" rx="6" style={{ stroke: color(n) }} /><circle cx="12" cy="0" r="4" fill={color(n)} />
                  <text x="22" y="4">{n.label.length > 20 ? `${n.label.slice(0, 19)}…` : n.label}</text>
                  <title>{n.kind === "ai" ? `${n.label} · ${n.policy}${n.blocked ? " (blocked on this workstation)" : ""}` : n.kind === "datastore" ? `${n.label} · ${n.engine} · ${n.host || ""}${n.port ? `:${n.port}` : ""}` : `${n.label}${n.port ? `:${n.port}` : ""}`}</title></g>); })}
            </svg>
          </div>
          {sel && (
            <div className="sf-detail">
              <b>{data.nodes.find((n) => n.id === sel)?.label}</b>
              <ul>{selEdges.map((e) => { const o = e.source === sel ? e.target : e.source; const n = data.nodes.find((x) => x.id === o);
                return <li key={o}>{e.source === sel ? "→" : "←"} {n?.label} <span className="cs-sub">· {e.hits} connections · {fmtBytes(e.bytes_out)} out{e.port ? ` · port ${e.port}` : ""}</span></li>; })}</ul>
            </div>
          )}
        </>
      )}
    </div>
  );
}
