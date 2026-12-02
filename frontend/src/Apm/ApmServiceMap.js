import React, { useCallback, useEffect, useMemo, useState } from "react";

import api from "../api/api";
import { fmtMs, fmtRate, healthLabel, layoutMap } from "./apmFormat";

const W = 1000;
const KIND_TIER = { clients: "net", waf: "waf", web: "web", app: "app", db: "db" };
const HEALTH = { ok: "var(--success)", warn: "var(--warning)", crit: "var(--danger)" };

function edgeColor(p95) {
  if (p95 == null) return "var(--muted)";
  if (p95 > 1000) return "var(--danger)";
  if (p95 > 400) return "var(--warning)";
  return "var(--muted)";
}

export default function ApmServiceMap({ hours, tick, onOpenComponent }) {
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const [sel, setSel] = useState(null);
  const load = useCallback(() => api.get("/apm/service-map", { params: { hours }, skipGlobalLoader: true })
    .then((r) => { setD(r.data?.data); setErr(null); })
    .catch((e) => setErr(e?.response?.data?.detail || e.message)), [hours]);
  useEffect(() => { load(); }, [load, tick]);

  const nodes = useMemo(() => d?.nodes || [], [d]);
  const edges = useMemo(() => d?.edges || [], [d]);
  const { pos, height } = useMemo(() => layoutMap(nodes, W), [nodes]);
  const maxRps = Math.max(0.001, ...edges.map((e) => e.rps || 0));
  const byId = Object.fromEntries(nodes.map((n) => [n.id, n]));
  const node = sel ? byId[sel] : null;

  return (
    <div className="apm-view">
      {err && <div className="cs-msg cs-msg-err">{String(err)}</div>}
      <div className="cs-card">
        <h2>Service map <small>derived from observed traffic · edge label = rate / p95 · ring colour = health</small></h2>
        {nodes.length === 0 ? (
          <div className="cs-empty">No traffic observed in this window. The map is built from WAF gateway timings, web-server
            samples (upstream addresses) and the client addresses of running database statements.</div>
        ) : (
          <div className="apm-graphwrap">
            <svg className="apm-graph apm-map" viewBox={`0 0 ${W} ${height}`} role="group" aria-label="Service map">
              <defs>
                <marker id="apm-ah2" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">
                  <path d="M0,0L10,5L0,10z" fill="var(--muted)" />
                </marker>
              </defs>
              {edges.map((e) => {
                const A = pos[e.from];
                const B = pos[e.to];
                if (!A || !B) return null;
                const dx = B.x - A.x;
                const dy = B.y - A.y;
                const L = Math.hypot(dx, dy) || 1;
                const ux = dx / L;
                const uy = dy / L;
                const x1 = A.x + ux * 28;
                const y1 = A.y + uy * 28;
                const x2 = B.x - ux * 30;
                const y2 = B.y - uy * 30;
                const w = 1 + 4 * Math.sqrt((e.rps || 0) / maxRps);
                const col = edgeColor(e.p95_ms);
                return (
                  <g key={`${e.from}>${e.to}`}>
                    <line x1={x1} y1={y1} x2={x2} y2={y2} stroke={col} strokeWidth={w} markerEnd="url(#apm-ah2)" opacity=".8"
                      strokeDasharray={e.estimated ? "6 4" : undefined} />
                    <text x={x1 + (x2 - x1) * 0.45} y={y1 + (y2 - y1) * 0.45 - 6} textAnchor="middle" className="edge-l" style={{ fill: col }}>
                      {fmtRate(e.rps, e.to.startsWith("db|") ? "q/s" : "rps")} · {fmtMs(e.p95_ms)}
                    </text>
                  </g>
                );
              })}
              {nodes.map((n) => {
                const p = pos[n.id];
                const go = () => setSel(n.id);
                return (
                  <g key={n.id} className="node" data-sel={sel === n.id ? 1 : 0} tabIndex={0} role="button"
                    aria-label={`${n.label} ${n.sub}: ${healthLabel(n.health)}`} onClick={go}
                    onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); go(); } }}>
                    <circle className="c" cx={p.x} cy={p.y} r={24} fill={`var(--apm-${KIND_TIER[n.kind] || "net"})`} fillOpacity={0.9}
                      stroke={HEALTH[n.health] || "var(--border-strong)"} />
                    <text x={p.x} y={p.y + 40} textAnchor="middle" className="lbl">{n.label}</text>
                    <text x={p.x} y={p.y + 53} textAnchor="middle" className="sub">{String(n.sub || "").slice(0, 28)}</text>
                  </g>
                );
              })}
            </svg>
          </div>
        )}
        <div className="apm-legend">
          <span><span className="apm-dot" /> healthy</span>
          <span><span className="apm-dot" style={{ background: "var(--warning)" }} /> degraded</span>
          <span><span className="apm-dot blocked" /> critical</span>
          <span>thin / thick edge = low / high rate · dashed = estimated from samples</span>
        </div>
      </div>
      <div className="cs-card">
        <h2>Dependencies of the selected node <small>{node ? `${node.label} · ${node.sub}` : "select a node"}</small></h2>
        {!node ? <div className="cs-empty">Select a node on the map to see its upstream and downstream edges.</div> : (<>
          <div className="cs-table-wrap"><table className="cs-table">
            <thead><tr><th>Edge</th><th className="apm-num">Rate</th><th className="apm-num">p95</th><th>State</th></tr></thead>
            <tbody>
              {edges.filter((e) => e.to === node.id || e.from === node.id).map((e) => {
                const other = byId[e.to === node.id ? e.from : e.to];
                const p = e.p95_ms;
                return (
                  <tr key={`${e.from}>${e.to}`}>
                    <td>{e.to === node.id ? `${other?.label} ${other?.sub || ""} →` : `→ ${other?.label} ${other?.sub || ""}`}</td>
                    <td className="apm-num">{fmtRate(e.rps, e.to.startsWith("db|") ? "q/s" : "rps")}</td>
                    <td className="apm-num">{fmtMs(p)}</td>
                    <td><span className={`cs-badge ${p > 1000 ? "cs-badge-danger" : p > 400 ? "cs-badge-warning" : "cs-badge-success"}`}>
                      {p > 1000 ? "slow" : p > 400 ? "degraded" : "ok"}</span></td>
                  </tr>
                );
              })}
            </tbody>
          </table></div>
          {node.blocked ? <p className="cs-sub apm-bad">{node.blocked} {node.kind === "waf" ? "requests blocked" : "blocked session(s) now"}</p> : null}
          {node.component && <p className="cs-sub">Drill further: <button type="button" className="apm-link"
            onClick={() => onOpenComponent(node.component)}>{node.label} {node.sub} component →</button></p>}
        </>)}
      </div>
    </div>
  );
}
