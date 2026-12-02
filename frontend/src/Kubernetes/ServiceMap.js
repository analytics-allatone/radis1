/** Service map with a clock: Ingress → Service → workload from the API inventory (EndpointSlices) and the flows the
    node agents saw (pod / service IPs mapped to workloads; everything else is external). Day + minute slider with
    play / pause and a 1 / 5 / 15 / 60 minute window; the clock value lives in the URL (?at=), the same parameter the
    other drill-downs use. Click a workload to see its pods, an edge to filter the flow table. */
import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { LuPlay, LuPause } from "react-icons/lu";

import api from "../api/api";
import { Q, errText, Empty, Pill } from "../CloudMon/CloudMonParts";
import EntityLink from "../Response/EntityLink";
import { EDGE_COLORS, EDGE_LABELS, clockIso, dayOf, fmtBytes, hhmm, layoutMap, minuteLabel, minuteOf } from "./k8sFormat";

function MapSvg({ nodes, edges, onNode, onEdge, selected }) {
  const { pos, width, height } = useMemo(() => layoutMap(nodes), [nodes]);
  const maxB = Math.max(1, ...edges.map((e) => e.bytes || 0));
  if (!nodes.length) return <Empty>Nothing to draw for this window.</Empty>;
  return (
    <div className="cm-flow k8-map">
      <svg viewBox={`0 0 ${width} ${height}`} role="img" aria-label="Service map">
        <defs><marker id="k8-arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="var(--muted)" /></marker></defs>
        {edges.map((e, i) => {
          const s = pos[e.source]; const t = pos[e.target];
          if (!s || !t) return null;
          const back = t.x <= s.x;
          const x1 = back ? s.x : s.x + s.w; const y1 = s.y + s.h / 2; const x2 = back ? t.x + t.w : t.x; const y2 = t.y + t.h / 2;
          const w = e.bytes ? 1.5 + 7 * Math.sqrt(e.bytes / maxB) : 1.2;
          const sel = selected && selected.source === e.source && selected.target === e.target;
          return (
            <path key={i} className="edge" d={`M${x1},${y1} C${(x1 + x2) / 2},${y1} ${(x1 + x2) / 2},${y2} ${x2},${y2}`} stroke={EDGE_COLORS[e.class] || "#64748b"} strokeWidth={sel ? w + 2 : w}
              strokeDasharray={e.class === "endpoints" && !e.observed ? "4 4" : undefined} markerEnd="url(#k8-arr)" onClick={() => onEdge(e)}>
              <title>{`${e.source} → ${e.target}: ${EDGE_LABELS[e.class] || e.class}${e.bytes ? ` · ${fmtBytes(e.bytes)} in ${e.flows} flows` : ""}${e.ports?.length ? ` · ports ${e.ports.join(", ")}` : ""}${e.endpoints ? ` · ${e.ready}/${e.endpoints} endpoints ready` : ""}`}</title>
            </path>);
        })}
        {nodes.map((n) => {
          const p = pos[n.id];
          const warn = n.type === "external" && !n.private;
          return (
            <g key={n.id} className={`node k8-node-${n.type} ${warn ? "warn" : ""}`} transform={`translate(${p.x},${p.y})`} onClick={() => onNode(n)} role="button" tabIndex={0}
              onKeyDown={(ev) => { if (ev.key === "Enter") onNode(n); }} aria-label={`${n.kind} ${n.label}`}>
              <rect width={p.w} height={p.h} rx="8" />
              <text x={p.w / 2} y="16" textAnchor="middle" fontWeight="600">{String(n.label).slice(0, 24)}</text>
              <text className="sub" x={p.w / 2} y="31" textAnchor="middle">{n.kind}{n.namespace ? ` · ${n.namespace}` : ""}{n.bytes ? ` · ${fmtBytes(n.bytes)}` : ""}</text>
            </g>);
        })}
      </svg>
      <div className="cm-legend">{Object.entries(EDGE_LABELS).map(([k, l]) => <span key={k}><i style={{ background: EDGE_COLORS[k] }} />{l}</span>)}<span>dashed = from the API only (no flow seen)</span></div>
    </div>
  );
}

export default function ServiceMap({ cluster, view, setView }) {
  const defaultAt = useRef(new Date(Date.now() - 5 * 60000).toISOString());
  const at = view.at || defaultAt.current;
  const day = dayOf(at);
  const minute = minuteOf(at);
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const [playing, setPlaying] = useState(false);
  const [edge, setEdge] = useState(null);
  const load = useCallback(async () => {
    try {
      const r = await api.get(`/k8s/clusters/${cluster.id}/servicemap`, { ...Q, params: { at, window: view.window || 5, namespace: view.ns || undefined, tz_offset: -new Date().getTimezoneOffset() } });
      setD(r.data?.data); setErr(null);
    } catch (e) { setErr(errText(e)); }
  }, [cluster.id, at, view.window, view.ns]);
  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    if (!playing) return undefined;
    const t = setInterval(() => setView((v) => ({ at: clockIso(dayOf(v.at || at), (minuteOf(v.at || at) + (Number(v.window) || 5)) % 1440) }), { replace: true }), 1500);
    return () => clearInterval(t);
  }, [playing, at, setView]);
  const profile = d?.profile || [];
  const maxF = Math.max(1, ...profile.map((p) => p.flows));
  const flows = (d?.flows || []).filter((f) => !edge || (f.src_node === edge.source && f.dst_node === edge.target));
  const onNode = (n) => {
    if (n.type === "workload") setView({ tab: "pods", ns: n.namespace || "", workload: n.kind !== "Pod" ? `${n.kind}/${n.label}` : "", q: n.kind === "Pod" ? n.label : "" });
    else if (n.type === "service") setView({ tab: "services", ns: n.namespace || "", q: n.label });
  };
  return (
    <>
      <div className="cs-card cm-clock">
        <div className="cm-toolbar"><div><b>Clock</b> <span className="cm-muted">drag to any minute — the map and the flow table follow; play replays the day</span></div>
          <span className="cm-right">
            <button type="button" className="cs-btn" onClick={() => setPlaying(!playing)} aria-pressed={playing}>{playing ? <><LuPause aria-hidden="true" /> Pause</> : <><LuPlay aria-hidden="true" /> Play</>}</button>
            <span className="cm-clock-value" aria-live="polite">{minuteLabel(minute)}</span>
            <select value={day} onChange={(e) => setView({ at: clockIso(e.target.value, minute) })} aria-label="Day">
              {[day, ...(d?.days || []).filter((x) => x !== day)].map((x) => <option key={x} value={x}>{new Date(`${x}T00:00:00`).toLocaleDateString("en-IN", { day: "numeric", month: "short", year: "numeric" })}</option>)}</select>
            <select value={view.window || 5} onChange={(e) => setView({ window: Number(e.target.value) })} aria-label="Window"><option value={1}>window 1 min</option><option value={5}>window 5 min</option><option value={15}>window 15 min</option><option value={60}>window 1 h</option></select>
            <select value={view.ns} onChange={(e) => setView({ ns: e.target.value })} aria-label="Namespace"><option value="">all namespaces</option>{(d?.namespaces || []).map((n) => <option key={n} value={n}>{n}</option>)}</select>
          </span></div>
        <input type="range" min="0" max="1439" value={minute} onChange={(e) => setView({ at: clockIso(day, Number(e.target.value)) }, { replace: true })} aria-label="Minute of the day" />
        <div className="cm-clock-ticks"><span>00:00</span><span>06:00</span><span>12:00</span><span>18:00</span><span>24:00</span></div>
        <svg viewBox="0 0 1440 36" style={{ width: "100%", height: 36, display: "block" }} aria-hidden="true">
          {profile.map((p) => <rect key={p.minute} x={p.minute} y={36 - (32 * p.flows) / maxF} width="1" height={(32 * p.flows) / maxF} fill="var(--accent)" />)}
          <line x1={minute} y1="0" x2={minute} y2="36" stroke="var(--text)" strokeWidth="2" />
        </svg>
      </div>
      {err && <div className="cs-msg cs-msg-err">{err}</div>}
      {d?.note && <div className="cm-note k8-note">{d.note}</div>}
      <div className="cs-card"><h2>Service map at {minuteLabel(minute)} ({view.window || 5}-minute window)</h2>
        <MapSvg nodes={d?.nodes || []} edges={d?.edges || []} onNode={onNode} selected={edge} onEdge={(e) => setEdge(edge && edge.source === e.source && edge.target === e.target ? null : e)} />
      </div>
      <div className="cs-card"><div className="cm-toolbar"><h2 style={{ margin: 0 }}>Flows{edge ? ` · ${edge.source} → ${edge.target}` : ""}</h2>
        {edge && <button type="button" className="cm-link" onClick={() => setEdge(null)}>show all</button>}<span className="cm-muted">{d ? `${d.flow_count} flows from ${d.agents} node agent(s)` : ""}</span></div>
        {!flows.length ? <Empty>No flow in this window.</Empty> : (
          <div className="cs-table-wrap cm-table-wrap"><table className="cs-table">
            <thead><tr><th>Time</th><th>From</th><th>To</th><th>Port</th><th className="cm-num">Bytes</th><th className="cm-mobile-hide">Process</th><th>Kind</th></tr></thead>
            <tbody>{flows.slice(0, 200).map((f, i) => (
              <tr key={i}><td className="cm-mono">{hhmm(f.at)}</td>
                <td><EntityLink value={f.src} /> <span className="cm-muted">{f.src_node.replace(/^(wl|svc|pod|node|ext):/, "")}</span></td>
                <td><EntityLink value={f.dst} /> <span className="cm-muted">{f.dst_node.replace(/^(wl|svc|pod|node|ext):/, "")}</span></td>
                <td>{f.dst_port}</td><td className="cm-num">{fmtBytes(f.bytes)}</td><td className="cm-mobile-hide">{f.process || "—"}</td>
                <td><Pill tone={f.class === "egress" ? "warning" : f.class === "inbound" ? "danger" : "muted"}>{EDGE_LABELS[f.class] || f.class}</Pill></td></tr>))}</tbody></table></div>)}
      </div>
    </>
  );
}
