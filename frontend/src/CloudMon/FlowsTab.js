/** Network flows with a clock: day picker + minute slider (play / pause), window 1 / 5 / 15 / 60 min; the diagram,
    the flow table and the drill-down-by-time list follow the clock. The clock value lives in the URL (?at=) and is
    shared with Identity / WAF / APM drill-downs. */
import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { LuPlay, LuPause, LuDownload } from "react-icons/lu";

import api from "../api/api";
import { Q, errText, Pill, Empty } from "./CloudMonParts";
import { fmtBytes, minuteLabel, clockIso, minuteOf, dayOf, layoutFlowNodes, FLOW_COLORS, hhmm } from "./cloudmonFormat";

function Diagram({ nodes, edges, onNode, onEdge }) {
  const { pos, width, height } = useMemo(() => layoutFlowNodes(nodes, edges), [nodes, edges]);
  const maxB = Math.max(1, ...edges.map((e) => e.bytes));
  if (!nodes.length) return <Empty>No flows in this window.</Empty>;
  return (
    <div className="cm-flow">
      <svg viewBox={`0 0 ${width} ${height}`} role="img" aria-label="Data flow diagram">
        <defs><marker id="cm-arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="var(--muted)" /></marker></defs>
        {edges.map((e, i) => {
          const s = pos[e.source]; const t = pos[e.target];
          if (!s || !t) return null;
          const x1 = s.x + s.w; const y1 = s.y + s.h / 2; const x2 = t.x; const y2 = t.y + t.h / 2;
          const w = 1.5 + 8 * Math.sqrt(e.bytes / maxB);
          return <path key={i} className="edge" d={`M${x1},${y1} C${(x1 + x2) / 2},${y1} ${(x1 + x2) / 2},${y2} ${x2},${y2}`} stroke={FLOW_COLORS[e.class] || "#64748b"} strokeWidth={w}
            strokeDasharray={e.unexpected ? "5 4" : undefined} markerEnd="url(#cm-arr)" onClick={() => onEdge(e)}><title>{`${e.source} → ${e.target}: ${fmtBytes(e.bytes)} in ${e.flows} flows${e.ports?.length ? ` (ports ${e.ports.join(", ")})` : ""}`}</title></path>;
        })}
        {nodes.map((n) => {
          const p = pos[n.id];
          const hot = n.id === "rejected"; const warn = edges.some((e) => e.unexpected && (e.source === n.id || e.target === n.id));
          return (
            <g key={n.id} className={`node ${hot ? "hot" : warn ? "warn" : ""}`} transform={`translate(${p.x},${p.y})`} onClick={() => onNode(n)} role="button" tabIndex={0}>
              <rect width={p.w} height={p.h} rx="8" />
              <text x={p.w / 2} y="16" textAnchor="middle" fontWeight="600">{String(n.label).slice(0, 20)}</text>
              <text className="sub" x={p.w / 2} y="31" textAnchor="middle">{fmtBytes(n.bytes)} · {n.flows} flows</text>
            </g>);
        })}
      </svg>
      <div className="cm-legend" style={{ marginTop: 6 }}>{Object.entries(FLOW_COLORS).map(([k, c]) => <span key={k}><i style={{ background: c }} />{k.replace("_", "-")}</span>)}<span>dashed = unexpected egress (CLOUD-FLOW-UNEXPECTED)</span></div>
    </div>
  );
}

export default function FlowsTab({ view, setView, accounts, openResource }) {
  const defaultAt = useRef(new Date(Date.now() - 5 * 60000).toISOString());
  const at = view.at || defaultAt.current;
  const day = dayOf(at);
  const minute = minuteOf(at);
  const [data, setData] = useState(null);
  const [err, setErr] = useState(null);
  const [playing, setPlaying] = useState(false);
  const [edgeSel, setEdgeSel] = useState(null);
  const timer = useRef(null);
  const load = useCallback(async () => {
    try {
      const r = await api.get("/cloudmon/flows", { ...Q, params: { at, window: view.window || 5, account: view.account || undefined, network: view.network || undefined, group_by: view.group || "service", show: view.show || "all", q: view.fq || undefined, tz_offset: -new Date().getTimezoneOffset() } });
      setData(r.data?.data); setErr(null);
    } catch (e) { setErr(errText(e)); }
  }, [at, view.window, view.account, view.network, view.group, view.show, view.fq]);
  useEffect(() => { load(); }, [load]);
  const setMinute = (m) => setView({ at: clockIso(day, m) }, { replace: true });
  useEffect(() => {
    clearInterval(timer.current);
    if (playing) timer.current = setInterval(() => setView((v) => ({ at: clockIso(dayOf(v.at || at), (minuteOf(v.at || at) + (Number(v.window) || 5)) % 1440) }), { replace: true }), 1500);
    return () => clearInterval(timer.current);
  }, [playing, at, day, setView]);
  const profile = data?.profile || [];
  const maxB = Math.max(1, ...profile.map((p) => p.bytes));
  const maxR = Math.max(1, ...profile.map((p) => p.rejects));
  const edges = data?.edges || [];
  const flows = (data?.flows || []).filter((f) => !edgeSel || (f.class === edgeSel.class));
  return (
    <>
      <div className="cm-toolbar">
        <select value={view.account} onChange={(e) => setView({ account: e.target.value })} aria-label="Account"><option value="">all accounts</option>{accounts.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select>
        <select value={view.network} onChange={(e) => setView({ network: e.target.value })} aria-label="Network"><option value="">all networks</option>{(data?.networks || []).map((n) => <option key={`${n.network}-${n.account_id}`} value={n.network || ""}>{n.network || "(unknown)"} · {n.flows} flows</option>)}</select>
        <select value={view.group || "service"} onChange={(e) => setView({ group: e.target.value })} aria-label="Group nodes by"><option value="service">Group nodes by: service</option><option value="subnet">subnet</option><option value="instance">instance</option><option value="tag">tag app</option></select>
        <select value={view.show || "all"} onChange={(e) => setView({ show: e.target.value })} aria-label="Show"><option value="all">Show: all flows</option><option value="rejected">only rejected</option><option value="internet">only internet-facing</option><option value="big">only &gt; 1 GB</option></select>
        <span className="cm-muted">built from VCN / VPC / NSG flow logs + load-balancer and DB connection metrics</span>
      </div>
      <div className="cs-card cm-clock">
        <div className="cm-toolbar"><div><b>Clock</b> <span className="cm-muted">drag to any minute of the day — diagram, counters and the log below follow it; press play to replay</span></div>
          <span className="cm-right">
            <button type="button" className="cs-btn" onClick={() => setPlaying(!playing)} aria-pressed={playing}>{playing ? <><LuPause aria-hidden="true" /> Pause</> : <><LuPlay aria-hidden="true" /> Play</>}</button>
            <span className="cm-clock-value" aria-live="polite">{minuteLabel(minute)}</span>
            <select value={day} onChange={(e) => setView({ at: clockIso(e.target.value, minute) })} aria-label="Day">
              {[day, ...(data?.days || []).filter((d) => d !== day)].map((d) => <option key={d} value={d}>{new Date(`${d}T00:00:00`).toLocaleDateString("en-IN", { day: "numeric", month: "short", year: "numeric" })}</option>)}</select>
            <select value={view.window || 5} onChange={(e) => setView({ window: Number(e.target.value) })} aria-label="Window"><option value={1}>window 1 min</option><option value={5}>window 5 min</option><option value={15}>window 15 min</option><option value={60}>window 1 h</option></select>
          </span></div>
        <input type="range" min="0" max="1439" value={minute} onChange={(e) => setMinute(Number(e.target.value))} aria-label="Minute of the day" />
        <div className="cm-clock-ticks"><span>00:00</span><span>06:00</span><span>12:00</span><span>18:00</span><span>24:00</span></div>
        <svg viewBox="0 0 1440 40" style={{ width: "100%", height: 40, display: "block" }} aria-hidden="true">
          {profile.map((p) => <rect key={p.minute} x={p.minute} y={40 - 36 * p.bytes / maxB} width="1" height={36 * p.bytes / maxB} fill="var(--accent)" />)}
          {profile.filter((p) => p.rejects > 0).map((p) => <rect key={`r${p.minute}`} x={p.minute} y={40 - 36 * p.rejects / maxR} width="1" height={36 * p.rejects / maxR} fill="var(--danger)" />)}
          <line x1={minute} y1="0" x2={minute} y2="40" stroke="var(--text)" strokeWidth="2" />
        </svg>
      </div>
      {err && <div className="cs-msg cs-msg-err">{err}</div>}
      {data && !data.has_data && <Empty>No flow logs stored yet. Enable VCN flow logs (OCI Logging), VPC Flow Logs to CloudWatch Logs (AWS), NSG / VNet flow logs (Azure), VPC flow logs to Cloud Logging (GCP) and grant the read permission; the flows feed runs every 5 minutes.</Empty>}
      <div className="cs-card"><h2>Data flow at {minuteLabel(minute)} ({view.window || 5}-minute window) — click any node to drill into it, any edge for its flows</h2>
        <Diagram nodes={data?.nodes || []} edges={edges} onNode={(n) => n.resource_row_id && openResource(n.resource_row_id)} onEdge={(e) => setEdgeSel(edgeSel?.source === e.source && edgeSel?.target === e.target ? null : e)} />
        <p className="cm-note">Edge width = bytes in the window. The same clock is shared with Identity, WAF and APM drill-downs (<code>?at=</code>), so one time pick lines everything up.</p></div>
      <div className="cm-grid-2">
        <div className="cs-card"><div className="cm-toolbar"><h2 style={{ margin: 0 }}>Flow log at {minuteLabel(minute)}{edgeSel ? ` · ${edgeSel.class}` : ""}</h2>
          <input placeholder="filter: src, dst, port, action…" value={view.fq} onChange={(e) => setView({ fq: e.target.value }, { replace: true })} aria-label="Filter flows" />
          <a className="cs-btn" style={{ marginLeft: "auto" }} href={`/api/v1/cloudmon/flows/export.csv?at=${encodeURIComponent(at)}&window=${view.window || 5}${view.account ? `&account=${view.account}` : ""}`} download><LuDownload aria-hidden="true" /> Export</a></div>
          {!flows.length ? <Empty>No flows match.</Empty> : <div className="cs-table-wrap cm-table-wrap"><table className="cs-table">
            <thead><tr><th>Time</th><th>Src</th><th>Dst</th><th>Port</th><th className="cm-num">Bytes</th><th>Action</th><th /></tr></thead>
            <tbody>{flows.slice(0, 200).map((f) => (
              <tr key={f.id}><td className="cm-mono">{hhmm(f.at)}</td>
                <td>{f.src_row_id ? <button type="button" className="cm-link" onClick={() => openResource(f.src_row_id)}>{f.src}{f.src_name ? ` (${f.src_name})` : ""}</button> : <Link className="cm-link" to={`/app/threat?q=${encodeURIComponent(f.src)}`}>{f.src}</Link>}</td>
                <td>{f.dst_row_id ? <button type="button" className="cm-link" onClick={() => openResource(f.dst_row_id)}>{f.dst}{f.dst_name ? ` (${f.dst_name})` : ""}</button> : f.dst}</td>
                <td>{f.port}</td><td className="cm-num">{fmtBytes(f.bytes)}</td>
                <td><Pill tone={f.action === "REJECT" ? "danger" : f.unexpected ? "warning" : "success"}>{f.action}{f.unexpected ? " · unexpected" : ""}</Pill></td>
                <td>{f.action === "REJECT" || f.unexpected ? <Link className="cs-btn" to={`/app/threat?q=${encodeURIComponent(f.action === "REJECT" ? f.src : f.dst)}`}>{f.action === "REJECT" ? "Block" : "Trace"}</Link>
                  : f.class === "app_db" ? <Link className="cs-btn" to={`/app/apm?at=${encodeURIComponent(at)}`}>APM</Link> : f.class === "north_south" ? <Link className="cs-btn" to={`/app/waf?tab=logs&at=${encodeURIComponent(at)}`}>WAF</Link> : null}</td></tr>))}</tbody></table></div>}
        </div>
        <div className="cs-card"><h2>Drill-down by time</h2>
          {!data?.timeline?.length ? <Empty>Nothing notable in this window — move the clock or widen the window.</Empty> : (
            <ul className="cm-timeline">{data.timeline.map((t, i) => (
              <li key={i}><span className="cm-mono">{hhmm(t.at)}</span><span className={`cm-dot ${t.tone || ""}`} />
                <span>{t.text}{" "}{" "}
                  {t.link === "threat" && t.ip && <Link className="cm-link" to={`/app/threat?q=${encodeURIComponent(t.ip)}&at=${encodeURIComponent(at)}`}>Threat</Link>}
                  {t.link === "identity" && <Link className="cm-link" to={`/app/identity?at=${encodeURIComponent(at)}`}>Identity</Link>}
                  {t.link === "waf" && <Link className="cm-link" to={`/app/waf?tab=logs&at=${encodeURIComponent(at)}`}>WAF</Link>}
                  {t.link === "apm" && <Link className="cm-link" to={`/app/apm?at=${encodeURIComponent(at)}`}>APM</Link>}
                  {t.link === "alert" && t.alert_id && <Link className="cm-link" to={`/app/events?alert=${t.alert_id}`}>Alert</Link>}
                  {t.resource_row_id && <> <button type="button" className="cm-link" onClick={() => openResource(t.resource_row_id)}>Service</button></>}
                  {t.at && <> · <button type="button" className="cm-link" onClick={() => setView({ at: t.at })}>set clock</button></>}
                </span></li>))}</ul>)}
          <p className="cm-note">Every row sets the clock and opens the matching drill-down (Identity user, WAF event, service page, threat indicator).</p></div>
      </div>
    </>
  );
}
