import React, { useCallback, useEffect, useState } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

import { Did, Engine, Msg, Sev, Status } from "./bits";
import { detections, duration, ENGINE_LABEL, errText, overview, STATE_LABEL, when } from "./eppApi";

/* v9.20.0 - Security overview: every number comes from the detections and machine states RADIS has stored. */
const SEV_COLOR = { critical: "#c0271d", high: "#d2691e", medium: "#c79a16", low: "#8a95ab" };
const day = (d) => new Date(d + "T00:00:00").toLocaleDateString("en-IN", { day: "2-digit", month: "short" });

function Ring({ pct }) {
  const r = 52, c = 2 * Math.PI * r;
  return (
    <svg viewBox="0 0 140 140" role="img" aria-label={`${pct}% of machines in Protect mode`}>
      <circle cx="70" cy="70" r={r} fill="none" stroke="var(--sunken)" strokeWidth="14" />
      <circle cx="70" cy="70" r={r} fill="none" stroke="var(--accent)" strokeWidth="14" strokeLinecap="round" strokeDasharray={`${(c * pct) / 100} ${c}`} transform="rotate(-90 70 70)" />
      <text x="70" y="68" textAnchor="middle" fontSize="26" fontWeight="800" fill="var(--text)">{pct}%</text>
      <text x="70" y="88" textAnchor="middle" fontSize="11" fill="var(--muted)">protected</text>
    </svg>);
}

export default function Overview({ onGo, onOpen }) {
  const [days, setDays] = useState(14);
  const [d, setD] = useState(null);
  const [open, setOpen] = useState([]);
  const [msg, setMsg] = useState(null);
  const load = useCallback(() => Promise.all([overview(days), detections({ status: "open", limit: 5 })])
    .then(([o, l]) => { setD(o); setOpen(l.detections); setMsg(null); }).catch((e) => setMsg({ err: errText(e) })), [days]);
  useEffect(() => { load(); }, [load]);
  if (!d) return <div className="epp-pane"><Msg m={msg} />{!msg && <div className="cs-sub" role="status">Loading…</div>}</div>;

  const cov = d.coverage || {}, total = d.machines || 0;
  const pct = total ? Math.round(((cov.protect || 0) / total) * 100) : 0;
  const allOff = total > 0 && (cov.off || 0) === total;
  const maxEngine = Math.max(1, ...d.by_engine.map((e) => e.count));
  const autoPct = d.total ? Math.round((d.auto_handled / d.total) * 100) : 0;
  return (
    <div className="epp-pane">
      <Msg m={msg} />
      {allOff && (
        <div className="epp-off" data-testid="epp-all-off">
          <div style={{ flex: "1 1 320px" }}><b>Endpoint protection is switched off.</b>
            <div className="cs-sub">No file is scanned and nothing is done on any machine until a policy is set to Audit (report only) or Protect.</div></div>
          <button type="button" className="cs-btn cs-btn-primary" onClick={() => onGo("policies")}>Open Policies</button>
        </div>)}
      <div className="epp-row">
        <label className="cs-sub">Period <select value={days} onChange={(e) => setDays(Number(e.target.value))} aria-label="Period" style={{ marginLeft: 6 }}>
          {[7, 14, 30, 90].map((n) => <option key={n} value={n}>Last {n} days</option>)}</select></label>
      </div>
      <div className="epp-kpis">
        <div className="epp-kpi hero"><div className="k">Handled by the agents themselves</div><div className="v">{d.auto_handled}</div>
          <div className="s">of {d.total} detection{d.total === 1 ? "" : "s"}{d.total ? ` · ${autoPct}% without a person` : ""}</div></div>
        <div className="epp-kpi"><div className="k">Open detections</div><div className="v">{d.open}</div>
          <div className="s">{d.open_critical ? <span className="bad">{d.open_critical} critical</span> : "none critical"}{d.oldest_open ? ` · oldest ${when(d.oldest_open)}` : ""}</div></div>
        <div className="epp-kpi"><div className="k">Mean time to respond</div><div className="v">{duration(d.mean_seconds_to_respond)}</div>
          <div className="s">{d.responded ? `over ${d.responded} handled detection${d.responded === 1 ? "" : "s"}` : "nothing handled in this period"}</div></div>
        <div className="epp-kpi"><div className="k">Machines in Protect mode</div><div className="v">{cov.protect || 0} <span style={{ fontSize: 14, color: "var(--muted)" }}>of {total}</span></div>
          <div className="s">{cov.audit || 0} in Audit · {(cov.out_of_date || 0) + (cov.not_reported || 0)} need attention</div></div>
      </div>
      <div className="epp-cols">
        <div className="cs-card"><div className="epp-row"><h2>Detections per day <small>by severity</small></h2>
          <div className="epp-legend epp-push">{["critical", "high", "medium", "low"].map((s) => <span key={s}><i style={{ background: SEV_COLOR[s] }} />{s[0].toUpperCase() + s.slice(1)}</span>)}</div></div>
          {d.total === 0 ? <div className="cs-empty">No detection in this period.</div> : (
            <div style={{ width: "100%", height: 220 }}>
              <ResponsiveContainer>
                <BarChart data={d.per_day.map((x) => ({ ...x, day: day(x.day) }))} margin={{ top: 6, right: 6, left: -18, bottom: 0 }}>
                  <CartesianGrid vertical={false} stroke="var(--border)" />
                  <XAxis dataKey="day" tick={{ fontSize: 11, fill: "var(--muted)" }} tickLine={false} axisLine={false} interval="preserveStartEnd" />
                  <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: "var(--muted)" }} tickLine={false} axisLine={false} />
                  <Tooltip cursor={{ fill: "var(--wash)" }} contentStyle={{ background: "var(--surface)", border: "1px solid var(--border)", borderRadius: 8, color: "var(--text)" }} />
                  {["critical", "high", "medium", "low"].map((s) => <Bar key={s} dataKey={s} stackId="a" fill={SEV_COLOR[s]} maxBarSize={34} isAnimationActive={false} />)}
                </BarChart>
              </ResponsiveContainer>
            </div>)}
        </div>
        <div className="cs-card"><h2>Protection coverage</h2>
          <div className="epp-ring"><Ring pct={pct} />
            <ul>{["protect", "audit", "out_of_date", "not_reported", "off"].filter((k) => cov[k]).map((k) => <li key={k}><b>{cov[k]}</b> {STATE_LABEL[k]}</li>)}
              {total === 0 && <li className="cs-sub">No machine yet.</li>}
              <li><button type="button" className="cs-btn ra-btn-sm" onClick={() => onGo("machines")}>See the machines</button></li></ul></div>
        </div>
      </div>
      <div className="epp-cols">
        <div className="cs-card"><div className="epp-row"><h2>Needs attention now</h2><button type="button" className="cs-btn ra-btn-sm epp-push" onClick={() => onGo("detections")}>All detections</button></div>
          {open.length === 0 ? <div className="cs-empty">No open detection.</div> : (
            <div className="cs-table-wrap"><table className="cs-table" style={{ minWidth: 560 }}>
              <thead><tr><th>Detection</th><th>Machine</th><th>What the agent did</th><th>Status</th></tr></thead>
              <tbody>{open.map((x) => (
                <tr key={x.id} className="click" onClick={() => onOpen(x.id)}>
                  <td><Sev s={x.severity} /> <b>{x.rule_name}</b><div className="epp-mono cs-sub">{x.file_path}</div><div className="cs-sub">#{x.id} · {when(x.timestamp)}</div></td>
                  <td><b>{x.agent_name}</b><div><Engine e={x.engine} /></div></td><td><Did a={x.action} /></td><td><Status s={x.status} /></td></tr>))}</tbody>
            </table></div>)}
        </div>
        <div className="cs-card"><h2>Found by engine</h2>
          {d.by_engine.length === 0 ? <div className="cs-empty">Nothing found.</div>
            : d.by_engine.map((e) => <div className="epp-hbar" key={e.engine}><span>{ENGINE_LABEL[e.engine] || e.engine}</span><span className="t"><i style={{ width: `${(e.count / maxEngine) * 100}%` }} /></span><b>{e.count}</b></div>)}
          {d.by_machine.length > 0 && <><h2 style={{ marginTop: 8 }}>Machines with open detections</h2>
            {d.by_machine.map((m) => <div className="epp-row" key={m.agent_name}><span>{m.agent_name}</span><b className="epp-push">{m.open}</b></div>)}</>}
        </div>
      </div>
    </div>);
}
