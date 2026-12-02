import React, { useCallback, useEffect, useState } from "react";
import { LuPlus, LuTrash2 } from "react-icons/lu";

import api from "../api/api";
import { fmtMs, fmtNum, fmtPct } from "./apmFormat";

const STATE = { page: ["page", "cs-badge-danger"], ticket: ["ticket", "cs-badge-warning"], ok: ["ok", "cs-badge-success"],
  no_data: ["no data", ""], disabled: ["disabled", ""] };
const tone = (v, lo, hi) => (v == null ? "" : v < lo ? "apm-bad" : v < hi ? "apm-warn" : "apm-good");
const errText = (e) => {
  const d = e?.response?.data?.detail;
  if (e?.response?.status === 403) return "Only analysts and admins can change SLOs and transactions.";
  return Array.isArray(d) ? d.map((x) => x.msg).join("; ") : (d || e.message);
};

function sloLabel(s) {
  const scope = s.kind === "db_latency" ? `${s.service_name}${s.agent_name ? ` @ ${s.agent_name}` : ""}`
    : [s.site || "all sites", s.path_pattern].filter(Boolean).join(" · ");
  const sli = s.kind === "availability" ? "availability (non-5xx)" : s.kind === "latency"
    ? `requests < ${fmtMs(s.threshold_ms)}` : `statement mean < ${fmtMs(s.threshold_ms)}`;
  return { scope, sli };
}

function SloForm({ sites, onSaved }) {
  const [f, setF] = useState({ name: "", kind: "availability", site: "", path_pattern: "", service_name: "", agent_name: "",
    threshold_ms: 800, target_pct: 99.9, window_days: 30 });
  const [err, setErr] = useState(null);
  const set = (k) => (e) => setF({ ...f, [k]: e.target.value });
  const save = async (e) => {
    e.preventDefault();
    const body = { name: f.name, kind: f.kind, target_pct: Number(f.target_pct), window_days: Number(f.window_days) };
    if (f.kind !== "db_latency") { if (f.site) body.site = f.site; if (f.path_pattern) body.path_pattern = f.path_pattern; }
    if (f.kind !== "availability") body.threshold_ms = Number(f.threshold_ms);
    if (f.kind === "db_latency") { body.service_name = f.service_name; if (f.agent_name) body.agent_name = f.agent_name; }
    try {
      await api.post("/apm/slos", body, { skipGlobalLoader: true });
      setErr(null); setF({ ...f, name: "" }); onSaved();
    } catch (ex) { setErr(errText(ex)); }
  };
  return (
    <form className="apm-form" onSubmit={save} aria-label="New SLO">
      <div className="cs-field"><label htmlFor="slo-name">Name</label><input id="slo-name" required minLength={2} value={f.name} onChange={set("name")} /></div>
      <div className="cs-field"><label htmlFor="slo-kind">SLI</label>
        <select id="slo-kind" value={f.kind} onChange={set("kind")}>
          <option value="availability">Availability (non-5xx)</option>
          <option value="latency">Latency (request time)</option>
          <option value="db_latency">Database statement latency</option>
        </select></div>
      {f.kind !== "db_latency" ? (<>
        <div className="cs-field"><label htmlFor="slo-site">Site</label>
          <select id="slo-site" value={f.site} onChange={set("site")}><option value="">all sites</option>
            {sites.map((s) => <option key={s} value={s}>{s}</option>)}</select></div>
        <div className="cs-field"><label htmlFor="slo-path">Path pattern</label>
          <input id="slo-path" placeholder="/api/ledger/*" value={f.path_pattern} onChange={set("path_pattern")} /></div>
      </>) : (<>
        <div className="cs-field"><label htmlFor="slo-svc">DB service</label><input id="slo-svc" required value={f.service_name} onChange={set("service_name")} /></div>
        <div className="cs-field"><label htmlFor="slo-agent">Agent (optional)</label><input id="slo-agent" value={f.agent_name} onChange={set("agent_name")} /></div>
      </>)}
      {f.kind !== "availability" && <div className="cs-field"><label htmlFor="slo-thr">Threshold (ms)</label>
        <input id="slo-thr" type="number" min="1" value={f.threshold_ms} onChange={set("threshold_ms")} /></div>}
      <div className="cs-field"><label htmlFor="slo-target">Target %</label>
        <input id="slo-target" type="number" step="0.01" min="50" max="99.999" value={f.target_pct} onChange={set("target_pct")} /></div>
      <div className="cs-field"><label htmlFor="slo-win">Window (days)</label>
        <input id="slo-win" type="number" min="1" max="90" value={f.window_days} onChange={set("window_days")} /></div>
      <button type="submit" className="cs-btn cs-btn-primary"><LuPlus aria-hidden="true" /> Add SLO</button>
      {err && <div className="cs-msg cs-msg-err" style={{ flexBasis: "100%" }}>{String(err)}</div>}
    </form>
  );
}

/** SLO → the requests behind it: its site, its path prefix, and for availability the failures. */
export function sloRequests(s) {
  const prefix = (s.path_pattern || "").split("*")[0].replace(/\/$/, "");
  return { site: s.site || "", q: prefix && prefix !== "/" ? prefix : "", status: s.kind === "availability" ? "5xx" : "" };
}

function Slos({ sites, tick, onRequests }) {
  const [rows, setRows] = useState(null);
  const [err, setErr] = useState(null);
  const load = useCallback(() => api.get("/apm/slos", { skipGlobalLoader: true })
    .then((r) => setRows(r.data?.data || [])).catch((e) => setErr(errText(e))), []);
  useEffect(() => { load(); }, [load, tick]);
  const del = async (id) => {
    try { await api.delete(`/apm/slos/${id}`, { skipGlobalLoader: true }); load(); } catch (e) { setErr(errText(e)); }
  };
  return (
    <div className="cs-card">
      <h2>Service level objectives <small>error budget over the SLO window · burn rate over 1 h and 6 h</small></h2>
      {err && <div className="cs-msg cs-msg-err">{String(err)}</div>}
      <div className="cs-table-wrap"><table className="cs-table">
        <thead><tr><th>Service · SLI</th><th className="apm-num">Target</th><th className="apm-num">Current</th><th>Error budget left</th>
          <th className="apm-num">Burn 1 h</th><th className="apm-num">Burn 6 h</th><th>State</th><th aria-label="actions" /></tr></thead>
        <tbody>
          {(rows || []).map((s) => {
            const { scope, sli } = sloLabel(s);
            const left = s.budget_left_pct;
            const st = STATE[s.state] || STATE.no_data;
            return (
              <tr key={s.id}>
                <td><b>{s.name}</b><div className="cs-sub">{scope} · {sli} · {s.window_days} d</div>
                  {s.kind !== "db_latency" && onRequests && <button type="button" className="apm-link cs-sub"
                    onClick={() => onRequests(sloRequests(s))}>{s.kind === "availability" ? "Failed requests" : "Requests"} →</button>}</td>
                <td className="apm-num">{fmtPct(s.target_pct, 2)}</td>
                <td className={`apm-num ${s.current_pct != null && s.current_pct < s.target_pct ? "apm-bad" : ""}`}>{fmtPct(s.current_pct, 2)}</td>
                <td>{left == null ? <span className="cs-sub">—</span> : (<>
                  <div className="apm-budget" title={`${left} % left`}><i style={{ width: `${Math.max(0, Math.min(100, left))}%`,
                    background: left < 25 ? "var(--danger)" : left < 50 ? "var(--warning)" : "var(--success)" }} /></div>
                  <span className="cs-sub">{left <= 0 ? "exhausted" : `${left.toFixed(0)} % left`} · {fmtNum(s.bad_events, 1)} bad of {fmtNum(s.events)}</span></>)}</td>
                <td className="apm-num">{s.burn_1h == null ? "—" : `${s.burn_1h}×`}</td>
                <td className="apm-num">{s.burn_6h == null ? "—" : `${s.burn_6h}×`}</td>
                <td><span className={`cs-badge ${st[1]}`}>{st[0]}</span></td>
                <td><button type="button" className="apm-close" aria-label={`Delete SLO ${s.name}`} onClick={() => del(s.id)}><LuTrash2 aria-hidden="true" /></button></td>
              </tr>
            );
          })}
          {rows && rows.length === 0 && <tr><td colSpan={8}><div className="cs-empty">No SLOs yet. Define one below; attainment and burn rates are computed from the stored request rollups.</div></td></tr>}
        </tbody>
      </table></div>
      <p className="cs-sub">State: page when the 1 h burn rate is ≥ 14.4× or the 6 h burn ≥ 6×; ticket when the 6 h burn is ≥ 1× or under 25 % of the budget is left.</p>
      <SloForm sites={sites} onSaved={load} />
    </div>
  );
}

function Transactions({ hours, sites, tick }) {
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const [f, setF] = useState({ name: "", pattern: "", method: "", site: "" });
  const load = useCallback(() => api.get("/apm/transactions", { params: { hours }, skipGlobalLoader: true })
    .then((r) => setD(r.data?.data)).catch((e) => setErr(errText(e))), [hours]);
  useEffect(() => { load(); }, [load, tick]);
  const create = async (body) => {
    try {
      await api.post("/apm/transactions", Object.fromEntries(Object.entries(body).filter(([, v]) => v)), { skipGlobalLoader: true });
      setErr(null); setF({ name: "", pattern: "", method: "", site: "" }); load();
    } catch (e) { setErr(errText(e)); }
  };
  const del = async (id) => { try { await api.delete(`/apm/transactions/${id}`, { skipGlobalLoader: true }); load(); } catch (e) { setErr(errText(e)); } };
  const Row = ({ t, saved }) => (
    <tr>
      <td><b>{t.name}</b><div className="cs-sub">{[t.method, t.pattern, t.site].filter(Boolean).join(" · ")}</div></td>
      <td className={`apm-num ${tone(t.apdex, 0.5, 0.85)}`}>{t.apdex == null ? "—" : t.apdex.toFixed(2)}</td>
      <td className="apm-num">{fmtMs(t.p95_ms)}</td>
      <td className="apm-num">{fmtNum(t.per_min, 1)}</td>
      <td className={`apm-num ${t.fail_pct > 1 ? "apm-bad" : ""}`}>{fmtPct(t.fail_pct, 2)}</td>
      <td className="cs-sub">{t.worst_site ? `${t.worst_site.site} (${t.worst_site.apdex.toFixed(2)})` : "—"}</td>
      <td>{saved ? <button type="button" className="apm-close" aria-label={`Delete transaction ${t.name}`} onClick={() => del(t.id)}><LuTrash2 aria-hidden="true" /></button>
        : <button type="button" className="apm-mini-btn" onClick={() => create({ name: t.name.slice(0, 160), pattern: t.pattern, method: t.method, site: t.site })}>Save</button>}</td>
    </tr>
  );
  return (
    <div className="cs-card">
      <h2>Business transactions <small>Apdex T = 500 ms · named path patterns · last {hours} h</small></h2>
      {err && <div className="cs-msg cs-msg-err">{String(err)}</div>}
      <div className="cs-table-wrap"><table className="cs-table">
        <thead><tr><th>Transaction</th><th className="apm-num">Apdex</th><th className="apm-num">p95</th><th className="apm-num">/min</th>
          <th className="apm-num">Fail %</th><th>Worst site</th><th aria-label="actions" /></tr></thead>
        <tbody>
          {(d?.transactions || []).map((t) => <Row key={t.id} t={t} saved />)}
          {d && d.transactions.length === 0 && <tr><td colSpan={7}><div className="cs-empty">No named transactions yet — save a discovered route below or add a pattern.</div></td></tr>}
        </tbody>
        {d?.discovered?.length > 0 && (
          <tbody>
            <tr><td colSpan={7} className="cs-sub"><b>Discovered</b> — routes that cost the most time and no transaction covers yet</td></tr>
            {d.discovered.map((t) => <Row key={`${t.site}${t.method}${t.pattern}`} t={t} />)}
          </tbody>
        )}
      </table></div>
      <form className="apm-form" aria-label="New business transaction" onSubmit={(e) => { e.preventDefault(); create(f); }}>
        <div className="cs-field"><label htmlFor="tx-name">Name</label><input id="tx-name" required minLength={2} value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></div>
        <div className="cs-field"><label htmlFor="tx-pat">Path pattern</label><input id="tx-pat" required placeholder="/api/ledger/*" value={f.pattern} onChange={(e) => setF({ ...f, pattern: e.target.value })} /></div>
        <div className="cs-field"><label htmlFor="tx-m">Method</label><select id="tx-m" value={f.method} onChange={(e) => setF({ ...f, method: e.target.value })}>
          <option value="">any</option>{["GET", "POST", "PUT", "PATCH", "DELETE"].map((m) => <option key={m}>{m}</option>)}</select></div>
        <div className="cs-field"><label htmlFor="tx-site">Site</label><select id="tx-site" value={f.site} onChange={(e) => setF({ ...f, site: e.target.value })}>
          <option value="">all sites</option>{sites.map((s) => <option key={s} value={s}>{s}</option>)}</select></div>
        <button type="submit" className="cs-btn cs-btn-primary"><LuPlus aria-hidden="true" /> Add transaction</button>
      </form>
    </div>
  );
}

function Capacity({ tick }) {
  const [d, setD] = useState(null);
  useEffect(() => {
    api.get("/apm/capacity", { skipGlobalLoader: true }).then((r) => setD(r.data?.data)).catch(() => setD({ rows: [] }));
  }, [tick]);
  const fmtV = (v, unit) => (unit === "ms" ? fmtMs(v) : unit === "%" ? fmtPct(v, 1) : unit === "bytes"
    ? `${fmtNum(v / 1048576, 1)} MB` : fmtNum(v, 2));
  return (
    <div className="cs-card">
      <h2>Capacity forecast <small>linear fit on the daily series · act when under 30 days</small></h2>
      <div className="cs-table-wrap"><table className="cs-table">
        <thead><tr><th>Resource</th><th className="apm-num">Now</th><th className="apm-num">Growth / day</th>
          <th className="apm-num">Threshold</th><th className="apm-num">Days left</th><th /></tr></thead>
        <tbody>
          {(d?.rows || []).map((r) => (
            <tr key={r.resource}>
              <td>{r.resource}<div className="cs-sub">{r.agent_name}</div></td>
              <td className="apm-num">{fmtV(r.now, r.unit)}</td>
              <td className="apm-num">{r.per_day > 0 ? "+" : ""}{fmtV(r.per_day, r.unit)}</td>
              <td className="apm-num">{r.threshold == null ? "—" : fmtV(r.threshold, r.unit)}</td>
              <td className={`apm-num ${r.state === "crit" ? "apm-bad" : r.state === "warn" ? "apm-warn" : ""}`}>{r.days_left == null ? "—" : `${r.days_left} d`}</td>
              <td><span className={`cs-badge ${r.state === "crit" ? "cs-badge-danger" : r.state === "warn" ? "cs-badge-warning" : "cs-badge-success"}`}>
                {r.state === "crit" ? "act now" : r.state === "warn" ? "plan" : "ok"}</span></td>
            </tr>
          ))}
          {d && d.rows.length === 0 && <tr><td colSpan={6}><div className="cs-empty">Needs at least five days of samples for a component before a trend can be fitted.</div></td></tr>}
        </tbody>
      </table></div>
    </div>
  );
}

function Anomalies({ tick }) {
  const [d, setD] = useState(null);
  useEffect(() => {
    api.get("/apm/anomalies", { skipGlobalLoader: true }).then((r) => setD(r.data?.data)).catch(() => setD({ rows: [] }));
  }, [tick]);
  const v = (x, u) => (u === "ms" ? fmtMs(x) : u === "%" ? fmtPct(x, 2) : `${fmtNum(x, 1)} ${u}`);
  return (
    <div className="cs-card">
      <h2>Anomaly detection <small>seasonal baseline (7 days, same hour of day) · |z| ≥ {d?.z_threshold ?? 3}</small></h2>
      <div className="cs-table-wrap"><table className="cs-table">
        <thead><tr><th>Metric</th><th className="apm-num">Expected</th><th className="apm-num">Observed</th><th className="apm-num">z</th><th>State</th></tr></thead>
        <tbody>
          {(d?.rows || []).map((r) => (
            <tr key={`${r.kind}${r.agent_name}${r.scope}`}>
              <td>{r.metric}</td><td className="apm-num">{v(r.expected, r.unit)}</td><td className="apm-num">{v(r.observed, r.unit)}</td>
              <td className={`apm-num ${r.anomalous ? "apm-bad" : ""}`}>{r.z.toFixed(1)}</td>
              <td><span className={`cs-badge ${r.anomalous ? "cs-badge-danger" : "cs-badge-success"}`}>{r.anomalous ? "anomalous" : "normal"}</span></td>
            </tr>
          ))}
          {d && d.rows.length === 0 && <tr><td colSpan={5}><div className="cs-empty">{d.note || "No metrics with a baseline yet."}</div></td></tr>}
        </tbody>
      </table></div>
    </div>
  );
}

export default function ApmSlo({ hours, sites, tick, onRequests }) {
  return (
    <div className="apm-view">
      <div className="apm-grid2">
        <Slos sites={sites} tick={tick} onRequests={onRequests} />
        <Transactions hours={hours} sites={sites} tick={tick} />
      </div>
      <div className="apm-grid2">
        <Capacity tick={tick} />
        <Anomalies tick={tick} />
      </div>
    </div>
  );
}
