import React, { useState } from "react";

import api from "../api/api";

const errText = (e) => e?.response?.data?.detail || e?.response?.data?.message || e?.message || "The request failed.";
const TONE = { Healthy: "cs-badge-success", "Needs attention": "cs-badge-warning", Critical: "cs-badge-danger" };
const PERIODS = [[24, "Last 24 hours (daily)"], [168, "Last 7 days (weekly)"], [720, "Last 30 days (monthly)"]];
const ms = (v) => (v == null ? "-" : v >= 1000 ? `${(v / 1000).toFixed(2)} s` : `${Math.round(v)} ms`);
const pct = (v) => (v == null ? "-" : `${v} %`);
const at = (t) => (t ? new Date(t).toLocaleString("en-IN", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" }) : "-");
const day = (t) => (t ? new Date(t).toLocaleDateString("en-IN", { day: "2-digit", month: "short" }) : "-");

function Kpi({ label, value, sub, tone }) {
  return <div className="cs-card apm-kpi"><span className="apm-kpi-l">{label}</span><span className="apm-kpi-v">{value}</span>{sub && <span className={`apm-kpi-d ${tone || ""}`}>{sub}</span>}</div>;
}

/**
 * v9.12.0 - the WebLogic operations report on screen, for a period, with the PDF to download. Nothing is
 * computed in the browser: the figures are the server's (GET /apm/weblogic/report), the same the schedule mails.
 */
export default function WlsReport({ agent }) {
  const [hours, setHours] = useState(24);
  const [all, setAll] = useState(false);
  const [rep, setRep] = useState(null);
  const [busy, setBusy] = useState(null);
  const [err, setErr] = useState(null);
  const params = { hours, agent: all ? undefined : agent };
  const show = async () => {
    setBusy("show"); setErr(null);
    try { setRep((await api.get("/apm/weblogic/report", { params, skipGlobalLoader: true })).data?.data || null); }
    catch (e) { setErr(errText(e)); } finally { setBusy(null); }
  };
  const pdf = async () => {
    setBusy("pdf"); setErr(null);
    try {
      const r = await api.get("/apm/weblogic/report", { params: { ...params, format: "pdf" }, responseType: "blob", skipGlobalLoader: true });
      const url = URL.createObjectURL(r.data);
      const a = document.createElement("a");
      a.href = url; a.download = `guardlynx-weblogic-report-${new Date().toISOString().slice(0, 10)}.pdf`;
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (e) { setErr(errText(e)); } finally { setBusy(null); }
  };
  const s = rep?.summary;
  return (
    <div className="apm-rep" data-testid="apm-wls-report">
      <div className="apm-rep-bar">
        <div className="cs-field"><label htmlFor="apm-rep-period">Period</label>
          <select id="apm-rep-period" value={hours} onChange={(e) => { setHours(Number(e.target.value)); setRep(null); }} disabled={!!busy}>
            {PERIODS.map(([h, l]) => <option key={h} value={h}>{l}</option>)}</select></div>
        <label className="apm-check"><input type="checkbox" checked={all} disabled={!!busy} onChange={(e) => { setAll(e.target.checked); setRep(null); }} /> every WebLogic machine (unticked: {agent} only)</label>
        <div className="apm-wlc-btns">
          <button type="button" className="cs-btn cs-btn-primary" disabled={!!busy} onClick={show}>{busy === "show" ? "Building the report..." : rep ? "Build it again" : "Show the report"}</button>
          <button type="button" className="cs-btn" disabled={!!busy} onClick={pdf}>{busy === "pdf" ? "Building the PDF..." : "Download as PDF"}</button>
        </div>
      </div>
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      {rep && s && (<>
        <div className="apm-rep-head">
          <span className={`cs-badge ${TONE[s.status] || "cs-badge-neutral"}`}>{s.status}</span>
          {s.score != null && <span><b>Health score {s.score}</b> of 100</span>}
          <span className="cs-sub">{rep.period} - {at(rep.since)} to {at(rep.generated_at)}</span>
        </div>
        {rep.agents.length === 0 ? <div className="cs-empty">No WebLogic reading was received in this period.</div> : (<>
          <div className="apm-kpis">
            <Kpi label="Availability" value={pct(s.availability_pct)} sub={`target ${rep.target_pct} %`} tone={s.availability_pct != null && s.availability_pct < rep.target_pct ? "bad" : "good"} />
            <Kpi label="Requests" value={(s.requests || 0).toLocaleString("en-IN")} sub={`${pct(s.error_pct)} failed (5xx)`} tone={s.error_pct >= 2 ? "bad" : ""} />
            <Kpi label="Average response" value={ms(s.avg_ms)} sub={`95th percentile ${ms(s.p95_ms)}`} />
            <Kpi label="Most stuck threads" value={s.stuck_max} sub={s.stuck_max ? "in one reading" : "none in this period"} tone={s.stuck_max ? "bad" : "good"} />
            <Kpi label="Highest heap" value={s.heap_max ? `${Math.round(s.heap_max)} %` : "-"} sub={`${s.log_errors} server-log error line(s)`} tone={s.heap_max >= 90 ? "bad" : ""} />
            <Kpi label="Alerts raised" value={s.alerts} sub={`${s.recommendations} recommendation(s)`} />
          </div>
          {rep.agents.map((a) => (
            <div key={a.agent} className="apm-rep-agent" data-testid={`apm-rep-${a.agent}`}>
              <h4 className="apm-section-title">{a.agent} <span className={`cs-badge ${TONE[a.status] || "cs-badge-neutral"}`}>{a.status}</span> <span className="cs-sub" style={{ textTransform: "none", letterSpacing: 0 }}>score {a.score} of 100</span></h4>
              {(a.score_why || []).length > 0 && <ul className="apm-rep-why">{a.score_why.map((w) => <li key={w.text}><b>-{w.points}</b> {w.text}</li>)}</ul>}
              {(a.attention || []).length > 0 && (<><b>Needs attention</b><ul className="apm-rep-list">{a.attention.map((x) => <li key={x}>{x}</li>)}</ul></>)}
              <b>Recommendations</b>
              <div className="cs-table-wrap"><table className="cs-table apm-wl-table">
                <thead><tr><th scope="col">What to do</th><th scope="col">Why, from this period</th><th scope="col">How</th></tr></thead>
                <tbody>{(a.recommendations || []).map((r) => <tr key={r.title}><th scope="row">{r.title}</th><td>{r.why}</td><td>{r.do}</td></tr>)}</tbody>
              </table></div>
              <b>Availability <span className="cs-sub">- the share of health readings in which the Administration Server answered and reported RUNNING</span></b>
              <div className="cs-table-wrap"><table className="cs-table apm-wl-table">
                <thead><tr><th scope="col">WebLogic</th><th scope="col" className="apm-num">Available</th><th scope="col">Target {a.availability.target_pct} %</th><th scope="col" className="apm-num">Outages</th><th scope="col" className="apm-num">Restarts</th><th scope="col" className="apm-num">Readings</th></tr></thead>
                <tbody>{(a.availability.services || []).map((x) => (
                  <tr key={x.service_name}><th scope="row">{x.service_name}</th><td className="apm-num">{pct(x.pct)}</td>
                    <td><span className={`cs-badge ${x.pct >= a.availability.target_pct ? "cs-badge-success" : "cs-badge-danger"}`}>{x.pct >= a.availability.target_pct ? "met" : "not met"}</span></td>
                    <td className="apm-num">{x.outages}</td><td className="apm-num">{x.restarts}</td><td className="apm-num">{x.readings}</td></tr>))}</tbody>
              </table></div>
              <b>Capacity</b>
              <div className="apm-kpis">
                <Kpi label="Heap average" value={pct(a.capacity.heap_avg)} />
                <Kpi label="Heap highest" value={pct(a.capacity.heap_max)} tone={a.capacity.heap_max >= 90 ? "bad" : ""} sub={a.capacity.heap_max >= 90 ? "at or over 90 %" : null} />
                <Kpi label="Most threads" value={a.capacity.threads_max ?? "-"} />
                <Kpi label="Most waiting for a connection" value={a.capacity.ds_waiting_max ?? 0} />
              </div>
              {(a.trend || []).length > 0 && (<>
                <b>{a.trend_step === "day" ? "Requests per day" : "Busiest hours"}</b>
                <div className="cs-table-wrap"><table className="cs-table apm-wl-table">
                  <thead><tr><th scope="col">{a.trend_step === "day" ? "Day" : "Hour"}</th><th scope="col" className="apm-num">Requests</th><th scope="col" className="apm-num">Failed (5xx)</th><th scope="col" className="apm-num">Average</th><th scope="col" className="apm-num">Slowest</th></tr></thead>
                  <tbody>{(a.trend_step === "day" ? a.trend.slice(-31) : [...a.trend].sort((x, y) => y.requests - x.requests).slice(0, 6)).map((t) => (
                    <tr key={t.t}><td>{a.trend_step === "day" ? day(t.t) : at(t.t)}</td><td className="apm-num">{t.requests.toLocaleString("en-IN")}</td><td className="apm-num">{t.errors_5xx}</td><td className="apm-num">{ms(t.avg_ms)}</td><td className="apm-num">{ms(t.max_ms)}</td></tr>))}</tbody>
                </table></div></>)}
              <b>Operations log <span className="cs-sub">- start, stop, restart and thread dumps made from RADIS</span></b>
              {(a.operations || []).length === 0 ? <div className="cs-empty">No start, stop, restart or thread dump was made from RADIS in this period.</div> : (
                <div className="cs-table-wrap"><table className="cs-table apm-wl-table">
                  <thead><tr><th scope="col">When</th><th scope="col">Who</th><th scope="col">Action</th><th scope="col">Server</th><th scope="col">Outcome</th></tr></thead>
                  <tbody>{a.operations.map((o, i) => (
                    <tr key={`${o.at}-${i}`}><td>{at(o.at)}</td><td className="apm-wrap">{o.by || "-"}</td><td>{String(o.action || "").replace("_", " ")}</td><td>{o.server || "-"}</td>
                      <td><span className={`cs-badge ${o.outcome === "success" ? "cs-badge-success" : "cs-badge-danger"}`}>{o.outcome}</span>{o.error ? <div className="cs-sub apm-wrap">{o.error}</div> : null}</td></tr>))}</tbody>
                </table></div>)}
              <p className="cs-sub">The PDF adds: the servers now, requests per server, the 10 slowest requests, server-log errors by code with their meaning, and the alerts raised.</p>
            </div>))}
        </>)}
      </>)}
    </div>
  );
}
