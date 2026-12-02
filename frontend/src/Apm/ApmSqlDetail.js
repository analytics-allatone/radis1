import React, { useEffect, useState } from "react";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import { fmtMs, fmtNum } from "./apmFormat";
import PlanButton from "./ApmPlan";
import { KillStatementSessions } from "./ApmKill";

const errText = (e) => e?.response?.data?.detail || e?.response?.data?.message || e?.message || "The request failed.";
const at = (iso) => (iso ? new Date(iso).toLocaleString("en-IN", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit" }) : "");
const RANGES = [[1, "1 hour"], [24, "24 hours"], [168, "7 days"]];

/**
 * v9.11.0 - one statement in full, opened from a request's trace: executions, elapsed time and mean per
 * execution, which program / module / session ran it, who runs it now, the execution plan and Kill.
 */
export default function SqlDetail({ agent, service, engine, digest, statement, onClose }) {
  const [hours, setHours] = useState(24);
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  useEffect(() => {
    setErr(null);
    api.get("/apm/sql", { params: { agent, service, digest, hours }, skipGlobalLoader: true })
      .then((r) => setD(r.data?.data || null)).catch((e) => setErr(errText(e)));
  }, [agent, service, digest, hours]);
  const t = d?.totals || {};
  const eng = d?.engine || engine;
  const max = Math.max(1, ...((d?.series || []).map((p) => p.elapsed_ms || 0)));
  return (
    <Drawer onClose={onClose} title="Statement" subtitle={`${eng || "database"} ${service} · ${digest}`} width="xl">
      <div className="apm-root apm-sqld" data-testid="apm-sql-detail">
        <code className="apm-stmt apm-sqld-text">{d?.statement || statement}</code>
        {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
        <div className="apm-wlc-btns">
          <PlanButton agent={agent} engine={eng} service={service} digest={digest} statement={d?.statement || statement} label="Show execution plan" />
          <KillStatementSessions agent={agent} engine={eng} service={service} digest={digest} statement={d?.statement || statement} />
          <select aria-label="Period" value={hours} onChange={(e) => setHours(Number(e.target.value))}>{RANGES.map(([h, l]) => <option key={h} value={h}>Last {l}</option>)}</select>
        </div>
        {!d && !err && <div className="cs-sub" role="status">Loading...</div>}
        {d && !d.found && <div className="cs-empty">Nothing is stored for this statement in the last {hours} h. It is in the trace because a session ran it then; its counters arrive with the next collection.</div>}
        {d && d.found && (<>
          <div className="apm-hopstats">
            <div className="apm-stat"><span className="apm-stat-k">Executions</span><b className="apm-stat-v">{fmtNum(t.executions)}</b></div>
            <div className="apm-stat"><span className="apm-stat-k">Total elapsed</span><b className="apm-stat-v">{fmtMs(t.elapsed_ms)}</b></div>
            <div className="apm-stat"><span className="apm-stat-k">Per execution</span><b className="apm-stat-v">{t.mean_ms != null ? fmtMs(t.mean_ms) : "—"}</b></div>
            <div className="apm-stat"><span className="apm-stat-k">Worst interval mean</span><b className="apm-stat-v">{t.max_mean_ms != null ? fmtMs(t.max_mean_ms) : "—"}</b></div>
            {t.rows != null && <div className="apm-stat"><span className="apm-stat-k">Rows</span><b className="apm-stat-v">{fmtNum(t.rows)}</b></div>}
            {t.buffer_gets != null && <div className="apm-stat"><span className="apm-stat-k">Buffer gets</span><b className="apm-stat-v">{fmtNum(t.buffer_gets)}</b></div>}
            {t.disk_reads != null && <div className="apm-stat"><span className="apm-stat-k">Disk reads</span><b className="apm-stat-v">{fmtNum(t.disk_reads)}</b></div>}
          </div>
          {d.internal && <p className="cs-sub apm-warn">This is a statement of the database itself or of a monitoring session, not of an application.</p>}
          {(d.findings || []).map((f) => <div key={f} className="cs-sub apm-warn">⚠ {f}</div>)}
          {(d.series || []).length > 1 && (
            <figure className="apm-wl-bars-fig"><figcaption className="cs-sub">Elapsed time per collection interval</figcaption>
              <div className="apm-wl-bars" aria-hidden="true">{d.series.map((p) => (
                <span key={p.t} className="apm-wl-bar-btn" title={`${at(p.t)}: ${p.executions} executions, ${fmtMs(p.elapsed_ms)}`}>
                  <i style={{ height: `${Math.max(p.elapsed_ms ? 4 : 0, Math.round((100 * (p.elapsed_ms || 0)) / max))}%` }} /></span>))}</div>
            </figure>)}

          <h4 className="apm-section-title">Running it now <span className="cs-sub" style={{ textTransform: "none", letterSpacing: 0 }}>· last 90 seconds</span></h4>
          {(d.running || []).length ? (
            <div className="cs-table-wrap"><table className="cs-table">
              <thead><tr><th>Session</th><th>State</th><th className="apm-num">Running for</th><th>Blocked by</th></tr></thead>
              <tbody>{d.running.map((r) => (
                <tr key={r.session_id}><td className="apm-mono">{r.session_id}<div className="cs-sub">{[r.user_name, r.program, r.client_addr].filter(Boolean).join(" · ")}</div></td>
                  <td>{r.state}{r.wait_event && <div className="cs-sub">{r.wait_event}</div>}</td>
                  <td className="apm-num">{r.elapsed_ms != null ? fmtMs(r.elapsed_ms) : "—"}</td><td className="apm-mono">{r.blocked_by || "—"}</td></tr>))}</tbody>
            </table></div>) : <div className="cs-empty">No session is executing it right now. “Kill the sessions running this statement now” asks the database again when pressed.</div>}

          <h4 className="apm-section-title" id="apm-sqld-mod">Which program and module run it</h4>
          {(d.modules || []).length ? (
            <div className="cs-table-wrap"><table className="cs-table" aria-labelledby="apm-sqld-mod">
              <thead><tr><th>Module</th><th>Program</th><th className="apm-num">Sessions</th><th className="apm-num">Seen</th><th>Last</th></tr></thead>
              <tbody>{d.modules.map((m) => (
                <tr key={`${m.module}-${m.program}`}><td><b>{m.module}</b></td><td>{m.program}</td><td className="apm-num">{m.sessions}</td>
                  <td className="apm-num">{m.executions_seen}</td><td className="cs-sub">{at(m.last)}</td></tr>))}</tbody>
            </table></div>) : <div className="cs-empty">No session was seen running it in this period (per-session statements need agent 9.10.0 or newer and an Oracle database).</div>}

          {(d.sessions || []).length > 0 && (<>
            <h4 className="apm-section-title" id="apm-sqld-sess">Sessions that ran it</h4>
            <div className="cs-table-wrap"><table className="cs-table" aria-labelledby="apm-sqld-sess">
              <thead><tr><th>Session</th><th>User / program</th><th>Client</th><th className="apm-num">Seen</th><th>First – last</th></tr></thead>
              <tbody>{d.sessions.map((s) => (
                <tr key={s.session_id}><td className="apm-mono">{s.session_id}</td><td>{s.user_name}<div className="cs-sub">{[s.program, s.module].filter(Boolean).join(" · ")}</div></td>
                  <td>{s.client_addr}<div className="cs-sub">{s.client_pid ? `process ${s.client_pid}` : ""}</div></td><td className="apm-num">{s.executions_seen}</td>
                  <td className="cs-sub">{at(s.first)} – {at(s.last)}</td></tr>))}</tbody>
            </table></div></>)}
          <p className="cs-sub">{d.note}</p>
        </>)}
      </div>
    </Drawer>
  );
}
