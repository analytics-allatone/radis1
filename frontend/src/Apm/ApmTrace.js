import React, { useState } from "react";

import { fmtMs } from "./apmFormat";
import PlanButton from "./ApmPlan";
import { KillStatementSessions } from "./ApmKill";
import SqlDetail from "./ApmSqlDetail";

const MATCH = {
  ecid: ["cs-badge-success", "this request's own session (same ECID)"],
  client: ["cs-badge-success", "the Forms session of this client"],
  time: ["cs-badge-warning", "matched by time only"],
  none: ["cs-badge-neutral", "nothing recorded"],
};
const AREA = { database: "Database", forms: "Oracle Forms", reports: "Oracle Reports", memory: "Memory", threads: "Threads", error: "Error",
  application: "Application", web: "Web server", waf: "WAF gateway", network: "Network", security: "Security", startup: "Start-up",
  storage: "Storage", deployment: "Deployment", nodemanager: "Node Manager", setup: "Setup", info: "Note", config: "Configuration" };
const clock = (iso) => (iso ? new Date(iso).toLocaleTimeString("en-IN", { hour: "2-digit", minute: "2-digit", second: "2-digit" }) : "");

/** v9.10.0 - what the numbers of this request point to, with the steps that usually solve it. */
export function Advice({ rows }) {
  if (!(rows || []).length) return null;
  return (
    <section className="cs-card apm-advice" aria-labelledby="apm-advice-h">
      <h2 id="apm-advice-h">What made it slow, and what to do <small>from the measured times of this request</small></h2>
      <ol className="apm-advice-list">{rows.map((a, i) => (
        <li key={`${a.title}-${i}`} className="apm-advice-item">
          <div className="apm-advice-h"><span className={`cs-badge ${a.area === "error" ? "cs-badge-danger" : a.area === "info" ? "cs-badge-neutral" : "cs-badge-warning"}`}>{AREA[a.area] || a.area}</span>
            <b>{a.title}</b></div>
          <p className="apm-advice-why">{a.why}</p>
          {(a.do || []).length > 0 && <ul className="apm-advice-do">{a.do.map((d) => <li key={d}>{d}</li>)}</ul>}
        </li>))}</ol>
    </section>
  );
}

/** v9.10.0 - the request on one time axis: every hop as a bar, the session's statements under the database. */
export function Waterfall({ trace, onSelect, sessions }) {
  const [open, setOpen] = useState(null);           // the statement whose detail is open
  if (!trace) return null;
  const sessOf = (id) => (sessions || []).find((x) => x.session_id === id) || {};
  const total = trace.total_ms || 0;
  const pct = (v) => (total ? Math.max(0, Math.min(100, (100 * v) / total)) : 0);
  const sql = trace.sql || [];
  return (
    <section className="cs-card apm-wf" aria-labelledby="apm-wf-h">
      <h2 id="apm-wf-h">Trace <small>{total ? `${fmtMs(total)} from the first to the last millisecond` : "this request has no measured time"}</small></h2>
      <div className="apm-wf-axis" aria-hidden="true"><span>0</span><span>{total ? fmtMs(total / 2) : ""}</span><span>{total ? fmtMs(total) : ""}</span></div>
      <ul className="apm-wf-rows">
        {(trace.spans || []).map((s) => (
          <li key={s.key} className="apm-wf-row">
            <button type="button" className="apm-wf-label apm-link" onClick={() => onSelect && onSelect(s.key)}>{s.label}</button>
            <span className="apm-wf-track">{s.ms != null && total > 0
              ? <i className={`apm-bg-${s.tier}`} style={{ left: `${pct(s.start_ms)}%`, width: `${Math.max(pct(s.ms), s.ms ? 0.6 : 0)}%` }} /> : null}</span>
            <span className="apm-num apm-mono">{s.ms != null ? fmtMs(s.ms) : <span className="cs-sub">{s.state === "absent" ? "not on the path" : "not timed"}</span>}</span>
          </li>))}
        {sql.map((m, i) => (
          <li key={`${m.session_id}-${m.digest}-${i}`} className="apm-wf-row apm-wf-sql">
            <span className="apm-wf-label"><button type="button" className="apm-wf-sqlbtn" title="Open this statement: plan, executions, sessions, kill"
              aria-label={`Open the statement ${m.statement}`} onClick={() => setOpen(m)}><code className="apm-stmt apm-ellipsis">{m.statement}</code></button>
              <small className="cs-sub">{clock(m.at)} · session {m.session_id}{m.module ? ` · ${m.module}` : ""}</small></span>
            <span className="apm-wf-track">{total > 0 && <i className="apm-bg-db apm-wf-mark"
              style={{ left: `${Math.min(pct(m.offset_ms), 99)}%`, width: `${Math.max(Math.min(pct(m.mean_ms || 0), 100 - Math.min(pct(m.offset_ms), 99)), 0.8)}%` }} />}</span>
            <span className="apm-num apm-mono">{m.mean_ms != null ? <>≈ {fmtMs(m.mean_ms)}</> : "—"}</span>
          </li>))}
      </ul>
      {sql.length > 0
        ? <p className="cs-sub"><span className={`cs-badge ${(MATCH[trace.sql_match] || MATCH.none)[0]}`}>SQL: {(MATCH[trace.sql_match] || MATCH.none)[1]}</span> {trace.note}</p>
        : <p className="cs-sub">No SQL of a database session is recorded for these seconds - open the Database hop for the reason.</p>}
      {sql.length > 0 && <p className="cs-sub">Click a statement for its execution plan, total executions, elapsed time per execution, the sessions that run it and Kill.</p>}
      <Modules rows={trace.modules} />
      {open && <SqlDetail agent={sessOf(open.session_id).agent_name} service={sessOf(open.session_id).service_name} engine={sessOf(open.session_id).engine}
        digest={open.digest} statement={open.statement} onClose={() => setOpen(null)} />}
    </section>
  );
}

/** v9.11.0 - which program and module (Oracle Forms: the form) the request's statements came from. */
export function Modules({ rows }) {
  if (!(rows || []).length) return null;
  const max = Math.max(1, ...rows.map((m) => m.mean_ms || 0));
  return (
    <div className="apm-mods">
      <h4 className="apm-section-title" id="apm-mods-h">Where the database time comes from <span className="cs-sub" style={{ textTransform: "none", letterSpacing: 0 }}>· by module and program</span></h4>
      <div className="cs-table-wrap"><table className="cs-table" aria-labelledby="apm-mods-h">
        <thead><tr><th>Module</th><th>Program</th><th className="apm-num">Sessions</th><th className="apm-num">Statements</th><th className="apm-num">Sum of mean times</th><th>Slowest statement</th></tr></thead>
        <tbody>{rows.map((m) => (
          <tr key={`${m.module}-${m.program}`}>
            <td><b>{m.module}</b><div className="apm-mods-bar" aria-hidden="true"><i style={{ width: `${Math.max(2, Math.round((100 * (m.mean_ms || 0)) / max))}%` }} /></div></td>
            <td>{m.program}<div className="cs-sub">{[m.user_name, m.client_addr].filter(Boolean).join(" · ")}</div></td>
            <td className="apm-num">{m.sessions}</td><td className="apm-num">{m.statements}{m.distinct !== m.statements ? <div className="cs-sub">{m.distinct} different</div> : null}</td>
            <td className="apm-num">≈ {fmtMs(m.mean_ms)}</td>
            <td>{m.slowest ? <><code className="apm-stmt apm-ellipsis" title={m.slowest.statement}>{m.slowest.statement}</code><div className="cs-sub">≈ {fmtMs(m.slowest.mean_ms)}</div></> : "—"}</td>
          </tr>))}</tbody>
      </table></div>
      <p className="cs-sub">The module is what the program tells the database about itself - for Oracle Forms the name of the form. RADIS sees the statements a
        form sends, not the trigger or PL/SQL line inside the form that sends them; that needs Forms tracing or SQL trace on the session.</p>
    </div>
  );
}

/** v9.10.0 - the statements of the database session(s) that served the request, one block per session. */
export function SessionSql({ ss, title = "SQL of the session that served this request", compact = false, onOpenDb }) {
  const [open, setOpen] = useState(null);
  if (!ss) return null;
  const [tone, label] = MATCH[ss.match] || MATCH.none;
  return (
    <div className="apm-ssql" data-testid="apm-session-sql">
      <h4 className="apm-section-title" id="apm-ssql-h">{title} <span className={`cs-badge ${tone}`}>{label}</span></h4>
      {ss.note && <p className={`cs-sub${ss.match === "time" || ss.match === "none" ? " apm-warn" : ""}`}>{ss.note}</p>}
      {(ss.sessions || []).map((s) => (
        <div className="apm-ssql-sess" key={s.session_id}>
          <div className="apm-ssql-h"><b>Session {s.session_id}</b>
            <span className="cs-sub">{[s.user_name, s.program, s.module && `module ${s.module}`, s.client_addr && `from ${s.client_addr}`,
              s.client_pid && `client process ${s.client_pid}`].filter(Boolean).join(" · ")}</span></div>
          <div className="cs-table-wrap"><table className="cs-table">
            <thead><tr><th>At</th><th>Statement</th><th className="apm-num">Mean time</th>{!compact && <th />}</tr></thead>
            <tbody>{(compact ? s.statements.slice(0, 5) : s.statements).map((x, i) => (
              <tr key={`${x.digest}-${i}`}>
                <td className="apm-mono cs-sub">{clock(x.at)}</td>
                <td><code className="apm-stmt">{x.statement}</code><div className="cs-sub">{x.digest}{x.module && x.module !== s.module ? ` · module ${x.module}` : ""}{x.action ? ` · ${x.action}` : ""}</div></td>
                <td className="apm-num">{x.mean_ms != null ? fmtMs(x.mean_ms) : "—"}</td>
                {!compact && <td><button type="button" className="cs-btn" onClick={() => setOpen({ s, x })}>Details</button>
                  <PlanButton agent={s.agent_name} engine={s.engine} service={s.service_name} digest={x.digest} statement={x.statement} label="Show execution plan" />
                  <KillStatementSessions agent={s.agent_name} engine={s.engine} service={s.service_name} digest={x.digest} statement={x.statement} /></td>}
              </tr>))}</tbody>
          </table></div>
          {compact && s.statements.length > 5 && <p className="cs-sub">{s.statements.length - 5} more statement(s) of this session on the Database page.</p>}
        </div>))}
      {(ss.sessions || []).length > 0 && <p className="cs-sub">“Mean time” is the statement's average over all its executions (the database does not keep
        one execution's time per session). The time is the second the session last ran it.</p>}
      {compact && onOpenDb && <p><button type="button" className="apm-link" onClick={onOpenDb}>Open the Database page of this request (plans, sessions) →</button></p>}
      {open && <SqlDetail agent={open.s.agent_name} service={open.s.service_name} engine={open.s.engine} digest={open.x.digest} statement={open.x.statement}
        onClose={() => setOpen(null)} />}
    </div>
  );
}
