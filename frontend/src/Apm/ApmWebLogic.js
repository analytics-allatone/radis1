import ClientIp from "./ClientIp";   // v9.14
import MinuteLine from "./MinuteLine";   // v9.14
import React, { useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";

import api from "../api/api";
import { Sparkline, Stat } from "./ApmBits";
import { bucketRange, fmtMs, fmtNum, fmtPct, fmtWhen } from "./apmFormat";
import { WlsDomainSetup } from "./ApmWlsDomain";
import WlsReport from "./ApmWlsReport";
import WlsServers, { Diagnosis } from "./ApmWlsControl";
import { WlsAlerts } from "./ApmWlsOps";
import WlsCustomAlerts, { RequestLogDownload } from "./ApmWlsCustom";   // v9.14

const LOG_STATUS = { ok: ["cs-badge-success", "request time read"], partial: ["cs-badge-success", "request time read"],
  no_timing: ["cs-badge-warning", "no request time"], waiting: ["cs-badge-neutral", "no request yet"],
  unreadable: ["cs-badge-danger", "cannot be read"], missing: ["cs-badge-danger", "file missing"], unparsed: ["cs-badge-warning", "format not recognised"] };

function Badge({ tone, children }) { return <span className={`cs-badge ${tone}`}>{children}</span>; }
const healthTone = (s) => ({ ok: "cs-badge-success", healthy: "cs-badge-success", warning: "cs-badge-warning", critical: "cs-badge-danger", error: "cs-badge-danger" }[String(s || "").toLowerCase()] || "cs-badge-neutral");
const dash = (v) => (v === null || v === undefined || v === "" ? "-" : v);

function Section({ id, title, sub, children, actions }) {
  return (
    <section className="cs-card apm-wl-section" aria-labelledby={id}>
      <div className="apm-wl-head">
        <div><h2 id={id} className="apm-wl-title">{title}</h2>{sub && <p className="cs-sub">{sub}</p>}</div>
        {actions}
      </div>
      {children}
    </section>
  );
}

/** Per-server series -> one array per server for the small charts. */
function seriesBy(series) {
  const out = {};
  (series || []).forEach((p) => { (out[p.server] = out[p.server] || []).push(p); });
  return out;
}

/** All servers together per time bucket: [{t, requests, errors_5xx}] in time order. */
export function totalsByTime(series) {
  const m = new Map();
  (series || []).forEach((p) => {
    const x = m.get(p.t) || { t: p.t, requests: 0, errors_5xx: 0 };
    x.requests += p.requests || 0; x.errors_5xx += p.errors_5xx || 0;
    m.set(p.t, x);
  });
  return [...m.values()].sort((a, b) => (a.t < b.t ? -1 : 1));
}

/** Requests over time as bars; a bar is a button: it opens the requests of that time. */
function RequestBars({ points, step, onRange }) {
  // v9.14: a line with one point per minute; a click on a point shows the requests of that minute
  if (points.length < 1) return null;
  return (
    <MinuteLine title="Requests over time, all servers" points={points} step={step}
      lines={[{ key: "requests", name: "Requests", color: "var(--apm-app)" }, { key: "errors_5xx", name: "Failed (5xx)", color: "var(--danger)", dash: "4 3" }]}
      format={(v) => fmtNum(v)} onPick={onRange ? (i) => onRange(bucketRange(points.map((x) => x.t), i, step)) : undefined} />);
}

/**
 * v9.7.0 - the WebLogic dashboard: health of the server the sign-in reads (heap, threads, JDBC data sources,
 * deployments), the requests WebLogic itself logged per server with their time, the slow and failed ones,
 * and the errors of the WebLogic server logs. Everything is what the agent sent; an empty part says why.
 */
export default function ApmWebLogic({ hours, agent, tick, onAgent, isAdmin = false, onOpenRequest, onRange }) {
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const [open, setOpen] = useState(null);          // index of the error line shown in full
  const load = useCallback(() => {
    api.get("/apm/weblogic", { params: { hours, agent: agent || undefined }, skipGlobalLoader: true })
      .then((r) => { setD(r.data?.data || null); setErr(null); })
      .catch((e) => setErr(e?.response?.data?.detail || e?.message || "The WebLogic dashboard could not be loaded."));
  }, [hours, agent]);
  useEffect(() => { load(); }, [load, tick]);
  const by = useMemo(() => seriesBy(d?.requests?.series), [d]);
  const points = useMemo(() => totalsByTime(d?.requests?.series), [d]);

  if (err) return <div className="cs-msg cs-msg-err" role="alert">{err}</div>;
  if (!d) return <div className="cs-sub" role="status">Loading the WebLogic dashboard...</div>;
  if (!d.agents?.length) return <div className="cs-empty">{d.hint}</div>;
  const q = d.requests || {}, total = q.total || {}, logs = d.logs || {};
  const hs = d.health_series || [];
  const rowOpen = (k) => (onOpenRequest && k ? { className: "apm-row", tabIndex: 0, onClick: () => onOpenRequest(k),
    onKeyDown: (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onOpenRequest(k); } } } : {});
  return (
    <div className="apm-wl">
      <div className="apm-wl-bar">
        <div className="cs-field apm-wl-agent">
          <label htmlFor="apm-wl-agent">WebLogic on</label>
          <select id="apm-wl-agent" value={d.agent} onChange={(e) => onAgent && onAgent(e.target.value)}>
            {d.agents.map((a) => <option key={a} value={a}>{a}</option>)}</select>
        </div>
        <div className="apm-wl-actions">
          <WlsDomainSetup agent={d.agent} service={d.health?.[0]?.service_name} title={d.agent} className="cs-btn" />
          <Link className="cs-btn" to={`/app/db-health?agent=${encodeURIComponent(d.agent)}&engine=weblogic&view=health`}>Component page</Link>
        </div>
      </div>
      {d.hint && <div className="cs-msg" role="status">{d.hint}</div>}

      <Section id="apm-wl-s" title="Servers" sub="Every server of the domain with its state now. Start, stop and restart go through the Administration Server; a failure is followed down to the exact error.">
        <WlsServers agent={d.agent} service={d.health?.[0]?.service_name} isAdmin={isAdmin} />
      </Section>

      <Section id="apm-wl-alerts" title="Alerts and daily report" sub="When RADIS tells you by itself: a server down, stuck threads, a full heap, a data source problem, a failed deployment, errors in the server log.">
        <WlsAlerts agent={d.agent} isAdmin={isAdmin} />
        <WlsCustomAlerts agent={d.agent} isAdmin={isAdmin} />
      </Section>

      <Section id="apm-wl-report" title="Operations report" sub="For management and audits: status and health score, availability against the target, capacity, trend, recommendations and who started or stopped what. The same report the schedule mails.">
        <WlsReport agent={d.agent} />
      </Section>

      <Section id="apm-wl-h" title="Server health" sub="What the WebLogic sign-in reads from the server it is connected to.">
        {!(d.health || []).length && <div className="cs-empty">No reading in this window. Press Connect WebLogic on the component page, or check that the Admin Server is running.</div>}
        {(d.health || []).map((h) => (
          <div key={h.service_name} className="apm-wl-health">
            <div className="apm-wl-health-top">
              <b>{h.server_name || h.service_name}</b> <Badge tone={healthTone(h.status)}>{h.status || "unknown"}</Badge>
              <span className="cs-sub">{h.state || "state unknown"}{h.version ? ` - WebLogic ${h.version}` : ""} - read {fmtWhen(h.at)}</span>
            </div>
            {h.error && <div className="cs-msg cs-msg-err" role="alert">{h.error}</div>}
            <div className="apm-stats">
              <Stat label="JVM heap used" value={h.heap_pct === null || h.heap_pct === undefined ? "-" : fmtPct(h.heap_pct)} />
              <Stat label="Threads" value={dash(h.threads?.thread_count)} />
              <Stat label="Hogging threads" value={dash(h.threads?.hogging)} />
              <Stat label="Stuck threads" value={dash(h.threads?.stuck)} />
              <Stat label="Queue length" value={dash(h.threads?.queue_length)} />
              <Stat label="Deployments ok" value={h.deployments_total === null || h.deployments_total === undefined ? "-" : `${dash(h.deployments_ok)} of ${h.deployments_total}`} />
            </div>
            {(h.findings || []).length > 0 && (
              <ul className="apm-notes">{h.findings.map((f, i) => <li key={`${f.code}-${i}`}><b>{f.severity}</b> {f.code}: {f.message}</li>)}</ul>)}
          </div>
        ))}
        {hs.length > 1 && (<>
          <MinuteLine title={`JVM heap used, % (now ${dash(hs[hs.length - 1].heap_pct)})`} points={hs} step={d.step_seconds || 60}
            lines={[{ key: "heap_pct", name: "Heap used %", color: "var(--apm-app)" }]} format={(v) => `${Math.round(v)} %`} height={170}
            pickLabel="see the requests that ran while the heap was at that level" empty="No heap reading in this window."
            onPick={onRange ? (i) => onRange(bucketRange(hs.map((x) => x.t), i, d.step_seconds || 60)) : undefined} />
          <div className="apm-wl-sparks">
            <figure><figcaption className="cs-sub">Threads (now {dash(hs[hs.length - 1].threads)})</figcaption>
              <Sparkline values={hs.map((p) => p.threads ?? 0)} tier="web" label="Thread count over the window" /></figure>
            <figure><figcaption className="cs-sub">Waiting for a JDBC connection (now {dash(hs[hs.length - 1].ds_waiting)})</figcaption>
              <Sparkline values={hs.map((p) => p.ds_waiting ?? 0)} tier="db" label="Requests waiting for a JDBC connection over the window" /></figure>
          </div></>)}
      </Section>

      <Section id="apm-wl-r" title="Requests" sub="From WebLogic's own HTTP access logs, per server. A request is timed once the server writes the extended log format.">
        <div className="apm-stats">
          <Stat label="Requests" value={fmtNum(total.requests)} />
          <Stat label="With a time" value={fmtNum(total.timed)} />
          <Stat label="Average" value={fmtMs(total.avg_ms)} />
          <Stat label="95th percentile" value={fmtMs(total.p95_ms)} />
          <Stat label="Slowest" value={fmtMs(total.max_ms)} />
          <Stat label="Failed (5xx)" value={total.requests ? `${fmtNum(total.errors_5xx)} (${fmtPct(total.error_pct)})` : "-"} />
        </div>
        <RequestBars points={points} step={d.step_seconds} onRange={onRange ? (r) => onRange(r, d.agent) : null} />
        {(q.servers || []).length > 0 && (
          <div className="cs-table-wrap">
            <table className="cs-table apm-wl-table">
              <caption className="cs-sub">Per WebLogic server</caption>
              <thead><tr><th scope="col">Server</th><th scope="col" className="apm-num">Requests</th><th scope="col" className="apm-num">Average</th>
                <th scope="col" className="apm-num">95th pct</th><th scope="col" className="apm-num">Slowest</th><th scope="col" className="apm-num">5xx</th>
                <th scope="col">Requests over time</th></tr></thead>
              <tbody>{q.servers.map((s) => (
                <tr key={s.server}>
                  <th scope="row">{s.server}{s.timed === 0 && s.requests > 0 && <div className="cs-sub">no request time yet</div>}</th>
                  <td className="apm-num">{fmtNum(s.requests)}</td><td className="apm-num">{fmtMs(s.avg_ms)}</td>
                  <td className="apm-num">{fmtMs(s.p95_ms)}</td><td className="apm-num">{fmtMs(s.max_ms)}</td>
                  <td className="apm-num">{fmtNum(s.errors_5xx)}</td>
                  <td className="apm-wl-spark"><Sparkline values={(by[s.server] || []).map((p) => p.requests)} tier="app" label={`Requests of ${s.server} over the window`} /></td>
                </tr>))}</tbody>
            </table>
          </div>)}
        {(q.routes || []).length > 0 && (
          <div className="cs-table-wrap">
            <table className="cs-table apm-wl-table">
              <caption className="cs-sub">Where the time goes: the paths that took most time in total</caption>
              <thead><tr><th scope="col">Path</th><th scope="col">Server</th><th scope="col" className="apm-num">Requests</th>
                <th scope="col" className="apm-num">Average</th><th scope="col" className="apm-num">95th pct</th><th scope="col" className="apm-num">5xx</th></tr></thead>
              <tbody>{q.routes.map((r) => (
                <tr key={`${r.server}-${r.method}-${r.route}`}>
                  <th scope="row" className="apm-mono apm-wrap">{r.method} {r.route}</th><td>{r.server}</td>
                  <td className="apm-num">{fmtNum(r.requests)}</td><td className="apm-num">{fmtMs(r.avg_ms)}</td>
                  <td className="apm-num">{fmtMs(r.p95_ms)}</td><td className="apm-num">{fmtNum(r.errors_5xx)}</td>
                </tr>))}</tbody>
            </table>
          </div>)}
        <p className="cs-sub"><RequestLogDownload agent={d.agent} hours={hours} /> Every request the agent shipped in this period, with the visitor's address. The thread dump and the thread log records are downloaded under Servers, Threads.</p>
        <h3 className="apm-section-title" id="apm-wl-top10">Top 10 slowest requests</h3>
        {!(q.slowest || []).length ? <div className="cs-empty">No request with a time in this window.</div> : (
          <div className="cs-table-wrap">
            <table className="cs-table apm-wl-table" aria-labelledby="apm-wl-top10">
              <thead><tr><th scope="col" className="apm-num">#</th><th scope="col" className="apm-num">Time</th><th scope="col">Request</th><th scope="col">Server</th>
                <th scope="col" className="apm-num">Status</th><th scope="col">When</th><th scope="col">Client</th></tr></thead>
              <tbody>{q.slowest.map((s, i) => (
                <tr key={`${s.key}-${i}`} {...rowOpen(s.key)}>
                  <td className="apm-num">{i + 1}</td><td className="apm-num"><b>{fmtMs(s.ms)}</b></td>
                  <td className="apm-mono apm-wrap">{s.method} {s.path}</td><td>{s.server}</td>
                  <td className="apm-num">{s.status >= 500 ? <Badge tone="cs-badge-danger">{s.status}</Badge> : dash(s.status)}</td>
                  <td>{fmtWhen(s.at)}</td><td><ClientIp r={s} /></td>
                </tr>))}</tbody>
            </table>
            {onOpenRequest && <p className="cs-sub">Click a request for its flow: web server, WebLogic and the database queries that ran with it.</p>}
          </div>)}
        <h3 className="apm-section-title">Slow and failed requests</h3>
        {!(q.samples || []).length ? <div className="cs-empty">No slow (over 1 s) or failed (5xx) request in this window.</div> : (
          <div className="cs-table-wrap">
            <table className="cs-table apm-wl-table">
              <thead><tr><th scope="col">When</th><th scope="col">Server</th><th scope="col">Request</th><th scope="col" className="apm-num">Status</th>
                <th scope="col" className="apm-num">Time</th><th scope="col">Client</th></tr></thead>
              <tbody>{q.samples.map((s, i) => (
                <tr key={`${s.at}-${i}`} {...rowOpen(s.key)}>
                  <td>{fmtWhen(s.at)}</td><td>{s.server}</td><td className="apm-mono apm-wrap">{s.method} {s.path}</td>
                  <td className="apm-num">{s.status >= 500 ? <Badge tone="cs-badge-danger">{s.status}</Badge> : dash(s.status)}</td>
                  <td className="apm-num">{fmtMs(s.ms)}</td><td><ClientIp r={s} /></td>
                </tr>))}</tbody>
            </table>
            <Link className="apm-link" to={`/app/apm?tab=requests&agent=${encodeURIComponent(d.agent)}`}>All requests of this agent in Request flow</Link>
          </div>)}
      </Section>

      <Section id="apm-wl-d" title="JDBC data sources" sub="Connections from WebLogic to the database: in use, free, waiting and leaked. Statement statistics of the database itself are on the database's own page once the database is connected.">
        {!(d.health || []).some((h) => (h.datasources || []).length) ? <div className="cs-empty">The sign-in reported no JDBC data source on the server it reads.</div> : (
          <div className="cs-table-wrap">
            <table className="cs-table apm-wl-table">
              <thead><tr><th scope="col">Data source</th><th scope="col">State</th><th scope="col" className="apm-num">In use</th><th scope="col" className="apm-num">Free</th>
                <th scope="col" className="apm-num">Pool size</th><th scope="col" className="apm-num">Waiting now</th><th scope="col" className="apm-num">Most waiting</th>
                <th scope="col" className="apm-num">Leaked</th><th scope="col" className="apm-num">Failed reserve</th></tr></thead>
              <tbody>{d.health.flatMap((h) => (h.datasources || []).map((s) => (
                <tr key={`${h.service_name}-${s.name}`}>
                  <th scope="row">{s.name}</th><td>{s.state === "Running" ? <Badge tone="cs-badge-success">Running</Badge> : <Badge tone="cs-badge-warning">{dash(s.state)}</Badge>}</td>
                  <td className="apm-num">{dash(s.active)}</td><td className="apm-num">{dash(s.available)}</td><td className="apm-num">{dash(s.capacity)}</td>
                  <td className="apm-num">{s.waiting > 0 ? <Badge tone="cs-badge-warning">{s.waiting}</Badge> : dash(s.waiting)}</td>
                  <td className="apm-num">{dash(s.wait_high)}</td>
                  <td className="apm-num">{s.leaked > 0 ? <Badge tone="cs-badge-danger">{s.leaked}</Badge> : dash(s.leaked)}</td>
                  <td className="apm-num">{dash(s.failed_reserve)}</td>
                </tr>)))}</tbody>
            </table>
          </div>)}
      </Section>

      {(d.health || []).some((h) => (h.deployments || []).length) && (
        <Section id="apm-wl-a" title="Deployments" sub="Applications on the server the sign-in reads.">
          <div className="cs-table-wrap">
            <table className="cs-table apm-wl-table">
              <thead><tr><th scope="col">Application</th><th scope="col">Type</th><th scope="col">Health</th><th scope="col">State</th><th scope="col" className="apm-num">Open sessions</th></tr></thead>
              <tbody>{d.health.flatMap((h) => (h.deployments || []).map((a) => (
                <tr key={`${h.service_name}-${a.name}`}>
                  <th scope="row">{a.name}</th><td>{dash(a.type)}</td>
                  <td>{a.status === "OK" ? <Badge tone="cs-badge-success">OK</Badge> : <Badge tone="cs-badge-warning">{dash(a.status)}</Badge>}</td>
                  <td>{dash(a.state)}</td><td className="apm-num">{dash(a.sessions)}</td>
                </tr>)))}</tbody>
            </table>
          </div>
        </Section>)}

      <Section id="apm-wl-l" title="Logs and errors" sub="The access log of each server, and the Error, Critical and STUCK-thread lines of the WebLogic server logs.">
        {!(logs.access || []).length ? <div className="cs-empty">The agent has not reported a WebLogic access log.</div> : (
          <div className="cs-table-wrap">
            <table className="cs-table apm-wl-table">
              <caption className="cs-sub">Access logs</caption>
              <thead><tr><th scope="col">Server</th><th scope="col">State</th><th scope="col">Fields in the log</th><th scope="col" className="apm-num">Lines read</th><th scope="col">What to do</th></tr></thead>
              <tbody>{logs.access.map((s) => { const [tone, text] = LOG_STATUS[s.status] || ["cs-badge-neutral", s.status]; return (
                <tr key={s.name}>
                  <th scope="row">{s.site || "-"}<div className="cs-sub apm-wrap">{s.name}</div></th>
                  <td><Badge tone={tone}>{text}</Badge></td><td className="apm-wrap">{s.detail?.config?.elf_fields ? <span className="apm-mono">{s.detail.config.elf_fields}</span>
                    : s.detail?.format === "extended" ? "extended (field list not reported: agent older than 9.7.3)" : dash(s.detail?.format)}</td>
                  <td className="apm-num">{fmtNum(s.detail?.lines)}</td>
                  <td className="apm-wrap">{s.hint || "-"}</td>
                </tr>); })}</tbody>
            </table>
          </div>)}
        <h3 className="apm-section-title">Errors in the server logs{logs.error_total ? ` (${logs.error_total}${logs.error_total >= 200 ? " or more" : ""})` : ""}</h3>
        {!(logs.errors || []).length ? <div className="cs-empty">No Error, Critical or STUCK-thread line was shipped in this window. (Agent 9.7.0 or newer sends them.)</div> : (
          <>
            <div className="apm-wl-codes">{(logs.by_code || []).map((c) => (
              <span key={`${c.code}-${c.subsystem}`} className="apm-wl-code"><b>{c.count}</b> {c.code}{c.subsystem ? ` - ${c.subsystem}` : ""}</span>))}</div>
            <ul className="apm-wl-errors">{logs.errors.map((e, i) => (
              <li key={`${e.at}-${i}`}>
                <button type="button" className="apm-wl-error" aria-expanded={open === i} onClick={() => setOpen(open === i ? null : i)}>
                  <span className="apm-wl-when">{fmtWhen(e.at)}</span>
                  <Badge tone={/STUCK/.test(e.line) ? "cs-badge-warning" : "cs-badge-danger"}>{/STUCK/.test(e.line) && e.severity !== "error" ? "stuck" : "error"}</Badge>
                  <span className="apm-wl-src">{[e.server, e.subsystem, e.code].filter(Boolean).join(" - ") || "WebLogic"}</span>
                  <span className="apm-wl-msg">{(e.line.match(/<([^<>]*)>\s*$/) || [null, e.line])[1].slice(0, 160)}</span>
                </button>
                {open === i && (<>
                  <pre className="apm-wl-line" tabIndex={0}>{e.line}</pre>
                  <Diagnosis d={e.diagnosis} line={e.line} what={`WebLogic ${e.server || ""} on ${d.agent}, ${fmtWhen(e.at)}`} />
                </>)}
              </li>))}</ul>
          </>)}
      </Section>
    </div>
  );
}
