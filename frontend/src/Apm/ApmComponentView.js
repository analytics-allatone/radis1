import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { LuExternalLink } from "react-icons/lu";

import api from "../api/api";
import PlanButton from "./ApmPlan";
import ApmRequests from "./ApmRequests";
import MinuteLine from "./MinuteLine";
import { FullLayer, Stat } from "./ApmBits";
import { ConfigureNow } from "./ApmConfigure";
import {
  engineLink, fmtMs, fmtNum, fmtPct, fmtRate, fmtTime, parseComponentId, rangeLabel, setupAnchor, setupHref,
} from "./apmFormat";

const pct = (v) => (v === null || v === undefined ? "—" : `${Math.round(v)} %`);
const perSec = (v) => (v === null || v === undefined ? "—" : v >= 10 ? `${Math.round(v)}/s` : `${Number(v).toFixed(v >= 1 ? 1 : 2)}/s`);
const gb = (mb) => (mb === null || mb === undefined ? "—" : `${(mb / 1024).toFixed(1)} GB`);

/**
 * v9.16.1 - the four charts of a component page on one time axis: requests per second, response time, and the CPU and
 * memory of the machine the component runs on. A click on a point of ANY of them selects that time: the page then asks
 * the server for that time, and every chart, the tiles, the routes and the request list show it.
 */
export function ComponentCharts({ d, tier, sel, onPick }) {
  const sr = useMemo(() => d.series || {}, [d.series]);
  const step = sr.step_seconds || 60;
  const points = useMemo(() => (sr.buckets || []).map((t, i) => ({
    t, rps: sr.rps?.[i] ?? null, avg: sr.avg?.[i] ?? null, p95: sr.p95?.[i] ?? null, cpu: sr.cpu?.[i] ?? null, mem: sr.mem?.[i] ?? null,
  })), [sr]);
  const mark = useMemo(() => {
    if (!sel) return null;
    const a = new Date(sel.from).getTime(), z = new Date(sel.to).getTime();
    const hit = points.map((p, i) => [new Date(p.t).getTime(), i]).filter(([t]) => t >= a && t < z).map(([, i]) => i);
    return hit.length ? [hit[0], hit[hit.length - 1]] : null;
  }, [sel, points]);
  const pick = (i) => { const p = points[i]; if (p) onPick({ from: new Date(p.t).toISOString(), to: new Date(new Date(p.t).getTime() + step * 1000).toISOString() }); };
  const h = d.host || {};
  const common = { points, step, onPick: pick, mark, syncId: "apm-comp", height: 190, pickLabel: "show the whole page for that time" };
  const what = tier === "db" ? "Statements per second" : "Requests per second";
  return (
    <div className="cs-card" data-testid="comp-charts">
      <h2>{what}, response time, CPU and memory <small>click a point on any chart: all four charts, the numbers{tier === "db" ? " and the statements" : ", the routes and the requests"} change to that time</small></h2>
      <div className="apm-comp-charts">
        <MinuteLine {...common} title={what} format={perSec} lines={[{ key: "rps", name: tier === "db" ? "statements / s" : "requests / s", color: `var(--apm-${tier})` }]} />
        <MinuteLine {...common} title={tier === "web" ? "Response time (web own time, p95 of the whole request)" : tier === "app" ? "Upstream response time (as the web server saw it)" : "Mean statement time"}
          format={(v) => fmtMs(v)} lines={[{ key: "avg", name: "average", color: `var(--apm-${tier})` }, ...(sr.p95 ? [{ key: "p95", name: "p95", color: "var(--muted)", dash: "4 4" }] : [])]} />
        <MinuteLine {...common} title={`CPU of the machine ${d.agent_name}${h.cpu_count ? ` (${h.cpu_count} CPUs)` : ""}`} format={pct} domain={[0, 100]}
          lines={[{ key: "cpu", name: "CPU %", color: "var(--warning, #b7791f)" }]} empty={h.note || "No CPU samples in this time."} />
        <MinuteLine {...common} title={`Memory of the machine ${d.agent_name}${h.memory_total_mb ? ` (${gb(h.memory_total_mb)})` : ""}`} format={pct} domain={[0, 100]}
          lines={[{ key: "mem", name: "memory %", color: "var(--info, #2b6cb0)" }]} empty={h.note || "No memory samples in this time."} />
      </div>
      <p className="cs-sub">CPU and memory are those of the <b>whole machine</b> {d.agent_name}, measured by its agent - every program on it is in them, not only this {tier === "db" ? "database" : "server"}.
        {h.note ? ` ${h.note}` : ""}</p>
    </div>);
}

/** The tiles for the machine's CPU and memory (average and highest of the time shown). */
function HostStats({ h }) {
  if (!h) return null;
  return (<>
    <Stat label="Machine CPU avg / max" value={h.cpu_avg === null || h.cpu_avg === undefined ? "no samples" : `${pct(h.cpu_avg)} / ${pct(h.cpu_max)}`} />
    <Stat label="Machine memory avg / max" value={h.mem_avg === null || h.mem_avg === undefined ? "no samples" : `${pct(h.mem_avg)} / ${pct(h.mem_max)}`} />
    {h.memory_total_mb ? <Stat label="Memory used now" value={`${gb(h.memory_used_mb)} of ${gb(h.memory_total_mb)}`} /> : null}
  </>);
}

export function StatementsTable({ rows, agent, engine, service, showPlan = true }) {
  if (!rows?.length) return <div className="cs-empty">No statements recorded in this window.</div>;
  return (
    <div className="cs-table-wrap">
      <table className="cs-table">
        <thead><tr><th>Statement</th><th className="apm-num">Calls</th><th className="apm-num">Mean</th>
          <th className="apm-num">p95</th><th className="apm-num">Total</th><th>Share</th></tr></thead>
        <tbody>
          {rows.map((r) => (
            <tr key={`${r.service_name}-${r.digest}`}>
              <td>
                <code className="apm-stmt">{r.statement || r.digest}</code>
                {(r.findings || []).map((f) => <div key={f} className="cs-sub apm-warn">⚠ {f}</div>)}
                <div className="cs-sub">{r.db_name ? `${r.db_name} · ` : ""}{engine === "oracle" ? "sql_id" : "id"} {r.digest}</div>
              </td>
              <td className="apm-num">{fmtNum(r.calls)}</td>
              <td className="apm-num">{fmtMs(r.mean_ms)}</td>
              <td className="apm-num">{fmtMs(r.p95_ms)}</td>
              <td className="apm-num">{fmtMs(r.total_ms)}</td>
              <td>
                <div className="apm-share" title={`${r.share_pct}% of this database's time`}><i style={{ width: `${r.share_pct}%` }} /></div>
                {showPlan && <PlanButton agent={agent || r.agent_name} engine={engine || r.engine} service={service || r.service_name}
                  digest={r.digest} statement={r.statement} dbName={r.db_name} ns={r.extra?.ns} />}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function LiveSessions({ rows }) {
  if (!rows?.length) return <div className="cs-empty">Nothing running right now.</div>;
  return (
    <div className="cs-table-wrap">
      <table className="cs-table">
        <thead><tr><th>Session</th><th>Client</th><th>Wait</th><th className="apm-num">Elapsed</th><th>Statement</th></tr></thead>
        <tbody>
          {rows.map((x) => (
            <tr key={x.id}>
              <td className="apm-mono">{x.session_id}<div className="cs-sub">{x.user_name}</div></td>
              <td className="apm-mono">{x.client_addr || "—"}<div className="cs-sub">{x.program}</div></td>
              <td>{x.wait_class || x.wait_event ? <span className={`cs-badge ${x.blocked_by ? "cs-badge-danger" : "cs-badge-warning"}`}>
                {[x.wait_class, x.wait_event].filter(Boolean).join(" · ")}</span> : <span className="cs-sub">on CPU</span>}
                {x.blocked_by && <div className="cs-sub apm-bad">blocked by {x.blocked_by}</div>}</td>
              <td className="apm-num">{fmtMs(x.elapsed_ms)}</td>
              <td><code className="apm-stmt">{x.statement}</code></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function SourceStatus({ sources }) {
  const bad = (sources || []).filter((s) => s.status !== "ok");
  if (!bad.length) return null;
  return (
    <div className="apm-hints">
      {bad.map((s) => (
        <div className="apm-hint" key={`${s.agent_name}-${s.name}`}>
          <b>{s.engine} · {s.name}: {s.status}</b>
          <span className="cs-sub">{s.hint || s.detail?.detail}</span>
          {(s.kind === "web" || s.kind === "db") && <Link className="apm-link" to={setupHref(setupAnchor(s.kind, s.agent_name, s.name))}>
            Setup guide for this {s.kind === "web" ? "log" : "database"} →</Link>}
        </div>
      ))}
    </div>
  );
}

/**
 * v9.5: "Configure now" right on the component (nginx / Apache / WebLogic / database) — the same
 * preview-diff-then-Apply drawer as APM → Setup, for the Setup components that belong to this tile
 * (matched by agent and log path / service name). Nothing is shown for components with manual steps only.
 */
export function ComponentConfigure({ agent, anchors }) {
  const [comps, setComps] = useState(null);
  const key = anchors.join("|");
  useEffect(() => {
    if (!agent || !key) { setComps([]); return undefined; }
    let alive = true;
    api.get("/apm/setup", { params: { agent }, skipGlobalLoader: true })
      .then((r) => { if (alive) setComps((r.data?.data?.components || []).filter((c) => key.split("|").includes(c.anchor) && c.configure?.supported)); })
      .catch(() => { if (alive) setComps([]); });
    return () => { alive = false; };
  }, [agent, key]);
  if (!comps?.length) return null;
  // v9.16.1: two log sources of one server gave the same line twice
  const seen = new Set();
  const uniq = comps.filter((c) => { const k = `${c.title}|${c.configure?.what}`; if (seen.has(k)) return false; seen.add(k); return true; });
  return (
    <div className="apm-configure-bar apm-comp-configure" aria-label="Configure this component">
      {uniq.map((c) => (
        <span key={c.id} className="apm-comp-configure-item">
          <ConfigureNow c={c} />
          <span className="cs-sub">{c.title}: {c.configure.what}.</span>
        </span>))}
    </div>
  );
}

/* What a click on a tile shows in the request list. */
const FILTERS = {
  all: { label: "all requests", status: "", order: "" },
  slow: { label: "the slowest requests first", status: "", order: "slowest" },
  e5: { label: "requests that ended with a 5xx error", status: "5xx", order: "" },
  e4: { label: "requests that ended with a 4xx status", status: "4xx", order: "" },
};
const routeQuery = (route) => String(route || "").split("{")[0].split("…")[0];

/**
 * Full view of one component tile (web server, app server or database).
 * v9.16.1: requests per second, CPU and memory next to the response time; a click on a chart point selects that time for
 * the whole page; the tiles and the routes filter the request list under them; a request opens its page (time by
 * component) and from there each component. `onOpenRequest(key)` opens a request above this page.
 */
export default function ApmComponentView({ id, hours, onClose, layer = 3, onOpenRequest }) {
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const [sel, setSel] = useState(null);          // {from, to} - the chart point that was clicked
  const [flt, setFlt] = useState({ kind: "all", q: "" });
  const reqRef = useRef(null);
  const load = useCallback(() => {
    api.get("/apm/component", { params: { id, hours, ...(sel ? { from: sel.from, to: sel.to } : {}) }, skipGlobalLoader: true })
      .then((r) => { setD(r.data?.data); setErr(null); })
      .catch((e) => setErr(e?.response?.data?.detail || e.message));
  }, [id, hours, sel]);
  useEffect(() => { load(); }, [load]);
  const p = parseComponentId(id);
  const tier = p.tier;
  const s = d?.stats || {};
  const showReq = (kind, q = "") => {
    setFlt({ kind, q });
    setTimeout(() => { if (reqRef.current && reqRef.current.scrollIntoView) reqRef.current.scrollIntoView({ behavior: "smooth", block: "start" }); }, 0);
  };
  const tile = (kind) => ({ onClick: () => showReq(kind), on: flt.kind === kind && !flt.q, hint: kind === "all" ? "show these requests" : kind === "slow" ? "show the slowest" : "show them" });
  const f = FILTERS[flt.kind] || FILTERS.all;
  const selBar = sel && (
    <div className="apm-range apm-comp-sel" role="status" data-testid="comp-sel">
      <span>Everything on this page is of <b>{rangeLabel(sel.from, sel.to)}</b> - the point you clicked. The charts show the minutes around it.</span>
      <button type="button" className="cs-btn" onClick={() => setSel(null)}>Back to the last {hours} h</button>
    </div>);
  const requests = d && tier !== "db" && (
    <div ref={reqRef} className="apm-comp-requests" data-testid="comp-requests">
      <div className="cs-card">
        <h2>Requests of this {tier === "web" ? "web server" : "app server"} <small>{sel ? rangeLabel(sel.from, sel.to) : `last ${Math.min(hours, 24)} h`} · {flt.q ? `route ${flt.q}` : f.label}</small></h2>
        <div className="apm-range">
          <span>Click a request for its page: the time taken by each component (gateway, web server, app server, database); click a component there for its details.
            {" "}Click a client IP to block that address.</span>
          {(flt.kind !== "all" || flt.q) && <button type="button" className="cs-btn" onClick={() => setFlt({ kind: "all", q: "" })}>Show all requests</button>}
        </div>
      </div>
      <ApmRequests key={`${flt.kind}|${flt.q}|${sel ? sel.from : ""}`} embedded hours={hours} agent={d.agent_name || p.agent}
        presetWeb={tier === "web" && d.server ? `${d.agent_name || p.agent}|${d.server}` : ""}
        webServers={tier === "web" && d.server ? [{ id: `${d.agent_name || p.agent}|${d.server}`, server: d.server, agent_name: d.agent_name || p.agent }] : []}
        from={sel ? sel.from : ""} to={sel ? sel.to : ""} presetStatus={f.status} presetOrder={f.order} presetQ={flt.q}
        onClearRange={() => setSel(null)} onOpen={(key) => { if (onOpenRequest) onOpenRequest(key); }} tick={0} />
    </div>);

  let body = null;
  if (d && tier === "web") {
    body = (<>
      <div className="apm-stats" data-testid="comp-tiles">
        <Stat label="Requests" value={fmtNum(s.requests)} {...tile("all")} /><Stat label="Throughput" value={fmtRate(s.rps)} />
        <Stat label="Avg total" value={fmtMs(s.avg_total_ms)} {...tile("slow")} /><Stat label="Web own time" value={fmtMs(s.avg_own_ms)} />
        <Stat label="p95" value={fmtMs(s.p95_ms)} /><Stat label="Apdex" value={s.apdex ?? "—"} />
        <Stat label="Upstream avg / p95" value={`${fmtMs(s.upstream_avg_ms)} / ${fmtMs(s.upstream_p95_ms)}`} />
        <Stat label="Upstream connect" value={fmtMs(s.connect_avg_ms)} />
        <Stat label="5xx" value={`${fmtPct(s.error_pct)}${s.errors_5xx ? ` · ${fmtNum(s.errors_5xx)}` : ""}`} {...tile("e5")} />
        <Stat label="4xx" value={`${fmtPct(s.client_error_pct)}${s.errors_4xx ? ` · ${fmtNum(s.errors_4xx)}` : ""}`} {...tile("e4")} />
        <HostStats h={d.host} />
      </div>
      <ComponentCharts d={d} tier="web" sel={sel} onPick={setSel} />
      <div className="cs-card">
        <h2>Routes by total time <small>click a route to see its requests</small></h2>
        <div className="cs-table-wrap"><table className="cs-table">
          <thead><tr><th>Route</th><th className="apm-num">Requests</th><th className="apm-num">Avg</th><th className="apm-num">Upstream</th>
            <th className="apm-num">p95</th><th className="apm-num">5xx</th></tr></thead>
          <tbody>{d.routes.map((r) => (
            <tr key={`${r.site}${r.method}${r.route}`} className={`apm-row${flt.q && flt.q === routeQuery(r.route) ? " sel" : ""}`} tabIndex={0}
              onClick={() => showReq("all", routeQuery(r.route))}
              onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); showReq("all", routeQuery(r.route)); } }}>
              <td><code className="apm-mono">{r.method} {r.route}</code><div className="cs-sub">{r.site}</div></td>
              <td className="apm-num">{fmtNum(r.count)}</td><td className="apm-num">{fmtMs(r.avg_ms)}</td>
              <td className="apm-num">{fmtMs(r.upstream_avg_ms)}</td><td className="apm-num">{fmtMs(r.p95_ms)}</td>
              <td className="apm-num">{fmtPct(r.error_pct)}</td></tr>))}
            {!d.routes.length && <tr><td colSpan={6}><div className="cs-empty">No requests in this time.</div></td></tr>}
          </tbody></table></div>
      </div>
      {requests}
      <p className="cs-sub">Web-tier time = $request_time − $upstream_response_time (nginx) or time-taken (IIS, where the application runs inside the web server) or %D (Apache, which does not log
        backend time), parsed from the access log by the agent.</p>
      <SourceStatus sources={d.sources} />
      <p className="cs-sub">Drill further: {d.engine_service
        ? <Link className="apm-link" to={engineLink(d.agent_name, d.server, d.engine_service)}>
          {d.server} health page (connections, rps, errors, trends) <LuExternalLink aria-hidden="true" /></Link>
        : <>no {d.server} health record for {d.agent_name} yet — start the {d.server} inspector for it on the Dashboard
          (its component list) to get connections, workers and error trends here.</>}
        {(d.sources || []).length > 0 && <>{" · "}<Link className="apm-link"
          to={setupHref(setupAnchor("web", d.agent_name, d.sources[0].name))}>log-format setup guide</Link></>}</p>
    </>);
  } else if (d && tier === "app") {
    const a = d.appservers?.[0];
    body = (<>
      <div className="apm-stats" data-testid="comp-tiles">
        <Stat label="Requests (upstream)" value={fmtNum(s.requests)} {...tile("all")} /><Stat label="Upstream avg" value={fmtMs(s.upstream_avg_ms)} {...tile("slow")} />
        <Stat label="Upstream p95" value={fmtMs(s.upstream_p95_ms)} />
        <Stat label="Errors (5xx)" value={`${fmtPct(s.error_pct)}${s.errors_5xx ? ` · ${fmtNum(s.errors_5xx)}` : ""}`} {...tile("e5")} />
        {a && <><Stat label="Heap used" value={fmtPct(a.heap_pct, 0)} /><Stat label="Threads" value={fmtNum(a.threads)} />
          <Stat label="GC time" value={fmtMs(a.gc_time_ms)} />
          <Stat label="Deployments" value={a.deployments_total ? `${a.deployments_ok} / ${a.deployments_total} ok` : "—"} /></>}
        <HostStats h={d.host} />
      </div>
      <ComponentCharts d={d} tier="app" sel={sel} onPick={setSel} />
      <div className="cs-card"><h2>Upstream addresses</h2>
        {d.upstreams.length ? <ul className="cs-sub">{d.upstreams.map((u) => <li key={u.addr}><code className="apm-mono">{u.addr}</code> · ≈{fmtNum(u.requests_est)} requests</li>)}</ul>
          : <div className="cs-empty">The access log has no $upstream_addr — add it to see which app servers answer.</div>}
      </div>
      {requests}
      <p className="cs-sub">App-server time = upstream_response_time − time of the database statements observed in the same
        window; heap, threads and GC come from the app-server inspector. The requests and the machine's CPU and memory are those of
        {" "}{d.agent_name}, the machine whose web server passed the requests on.</p>
      {a ? <p className="cs-sub">Drill further: <Link className="apm-link" to={engineLink(d.agent_name, a.server, a.service_name)}>
        {a.server} {a.service_name} engine page (heap, threads, GC, deployments) <LuExternalLink aria-hidden="true" /></Link></p>
        : <p className="cs-sub">No WildFly / JBoss / Tomcat inspector on {d.agent_name}: attach the app server on the Agents page for
          heap, threads and GC. To measure the app server's own time per request (needed behind Apache), see the{" "}
          <Link className="apm-link" to={setupHref("setup-ref-wildfly")}>WildFly</Link> /{" "}
          <Link className="apm-link" to={setupHref("setup-ref-tomcat")}>Tomcat</Link> setup guide.</p>}
    </>);
  } else if (d && tier === "db") {
    body = (<>
      <div className="apm-stats" data-testid="comp-tiles">
        <Stat label="Statements" value={fmtNum(s.calls)} /><Stat label="Throughput" value={fmtRate(s.qps, "q/s")} />
        <Stat label="Mean" value={fmtMs(s.avg_ms)} /><Stat label="p95 (interval mean)" value={fmtMs(s.p95_ms)} />
        <Stat label="DB time" value={fmtMs(s.total_ms)} /><Stat label="Running now" value={fmtNum(s.running_now)} />
        <Stat label="Blocked now" value={fmtNum(s.blocked_now)} />
        <HostStats h={d.host} />
      </div>
      <ComponentCharts d={d} tier="db" sel={sel} onPick={setSel} />
      <div className="cs-card"><h2>Top statements <small>{sel ? `of ${rangeLabel(sel.from, sel.to)} · ` : ""}by total time · plan fetched on request, never run automatically</small></h2>
        <StatementsTable rows={d.statements} agent={d.agent_name} engine={d.engine} service={d.service_name} /></div>
      <div className="cs-card"><h2>Running now <small>{d.live?.[0] ? `snapshot ${fmtTime(d.live[0].ts)}` : ""}</small></h2><LiveSessions rows={d.live} /></div>
      <SourceStatus sources={d.sources} />
      <p className="cs-sub">Drill further: {d.health_record === false
        ? <>no {d.engine} health record for {d.service_name} yet — start the {d.engine} inspector for it on the Dashboard (its
          component list) to get sessions, locks, storage and replication here.</>
        : <Link className="apm-link" to={engineLink(d.agent_name, d.engine, d.service_name)}>
          {d.engine} {d.service_name} engine page (sessions, locks, storage, replication) <LuExternalLink aria-hidden="true" /></Link>}</p>
    </>);
  }

  return (
    <FullLayer layer={layer} labelId="apm-comp-title" onClose={onClose}
      kicker={`${tier === "db" ? "Database" : tier === "app" ? "App server" : "Web server"} · ${p.agent} · ${sel ? rangeLabel(sel.from, sel.to) : `last ${hours} h`}`}
      title={d?.title || "Loading…"}>
      {err && <div className="cs-msg cs-msg-err">{String(err)}</div>}
      {!d && !err && <div className="cs-sub" role="status">Loading…</div>}
      {d && <ComponentConfigure agent={d.agent_name || p.agent}
        anchors={tier === "db" ? [setupAnchor("db", d.agent_name || p.agent, d.service_name || p.service || "")]
          : (d.sources || []).filter((x) => x.kind === "web" || x.kind === "db").map((x) => setupAnchor(x.kind, x.agent_name, x.name))} />}
      {selBar}
      {body}
    </FullLayer>
  );
}
