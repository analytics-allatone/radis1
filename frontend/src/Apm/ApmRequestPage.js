import ClientIp from "./ClientIp";   // v9.14
import React, { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { LuExternalLink } from "react-icons/lu";

import api from "../api/api";
import PlanButton from "./ApmPlan";
import EvidencePanel from "./ApmEvidence";
import { LiveSessions } from "./ApmComponentView";
import { KillTraceButtons, KillStatementSessions } from "./ApmKill";
import { FullLayer, Stat, useVisibleInterval } from "./ApmBits";
import { Advice, SessionSql, Waterfall } from "./ApmTrace";
import {
  circleRadius, deriveHops, engineLink, fmtMs, fmtNum, fmtTime, fmtWhen, HOP_KEYS, HOP_LABEL, hopMsText, setupHref, totalText,
} from "./apmFormat";

const W = 1000;
const CY = 120;
const H = 268;
const BELOW = CY + 64 + 58;          // under the largest circle and its three label lines

export function hopName(r, k, hop) {
  if (!r) return "";
  const svc = r.db?.services?.map((s) => s.service_name).join(", ") || (r.db?.service_name ? `${r.db.engine} ${r.db.service_name}` : "");
  const up = r.web?.upstream_addr || r.app?.upstream_addr || "";
  const app = r.app?.appserver ? `${r.app.appserver.server || "app"} ${r.app.appserver.service_name || ""}`.trim() : up;
  const st = hop?.state;
  return {
    browser: r.ua || "client",
    net: [r.country, r.client_ip].filter(Boolean).join(" · "),
    waf: r.gateway ? `${r.gateway.gateway || "gateway"} · ${r.gateway.host || ""}` : "not via WAF",
    web: r.web?.server === "weblogic" ? "no web server in front" : r.web ? `${r.web.server} · ${r.web.agent_name}` : (r.gateway?.upstream_addr ? `origin ${r.gateway.upstream_addr}` : "—"),
    app: (r.web?.server === "weblogic" ? `WebLogic ${r.web.site || ""} · ${r.web.agent_name}` : app) || (r.live ? (r.client_ip || "") : st === "skipped" ? (r.web?.server === "iis" ? "runs inside IIS" : "no upstream recorded") : st === "untimed" ? "upstream not logged" : "—"),
    db: svc || (st === "skipped" ? "no DB call observed" : "no linked database"),
  }[k];
}

/** SVG flow: one circle per hop, circle AREA ∝ time in that hop. Reached-but-not-timed hops are
 *  drawn solid with "not timed"; hops not on the path are dashed. */
export function FlowGraph({ req, selected, onSelect }) {
  const d = deriveHops(req);
  const { hops } = d;
  const maxMs = Math.max(1, ...hops.map((h) => h.ms));
  const xs = hops.map((_, i) => 90 + (i * (W - 180)) / (hops.length - 1));
  const rad = (h) => circleRadius(h.ms, maxMs, h.state === "untimed" ? 24 : 16, 64);
  const done = d.stage === "done";
  const last = hops.length - 1;
  const rL = rad(hops[last]);
  const r0 = rad(hops[0]);
  // the response arc leaves the last circle sideways, runs UNDER all labels, and returns to the browser
  const arc = `M${xs[last] + rL + 2},${CY} C${Math.min(xs[last] + rL + 60, W - 4)},${CY} ${Math.min(xs[last] + 60, W - 4)},${BELOW} ${xs[last]},${BELOW}`
    + ` L${xs[0]},${BELOW} C${Math.max(xs[0] - 60, 4)},${BELOW} ${Math.max(xs[0] - r0 - 60, 4)},${CY} ${xs[0] - r0 - 4},${CY}`;
  return (
    <div className="apm-graphwrap">
      <svg className="apm-graph" viewBox={`0 0 ${W} ${H}`} role="group" aria-label="Request flow: circle area is time spent in each component">
        <defs>
          <marker id="apm-ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto-start-reverse">
            <path d="M0,0L10,5L0,10z" fill="var(--muted)" />
          </marker>
        </defs>
        {hops.slice(0, -1).map((h, i) => {
          const nx = hops[i + 1];
          const a = xs[i] + rad(h) + 4;
          const b = xs[i + 1] - rad(nx) - 6;
          const cls = ["pending", "skipped", "unknown"].includes(nx.state) ? "arrow dim" : nx.state === "active" ? "arrow flow" : "arrow";
          return b > a ? <path key={h.key} className={cls} d={`M${a},${CY}L${b},${CY}`} markerEnd="url(#apm-ah)" /> : null;
        })}
        {done && (
          <g className="apm-return">
            <path className="arrow" opacity=".45" markerEnd="url(#apm-ah)" d={arc} />
            <text x={W / 2} y={BELOW - 8} textAnchor="middle" className="sub" data-testid="apm-flow-total">
              response {req.status ?? ""} · {d.timed ? `${fmtMs(d.total)} total` : totalText(d)}</text>
          </g>
        )}
        {hops.map((h, i) => {
          const R = rad(h);
          const x = xs[i];
          const inside = R >= 30;
          const pct = d.timed && d.total ? Math.round((100 * h.ms) / d.total) : 0;
          const go = () => onSelect(h.key);
          const msText = h.key === "browser" && h.state === "done" && !h.ms ? "origin" : hopMsText(h);
          const filled = !["pending", "skipped", "unknown"].includes(h.state);
          return (
            <g key={h.key} className="node" data-state={h.state} data-sel={selected === h.key ? 1 : 0} tabIndex={0} role="button"
              aria-label={`${h.label}: ${msText}, ${h.state === "untimed" ? "reached, not timed" : h.state}. Open ${h.label} page`}
              onClick={go} onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); go(); } }}>
              {h.state === "active" && <circle className="ring" cx={x} cy={CY} r={R + 8} />}
              <circle className="c" cx={x} cy={CY} r={R} fill={`var(--apm-${h.tier})`}
                style={h.state === "untimed" ? { stroke: `var(--apm-${h.tier})` } : undefined} fillOpacity={filled ? 0.9 : 0.15} />
              <text x={x} y={inside ? CY + 5 : CY - R - 8} textAnchor="middle" className="ms"
                style={{ fontSize: inside ? 13 : 12, fill: inside && h.state !== "untimed" ? "var(--apm-ink-on-tier)" : "var(--text)" }}>{msText}</text>
              {inside && pct > 0 && <text x={x} y={CY + 20} textAnchor="middle" style={{ fontSize: 10, fill: "var(--apm-ink-on-tier)" }}>{pct} %</text>}
              <text x={x} y={CY + R + 18} textAnchor="middle" className="lbl">{h.label}</text>
              <text x={x} y={CY + R + 32} textAnchor="middle" className="sub">{String(hopName(req, h.key, h) || "").slice(0, 30)}</text>
              {h.state === "blocked" && <text x={x} y={CY + R + 46} textAnchor="middle" className="sub" style={{ fill: "var(--danger)", fontWeight: 700 }}>DENIED {req.status || 403}</text>}
              {h.state === "active" && <text x={x} y={CY + R + 46} textAnchor="middle" className="sub" style={{ fill: "var(--accent)", fontWeight: 700 }}>● here now</text>}
              {h.state === "untimed" && h.fix && <text x={x} y={CY + R + 46} textAnchor="middle" className="sub apm-fixmark">fix: see below ↓</text>}
            </g>
          );
        })}
      </svg>
    </div>
  );
}

/** "not measured — reason — How to enable →" for one hop */
export function HopFix({ h, compact = false }) {
  if (!h || !h.note || !["untimed", "skipped", "unknown", "pending"].includes(h.state)) return null;
  const title = h.state === "untimed" ? "Reached, not timed" : h.state === "skipped" ? "Not on this path" : "Not measured";
  return (
    <div className={`apm-hopfix${compact ? " compact" : ""}`} data-state={h.state}>
      {!compact && <b>{title}</b>}
      <span>{h.note}</span>
      {h.fix && <Link className="apm-link" to={setupHref(h.fix.anchor)}>{h.fix.label} →</Link>}
    </div>
  );
}

function TierList({ req, onSelect }) {
  const d = deriveHops(req);
  const { hops, stage } = d;
  return (
    <div className="apm-tiers">
      {hops.filter((h) => h.key !== "browser").map((h) => (
        <div key={h.key} className="apm-tierrow">
          <button type="button" className="apm-tier" onClick={() => onSelect(h.key)}>
            <span className={`sw apm-bg-${h.tier}`} />
            <span>{h.label}<small>{hopName(req, h.key, h)}{h.by && h.state === "done" ? ` — ${h.by}` : ""}</small></span>
            <span className="ms">{hopMsText(h)}</span>
            <span className="pct">{d.timed && d.total ? `${Math.round((100 * h.ms) / d.total)} %` : "—"}</span>
          </button>
          <HopFix h={h} compact />
        </div>
      ))}
      <div className="apm-tier total"><span /><span>Total {stage === "db" ? "(so far)" : ""}</span>
        <span className="ms" data-testid="apm-total">{totalText(d)}</span><span className="pct">{d.timed ? "100 %" : "—"}</span></div>
      {!d.timed && (
        <p className="cs-sub">The web server logged this request without its duration, so there is no total to show.
          {(hops.find((h) => h.key === "web")?.fix) && <> <Link className="apm-link" to={setupHref(hops.find((h) => h.key === "web").fix.anchor)}>
            Add the timing fields to its log format →</Link></>}</p>
      )}
    </div>
  );
}

function reqTitle(r) {
  return r ? `${r.method} ${r.path}` : "Loading…";
}
function reqSub(r) {
  if (!r) return "";
  return [r.client_ip && `${r.client_ip}${r.country ? ` (${r.country})` : ""}`, r.site,
    r.request_id && `request_id ${r.request_id}`, r.ts && fmtWhen(r.ts), r.status ? `status ${r.status}` : "in progress"]
    .filter(Boolean).join(" · ");
}

export function useRequest(reqKey) {
  const [r, setR] = useState(null);
  const [err, setErr] = useState(null);
  const load = useCallback(() => api.get("/apm/request", { params: { key: reqKey }, skipGlobalLoader: true })
    .then((x) => { setR(x.data?.data); setErr(null); })
    .catch((e) => setErr(e?.response?.data?.detail || e.message)), [reqKey]);
  useEffect(() => { load(); }, [load]);
  useVisibleInterval(load, 3000, !!r?.live);
  return { r, err };
}

/** Full-screen page for one request. */
export default function ApmRequestPage({ reqKey, hop, onHop, onClose, layer = 1 }) {
  const { r, err } = useRequest(reqKey);
  return (
    <FullLayer layer={layer} labelId="apm-req-title" onClose={onClose} title={reqTitle(r)} sub={reqSub(r)}
      crumbs={<><button type="button" className="apm-link" onClick={onClose}>← Request flow</button><span>›</span><span>request</span></>}
      actions={r?.live ? <span className="apm-live"><i />live</span> : null}>
      {err && <div className="cs-msg cs-msg-err">{String(err)}</div>}
      {r && (<>
        <div className="cs-card">
          <FlowGraph req={r} selected={hop} onSelect={onHop} />
          <p className="cs-sub">Circle area is proportional to time spent in that component. Click a circle to open that component's
            page. Solid outline with “not timed” = the request reached that component but its log did not record the time;
            dashed = not on this request's path or not reached; red ring = blocked by the WAF.</p>
        </div>
        {!r.live && <Advice rows={r.advice} />}
        {!r.live && <Waterfall trace={r.trace} onSelect={onHop} sessions={r.db?.session_sql?.sessions} />}
        <div className="cs-card"><TierList req={r} onSelect={onHop} /></div>
      </>)}
    </FullLayer>
  );
}

/** One hop of one request: its own page, with a hop navigator and drill-down links. */
export function ApmHopPage({ reqKey, hop, onHop, onBack, onCloseAll, onOpenComponent, onWafEvent, onIp, onWafCategory, layer = 2 }) {
  const { r, err } = useRequest(reqKey);
  const h = r ? deriveHops(r) : null;
  const cur = h?.hops.find((x) => x.key === hop);
  const pct = h && h.timed && h.total ? Math.round((100 * (cur?.ms || 0)) / h.total) : 0;
  return (
    <FullLayer layer={layer} labelId="apm-hop-title" onClose={onBack}
      crumbs={<><button type="button" className="apm-link" onClick={onCloseAll}>← Request flow</button><span>›</span>
        <button type="button" className="apm-link" onClick={onBack}>request</button><span>›</span><span>{HOP_LABEL[hop]}</span></>}
      title={`${HOP_LABEL[hop]} · ${r ? hopName(r, hop, cur) : ""}`}
      sub={r ? `${reqTitle(r)} · ${r.client_ip || ""} · ${cur?.state === "untimed" ? "reached, time not recorded"
        : `${hopMsText(cur)} in this component${h.timed ? ` (${pct} % of request)` : ""}`}` : ""}
      actions={cur?.state === "active" ? <span className="apm-live"><i />live</span> : null}>
      {err && <div className="cs-msg cs-msg-err">{String(err)}</div>}
      {r && (<>
        <nav className="apm-hopnav" aria-label="Hops of this request">
          {HOP_KEYS.map((k, i) => {
            const x = h.hops.find((y) => y.key === k);
            return (
              <button type="button" key={k} aria-current={k === hop} onClick={() => onHop(k)}>
                {i > 0 ? "→ " : ""}{HOP_LABEL[k]} <small>{x.state === "untimed" ? "not timed" : x.ms ? fmtMs(x.ms) : ""}</small>
              </button>
            );
          })}
        </nav>
        {["waf", "web", "app", "db"].includes(hop) && !["skipped", "unknown"].includes(cur?.state) && (
          <EvidencePanel key={hop} requestId={r.request_id} reqKey={r.key} component={hop} hopMs={cur?.ms}
            denied={cur?.state === "blocked"} onWafCategory={onWafCategory}
            onWafEvent={r.waf_event ? () => onWafEvent(r.waf_event) : undefined} />
        )}
        {["web", "app"].includes(hop) && r.db?.session_sql && r.db.session_sql.match !== "none" && (
          <div className="cs-card"><SessionSql ss={r.db.session_sql} compact onOpenDb={() => onHop("db")}
            title="SQL this request ran in the database" /></div>)}
        <HopDetail r={r} hops={h} hop={hop} onOpenComponent={onOpenComponent} onWafEvent={onWafEvent} onIp={onIp} />
      </>)}
    </FullLayer>
  );
}

const stateBadge = (s) => (s === "blocked" ? "cs-badge-danger" : s === "active" || s === "untimed" ? "cs-badge-warning"
  : s === "done" ? "cs-badge-success" : "");

function Drill({ children }) {
  return <p className="cs-sub">Drill further: {children}</p>;
}

function HopDetail({ r, hops, hop, onOpenComponent, onWafEvent, onIp }) {
  const cur = hops.hops.find((x) => x.key === hop);
  const g = r.gateway;
  const w = r.web;
  const head = (<>
    <h3 style={{ margin: 0 }}>{HOP_LABEL[hop]} <span className={`cs-badge ${stateBadge(cur.state)}`}>
      {cur.state === "active" ? "in progress" : cur.state === "untimed" ? "reached · not timed" : cur.state === "skipped"
        ? "not on this path" : cur.state}</span>
      {cur.by && cur.state === "done" && <span className="cs-sub"> — measured from {cur.by}</span>}</h3>
    {["untimed", "skipped", "unknown", "pending"].includes(cur.state) && cur.note ? <HopFix h={cur} />
      : cur.note && <p className="cs-sub">{cur.note}</p>}
  </>);
  if (hop === "browser") {
    return (<div className="cs-card">{head}
      <div className="apm-stats">
        <Stat label="User agent" value={r.ua || "—"} /><Stat label="Client IP" value={r.client_ip ? <ClientIp r={r} /> : "—"} />
        <Stat label="Country" value={r.country || "—"} /><Stat label="TLS" value={g?.tls || "—"} />
        <Stat label="Finished" value={fmtTime(r.ts)} /><Stat label="Status" value={r.status ?? "in progress"} />
      </div>
      <p className="cs-sub">Browser-side timings (DNS, TCP, time to first byte, rendering) need real-user monitoring in the page,
        which is not collected. The client hop starts where the edge first sees the request.</p>
      {r.client_note && <p className="cs-sub apm-clientnote">{r.client_note}</p>}
      {r.client_ip && <Drill><button type="button" className="apm-link" onClick={() => onIp(r.client_ip)}>IP drill-down {r.client_ip}</button>
        {" "}opens the IP investigation (history, blocklist, perimeter rules).</Drill>}
    </div>);
  }
  if (hop === "net") {
    return (<div className="cs-card">{head}
      {g ? (<>
        <div className="apm-stats">
          <Stat label="Edge → web connect" value={fmtMs(g.uct_ms)} />
          <Stat label="Edge ↔ web transfer" value={fmtMs(Math.max(cur.ms - (g.uct_ms || 0), 0))} />
          <Stat label="TLS (client side)" value={g.tls || "—"} /><Stat label="Upstream" value={g.upstream_addr || "—"} />
          <Stat label="Bytes out" value={fmtNum(g.bytes)} />
        </div>
        <dl className="apm-kv">
          <dt>Path</dt><dd>client {r.client_ip} → WAF {g.gateway} → web {g.upstream_addr || "?"}{w?.upstream_addr ? ` → app ${w.upstream_addr}` : ""}</dd>
          <dt>Measured</dt><dd>$upstream_connect_time at the gateway, plus (gateway upstream time − web request_time)</dd>
        </dl>
      </>) : <div className="cs-empty">This request did not pass a RADIS WAF gateway, so network time between the client and the web server is not measured.</div>}
      <Drill><Link className="apm-link" to="/app/network">Netmon · interface and device statistics <LuExternalLink aria-hidden="true" /></Link></Drill>
    </div>);
  }
  if (hop === "waf") {
    const rules = g?.rules || [];
    return (<div className="cs-card">{head}
      {g ? (<>
        <div className="apm-stats">
          <Stat label="Time in WAF / edge" value={fmtMs(cur.ms)} /><Stat label="Verdict" value={g.verdict === "block" ? `DENY ${g.status}` : g.verdict === "alert" ? "ALERT (passed)" : "PASS"} />
          <Stat label="Rules matched" value={fmtNum(rules.length)} /><Stat label="Gateway" value={g.gateway || "—"} />
          <Stat label="Site" value={g.host || "—"} /><Stat label="Transaction" value={r.request_id || "—"} />
        </div>
        <div className="cs-table-wrap"><table className="cs-table">
          <thead><tr><th>Rule</th><th>Message</th></tr></thead>
          <tbody>
            {rules.map((x) => <tr key={x.id}><td className="apm-mono">{x.id}</td><td className="cs-sub">{x.msg}</td></tr>)}
            {!rules.length && <tr><td colSpan={2}><div className="cs-empty">No ModSecurity / CRS rule matched this request.</div></td></tr>}
          </tbody>
        </table></div>
        <p className="cs-sub">WAF time = gateway $request_time − $upstream_response_time: TLS termination, ModSecurity phases and
          the client-side transfer. nginx does not log the phases separately.</p>
      </>) : <div className="cs-empty">{cur.note || "Not routed through the WAF."}</div>}
      {r.waf_event ? (
        <Drill><button type="button" className="apm-link" onClick={() => onWafEvent(r.waf_event)}>WAF event #{r.waf_event.id}</button>
          {" "}opens the event panel (full request, rule, IP history, Block IP / path / country).</Drill>
      ) : <Drill><Link className="apm-link" to="/app/waf">WAF console <LuExternalLink aria-hidden="true" /></Link>
        {g && rules.length === 0 ? " — no attack event was recorded for this request." : ""}</Drill>}
    </div>);
  }
  if (hop === "web") {
    return (<div className="cs-card">{head}
      {w ? (<>
        <div className="apm-stats">
          <Stat label="request_time" value={fmtMs(w.rt_ms)} /><Stat label="upstream_response_time" value={fmtMs(w.urt_ms)} />
          <Stat label="Web-server own time" value={fmtMs(cur.ms)} /><Stat label="Upstream" value={w.upstream_addr || "—"} />
          <Stat label="Upstream status" value={w.upstream_status || "—"} /><Stat label="Bytes out" value={fmtNum(w.bytes)} />
        </div>
        <dl className="apm-kv"><dt>Server</dt><dd>{w.server} on {w.agent_name}</dd><dt>Log</dt><dd>{w.log_path || "—"}</dd>
          <dt>Sampled because</dt><dd>{w.sample_reason}{w.weight > 1 ? ` (1 of ≈${Math.round(w.weight)})` : ""}</dd></dl>
        {(r.sources || []).filter((s) => s.status !== "ok").map((s) => (
          <div className="apm-hint" key={s.name}><b>{s.name}: {s.status}</b><span className="cs-sub">{s.hint}</span></div>))}
        {w.server === "iis" ? <p className="cs-sub">IIS logs one time for the web server and the application: an ASP.NET application runs inside the
          site's worker process (w3wp.exe). Ending that process would end every request of its application pool, so no Kill button is offered here;
          recycle the application pool in IIS Manager when it is needed.</p> : (<>
          <KillTraceButtons agent={w.agent_name} processName={w.server === "apache" ? "httpd" : "nginx"} wholeServer={false}
            label={`${w.server} worker`} />
          <p className="cs-sub">Kill ends the {w.server} worker process the agent finds (the master respawns it); Trace captures its system calls for a few seconds.</p>
        </>)}
      </>) : <div className="cs-empty">{cur.note || "No web-server log line for this request (it may not be sampled, or the log lacks the request id)."}</div>}
      {w && <Drill><button type="button" className="apm-link" onClick={() => onOpenComponent(`web|${w.agent_name}|${w.server}`)}>
        {w.server} · {w.agent_name} component</button>{" · "}{w.engine_service
          ? <Link className="apm-link" to={engineLink(w.agent_name, w.server, w.engine_service)}>{w.server} health page <LuExternalLink aria-hidden="true" /></Link>
          : <span className="cs-sub">no {w.server} health record yet — start the {w.server} inspector for {w.agent_name} on the Dashboard</span>}</Drill>}
    </div>);
  }
  if (hop === "app") {
    const a = r.app?.appserver;
    return (<div className="cs-card">{head}
      <div className="apm-stats">
        <Stat label="Time in app server" value={hopMsText(cur)} />
        <Stat label="Upstream" value={r.app?.upstream_addr || w?.upstream_addr || (cur.state === "skipped" ? (w?.server === "iis" ? "none: the application runs inside IIS" : "no upstream recorded") : "not logged")} />
        {r.app?.measured_ms != null && <Stat label="App server's own time" value={fmtMs(r.app.measured_ms)} />}
        {a && <><Stat label="Server" value={`${a.server} ${a.service_name}`} /><Stat label="Heap" value={a.heap_pct != null ? `${Math.round(a.heap_pct)} %` : "—"} />
          <Stat label="Threads" value={fmtNum(a.threads)} /><Stat label="GC time" value={fmtMs(a.gc_time_ms)} /></>}
      </div>
      <p className="cs-sub">App time = upstream_response_time − the database time attributed to this request
        {r.app?.measured_ms != null ? ` (here: the app server's own access log, ${r.app.measured_by || ""})` : ""}. Method-level spans
        need an application agent (OpenTelemetry), which is not part of this collector.</p>
      {a && <KillTraceButtons agent={r.app?.agent_name} pid={a.pid} processName={a.server === "weblogic" ? "java (weblogic.Server)" : a.server === "tomcat" ? "java (catalina)" : "java (jboss-modules)"}
        wholeServer label={`${a.server} ${a.service_name || ""}`} />}
      {w && <Drill><button type="button" className="apm-link" onClick={() => onOpenComponent(`app|${w.agent_name}|${w.server}`)}>app tier behind {w.server} · {w.agent_name}</button>
        {a && <> · <Link className="apm-link" to={engineLink(r.app.agent_name, a.server, a.service_name)}>{a.server} engine page <LuExternalLink aria-hidden="true" /></Link></>}</Drill>}
    </div>);
  }
  const d = r.db;
  const first = d?.services?.[0] || (d?.agent_name ? { agent_name: d.agent_name, service_name: d.service_name, engine: d.engine } : null);
  return (<div className="cs-card">{head}
    {d ? (<>
      <div className="apm-stats">
        <Stat label="Time in DB" value={fmtMs(cur.ms)} />
        <Stat label="Attribution" value={d.method === "live" ? "observed running" : "same-minute share"} />
        <Stat label="Database(s)" value={(d.services || [first]).filter(Boolean).map((s) => `${s.engine || ""} ${s.service_name}`).join(", ") || "—"} />
        <Stat label="Running during request" value={fmtNum((d.live || []).length)} />
      </div>
      {d.method === "window" && <p className="cs-sub">Databases keep statement statistics per statement, not per request: this is the
        database time in the same minute divided by the requests of that minute, capped at the upstream time.</p>}
      {d.method !== "live" && <SessionSql ss={d.session_sql} />}
      {d.method !== "live" && (<>
        <h4 className="apm-section-title" id="apm-db-queries">All application queries of that minute
          {d.statements?.length > 0 && <span className="cs-sub" style={{ textTransform: "none", letterSpacing: 0 }}> · {d.statements.length} statement{d.statements.length === 1 ? "" : "s"}{d.statements_match === "nearest" ? " · nearest collection" : ""}</span>}</h4>
        {d.statements_note && <p className={`cs-sub${d.statements_match === "covering" ? "" : " apm-warn"}`}>{d.statements_note}</p>}
        {d.statements?.length > 0 ? (
          <div className="cs-table-wrap"><table className="cs-table" aria-label="All application queries of that minute">
            <thead><tr><th>Query</th><th className="apm-num">Calls</th><th className="apm-num">Mean</th><th className="apm-num">Total</th><th /></tr></thead>
            <tbody>{d.statements.map((s) => (
              <tr key={`${s.service_name}-${s.digest}`}>
                <td><code className="apm-stmt">{s.statement}</code>{(s.findings || []).map((f) => <div key={f} className="cs-sub apm-warn">⚠ {f}</div>)}
                  <div className="cs-sub">{s.engine} {s.service_name}{s.digest ? ` · ${s.digest}` : ""}{s.collected_at ? ` · collected ${fmtTime(s.collected_at)}` : ""}</div></td>
                <td className="apm-num">{fmtNum(s.calls)}</td><td className="apm-num">{fmtMs(s.mean_ms)}</td><td className="apm-num">{fmtMs(s.total_ms)}</td>
                <td><PlanButton agent={s.agent_name} engine={s.engine} service={s.service_name} digest={s.digest}
                  statement={s.statement} dbName={s.db_name} ns={s.extra?.ns} label="Show execution plan" />
                  <KillStatementSessions agent={s.agent_name} engine={s.engine} service={s.service_name} digest={s.digest} statement={s.statement} /></td>
              </tr>))}</tbody>
          </table></div>
        ) : <div className="cs-empty">No query is stored for the time of this request.</div>}
      </>)}
      <h4 className="apm-section-title">Caught while running <span className="cs-sub" style={{ textTransform: "none", letterSpacing: 0 }}>· sessions seen executing during this request</span></h4>
      {(d.live || []).length ? <LiveSessions rows={d.live} />
        : <div className="cs-empty">No session was caught in the middle of a statement during this request. Running sessions are looked at
          every few seconds, so only statements that run longer than that are caught{cur.ms ? ` (this request spent ${fmtMs(cur.ms)} in the database)` : ""}.</div>}
      {d.method === "live" && (d.live || [])[0] && (<>
        <PlanButton agent={d.agent_name} engine={d.engine} service={d.service_name} statement={d.live[0].statement}
          digest={d.live[0].digest} dbName={d.live[0].db_name} label="Show execution plan" />
        <KillStatementSessions agent={d.agent_name} engine={d.engine} service={d.service_name} digest={d.live[0].digest} statement={d.live[0].statement} />
      </>)}
      <p className="cs-sub">Plans are fetched on request from the engine (Oracle cursor cache / EXPLAIN without ANALYZE); never run automatically.</p>
    </>) : <div className="cs-empty">{cur.note || "This request did not reach a monitored database."}</div>}
    {first && <Drill><button type="button" className="apm-link" onClick={() => onOpenComponent(`db|${first.agent_name}|${first.engine}|${first.service_name}`)}>
      {first.engine} {first.service_name} component (top statements, running now)</button>
      {first.health_record === false ? <span className="cs-sub"> · no {first.engine} health record yet</span>
        : <> · <Link className="apm-link" to={engineLink(first.agent_name, first.engine, first.service_name)}>engine page <LuExternalLink aria-hidden="true" /></Link></>}</Drill>}
  </div>);
}
