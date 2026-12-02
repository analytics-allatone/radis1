import ClientIp from "./ClientIp";   // v9.14
import React, { useCallback, useEffect, useState } from "react";

import api from "../api/api";
import { TierBar, useVisibleInterval } from "./ApmBits";
import { deriveHops, fmtMs, fmtNum, rangeLabel, STAGE_LABEL, statusTone } from "./apmFormat";
import { RegionTag } from "./ApmRegions";

export const LIVE_MS = 3000;

const MODES = [["all", "All"], ["live", "Live only"], ["completed", "Completed"]];

const ORDERS = [["recent", "Newest first"], ["slowest", "Slowest first"], ["top10", "Top 10 slowest"]];

export default function ApmRequests({ hours, site, agent, region, webServers, tick, onOpen, presetQ = "", presetStatus = "",
  from = "", to = "", presetOrder = "", onClearRange = () => {}, presetWeb = "", embedded = false }) {
  // v9.16.1: `embedded` = the list inside a component page: completed requests of that web server, no 3-second refresh
  const ranged = !!(from && to);
  const [mode, setMode] = useState(presetQ || presetStatus || ranged || presetOrder || embedded ? "completed" : "all");
  const [order, setOrder] = useState(ORDERS.some(([k]) => k === presetOrder) ? presetOrder : "recent");
  const [web, setWeb] = useState(presetWeb);
  const [q, setQ] = useState(presetQ);
  const [qDebounced, setQDebounced] = useState(presetQ);
  const [stage, setStage] = useState("");
  const [status, setStatus] = useState(presetStatus);
  const [ip, setIp] = useState("");
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);

  useEffect(() => { const t = setTimeout(() => setQDebounced(q.trim()), 300); return () => clearTimeout(t); }, [q]);

  const load = useCallback(() => {
    const params = { hours: Math.min(hours, 24), mode: ranged || order !== "recent" ? "completed" : mode, limit: order === "top10" ? 10 : 300 };
    if (order !== "recent") params.order = "slowest";
    if (ranged) { params.from = from; params.to = to; params.hours = 720; }
    if (web) params.web = web;
    if (qDebounced) params.q = qDebounced;
    if (stage) params.stage = stage;
    if (status) params.status = status;
    if (ip) params.ip = ip;
    if (site) params.site = site;
    if (agent) params.agent = agent;
    if (region) params.region = region;
    return api.get("/apm/requests", { params, skipGlobalLoader: true })
      .then((r) => { setD(r.data?.data); setErr(null); })
      .catch((e) => setErr(e?.response?.data?.detail || e.message));
  }, [hours, mode, order, ranged, from, to, web, qDebounced, stage, status, ip, site, agent, region]);
  useEffect(() => { load(); }, [load, tick]);
  // live mode: refresh every few seconds, paused while the browser tab is hidden
  const live = mode !== "completed" && !ranged && order === "recent";
  useVisibleInterval(load, LIVE_MS, live);

  const reqs = d?.requests || [];
  const clients = d?.clients || [];
  return (
    <div className="apm-view">
      <div className="cs-card">
        <div className="apm-filters cs-filters">
          <div className="apm-seg" role="group" aria-label="Live or completed">
            {MODES.map(([v, l]) => (
              <button type="button" key={v} aria-pressed={(live ? mode : "completed") === v} disabled={ranged && v !== "completed"}
                onClick={() => { setMode(v); if (v !== "completed") setOrder("recent"); }}>{l}</button>
            ))}
          </div>
          <select aria-label="Order" value={order} onChange={(e) => setOrder(e.target.value)}>
            {ORDERS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}
          </select>
          <select aria-label="Web server" value={web} onChange={(e) => setWeb(e.target.value)}>
            <option value="">all web servers</option>
            {(webServers || []).map((w) => <option key={w.id} value={w.id}>{w.server} · {w.agent_name}</option>)}
          </select>
          <input type="search" placeholder="filter: IP, path, status, statement…" aria-label="Filter requests"
            value={q} onChange={(e) => setQ(e.target.value)} />
          <select aria-label="Stage" value={stage} onChange={(e) => setStage(e.target.value)}>
            <option value="">any stage</option>
            <option value="db">in database (live)</option>
            <option value="done">completed</option>
            <option value="blocked">blocked by WAF</option>
          </select>
          <select aria-label="Status" value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="">any status</option>
            <option value="2xx">2xx</option><option value="3xx">3xx</option><option value="4xx">4xx</option><option value="5xx">5xx</option>
          </select>
          <span className="cs-sub" role="status">{d ? `${fmtNum(d.total)} request${d.total === 1 ? "" : "s"} · ${fmtNum(d.distinct_ips)} distinct IPs` : ""}</span>
          {live && <span className="apm-live"><i />refreshing every {LIVE_MS / 1000} s</span>}
        </div>
        {ranged && (
          <div className="apm-range" role="status" data-testid="apm-range">
            <span>Showing the requests of <b>{rangeLabel(from, to)}</b> - the point you clicked on the chart.</span>
            <button type="button" className="cs-btn" onClick={onClearRange}>Show the whole period</button>
          </div>)}
      </div>
      {err && <div className="cs-msg cs-msg-err">{String(err)}</div>}
      <div className="apm-flowgrid">
        <div className="cs-card">
          <h2>{order === "top10" ? "Top 10 slowest requests" : "Requests"} <small>{ranged ? rangeLabel(from, to)
            : mode === "live" && live ? "in flight now (running database statements)" : !live
              ? `completed and blocked · last ${Math.min(hours, 24)} h${order !== "recent" ? " · slowest first" : ""}` : `live + last ${Math.min(hours, 24)} h`}</small></h2>
          <div className="cs-table-wrap">
            <table className="cs-table">
              <thead><tr><th>Client IP</th><th>Request</th><th>Web server</th><th>Stage</th><th>Finished</th><th className="apm-num">Elapsed</th>
                <th>Time by component</th><th className="apm-num">Status</th></tr></thead>
              <tbody>
                {reqs.map((r) => {
                  const h = deriveHops(r);
                  const dot = h.stage === "blocked" ? "blocked" : h.stage === "done" ? "done" : "live";
                  return (
                    <tr key={r.key} className="apm-row" tabIndex={0} onClick={() => onOpen(r.key)}
                      onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onOpen(r.key); } }}>
                      <td><ClientIp r={r} /> <RegionTag r={r} />
                        <div className="cs-sub apm-ellipsis" style={{ maxWidth: 180 }}>{r.ua || ""}</div></td>
                      <td><code className="apm-mono apm-ellipsis" style={{ display: "block" }} title={r.path}>{r.method} {r.path}</code>
                        <div className="cs-sub">{r.site}</div></td>
                      <td className="cs-sub">{r.web ? `${r.web.server} · ${r.web.agent_name}` : r.gateway ? `via ${r.gateway.gateway}` : "—"}</td>
                      <td><span className={`apm-dot ${dot}`} aria-hidden="true" /> <span className="cs-sub">{STAGE_LABEL[h.stage]}
                        {h.stage === "db" && r.db ? ` · ${r.db.engine} ${r.db.service_name}` : ""}</span></td>
                      <td className="cs-sub">{r.ts ? new Date(r.ts).toLocaleString("en-IN", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit" }) : ""}</td>
                      <td className="apm-num apm-mono">{h.timed ? fmtMs(h.total)
                        : <span className="apm-untimed" title="the web server logged this request without its duration">not timed</span>}</td>
                      <td><TierBar thin segments={h.hops.filter((p) => p.ms > 0).map((p) => ({ tier: p.tier, ms: p.ms, label: p.label }))} /></td>
                      <td className="apm-num">{r.status ? <span className={`cs-badge ${statusTone(r.status)}`}>{r.status}</span> : <span className="cs-sub">…</span>}</td>
                    </tr>
                  );
                })}
                {d && reqs.length === 0 && (
                  <tr><td colSpan={8}><div className="cs-empty">
                    {ranged ? "No sampled request finished in this time range. Slow and failed requests are always kept; of the fast ones the agent keeps a sample." : mode === "live" ? "Nothing running in a monitored database right now. Live mode shows statements in flight (the web server writes a request to its log only when it completes)."
                      : "No requests match. Requests appear when the agent sends samples from the access logs or a WAF gateway ships timings."}
                  </div></td></tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
        <div className="cs-card">
          <h2>Clients <small>distinct IPs · requests · time</small></h2>
          <div className="apm-clients">
            <button type="button" className="apm-client" aria-pressed={ip === ""} onClick={() => setIp("")}>
              <span><code className="apm-mono">All clients</code><small>{clients.length} distinct IPs</small></span>
              <span className="r">{fmtNum(d?.total)} req</span>
            </button>
            {clients.map((c) => (
              <button type="button" className="apm-client" key={c.ip} aria-pressed={ip === c.ip} onClick={() => setIp(ip === c.ip ? "" : c.ip)}>
                <span><code className="apm-mono">{c.ip}</code>
                  <small>{c.country || (c.region === "internal" ? "Internal" : "")}{c.blocked ? <span className="apm-bad"> · {c.blocked} blocked</span> : ""}
                    {c.live ? ` · ${c.live} live` : ""}{c.source?.startsWith("web") ? " · ≈ from samples" : ""}</small></span>
                <span className="r">{fmtNum(c.requests)} req<br />{fmtMs(c.total_ms)}</span>
              </button>
            ))}
            {d && clients.length === 0 && <div className="cs-empty">No clients in this window.</div>}
          </div>
        </div>
      </div>
    </div>
  );
}
