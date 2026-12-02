import React, { useCallback, useEffect, useMemo, useState } from "react";
import { CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

import { Link } from "react-router-dom";

import api from "../api/api";
import { RegionTable, regionLabel } from "./ApmRegions";
import { StatementsTable } from "./ApmComponentView";
import { Hints, Sparkline, TierBar } from "./ApmBits";
import {
  bucketRange, deriveHops, fmtDelta, fmtMs, fmtNum, fmtPct, fmtRate, fmtWhen, healthBadge, healthLabel, hopMsText, setupAnchor, setupHref,
  statusTone, totalText,
} from "./apmFormat";

const TIP = { fontSize: 12, background: "var(--surface)", border: "1px solid var(--border-strong)", borderRadius: 8, color: "var(--text)" };
const SEV = { 5: ["critical", "cs-badge-danger"], 4: ["high", "cs-badge-danger"], 3: ["medium", "cs-badge-warning"],
  2: ["low", ""], 1: ["info", ""] };

function Kpis({ k, p }) {
  if (!k) return null;
  const items = [
    ["Apdex (T = 500 ms)", k.apdex ?? "—", fmtDelta(k.apdex, p?.apdex, { worseWhen: "down", kind: "ratio" })],
    ["Avg response", fmtMs(k.avg_ms), fmtDelta(k.avg_ms, p?.avg_ms)],
    ["p95 response", fmtMs(k.p95_ms), fmtDelta(k.p95_ms, p?.p95_ms)],
    ["Throughput", fmtRate(k.rps), fmtDelta(k.rps, p?.rps, { worseWhen: "none", kind: "pct" })],
    ["Error rate (5xx)", fmtPct(k.error_pct, 2), fmtDelta(k.error_pct, p?.error_pct, { kind: "pt", digits: 2 })],
    ["DB share of time", fmtPct(k.db_share_pct, 0), fmtDelta(k.db_share_pct, p?.db_share_pct, { kind: "pt", digits: 0 })],
  ];
  return (
    <div className="apm-kpis">
      {items.map(([l, v, d]) => (
        <div className="cs-card apm-kpi" key={l}>
          <span className="apm-kpi-l">{l}</span>
          <span className="apm-kpi-v">{v}</span>
          <span className={`apm-kpi-d ${d.tone === "flat" ? "" : d.tone}`}>{d.text}</span>
        </div>
      ))}
    </div>
  );
}

function Waterfall({ ov }) {
  const tiers = ov?.tiers || [];
  return (
    <div className="cs-card">
      <h2>Where the time goes <small>average request · last {ov?.window_hours} h</small></h2>
      <TierBar segments={tiers.map((t) => ({ tier: t.key, ms: t.ms, label: t.label }))} />
      <div className="apm-legend">
        {tiers.map((t) => <span key={t.key}><b className={`apm-bg-${t.key}`} />{t.label}</span>)}
      </div>
      <div className="apm-tiers">
        {tiers.map((t) => (
          <div className="apm-tier" key={t.key}>
            <span className={`sw apm-bg-${t.key}`} />
            <span>{t.label}<small>{t.sub}</small></span>
            <span className="ms">{ov?.total_ms ? fmtMs(t.ms) : "—"}</span><span className="pct">{ov?.total_ms ? `${t.pct.toFixed(0)} %` : "—"}</span>
          </div>
        ))}
        <div className="apm-tier total"><span /><span>Total per request (avg)</span>
          <span className="ms">{ov?.total_ms ? fmtMs(ov.total_ms) : <span className="apm-untimed">not timed</span>}</span>
          <span className="pct">{ov?.total_ms ? "100 %" : "—"}</span></div>
        {ov && !ov.total_ms && ov.has_data && <p className="cs-sub">No request in this view carries a duration: the access logs
          record the requests but not their time. The hints above (and APM → Setup) show the log-format change.</p>}
      </div>
    </div>
  );
}

function TierChart({ s, step, onRange }) {
  const data = (s?.buckets || []).map((b, i) => ({
    i, t: new Date(b).toLocaleString("en-IN", { hour: "2-digit", minute: "2-digit" }),
    web: s.web[i], app: s.app[i], db: s.db[i],
  }));
  return (
    <div className="cs-card">
      <h2>Latency by tier <small>p95 per tier · {step === 60 ? "one point per minute" : `one point per ${Math.round((step || 60) / 60)} minutes`}</small></h2>
      {data.length === 0 ? <div className="cs-empty">No request timing in this window.</div> : (
        <ResponsiveContainer width="100%" height={230}>
          <LineChart data={data} margin={{ top: 8, right: 12, bottom: 0, left: 0 }} style={onRange ? { cursor: "pointer" } : undefined}
            onClick={(e) => { const i = e?.activePayload?.[0]?.payload?.i ?? e?.activeTooltipIndex; if (onRange && i != null) onRange(bucketRange(s.buckets, Number(i), step)); }}>
            <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
            <XAxis dataKey="t" tick={{ fontSize: 11, fill: "var(--muted)" }} interval="preserveStartEnd" minTickGap={40} />
            <YAxis tick={{ fontSize: 11, fill: "var(--muted)" }} tickFormatter={(v) => fmtMs(v)} width={60} />
            <Tooltip contentStyle={TIP} formatter={(v) => fmtMs(v)} />
            <Legend wrapperStyle={{ fontSize: 12 }} />
            <Line type="linear" dataKey="web" name="Web" stroke="var(--apm-web)" strokeWidth={1.6} dot={false} activeDot={{ r: 5 }} isAnimationActive={false} />
            <Line type="linear" dataKey="app" name="App server" stroke="var(--apm-app)" strokeWidth={1.6} dot={false} activeDot={{ r: 5 }} isAnimationActive={false} />
            <Line type="linear" dataKey="db" name="Database" stroke="var(--apm-db)" strokeWidth={1.6} dot={false} activeDot={{ r: 5 }} isAnimationActive={false} />
          </LineChart>
        </ResponsiveContainer>
      )}
      {onRange && data.length > 0 && (
        <div className="apm-pointbar" role="group" aria-label="Open the requests of one point of the chart">
          <span className="cs-sub">Click a point of the chart to see its requests, or pick the time:</span>
          <select aria-label="Time of the chart" value="" onChange={(e) => { if (e.target.value !== "") onRange(bucketRange(s.buckets, Number(e.target.value), step)); }}>
            <option value="">time…</option>
            {data.map((p) => <option key={p.i} value={p.i}>{p.t}</option>)}
          </select>
        </div>)}
      <p className="cs-sub">Web = p95 request time − p95 upstream; app = upstream − DB time per request in the bucket; DB = statement
        time per request. A click on a point shows the requests of that minute.</p>
    </div>
  );
}

export function Tiles({ tiles, onOpen }) {
  return (
    <div className="apm-tiles">
      {tiles.map((t) => (
        <button type="button" className="apm-tile" data-tier={t.tier} key={t.id} onClick={() => onOpen(t.id)}
          aria-label={`${t.name}: ${healthLabel(t.health)}, average ${fmtMs(t.avg_ms)} — open full view`}>
          <span className="apm-tile-h">
            <span style={{ minWidth: 0 }}><span className="apm-tile-n">{t.name}</span><span className="apm-tile-e">{t.detail}</span></span>
            <span className={`cs-badge ${healthBadge(t.health)}`}>{healthLabel(t.health)}</span>
          </span>
          <span className="apm-tile-big">{fmtMs(t.avg_ms)} <small>avg{t.share_pct != null ? ` · ${t.share_pct.toFixed(0)} % of time` : ""}</small></span>
          <Sparkline values={(t.series || []).map((p) => p.v)} tier={t.tier} label={`${t.name} trend`} />
          <span className="apm-tile-meta">
            <span>p95 {fmtMs(t.p95_ms)}</span><span>{fmtRate(t.throughput, t.throughput_unit)}</span>
            <span>{t.error_pct == null ? (t.blocked_now ? `${t.blocked_now} blocked` : "—") : `${t.error_pct.toFixed(1)} % err`}</span>
          </span>
        </button>
      ))}
    </div>
  );
}

function SlowQueries({ sq }) {
  const engines = sq?.engines || [];
  const [sel, setSel] = useState(null);
  const cur = engines.find((e) => e.key === sel) || engines[0];
  return (
    <div className="cs-card">
      <h2>Slowest database queries <small>by total time</small></h2>
      {engines.length === 0 ? (
        <>
          <div className="cs-empty">No statement statistics yet.</div>
          <Hints hints={(sq?.sources || []).filter((s) => s.status !== "ok").map((s) => ({
            title: `${s.engine} ${s.name} on ${s.agent_name}: ${s.status}`, text: s.hint || s.detail?.detail || "" }))} />
        </>
      ) : (<>
        <div className="apm-pills" role="group" aria-label="Database">
          {engines.map((e) => (
            <button type="button" key={e.key} className="apm-pill" aria-pressed={e.key === cur.key} onClick={() => setSel(e.key)}>{e.label}</button>
          ))}
        </div>
        <StatementsTable rows={cur.rows} agent={cur.agent_name} engine={cur.engine} service={cur.service_name} />
      </>)}
    </div>
  );
}

function SlowRequests({ rows, onOpen, onTop10 }) {
  const [sel, setSel] = useState(0);
  const r = rows[sel];
  const h = r ? deriveHops(r) : null;
  let x = 0;
  return (
    <div className="cs-card">
      <h2>Top 10 slowest requests <small>with their DB time</small>
        {onTop10 && <button type="button" className="apm-link" style={{ marginLeft: 8 }} onClick={onTop10}>open in Request flow →</button>}</h2>
      {rows.length === 0 ? <div className="cs-empty">No completed requests in this window.</div> : (<>
        <div className="cs-table-wrap"><table className="cs-table">
          <thead><tr><th>Request</th><th className="apm-num">Status</th><th className="apm-num">Total</th><th className="apm-num">DB</th></tr></thead>
          <tbody>
            {rows.map((q, i) => {
              const hh = deriveHops(q);
              return (
                <tr key={q.key} className={`apm-row${i === sel ? " sel" : ""}`} tabIndex={0} onClick={() => setSel(i)}
                  onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); setSel(i); } }}>
                  <td><code className="apm-mono apm-ellipsis" title={q.path} style={{ display: "block" }}>{q.method} {q.path}</code>
                    <span className="cs-sub">{q.site}</span></td>
                  <td className="apm-num"><span className={`cs-badge ${statusTone(q.status)}`}>{q.status ?? "—"}</span></td>
                  <td className="apm-num">{hh.timed ? fmtMs(hh.total) : <span className="apm-untimed">not timed</span>}</td>
                  <td className="apm-num">{fmtMs(hh.hops.find((p) => p.key === "db").ms)}</td>
                </tr>
              );
            })}
          </tbody>
        </table></div>
        {r && (
          <div className="apm-trace" aria-label="Trace of the selected request">
            <div className="cs-sub">Trace · <code className="apm-mono">{r.method} {r.path}</code> · {totalText(h)}
              {r.request_id ? ` · request_id ${r.request_id}` : ""}</div>
            {h.hops.filter((p) => p.key !== "browser").map((p) => {
              const base = h.total || h.measuredMs;
              const left = base ? (100 * x) / base : 0;
              const w = base ? (100 * p.ms) / base : 0;
              x += p.ms;
              return (
                <div className="apm-tr" key={p.key}>
                  <span>{p.label}</span>
                  <span className="apm-tr-track"><i className={`apm-bg-${p.tier}`} style={{ left: `${left}%`, width: `${Math.max(w, p.ms ? 0.6 : 0)}%` }} /></span>
                  <span className="apm-num apm-mono">{p.state === "done" || p.state === "blocked" ? fmtMs(p.ms) : hopMsText(p)}</span>
                </div>
              );
            })}
            <div><button type="button" className="cs-btn" onClick={() => onOpen(r.key)}>Open request flow →</button></div>
          </div>
        )}
      </>)}
    </div>
  );
}

function Alerts({ rows }) {
  return (
    <div className="cs-card">
      <h2>Alerts raised by APM rules <small>APM-LATENCY-SPIKE · APM-SLOW-QUERY · APM-ERROR-RATE</small></h2>
      <div className="cs-table-wrap"><table className="cs-table">
        <thead><tr><th>Rule</th><th>Component</th><th>Detail</th><th>Severity</th><th className="apm-num">Last seen</th></tr></thead>
        <tbody>
          {rows.map((a) => (
            <tr key={a.id}>
              <td><code className="apm-mono">{a.rule_id}</code></td>
              <td>{a.entity}<div className="cs-sub">{a.agent_name}</div></td>
              <td className="cs-sub apm-wrap">{a.detail}</td>
              <td><span className={`cs-badge ${(SEV[a.severity] || SEV[3])[1]}`}>{(SEV[a.severity] || SEV[3])[0]}</span></td>
              <td className="apm-num cs-sub">{fmtWhen(a.last_seen)}{a.count > 1 ? ` · ${fmtNum(a.count)}×` : ""}</td>
            </tr>
          ))}
          {rows.length === 0 && <tr><td colSpan={5}><div className="cs-empty">No APM alerts in this window. Tune thresholds under Detections.</div></td></tr>}
        </tbody>
      </table></div>
    </div>
  );
}

export default function ApmOverview({ hours, agent, site, region = "", regions = null, onRegion = () => {}, tick, onOpenTile,
  onOpenRequest, onRange, onTop10 }) {
  const [ov, setOv] = useState(null);
  const [comps, setComps] = useState(null);
  const [sq, setSq] = useState(null);
  const [slow, setSlow] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [err, setErr] = useState(null);

  const load = useCallback(async () => {
    const p = { hours, ...(agent ? { agent } : {}), ...(site ? { site } : {}), ...(region ? { region } : {}) };
    const opt = (params) => ({ params, skipGlobalLoader: true });
    try {
      const [a, b, c, d, e] = await Promise.all([
        api.get("/apm/overview", opt(p)),
        api.get("/apm/components", opt({ hours, ...(agent ? { agent } : {}) })),
        api.get("/apm/slow-queries", opt({ hours, ...(agent ? { agent } : {}) })),
        api.get("/apm/requests", opt({ ...p, mode: "completed", order: "slowest", limit: 10 })),
        api.get("/apm/alerts", opt({ hours: Math.max(hours, 24) })),
      ]);
      setOv(a.data?.data); setComps(b.data?.data); setSq(c.data?.data);
      setSlow(d.data?.data?.requests || []); setAlerts(e.data?.data || []); setErr(null);
    } catch (ex) { setErr(ex?.response?.data?.detail || ex.message); }
  }, [hours, agent, site, region]);
  useEffect(() => { load(); }, [load, tick]);

  const tiles = useMemo(() => comps?.tiles || [], [comps]);
  return (
    <div className="apm-view">
      {err && <div className="cs-msg cs-msg-err">APM feed error: {String(err)}</div>}
      {ov && !ov.has_data && <Hints hints={ov.hints} />}
      {region && (
        <div className="cs-msg" role="status" data-testid="apm-region-banner">
          <b>Region: {regionLabel(region)}</b> — KPIs, where-the-time-goes and the trend below are for clients in this region only.{" "}
          {ov?.region?.note}{ov?.region && !ov.region.has_data ? " No requests from this region in the window." : ""}{" "}
          <button type="button" className="apm-link" onClick={() => onRegion("")}>Show all regions</button>
        </div>
      )}
      <Kpis k={ov?.kpis} p={ov?.previous} />
      {ov?.has_data && ov.hints?.length > 0 && <Hints hints={ov.hints} />}
      <div className="apm-grid2">
        <Waterfall ov={ov} />
        <TierChart s={ov?.tier_series} step={ov?.step_seconds} onRange={onRange} />
      </div>
      <RegionTable regions={regions} value={region} onSelect={onRegion} />
      <section aria-labelledby="apm-comp-h">
        <h2 id="apm-comp-h" className="apm-section-title">Components <span className="cs-sub" style={{ textTransform: "none", letterSpacing: 0 }}>
          · click a tile for the full view</span></h2>
        <div style={{ marginTop: 8 }}>
          {tiles.length ? <Tiles tiles={tiles} onOpen={onOpenTile} /> : <div className="cs-empty">No components observed in this window.</div>}
        </div>
      </section>
      <div className="apm-grid2">
        <SlowQueries sq={sq} />
        <SlowRequests rows={slow} onOpen={onOpenRequest} onTop10={onTop10} />
      </div>
      <Alerts rows={alerts} />
      {ov?.sources?.length > 0 && (
        <details className="cs-card">
          <summary>Collector status ({ov.sources.length} source{ov.sources.length === 1 ? "" : "s"})</summary>
          <div className="cs-table-wrap" style={{ marginTop: 8 }}><table className="cs-table">
            <thead><tr><th>Agent</th><th>Source</th><th>Status</th><th>What to do</th></tr></thead>
            <tbody>{ov.sources.map((s) => (
              <tr key={`${s.agent_name}-${s.kind}-${s.name}`}><td>{s.agent_name}</td><td><code className="apm-mono">{s.engine} · {s.name}</code></td>
                <td><span className={`cs-badge ${s.status === "ok" ? "cs-badge-success" : s.status === "partial" ? "cs-badge-warning" : "cs-badge-danger"}`}>{s.status}</span></td>
                <td className="cs-sub apm-wrap">{s.hint || "—"}
                  {(s.kind === "web" || s.kind === "db") && s.status !== "ok" && <> <Link className="apm-link"
                    to={setupHref(setupAnchor(s.kind, s.agent_name, s.name))}>Setup guide →</Link></>}</td></tr>))}</tbody>
          </table></div>
        </details>
      )}
    </div>
  );
}
