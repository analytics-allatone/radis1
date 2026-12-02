import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  AreaChart, Area, LineChart, Line, BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid, Legend,
} from "recharts";
import { LuActivity, LuRefreshCw, LuRadio } from "react-icons/lu";

import api from "../api/api";
import "./WafOps.css";
import "./WafOpsViews.css";

/* ── formatting ─────────────────────────────────────────────────────────── */
export const fmtNum = (n) => (n == null ? "—" : Number(n).toLocaleString("en-IN"));
export const fmtBytes = (b) => {
  if (b == null) return "—";
  const u = ["B", "KB", "MB", "GB", "TB", "PB"];
  let v = Number(b); let i = 0;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i += 1; }
  return `${v >= 100 || i === 0 ? Math.round(v) : v.toFixed(1)} ${u[i]}`;
};
export const fmtMs = (ms) => (ms == null ? "—" : ms >= 1000 ? `${(ms / 1000).toFixed(2)} s` : `${Math.round(ms)} ms`);
const pct = (a, b) => (b ? `${((100 * a) / b).toFixed(1)}%` : "—");
/** change vs the previous window of equal length: "+12%" / "−4%" / "new" / null */
export const trend = (cur, prev) => {
  if (cur == null || prev == null) return null;
  if (!prev) return cur ? "new" : null;
  const d = ((cur - prev) / prev) * 100;
  if (Math.abs(d) < 0.5) return "±0%";
  return `${d > 0 ? "+" : "−"}${Math.abs(d).toFixed(0)}%`;
};
const tickLabel = (iso, step) => {
  const d = new Date(iso);
  if (step <= 900) return d.toLocaleTimeString("en-IN", { hour: "2-digit", minute: "2-digit" });
  if (step <= 3600) return d.toLocaleString("en-IN", { day: "2-digit", month: "short", hour: "2-digit" });
  return d.toLocaleDateString("en-IN", { day: "2-digit", month: "short" });
};

const RANGES = [
  { id: "live15", label: "Live 15 min", params: { minutes: 15 }, live: true },
  { id: "live60", label: "Live 60 min", params: { minutes: 60 }, live: true },
  { id: "1h", label: "1 h", params: { hours: 1 } },
  { id: "24h", label: "24 h", params: { hours: 24 } },
  { id: "7d", label: "7 d", params: { hours: 168 } },
  { id: "30d", label: "30 d", params: { hours: 720 } },
  { id: "custom", label: "Custom" },
];
const LIVE_MS = 10_000;
const TIP = { fontSize: 12, background: "var(--surface)", border: "1px solid var(--border-strong)", borderRadius: 8, color: "var(--text)" };
const AX = { fontSize: 11, fill: "var(--muted)" };

function Kpi({ label, value, sub, delta, tone }) {
  return (
    <div className="cs-card wt-kpi">
      <span className="cs-sub">{label}</span>
      <span className={`wt-kpi-n ${tone || ""}`}>{value}</span>
      <span className="wt-kpi-sub">{sub}{delta && <span className="wt-delta" title="change vs the previous period of the same length"> {delta}</span>}</span>
    </div>
  );
}

function ChartCard({ title, sub, children, empty }) {
  return (
    <div className="cs-card wt-chart">
      <div className="cs-row"><h3>{title}</h3>{sub && <span className="cs-sub">{sub}</span>}</div>
      {empty ? <div className="cs-empty">No traffic in this window.</div> : (
        <ResponsiveContainer width="100%" height={210}>{children}</ResponsiveContainer>
      )}
    </div>
  );
}

function TopList({ title, rows, total, fmt = fmtNum, keyLabel }) {
  return (
    <div className="cs-card wt-top">
      <h3>{title}</h3>
      {rows.length === 0 ? <div className="cs-empty">Nothing yet.</div> : (
        <table className="cs-table wt-top-table">
          <thead><tr><th>{keyLabel}</th><th className="num">Requests</th><th className="num">Share</th></tr></thead>
          <tbody>{rows.map((r) => (
            <tr key={r.key}><td className="wt-key" title={r.key}>{r.key}</td><td className="num">{fmt(r.count)}</td><td className="num">{pct(r.count, total)}</td></tr>
          ))}</tbody>
        </table>
      )}
    </div>
  );
}

const toLocalInput = (d) => {
  const p = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
};

export default function WafTrafficTab() {
  const [range, setRange] = useState("24h");
  const [siteId, setSiteId] = useState("");
  const [gwId, setGwId] = useState("");
  const [custom, setCustom] = useState(() => ({ from: toLocalInput(new Date(Date.now() - 6 * 3600e3)), to: toLocalInput(new Date()) }));
  const [applied, setApplied] = useState(null);           // custom range in effect
  const [d, setD] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);
  const [showTable, setShowTable] = useState(false);
  const r = RANGES.find((x) => x.id === range);

  const load = useCallback(async () => {
    let params;
    if (range === "custom") {
      if (!applied) return;
      params = { since: new Date(applied.from).toISOString(), until: new Date(applied.to).toISOString() };
    } else params = { ...r.params };
    if (siteId) params.site_id = siteId;
    if (gwId) params.gateway_id = gwId;
    setLoading(true);
    try {
      const res = await api.get("/waf/traffic", { params, skipGlobalLoader: true });
      setD(res.data?.data); setError(null);
    } catch (e) { setError(e?.response?.data?.detail || e.message); }
    finally { setLoading(false); }
  }, [range, r, siteId, gwId, applied]);

  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    if (!r?.live) return undefined;
    const t = setInterval(load, LIVE_MS);
    return () => clearInterval(t);
  }, [r, load]);

  const step = d?.range?.step_seconds || 60;
  const series = useMemo(() => (d?.series || []).map((p) => ({ ...p, label: tickLabel(p.t, step) })), [d, step]);
  const k = d?.kpis; const pv = d?.previous;
  const empty = series.length === 0;

  return (
    <div className="wt-page">
      <div className="cs-card wt-filters">
        <div className="wo-seg" role="radiogroup" aria-label="Time range">
          {RANGES.map((x) => (
            <button key={x.id} type="button" role="radio" aria-checked={range === x.id} className={range === x.id ? "on" : ""}
              onClick={() => setRange(x.id)}>{x.live && <LuRadio aria-hidden="true" />} {x.label}</button>
          ))}
        </div>
        {range === "custom" && (
          <div className="wt-custom">
            <label>From <input type="datetime-local" value={custom.from} onChange={(e) => setCustom({ ...custom, from: e.target.value })} /></label>
            <label>To <input type="datetime-local" value={custom.to} onChange={(e) => setCustom({ ...custom, to: e.target.value })} /></label>
            <button type="button" className="cs-btn cs-btn-primary" disabled={!custom.from || !custom.to || custom.from >= custom.to}
              onClick={() => setApplied({ ...custom })}>Apply</button>
          </div>
        )}
        <select aria-label="Site" value={siteId} onChange={(e) => setSiteId(e.target.value)}>
          <option value="">All sites</option>
          {(d?.sites || []).map((s) => <option key={s.id} value={s.id}>{s.hostname}</option>)}
        </select>
        <select aria-label="Gateway" value={gwId} onChange={(e) => setGwId(e.target.value)}>
          <option value="">All gateways</option>
          {(d?.gateways || []).map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
        </select>
        <button type="button" className="cs-btn" onClick={load} disabled={loading}><LuRefreshCw aria-hidden="true" /> Refresh</button>
        {r?.live && <span className="wt-live" role="status"><span className="wt-dot" aria-hidden="true" /> live · every {LIVE_MS / 1000} s</span>}
      </div>

      {error && <div className="cs-msg cs-msg-err">Traffic feed error: {String(error)}</div>}
      {range === "custom" && !applied && <div className="cs-empty">Pick a start and end time and press Apply.</div>}
      {d && !d.has_data && <div className="cs-msg wv-warn" role="status">{d.hint || "No traffic has been recorded yet."}</div>}

      {d && (
        <>
          <div className="wt-kpis">
            <Kpi label="Requests" value={fmtNum(k.requests)} sub={`${(k.requests / Math.max(1, (new Date(d.range.to) - new Date(d.range.from)) / 1000)).toFixed(2)} req/s avg`} delta={trend(k.requests, pv.requests)} />
            <Kpi label="Blocked" value={fmtNum(k.blocked)} sub={`${pct(k.blocked, k.requests)} · ${fmtNum(k.rate_limited)} rate-limited · ${fmtNum(k.monitored)} monitored`} delta={trend(k.blocked, pv.blocked)} tone="wt-bad" />
            <Kpi label="Bots" value={fmtNum(k.bots)} sub={`${pct(k.bots, k.requests)} · ${fmtNum(k.bots_good)} crawlers · ${fmtNum(k.bots_automation)} automation`} delta={trend(k.bots, pv.bots)} />
            <Kpi label="Errors" value={fmtNum(k.errors)} sub={`${fmtNum(k.s4xx)} 4xx · ${fmtNum(k.s5xx)} 5xx (${pct(k.s5xx, k.requests)})`} delta={trend(k.errors, pv.errors)} tone={k.s5xx ? "wt-warn" : ""} />
            <Kpi label="Data sent" value={fmtBytes(k.bytes_out)} sub={`received ${fmtBytes(k.bytes_in)}`} delta={trend(k.bytes_out, pv.bytes_out)} />
            <Kpi label="Response time p95" value={fmtMs(k.rt_p95)} sub={`p50 ${fmtMs(k.rt_p50)} · p99 ${fmtMs(k.rt_p99)} · origin p95 ${fmtMs(k.up_p95)}`} delta={trend(k.rt_p95, pv.rt_p95)} />
            <Kpi label="Open connections" value={fmtNum((d.gateways || []).filter((g) => g.online).reduce((a, g) => a + (g.active_connections || 0), 0))}
              sub={`${(d.gateways || []).filter((g) => g.online).length} of ${(d.gateways || []).length} gateway(s) online · now`} />
          </div>

          <div className="wt-grid">
            <ChartCard title="Requests" sub={`per ${step >= 3600 ? `${step / 3600} h` : `${step / 60} min`}`} empty={empty}>
              <AreaChart data={series} margin={{ top: 8, right: 12, bottom: 0, left: -12 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />
                <XAxis dataKey="label" tick={AX} interval="preserveStartEnd" minTickGap={24} />
                <YAxis tick={AX} allowDecimals={false} />
                <Tooltip contentStyle={TIP} />
                <Legend wrapperStyle={{ fontSize: 12 }} />
                <Area type="monotone" dataKey="requests" name="all requests" stroke="var(--accent)" fill="var(--accent-soft)" strokeWidth={2} />
                <Area type="monotone" dataKey="monitored" name="monitored" stroke="var(--warning)" fill="none" strokeWidth={2} />
                <Area type="monotone" dataKey="blocked" name="blocked" stroke="var(--danger)" fill="var(--danger-soft)" strokeWidth={2} />
              </AreaChart>
            </ChartCard>
            <ChartCard title="Bots and humans" empty={empty}>
              <AreaChart data={series} margin={{ top: 8, right: 12, bottom: 0, left: -12 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />
                <XAxis dataKey="label" tick={AX} interval="preserveStartEnd" minTickGap={24} />
                <YAxis tick={AX} allowDecimals={false} />
                <Tooltip contentStyle={TIP} />
                <Legend wrapperStyle={{ fontSize: 12 }} />
                <Area type="monotone" stackId="b" dataKey="humans" name="humans" stroke="var(--accent)" fill="var(--accent-soft)" strokeWidth={2} />
                <Area type="monotone" stackId="b" dataKey="bots_good" name="crawlers" stroke="var(--muted)" fill="var(--sunken)" strokeWidth={2} />
                <Area type="monotone" stackId="b" dataKey="bots_automation" name="automation" stroke="var(--warning)" fill="var(--warning-soft)" strokeWidth={2} />
              </AreaChart>
            </ChartCard>
            <ChartCard title="Responses by status" empty={empty}>
              <BarChart data={series} margin={{ top: 8, right: 12, bottom: 0, left: -12 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />
                <XAxis dataKey="label" tick={AX} interval="preserveStartEnd" minTickGap={24} />
                <YAxis tick={AX} allowDecimals={false} />
                <Tooltip contentStyle={TIP} cursor={{ fill: "var(--sunken)" }} />
                <Legend wrapperStyle={{ fontSize: 12 }} />
                <Bar stackId="s" dataKey="s2xx" name="2xx" fill="var(--success)" />
                <Bar stackId="s" dataKey="s3xx" name="3xx" fill="var(--accent)" />
                <Bar stackId="s" dataKey="s4xx" name="4xx" fill="var(--warning)" />
                <Bar stackId="s" dataKey="s5xx" name="5xx" fill="var(--danger)" radius={[3, 3, 0, 0]} />
              </BarChart>
            </ChartCard>
            <ChartCard title="Bandwidth" empty={empty}>
              <AreaChart data={series} margin={{ top: 8, right: 12, bottom: 0, left: 6 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />
                <XAxis dataKey="label" tick={AX} interval="preserveStartEnd" minTickGap={24} />
                <YAxis tick={AX} tickFormatter={fmtBytes} width={64} />
                <Tooltip contentStyle={TIP} formatter={(v) => fmtBytes(v)} />
                <Legend wrapperStyle={{ fontSize: 12 }} />
                <Area type="monotone" dataKey="bytes_out" name="sent to clients" stroke="var(--accent)" fill="var(--accent-soft)" strokeWidth={2} />
                <Area type="monotone" dataKey="bytes_in" name="received" stroke="var(--muted)" fill="none" strokeWidth={2} />
              </AreaChart>
            </ChartCard>
            <ChartCard title="Response time" sub="from the gateway's histogram" empty={empty}>
              <LineChart data={series} margin={{ top: 8, right: 12, bottom: 0, left: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />
                <XAxis dataKey="label" tick={AX} interval="preserveStartEnd" minTickGap={24} />
                <YAxis tick={AX} tickFormatter={fmtMs} width={56} />
                <Tooltip contentStyle={TIP} formatter={(v) => fmtMs(v)} />
                <Legend wrapperStyle={{ fontSize: 12 }} />
                <Line type="monotone" dataKey="rt_p50" name="p50" stroke="var(--accent)" strokeWidth={2} dot={false} connectNulls />
                <Line type="monotone" dataKey="rt_p95" name="p95" stroke="var(--warning)" strokeWidth={2} dot={false} connectNulls />
                <Line type="monotone" dataKey="rt_p99" name="p99" stroke="var(--danger)" strokeWidth={2} dot={false} connectNulls />
                <Line type="monotone" dataKey="up_p95" name="origin p95" stroke="var(--muted)" strokeWidth={2} strokeDasharray="4 3" dot={false} connectNulls />
              </LineChart>
            </ChartCard>
          </div>

          <div className="wt-tops">
            <TopList title="Top paths" keyLabel="Path" rows={d.top.paths} total={k.requests} />
            <TopList title="Top countries" keyLabel="Country" rows={d.top.countries.map((c) => ({ ...c, key: c.key === "??" ? "unknown (no GeoIP)" : c.key }))} total={k.requests} />
            <TopList title="Status codes" keyLabel="Status" rows={d.top.status} total={k.requests} />
            <div className="cs-card wt-top">
              <h3>Sites</h3>
              {d.top.sites.length === 0 ? <div className="cs-empty">Nothing yet.</div> : (
                <table className="cs-table wt-top-table">
                  <thead><tr><th>Site</th><th className="num">Requests</th><th className="num">Blocked</th><th className="num">Sent</th></tr></thead>
                  <tbody>{d.top.sites.map((s) => (
                    <tr key={s.site_id}><td className="wt-key">
                      <button type="button" className="wt-link" onClick={() => setSiteId(String(s.site_id))}>{s.hostname}</button></td>
                      <td className="num">{fmtNum(s.requests)}</td><td className="num">{fmtNum(s.blocked)}</td><td className="num">{fmtBytes(s.bytes_out)}</td></tr>
                  ))}</tbody>
                </table>
              )}
            </div>
          </div>

          <div className="cs-card">
            <div className="cs-row"><h3><LuActivity aria-hidden="true" /> Data table</h3>
              <button type="button" className="cs-btn" aria-expanded={showTable} onClick={() => setShowTable(!showTable)}>{showTable ? "Hide" : "Show"}</button></div>
            {showTable && (
              <div className="cs-table-wrap">
                <table className="cs-table">
                  <thead><tr><th>Time</th><th className="num">Requests</th><th className="num">Blocked</th><th className="num">Bots</th>
                    <th className="num">4xx</th><th className="num">5xx</th><th className="num">Sent</th><th className="num">p95</th></tr></thead>
                  <tbody>{series.map((p) => (
                    <tr key={p.t}><td>{new Date(p.t).toLocaleString("en-IN")}</td><td className="num">{fmtNum(p.requests)}</td>
                      <td className="num">{fmtNum(p.blocked)}</td><td className="num">{fmtNum(p.bots_good + p.bots_automation)}</td>
                      <td className="num">{fmtNum(p.s4xx)}</td><td className="num">{fmtNum(p.s5xx)}</td><td className="num">{fmtBytes(p.bytes_out)}</td>
                      <td className="num">{fmtMs(p.rt_p95)}</td></tr>
                  ))}</tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
