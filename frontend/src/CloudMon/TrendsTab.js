/** Trends tab: range / scope / group-by; tiles (spend growth + projection, compute footprint now → 1 y, storage growth +
    quota date, peak-CPU slope + date it crosses 80%); charts with dashed forecast (monthly spend by group, resources
    over time, fleet CPU avg / p95); the Insights list (each convertible into CLOUD-CAPACITY-FORECAST). */
import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { LuDownload, LuLayoutDashboard } from "react-icons/lu";

import api from "../api/api";
import { Q, errText, Kpi, Empty, SeriesChart, PALETTE } from "./CloudMonParts";
import { fmtMoney, fmtBytes, chartRows } from "./cloudmonFormat";
import AddToDashboard from "./AddToDashboard";

export default function TrendsTab({ accounts, openResource }) {
  const [range, setRange] = useState("90d");
  const [scope, setScope] = useState("");
  const [groupBy, setGroupBy] = useState("provider");
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const [addPanel, setAddPanel] = useState(null);
  useEffect(() => {
    api.get("/cloudmon/trends", { ...Q, params: { range, scope: scope || undefined, group_by: groupBy } }).then((r) => setD(r.data?.data)).catch((e) => setErr(errText(e)));
  }, [range, scope, groupBy]);
  const t = d?.tiles;
  const cur = t?.spend?.currency;
  const spendRows = d ? (() => {
    const groups = Object.keys(d.spend.series);
    const rows = d.spend.months.map((mo, i) => { const r = { t: `${mo}-01T00:00:00Z` }; groups.forEach((g) => { r[g] = d.spend.series[g][i]; }); return r; });
    if (rows.length) groups.forEach((g) => { rows[rows.length - 1][`${g}__f`] = rows[rows.length - 1][g]; });
    d.spend.forecast_months.forEach((mo, i) => { const r = { t: `${mo}-01T00:00:00Z` }; groups.forEach((g) => { r[`${g}__f`] = d.spend.forecast[g]?.[i] ?? null; }); rows.push(r); });
    return { rows, series: groups.map((g, i) => ({ key: g, label: g, unit: "currency", color: PALETTE[i % PALETTE.length] })) };
  })() : null;
  const resRows = d ? chartRows(d.resources.buckets, d.resources.series) : [];
  const cpuRows = d ? chartRows(d.cpu.buckets, { avg: d.cpu.avg, p95: d.cpu.p95 }, d.cpu.forecast_buckets?.length ? { p95: { buckets: d.cpu.forecast_buckets, values: d.cpu.forecast_p95 } } : {}) : [];
  const dateOf = (iso) => (iso ? new Date(iso).toLocaleDateString("en-IN", { month: "short", year: "numeric" }) : null);
  return (
    <>
      <div className="cm-toolbar">
        <select value={range} onChange={(e) => setRange(e.target.value)} aria-label="Range">{[["7d", "7 days"], ["30d", "30 days"], ["90d", "90 days"], ["1y", "1 year"], ["2y", "2 years"]].map(([k, l]) => <option key={k} value={k}>Range: {l}</option>)}</select>
        <select value={scope} onChange={(e) => setScope(e.target.value)} aria-label="Scope"><option value="">Scope: all accounts</option>{accounts.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select>
        <select value={groupBy} onChange={(e) => setGroupBy(e.target.value)} aria-label="Group by"><option value="provider">Group by: provider</option><option value="account">account</option><option value="region">region</option></select>
        <span className="cm-muted">dashed = forecast (same linear forecast as Database health → Trends)</span>
        <span className="cm-right">
          <button type="button" className="cs-btn" onClick={() => setAddPanel({ title: "Fleet CPU p95", type: "timeseries", query: { source: "cloud", metric: "cpu_percent", agg: "p95", filters: { resource_type: "instance" } }, options: { unit: "%", thresholds: [{ value: 80, color: "danger" }] } })}><LuLayoutDashboard aria-hidden="true" /> Add to dashboard</button>
          <a className="cs-btn" href={`/api/v1/cloudmon/costs/export.csv?period=month&by=service`} download><LuDownload aria-hidden="true" /> Export CSV</a></span>
      </div>
      {err && <div className="cs-msg cs-msg-err">{err}</div>}
      {d && !d.has_data && <Empty>{accounts.length ? "Trends need a few days of metrics and cost rows — they build up as the collector runs." : "Connect a cloud account first."}</Empty>}
      {t && (
        <div className="cm-kpis">
          <Kpi title="Spend growth" value={t.spend.growth_pct_per_month != null ? `${t.spend.growth_pct_per_month > 0 ? "+" : ""}${t.spend.growth_pct_per_month}% / month` : "—"} sub={t.spend.now != null ? `${fmtMoney(t.spend.now, cur)} this month${t.spend.projected_6m != null ? ` → projected ${fmtMoney(t.spend.projected_6m, cur)} in 6 months` : ""}` : "needs 3 months of cost"} tone={t.spend.growth_pct_per_month > 5 ? "warning" : undefined} />
          <Kpi title="Compute footprint" value={t.footprint.in_1y != null ? `${t.footprint.now} → ${t.footprint.in_1y}` : String(t.footprint.now)} sub={t.footprint.in_1y != null ? `instances now → projected in 1 year (${t.footprint.in_1y - t.footprint.now >= 0 ? "+" : ""}${t.footprint.in_1y - t.footprint.now})` : "instances now"} />
          <Kpi title="Storage used" value={t.storage.bytes != null ? fmtBytes(t.storage.bytes) : "—"} sub={t.storage.per_month_bytes != null ? `${t.storage.per_month_bytes >= 0 ? "+" : ""}${fmtBytes(t.storage.per_month_bytes)}/month${t.storage.quota_date ? ` · 90% of quota ${dateOf(t.storage.quota_date)}` : t.storage.quota_bytes ? "" : " · set a quota on the account to get the date"}` : "object storage metrics not collected yet"} tone={t.storage.quota_date ? "warning" : undefined} />
          <Kpi title="Peak CPU trend" value={t.peak_cpu.slope_pts_per_month != null ? `${t.peak_cpu.slope_pts_per_month > 0 ? "↑" : "↓"} ${Math.abs(t.peak_cpu.slope_pts_per_month)} pts/month` : "—"} sub={t.peak_cpu.top ? `${t.peak_cpu.top}${t.peak_cpu.cross_date ? ` crosses 80% daily from ~${dateOf(t.peak_cpu.cross_date)}` : " rising"}` : "no instance with a rising peak"} tone={t.peak_cpu.cross_date ? "warning" : undefined} />
        </div>
      )}
      {d && (
        <div className="cm-grid-2">
          <div className="cs-card"><h2>Monthly spend by {groupBy} — with 6-month forecast</h2>{spendRows?.rows.length ? <SeriesChart rows={spendRows.rows} series={spendRows.series} unit="currency" height={200} /> : <Empty>No cost rows yet.</Empty>}</div>
          <div className="cs-card"><h2>Resources over time</h2><SeriesChart rows={resRows} series={[{ key: "instance", label: "instances" }, { key: "volume", label: "volumes / disks", color: "#7c3aed" }, { key: "bucket", label: "buckets", color: "#16a34a" }, { key: "db", label: "databases", color: "#d97706" }]} height={200} /></div>
          <div className="cs-card"><h2>Utilisation trend — fleet CPU average and p95 (dashed = forecast)</h2><SeriesChart rows={cpuRows} series={[{ key: "p95", label: "CPU p95", color: "#dc2626", unit: "%" }, { key: "avg", label: "CPU average", color: "#2563eb", unit: "%" }]} threshold={80} height={200} yDomain={[0, 100]} /></div>
          <div className="cs-card"><h2>Insights from the trend</h2>
            {!d.insights?.length ? <Empty>No insight yet — insights appear once a fit has at least a week of daily data (capacity date, storage date, cost driver, idle resources).</Empty> : (
              <ul className="cm-timeline">{d.insights.map((i, k) => (
                <li key={k} className="cm-insight"><span className="cm-mono">{i.kind}</span><span className={`cm-dot ${i.tone === "bad" ? "danger" : i.tone === "warn" ? "warning" : i.tone === "info" ? "info" : ""}`} />
                  <span>{i.text}{i.resource && <> <button type="button" className="cm-link" onClick={() => api.get("/cloudmon/inventory", { ...Q, params: { q: i.name } }).then((r) => { const row = r.data?.data?.resources?.[0]; if (row) openResource(row.id); })}>open</button></>}
                    {i.rule && <> · <Link className="cm-link" to="/app/policies?rule=CLOUD-CAPACITY-FORECAST">rule {i.rule}</Link>{i.days_away != null ? ` (fires when < N days away; now ${i.days_away} d)` : ""}</>}</span></li>))}
                <li><span className="cm-mono">alert</span><span className="cm-dot" /><span>Each insight can become a rule: <b>CLOUD-CAPACITY-FORECAST</b> fires when a projected limit is less than N days away (default 30, Policies → Detection rules).</span></li>
              </ul>)}</div>
        </div>
      )}
      {addPanel && <AddToDashboard panel={addPanel} onClose={() => setAddPanel(null)} />}
    </>
  );
}
