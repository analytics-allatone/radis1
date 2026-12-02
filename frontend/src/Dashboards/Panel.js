/** Panel renderers — one component per visualisation. Each receives {panel, result} where result is the query
    engine's answer for the panel ({series, rows, unit, error}). */
import React from "react";
import { Link } from "react-router-dom";
import { ComposedChart, Line, Area, Bar, BarChart, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid, Legend, ReferenceLine, PieChart, Pie, Cell } from "recharts";

import { seriesToRows, reduceSeries, thresholdColor, fmtValue, legendStats, heatmapCells, drillLink, TONE_COLORS } from "./dashboardModel";

const PALETTE = ["#2563eb", "#16a34a", "#d97706", "#7c3aed", "#dc2626", "#0e9db8", "#ec407a", "#64748b", "#84cc16", "#f97316"];
const TIP = { fontSize: 12, background: "var(--surface)", border: "1px solid var(--border-strong)", borderRadius: 8, color: "var(--text)" };
const tick = (t, rows) => {
  const d = new Date(t);
  const span = rows.length > 1 ? new Date(rows[rows.length - 1].t) - new Date(rows[0].t) : 0;
  return span > 3 * 86400e3 ? d.toLocaleDateString("en-IN", { day: "2-digit", month: "short" }) : `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
};

export function Empty({ children }) { return <div className="db-empty">{children}</div>; }

function Sparkline({ points, color }) {
  const vals = points.map((p) => p[1]).filter((v) => v != null);
  if (vals.length < 2) return null;
  const min = Math.min(...vals); const max = Math.max(...vals);
  const pts = vals.map((v, i) => `${(i / (vals.length - 1)) * 200},${36 - ((v - min) / (max - min || 1)) * 32 - 2}`).join(" ");
  return <svg className="db-spark" viewBox="0 0 200 36" preserveAspectRatio="none" aria-hidden="true"><polyline fill="none" stroke={color} strokeWidth="2" points={pts} /></svg>;
}

export function TimeSeries({ panel, result, big = false }) {
  const o = panel.options || {};
  const series = result?.series || [];
  if (!series.length) return <Empty>{result?.error || "No data for this query in the time range."}</Empty>;
  const rows = seriesToRows(series);
  const kind = panel.type === "area" || o.fill ? "area" : panel.type === "bars" ? "bar" : "line";
  const stats = legendStats(series);
  return (
    <div className="db-ts">
      <ResponsiveContainer width="100%" height="100%" minHeight={100}>
        <ComposedChart data={rows} margin={{ top: 6, right: 8, bottom: 0, left: 0 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />
          <XAxis dataKey="t" tickFormatter={(t) => tick(t, rows)} tick={{ fontSize: 11, fill: "var(--muted)" }} minTickGap={40} />
          <YAxis tick={{ fontSize: 11, fill: "var(--muted)" }} tickFormatter={(v) => fmtValue(v, o.unit, 0)} width={58} domain={[o.min ?? "auto", o.max ?? "auto"]} />
          <Tooltip contentStyle={TIP} labelFormatter={(l) => new Date(l).toLocaleString("en-IN")} formatter={(v, n) => [fmtValue(v, o.unit, o.decimals ?? 1), n]} />
          {o.legend !== false && series.length > 1 && !big && <Legend wrapperStyle={{ fontSize: 11 }} />}
          {(o.thresholds || []).map((t, i) => <ReferenceLine key={i} y={t.value} stroke={TONE_COLORS[t.color] || t.color || "var(--danger)"} strokeDasharray="4 4" />)}
          {series.map((s, i) => {
            const c = PALETTE[i % PALETTE.length];
            if (kind === "bar") return <Bar key={s.name} dataKey={s.name} fill={c} stackId={o.stack ? "a" : undefined} isAnimationActive={false} />;
            if (kind === "area") return <Area key={s.name} dataKey={s.name} stroke={c} fill={c} fillOpacity={0.18} stackId={o.stack ? "a" : undefined} type="monotone" dot={false} connectNulls={o.nulls === "connect"} isAnimationActive={false} />;
            return <Line key={s.name} dataKey={s.name} stroke={c} strokeWidth={1.8} type="monotone" dot={false} connectNulls={o.nulls === "connect"} isAnimationActive={false} />;
          })}
        </ComposedChart>
      </ResponsiveContainer>
      {big && (
        <table className="db-legend-table"><thead><tr><th>Series</th><th>Min</th><th>Max</th><th>Avg</th><th>Last</th></tr></thead>
          <tbody>{stats.map((s, i) => { const link = drillLink(series[i].labels, panel.query?.source); return (
            <tr key={s.name}><td><i style={{ background: PALETTE[i % PALETTE.length] }} /> {link ? <Link to={link}>{s.name}</Link> : s.name}</td><td>{fmtValue(s.min, o.unit)}</td><td>{fmtValue(s.max, o.unit)}</td><td>{fmtValue(s.avg, o.unit)}</td><td>{fmtValue(s.last, o.unit)}</td></tr>); })}</tbody></table>
      )}
    </div>
  );
}

export function Stat({ panel, result }) {
  const o = panel.options || {};
  const series = result?.series || [];
  if (!series.length) return <Empty>{result?.error || "No data."}</Empty>;
  const how = o.reduce || "last";
  const total = series.length === 1 ? reduceSeries(series[0].points, how) : series.reduce((s, x) => s + (reduceSeries(x.points, how) || 0), 0);
  const color = thresholdColor(total, o.thresholds, "accent");
  const sub = series.length > 1 ? series.slice(0, 4).map((s) => `${s.name} ${fmtValue(reduceSeries(s.points, how), o.unit, o.decimals ?? 0)}`).join(" · ") : o.sub;
  return (
    <div className="db-stat">
      <div className="db-stat-value" style={{ color }}>{fmtValue(total, o.unit, o.decimals ?? 0)}</div>
      {sub && <div className="db-stat-sub">{sub}</div>}
      {o.sparkline !== false && series.length === 1 && <Sparkline points={series[0].points} color={color} />}
    </div>
  );
}

export function Gauge({ panel, result }) {
  const o = panel.options || {};
  const series = result?.series || [];
  if (!series.length) return <Empty>{result?.error || "No data."}</Empty>;
  const v = reduceSeries(series[0].points, o.reduce || "last");
  const min = o.min ?? 0; const max = o.max ?? 100;
  const pct = Math.max(0, Math.min(1, ((v ?? min) - min) / (max - min || 1)));
  const color = thresholdColor(v, o.thresholds, "success");
  const r = 54; const c = Math.PI * r;
  return (
    <div className="db-gauge">
      <svg viewBox="0 0 140 80" aria-label={`${panel.title} ${fmtValue(v, o.unit)}`}>
        <path d="M16,72 A54,54 0 0 1 124,72" fill="none" stroke="var(--border)" strokeWidth="12" strokeLinecap="round" />
        <path d="M16,72 A54,54 0 0 1 124,72" fill="none" stroke={color} strokeWidth="12" strokeLinecap="round" strokeDasharray={`${c * pct} ${c}`} />
        <text x="70" y="66" textAnchor="middle" fontSize="20" fontWeight="700" fill="var(--text)">{fmtValue(v, o.unit, o.decimals ?? 0)}</text>
      </svg>
      <div className="db-stat-sub">{fmtValue(min, o.unit, 0)} – {fmtValue(max, o.unit, 0)}</div>
    </div>
  );
}

export function BarPanel({ panel, result }) {
  const o = panel.options || {};
  const series = result?.series || [];
  if (!series.length) return <Empty>{result?.error || "No data."}</Empty>;
  const data = series.map((s, i) => ({ name: s.name, value: reduceSeries(s.points, o.reduce || "sum"), fill: PALETTE[i % PALETTE.length] }));
  return (
    <ResponsiveContainer width="100%" height="100%" minHeight={100}>
      <BarChart data={data} layout="vertical" margin={{ top: 4, right: 12, bottom: 0, left: 8 }}>
        <XAxis type="number" tick={{ fontSize: 11, fill: "var(--muted)" }} tickFormatter={(v) => fmtValue(v, o.unit, 0)} />
        <YAxis type="category" dataKey="name" width={110} tick={{ fontSize: 11, fill: "var(--muted)" }} />
        <Tooltip contentStyle={TIP} formatter={(v) => [fmtValue(v, o.unit), "value"]} />
        <Bar dataKey="value" isAnimationActive={false}>{data.map((d, i) => <Cell key={i} fill={thresholdColor(d.value, o.thresholds, "accent") === TONE_COLORS.accent ? d.fill : thresholdColor(d.value, o.thresholds, "accent")} />)}</Bar>
      </BarChart>
    </ResponsiveContainer>
  );
}

export function PiePanel({ panel, result }) {
  const o = panel.options || {};
  const series = result?.series || [];
  if (!series.length) return <Empty>{result?.error || "No data."}</Empty>;
  const data = series.map((s) => ({ name: s.name, value: Math.abs(reduceSeries(s.points, o.reduce || "sum") || 0) })).filter((d) => d.value > 0);
  return (
    <ResponsiveContainer width="100%" height="100%" minHeight={100}>
      <PieChart><Pie data={data} dataKey="value" nameKey="name" innerRadius="50%" outerRadius="80%" isAnimationActive={false}>{data.map((d, i) => <Cell key={i} fill={PALETTE[i % PALETTE.length]} />)}</Pie>
        <Tooltip contentStyle={TIP} formatter={(v) => [fmtValue(v, o.unit), "value"]} /><Legend wrapperStyle={{ fontSize: 11 }} /></PieChart>
    </ResponsiveContainer>
  );
}

export function TablePanel({ panel, result }) {
  const o = panel.options || {};
  const rows = result?.rows;
  if (rows) {
    if (!rows.length) return <Empty>{result?.error || "No rows."}</Empty>;
    const cols = o.columns?.length ? o.columns : Object.keys(rows[0]).filter((k) => k !== "id" && k !== "detail" && k !== "tone").slice(0, 8);
    return (
      <div className="db-table-wrap"><table className="db-table"><thead><tr>{cols.map((c) => <th key={c}>{c.replace(/_/g, " ")}</th>)}</tr></thead>
        <tbody>{rows.slice(0, 200).map((r, i) => <tr key={r.id || i}>{cols.map((c) => <td key={c} className={c === "severity" ? `sev-${r[c]}` : ""}>{c.endsWith("_seen") || c === "at" || c === "ts" ? (r[c] ? new Date(r[c]).toLocaleString("en-IN", { dateStyle: "short", timeStyle: "short" }) : "") : typeof r[c] === "number" ? fmtValue(r[c], o.unit) : String(r[c] ?? "")}</td>)}</tr>)}</tbody></table></div>
    );
  }
  const series = result?.series || [];
  if (!series.length) return <Empty>{result?.error || "No data."}</Empty>;
  const stats = legendStats(series);
  return (
    <div className="db-table-wrap"><table className="db-table"><thead><tr><th>Series</th><th>Min</th><th>Max</th><th>Avg</th><th>Last</th></tr></thead>
      <tbody>{stats.map((s, i) => (<tr key={s.name}><td>{(() => { const l = drillLink(series[i].labels, panel.query?.source); return l ? <Link to={l}>{s.name}</Link> : s.name; })()}</td>
        <td>{fmtValue(s.min, o.unit)}</td><td>{fmtValue(s.max, o.unit)}</td><td>{fmtValue(s.avg, o.unit)}</td><td style={{ color: thresholdColor(s.last, o.thresholds, "muted") === TONE_COLORS.muted ? undefined : thresholdColor(s.last, o.thresholds) }}>{fmtValue(s.last, o.unit)}</td></tr>))}</tbody></table></div>
  );
}

export function Heatmap({ panel, result }) {
  const o = panel.options || {};
  const s = result?.series?.[0];
  if (!s) return <Empty>{result?.error || "No data."}</Empty>;
  const cells = heatmapCells(s.points);
  const max = Math.max(1, ...cells.map((c) => c.value));
  const days = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
  return (
    <svg className="db-heat" viewBox="0 0 26 8.4" preserveAspectRatio="none" aria-label={`${panel.title} heatmap`}>
      {cells.map((c) => <rect key={`${c.day}-${c.hour}`} x={1.5 + c.hour} y={0.2 + c.day * 1.15} width="0.95" height="1.05" fill="var(--accent)" fillOpacity={0.15 + 0.85 * c.value / max}><title>{`${days[c.day]} ${c.hour}:00 — ${fmtValue(c.value, o.unit)}`}</title></rect>)}
      {days.map((d, i) => <text key={d} x="0" y={1.05 + i * 1.15} fontSize="0.7" fill="var(--muted)">{d}</text>)}
    </svg>
  );
}

export function StatusGrid({ panel, result }) {
  const rows = result?.rows;
  if (!rows?.length) return <Empty>{result?.error || "No resources."}</Empty>;
  return (
    <div className="db-status">
      {rows.slice(0, 120).map((r) => (
        <Link key={r.id || r.resource_id} to={`/app/cloud-monitoring?tab=resource&res=${r.id}`} className={`db-status-cell ${r.tone || "muted"}`} title={`${r.name}: ${r.state}${r.cpu != null ? ` · CPU ${Math.round(r.cpu)}%` : ""}`}>{String(r.name).slice(0, 12)}</Link>))}
      <div className="db-status-legend">{panel.options?.legend || "green running · amber CPU > 80% · red stopped unexpectedly · grey stopped"}</div>
    </div>
  );
}

export function TextPanel({ panel }) {
  const text = panel.options?.text || "";
  const html = text.split("\n").map((l) => l.replace(/^### (.*)$/, "<h4>$1</h4>").replace(/^## (.*)$/, "<h3>$1</h3>").replace(/^# (.*)$/, "<h2>$1</h2>").replace(/\*\*(.+?)\*\*/g, "<b>$1</b>").replace(/`(.+?)`/g, "<code>$1</code>").replace(/^- (.*)$/, "• $1")).join("<br/>");
  // eslint-disable-next-line react/no-danger
  return <div className="db-text" dangerouslySetInnerHTML={{ __html: html.replace(/<(?!\/?(b|code|h2|h3|h4|br)\b)[^>]*>/g, "") }} />;
}

export function EventsPanel({ panel, result }) {
  const rows = result?.rows;
  if (!rows?.length) return <Empty>{result?.error || "No alerts in the window."}</Empty>;
  return (
    <ul className="db-events">{rows.slice(0, 50).map((r) => (
      <li key={r.id}><span className="db-mono">{r.last_seen ? new Date(r.last_seen).toLocaleTimeString("en-IN", { hour: "2-digit", minute: "2-digit" }) : ""}</span>
        <Link to={`/app/events?alert=${r.id}`}>{r.rule_id}</Link> <span className="db-muted">{r.agent_name} · {r.entity}</span> <span className={`db-pill sev-${r.severity}`}>{r.severity >= 4 ? "high" : r.severity === 3 ? "medium" : "low"}</span></li>))}</ul>
  );
}

export const RENDERERS = { timeseries: TimeSeries, area: TimeSeries, bars: TimeSeries, stat: Stat, gauge: Gauge, bar: BarPanel, pie: PiePanel, table: TablePanel, heatmap: Heatmap, status: StatusGrid, text: TextPanel, events: EventsPanel };

export default function Panel({ panel, result, big = false }) {
  const R = RENDERERS[panel.type] || TimeSeries;
  return <R panel={panel} result={result} big={big} />;
}
