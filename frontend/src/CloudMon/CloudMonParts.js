/** Small building blocks shared by the Cloud monitoring tabs. */
import React from "react";
import { ComposedChart, Line, Bar, Area, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid, ReferenceLine, Legend } from "recharts";

import { fmtMetric, toneOf } from "./cloudmonFormat";

export const Q = { skipGlobalLoader: true };
export const errText = (e) => {
  const d = e?.response?.data?.detail;
  if (Array.isArray(d)) return d.map((x) => x.msg || JSON.stringify(x)).join("; ");
  return d || e?.message || String(e);
};
export const PALETTE = ["#2563eb", "#16a34a", "#d97706", "#7c3aed", "#dc2626", "#0e9db8", "#ec407a", "#64748b"];
const TIP = { fontSize: 12, background: "var(--surface)", border: "1px solid var(--border-strong)", borderRadius: 8, color: "var(--text)" };

export function Kpi({ title, value, sub, tone }) {
  return (
    <div className="cs-card cm-kpi">
      <div className="t">{title}</div>
      <div className={`v ${tone ? `cm-tone-${tone}` : ""}`}>{value ?? "—"}</div>
      {sub && <div className="d">{sub}</div>}
    </div>
  );
}

export function Pill({ status, tone, children }) {
  return <span className={`cm-pill ${tone || toneOf(status)}`}>{children ?? status}</span>;
}

export function Timeline({ items, empty = "Nothing in this window." }) {
  if (!items?.length) return <div className="cs-empty">{empty}</div>;
  return (
    <ul className="cm-timeline">
      {items.map((it, i) => (
        <li key={it.id || i}>
          <span className="cm-mono">{it.when}</span>
          <span className={`cm-dot ${it.tone || ""}`} />
          <span>{it.text}{it.action && <> · {it.action}</>}</span>
        </li>
      ))}
    </ul>
  );
}

export function Confirm({ text, action, onYes, onNo, danger = true }) {
  return (
    <div className="cs-msg cs-msg-err" role="alertdialog" aria-label="Confirm" style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
      <span>{text}</span>
      <button type="button" className={`cs-btn ${danger ? "cs-btn-danger" : "cs-btn-primary"}`} onClick={onYes}>{action}</button>
      <button type="button" className="cs-btn" onClick={onNo}>Cancel</button>
    </div>
  );
}

export function Empty({ children }) {
  return <div className="cs-empty">{children}</div>;
}

const fmtTick = (t, span) => {
  const d = new Date(t);
  if (span > 3 * 86400e3) return d.toLocaleDateString("en-IN", { day: "2-digit", month: "short" });
  return `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
};

/**
 * One time chart: rows [{t, <key>…, <key>__f (forecast)}], series [{key, label, unit, color, kind: line|area|bar}],
 * optional threshold line. Forecast keys are drawn dashed.
 */
export function SeriesChart({ rows, series, unit, threshold, height = 180, stacked = false, legend = true, yDomain }) {
  if (!rows?.length) return <Empty>No data points in this window.</Empty>;
  const span = new Date(rows[rows.length - 1].t) - new Date(rows[0].t);
  const u = unit || series[0]?.unit;
  return (
    <ResponsiveContainer width="100%" height={height}>
      <ComposedChart data={rows} margin={{ top: 8, right: 10, bottom: 0, left: 0 }}>
        <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />
        <XAxis dataKey="t" tickFormatter={(t) => fmtTick(t, span)} tick={{ fontSize: 11, fill: "var(--muted)" }} minTickGap={48} />
        <YAxis tick={{ fontSize: 11, fill: "var(--muted)" }} tickFormatter={(v) => fmtMetric(v, u)} width={64} domain={yDomain || ["auto", "auto"]} />
        <Tooltip contentStyle={TIP} labelFormatter={(l) => new Date(l).toLocaleString("en-IN")} formatter={(v, n) => [fmtMetric(v, u), String(n).replace("__f", " (forecast)")]} />
        {legend && series.length > 1 && <Legend wrapperStyle={{ fontSize: 11 }} />}
        {threshold != null && <ReferenceLine y={threshold} stroke="var(--danger)" strokeDasharray="4 4" />}
        {series.map((s, i) => {
          const color = s.color || PALETTE[i % PALETTE.length];
          if (s.kind === "bar") return <Bar key={s.key} dataKey={s.key} name={s.label || s.key} fill={color} stackId={stacked ? "a" : undefined} isAnimationActive={false} />;
          if (s.kind === "area") return <Area key={s.key} dataKey={s.key} name={s.label || s.key} stroke={color} fill={color} fillOpacity={0.18} stackId={stacked ? "a" : undefined} type="monotone" dot={false} connectNulls isAnimationActive={false} />;
          return <Line key={s.key} dataKey={s.key} name={s.label || s.key} stroke={color} strokeWidth={1.8} type="monotone" dot={false} connectNulls isAnimationActive={false} />;
        })}
        {series.map((s, i) => (rows.some((r) => r[`${s.key}__f`] != null)
          ? <Line key={`${s.key}__f`} dataKey={`${s.key}__f`} name={`${s.label || s.key}__f`} stroke={s.color || PALETTE[i % PALETTE.length]} strokeWidth={1.8} strokeDasharray="6 5" type="monotone" dot={false} connectNulls isAnimationActive={false} legendType="none" />
          : null))}
      </ComposedChart>
    </ResponsiveContainer>
  );
}
