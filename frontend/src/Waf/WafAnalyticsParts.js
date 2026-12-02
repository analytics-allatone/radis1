/**
 * Building blocks of the WAF analytics dashboards (Cloudflare-style):
 *   <Kpi>        a tile: label, value, change vs the previous period, sparkline
 *   <ChartCard>  a titled chart with a legend line of totals
 *   <BarList>    "top N" rows with proportional bars; every row is clickable → details
 *                (v9.6.1, onDetail) or filter (onFilter); the filter icon always filters;
 *                IPs / countries / paths also offer Block (existing /waf/block containment)
 *   A <Kpi> with onOpen is a button: it opens the metric's click-through (v9.6.1).
 */
import React, { useState } from "react";
import { AreaChart, Area, ResponsiveContainer } from "recharts";
import { LuFilter, LuBan, LuTrendingUp, LuTrendingDown, LuChevronRight } from "react-icons/lu";

import { countryName } from "./ListEditor";
import { countryFlag, isUnknownCountry } from "./country";

/* ── formatting ─────────────────────────────────────────────────────────── */
export const fmtNum = (n) => {
  if (n == null) return "—";
  const v = Number(n);
  if (Math.abs(v) >= 1e6) return `${(v / 1e6).toFixed(v >= 1e7 ? 1 : 2)}M`;
  if (Math.abs(v) >= 1e4) return `${(v / 1e3).toFixed(v >= 1e5 ? 1 : 2)}k`;
  return v.toLocaleString("en-IN");
};
export const fmtFull = (n) => (n == null ? "—" : Number(n).toLocaleString("en-IN"));
export const fmtBytes = (b) => {
  if (b == null) return "—";
  const u = ["B", "KB", "MB", "GB", "TB", "PB"];
  let v = Number(b); let i = 0;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i += 1; }
  return `${v >= 100 || i === 0 ? Math.round(v) : v.toFixed(v >= 10 ? 1 : 2)} ${u[i]}`;
};
export const fmtMs = (ms) => (ms == null ? "—" : ms >= 1000 ? `${(ms / 1000).toFixed(2)} s` : `${Math.round(ms)} ms`);
export const fmtPct = (p, digits = 2) => (p == null ? "—" : `${Number(p).toFixed(digits)}%`);
export const share = (a, b) => (b ? `${((100 * a) / b).toFixed(1)}%` : "—");

/** change vs the previous period: { pct, dir } or null (no previous / both zero) */
export function change(cur, prev) {
  if (cur == null || prev == null) return null;
  if (!prev) return cur ? { pct: null, dir: "up", text: "new" } : null;
  const d = ((cur - prev) / Math.abs(prev)) * 100;
  if (Math.abs(d) < 0.05) return { pct: 0, dir: "flat", text: "±0%" };
  return { pct: d, dir: d > 0 ? "up" : "down", text: `${Math.abs(d).toFixed(1)}%` };
}

export const tickLabel = (iso, step) => {
  const d = new Date(iso);
  if (step <= 900) return d.toLocaleTimeString("en-IN", { hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
  if (step <= 3600) return d.toLocaleString("en-IN", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
  return d.toLocaleDateString("en-IN", { day: "2-digit", month: "short" });
};

export const TIP = { fontSize: 12, background: "var(--surface)", border: "1px solid var(--border-strong)", borderRadius: 8, color: "var(--text)" };
export const AX = { fontSize: 11, fill: "var(--muted)" };
/** categorical palette: accent first, then the system tones */
export const PALETTE = ["var(--accent)", "var(--warning)", "var(--danger)", "var(--success)", "#8b5cf6", "#0ea5e9", "#f97316", "#64748b"];
export const colorAt = (i) => PALETTE[i % PALETTE.length];

/* ── KPI tile ───────────────────────────────────────────────────────────── */
export function Kpi({ label, value, prev, cur, spark, sparkKey = "v", fmt = fmtNum, invert = false, sub, id, unfiltered = false, onOpen, small = false }) {
  const c = change(cur, prev);
  const good = c && (c.dir === "flat" ? null : invert ? c.dir === "down" : c.dir === "up");
  const Tag = onOpen ? "button" : "div";
  return (
    <Tag className={`cs-card wa-kpi ${unfiltered ? "wa-unfiltered" : ""} ${onOpen ? "wa-kpi-btn" : ""}`} data-testid={id ? `kpi-${id}` : undefined}
      type={onOpen ? "button" : undefined} onClick={onOpen}
      title={unfiltered ? "all requests — this value is not narrowed by the active filter" : onOpen ? `Details of ${label}` : undefined}>
      <span className="cs-sub wa-kpi-label">{label}{onOpen && <LuChevronRight className="wa-kpi-more" aria-hidden="true" />}</span>
      <div className="wa-kpi-row">
        <span className={`wa-kpi-n ${small ? "wa-kpi-small" : ""}`}>{value != null ? value : fmt(cur)}</span>
        {c && (
          <span className={`wa-change ${good == null ? "" : good ? "wa-good" : "wa-bad"}`}
            title={prev != null ? `previous period: ${fmt(prev)}` : undefined}>
            {c.dir === "up" ? <LuTrendingUp aria-hidden="true" /> : c.dir === "down" ? <LuTrendingDown aria-hidden="true" /> : null} {c.text}
          </span>
        )}
      </div>
      {sub && <span className="wa-kpi-sub">{sub}</span>}
      {unfiltered && <span className="wa-kpi-sub">all requests (not filtered)</span>}
      {spark && spark.length > 1 && (
        <div className="wa-spark" aria-hidden="true">
          <ResponsiveContainer width="100%" height={36}>
            <AreaChart data={spark} margin={{ top: 2, right: 0, bottom: 0, left: 0 }}>
              <Area type="monotone" dataKey={sparkKey} stroke="var(--accent)" fill="var(--accent-soft)" strokeWidth={1.5} isAnimationActive={false} />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      )}
    </Tag>
  );
}

/* ── chart card with a legend of totals ─────────────────────────────────── */
export function ChartCard({ title, sub, legend, children, empty, height = 230, wide = false }) {
  return (
    <div className={`cs-card wa-chart ${wide ? "wa-wide" : ""}`}>
      <div className="wa-chart-head">
        <h3>{title}</h3>
        {sub && <span className="cs-sub">{sub}</span>}
      </div>
      {legend && legend.length > 0 && (
        <div className="wa-legend">
          {legend.map((l, i) => (
            <span key={l.name} className="wa-legend-item">
              <span className="wa-legend-dot" style={{ background: l.color || colorAt(i) }} aria-hidden="true" />
              {l.name} <strong>{l.value}</strong>
            </span>
          ))}
        </div>
      )}
      {empty ? <div className="cs-empty">{typeof empty === "string" ? empty : "No requests in this window."}</div> : (
        <ResponsiveContainer width="100%" height={height}>{children}</ResponsiveContainer>
      )}
    </div>
  );
}

/* ── key labels ─────────────────────────────────────────────────────────── */
export function keyLabel(dim, key) {
  if (dim === "country" || dim === "mitigated_country") {
    if (key === "??" || isUnknownCountry(key)) return "Unknown (no GeoIP match)";
    return `${countryFlag(key)} ${countryName(key)}`;
  }
  if (dim === "referer" && key === "None") return "None (direct)";
  if (dim === "tls" && key === "none") return "none (plain HTTP)";
  if (dim === "origin_status" && key === "failed") return "connection failed";
  return key;
}

const BLOCKABLE = { ip: "ip", mitigated_ip: "ip", country: "country", mitigated_country: "country", path: "path", mitigated_path: "path" };

/* ── bar list ───────────────────────────────────────────────────────────── */
export function BarList({ title, dim, rows = [], fmt = fmtNum, onFilter, onDetail, onBlock, note, emptyText = "Nothing in this window.",
  unit, limit = 10, sub, max: maxOverride }) {
  const [confirm, setConfirm] = useState(null);
  const [busy, setBusy] = useState(false);
  const primary = onDetail || onFilter;                 // what a click on the key does
  const shown = rows.slice(0, limit);
  const max = maxOverride != null ? maxOverride : Math.max(1, ...shown.map((r) => Number(r.count) || 0));
  const blockTarget = onBlock ? BLOCKABLE[dim] : null;
  const canBlock = (r) => blockTarget && !(blockTarget === "country" && (r.key === "??" || isUnknownCountry(r.key)))
    && !(blockTarget === "path" && (r.key === "/" || r.key === "(other)"));
  return (
    <div className="cs-card wa-list" data-testid={`list-${dim}`}>
      <div className="wa-chart-head"><h3>{title}</h3>{sub && <span className="cs-sub">{sub}</span>}</div>
      {note && <div className="wa-note">{note}</div>}
      {shown.length === 0 ? <div className="cs-empty">{emptyText}</div> : (
        <ul className="wa-bars">
          {shown.map((r) => {
            const w = Math.max(1, Math.round((100 * (Number(r.count) || 0)) / max));
            const label = r.label || keyLabel(dim, r.key);
            return (
              <li key={r.key} className="wa-bar-row">
                <div className="wa-bar-main">
                  <button type="button" className="wa-bar-key" title={onDetail ? `Details of ${label}` : onFilter ? `Filter by ${label}` : label}
                    onClick={primary ? () => primary(dim, r.key, label) : undefined} disabled={!primary}>
                    <span className="wa-bar-text">{label}</span>
                  </button>
                  <span className="wa-bar-track" aria-hidden="true"><span className="wa-bar-fill" style={{ width: `${w}%` }} /></span>
                  <span className="wa-bar-n" title={r.count != null ? String(r.count) : undefined}>{fmt(r.count)}{unit ? ` ${unit}` : ""}</span>
                  <span className="wa-bar-actions">
                    {onDetail && <button type="button" className="wa-icon" aria-label={`Details of ${label}`} onClick={() => onDetail(dim, r.key, label)}><LuChevronRight aria-hidden="true" /></button>}
                    {onFilter && <button type="button" className="wa-icon" aria-label={`Filter by ${label}`} onClick={() => onFilter(dim, r.key, label)}><LuFilter aria-hidden="true" /></button>}
                    {canBlock(r) && <button type="button" className="wa-icon wa-icon-danger" aria-label={`Block ${label}`} onClick={() => setConfirm(r.key)}><LuBan aria-hidden="true" /></button>}
                  </span>
                </div>
                {confirm === r.key && (
                  <div className="wa-confirm" role="group" aria-label={`Confirm block of ${label}`}>
                    <span>Block {blockTarget === "country" ? countryName(r.key) : r.key} on every protected site? Gateways apply it on their next sync.</span>
                    <button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={async () => {
                      setBusy(true);
                      try { await onBlock(blockTarget, r.key); setConfirm(null); } finally { setBusy(false); }
                    }}><LuBan aria-hidden="true" /> {busy ? "Blocking…" : "Block"}</button>
                    <button type="button" className="cs-btn" onClick={() => setConfirm(null)}>Cancel</button>
                  </div>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
