/** Pure model for the dashboard builder (tested in dashboardModel.test.js). */

export const COLS = 12;
export const ROW_HEIGHT = 56;
export const PANEL_TYPES = [
  ["timeseries", "Time series (line)"], ["area", "Time series (area)"], ["bars", "Bars"], ["stat", "Stat / KPI"], ["gauge", "Gauge"], ["table", "Table"],
  ["bar", "Bar chart"], ["pie", "Pie / donut"], ["heatmap", "Heatmap"], ["status", "Status grid"], ["text", "Text / markdown"], ["events", "Events list"],
];
export const RANGES = [["5m", "Last 5 minutes"], ["15m", "Last 15 minutes"], ["30m", "Last 30 minutes"], ["1h", "Last 1 hour"], ["3h", "Last 3 hours"], ["6h", "Last 6 hours"],
  ["12h", "Last 12 hours"], ["24h", "Last 24 hours"], ["2d", "Last 2 days"], ["7d", "Last 7 days"], ["30d", "Last 30 days"], ["90d", "Last 90 days"], ["1y", "Last 1 year"]];
export const REFRESH = [["off", "Refresh: off"], ["10s", "10 s"], ["30s", "30 s"], ["1m", "1 m"], ["5m", "5 m"]];
export const REFRESH_MS = { off: 0, "10s": 10000, "30s": 30000, "1m": 60000, "5m": 300000 };
export const UNITS = [["", "none"], ["%", "percent (0–100)"], ["bytes", "bytes"], ["bytes/s", "bytes/s"], ["ms", "milliseconds"], ["s", "seconds"], ["currency", "currency"], ["count", "count"]];
export const TONE_COLORS = { success: "var(--success)", warning: "var(--warning)", danger: "var(--danger)", muted: "var(--border-strong)", accent: "var(--accent)" };

export function newId(prefix = "p") {
  return `${prefix}-${Math.random().toString(36).slice(2, 10)}`;
}

export function newPanel(type = "timeseries") {
  const id = newId();
  return { id, type, title: "New panel", query: { source: "cloud", metric: "cpu_percent", agg: "avg", filters: {}, group_by: ["resource"], limit: 8, legend: "{{resource}}" },
    options: { unit: "%", decimals: 1, thresholds: [], legend: true, fill: false, stack: false, nulls: "gap" } };
}

export function nextFreeY(layout = []) {
  return layout.reduce((m, l) => Math.max(m, (l.y || 0) + (l.h || 1)), 0);
}

export function addPanel(doc, panel, size = { w: 6, h: 6 }) {
  return { ...doc, panels: [...(doc.panels || []), panel], layout: [...(doc.layout || []), { i: panel.id, x: 0, y: nextFreeY(doc.layout), w: size.w, h: size.h }] };
}

export function removePanel(doc, id) {
  return { ...doc, panels: (doc.panels || []).filter((p) => p.id !== id), layout: (doc.layout || []).filter((l) => l.i !== id) };
}

export function updatePanel(doc, panel) {
  return { ...doc, panels: (doc.panels || []).map((p) => (p.id === panel.id ? panel : p)) };
}

export function duplicatePanel(doc, id) {
  const p = (doc.panels || []).find((x) => x.id === id);
  const l = (doc.layout || []).find((x) => x.i === id);
  if (!p) return doc;
  const copy = { ...JSON.parse(JSON.stringify(p)), id: newId(), title: `${p.title} (copy)` };
  delete copy.options?.alert;
  return { ...doc, panels: [...doc.panels, copy], layout: [...doc.layout, { i: copy.id, x: 0, y: nextFreeY(doc.layout), w: l?.w || 6, h: l?.h || 6 }] };
}

/** Merge react-grid-layout geometry back into the document. */
export function applyLayout(doc, layout) {
  const byId = Object.fromEntries((layout || []).map((l) => [l.i, l]));
  return { ...doc, layout: (doc.layout || []).map((l) => (byId[l.i] ? { ...l, x: byId[l.i].x, y: byId[l.i].y, w: byId[l.i].w, h: byId[l.i].h } : l)) };
}

export function toLayout(doc) {
  return (doc.layout || []).map((l) => ({ i: l.i, x: l.x, y: l.y, w: l.w, h: l.h, minW: 2, minH: 2 }));
}

/** Resolve `$var` references in the panel query from the dashboard variables' current values. */
export function variableValues(variables = [], overrides = {}) {
  const out = {};
  variables.forEach((v) => { out[v.name] = overrides[v.name] !== undefined ? overrides[v.name] : (v.current ?? ""); });
  return out;
}

/** The query body sent to POST /dashboards/query for a set of panels. */
export function buildQueryBody(panels, timeRange, variables, maxPoints = 300) {
  const body = { max_points: maxPoints, variables, queries: panels.filter((p) => p.query?.source && p.type !== "text").map((p) => ({ ...p.query, ref: p.id })) };
  if (timeRange?.from && timeRange?.to) body.range = { from: timeRange.from, to: timeRange.to };
  else body.last = timeRange?.last || "6h";
  return body;
}

/** Threshold colour for a value: thresholds [{value, color}] sorted ascending; the highest crossed wins. */
export function thresholdColor(value, thresholds = [], base = "accent") {
  if (value == null || Number.isNaN(Number(value))) return TONE_COLORS[base];
  let tone = base;
  [...thresholds].sort((a, b) => a.value - b.value).forEach((t) => { if (Number(value) >= Number(t.value)) tone = t.color || "danger"; });
  return TONE_COLORS[tone] || tone;
}

/** Reduce a series to one number: last | avg | max | min | sum. */
export function reduceSeries(points = [], how = "last") {
  const vals = points.map((p) => p[1]).filter((v) => v != null && !Number.isNaN(Number(v))).map(Number);
  if (!vals.length) return null;
  if (how === "avg") return vals.reduce((s, v) => s + v, 0) / vals.length;
  if (how === "max") return Math.max(...vals);
  if (how === "min") return Math.min(...vals);
  if (how === "sum") return vals.reduce((s, v) => s + v, 0);
  return vals[vals.length - 1];
}

/** Rows for recharts from the engine's series: [{t, <name>: v, …}] aligned on timestamps. */
export function seriesToRows(series = []) {
  const byT = new Map();
  series.forEach((s) => { (s.points || []).forEach(([t, v]) => { if (!byT.has(t)) byT.set(t, { t }); byT.get(t)[s.name] = v; }); });
  return [...byT.values()].sort((a, b) => new Date(a.t) - new Date(b.t));
}

/** Stats for the legend table: min / max / avg / last per series. */
export function legendStats(series = []) {
  return series.map((s) => ({ name: s.name, min: reduceSeries(s.points, "min"), max: reduceSeries(s.points, "max"), avg: reduceSeries(s.points, "avg"), last: reduceSeries(s.points, "last") }));
}

/** Heatmap cells (hour × day) from one series: [{day, hour, value}] by average. */
export function heatmapCells(points = []) {
  const acc = {};
  points.forEach(([t, v]) => {
    if (v == null) return;
    const d = new Date(t); const key = `${d.getDay()}-${d.getHours()}`;
    acc[key] = acc[key] || { day: d.getDay(), hour: d.getHours(), sum: 0, n: 0 };
    acc[key].sum += Number(v); acc[key].n += 1;
  });
  return Object.values(acc).map((c) => ({ day: c.day, hour: c.hour, value: c.sum / c.n }));
}

export function fmtValue(v, unit, decimals = 1) {
  if (v == null || Number.isNaN(Number(v))) return "—";
  const n = Number(v);
  if (unit === "bytes" || unit === "bytes/s") {
    const u = ["B", "KB", "MB", "GB", "TB", "PB"]; let x = n; let i = 0;
    while (Math.abs(x) >= 1024 && i < u.length - 1) { x /= 1024; i += 1; }
    return `${Math.abs(x) >= 100 ? Math.round(x) : x.toFixed(1)} ${u[i]}${unit === "bytes/s" ? "/s" : ""}`;
  }
  if (unit === "%") return `${n.toFixed(decimals)}%`;
  if (unit === "ms") return `${Math.round(n).toLocaleString("en-IN")} ms`;
  if (unit === "s") return n >= 60 ? `${(n / 60).toFixed(1)} min` : `${n.toFixed(0)} s`;
  if (unit === "currency") return n >= 100000 ? `${(n / 100000).toFixed(2)} L` : n.toLocaleString("en-IN", { maximumFractionDigits: 2 });
  return n.toLocaleString("en-IN", { maximumFractionDigits: Number.isInteger(n) ? 0 : decimals });
}

/** A short absolute label for the time picker. */
export function rangeLabel(tr) {
  if (tr?.from && tr?.to) return `${new Date(tr.from).toLocaleString("en-IN", { dateStyle: "medium", timeStyle: "short" })} → ${new Date(tr.to).toLocaleString("en-IN", { dateStyle: "medium", timeStyle: "short" })}`;
  const r = RANGES.find(([k]) => k === (tr?.last || "6h"));
  return r ? r[1] : `Last ${tr?.last}`;
}

/** Shift an absolute range by its own width (← / →) or zoom out ×2. */
export function shiftRange(tr, dir) {
  const now = Date.now();
  let from; let to;
  if (tr?.from && tr?.to) { from = new Date(tr.from).getTime(); to = new Date(tr.to).getTime(); } else { to = now; from = now - lastMs(tr?.last || "6h"); }
  const w = to - from;
  if (dir === "out") return { from: new Date(from - w / 2).toISOString(), to: new Date(Math.min(now, to + w / 2)).toISOString() };
  const d = dir === "back" ? -w : w;
  return { from: new Date(from + d).toISOString(), to: new Date(Math.min(now, to + d)).toISOString() };
}

export function lastMs(last) {
  const m = /^(\d+)([mhdy])$/.exec(last || "6h");
  if (!m) return 6 * 3600e3;
  const n = Number(m[1]);
  return n * ({ m: 60e3, h: 3600e3, d: 86400e3, y: 365 * 86400e3 }[m[2]]);
}

/** Drill-down link for a series label (resource → inventory search, agent → agent page, rule → events). */
export function drillLink(labels = {}, source) {
  if (labels.resource) return `/app/cloud-monitoring?tab=inventory&q=${encodeURIComponent(labels.resource)}`;
  if (labels.agent) return `/app/agents?q=${encodeURIComponent(labels.agent)}`;
  if (labels.rule) return `/app/events?rule=${encodeURIComponent(labels.rule)}`;
  if (labels.site) return `/app/waf?site=${encodeURIComponent(labels.site)}`;
  if (source === "cloud" || source === "cloud_cost" || source === "cloud_inventory") return "/app/cloud-monitoring?tab=inventory";
  return null;
}
