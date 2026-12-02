/** Pure helpers for the Cloud monitoring page (tested in cloudmonFormat.test.js). */

export const PROVIDERS = { oci: "Oracle Cloud", aws: "AWS", azure: "Azure", gcp: "Google Cloud", linode: "Linode (Akamai)" };
export const TABS = [
  ["accounts", "Accounts"], ["inventory", "Inventory"], ["resource", "Resource"], ["services", "Managed databases & services"],
  ["network", "Network use"], ["flows", "Network flows"], ["findings", "Security findings"], ["cost", "Cost"], ["trends", "Trends"], ["events", "Events"],
];

export function fmtBytes(n) {
  if (n == null || Number.isNaN(Number(n))) return "—";
  const u = ["B", "KB", "MB", "GB", "TB", "PB"]; let v = Number(n); let i = 0;
  while (Math.abs(v) >= 1024 && i < u.length - 1) { v /= 1024; i += 1; }
  return `${Math.abs(v) >= 100 ? Math.round(v) : v.toFixed(1)} ${u[i]}`;
}

export function fmtNum(n, decimals = 0) {
  if (n == null || Number.isNaN(Number(n))) return "—";
  return Number(n).toLocaleString("en-IN", { maximumFractionDigits: decimals, minimumFractionDigits: 0 });
}

/** Money with the provider's currency; INR gets the lakh short form for big numbers. */
export function fmtMoney(n, currency) {
  if (n == null || Number.isNaN(Number(n))) return "—";
  const v = Number(n);
  const cur = currency || "";
  if (cur === "INR" && Math.abs(v) >= 100000) return `₹${(v / 100000).toFixed(2)} L`;
  if (cur === "INR") return `₹${fmtNum(v, v < 100 ? 2 : 0)}`;
  const sym = { USD: "$", EUR: "€", GBP: "£" }[cur] || (cur ? `${cur} ` : "");
  return `${sym}${fmtNum(v, Math.abs(v) < 100 ? 2 : 0)}`;
}

export function fmtMetric(v, unit) {
  if (v == null || Number.isNaN(Number(v))) return "—";
  const n = Number(v);
  if (unit === "bytes") return fmtBytes(n);
  if (unit === "%") return `${n.toFixed(n >= 10 ? 0 : 1)}%`;
  if (unit === "ms") return `${fmtNum(n)} ms`;
  if (unit === "s") return n >= 60 ? `${(n / 60).toFixed(1)} min` : `${n.toFixed(0)} s`;
  if (unit === "h") return `${n.toFixed(1)} h`;
  if (unit === "currency") return fmtMoney(n);
  return fmtNum(n, Number.isInteger(n) ? 0 : 1);
}

export function rel(iso) {
  if (!iso) return "never";
  const d = (Date.now() - new Date(iso).getTime()) / 1000;
  if (d < 0) return "in a moment";
  if (d < 60) return "just now";
  if (d < 3600) return `${Math.round(d / 60)} min ago`;
  if (d < 86400) return `${Math.round(d / 3600)} h ago`;
  return `${Math.round(d / 86400)} d ago`;
}

export function hhmm(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  return `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
}

/** Tone (success / warning / danger / muted) for an account or service status word. */
export function toneOf(status) {
  const s = String(status || "").toLowerCase();
  if (["connected", "healthy", "ok", "running", "available", "active", "resolved", "success", "accept"].includes(s)) return "success";
  if (["throttled", "storage", "backends", "backlog", "errors", "pods", "pending", "memory", "evicting", "connections", "backup", "5xx", "throttled", "public", "medium", "low", "warning", "nodes", "dead letters"].includes(s)) return "warning";
  if (["error", "down", "replica lag", "terminated", "failed", "high", "critical", "reject", "rejected", "failure"].includes(s)) return "danger";
  return "muted";
}

export function severityTone(sev) {
  if (sev === "critical" || sev === "high" || sev >= 4) return "danger";
  if (sev === "medium" || sev === 3) return "warning";
  return "muted";
}

/** Minute of day (0–1439) ↔ "HH:MM". */
export function minuteLabel(m) {
  const v = Math.max(0, Math.min(1439, Math.round(Number(m) || 0)));
  return `${String(Math.floor(v / 60)).padStart(2, "0")}:${String(v % 60).padStart(2, "0")}`;
}

/** ISO clock value for a day (YYYY-MM-DD, local) and a minute of day. */
export function clockIso(day, minute) {
  const [y, mo, d] = String(day).split("-").map(Number);
  const dt = new Date(y, mo - 1, d, 0, 0, 0, 0);
  dt.setMinutes(minute);
  return dt.toISOString();
}

export function minuteOf(iso) {
  const d = new Date(iso);
  return d.getHours() * 60 + d.getMinutes();
}

export function dayOf(iso) {
  const d = new Date(iso);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
}

/** Rows for a recharts line chart: buckets + {key: values} (+ forecast continuation). */
export function chartRows(buckets = [], series = {}, forecast = {}) {
  const rows = buckets.map((t, i) => {
    const r = { t };
    Object.keys(series).forEach((k) => { r[k] = series[k][i] ?? null; });
    return r;
  });
  Object.keys(forecast || {}).forEach((k) => {
    const f = forecast[k];
    if (!f || !f.buckets) return;
    if (rows.length) rows[rows.length - 1][`${k}__f`] = rows[rows.length - 1][k];
    f.buckets.forEach((t, i) => rows.push({ t, [`${k}__f`]: f.values[i] }));
  });
  return rows;
}

/** Layout the flow diagram: columns by node role (sources → middle → destinations). */
export function layoutFlowNodes(nodes = [], edges = []) {
  const outs = {}; const ins = {};
  edges.forEach((e) => { outs[e.source] = (outs[e.source] || 0) + 1; ins[e.target] = (ins[e.target] || 0) + 1; });
  const col = (n) => {
    if (n.id === "internet") return 0;
    if (n.id === "rejected") return 1;
    if (!ins[n.id] && outs[n.id]) return 0;
    if (ins[n.id] && !outs[n.id]) return 3;
    return n.id.startsWith("res:") || n.id.startsWith("svc:") ? 2 : 1;
  };
  const cols = [[], [], [], []];
  nodes.forEach((n) => cols[col(n)].push(n));
  const W = 960; const H = Math.max(240, 60 * Math.max(...cols.map((c) => c.length), 1) + 40);
  const pos = {};
  cols.forEach((c, ci) => {
    const x = 20 + ci * ((W - 160) / 3);
    c.forEach((n, i) => { pos[n.id] = { x, y: 20 + i * (H - 40) / Math.max(c.length, 1), w: 140, h: 40 }; });
  });
  return { pos, width: W, height: H };
}

export const FLOW_COLORS = { north_south: "#2563eb", app_db: "#16a34a", cache_queue: "#7c3aed", rejected: "#dc2626", egress: "#d97706", internal: "#64748b" };

/** Bits per second as "12.4 Mbit/s" (v9.8.0). */
export function fmtRate(bps) {
  if (bps == null || Number.isNaN(Number(bps))) return "—";
  const u = ["bit/s", "kbit/s", "Mbit/s", "Gbit/s", "Tbit/s"]; let v = Number(bps); let i = 0;
  while (Math.abs(v) >= 1000 && i < u.length - 1) { v /= 1000; i += 1; }
  return `${Math.abs(v) >= 100 || i === 0 ? Math.round(v) : v.toFixed(1)} ${u[i]}`;
}
