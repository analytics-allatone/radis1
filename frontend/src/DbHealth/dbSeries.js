/** Shared helpers for the real-time and trends views. Pure functions, tested. */

export const ENGINE_TITLE = {
  postgresql: "PostgreSQL", mysql: "MySQL", mariadb: "MariaDB", oracle: "Oracle",
  redis: "Redis", mongodb: "MongoDB", wildfly: "WildFly", jboss: "JBoss", tomcat: "Tomcat", weblogic: "WebLogic",
  nginx: "nginx", apache: "Apache", httpd: "Apache",
};

export function fmtBytes(n) {
  if (n == null || Number.isNaN(Number(n))) return "—";
  const u = ["B", "KB", "MB", "GB", "TB", "PB"]; let v = Number(n); let i = 0;
  while (Math.abs(v) >= 1024 && i < u.length - 1) { v /= 1024; i += 1; }
  return `${Math.abs(v) >= 100 ? Math.round(v) : v.toFixed(1)} ${u[i]}`;
}

export function fmtMetric(v, unit) {
  if (v == null || Number.isNaN(Number(v))) return "—";
  const n = Number(v);
  if (unit === "bytes") return fmtBytes(n);
  if (unit === "%") return `${n.toFixed(n >= 10 ? 1 : 2)}%`;
  if (unit === "s") return n >= 60 ? `${(n / 60).toFixed(1)} min` : `${n.toFixed(n < 10 ? 2 : 0)} s`;
  if (unit === "ms") return `${Math.round(n).toLocaleString()} ms`;
  return Number.isInteger(n) ? n.toLocaleString() : n.toFixed(1);
}

/** Range presets → API days/step and how to label the axis. */
export const RANGES = [
  { id: "7d", label: "7 days", days: 7, step: "1h", tick: "day" },
  { id: "30d", label: "30 days", days: 30, step: "6h", tick: "day" },
  { id: "90d", label: "90 days", days: 90, step: "1d", tick: "month" },
  { id: "1y", label: "1 year", days: 365, step: "1d", tick: "month" },
  { id: "2y", label: "2 years", days: 730, step: "1w", tick: "month" },
];

export function tickLabel(iso, tick) {
  const d = new Date(iso);
  if (tick === "month") return d.toLocaleDateString("en-IN", { month: "short", year: "2-digit" });
  return d.toLocaleDateString("en-IN", { day: "2-digit", month: "short" });
}

/** Stats a widget footer shows: min / max / avg / latest / change over range. */
export function seriesStats(values = []) {
  const v = values.filter((x) => x != null && !Number.isNaN(Number(x))).map(Number);
  if (!v.length) return null;
  const first = v[0]; const last = v[v.length - 1];
  const min = Math.min(...v); const max = Math.max(...v);
  const avg = v.reduce((s, x) => s + x, 0) / v.length;
  const change = first ? ((last - first) / Math.abs(first)) * 100 : null;
  return { min, max, avg, first, last, change, n: v.length };
}

/** Rows for a recharts chart: [{t, v, f}] with an optional forecast line that
    continues the trend `horizon` buckets past the last point. */
export function toRows(buckets = [], values = [], forecastPerBucket = null, horizon = 0) {
  const rows = buckets.map((t, i) => ({ t, v: values[i] ?? null }));
  if (forecastPerBucket != null && rows.length >= 2 && horizon > 0) {
    const last = rows[rows.length - 1];
    const stepMs = new Date(buckets[1]) - new Date(buckets[0]);
    let base = last.v;
    rows[rows.length - 1] = { ...last, f: last.v };
    for (let i = 1; i <= horizon; i += 1) {
      base += forecastPerBucket;
      rows.push({ t: new Date(new Date(last.t).getTime() + stepMs * i).toISOString(), v: null, f: base });
    }
  }
  return rows;
}

/** Which widgets to show, in order, from the series the API returned. The
    primary (storage / heap / traffic) comes first and spans two columns. */
export function widgetPlan(series = {}, meta = {}, forecast = null) {
  const keys = Object.keys(series);
  const primary = forecast?.key && keys.includes(forecast.key) ? forecast.key
    : keys.find((k) => ["size", "memory", "heap", "rps"].includes(k)) || keys[0];
  const rest = keys.filter((k) => k !== primary && k !== "availability");
  const order = ["sessions", "active", "blocked", "cache", "library", "lag", "clients",
                 "threads", "gc", "deploy_ok", "conns", "errors", "tables", "cpu", "mem"];
  rest.sort((a, b) => (order.indexOf(a) + 1 || 99) - (order.indexOf(b) + 1 || 99));
  const plan = [];
  if (primary) plan.push({ key: primary, span: 2, ...meta[primary] });
  rest.forEach((k) => plan.push({ key: k, span: 1, ...meta[k] }));
  if (keys.includes("availability")) plan.push({ key: "availability", span: 1, ...meta.availability });
  return plan;
}
