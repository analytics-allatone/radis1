/**
 * Pure helpers for the SOC Command Center — no React, unit-tested.
 */
import { formatChartTime, formatDateTime } from "../utils/timezone";

export const SEVERITY = {
  5: { label: "critical", tone: "danger" },
  4: { label: "high", tone: "danger" },
  3: { label: "medium", tone: "warn" },
  2: { label: "low", tone: "info" },
  1: { label: "info", tone: "muted" },
};

export const WINDOWS = [
  { hours: 1, label: "1H" },
  { hours: 6, label: "6H" },
  { hours: 24, label: "24H" },
  { hours: 168, label: "7D" },
];

export function severityMeta(n) {
  return SEVERITY[n] || { label: String(n ?? "?"), tone: "muted" };
}

export function fmtNum(n) {
  if (n == null || Number.isNaN(n)) return "—";
  if (Math.abs(n) >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (Math.abs(n) >= 10_000) return `${(n / 1000).toFixed(1)}K`;
  return new Intl.NumberFormat("en-IN").format(n);
}

export function fmtBytes(n) {
  if (!n) return "0 B";
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i += 1; }
  return `${n.toFixed(n >= 10 || i === 0 ? 0 : 1)} ${u[i]}`;
}

export function relTime(iso, now = Date.now()) {
  if (!iso) return "—";
  const t = new Date(iso).getTime();
  if (Number.isNaN(t)) return "—";
  const s = Math.max(0, Math.round((now - t) / 1000));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.round(s / 60)}m`;
  if (s < 86400) return `${Math.round(s / 3600)}h`;
  return `${Math.round(s / 86400)}d`;
}

/** The header clock, in the user's display time zone, with the zone named. */
export function clockLabel(d = new Date()) {
  return formatDateTime(d, { mode: "time" });
}

/** Merge the agent-event and firewall timelines into one chart series. */
export function mergeTimelines(eventRows = [], fwRows = []) {
  const by = new Map();
  const get = (bucket) => {
    const k = String(bucket);
    if (!by.has(k)) by.set(k, { bucket: k, endpoint: 0, allowed: 0, denied: 0, threats: 0 });
    return by.get(k);
  };
  eventRows.forEach((r) => {
    const row = get(r.bucket);
    row.endpoint += Object.entries(r).reduce((s, [k, v]) => (k === "bucket" ? s : s + (Number(v) || 0)), 0);
  });
  fwRows.forEach((r) => {
    const row = get(r.bucket);
    row.allowed += Number(r.allowed) || 0;
    row.denied += Number(r.denied) || 0;
    row.threats += Number(r.threats) || 0;
  });
  return [...by.values()]
    .sort((a, b) => a.bucket.localeCompare(b.bucket))
    .map((r) => ({ ...r, t: formatChartTime(r.bucket) }));
}

/** Client-side text search across the alert fields an analyst scans for. */
export function searchAlerts(rows = [], query = "") {
  const q = query.trim().toLowerCase();
  if (!q) return rows;
  return rows.filter((a) =>
    [a.detail, a.rule_id, a.agent_name, a.entity, a.technique, a.category]
      .some((f) => f && String(f).toLowerCase().includes(q)));
}

export function severityCounts(bySeverity = {}) {
  return [5, 4, 3, 2, 1]
    .map((s) => ({ s, ...severityMeta(s), value: Number(bySeverity[s]) || 0 }))
    .filter((r) => r.value > 0);
}

/** KPI deltas: open critical first, then direction of travel for the header strip. */
export function headlineMetrics({ overview, syslog, xdr, netmon }) {
  const sev = overview?.alerts?.by_severity || {};
  const critical = (sev[5] || 0) + (sev[4] || 0);
  const denied = (syslog?.by_action?.deny || 0) + (syslog?.by_action?.drop || 0) + (syslog?.by_action?.reset || 0);
  const devices = netmon?.devices?.by_status || {};
  return [
    { id: "alerts", label: "Active alerts", value: overview?.alerts?.total ?? null,
      sub: critical ? `${critical} high/critical` : "none high/critical", tone: critical ? "danger" : "ok" },
    { id: "denied", label: "Denied at edge", value: denied ?? null,
      sub: `${syslog?.by_type?.threat || 0} threat events`, tone: (syslog?.by_type?.threat || 0) ? "warn" : "ok" },
    { id: "conns", label: "Remote endpoints", value: xdr?.totals?.remote_ips ?? null,
      sub: `${xdr?.totals?.inbound ?? 0} in · ${xdr?.totals?.outbound ?? 0} out`, tone: "info" },
    { id: "agents", label: "Agents online", value: overview?.agents?.active ?? null,
      sub: `of ${overview?.agents?.total ?? 0} enrolled`, tone: (overview?.agents?.total || 0) > (overview?.agents?.active || 0) ? "warn" : "ok" },
    { id: "devices", label: "Net devices up", value: devices.up ?? 0,
      sub: [devices.degraded && `${devices.degraded} degraded`, devices.down && `${devices.down} down`].filter(Boolean).join(" · ") || "all healthy",
      tone: devices.down ? "danger" : devices.degraded ? "warn" : "ok" },
  ];
}
