/**
 * Widget renderers. Each receives:
 *   data      the /overview/summary payload (shared by every widget)
 *   widget    its own {i, type, settings}
 *   onSettings(patch)  to persist widget-local settings (note text, etc.)
 *
 * Widgets never fetch on their own — the board loads once and refreshes on a
 * timer, so adding ten widgets costs one request, not ten.
 */
import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid, Legend,
  AreaChart, Area, PieChart, Pie, Cell,
} from "recharts";

import { SEVERITY_NAMES } from "./boardModel";
import api from "../api/api";
import WorldMap from "../Xdr/WorldMap";
import { formatChartTime, formatDateTime, toDate, useTimeZone, zoneAbbr } from "../utils/timezone";

const CAT_COLORS = {
  authentication: "var(--accent)", process: "#a78bfa", network: "#5ee6a8", file: "#ffd166", usb: "#ff7a90",
};
const SEV_COLORS = { 5: "var(--danger)", 4: "#ff9f6b", 3: "var(--warning)", 2: "#5b8def", 1: "var(--border-strong)" };
const VERDICT_COLORS = { pass: "var(--success)", partial: "var(--warning)", fail: "var(--danger)", not_assessed: "var(--border-strong)" };

/* ── helpers ──────────────────────────────────────────────────────────────── */

function Big({ value, label, tone = "muted", sub }) {
  return (
    <div className="wb-big">
      <div className="wb-big-value">{value == null ? "—" : value}</div>
      {label && <div className="wb-big-label">{label}</div>}
      {sub && <div className={`wb-big-sub wb-tone-${tone}`}>{sub}</div>}
    </div>
  );
}

function Empty({ children = "No data yet" }) {
  return <div className="wb-empty">{children}</div>;
}

function rel(iso) {
  if (!iso) return "";
  const at = toDate(iso);
  if (!at) return "";
  const d = (Date.now() - at.getTime()) / 1000;
  if (d < 60) return "just now";
  if (d < 3600) return `${Math.round(d / 60)} min ago`;
  if (d < 86400) return `${Math.round(d / 3600)} h ago`;
  return `${Math.round(d / 86400)} d ago`;
}

/* ── KPIs ─────────────────────────────────────────────────────────────────── */

export function KpiAgents({ data }) {
  const a = data?.agents;
  if (!a) return <Empty />;
  const off = a.total - a.active;
  return <Big value={a.total} label="agents enrolled" tone={off ? "warning" : "success"}
    sub={`${a.active} active · ${off} offline`} />;
}

export function KpiAlerts({ data }) {
  const al = data?.alerts;
  if (!al) return <Empty />;
  const crit = (al.by_severity?.[5] || 0) + (al.by_severity?.[4] || 0);
  return <Big value={al.total} label={`alerts · ${data.window_hours} h`} tone={crit ? "danger" : "success"}
    sub={crit ? `${crit} high/critical` : "no high or critical"} />;
}

export function KpiCompliance({ data }) {
  const v = data?.compliance?.verdicts || {};
  const total = Object.values(v).reduce((s, n) => s + n, 0);
  const pct = total ? Math.round((100 * (v.pass || 0)) / total) : null;
  return <Big value={pct == null ? "—" : `${pct}%`} label="controls passing"
    tone={(v.fail || 0) > 0 ? "danger" : (v.partial || 0) > 0 ? "warning" : "success"}
    sub={total ? `${v.pass || 0} pass · ${v.partial || 0} partial · ${v.fail || 0} fail` : "no controls assessed"} />;
}

export function KpiPatch({ data }) {
  const p = data?.compliance?.patch || {};
  const os = p.os || { total: 0, compliant: 0 };
  const db = p.db || { total: 0, compliant: 0 };
  const pct = (x) => (x.total ? Math.round((100 * x.compliant) / x.total) : null);
  const o = pct(os); const d = pct(db);
  return <Big value={o == null ? "—" : `${o}%`} label="OS at N / N-1"
    tone={o != null && o < 80 ? "danger" : o != null && o < 95 ? "warning" : "success"}
    sub={d == null ? "no DB data" : `DB ${d}% · ${db.compliant}/${db.total}`} />;
}

/* ── charts ───────────────────────────────────────────────────────────────── */

export function EventsTimeline({ data }) {
  const rows = (data?.events?.timeline || []).map((r) => ({
    ...r, t: formatChartTime(r.bucket),
  }));
  if (!rows.length) return <Empty>No events in the last {data?.window_hours || 24} h</Empty>;
  const cats = Object.keys(CAT_COLORS).filter((c) => rows.some((r) => r[c]));
  return (
    <ResponsiveContainer width="100%" height="100%">
      <AreaChart data={rows} margin={{ left: 0, right: 8, top: 8, bottom: 0 }}>
        <CartesianGrid stroke="var(--border)" vertical={false} />
        <XAxis dataKey="t" tick={{ fontSize: 11, fill: "var(--muted)" }} minTickGap={24} />
        <YAxis tick={{ fontSize: 11, fill: "var(--muted)" }} width={36} allowDecimals={false} />
        <Tooltip contentStyle={{ fontSize: 12, background: "var(--surface)", border: "1px solid var(--border)" }} />
        <Legend wrapperStyle={{ fontSize: 11 }} />
        {cats.map((c) => (
          <Area key={c} type="monotone" dataKey={c} stackId="1" stroke={CAT_COLORS[c]} fill={CAT_COLORS[c]} fillOpacity={0.35} />
        ))}
      </AreaChart>
    </ResponsiveContainer>
  );
}

export function AlertsSeverity({ data }) {
  const by = data?.alerts?.by_severity || {};
  const rows = [5, 4, 3, 2, 1].map((s) => ({ s, name: SEVERITY_NAMES[s], n: by[s] || 0 }));
  if (!rows.some((r) => r.n)) return <Empty>No alerts in window</Empty>;
  return (
    <ResponsiveContainer width="100%" height="100%">
      <BarChart data={rows} layout="vertical" margin={{ left: 4, right: 12, top: 4, bottom: 4 }}>
        <XAxis type="number" hide allowDecimals={false} />
        <YAxis type="category" dataKey="name" width={64} tick={{ fontSize: 12, fill: "var(--text)" }} />
        <Tooltip contentStyle={{ fontSize: 12, background: "var(--surface)", border: "1px solid var(--border)" }} />
        <Bar dataKey="n" name="alerts" radius={[0, 6, 6, 0]}>
          {rows.map((r) => <Cell key={r.s} fill={SEV_COLORS[r.s]} />)}
        </Bar>
      </BarChart>
    </ResponsiveContainer>
  );
}

export function AlertsFeed({ data }) {
  const items = data?.alerts?.recent || [];
  if (!items.length) return <Empty>No alerts yet — Sigma runs on every ingest batch</Empty>;
  return (
    <ul className="wb-list">
      {items.map((a) => (
        <li key={a.id} className="wb-list-row">
          <span className={`wb-sev wb-sev-${a.severity}`}>{SEVERITY_NAMES[a.severity] || a.severity}</span>
          <div className="wb-list-main">
            <div className="wb-list-title">{a.detail || a.rule_id}</div>
            <div className="wb-list-sub">{a.agent_name}{a.entity ? ` · ${a.entity}` : ""}{a.technique ? ` · ${a.technique}` : ""} · ×{a.event_count || 1}</div>
          </div>
          <span className="wb-list-time" title={formatDateTime(a.last_seen)}>{rel(a.last_seen)}</span>
        </li>
      ))}
      <li className="wb-list-foot"><Link to="/app/events">All events →</Link></li>
    </ul>
  );
}

export function TopRules({ data }) {
  const rows = data?.alerts?.top_rules || [];
  if (!rows.length) return <Empty>No rule hits in window</Empty>;
  const max = Math.max(...rows.map((r) => r.count));
  return (
    <ul className="wb-list">
      {rows.map((r) => (
        <li key={r.rule_id} className="wb-bar-row">
          <div className="wb-bar-label" title={r.rule_id}>{r.detail || r.rule_id}</div>
          <div className="wb-bar-track"><div className="wb-bar-fill" style={{ width: `${(100 * r.count) / max}%` }} /></div>
          <div className="wb-bar-n">{r.count}</div>
        </li>
      ))}
    </ul>
  );
}

/* ── fleet ────────────────────────────────────────────────────────────────── */

export function AgentsTable({ data }) {
  const rows = data?.agents?.recent || [];
  if (!rows.length) return <Empty>No agents yet — <Link to="/app/installation">install one</Link></Empty>;
  return (
    <table className="wb-table">
      <thead><tr><th>Agent</th><th>OS</th><th>IP</th><th>Status</th></tr></thead>
      <tbody>
        {rows.map((a) => (
          <tr key={a.agent_name}>
            <td className="wb-strong">{a.agent_name}</td>
            <td>{a.os || "—"}</td>
            <td><code>{a.main_ip || "—"}</code></td>
            <td><span className={`wb-dot ${a.is_active ? "is-on" : ""}`} />{a.status || "unknown"}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function AgentsOs({ data }) {
  const by = data?.agents?.by_os || {};
  const rows = Object.entries(by).map(([name, value]) => ({ name, value }));
  if (!rows.length) return <Empty />;
  const colors = ["var(--accent)", "#a78bfa", "#5ee6a8", "#ffd166", "#ff7a90", "var(--border-strong)"];
  return (
    <ResponsiveContainer width="100%" height="100%">
      <PieChart>
        <Pie data={rows} dataKey="value" nameKey="name" innerRadius="55%" outerRadius="85%" paddingAngle={2} stroke="none">
          {rows.map((_, i) => <Cell key={i} fill={colors[i % colors.length]} />)}
        </Pie>
        <Legend wrapperStyle={{ fontSize: 11 }} />
        <Tooltip contentStyle={{ fontSize: 12, background: "var(--surface)", border: "1px solid var(--border)" }} />
      </PieChart>
    </ResponsiveContainer>
  );
}

export function CapacityHeat({ data }) {
  const rows = data?.capacity || [];
  if (!rows.length) return <Empty>No capacity samples yet</Empty>;
  const tone = (v) => (v == null ? "muted" : v >= 90 ? "danger" : v >= 75 ? "warning" : "success");
  return (
    <table className="wb-table">
      <thead><tr><th>Agent</th><th>CPU</th><th>Memory</th><th>Disk</th><th>Sampled</th></tr></thead>
      <tbody>
        {rows.map((r) => (
          <tr key={r.agent_name}>
            <td className="wb-strong">{r.agent_name}</td>
            {["cpu_percent", "memory_percent", "disk_percent"].map((k) => (
              <td key={k}>
                <div className="wb-meter"><div className={`wb-meter-fill wb-bg-${tone(r[k])}`} style={{ width: `${Math.min(100, r[k] || 0)}%` }} /></div>
                <span className="wb-meter-n">{r[k] == null ? "—" : `${Math.round(r[k])}%`}</span>
              </td>
            ))}
            <td className="wb-list-time" title={formatDateTime(r.timestamp)}>{rel(r.timestamp)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/* ── compliance ───────────────────────────────────────────────────────────── */

export function ComplianceVerdicts({ data }) {
  const v = data?.compliance?.verdicts || {};
  const rows = ["pass", "partial", "fail", "not_assessed"].map((k) => ({ name: k.replace("_", " "), key: k, value: v[k] || 0 })).filter((r) => r.value);
  if (!rows.length) return <Empty>No controls assessed — <Link to="/app/compliance">open compliance</Link></Empty>;
  return (
    <ResponsiveContainer width="100%" height="100%">
      <PieChart>
        <Pie data={rows} dataKey="value" nameKey="name" innerRadius="55%" outerRadius="85%" paddingAngle={2} stroke="none">
          {rows.map((r) => <Cell key={r.key} fill={VERDICT_COLORS[r.key]} />)}
        </Pie>
        <Legend wrapperStyle={{ fontSize: 11 }} />
        <Tooltip contentStyle={{ fontSize: 12, background: "var(--surface)", border: "1px solid var(--border)" }} />
      </PieChart>
    </ResponsiveContainer>
  );
}

export function DeviationsOpen({ data }) {
  const d = data?.compliance?.open_deviations || {};
  const order = ["critical", "high", "medium", "low"];
  const total = order.reduce((s, k) => s + (d[k] || 0), 0);
  if (!total) return <Empty>No open deviations</Empty>;
  return (
    <div className="wb-stack">
      <Big value={total} label="open deviations" />
      <ul className="wb-list">
        {order.filter((k) => d[k]).map((k) => (
          <li key={k} className="wb-list-row">
            <span className={`wb-sev wb-sev-${k}`}>{k}</span>
            <div className="wb-list-main">{d[k]} open</div>
          </li>
        ))}
        <li className="wb-list-foot"><Link to="/app/compliance#deviations">Review →</Link></li>
      </ul>
    </div>
  );
}

/* ── help ─────────────────────────────────────────────────────────────────── */

export function Onboarding({ data }) {
  const a = data?.agents || { total: 0, active: 0 };
  const steps = [
    { done: true, label: "Create the first super admin", to: "/app/access" },
    { done: a.total > 0, label: "Install your first agent", to: "/app/installation" },
    { done: a.active > 0, label: "See the agent report in", to: "/app/agents" },
    { done: (data?.alerts?.total || 0) > 0 || (data?.events?.totals && Object.keys(data.events.totals).length > 0), label: "Watch events and alerts arrive", to: "/app/events" },
    { done: false, label: "Connect a notification channel", to: "/app/messages" },
    { done: false, label: "Review compliance controls", to: "/app/compliance" },
  ];
  const n = steps.filter((s) => s.done).length;
  return (
    <div className="wb-stack">
      <div className="wb-progress"><div className="wb-progress-fill" style={{ width: `${(100 * n) / steps.length}%` }} /></div>
      <div className="wb-list-sub">{n} of {steps.length} done</div>
      <ol className="wb-steps">
        {steps.map((s) => (
          <li key={s.label} className={s.done ? "is-done" : ""}>
            <span className="wb-step-mark" aria-hidden="true">{s.done ? "✓" : ""}</span>
            <Link to={s.to}>{s.label}</Link>
          </li>
        ))}
      </ol>
    </div>
  );
}

export function Note({ widget, onSettings, editing }) {
  const [text, setText] = useState(widget.settings?.text || "");
  useEffect(() => { setText(widget.settings?.text || ""); }, [widget.settings?.text]);
  if (editing) {
    return (
      <textarea className="wb-note" value={text} placeholder="Write a note for this board…"
        onChange={(e) => setText(e.target.value)} onBlur={() => onSettings({ text })} />
    );
  }
  return text ? <div className="wb-note-read">{text}</div> : <Empty>Enter edit mode to write a note</Empty>;
}

/** The clock widget: the time in the user's display time zone, zone named. */
export function Clock() {
  const tz = useTimeZone();
  const [now, setNow] = useState(new Date());
  useEffect(() => { const t = setInterval(() => setNow(new Date()), 1000); return () => clearInterval(t); }, []);
  return <Big value={formatDateTime(now, { mode: "time", zone: false })}
    label={`${new Intl.DateTimeFormat("en-IN", { timeZone: tz, weekday: "long", day: "numeric", month: "short" }).format(now)} · ${zoneAbbr(tz, now)} (${tz})`} />;
}

export function XdrMap() {
  // The map needs its own endpoint (/xdr/connections), so this is the one
  // widget that fetches for itself — on a slower cadence than the board.
  const [conn, setConn] = useState(null);
  useEffect(() => {
    let alive = true;
    const load = () => api.get("/xdr/connections", { params: { minutes: 60 }, skipGlobalLoader: true })
      .then((r) => { if (alive) setConn(r.data?.data); }).catch(() => {});
    load();
    const t = setInterval(load, 20_000);
    return () => { alive = false; clearInterval(t); };
  }, []);
  if (!conn) return <Empty>Loading connections…</Empty>;
  if (!conn.arcs?.length) return <Empty>No located connections in the last hour — <Link to="/app/xdr">open XDR</Link></Empty>;
  return (
    <div className="wb-stack" style={{ gap: 4 }}>
      <WorldMap arcs={conn.arcs} hq={conn.hq} compact maxArcs={60} />
      <div className="wb-list-sub" style={{ textAlign: "center" }}>
        <span className="wb-tone-success">{conn.totals.inbound} in</span> · {conn.totals.outbound} out ·{" "}
        <span className="wb-tone-danger">{conn.totals.denied} denied</span> · <Link to="/app/xdr">full map →</Link>
      </div>
    </div>
  );
}

export const RENDERERS = {
  xdr_map: XdrMap,
  kpi_agents: KpiAgents, kpi_alerts: KpiAlerts, kpi_compliance: KpiCompliance, kpi_patch: KpiPatch,
  events_timeline: EventsTimeline, alerts_severity: AlertsSeverity, alerts_feed: AlertsFeed, top_rules: TopRules,
  agents_table: AgentsTable, agents_os: AgentsOs, capacity_heat: CapacityHeat,
  compliance_verdicts: ComplianceVerdicts, deviations_open: DeviationsOpen,
  onboarding: Onboarding, note: Note, clock: Clock,
};
