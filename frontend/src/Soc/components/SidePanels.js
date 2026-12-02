import React from "react";
import { PieChart, Pie, Cell, ResponsiveContainer, Tooltip } from "recharts";
import { Link } from "react-router-dom";

import { severityCounts, relTime, fmtBytes } from "../socFormat";
import EntityLink from "../../Response/EntityLink";   // v9.3: every address → IP drill-down

const TONE_FILL = { danger: "var(--soc-danger)", warn: "var(--soc-warn)", info: "var(--soc-accent-2)", muted: "var(--soc-grid)" };

export function Panel({ title, action, children }) {
  return (
    <section className="soc-panel soc-fade">
      <header className="soc-panel-head">
        <h3>{title}</h3>
        {action}
      </header>
      {children}
    </section>
  );
}

/** Donut of alerts by severity with a centre total. */
export function SeverityDonut({ bySeverity }) {
  const rows = severityCounts(bySeverity);
  const total = rows.reduce((s, r) => s + r.value, 0);
  if (!total) return <div className="soc-empty">No alerts in window</div>;
  return (
    <div className="soc-donut">
      <ResponsiveContainer width="100%" height={170}>
        <PieChart>
          <Pie data={rows} dataKey="value" nameKey="label" innerRadius="68%" outerRadius="95%"
               paddingAngle={2} stroke="none">
            {rows.map((r) => <Cell key={r.s} fill={TONE_FILL[r.tone]} />)}
          </Pie>
          <Tooltip contentStyle={{ fontSize: 12, background: "var(--soc-panel)", border: "1px solid var(--soc-border-strong)", borderRadius: 8, color: "var(--soc-text)" }} />
        </PieChart>
      </ResponsiveContainer>
      <div className="soc-donut-centre"><strong>{total}</strong><span>alerts</span></div>
      <ul className="soc-donut-legend">
        {rows.map((r) => (
          <li key={r.s}><i style={{ background: TONE_FILL[r.tone] }} aria-hidden="true" />{r.label}<b>{r.value}</b></li>
        ))}
      </ul>
    </div>
  );
}

/** Horizontal bars for the noisiest detections. */
export function TopRules({ rules = [] }) {
  if (!rules.length) return <div className="soc-empty">No rule hits yet</div>;
  const max = Math.max(...rules.map((r) => r.count));
  return (
    <ul className="soc-bars">
      {rules.slice(0, 6).map((r) => (
        <li key={r.rule_id}>
          <span className="soc-bars-label" title={r.rule_id}>{r.detail || r.rule_id}</span>
          <span className="soc-bars-track"><i style={{ width: `${(100 * r.count) / max}%` }} /></span>
          <b>{r.count}</b>
        </li>
      ))}
    </ul>
  );
}

/** Rolling feed of the most recent remote connections (from the XDR merge). */
export function LiveFeed({ arcs = [] }) {
  const rows = [...arcs].sort((a, b) => String(b.last_seen).localeCompare(String(a.last_seen))).slice(0, 8);
  if (!rows.length) return <div className="soc-empty">No connections located yet</div>;
  return (
    <ul className="soc-feed">
      {rows.map((a, i) => (
        <li key={`${a.remote_ip}-${a.direction}`} className="soc-fade" style={{ "--d": `${i * 40}ms` }}>
          <span className={`soc-feed-dir soc-feed-${a.denied > 0 && a.denied >= a.count / 2 ? "deny" : a.direction}`}
                aria-hidden="true">{a.direction === "inbound" ? "→" : "←"}</span>
          <span className="soc-feed-main">
            <span className="soc-mono"><EntityLink value={a.remote_ip} /></span>
            <span className="soc-cell-sub">
              {[a.city, a.country].filter(Boolean).join(", ") || "unlocated"} · {a.count}×
              {a.denied ? ` · ${a.denied} denied` : ""} · {fmtBytes(a.bytes)}
            </span>
          </span>
          <span className="soc-cell-sub">{relTime(a.last_seen)}</span>
        </li>
      ))}
      <li className="soc-feed-foot"><Link to="/app/xdr">Open the live map →</Link></li>
    </ul>
  );
}

/** Listener + fleet vitals so an empty screen still tells the analyst why. */
export function SystemVitals({ listener, agents, devices }) {
  const Row = ({ label, value, tone }) => (
    <li><span>{label}</span><b className={tone ? `soc-text-${tone}` : ""}>{value}</b></li>
  );
  return (
    <ul className="soc-vitals">
      <Row label="Syslog listener" tone={listener ? "ok" : "danger"}
           value={listener ? `udp/${listener.udp_port} · ${listener.received} rx` : "offline"} />
      <Row label="Ingest queue" value={listener ? `${listener.queued} queued · ${listener.dropped} dropped`
        : "—"} tone={listener?.dropped ? "warn" : undefined} />
      <Row label="Agents reporting" value={`${agents?.active ?? 0} / ${agents?.total ?? 0}`}
           tone={(agents?.total || 0) > (agents?.active || 0) ? "warn" : "ok"} />
      <Row label="Network devices" value={Object.entries(devices?.by_status || {}).map(([k, v]) => `${v} ${k}`).join(" · ") || "none"}
           tone={devices?.by_status?.down ? "danger" : undefined} />
    </ul>
  );
}
