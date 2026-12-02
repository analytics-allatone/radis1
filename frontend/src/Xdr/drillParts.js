import React, { useState } from "react";
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid } from "recharts";
import { LuCopy } from "react-icons/lu";

import { copyText } from "../utils/clipboard";
import EntityLink, { DesktopLink } from "../Response/EntityLink";

/** Shared pieces of the v9.3 port / subnet / desktop drill-downs. */

export function fmtBytes(n) {
  if (!n) return "0 B";
  const u = ["B", "KB", "MB", "GB", "TB"]; let v = Number(n); let i = 0;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i += 1; }
  return `${v >= 100 || i === 0 ? Math.round(v) : v.toFixed(1)} ${u[i]}`;
}

export const WINDOWS_H = [[1, "1 h"], [24, "24 h"], [168, "7 days"], [720, "30 days"]];

export function WindowSelect({ value, onChange, id }) {
  return (
    <select className="cdd-win" value={value} onChange={(e) => onChange(Number(e.target.value))} aria-label="Time window" id={id}>
      {WINDOWS_H.map(([h, l]) => <option key={h} value={h}>{l}</option>)}
    </select>
  );
}

export function Kpis({ items }) {
  return (
    <div className="cdd-kpis">
      {items.map(([v, label, cls]) => (
        <div key={label}><b className={cls || ""}>{v ?? "—"}</b><span>{label}</span></div>
      ))}
    </div>
  );
}

/** Connections per bucket: allowed + denied stacked. */
export function ConnTimeline({ timeline, height = 140 }) {
  if (!timeline?.length) return null;
  const data = timeline.map((t) => ({ label: new Date(t.t).toLocaleString("en-IN", { day: "2-digit", hour: "2-digit", minute: "2-digit" }),
    allowed: Math.max(0, (t.connections || 0) - (t.denied || 0)), denied: t.denied || 0 }));
  return (
    <div className="enf-chart" aria-label="Connections over time">
      <ResponsiveContainer width="100%" height={height}>
        <BarChart data={data} margin={{ top: 6, right: 6, bottom: 0, left: -18 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />
          <XAxis dataKey="label" tick={{ fontSize: 10, fill: "var(--muted)" }} />
          <YAxis allowDecimals={false} tick={{ fontSize: 10, fill: "var(--muted)" }} />
          <Tooltip contentStyle={{ fontSize: 12, background: "var(--surface)", border: "1px solid var(--border)" }} />
          <Bar dataKey="allowed" stackId="a" name="connections" fill="#8b7cf6" />
          <Bar dataKey="denied" stackId="a" name="denied" fill="var(--danger)" />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

export function CopyBlock({ label, text }) {
  const [done, setDone] = useState(false);
  if (!text) return null;
  return (
    <div className="ipd-fw">
      <div className="ipd-fw-head">
        <strong>{label}</strong>
        <button type="button" className="ipd-link" onClick={async () => { if (await copyText(text)) { setDone(true); setTimeout(() => setDone(false), 1500); } }}>
          <LuCopy aria-hidden="true" /> {done ? "Copied" : "Copy"}
        </button>
      </div>
      <pre>{text}</pre>
    </div>
  );
}

const SEV = { 5: ["critical", "ipd-chip-bad"], 4: ["high", "ipd-chip-bad"], 3: ["medium", "ipd-chip-mid"], 2: ["low", ""], 1: ["low", ""] };

export function SevChip({ severity }) {
  const [l, c] = SEV[severity] || ["info", ""];
  return <span className={`ipd-chip ${c}`}>{l}</span>;
}

export const RISK_CLASS = { critical: "ipd-chip-bad", high: "ipd-chip-bad", medium: "ipd-chip-mid", low: "", none: "" };

export function RiskChip({ risk }) {
  if (!risk) return null;
  return <span className={`ipd-chip ${RISK_CLASS[risk.level] || ""}`} title={risk.why}>{risk.level === "none" ? "no risk" : `${risk.level} risk`}</span>;
}

/** Alerts as rows: severity, rule, the entity as a drill-down link, agent, last seen. */
export function AlertRows({ alerts, onPivot, when, empty }) {
  if (!alerts?.length) return <div className="ipd-empty">{empty}</div>;
  return alerts.map((a) => (
    <div key={a.id} className="ipd-row xdd-alert">
      <SevChip severity={a.severity} />
      <span className="ipd-row-main xdd-wrap">
        <b>{a.rule_id}</b> {a.detail ? <span className="ipd-sub"> {a.detail}</span> : null}
        {a.entity ? <span className="ipd-sub"> · on <EntityLink value={a.entity} agentName={a.agent_name} category={a.category} onPivot={onPivot} /></span> : null}
      </span>
      <span className="ipd-sub">{a.agent_name ? <DesktopLink agentName={a.agent_name} onPivot={onPivot} /> : null} · {when(a.last_seen)}</span>
    </div>
  ));
}
