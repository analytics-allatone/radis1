import React from "react";
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid } from "recharts";

import "./BlockOptions.css";

const STATUS_LABEL = {
  enforced: "enforced", pending: "pending", offline: "offline", error: "error", partial: "partial",
  skipped: "skipped", not_in_scope: "not in scope",
};

export const when = (iso) => (iso ? new Date(iso).toLocaleString("en-IN", { dateStyle: "medium", timeStyle: "short" }) : "—");

export function EnfChip({ status, title }) {
  return <span className={`enf enf-${status}`} title={title || undefined}>{STATUS_LABEL[status] || status}</span>;
}

/** One line of counts: "2 enforced · 1 offline · 1 error". */
export function enfSummaryText(s) {
  if (!s || !s.targeted) return "no agent in scope";
  const parts = ["enforced", "pending", "partial", "offline", "error", "skipped"]
    .filter((k) => s[k]).map((k) => `${s[k]} ${STATUS_LABEL[k]}`);
  return `${s.targeted} agent${s.targeted === 1 ? "" : "s"}: ${parts.join(" · ") || "—"}`;
}

/** Per-agent enforcement rows (IP blocks and software blocks share the shape). */
export function EnforcementList({ rows, onAgent, empty = "No agent is in this block's scope." }) {
  if (!rows?.length) return <div className="ipd-empty">{empty}</div>;
  return rows.map((e) => (
    <div key={e.agent_name} className="ipd-row">
      <EnfChip status={e.status} title={e.note} />
      <span className="ipd-row-main">
        {onAgent ? <button type="button" className="ipd-link" onClick={() => onAgent(e.agent_name)}>{e.agent_name}</button> : e.agent_name}
        {e.backend ? <span className="ipd-sub"> · {e.backend}</span> : null}
        {e.inbound !== undefined && e.status !== "error" ? (
          <span className="ipd-sub"> · in {e.inbound ? "✓" : "—"} / out {e.outbound ? "✓" : "—"}</span>) : null}
        {e.note ? <span className="ipd-sub enf-note"> — {e.note}</span> : null}
      </span>
      <span className="ipd-sub">{e.applied_at ? when(e.applied_at) : e.online ? "online" : "offline"}</span>
    </div>
  ));
}

/** Stacked inbound / outbound attempts per time bucket. */
export function AttemptsChart({ timeline, height = 150 }) {
  if (!timeline?.length) return null;
  const data = timeline.map((t) => ({ ...t, label: new Date(t.t).toLocaleTimeString("en-IN", { hour: "2-digit", minute: "2-digit" }) }));
  return (
    <div className="enf-chart" aria-label="Attempts over time">
      <ResponsiveContainer width="100%" height={height}>
        <BarChart data={data} margin={{ top: 6, right: 6, bottom: 0, left: -18 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />
          <XAxis dataKey="label" tick={{ fontSize: 10, fill: "var(--muted)" }} />
          <YAxis allowDecimals={false} tick={{ fontSize: 10, fill: "var(--muted)" }} />
          <Tooltip contentStyle={{ fontSize: 12, background: "var(--surface)", border: "1px solid var(--border)" }} />
          <Bar dataKey="inbound" stackId="a" name="inbound" fill="#0ea5b7" />
          <Bar dataKey="outbound" stackId="a" name="outbound" fill="#8b7cf6" />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
