import React, { useMemo, useState } from "react";
import {
  ComposedChart, Area, Line, XAxis, YAxis, Tooltip, Legend, ResponsiveContainer, CartesianGrid,
} from "recharts";

import { mergeTimelines } from "../socFormat";

const SERIES = [
  { key: "endpoint", label: "Endpoint events", color: "var(--soc-accent-2)", kind: "area" },
  { key: "allowed", label: "FW allowed", color: "var(--soc-ok)", kind: "area" },
  { key: "denied", label: "FW denied", color: "var(--soc-danger)", kind: "area" },
  { key: "threats", label: "Threats", color: "var(--soc-accent)", kind: "line" },
];

/**
 * The main interactive graph: endpoint + firewall activity on one time axis.
 * Clicking a legend chip toggles that series — state stays local, no refetch.
 */
export default function TrendChart({ eventTimeline, fwTimeline }) {
  const [hidden, setHidden] = useState(() => new Set());
  const rows = useMemo(() => mergeTimelines(eventTimeline, fwTimeline), [eventTimeline, fwTimeline]);
  const toggle = (key) => setHidden((prev) => {
    const next = new Set(prev);
    if (next.has(key)) next.delete(key); else next.add(key);
    return next;
  });

  if (!rows.length) {
    return <div className="soc-empty">No activity in this window yet — events appear as agents and firewalls report in.</div>;
  }

  return (
    <div className="soc-chart">
      <div className="soc-chart-legend" role="group" aria-label="Series">
        {SERIES.map((s) => (
          <button key={s.key} type="button"
            className={`soc-legend-chip ${hidden.has(s.key) ? "is-off" : ""}`}
            onClick={() => toggle(s.key)} aria-pressed={!hidden.has(s.key)}>
            <i style={{ background: s.color }} aria-hidden="true" /> {s.label}
          </button>
        ))}
      </div>
      <ResponsiveContainer width="100%" height={260}>
        <ComposedChart data={rows} margin={{ left: 0, right: 10, top: 10, bottom: 0 }}>
          <CartesianGrid stroke="var(--soc-grid)" vertical={false} />
          <XAxis dataKey="t" tick={{ fontSize: 11, fill: "var(--soc-muted)" }} minTickGap={32}
                 axisLine={{ stroke: "var(--soc-grid)" }} tickLine={false} />
          <YAxis tick={{ fontSize: 11, fill: "var(--soc-muted)" }} width={40} allowDecimals={false}
                 axisLine={false} tickLine={false} />
          <Tooltip contentStyle={{ fontSize: 12, background: "var(--soc-panel)", border: "1px solid var(--soc-border-strong)", borderRadius: 8, color: "var(--soc-text)" }}
                   labelStyle={{ color: "var(--soc-muted)" }} />
          <Legend content={() => null} />
          {SERIES.filter((s) => !hidden.has(s.key)).map((s) =>
            s.kind === "area" ? (
              <Area key={s.key} type="monotone" dataKey={s.key} name={s.label}
                    stroke={s.color} fill={s.color} fillOpacity={0.18} strokeWidth={1.6} />
            ) : (
              <Line key={s.key} type="monotone" dataKey={s.key} name={s.label}
                    stroke={s.color} strokeWidth={2} dot={false} />
            ))}
        </ComposedChart>
      </ResponsiveContainer>
    </div>
  );
}
