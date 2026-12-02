import React from "react";

import { fmtNum } from "../socFormat";

/** One KPI tile: label, big number, qualified sub-line, status tone rail. */
export default function MetricCard({ metric, index = 0 }) {
  const { label, value, sub, tone = "info" } = metric;
  return (
    <article className={`soc-metric soc-tone-${tone} soc-fade`} style={{ "--d": `${index * 60}ms` }}>
      <span className="soc-metric-label">{label}</span>
      <span className="soc-metric-value">{fmtNum(value)}</span>
      <span className="soc-metric-sub">{sub}</span>
    </article>
  );
}
