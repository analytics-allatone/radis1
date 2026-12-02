import React from "react";

import { SEVERITIES, SEV_LABEL } from "./vapt";

export function SevCounts({ counts, compact }) {
  const c = counts || {};
  return (
    <span className={`vapt-counts${compact ? " compact" : ""}`}>
      {SEVERITIES.map((s) => (
        <span key={s} className={`vapt-count vapt-sev-${s}`} title={SEV_LABEL[s]}>
          <b>{c[s] || 0}</b>{!compact && <i>{SEV_LABEL[s]}</i>}
        </span>
      ))}
    </span>
  );
}

export function Progress({ scan }) {
  return (
    <div className="vapt-progress" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={scan.progress || 0}
      aria-label={`Scan ${scan.id} progress`}>
      <div className="vapt-progress-bar"><i style={{ width: `${Math.max(2, scan.progress || 0)}%` }} /></div>
      <span className="cs-sub">{scan.progress || 0}% · {scan.step || "Queued"}
        {scan.requests != null ? ` · ${scan.requests} requests` : ""}</span>
    </div>
  );
}
