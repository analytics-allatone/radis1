/* Shared bits of the Threat intelligence page. */
import React from "react";

export const Q = { skipGlobalLoader: true };
export const err = (e) => {
  const d = e?.response?.data?.detail;
  if (Array.isArray(d)) return d.map((x) => x.msg || JSON.stringify(x)).join("; ");
  return d || e?.message || String(e);
};
export const when = (iso) => (iso ? new Date(iso).toLocaleString() : "never");
export const VERDICT_BADGE = { malicious: "cs-badge-danger", suspicious: "cs-badge-warning", clean: "cs-badge-success", unknown: "" };

export function Verdict({ v, score }) {
  return (
    <span className={`cs-badge th-verdict ${VERDICT_BADGE[v] || ""}`}>
      {v || "unknown"}{score != null && v !== "unknown" ? ` · ${score}` : ""}
    </span>
  );
}

export function Confirm({ text, action, onYes, onNo, danger = true }) {
  return (
    <div className="wv-confirm" role="alertdialog" aria-label="Confirm">
      <span>{text}</span>
      <button type="button" className={`cs-btn ${danger ? "cs-btn-danger" : "cs-btn-primary"}`} onClick={onYes}>{action}</button>
      <button type="button" className="cs-btn" onClick={onNo}>Cancel</button>
    </div>
  );
}

