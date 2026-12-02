/* Shared bits of the Vulnerabilities page (v9.3). */
import React from "react";

export const Q = { skipGlobalLoader: true };
export const SEVS = ["critical", "high", "medium", "low", "unknown"];
export const SEV_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low", unknown: "Unrated" };
export const SOURCE_LABEL = { vendor: "Vendor advisory", osv: "OSV.dev", msrc: "MSRC", nvd: "NVD" };

export const errText = (e) => {
  const d = e?.response?.data?.detail;
  if (Array.isArray(d)) return d.map((x) => x.msg || JSON.stringify(x)).join("; ");
  return d || e?.message || String(e);
};
export const when = (iso) => (iso ? new Date(iso).toLocaleString() : "—");
export const day = (iso) => (iso ? new Date(iso).toLocaleDateString() : "—");
export const n = (v) => (v == null ? "—" : Number(v).toLocaleString());
export const pct = (v) => (v == null ? "—" : `${(Number(v) * 100).toFixed(Number(v) < 0.01 ? 2 : 1)}%`);
export const ago = (iso) => {
  if (!iso) return "never";
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 90) return "just now";
  if (s < 5400) return `${Math.round(s / 60)} min ago`;
  if (s < 129600) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} d ago`;
};

/** The URL filters that every list endpoint accepts, as query params. */
export function filterParams(f, extra = {}) {
  const p = {};
  ["site", "group", "os", "severity", "product", "q"].forEach((k) => { if (f[k]) p[k] = f[k]; });
  if (f.kev) p.kev = true;
  if (f.state && f.state !== "open") p.state = f.state;
  return { ...p, ...extra };
}

export function Sev({ s }) {
  const k = SEVS.includes(s) ? s : "unknown";
  return <span className={`vu-sev vu-sev-${k}`}>{SEV_LABEL[k]}</span>;
}

export function Kev({ due }) {
  return <span className="vu-kev" title={due ? `CISA due date ${due}` : "In the CISA Known Exploited Vulnerabilities catalog"}>KEV</span>;
}

export function Conf({ c }) {
  if (!c) return null;
  const title = c === "high" ? "Proven: installed version below the fixed version from the vendor / an exact product match"
    : "No fix published yet, or a program matched without its publisher confirming it";
  return <span className={`vu-conf vu-conf-${c}`} title={title}>{c}</span>;
}

export function Counts({ c }) {
  return (
    <span className="vu-counts">
      {["critical", "high", "medium", "low"].map((s) => (
        <span key={s} className={`vu-count vu-sev-${s} ${c?.[s] ? "" : "vu-zero"}`} title={`${SEV_LABEL[s]}: ${c?.[s] || 0}`}>{c?.[s] || 0}</span>
      ))}
    </span>
  );
}

/** In-page confirmation (never window.confirm). */
export function Confirm({ text, action, onYes, onNo, busy, danger = true }) {
  return (
    <div className="vu-confirm" role="alertdialog" aria-label={action}>
      <span>{text}</span>
      <span className="vu-row">
        <button type="button" className={`cs-btn ${danger ? "cs-btn-danger" : "cs-btn-primary"}`} onClick={onYes} disabled={busy}>{action}</button>
        <button type="button" className="cs-btn" onClick={onNo} disabled={busy}>Cancel</button>
      </span>
    </div>
  );
}

export function canAct(role) { return ["super_admin", "admin", "analyst"].includes(role); }
export function canAdmin(role) { return ["super_admin", "admin"].includes(role); }
