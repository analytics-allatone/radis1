import React, { useEffect } from "react";
import { createPortal } from "react-dom";

import { CAT_LABEL, DIFF_LABEL, LEVEL_LABEL, OUTCOME_LABEL, STATUS_LABEL } from "./phishApi";

/* v9.21.0 - small shared pieces of the Phishing-simulation pages. */
export const StatusChip = ({ s }) => (
  <span className={`ph-b ${s === "completed" ? "ok" : s === "running" ? "a" : s === "scheduled" ? "medium" : s === "cancelled" ? "n" : "n"}`}>{STATUS_LABEL[s] || s}</span>
);
export const Diff = ({ d }) => <span className={`ph-b ${d === "hard" ? "critical" : d === "medium" ? "medium" : "ok"}`}>{DIFF_LABEL[d] || d}</span>;
export const Cat = ({ c }) => <span className="ph-b a">{CAT_LABEL[c] || c}</span>;
export const Outcome = ({ o }) => (
  <span className={`ph-b ${o === "reported" ? "ok" : o === "submitted" || o === "not_sent" ? "critical" : o === "clicked" ? "medium" : "n"}`}>{OUTCOME_LABEL[o] || o}</span>
);

/** An in-page dialog (never a browser dialog). Esc and a click on the scrim close it. */
export function Dialog({ title, onClose, children, wide }) {
  useEffect(() => {
    const k = (e) => { if (e.key === "Escape") onClose(); };
    document.addEventListener("keydown", k);
    return () => document.removeEventListener("keydown", k);
  }, [onClose]);
  return createPortal(
    <div className="ph-pop" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="ph-card" role="dialog" aria-modal="true" aria-label={title} style={wide ? { width: "min(760px, 100%)" } : undefined}>
        <h2>{title}</h2>
        {children}
      </div>
    </div>, document.body);
}

export const Msg = ({ m }) => (!m ? null : m.err
  ? <div className="cs-msg cs-msg-err" role="alert">{m.err}</div>
  : <div className="cs-msg cs-msg-ok" role="status">{m.ok}</div>);

/** The credential-safe reassurance, shown wherever a landing page / submit is discussed. */
export const SafeNote = ({ children }) => (
  <div className="ph-safe"><span className="ph-safe-i" aria-hidden="true">🔒</span><div>{children}</div></div>
);

/* ── v9.23.0: risk score pieces ──────────────────────────────────────────── */
const LEVEL_CLASS = { high: "critical", medium: "medium", low: "ok" };
export const Level = ({ l }) => (l ? <span className={`ph-b ${LEVEL_CLASS[l] || "n"}`}>{LEVEL_LABEL[l] || l} risk</span> : null);

/** A 0-100 score as a number and a bar; the bar's colour says the level, the number says it too. */
export function Score({ score, level, wide }) {
  if (score === null || score === undefined) return <span className="cs-sub">—</span>;
  return (
    <span className={`ph-score ${level || ""}${wide ? " wide" : ""}`} title={`Risk score ${score} of 100`}>
      <b>{score}</b><span className="trk" aria-hidden="true"><i style={{ width: `${Math.max(2, Math.min(100, score))}%` }} /></span>
    </span>);
}

/** Change between two readings. `goodWhenDown`: a falling click rate is the improvement. */
export function Delta({ v, unit = "", goodWhenDown = true }) {
  if (v === null || v === undefined) return <span className="ph-delta flat">first reading</span>;
  if (v === 0) return <span className="ph-delta flat">no change</span>;
  const good = goodWhenDown ? v < 0 : v > 0;
  return <span className={`ph-delta ${good ? "good" : "bad"}`}>{v > 0 ? "▲" : "▼"} {Math.abs(v)}{unit} {good ? "better" : "worse"}</span>;
}

/** The last few results of one person as small bars (taller = riskier), oldest first. */
export function Spark({ points }) {
  const p = points || [];
  if (!p.length) return null;
  return (
    <span className="ph-spark" role="img" aria-label={`Last ${p.length} simulations: ${p.map((x) => (x >= 100 ? "submitted" : x >= 60 ? "clicked" : x > 0 ? "minor" : "safe")).join(", ")}`}>
      {p.map((x, i) => <i key={i} className={x >= 60 ? "hi" : x > 0 ? "mid" : "lo"} style={{ height: `${Math.max(18, x)}%` }} />)}
    </span>);
}
