import React, { useEffect, useRef } from "react";
import { Link } from "react-router-dom";
import { LuX } from "react-icons/lu";

import { fmtMs, sparkPath } from "./apmFormat";
import BackButton from "../components/PageHeader/BackButton";

/** setInterval that pauses while the browser tab is hidden. */
export function useVisibleInterval(fn, ms, enabled = true) {
  const ref = useRef(fn);
  useEffect(() => { ref.current = fn; }, [fn]);
  useEffect(() => {
    if (!enabled || !ms) return undefined;
    const t = setInterval(() => {
      if (typeof document === "undefined" || document.visibilityState !== "hidden") ref.current();
    }, ms);
    const onVis = () => { if (document.visibilityState === "visible") ref.current(); };
    document.addEventListener("visibilitychange", onVis);
    return () => { clearInterval(t); document.removeEventListener("visibilitychange", onVis); };
  }, [ms, enabled]);
}

export function Sparkline({ values, tier = "web", label }) {
  const p = sparkPath(values, 200, 36);
  if (!p) return <svg className="apm-spark" viewBox="0 0 200 36" aria-hidden="true" />;
  const color = `var(--apm-${tier})`;
  return (
    <svg className="apm-spark" viewBox="0 0 200 36" preserveAspectRatio="none" role="img" aria-label={label || "trend"}>
      <path d={p.area} fill={color} opacity=".14" />
      <path d={p.line} fill="none" stroke={color} strokeWidth="1.5" vectorEffect="non-scaling-stroke" />
      <circle cx={p.last[0]} cy={p.last[1]} r="2.5" fill={color} />
    </svg>
  );
}

/** Horizontal stacked bar of hop/tier times. segments = [{tier, ms, label}] */
export function TierBar({ segments, thin = false, showText = true }) {
  const total = segments.reduce((a, s) => a + (s.ms || 0), 0);
  return (
    <div className={`apm-bar${thin ? " thin" : ""}`} role="img"
      aria-label={segments.filter((s) => s.ms > 0).map((s) => `${s.label} ${fmtMs(s.ms)}`).join(", ") || "no time recorded"}>
      {total > 0 && segments.filter((s) => s.ms > 0).map((s) => (
        <span key={s.label} className={`apm-bg-${s.tier}`} style={{ flex: s.ms }} title={`${s.label}: ${fmtMs(s.ms)}`}>
          {showText && !thin && (100 * s.ms) / total >= 12 ? fmtMs(s.ms) : ""}
        </span>
      ))}
    </div>
  );
}

export function Hints({ hints }) {
  if (!hints?.length) return null;
  return (
    <div className="apm-hints">
      {hints.map((h, i) => (
        <div className="apm-hint" key={i}>
          <b>{h.title}</b>
          <span className="cs-sub">{h.text}</span>
          {(h.code || []).map((c) => <pre key={c}>{c}</pre>)}
          <Link className="apm-link" to={`/app/apm?tab=setup${h.anchor ? `&setup=${encodeURIComponent(h.anchor)}` : ""}`}>
            Step-by-step setup guide (where to add it, how to reload, how to confirm) →</Link>
        </div>
      ))}
    </div>
  );
}

/* v9.16.1: with onClick the tile is a button (the tiles of a component page filter its request list); `on` marks the
   tile whose filter is in force, `hint` says what the click does. */
export function Stat({ label, value, onClick, on = false, hint }) {
  if (!onClick) return <div className="apm-stat"><span>{label}</span><b>{value}</b></div>;
  return (
    <button type="button" className={`apm-stat apm-stat-btn${on ? " on" : ""}`} aria-pressed={on} onClick={onClick} title={hint}>
      <span>{label}</span><b>{value}</b>{hint && <i className="apm-stat-hint">{hint}</i>}
    </button>);
}

/** A full-screen page over the console. Esc is handled by ApmPage (one level at a time). */
export function FullLayer({ layer = 1, title, kicker, crumbs, sub, actions, onClose, children, labelId }) {
  const closeRef = useRef(null);
  useEffect(() => { closeRef.current?.focus(); }, []);
  return (
    <div className={`apm-full${layer > 1 ? ` layer${layer}` : ""}`} role="dialog" aria-modal="true" aria-labelledby={labelId}>
      <div className="apm-full-head">
        <BackButton onBack={onClose} />
        <div className="apm-full-titles">
          {crumbs && <nav className="apm-crumbs" aria-label="Breadcrumb">{crumbs}</nav>}
          {kicker && <div className="cs-sub">{kicker}</div>}
          <h2 id={labelId}>{title}</h2>
          {sub && <div className="cs-sub">{sub}</div>}
        </div>
        <div className="cs-filters">
          {actions}
          <button type="button" className="apm-close" ref={closeRef} onClick={onClose} aria-label="Close (Esc)">
            <LuX aria-hidden="true" />
          </button>
        </div>
      </div>
      <div className="apm-full-body">{children}</div>
    </div>
  );
}

/**
 * Copy text to the clipboard. navigator.clipboard only exists on HTTPS / localhost; consoles
 * opened over plain HTTP on an internal address fall back to a hidden textarea + execCommand.
 */
export async function copyText(text) {
  try {
    if (typeof navigator !== "undefined" && navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch { /* fall through */ }
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.top = "-1000px";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand && document.execCommand("copy");
    document.body.removeChild(ta);
    return !!ok;
  } catch {
    return false;
  }
}
