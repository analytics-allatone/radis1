import React, { useEffect } from "react";
import { createPortal } from "react-dom";

import { ACTION_LABEL, ENGINE_LABEL, SEV_LABEL, STATUS_LABEL } from "./eppApi";

/* v9.20.0 - small shared pieces of the Endpoint protection pages */
export const Sev = ({ s }) => <span className={`epp-b ${["critical", "high", "medium"].includes(s) ? s : "n"}`}>{SEV_LABEL[s] || s || "—"}</span>;
export const Engine = ({ e }) => <span className="epp-b a">{ENGINE_LABEL[e] || e}</span>;
export const Did = ({ a }) => <span className={`epp-b ${a === "detected" ? "medium" : a === "quarantine_failed" ? "critical" : "ok"}`}>{ACTION_LABEL[a] || a || "—"}</span>;
export const Status = ({ s }) => <span className={`epp-b ${s === "new" ? "a" : s === "investigating" ? "medium" : s === "resolved" ? "ok" : "n"}`}>{STATUS_LABEL[s] || s}</span>;

/** An in-page dialog (never a browser dialog). Esc and a click on the scrim close it. */
export function Dialog({ title, onClose, children, wide }) {
  useEffect(() => {
    const k = (e) => { if (e.key === "Escape") onClose(); };
    document.addEventListener("keydown", k);
    return () => document.removeEventListener("keydown", k);
  }, [onClose]);
  return createPortal(
    <div className="epp-pop" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="epp-card" role="dialog" aria-modal="true" aria-label={title} style={wide ? { width: "min(820px, 100%)" } : undefined}>
        <h2>{title}</h2>
        {children}
      </div>
    </div>, document.body);
}

export const Msg = ({ m }) => (!m ? null : m.err
  ? <div className="cs-msg cs-msg-err" role="alert">{m.err}</div>
  : <div className="cs-msg cs-msg-ok" role="status">{m.ok}</div>);
