/* Small shared pieces of the Users page (v9.3). */
import React, { useEffect } from "react";

/** In-page confirmation (no window.confirm): text, the action button and Cancel. */
export function InlineConfirm({ text, action, onYes, onNo, danger = true, busy = false, children }) {
  return (
    <div className="rbac-confirm" role="alertdialog" aria-label={action}>
      <span>{text}</span>
      {children}
      <span className="rbac-confirm-actions">
        <button type="button" className={`cs-btn ${danger ? "cs-btn-danger" : "cs-btn-primary"}`} onClick={onYes}
          disabled={busy} data-rbac="write">{busy ? "Working…" : action}</button>
        <button type="button" className="cs-btn" onClick={onNo} disabled={busy} data-rbac="read">Cancel</button>
      </span>
    </div>
  );
}

/** A success / error line that clears itself after a while. */
export function Flash({ msg, onDone, ms = 6000 }) {
  useEffect(() => {
    if (!msg) return undefined;
    const t = setTimeout(onDone, ms);
    return () => clearTimeout(t);
  }, [msg, onDone, ms]);
  if (!msg) return null;
  return (
    <div className={`cs-msg ${msg.ok ? "cs-msg-ok" : "cs-msg-err"}`} role={msg.ok ? "status" : "alert"}>
      {msg.text}
    </div>
  );
}

/** Save / Cancel row at the bottom of an editor. */
export function SaveCancel({ onCancel, busy, saveLabel = "Save", disabled = false, dirty = true }) {
  return (
    <div className="rbac-savebar">
      <button type="submit" className="cs-btn cs-btn-primary" disabled={busy || disabled || !dirty} data-rbac="write">
        {busy ? "Saving…" : saveLabel}
      </button>
      <button type="button" className="cs-btn" onClick={onCancel} disabled={busy} data-rbac="read">Cancel</button>
    </div>
  );
}

export function fmtDate(v) {
  if (!v) return "—";
  try {
    return new Date(v).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
  } catch {
    return String(v);
  }
}
