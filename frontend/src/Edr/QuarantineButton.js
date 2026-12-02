import { createPortal } from "react-dom";
import React, { useState } from "react";
import { LuArchive } from "react-icons/lu";

import { errText, quarantine } from "./edrApi";
import "./Edr.css";

/* v9.19.0 - move one file into the agent's protected vault. The file stays on the endpoint; it can be restored from
   XDR -> Blocking -> Containment. Nothing happens without the confirm. */
export default function QuarantineButton({ agentName, path, sha256, fromAlertId, size = "sm", onMsg }) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [reason, setReason] = useState("");
  const [checkHash, setCheckHash] = useState(!!sha256);
  if (!path) return null;
  const go = async () => {
    setBusy(true); setErr("");
    try {
      const r = await quarantine({ agent_name: agentName, path, reason: reason || null, sha256: checkHash && sha256 ? sha256 : null, from_alert_id: fromAlertId || null });
      if (r.data?.ok === false) { setErr(r.message); setBusy(false); return; }
      setOpen(false); onMsg && onMsg(r.message);
    } catch (e) { setErr(errText(e)); }
    setBusy(false);
  };
  return (
    <>
      <button type="button" className={`cs-btn ${size === "sm" ? "ra-btn-sm" : ""}`} onClick={() => { setErr(""); setOpen(true); }}>
        <LuArchive aria-hidden="true" /> Quarantine</button>
      {open && createPortal(
        <div className="edr-pop" onClick={(e) => { if (e.target === e.currentTarget) setOpen(false); }}>
          <div className="edr-card" role="dialog" aria-modal="true" aria-label="Quarantine file">
            <h2>Quarantine a file</h2>
            <div className="edr-field"><span>File on {agentName}</span><code className="edr-mono">{path}</code></div>
            {sha256 && <label className="edr-field" style={{ flexDirection: "row", alignItems: "center", gap: 8 }}>
              <input type="checkbox" checked={checkHash} onChange={(e) => setCheckHash(e.target.checked)} style={{ width: 18, height: 18 }} />
              <span>Only if the file's SHA-256 still matches <code className="edr-mono">{sha256.slice(0, 16)}…</code> (refuse if it changed)</span></label>}
            <label className="edr-field"><span>Reason (kept in the record)</span>
              <input type="text" value={reason} maxLength={500} onChange={(e) => setReason(e.target.value)} aria-label="Reason" /></label>
            <p className="cs-sub">The file is moved into the agent's vault and stripped of its execute permission. It is not deleted - restore it from XDR → Blocking → Containment. The agent refuses a
              directory, its own program or a system-critical file.</p>
            {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
            <div className="edr-actions">
              <button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={go}>{busy ? "Quarantining…" : "Quarantine this file"}</button>
              <button type="button" className="cs-btn" onClick={() => setOpen(false)}>Cancel</button>
            </div>
          </div>
        </div>, document.body)}
    </>);
}
