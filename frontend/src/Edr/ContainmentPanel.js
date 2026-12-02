import React, { useCallback, useEffect, useState } from "react";
import { LuShieldOff, LuUndo2 } from "react-icons/lu";

import { errText, isolationList, quarantineList, release, restoreFile, when } from "./edrApi";
import "./Edr.css";

/* v9.19.0 - what is contained right now: isolated machines (Release) and the files in quarantine (Restore).
   Shown on the Blocking page. Restore asks for a confirm in the row; nothing uses a browser dialog. */
export default function ContainmentPanel() {
  const [iso, setIso] = useState(null);
  const [files, setFiles] = useState(null);
  const [hidden, setHidden] = useState(false);
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState(false);
  const [confirm, setConfirm] = useState(null);      // quarantine row id being restored
  const [overwrite, setOverwrite] = useState(false);
  const load = useCallback(() => Promise.all([isolationList(), quarantineList({ limit: 200 })])
    .then(([a, b]) => { setIso(a?.isolated || []); setFiles(b?.files || []); })
    .catch((e) => { if (e?.response?.status === 403) setHidden(true); else setMsg({ err: errText(e) }); }), []);
  useEffect(() => { load(); }, [load]);
  if (hidden) return null;

  const doRelease = async (name) => {
    setBusy(true); setMsg(null);
    try { const r = await release({ agent_name: name, reason: "released from the console" }); setMsg(r.data?.isolated ? { err: r.message } : { ok: r.message }); await load(); }
    catch (e) { setMsg({ err: errText(e) }); }
    setBusy(false);
  };
  const doRestore = async (row) => {
    setBusy(true); setMsg(null);
    try {
      const r = await restoreFile(row.id, { overwrite });
      setMsg(r.data?.status === "restored" ? { ok: r.message } : { err: r.message });
      setConfirm(null); setOverwrite(false); await load();
    } catch (e) { setMsg({ err: errText(e) }); }
    setBusy(false);
  };

  return (
    <section className="cs-card edr-contain" aria-label="Containment">
      <h2>Containment <small>isolated machines and quarantined files</small></h2>
      {msg?.ok && <div className="cs-msg cs-msg-ok" role="status">{msg.ok}</div>}
      {msg?.err && <div className="cs-msg cs-msg-err" role="alert">{msg.err}</div>}
      {iso === null || files === null ? <div className="cs-sub" role="status">Loading…</div> : (<>
        <h3>Isolated machines ({iso.length})</h3>
        {iso.length === 0 ? <div className="cs-empty">No machine is isolated.</div> : (
          <div className="cs-table-wrap"><table className="cs-table">
            <thead><tr><th>Machine</th><th>Since</th><th>By</th><th>Reason</th><th>Releases by itself</th><th /></tr></thead>
            <tbody>{iso.map((r) => (
              <tr key={r.agent_name}><td>{r.agent_name}</td><td>{when(r.isolated_at)}</td><td>{r.isolated_by || "—"}</td><td>{r.reason || "—"}</td>
                <td>{r.auto_release_at ? when(r.auto_release_at) : "no"}</td>
                <td><button type="button" className="cs-btn ra-btn-sm" disabled={busy} onClick={() => doRelease(r.agent_name)} aria-label={`Release ${r.agent_name}`}><LuShieldOff aria-hidden="true" /> Release</button></td></tr>))}
            </tbody></table></div>)}

        <h3>Quarantined files ({files.length})</h3>
        {files.length === 0 ? <div className="cs-empty">No file has been quarantined.</div> : (
          <div className="cs-table-wrap"><table className="cs-table">
            <thead><tr><th>Machine</th><th>File</th><th>SHA-256</th><th>When</th><th>By</th><th>State</th><th /></tr></thead>
            <tbody>{files.map((f) => (
              <tr key={f.id}><td>{f.agent_name}</td><td className="edr-mono" title={f.reason || ""}>{f.original_path}</td>
                <td className="edr-mono">{f.sha256 ? `${f.sha256.slice(0, 16)}…` : "—"}</td><td>{when(f.quarantined_at)}</td><td>{f.quarantined_by || "—"}</td>
                <td>{f.status}{f.status === "restored" && f.restored_by ? ` by ${f.restored_by}` : ""}{f.last_error ? ` — ${f.last_error}` : ""}</td>
                <td>{f.status === "quarantined" && (confirm === f.id
                  ? <span className="edr-actions">
                      <label className="cs-sub"><input type="checkbox" checked={overwrite} onChange={(e) => setOverwrite(e.target.checked)} /> replace a file that is there now</label>
                      <button type="button" className="cs-btn cs-btn-primary ra-btn-sm" disabled={busy} onClick={() => doRestore(f)} aria-label={`Apply restore of ${f.file_name || f.original_path}`}>Apply restore</button>
                      <button type="button" className="cs-btn ra-btn-sm" onClick={() => { setConfirm(null); setOverwrite(false); }}>Cancel</button>
                    </span>
                  : <button type="button" className="cs-btn ra-btn-sm" onClick={() => setConfirm(f.id)} aria-label={`Restore ${f.file_name || f.original_path}`}><LuUndo2 aria-hidden="true" /> Restore</button>)}</td></tr>))}
            </tbody></table></div>)}
      </>)}
    </section>);
}
