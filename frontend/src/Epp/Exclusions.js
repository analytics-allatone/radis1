import React, { useCallback, useEffect, useState } from "react";

import { Dialog, Msg } from "./bits";
import { addExclusion, deleteExclusion, errText, exclusions, policies, when } from "./eppApi";

/* v9.20.0 - Exclusions: what the agents must not scan or act on. A reason is required; an exclusion can expire. */
const KIND = { path: "Folder", hash: "File hash", process: "Process" };
const HINT = { path: "The whole path of a folder, e.g. /opt/oracle/oradata/ or C:\\ProgramData\\Veeam\\. Folders every user can write to are refused.",
  hash: "The SHA-256 of a file that must never be reported.", process: "A program's file name (e.g. rsync) that the ransomware response must never kill." };

export default function Exclusions() {
  const [d, setD] = useState(null);
  const [pols, setPols] = useState([]);
  const [msg, setMsg] = useState(null);
  const [dlg, setDlg] = useState(null);
  const [confirm, setConfirm] = useState(null);
  const [busy, setBusy] = useState(false);
  const load = useCallback(() => Promise.all([exclusions(), policies()]).then(([a, b]) => { setD(a); setPols(b.policies); }).catch((e) => setMsg({ err: errText(e) })), []);
  useEffect(() => { load(); }, [load]);
  if (!d) return <div className="epp-pane"><Msg m={msg} />{!msg && <div className="cs-sub" role="status">Loading…</div>}</div>;
  const add = async () => {
    setBusy(true);
    try { const r = await addExclusion({ kind: dlg.kind, value: dlg.value, reason: dlg.reason, policy_id: dlg.policy ? Number(dlg.policy) : null, expires_days: dlg.days ? Number(dlg.days) : null }); setDlg(null); setMsg({ ok: r.message }); load(); }
    catch (e) { setDlg({ ...dlg, err: errText(e) }); }
    setBusy(false);
  };
  return (
    <div className="epp-pane">
      <Msg m={msg} />
      <div className="cs-card">
        <div className="epp-row"><span className="cs-sub" style={{ flex: "1 1 300px" }}>An exclusion is a hole in the protection. Each one needs a reason and can expire.</span>
          {d.can_edit && <button type="button" className="cs-btn cs-btn-primary" onClick={() => setDlg({ kind: "path", value: "", reason: "", policy: "", days: "90" })}>Add an exclusion</button>}</div>
        {d.exclusions.length === 0 ? <div className="cs-empty">No exclusion.</div> : (
          <div className="cs-table-wrap"><table className="cs-table">
            <thead><tr><th>Kind</th><th>Value</th><th>Policy</th><th>Reason</th><th>Added</th><th>Expires</th><th /></tr></thead>
            <tbody>{d.exclusions.map((e) => (
              <tr key={e.id}><td><span className="epp-b n">{KIND[e.kind] || e.kind}</span></td><td className="epp-mono">{e.value}</td><td>{e.policy_name || "All policies"}</td><td>{e.reason}</td>
                <td>{when(e.added_at)}<div className="cs-sub">{e.added_by}</div></td>
                <td>{!e.expires_at ? <span className="cs-sub">never</span> : e.expired ? <span className="epp-b n">expired {when(e.expires_at)}</span> : <span className="epp-b medium">{when(e.expires_at)}</span>}</td>
                <td>{d.can_edit && (confirm === e.id
                  ? <span className="epp-row"><button type="button" className="cs-btn cs-btn-danger ra-btn-sm" onClick={async () => { try { const r = await deleteExclusion(e.id); setMsg({ ok: r.message }); setConfirm(null); load(); } catch (x) { setMsg({ err: errText(x) }); } }}>Apply remove</button>
                      <button type="button" className="cs-btn ra-btn-sm" onClick={() => setConfirm(null)}>Cancel</button></span>
                  : <button type="button" className="cs-btn ra-btn-sm" onClick={() => setConfirm(e.id)} aria-label={`Remove exclusion ${e.value}`}>Remove</button>)}</td></tr>))}</tbody>
          </table></div>)}
      </div>
      {dlg && <Dialog title="Add an exclusion" onClose={() => setDlg(null)}>
        <div className="epp-row">
          <label className="epp-field">Kind<select value={dlg.kind} onChange={(e) => setDlg({ ...dlg, kind: e.target.value, err: null })} aria-label="Kind">{Object.entries(KIND).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select></label>
          <label className="epp-field">Policy<select value={dlg.policy} onChange={(e) => setDlg({ ...dlg, policy: e.target.value })} aria-label="Policy"><option value="">All policies</option>{pols.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</select></label>
        </div>
        <label className="epp-field">Value<input type="text" value={dlg.value} onChange={(e) => setDlg({ ...dlg, value: e.target.value, err: null })} aria-label="Value" /></label>
        <div className="cs-sub">{HINT[dlg.kind]}</div>
        <label className="epp-field">Reason (required)<input type="text" value={dlg.reason} maxLength={500} onChange={(e) => setDlg({ ...dlg, reason: e.target.value })} aria-label="Reason" /></label>
        <label className="epp-field">Expires<select value={dlg.days} onChange={(e) => setDlg({ ...dlg, days: e.target.value })} aria-label="Expires"><option value="30">In 30 days</option><option value="90">In 90 days</option><option value="365">In 1 year</option><option value="">Never</option></select></label>
        {dlg.err && <div className="cs-msg cs-msg-err" role="alert">{dlg.err}</div>}
        <div className="epp-row"><button type="button" className="cs-btn cs-btn-primary" disabled={busy || !dlg.value.trim() || dlg.reason.trim().length < 3} onClick={add}>Add</button>
          <button type="button" className="cs-btn" onClick={() => setDlg(null)}>Cancel</button></div>
      </Dialog>}
    </div>);
}
