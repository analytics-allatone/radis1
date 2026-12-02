import { createPortal } from "react-dom";
import React, { useCallback, useEffect, useState } from "react";
import { LuShieldBan, LuShieldOff } from "react-icons/lu";

import { errText, isolate, isolationOf, release, when } from "./edrApi";
import "./Edr.css";

/* v9.19.0 - isolate a whole machine from the network (host containment), or release it. The RADIS channel stays up,
   so Release always works once the agent answers again. Nothing happens without the confirm. */
const AUTO = [["", "until I release it"], ["60", "1 hour"], ["240", "4 hours"], ["1440", "24 hours"]];

export default function IsolateButton({ agentName, onMsg }) {
  const [st, setSt] = useState(null);
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [form, setForm] = useState({ reason: "", allow: "", auto: "240" });
  const load = useCallback(() => isolationOf(agentName).then(setSt).catch(() => setSt(null)), [agentName]);
  useEffect(() => { load(); }, [load]);

  const doIsolate = async () => {
    setBusy(true); setErr("");
    try {
      const r = await isolate({ agent_name: agentName, reason: form.reason || null,
        allow: form.allow.split(",").map((x) => x.trim()).filter(Boolean), auto_release_minutes: form.auto ? Number(form.auto) : null });
      setSt(r.data); setOpen(false); onMsg && onMsg(r.message);
    } catch (e) { setErr(errText(e)); }
    setBusy(false);
  };
  const doRelease = async () => {
    setBusy(true); setErr("");
    try { const r = await release({ agent_name: agentName, reason: "released from the console" }); setSt(r.data); onMsg && onMsg(r.message); }
    catch (e) { setErr(errText(e)); }
    setBusy(false);
  };
  const isolated = st?.isolated;
  return (
    <span className="edr-iso">
      {isolated
        ? <>
            <span className="edr-iso-badge on" title={st.isolated_at ? `Isolated ${when(st.isolated_at)}${st.isolated_by ? ` by ${st.isolated_by}` : ""}` : "Isolated"}>
              <LuShieldBan aria-hidden="true" /> Isolated</span>
            <button type="button" className="cs-btn ra-btn-sm" disabled={busy} onClick={doRelease}><LuShieldOff aria-hidden="true" /> Release</button>
          </>
        : <button type="button" className="cs-btn cs-btn-danger ra-btn-sm" onClick={() => { setErr(""); setOpen(true); }}>
            <LuShieldBan aria-hidden="true" /> Isolate machine</button>}
      {err && !open && <span className="cs-msg cs-msg-err" role="alert">{err}</span>}
      {open && createPortal(
        <div className="edr-pop" onClick={(e) => { if (e.target === e.currentTarget) setOpen(false); }}>
          <div className="edr-card" role="dialog" aria-modal="true" aria-label={`Isolate ${agentName}`}>
            <h2>Isolate {agentName}</h2>
            <div className="edr-warn">This cuts <b>all</b> network traffic on the machine except the RADIS channel. Users lose network and remote access until you release it.
              The agent stays reachable, so you can always release it from here.</div>
            <label className="edr-field"><span>Reason (kept in the record)</span>
              <input type="text" value={form.reason} maxLength={500} onChange={(e) => setForm({ ...form, reason: e.target.value })} aria-label="Reason" /></label>
            <label className="edr-field"><span>Also keep these addresses reachable (comma-separated, optional)</span>
              <input type="text" value={form.allow} placeholder="10.0.0.5, 192.168.1.0/24" onChange={(e) => setForm({ ...form, allow: e.target.value })} aria-label="Also keep reachable" /></label>
            <label className="edr-field"><span>Release by itself after</span>
              <select value={form.auto} onChange={(e) => setForm({ ...form, auto: e.target.value })} aria-label="Release by itself after">
                {AUTO.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></label>
            {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
            <div className="edr-actions">
              <button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={doIsolate}>{busy ? "Isolating…" : "Isolate this machine"}</button>
              <button type="button" className="cs-btn" onClick={() => setOpen(false)}>Cancel</button>
            </div>
          </div>
        </div>, document.body)}
    </span>);
}
