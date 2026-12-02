/* Backups → Restore (v9.6.0): restore a policy's backups to a point in time.
   Pick the policy → what can be restored (per chain: from / to, "any second" when log backups cover it) → the moment
   (date and time to the second, in your time zone) → Check (the plan: which backups are used, what the copy will really
   contain) → where (agent, a NEW folder, the copy's port) → Start restore (in-page confirm). A restore builds a copy
   beside the original and never overwrites it; the result says where the copy is and what to do next. Running
   restores refresh every 4 s; Cancel has an in-page confirm. Also: Check the bucket now (integrity). */
import React, { useCallback, useEffect, useRef, useState } from "react";
import { LuRotateCcw, LuSearchCheck, LuShieldCheck, LuSquare, LuRefreshCw, LuTriangleAlert, LuCopy } from "react-icons/lu";

import api from "../api/api";
import { Q, err, bytes, when, typeLabel, toLocalInput, fromLocalInput, RESTORE_ACTIVE, restoreClass, pct, copy, KIND_LABEL } from "./backup";

function RestoreRow({ r, onCancel, open, toggle }) {
  const [full, setFull] = useState(null);
  const active = RESTORE_ACTIVE.includes(r.state);
  useEffect(() => {
    if (!open) return undefined;
    let dead = false;
    const get = () => api.get(`/backups/restores/${r.id}`, Q).then((x) => { if (!dead) setFull(x.data?.data); }).catch(() => {});
    get();
    const t = active ? setInterval(get, 4000) : null;
    return () => { dead = true; if (t) clearInterval(t); };
  }, [open, r.id, active, r.state]);
  const v = pct(r.progress);
  const res = (full || r).result;
  return (
    <>
      <tr>
        <td><button type="button" className="vp-link" onClick={toggle} aria-expanded={open}><b>#{r.id} {r.policy_name}</b></button>
          <div className="cs-sub">{r.agent_name} · by {r.created_by || "?"}</div></td>
        <td data-label="Moment">{when(r.target_time)}{r.restored_to && r.restored_to !== r.target_time ? <div className="cs-sub">contains up to {when(r.restored_to)}</div> : null}</td>
        <td data-label="Into" className="wo-mono bk-wrap">{r.target?.dir}{r.target?.port ? <div className="cs-sub">port {r.target.port}</div> : null}</td>
        <td><span className={`bk-pill ${restoreClass(r.state)}`}>{r.state}</span>
          {active && v != null && <div className="bk-prog"><div className="au-progress" role="progressbar" aria-valuenow={v} aria-valuemin={0} aria-valuemax={100} aria-label={`Download progress of restore ${r.id}`}><span style={{ width: `${v}%` }} /></div>
            <span className="cs-sub">{r.progress?.phase} · {bytes(r.progress?.bytes_done)} of {bytes(r.progress?.bytes_total)}</span></div>}
          {r.error && <div className="cs-sub cl-danger bk-wrap">{r.error.slice(0, 300)}</div>}</td>
        <td data-label="Started">{when(r.started_at || r.created_at)}</td>
        <td>{active && <button type="button" className="cs-btn cs-btn-danger" onClick={() => onCancel(r)} aria-label={`Cancel restore ${r.id}`}><LuSquare aria-hidden="true" /> Cancel</button>}</td>
      </tr>
      {open && (
        <tr className="bk-sub-row"><td colSpan={6}>
          {res && r.state === "done" && (
            <div className="bk-result" role="status"><b>The copy is ready - the original was not touched.</b>
              <ol>{(res.next_steps || []).map((s, i) => <li key={i}>{s}</li>)}</ol>
              {res.connect && <div className="wo-actions"><button type="button" className="cs-btn" onClick={() => copy(res.connect)}><LuCopy aria-hidden="true" /> Copy the connect command</button></div>}
            </div>)}
          {full?.plan?.runs && <p className="cs-sub">Used: {full.plan.runs.map((x) => `#${x.id} ${typeLabel(x.backup_type).toLowerCase()}`).join(", ")}</p>}
          <ol className="au-steps bk-log" aria-label={`Step log of restore ${r.id}`}>{((full || r).steps || (r.last_step ? [r.last_step] : [])).map((s, i) => (
            <li key={i}><time dateTime={s.t}>{when(s.t)}</time> <b>{s.step}</b> <span className="bk-wrap">{s.detail}</span></li>))}</ol>
        </td></tr>)}
    </>
  );
}

export default function RestoreTab({ view, setView, policies, onMsg }) {
  const list = (policies || []).filter((p) => p.capabilities?.restore);
  const pid = view.rp || 0;
  const policy = list.find((p) => p.id === pid) || null;
  const [points, setPoints] = useState(null);
  const [agents, setAgents] = useState([]);
  const [moment, setMoment] = useState("");
  const [plan, setPlan] = useState(null);
  const [planErr, setPlanErr] = useState(null);
  const [target, setTarget] = useState({ agent_name: "", dir: "", port: "", start: true });
  const [confirm, setConfirm] = useState(false);
  const [cancel, setCancel] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [restores, setRestores] = useState(null);
  const [verify, setVerify] = useState(null);
  const timer = useRef(null);

  const loadRestores = useCallback(async () => {
    try { const r = await api.get("/backups/restores", { ...Q, params: pid ? { policy_id: pid } : {} }); setRestores(r.data?.data?.items || []); } catch (e) { setError(err(e)); }
  }, [pid]);
  useEffect(() => { loadRestores(); }, [loadRestores]);
  const live = (restores || []).some((r) => RESTORE_ACTIVE.includes(r.state));
  useEffect(() => {
    clearInterval(timer.current);
    if (!live) return undefined;
    timer.current = setInterval(loadRestores, 4000);
    return () => clearInterval(timer.current);
  }, [live, loadRestores]);
  useEffect(() => { api.get("/backups/agents", Q).then((r) => setAgents(r.data?.data || [])).catch(() => {}); }, []);

  useEffect(() => {
    setPoints(null); setPlan(null); setPlanErr(null); setConfirm(false); setVerify(null); setError(null);
    if (!pid) return;
    let dead = false;
    api.get(`/backups/policies/${pid}/restore-points`, Q).then((r) => {
      if (dead) return;
      const d = r.data?.data;
      setPoints(d);
      const last = (d?.windows || []).slice(-1)[0];
      setMoment(last?.to ? toLocalInput(last.to, true) : "");
      setTarget((t) => ({ ...t, agent_name: d?.policy?.agent_name || "", port: d?.default_port || "" }));
    }).catch((e) => { if (!dead) setError(err(e)); });
    return () => { dead = true; };
  }, [pid]);

  const win = (agents.find((a) => a.agent_name === target.agent_name) || {}).os_key === "windows";
  const isDb = policy?.kind === "database";
  const check = async () => {
    setPlan(null); setPlanErr(null); setConfirm(false);
    const iso = fromLocalInput(moment);
    if (!iso) { setPlanErr("Choose the date and time to restore to."); return; }
    setBusy(true);
    try { const r = await api.post(`/backups/policies/${pid}/restore-plan`, { target_time: iso }, Q); setPlan(r.data?.data); }
    catch (e) { setPlanErr(err(e)); } finally { setBusy(false); }
  };
  const start = async () => {
    setConfirm(false); setBusy(true); setError(null);
    const body = { target_time: fromLocalInput(moment), dir: target.dir.trim(), start: !!target.start, agent_name: target.agent_name || undefined };
    if (isDb && target.port) body.port = Number(target.port);
    try {
      const r = await api.post(`/backups/policies/${pid}/restore`, body, Q);
      onMsg(r.data?.message); setPlan(null); setView({ restore: r.data?.data?.id || 0 }); loadRestores();
    } catch (e) { setError(err(e)); } finally { setBusy(false); }
  };
  const doCancel = async (r) => {
    setCancel(null);
    try { const x = await api.post(`/backups/restores/${r.id}/cancel`, {}, Q); onMsg(x.data?.message); loadRestores(); } catch (e) { onMsg(null, err(e)); }
  };
  const doVerify = async () => {
    setBusy(true); setVerify(null);
    try { const r = await api.post(`/backups/policies/${pid}/verify`, {}, Q); setVerify({ ...r.data?.data, message: r.data?.message }); }
    catch (e) { setError(err(e)); } finally { setBusy(false); }
  };
  const ws = points?.windows || [];
  const example = win ? "D:\\restore\\orders-2026-11-13" : "/var/restore/orders-2026-11-13";

  return (
    <section className="cs-card" aria-labelledby="bk-rst">
      <div className="cs-row"><h2 id="bk-rst"><LuRotateCcw aria-hidden="true" /> Restore to a point in time</h2>{live && <span className="cs-sub">live · refreshes every 4 s</span>}</div>
      <p className="wo-hint">A restore builds a copy in a new folder on the agent - for a database, a second instance on another port, recovered to the moment you choose.
        The original is never overwritten. Check the copy, then take from it what you need.</p>
      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      {policies && list.length === 0 && (
        <div className="cs-empty bk-howto"><b>No policy can be restored from here yet.</b> Automatic restore works for PostgreSQL (pg_basebackup), MariaDB / MySQL (mariabackup / xtrabackup)
          and application-server folders. Other backups (pg_dump, mysqldump, mongodump, Oracle, RADIS itself) are restored by hand: History → the run → Restore steps.</div>)}
      {list.length > 0 && (
        <div className="bk-restore-form">
          <div className="bk-filters">
            <div className="cs-field"><label htmlFor="br-pol">Policy</label>
              <select id="br-pol" value={pid || ""} onChange={(e) => setView({ rp: Number(e.target.value) || 0, restore: 0 })}><option value="">Choose…</option>
                {list.map((p) => <option key={p.id} value={p.id}>{p.name} ({KIND_LABEL[p.kind]}{p.agent_name ? ` · ${p.agent_name}` : ""})</option>)}</select></div>
            {pid ? <button type="button" className="cs-btn" onClick={doVerify} disabled={busy}><LuShieldCheck aria-hidden="true" /> Check the bucket now</button> : null}
          </div>
          {verify && (
            <div className={`cs-msg ${verify.missing?.length || verify.changed?.length ? "cs-msg-err" : verify.error ? "cs-msg-warn" : "cs-msg-ok"}`} role="status">
              {verify.message}{(verify.missing || []).concat(verify.changed || []).slice(0, 5).map((x) => <div key={x.key} className="wo-mono bk-wrap">backup #{x.run_id}: {x.key}{x.size != null ? ` (${x.size} bytes, expected ${x.expected})` : " (missing)"}</div>)}
            </div>)}
          {points?.protect?.frozen && (
            <div className="cs-msg cs-msg-err" role="alert"><LuTriangleAlert aria-hidden="true" /> Ransomware was suspected on the source at backup #{points.protect.run_id}: {points.protect.reason}.
              Choose a moment before that backup for a clean copy.</div>)}
          {pid && points && ws.length === 0 && <div className="cs-empty">This policy has no successful backup in the bucket yet.</div>}
          {ws.length > 0 && (
            <>
              <h3>What can be restored</h3>
              <ul className="bk-windows" aria-label="Restorable ranges">{ws.slice().reverse().map((w) => (
                <li key={w.chain_id} className="bk-window">
                  <b>{when(w.from)} → {when(w.to)}</b>
                  <span className={`bk-pill ${w.any_second ? "bk-ok" : ""}`}>{w.any_second ? "any second" : `${w.points.length} point${w.points.length === 1 ? "" : "s"} in time`}</span>
                  <span className="cs-sub">chain of full backup #{w.chain_id}: {w.backups} backup{w.backups === 1 ? "" : "s"}{w.logs ? `, ${w.logs} log backups` : ""} · {bytes(w.size_bytes)} in the bucket
                    {w.ransomware_run ? ` · ransomware suspected at #${w.ransomware_run}` : ""}{!w.any_second && w.points.length > 1 ? ` · at ${w.points.map((x) => when(x)).join(", ")}` : ""}</span>
                  <button type="button" className="cs-btn" onClick={() => { setMoment(toLocalInput(w.to, true)); setPlan(null); setPlanErr(null); }}>Use the newest moment</button>
                </li>))}</ul>
              {!ws.some((w) => w.any_second) && points?.capabilities?.pitr && <p className="wo-hint">To restore to any second, turn on <b>Continuous log backup</b> in the policy.</p>}
              <div className="bk-filters">
                <div className="cs-field"><label htmlFor="br-when">Restore to (your time zone, to the second)</label>
                  <input id="br-when" type="datetime-local" step="1" value={moment} onChange={(e) => { setMoment(e.target.value); setPlan(null); setPlanErr(null); }} /></div>
                <button type="button" className="cs-btn cs-btn-primary" onClick={check} disabled={busy || !moment}><LuSearchCheck aria-hidden="true" /> Check</button>
              </div>
              {planErr && <div className="cs-msg cs-msg-err" role="alert">{planErr}</div>}
              {plan && (
                <>
                  <div className={`cs-msg ${plan.exact ? "cs-msg-ok" : "cs-msg-warn"}`} role="status">
                    {plan.exact ? <>The copy will contain everything up to <b>{when(plan.restored_to)}</b>.</> : <>The copy will contain the backup of <b>{when(plan.restored_to)}</b> - the newest one before the moment you chose.</>}
                    {" "}{plan.runs.length} object{plan.runs.length === 1 ? "" : "s"}, {bytes(plan.download_bytes)} to download.</div>
                  {plan.notes.map((n, i) => <div key={i} className="cs-msg cs-msg-warn" role="note"><LuTriangleAlert aria-hidden="true" /> {n}</div>)}
                  <ol className="bk-plan" aria-label="Backups this restore uses">{plan.runs.map((x) => (
                    <li key={x.id}><span className={`bk-pill bk-type-${x.backup_type}`}>{typeLabel(x.backup_type)}</span> #{x.id} · {when(x.covers_to)} · {bytes(x.size_bytes)}{x.encrypted ? " · encrypted" : ""}</li>))}</ol>
                  <h3>Where</h3>
                  <div className="wo-grid3">
                    <div className="cs-field"><label htmlFor="br-agent">On the agent</label>
                      <select id="br-agent" value={target.agent_name} onChange={(e) => setTarget({ ...target, agent_name: e.target.value })}>
                        {!agents.some((a) => a.agent_name === target.agent_name) && target.agent_name && <option value={target.agent_name}>{target.agent_name}</option>}
                        {agents.map((a) => <option key={a.agent_name} value={a.agent_name}>{a.agent_name}{a.online === false ? " (offline)" : ""}</option>)}</select></div>
                    <div className="cs-field"><label htmlFor="br-dir">New folder for the copy</label>
                      <input id="br-dir" className="wo-mono" value={target.dir} onChange={(e) => setTarget({ ...target, dir: e.target.value })} placeholder={example} /></div>
                    {isDb && <div className="cs-field"><label htmlFor="br-port">Port of the copy</label>
                      <input id="br-port" type="number" min="1024" max="65535" value={target.port} onChange={(e) => setTarget({ ...target, port: e.target.value })} /></div>}
                  </div>
                  <p className="wo-hint">The folder must be new or empty and on a disk with room for the unpacked data (several times the download). It must not be the original or inside it.
                    {isDb ? " The copy listens on this machine only (127.0.0.1) on a port that is not the original's. The same major version of the database server must be installed on the agent." : ""}</p>
                  {isDb && <label className="wo-check"><input type="checkbox" checked={!!target.start} onChange={(e) => setTarget({ ...target, start: e.target.checked })} /> Start the copy after restoring</label>}
                  {confirm ? (
                    <div className="wv-confirm" role="alertdialog" aria-label="Confirm restore">
                      <span>Restore <b>{policy?.name}</b> to <b>{when(fromLocalInput(moment))}</b> into <b className="wo-mono">{target.dir}</b> on <b>{target.agent_name}</b>{isDb ? <> (port {target.port})</> : null}? The original is not touched.</span>
                      <button type="button" className="cs-btn cs-btn-primary" onClick={start} disabled={busy}>Start restore</button>
                      <button type="button" className="cs-btn" onClick={() => setConfirm(false)}>Cancel</button>
                    </div>
                  ) : (
                    <div className="wo-actions">
                      <button type="button" className="cs-btn cs-btn-primary" onClick={() => setConfirm(true)} disabled={busy || !target.dir.trim() || !target.agent_name || (isDb && !target.port)}><LuRotateCcw aria-hidden="true" /> Start restore…</button>
                      <button type="button" className="cs-btn" onClick={() => setPlan(null)}>Cancel</button>
                    </div>)}
                </>)}
            </>)}
        </div>)}
      <div className="cs-row"><h3>Restores{pid && policy ? ` of ${policy.name}` : ""}</h3><button type="button" className="cs-btn" onClick={loadRestores}><LuRefreshCw aria-hidden="true" /> Refresh</button></div>
      {cancel && (
        <div className="wv-confirm" role="alertdialog" aria-label="Confirm cancel restore">
          <span>Cancel restore <b>#{cancel.id}</b>? The agent stops; the folder <span className="wo-mono">{cancel.target?.dir}</span> stays as it is - delete it by hand.</span>
          <button type="button" className="cs-btn cs-btn-danger" onClick={() => doCancel(cancel)}>Cancel the restore</button>
          <button type="button" className="cs-btn" onClick={() => setCancel(null)}>Keep it running</button>
        </div>)}
      {restores && restores.length === 0 && <div className="cs-empty">No restore has been run{pid ? " for this policy" : ""} yet.</div>}
      {restores && restores.length > 0 && (
        <div className="cs-table-wrap"><table className="cs-table bk-table">
          <thead><tr><th>Restore</th><th>Moment</th><th>Into</th><th>State</th><th>Started</th><th aria-label="actions" /></tr></thead>
          <tbody>{restores.map((r) => <RestoreRow key={r.id} r={r} onCancel={setCancel} open={view.restore === r.id} toggle={() => setView({ restore: view.restore === r.id ? 0 : r.id })} />)}</tbody>
        </table></div>)}
    </section>
  );
}
