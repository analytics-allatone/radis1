/* Backups → History (v9.3): every run with state, size, duration, object keys and checksum; live progress while active
   (poll 4 s); the run drawer has the full step log (copy / download), Retry, Cancel (in-page confirm), a short-lived
   download link and the written restore steps. Filters and the open run live in the URL.
   v9.6.0: each run shows its type (full / incremental / log), the chain it belongs to and how much compression saved;
   successful log backups are hidden unless "Show log backups" is ticked; ransomware-flagged backups are marked. */
import React, { useCallback, useEffect, useRef, useState } from "react";
import { LuRefreshCw, LuCopy, LuDownload, LuLink, LuSquare, LuFileText, LuShieldAlert } from "react-icons/lu";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import { Q, err, stateLabel, stateClass, isActive, bytes, dur, when, pct, saveText, copy, fetchRunLog, KIND_LABEL, typeLabel } from "./backup";

function Progress({ run }) {
  const p = run.progress || {};
  const v = pct(p);
  if (!isActive(run.state)) return null;
  return (
    <div className="bk-prog" aria-label={`Progress of run ${run.id}`}>
      {v != null ? <div className="au-progress" role="progressbar" aria-valuenow={v} aria-valuemin={0} aria-valuemax={100}><span style={{ width: `${v}%` }} /></div> : null}
      <span className="cs-sub">{p.phase || run.state}{v != null ? ` · ${bytes(p.bytes_done)} of ${bytes(p.bytes_total)} · parts ${p.parts_done || 0}/${p.parts_total || 0}` : ""}</span>
    </div>
  );
}

export function RunDrawer({ runId, onClose, onChanged, onMsg }) {
  const [run, setRun] = useState(null);
  const [error, setError] = useState(null);
  const [links, setLinks] = useState(null);
  const [restore, setRestore] = useState(null);
  const [confirm, setConfirm] = useState(false);
  const [note, setNote] = useState(null);
  const [busy, setBusy] = useState(false);
  const load = useCallback(async () => {
    try { const r = await api.get(`/backups/runs/${runId}`, Q); setRun(r.data?.data); setError(null); } catch (e) { setError(err(e)); }
  }, [runId]);
  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    if (!run || !isActive(run.state)) return undefined;
    const t = setInterval(load, 4000);
    return () => clearInterval(t);
  }, [run, load]);
  useEffect(() => {
    if (run?.state !== "done") { setRestore(null); return; }
    api.get(`/backups/runs/${runId}/restore`, Q).then((r) => setRestore(r.data?.data)).catch(() => setRestore(null));
  }, [run?.state, runId]);
  const logText = () => (run?.steps || []).map((s) => `${s.t}  ${s.step}: ${s.detail}`).join("\n");
  const act = async (what) => {
    setBusy(true); setNote(null);
    try {
      const r = await api.post(`/backups/runs/${runId}/${what}`, {}, Q);
      onMsg(r.data?.message); setConfirm(false); onChanged();
      if (what === "retry" && r.data?.data?.id) onClose(r.data.data.id); else load();
    } catch (e) { setError(err(e)); } finally { setBusy(false); }
  };
  const link = async () => {
    setBusy(true);
    try { const r = await api.post(`/backups/runs/${runId}/download-link`, { ttl_minutes: 15 }, Q); setLinks(r.data?.data?.links || []); }
    catch (e) { setError(err(e)); } finally { setBusy(false); }
  };
  const download = async () => {
    try { saveText(await fetchRunLog(runId), `backup-run-${runId}.log`); } catch (e) { setError(err(e)); }
  };
  return (
    <Drawer className="wo-drawer" label={`Backup run ${runId}`} onClose={() => onClose()} width="xl">
      <div className="wo-form">
        <h2><LuFileText aria-hidden="true" /> Run #{runId}{run ? ` - ${run.policy_name}` : ""} {run && <span className={`bk-pill ${stateClass(run.state)}`}>{stateLabel(run.state)}</span>}</h2>
        {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
        {run && <>
          <div className="vp-facts bk-facts">
            <span><b>What</b> {KIND_LABEL[run.kind]}{run.agent_name ? ` on ${run.agent_name}` : ""}</span>
            <span><b>Trigger</b> {run.trigger}{run.retry_of ? ` (retry of #${run.retry_of})` : ""}{run.created_by ? ` by ${run.created_by}` : ""}</span>
            <span><b>Started</b> {when(run.started_at || run.created_at)} · <b>Finished</b> {when(run.finished_at)} · <b>Duration</b> {dur(run.duration_s)}</span>
            <span><b>Size</b> {bytes(run.size_bytes)}{run.encrypted ? ` · encrypted, key ${run.key_id}` : ""}</span>
            {run.checksum && <span className="bk-wrap"><b>sha256</b> <code>{run.checksum}</code></span>}
            {run.artifact?.tool && <span><b>Tool</b> {run.artifact.tool}</span>}
            {run.upload?.mode && <span><b>Upload</b> {run.upload.mode}{run.upload.mode === "multipart" ? `, ${run.upload.parts_done}/${run.upload.parts} parts of ${bytes(run.upload.part_size)}` : ""}</span>}
          </div>
          <Progress run={run} />
          {run.error && <div className="cs-msg cs-msg-err" role="alert">{run.error}</div>}
          {(run.objects || []).length > 0 && (
            <ul className="bk-objects" aria-label="Objects">{run.objects.map((o) => <li key={o.key} className="wo-mono bk-wrap">{o.key} <span className="cs-sub">{o.role} · {bytes(o.size)}</span></li>)}</ul>)}
          {run.retention?.deleted && <div className="cs-msg cs-msg-warn" role="note">Retention deleted this backup from the bucket ({when(run.retention.at)}, by run #{run.retention.by_run}).</div>}
          {(run.retention?.deleted_keys || []).length > 0 && <p className="cs-sub">Retention after this run deleted {run.retention.deleted_keys.length} older object(s).</p>}
          <div className="wo-actions">
            {["failed", "cancelled"].includes(run.state) && <button type="button" className="cs-btn cs-btn-primary" onClick={() => act("retry")} disabled={busy}><LuRefreshCw aria-hidden="true" /> Retry</button>}
            {isActive(run.state) && run.state !== "cancelling" && !confirm && <button type="button" className="cs-btn cs-btn-danger" onClick={() => setConfirm(true)} disabled={busy}><LuSquare aria-hidden="true" /> Cancel run</button>}
            {run.state === "done" && !run.retention?.deleted && <button type="button" className="cs-btn" onClick={link} disabled={busy}><LuLink aria-hidden="true" /> Get download link</button>}
            <button type="button" className="cs-btn" onClick={async () => setNote((await copy(logText())) ? "log copied" : "could not copy - select the text")}><LuCopy aria-hidden="true" /> Copy log</button>
            <button type="button" className="cs-btn" onClick={download}><LuDownload aria-hidden="true" /> Download .log</button>
            {note && <span className="cs-sub" role="status">{note}</span>}
          </div>
          {confirm && (
            <div className="wv-confirm" role="alertdialog" aria-label="Confirm cancel">
              <span>Cancel run #{run.id}? The agent stops the dump / upload, the partial upload is aborted and the staging folder deleted.</span>
              <button type="button" className="cs-btn cs-btn-danger" onClick={() => act("cancel")} disabled={busy}>Cancel the run</button>
              <button type="button" className="cs-btn" onClick={() => setConfirm(false)}>Keep running</button>
            </div>)}
          {links && (
            <div className="bk-links" aria-label="Download links">
              {links.map((l) => (
                <div key={l.key} className="bk-link">
                  <span className="wo-mono bk-wrap">{l.role}: {l.key}</span>
                  <span className="cs-sub">valid until {when(l.expires_at)} - anyone with the link can download until then</span>
                  <div className="wo-actions"><a className="cs-btn" href={l.url} target="_blank" rel="noreferrer"><LuDownload aria-hidden="true" /> Open</a>
                    <button type="button" className="cs-btn" onClick={() => copy(l.url)}><LuCopy aria-hidden="true" /> Copy link</button></div>
                </div>))}
            </div>)}
          {restore && (
            <section className="bk-restore" aria-label="Restore steps">
              <h3>Restore steps</h3>
              <p className="cs-msg cs-msg-warn" role="note">{restore.note}</p>
              <ol>{restore.steps.map((s, i) => (
                <li key={i}><b>{s.title}</b> <span className="cs-sub">{s.shell}</span>
                  <pre className="cs-pre bk-pre">{s.commands.join("\n")}</pre>
                  {s.note && <p className="wo-hint">{s.note}</p>}</li>))}</ol>
            </section>)}
          <h3>Step log</h3>
          <ol className="au-steps bk-log" aria-label="Step log">{(run.steps || []).map((s, i) => (
            <li key={i}><time dateTime={s.t}>{when(s.t)}</time> <b>{s.step}</b> <span className="bk-wrap">{s.detail}</span></li>))}</ol>
        </>}
      </div>
    </Drawer>
  );
}

export default function HistoryTab({ view, setView, policies, onMsg, reloadPolicies }) {
  const [rows, setRows] = useState(null);
  const [total, setTotal] = useState(0);
  const [error, setError] = useState(null);
  const timer = useRef(null);
  const load = useCallback(async () => {
    const params = { limit: view.limit || 50 };
    if (view.policy) params.policy_id = view.policy;
    if (view.state) params.state = view.state;
    if (view.agent) params.agent_name = view.agent;
    if (view.logs) params.logs = true;
    try { const r = await api.get("/backups/runs", { ...Q, params }); setRows(r.data?.data?.items || []); setTotal(r.data?.data?.total || 0); setError(null); }
    catch (e) { setError(err(e)); }
  }, [view.policy, view.state, view.agent, view.limit, view.logs]);
  useEffect(() => { load(); }, [load]);
  const live = (rows || []).some((r) => isActive(r.state));
  useEffect(() => {
    clearInterval(timer.current);
    if (!live) return undefined;
    timer.current = setInterval(() => { load(); }, 4000);
    return () => clearInterval(timer.current);
  }, [live, load]);
  const agents = Array.from(new Set((policies || []).map((p) => p.agent_name).filter(Boolean)));
  return (
    <section className="cs-card" aria-labelledby="bk-hist">
      <div className="cs-row"><h2 id="bk-hist">History</h2>{live && <span className="cs-sub">live · refreshes every 4 s</span>}</div>
      <div className="bk-filters">
        <div className="cs-field"><label htmlFor="bh-pol">Policy</label>
          <select id="bh-pol" value={view.policy || ""} onChange={(e) => setView({ policy: Number(e.target.value) || 0 })}><option value="">All</option>
            {(policies || []).map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</select></div>
        <div className="cs-field"><label htmlFor="bh-st">State</label>
          <select id="bh-st" value={view.state || ""} onChange={(e) => setView({ state: e.target.value })}><option value="">All</option><option value="active">Running</option>
            <option value="done">Done</option><option value="failed">Failed</option><option value="cancelled">Cancelled</option></select></div>
        <div className="cs-field"><label htmlFor="bh-ag">Agent</label>
          <select id="bh-ag" value={view.agent || ""} onChange={(e) => setView({ agent: e.target.value })}><option value="">All</option>
            {agents.map((a) => <option key={a} value={a}>{a}</option>)}<option value="guardlynx-server">guardlynx-server (self-backup)</option></select></div>
        <label className="wo-check bk-logs-toggle"><input type="checkbox" checked={!!view.logs} onChange={(e) => setView({ logs: e.target.checked ? 1 : 0 })} /> Show log backups</label>
        <button type="button" className="cs-btn" onClick={load}><LuRefreshCw aria-hidden="true" /> Refresh</button>
      </div>
      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      {rows && rows.length === 0 && (
        <div className="cs-empty">{view.policy || view.state || view.agent ? "No run matches these filters." : "No backup has run yet. Press Backup now on a policy, or wait for its schedule."}</div>)}
      {rows && rows.length > 0 && (
        <div className="cs-table-wrap"><table className="cs-table bk-table">
          <thead><tr><th>Run</th><th>Type</th><th>State</th><th>Size</th><th>Duration</th><th>Object</th><th>Started</th></tr></thead>
          <tbody>{rows.map((r) => (
            <tr key={r.id} className={view.run === r.id ? "vp-selected" : ""}>
              <td><button type="button" className="vp-link" onClick={() => setView({ run: r.id })}><b>#{r.id} {r.policy_name}</b></button>
                <div className="cs-sub">{r.agent_name} · {r.trigger}</div></td>
              <td data-label="Type"><span className={`bk-pill bk-type-${r.backup_type || "full"}`}>{typeLabel(r.backup_type)}</span>
                {r.chain_id && r.chain_id !== r.id ? <div className="cs-sub">chain of #{r.chain_id}</div> : null}
                {r.flags?.ransomware?.suspected && <div className="bk-frozen"><LuShieldAlert aria-hidden="true" /> ransomware suspected</div>}</td>
              <td><span className={`bk-pill ${stateClass(r.state)}`}>{stateLabel(r.state)}</span><Progress run={r} />
                {r.error && <div className="cs-sub cl-danger bk-wrap">{r.error.slice(0, 160)}</div>}</td>
              <td data-label="Size">{bytes(r.size_bytes)}{r.saved_pct != null ? <div className="cs-sub">{r.saved_pct}% smaller than {bytes(r.source_bytes)}</div> : null}
                {r.encrypted ? <div className="cs-sub">encrypted</div> : null}</td>
              <td data-label="Duration">{dur(r.duration_s)}</td>
              <td className="wo-mono bk-wrap bk-key-col">{(r.objects || []).find((o) => o.role === "backup")?.key || "—"}
                {r.checksum && <div className="cs-sub" title={r.checksum}>sha256 {r.checksum.slice(0, 12)}…</div>}</td>
              <td data-label="Started">{when(r.started_at || r.created_at)}</td>
            </tr>))}</tbody>
        </table></div>)}
      {rows && total > rows.length && <button type="button" className="cs-btn" onClick={() => setView({ limit: (view.limit || 50) + 50 })}>Show more ({total - rows.length} older)</button>}
      {view.run ? <RunDrawer runId={view.run} onMsg={onMsg} onChanged={() => { load(); reloadPolicies(); }}
        onClose={(next) => setView({ run: next || 0 })} /> : null}
    </section>
  );
}
