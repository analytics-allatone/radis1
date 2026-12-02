/* Patch jobs (v9.3): batches (install / rollback / OS pre-check / OS upgrade) with live progress (poll 5 s),
   pause / resume / cancel (cancel confirms in the page), per-job steps, the full text log (copy / download /
   fetch from the agent) and Retry. The selected batch lives in the URL (?pbatch=). */
import React, { useCallback, useEffect, useRef, useState } from "react";

import Drawer from "../components/Drawer/Drawer";
import {
  listBatches, getBatch, batchAction, jobLog, fetchJob, retryJob, errText, stateLabel, stateTone, isLive, phaseText, progressPct,
  when, elapsed, osLabel, KIND_LABEL, SCOPE_LABEL, REBOOT_LABEL, saveText, batchState,
} from "./patchJobs";
import "./Patching.css";

export function Pill({ state }) {
  return <span className={`pj-pill pj-pill-${stateTone(state)}`}>{stateLabel(state)}</span>;
}

export function JobLogDrawer({ job, onClose, onChanged }) {
  const [text, setText] = useState("");
  const [error, setError] = useState(null);
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState(false);
  const load = useCallback(async () => {
    try { setText(await jobLog(job.id)); setError(null); } catch (e) { setError(errText(e)); }
  }, [job.id]);
  useEffect(() => { load(); }, [load]);
  const copy = async () => {
    try { await navigator.clipboard.writeText(text); setMsg("copied"); } catch { setMsg("could not copy - select the text"); }
  };
  const fromAgent = async () => {
    setBusy(true); setMsg(null); setError(null);
    try { const d = await fetchJob(job.id); setMsg(d?.message || "fetched"); await load(); onChanged && onChanged(); }
    catch (e) { setError(errText(e)); } finally { setBusy(false); }
  };
  return (
    <Drawer title={`Patch job log - ${job.agent_name}`} subtitle={`job #${job.id} - ${KIND_LABEL[job.kind] || job.kind}`} onClose={onClose} width="xl">
      <p className="pj-hint">Everything the server and the agent recorded: the command and its parameters, every progress step (download / install n of m
        with names, reboot, back online, re-scan, verification), the result and the agent's own log with the package manager / Windows Update output.</p>
      <div className="pj-actions">
        <button type="button" className="cp-btn cp-btn-ghost" onClick={load}>Refresh</button>
        <button type="button" className="cp-btn cp-btn-ghost" onClick={fromAgent} disabled={busy}>{busy ? "Asking the agent..." : "Fetch from agent"}</button>
        <button type="button" className="cp-btn cp-btn-ghost" onClick={copy} disabled={!text}>Copy</button>
        <button type="button" className="cp-btn cp-btn-ghost" onClick={() => saveText(text, `patch-job-${job.id}-${job.agent_name}.log`)} disabled={!text}>Download .log</button>
        {msg && <span className="cp-cell-sub" role="status">{msg}</span>}
      </div>
      {error && <div className="cp-error" role="alert">{error}</div>}
      <pre className="pj-log cp-mt-sm" aria-label="Full patch job log">{text || (error ? "" : "loading...")}</pre>
    </Drawer>
  );
}

function paramsText(b) {
  const p = b.params || {};
  const parts = [];
  if (b.kind === "install") parts.push(SCOPE_LABEL[p.scope] || p.scope, ...(p.items && p.items.length ? [`${p.items.length} selected`] : []));
  if (b.kind === "rollback") parts.push(p.kb || (p.transaction_id ? `dnf/yum transaction ${p.transaction_id}` : `apt ${p.package}`));
  if (b.kind === "os_check" || b.kind === "os_upgrade") parts.push(p.method === "iso" ? `ISO ${p.iso_path}` : "via Windows Update / leapp / do-release-upgrade", ...(p.target ? [`target ${p.target}`] : []));
  if (p.reboot && b.kind !== "os_check") parts.push(`reboot ${REBOOT_LABEL[p.reboot.policy] || p.reboot.policy}${p.reboot.delay_minutes ? ` after ${p.reboot.delay_minutes} min` : ""}`);
  return parts.filter(Boolean).join(" - ");
}

export function BatchDetail({ batch, canControl, onChanged, onMsg }) {
  const [open, setOpen] = useState(null);
  const [logJob, setLogJob] = useState(null);
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(null);
  const act = async (what) => {
    setBusy(what);
    try { const r = await batchAction(batch.id, what); onMsg(r?.message); setConfirm(false); onChanged(); }
    catch (e) { onMsg(null, errText(e)); } finally { setBusy(null); }
  };
  const retry = async (j) => {
    setBusy(`retry:${j.id}`);
    try { const r = await retryJob(j.id); onMsg(r?.message); onChanged(); } catch (e) { onMsg(null, errText(e)); } finally { setBusy(null); }
  };
  const c = batch.counts || {};
  const finished = (c.done || 0) + (c.partial || 0) + (c.failed || 0) + (c.offline || 0) + (c.skipped || 0) + (c.cancelled || 0);
  const pct = c.total ? Math.round((finished / c.total) * 100) : 0;
  const openState = ["queued", "running", "paused"].includes(batch.state);
  return (
    <section className="cp-card cp-mt" aria-labelledby="pj-bd">
      <div className="cp-section-head">
        <div>
          <h3 id="pj-bd" style={{ margin: 0 }}>#{batch.id} {batch.name} <Pill state={batchState(batch)} /></h3>
          <p className="cp-lede">{KIND_LABEL[batch.kind]} - {paramsText(batch)}</p>
        </div>
        {canControl && (
          <div className="pj-actions">
            {(batch.state === "running" || batch.state === "queued") && <button type="button" className="cp-btn cp-btn-ghost" onClick={() => act("pause")} disabled={!!busy}>Pause</button>}
            {batch.state === "paused" && <button type="button" className="cp-btn" onClick={() => act("resume")} disabled={!!busy}>Resume</button>}
            {openState && !confirm && <button type="button" className="cp-btn cp-btn-ghost" onClick={() => setConfirm(true)} disabled={!!busy}>Cancel batch</button>}
          </div>)}
      </div>
      {confirm && (
        <div className="pj-confirm" role="alertdialog" aria-label="Confirm cancel">
          <span>Cancel batch #{batch.id}? Queued agents are not touched; agents already installing finish, reboot per the policy and are verified.</span>
          <div className="pj-actions">
            <button type="button" className="cp-btn" onClick={() => act("cancel")} disabled={!!busy}>Cancel the batch</button>
            <button type="button" className="cp-btn cp-btn-ghost" onClick={() => setConfirm(false)}>Keep running</button>
          </div>
        </div>)}
      <div className="pj-progress pj-progress-batch" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100} aria-label="Batch progress"><span style={{ width: `${pct}%` }} /></div>
      <div className="pj-facts">
        <span><b>Progress</b>{finished} / {c.total} ({pct}%)</span>
        <span><b>Done</b>{c.done || 0}{c.partial ? ` + ${c.partial} partly` : ""} - <b>Failed</b>{c.failed || 0} - <b>Offline</b>{c.offline || 0} - <b>Skipped</b>{c.skipped || 0}{c.cancelled ? ` - Cancelled ${c.cancelled}` : ""}</span>
        <span><b>Running</b>{c.active || 0}{c.rebooting ? ` (${c.rebooting} rebooting)` : ""} of {batch.concurrency} at a time - stop after {batch.stop_after_failures || "no"} failures</span>
        <span><b>Created</b>{when(batch.created_at)}{batch.created_by ? ` by ${batch.created_by}` : ""}</span>
        {batch.start_at && <span><b>Starts</b>{when(batch.start_at)}</span>}
        {batch.window_end && <span><b>Window ends</b>{when(batch.window_end)}</span>}
        <span><b>Finished</b>{when(batch.finished_at)}</span>
      </div>
      {batch.error && <div className="cp-error" role="alert">{batch.error}</div>}
      <div className="cp-table-wrap">
        <table className="cp-table cp-table-compact pj-table" aria-label="Jobs">
          <thead><tr><th>Agent</th><th>State</th><th>Progress</th><th>Elapsed</th><th aria-label="Actions" /></tr></thead>
          <tbody>{(batch.jobs || []).map((j) => {
            const pctJ = progressPct(j);
            return (
              <React.Fragment key={j.id}>
                <tr className={open === j.id ? "pj-row-open" : ""}>
                  <td><div className="cp-cell-title">{j.agent_name}</div><div className="cp-cell-sub">{osLabel(j.os)} - job #{j.id}</div></td>
                  <td><Pill state={j.state} />
                    {j.summary?.verified === true && <div className="cp-cell-sub">verified</div>}
                    {j.reboot?.required && j.reboot?.skipped && <div className="cp-cell-sub cp-text-warning">reboot needed</div>}</td>
                  <td className="cp-cell-wrap">{phaseText(j)}
                    {pctJ != null && isLive(j.state) && <div className="pj-progress" role="progressbar" aria-valuenow={pctJ} aria-valuemin={0} aria-valuemax={100} aria-label={`Progress ${j.agent_name}`}><span style={{ width: `${pctJ}%` }} /></div>}
                    {!isLive(j.state) && j.summary && (j.summary.installed || j.summary.failed) ? <div className="cp-cell-sub">{j.summary.installed} installed{j.summary.failed ? `, ${j.summary.failed} failed` : ""}</div> : null}
                    {j.kind === "os_check" && j.summary?.passed != null && <div className="cp-cell-sub">{j.summary.passed ? `passed${j.summary.target ? ` - ${j.summary.target}` : ""}` : `${j.summary.blockers} blocker(s)`}</div>}
                  </td>
                  <td className="cp-cell-sub">{elapsed(j.elapsed_s)}</td>
                  <td className="cp-cell-actions"><div className="pj-actions">
                    <button type="button" className="cp-btn cp-btn-ghost" onClick={() => setOpen(open === j.id ? null : j.id)} aria-expanded={open === j.id}>{open === j.id ? "Hide steps" : `${(j.steps || []).length} steps`}</button>
                    <button type="button" className="cp-btn cp-btn-ghost" onClick={() => setLogJob(j)} aria-label={`Full log of ${j.agent_name}`}>Full log</button>
                    {canControl && ["failed", "partial", "offline", "cancelled", "skipped"].includes(j.state) && j.kind !== "os_upgrade" && (
                      <button type="button" className="cp-btn cp-btn-ghost" onClick={() => retry(j)} disabled={!!busy} aria-label={`Retry ${j.agent_name}`}>Retry</button>)}
                  </div></td>
                </tr>
                {open === j.id && (
                  <tr className="pj-row-open"><td colSpan={5}>
                    <ol className="pj-steps" aria-label={`Steps of ${j.agent_name}`}>{(j.steps || []).map((s, i) => (
                      <li key={i}><time dateTime={s.t}>{when(s.t)}</time><span className="pj-src">{s.src === "agent" ? "agent" : "server"}</span><b>{s.step}</b> {s.detail}</li>))}</ol>
                  </td></tr>)}
              </React.Fragment>);
          })}</tbody>
        </table>
      </div>
      {logJob && <JobLogDrawer job={logJob} onClose={() => setLogJob(null)} onChanged={onChanged} />}
    </section>
  );
}

export default function PatchJobsPanel({ selected, onSelect, canControl, canAdmin, refreshKey }) {
  const [batches, setBatches] = useState(null);
  const [detail, setDetail] = useState(null);
  const [error, setError] = useState(null);
  const [msg, setMsg] = useState(null);
  const timer = useRef(null);
  const note = (m, e) => { setMsg(m || null); setError(e || null); };
  const load = useCallback(async () => {
    try { setBatches(await listBatches()); } catch (e) { setError(errText(e)); setBatches([]); }
  }, []);
  const loadDetail = useCallback(async (id) => {
    if (!id) { setDetail(null); return; }
    try { setDetail(await getBatch(id)); } catch (e) { setDetail(null); setError(errText(e)); }
  }, []);
  useEffect(() => { load(); }, [load, refreshKey]);
  useEffect(() => { loadDetail(Number(selected)); }, [selected, loadDetail, refreshKey]);
  const live = (batches || []).some((b) => ["queued", "running"].includes(b.state)) || (detail && !detail.finished_at);
  useEffect(() => {
    clearInterval(timer.current);
    if (!live) return undefined;
    timer.current = setInterval(() => { load(); loadDetail(Number(selected)); }, 5000);
    return () => clearInterval(timer.current);
  }, [live, load, loadDetail, selected]);
  const control = (b) => (b.kind === "install" ? canControl : canAdmin);

  return (
    <div aria-label="Patch jobs">
      {error && <div className="cp-error" role="alert">{error}</div>}
      {msg && <div className="cp-notice" role="status">{msg}</div>}
      {batches && batches.length === 0 && (
        <div className="cp-empty">No patch job yet. Tick agents in the table above and click <b>Install updates...</b>, roll back an update from an agent's
          patch list, or run an OS upgrade pre-check. Agents need v9.3 for patch jobs.</div>)}
      {batches && batches.length > 0 && (
        <div className="cp-table-wrap">
          <table className="cp-table cp-table-compact pj-table" aria-label="Patch batches">
            <thead><tr><th>Batch</th><th>Kind</th><th>State</th><th>Progress</th><th>Created</th></tr></thead>
            <tbody>{batches.map((b) => {
              const c = b.counts || {};
              return (
                <tr key={b.id} className={`cp-row-click ${Number(selected) === b.id ? "is-selected" : ""}`} onClick={() => onSelect(b.id)}>
                  <td><button type="button" className="cp-btn cp-btn-ghost" onClick={(e) => { e.stopPropagation(); onSelect(b.id); }} aria-current={Number(selected) === b.id ? "true" : undefined}>#{b.id} {b.name}</button>
                    {b.schedule_id ? <div className="cp-cell-sub">from schedule #{b.schedule_id}</div> : null}</td>
                  <td>{KIND_LABEL[b.kind] || b.kind}</td>
                  <td><Pill state={batchState(b)} />{b.error && <div className="cp-cell-sub cp-text-danger">{b.error}</div>}</td>
                  <td className="cp-cell-sub">{(c.done || 0) + (c.partial || 0)} done - {c.failed || 0} failed - {c.active || 0} running - {c.queued || 0} queued{c.skipped ? ` - ${c.skipped} skipped` : ""} / {c.total}</td>
                  <td className="cp-cell-sub">{when(b.created_at)}<div>{b.created_by}</div></td>
                </tr>);
            })}</tbody>
          </table>
        </div>)}
      {detail && <BatchDetail batch={detail} canControl={control(detail)} onChanged={() => { load(); loadDetail(detail.id); }} onMsg={note} />}
    </div>
  );
}
