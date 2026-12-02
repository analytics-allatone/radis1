/* v9.27.0 - "Disable permanently": a blocked program that keeps coming back is started by something - a cron
   line, a systemd unit, a shell start-up line, a shell loop. This panel asks the agent what that is (nothing is
   changed by the scan), lets the operator tick what to switch off, and shows each step's real result.
   POST /response/software-disable/scan | apply | undo. */
import React, { useCallback, useEffect, useState } from "react";
import { LuBan, LuRotateCcw } from "react-icons/lu";
import api from "../api/api";
import "./ResponseActions.css";
import "./AgentActivity.css";

const Q = { skipGlobalLoader: true };
const errText = (e) => e?.response?.data?.detail || e?.response?.data?.message || e?.message || String(e);
const KIND = { cron: "Scheduled job (cron)", shell: "Shell start-up file", systemd: "Service (systemd)", autostart: "Desktop autostart", initscript: "Init script" };

export function DisableButton({ agentName, path, onMsg }) {
  const [open, setOpen] = useState(false);
  if (!path || !String(path).startsWith("/")) return null;   // Linux paths only: the agent command is Linux-only
  return (
    <>
      {!open && <button type="button" className="cs-btn cs-btn-danger ra-btn-sm" onClick={() => setOpen(true)}
        title="Find what keeps starting this program and switch it off"><LuBan aria-hidden="true" /> Disable permanently…</button>}
      {open && <DisablePermanently agentName={agentName} path={path} onClose={() => setOpen(false)} onMsg={onMsg} />}
    </>
  );
}

export default function DisablePermanently({ agentName, path, onClose, onMsg }) {
  const [scan, setScan] = useState(null);
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(false);
  const [sel, setSel] = useState({});
  const [kill, setKill] = useState(true);
  const [lock, setLock] = useState(true);
  const [reason, setReason] = useState("");
  const [done, setDone] = useState(null);
  const [undo, setUndo] = useState(null);       // null | "ask" | reply
  const name = String(path).split("/").pop();

  const runScan = useCallback(async () => {
    setBusy(true); setErr(null);
    try {
      const r = await api.post("/response/software-disable/scan", { agent_name: agentName, path }, Q);
      const d = r.data?.data?.reply || {};
      if (!d.success) { setErr(d.error || d.summary || "The agent did not answer."); setScan(null); }
      else { setScan(d); setSel(Object.fromEntries((d.findings || []).map((f) => [f.id, true]))); }
    } catch (e) { setErr(errText(e)); }
    setBusy(false);
  }, [agentName, path]);
  useEffect(() => { runScan(); }, [runScan]);

  const apply = async () => {
    setBusy(true); setErr(null);
    try {
      const items = Object.keys(sel).filter((k) => sel[k]);
      const r = await api.post("/response/software-disable/apply", { agent_name: agentName, path, items, kill, lock_file: lock, reason: reason || null }, Q);
      const d = r.data?.data?.reply || {};
      if (!d.success) setErr(d.error || d.summary || "The agent did not answer - nothing was changed.");
      else { setDone(d); if (onMsg) onMsg(r.data?.message); }
    } catch (e) { setErr(errText(e)); }
    setBusy(false);
  };
  const runUndo = async () => {
    setBusy(true); setErr(null);
    try {
      const r = await api.post("/response/software-disable/undo", { agent_name: agentName, id: done.id }, Q);
      const d = r.data?.data?.reply || {};
      if (!d.success) { setErr(d.error || d.summary || "The agent did not answer - nothing was put back."); setUndo(null); }
      else { setUndo(d); if (onMsg) onMsg(r.data?.message); }
    } catch (e) { setErr(errText(e)); setUndo(null); }
    setBusy(false);
  };

  const findings = scan?.findings || [];
  const picked = findings.filter((f) => sel[f.id]).length;
  const nothing = scan && picked === 0 && !kill && !lock;

  return (
    <div className="ra-confirm aa-confirm dp-panel" role="group" aria-label={`Disable ${name} permanently`} data-testid="dp-panel">
      <strong className="ra-confirm-title">Disable {name} permanently on {agentName}</strong>
      <code className="dp-path">{path}</code>
      {err && <span className="ipd-err" role="alert">{err}</span>}
      {busy && !scan && !done && <span className="ra-hint" role="status">Asking the agent what runs this program and what starts it…</span>}

      {scan && !done && (
        <>
          <div className="dp-block">
            <b>Running now</b>
            {(scan.processes || []).length === 0 && <span className="ra-hint">No instance is running at this moment.</span>}
            {(scan.processes || []).map((p) => (
              <div key={p.pid} className="dp-row">pid {p.pid} · user {p.user || "unknown"}
                {(p.parents || []).length > 0 && <span className="ra-hint"> · started by {(p.parents || []).map((x) => `${x.name} (${x.pid})`).join(" ← ")}</span>}</div>))}
            {(scan.launchers || []).map((p) => (
              <div key={p.pid} className="dp-row">launcher: {p.name} (pid {p.pid}) <code className="dp-code">{p.cmdline}</code></div>))}
            {(scan.remotes || []).length > 0 && <div className="dp-row">It is connected to <b>{scan.remotes.join(", ")}</b>. Block these addresses in the Network connections tab.</div>}
          </div>

          <div className="dp-block">
            <b>What starts it again</b>
            {findings.length === 0 && (
              <span className="ra-hint">Nothing was found in {scan.sources_checked} cron tables, systemd units and shell start-up files{(scan.launchers || []).length ? " - the launcher above is what restarts it" : ". If it still comes back after this, something this scan does not read starts it (an at job, another program, a remote login)"}.</span>)}
            {findings.map((f) => (
              <label key={f.id} className="dp-find">
                <input type="checkbox" checked={!!sel[f.id]} onChange={(e) => setSel({ ...sel, [f.id]: e.target.checked })} />
                <span><span className="dp-kind">{KIND[f.kind] || f.kind}</span> {f.file}{f.kind === "systemd" || f.kind === "autostart" ? "" : ` · line ${f.line}`}{f.user ? ` · user ${f.user}` : ""}
                  <code className="dp-code">{f.text}</code>
                  <span className="ra-hint">Will: {f.action}. A copy of the file is kept on the agent.</span></span>
              </label>))}
          </div>

          <div className="dp-block">
            <label className="dp-opt"><input type="checkbox" checked={kill} onChange={(e) => setKill(e.target.checked)} /> Kill the running program and the shells that launch it</label>
            <label className="dp-opt"><input type="checkbox" checked={lock} onChange={(e) => setLock(e.target.checked)} /> Lock the program file: no permissions, cannot be changed or replaced (it is kept as evidence, not deleted)</label>
            <input type="text" value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Reason (optional)" aria-label="Reason" maxLength={500} />
          </div>
          <span className="ra-hint">Order on the machine: the start entries first, then the kill, then the lock - so nothing restarts it in between. Everything can be put back with Undo.</span>
          <div className="bo-actions">
            <button type="button" className="cs-btn" onClick={onClose} disabled={busy}>Cancel</button>
            <button type="button" className="cs-btn" onClick={runScan} disabled={busy}>Scan again</button>
            <button type="button" className="cs-btn cs-btn-danger" onClick={apply} disabled={busy || nothing}>{busy ? "Working…" : `Disable permanently${picked ? ` (${picked} ${picked === 1 ? "entry" : "entries"})` : ""}`}</button>
          </div>
        </>)}

      {done && (
        <>
          <div className="dp-block" role="status">
            <b>{done.failed ? `${done.done} steps done, ${done.failed} failed` : `All ${done.done} steps done`}</b>
            <ul className="dp-steps">{(done.steps || []).map((s, i) => (
              <li key={i} className={s.ok ? "dp-ok" : "dp-bad"}>{s.ok ? "Done" : "Failed"} · {s.detail}</li>))}</ul>
            {(done.still_running || []).length > 0 && <span className="ipd-err">Still running: {done.still_running.map((p) => `${p.name} (pid ${p.pid})`).join(", ")}</span>}
            {(done.remaining || []).length > 0 && <span className="ipd-err">{done.remaining.length} start {done.remaining.length === 1 ? "entry is" : "entries are"} still active: {done.remaining.map((f) => f.file).join(", ")}</span>}
            {(done.still_running || []).length === 0 && (done.remaining || []).length === 0 && !done.failed &&
              <span className="ra-hint">Nothing is running and no start entry is left. Keep the software block as a second guard.</span>}
          </div>
          {undo && undo !== "ask" && (
            <div className="dp-block" role="status"><b>Put back</b>
              <ul className="dp-steps">{(undo.steps || []).map((s, i) => <li key={i} className={s.ok ? "dp-ok" : "dp-bad"}>{s.ok ? "Done" : "Failed"} · {s.detail}</li>)}</ul></div>)}
          {undo === "ask" && (
            <div className="ra-confirm" role="alertdialog" aria-label="Undo">
              <span>Put back the start entries and the file's permissions? The program can run again afterwards.</span>
              <div className="bo-actions"><button type="button" className="cs-btn" onClick={() => setUndo(null)} disabled={busy}>Cancel</button>
                <button type="button" className="cs-btn cs-btn-danger" onClick={runUndo} disabled={busy}>{busy ? "Working…" : "Undo"}</button></div></div>)}
          <div className="bo-actions">
            {!undo && <button type="button" className="cs-btn" onClick={() => setUndo("ask")} disabled={busy}><LuRotateCcw aria-hidden="true" /> Undo…</button>}
            <button type="button" className="cs-btn cs-btn-primary" onClick={onClose} disabled={busy}>Close</button>
          </div>
        </>)}
      {!scan && !done && !busy && <div className="bo-actions"><button type="button" className="cs-btn" onClick={onClose}>Close</button>
        <button type="button" className="cs-btn" onClick={runScan}>Try again</button></div>}
    </div>
  );
}
