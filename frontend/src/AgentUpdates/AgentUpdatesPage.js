/* Administration → Agent updates (v9.1) — /app/agent-updates, admin only.
   Releases (the bundled Linux agent, uploaded Windows builds: upload with drag/drop or file picker + version,
   set current, delete), fleet versions, upgrade batches with live progress (poll 5 s), pause / resume /
   cancel, per-agent Retry, history. The selected batch is in the URL (?batch=). ?new=1 opens the batch form. */
import React, { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { LuCircleArrowUp, LuUpload, LuTrash2, LuStar, LuPause, LuPlay, LuSquare, LuRefreshCw, LuPlus } from "react-icons/lu";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import JobLogDrawer from "./JobLogDrawer";   // v9.2.1: full upgrade log per job
import AgentConnections from "./AgentConnections";   // v9.26.0: encrypted agent connections
import useUrlFilters from "../hooks/useUrlFilters";
import { Q, err, label, stateClass, isActive, elapsed, when, mb, osLabel, previewBatch, startBatch, retryAgent } from "./upgrade";
import "../Console/Console.css";
import "../Waf/WafOps.css";
import "../Waf/WafOpsViews.css";
import "../Cloud/Cloud.css";
import "./AgentUpdates.css";

/* ── upload form (drawer) ─────────────────────────────────────────────── */
export function UploadForm({ onSaved, onClose }) {
  const [file, setFile] = useState(null);
  const [versionFile, setVersionFile] = useState(null);
  const [f, setF] = useState({ os: "windows", version: "", notes: "", min_from_version: "", set_current: true });
  const [drag, setDrag] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [progress, setProgress] = useState(null);
  const set = (k) => (e) => setF({ ...f, [k]: e.target.type === "checkbox" ? e.target.checked : e.target.value });
  const take = (list) => {
    Array.from(list || []).forEach((x) => {
      if (/^version\.txt$/i.test(x.name)) {
        setVersionFile(x);
        const r = new FileReader(); r.onload = () => setF((p) => ({ ...p, version: p.version || String(r.result || "").trim().split(/\r?\n/)[0] })); r.readAsText(x);
      } else setFile(x);
    });
  };
  const onDrop = (e) => { e.preventDefault(); setDrag(false); take(e.dataTransfer.files); };
  const save = async (e) => {
    e.preventDefault(); setError(null);
    if (!file) { setError("choose the agent executable first (window_agent.exe from the build PC)"); return; }
    if (!f.version.trim()) { setError("version is required — drop version.txt from the build or type it (e.g. 9.1.1)"); return; }
    const fd = new FormData();
    fd.append("file", file); fd.append("os", f.os); fd.append("version", f.version.trim());
    if (versionFile) fd.append("version_file", versionFile);
    if (f.notes.trim()) fd.append("notes", f.notes.trim());
    if (f.min_from_version.trim()) fd.append("min_from_version", f.min_from_version.trim());
    fd.append("set_current", f.set_current ? "true" : "false");
    setBusy(true);
    try {
      const r = await api.post("/agent-releases/upload", fd, { ...Q, headers: { "Content-Type": "multipart/form-data" },
        onUploadProgress: (ev) => { if (ev.total) setProgress(Math.round((ev.loaded / ev.total) * 100)); } });
      onSaved(r.data?.data, r.data?.message);
    } catch (x) { setError(err(x)); setBusy(false); setProgress(null); }
  };
  return (
    <Drawer className="wo-drawer" label="Upload agent build" onClose={onClose} closeOnScrim={false} width="wide">
      <form className="wo-form" onSubmit={save} aria-label="Upload agent build">
        <h2><LuUpload aria-hidden="true" /> Upload an agent build</h2>
        <p className="wo-hint">Windows: build on the build PC with <code>build-and-install.ps1 -BuildOnly</code> (see WINDOWS.md) and drop
          <code>dist\window_agent.exe</code> together with <code>dist\version.txt</code> here. The server computes the sha256; up to 200 MB.</p>
        {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
        <div className={`au-drop ${drag ? "au-drop-over" : ""}`} onDragOver={(e) => { e.preventDefault(); setDrag(true); }} onDragLeave={() => setDrag(false)} onDrop={onDrop}
          data-testid="au-drop">
          <LuUpload aria-hidden="true" />
          <div>{file ? <><b>{file.name}</b> · {mb(file.size)}{versionFile ? " · version.txt read" : ""}</> : "Drag window_agent.exe (and version.txt) here"}</div>
          <label className="cs-btn wo-file-btn">Choose file<input type="file" className="wo-file-input" aria-label="Agent executable" multiple
            accept=".exe,.txt,application/octet-stream" onChange={(e) => { take(e.target.files); e.target.value = ""; }} /></label>
        </div>
        <div className="wo-grid2">
          <div className="cs-field"><label htmlFor="au-os">Operating system</label>
            <select id="au-os" value={f.os} onChange={set("os")}><option value="windows">Windows</option><option value="linux">Linux</option></select></div>
          <div className="cs-field"><label htmlFor="au-ver">Version</label>
            <input id="au-ver" required value={f.version} onChange={set("version")} placeholder="9.1.1" className="wo-mono" /></div>
          <div className="cs-field"><label htmlFor="au-min">Minimum agent version that can self-update (optional)</label>
            <input id="au-min" value={f.min_from_version} onChange={set("min_from_version")} placeholder="9.1.0" className="wo-mono" /></div>
          <div className="cs-field"><label htmlFor="au-notes">Notes (optional)</label>
            <input id="au-notes" value={f.notes} onChange={set("notes")} placeholder="what changed, who built it" /></div>
        </div>
        <label className="wo-check"><input type="checkbox" checked={!!f.set_current} onChange={set("set_current")} />
          Set as the current {osLabel(f.os)} release (what Upgrade installs)</label>
        {progress != null && <div className="au-progress" role="progressbar" aria-valuenow={progress} aria-valuemin={0} aria-valuemax={100}><span style={{ width: `${progress}%` }} /></div>}
        <div className="wo-actions">
          <button type="submit" className="cs-btn cs-btn-primary" disabled={busy}>{busy ? `Uploading${progress != null ? ` ${progress}%` : "…"}` : "Save"}</button>
          <button type="button" className="cs-btn" onClick={onClose} disabled={busy}>Cancel</button>
        </div>
      </form>
    </Drawer>
  );
}

/* ── new batch form (drawer) ──────────────────────────────────────────── */
export function BatchForm({ agents, groups, releases, onSaved, onClose, initial }) {
  const [f, setF] = useState({ kind: "all", agents: [], group_ids: [], os: "", concurrency: 5, stop_after_failures: 3, start_at: "", allow_downgrade: false,
    linux: "", windows: "", ...(initial || {}) });
  const [plan, setPlan] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const set = (k) => (e) => setF({ ...f, [k]: e.target.type === "checkbox" ? e.target.checked : e.target.value });
  const body = () => {
    const b = { os: f.os || null, concurrency: Number(f.concurrency) || 5, stop_after_failures: Number(f.stop_after_failures) || 0, allow_downgrade: !!f.allow_downgrade,
      start_at: f.start_at ? new Date(f.start_at).toISOString() : null, release_ids: {} };
    if (f.linux) b.release_ids.linux = Number(f.linux);
    if (f.windows) b.release_ids.windows = Number(f.windows);
    if (f.kind === "all") b.all = true;
    else if (f.kind === "groups") b.group_ids = f.group_ids.map(Number);
    else b.agents = f.agents;
    return b;
  };
  const toggle = (k, v) => setF((p) => ({ ...p, [k]: p[k].includes(v) ? p[k].filter((x) => x !== v) : [...p[k], v] }));
  const preview = async () => {
    setBusy(true); setError(null);
    try { setPlan(await previewBatch(body())); } catch (x) { setError(err(x)); } finally { setBusy(false); }
  };
  const save = async (e) => {
    e.preventDefault(); setBusy(true); setError(null);
    try { const d = await startBatch(body()); onSaved(d?.data, d?.message); } catch (x) { setError(err(x)); setBusy(false); }
  };
  const rel = (o) => releases.filter((r) => r.os === o && r.present);
  return (
    <Drawer className="wo-drawer" label="New upgrade" onClose={onClose} closeOnScrim={false} width="xl">
      <form className="wo-form" onSubmit={save} aria-label="New upgrade batch">
        <h2><LuCircleArrowUp aria-hidden="true" /> Upgrade agents</h2>
        {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
        <div className="vp-modes" role="radiogroup" aria-label="Which agents">
          {[["all", "All agents"], ["groups", "Groups"], ["agents", "Pick agents"]].map(([k, l]) => (
            <button type="button" key={k} className="cs-btn" role="radio" aria-checked={f.kind === k} onClick={() => setF({ ...f, kind: k })}>{l}</button>))}
        </div>
        {f.kind === "groups" && (
          <div className="au-picks" role="group" aria-label="Groups">
            {groups.length === 0 && <span className="cs-sub">No groups.</span>}
            {groups.map((g) => <label key={g.group_id} className="wo-check"><input type="checkbox" checked={f.group_ids.includes(String(g.group_id))} onChange={() => toggle("group_ids", String(g.group_id))} /> {g.group_name}</label>)}
          </div>)}
        {f.kind === "agents" && (
          <div className="au-picks au-picks-agents" role="group" aria-label="Agents">
            {agents.map((a) => <label key={a.agent_name} className="wo-check"><input type="checkbox" checked={f.agents.includes(a.agent_name)} onChange={() => toggle("agents", a.agent_name)} />
              {a.agent_name} <span className="cs-sub">{a.agent_version ? `v${a.agent_version}` : "?"} · {osLabel(a.os_key)}{a.is_active ? "" : " · offline"}</span></label>)}
          </div>)}
        <div className="wo-grid3">
          <div className="cs-field"><label htmlFor="au-bos">Only this OS</label>
            <select id="au-bos" value={f.os} onChange={set("os")}><option value="">Both</option><option value="linux">Linux</option><option value="windows">Windows</option></select></div>
          <div className="cs-field"><label htmlFor="au-rl">Linux release</label>
            <select id="au-rl" value={f.linux} onChange={set("linux")}><option value="">Current</option>{rel("linux").map((r) => <option key={r.id} value={r.id}>{r.version}{r.is_current ? " (current)" : ""}</option>)}</select></div>
          <div className="cs-field"><label htmlFor="au-rw">Windows release</label>
            <select id="au-rw" value={f.windows} onChange={set("windows")}><option value="">Current</option>{rel("windows").map((r) => <option key={r.id} value={r.id}>{r.version}{r.is_current ? " (current)" : ""}</option>)}</select></div>
          <div className="cs-field"><label htmlFor="au-cc">Agents at a time</label>
            <input id="au-cc" type="number" min="1" max="100" value={f.concurrency} onChange={set("concurrency")} /></div>
          <div className="cs-field"><label htmlFor="au-sf">Stop after failures (0 = never)</label>
            <input id="au-sf" type="number" min="0" max="1000" value={f.stop_after_failures} onChange={set("stop_after_failures")} /></div>
          <div className="cs-field"><label htmlFor="au-sa">Start at (maintenance window, optional)</label>
            <input id="au-sa" type="datetime-local" value={f.start_at} onChange={set("start_at")} /></div>
        </div>
        <label className="wo-check"><input type="checkbox" checked={!!f.allow_downgrade} onChange={set("allow_downgrade")} /> Allow downgrades (install an older release than the agent runs)</label>
        <div className="wo-actions">
          <button type="button" className="cs-btn" onClick={preview} disabled={busy}>Preview</button>
          <button type="submit" className="cs-btn cs-btn-primary" disabled={busy}>Start upgrade</button>
          <button type="button" className="cs-btn" onClick={onClose} disabled={busy}>Cancel</button>
        </div>
        {plan && (
          <div className="au-plan" aria-label="Plan">
            {(plan.agents || []).some((a) => !a.skip && a.warning) ? <p className="cs-msg cs-msg-warn" role="note">Some agents have never reported a version: agents older than 9.1.1 have no self-update command. If they fail with that message, install 9.1.1 on them once by hand (Installation page); every later version is then one click.</p> : null}
            <p><b>{plan.to_upgrade}</b> agent{plan.to_upgrade === 1 ? "" : "s"} will be upgraded, {plan.skipped} skipped.
              {Object.entries(plan.releases || {}).map(([o, r]) => ` ${osLabel(o)} → ${r.version}`).join(" ·")}</p>
            <table className="cs-table"><thead><tr><th>Agent</th><th>OS</th><th>From → to</th><th>Note</th></tr></thead>
              <tbody>{(plan.agents || []).map((a) => <tr key={a.agent_name} className={a.skip ? "wo-row-dim" : ""}><td>{a.agent_name}{a.group ? <span className="cs-sub"> · {a.group}</span> : null}</td>
                <td>{osLabel(a.os)}</td><td className="wo-mono">{a.from_version || "?"} → {a.to_version || "?"}</td><td>{a.skip || a.warning || (a.online ? "" : "offline — waits up to 24 h")}</td></tr>)}</tbody></table>
          </div>)}
      </form>
    </Drawer>
  );
}

/* ── batch detail ─────────────────────────────────────────────────────── */
function BatchDetail({ batch, onChanged, onMsg }) {
  const [open, setOpen] = useState(null);
  const [logJob, setLogJob] = useState(null);   // v9.2.1: full log drawer
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(null);
  const act = async (what) => {
    setBusy(what);
    try { const r = await api.post(`/agent-updates/batches/${batch.id}/${what}`, {}, Q); onMsg(r.data?.message); setConfirm(false); onChanged(); }
    catch (e) { onMsg(null, err(e)); } finally { setBusy(null); }
  };
  const retry = async (name) => {
    setBusy(`retry:${name}`);
    try { const d = await retryAgent(name); onMsg(d?.message); onChanged(); } catch (e) { onMsg(null, err(e)); } finally { setBusy(null); }
  };
  const c = batch.counts || {};
  const finished = (c.done || 0) + (c.failed || 0) + (c.rolled_back || 0) + (c.offline || 0) + (c.skipped || 0) + (c.cancelled || 0);
  const pct = c.total ? Math.round((finished / c.total) * 100) : 0;
  return (
    <section className="cs-card au-detail-card" aria-labelledby="au-bd">
      <div className="cs-row">
        <h2 id="au-bd">#{batch.id} {batch.name} <span className={`au-pill ${stateClass(batch.state)}`}>{label(batch.state)}</span></h2>
        <div className="wo-actions">
          {(batch.state === "running" || batch.state === "queued") && <button type="button" className="cs-btn" onClick={() => act("pause")} disabled={!!busy}><LuPause aria-hidden="true" /> Pause</button>}
          {batch.state === "paused" && <button type="button" className="cs-btn cs-btn-primary" onClick={() => act("resume")} disabled={!!busy}><LuPlay aria-hidden="true" /> Resume</button>}
          {["queued", "running", "paused"].includes(batch.state) && !confirm && <button type="button" className="cs-btn cs-btn-danger" onClick={() => setConfirm(true)} disabled={!!busy}><LuSquare aria-hidden="true" /> Cancel batch</button>}
        </div>
      </div>
      {confirm && (
        <div className="au-confirm" role="alertdialog" aria-label="Confirm cancel">
          <span>Cancel batch #{batch.id}? Queued agents are not upgraded; agents already installing finish and are verified.</span>
          <button type="button" className="cs-btn cs-btn-danger" onClick={() => act("cancel")} disabled={!!busy}>Cancel the batch</button>
          <button type="button" className="cs-btn" onClick={() => setConfirm(false)}>Keep running</button>
        </div>)}
      <div className="au-progress au-progress-batch" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100} aria-label="Batch progress"><span style={{ width: `${pct}%` }} /></div>
      <div className="vp-facts">
        <span><b>Progress</b> {finished} / {c.total} ({pct}%)</span>
        <span><b>Done</b> {c.done || 0} · <b>Failed</b> {c.failed || 0} · <b>Rolled back</b> {c.rolled_back || 0} · <b>Offline</b> {c.offline || 0} · <b>Skipped</b> {c.skipped || 0}{c.cancelled ? ` · Cancelled ${c.cancelled}` : ""}</span>
        <span><b>Running</b> {c.active || 0} of {batch.concurrency} at a time · stop after {batch.stop_after_failures || "∞"} failures</span>
        <span><b>Scope</b> {batch.scope?.kind}{batch.scope?.os ? ` · ${osLabel(batch.scope.os)}` : ""}{batch.scope?.group_ids ? ` · groups ${batch.scope.group_ids.join(", ")}` : ""}</span>
        <span><b>Created</b> {when(batch.created_at)}{batch.created_by ? ` by ${batch.created_by}` : ""}{batch.start_at ? ` · starts ${when(batch.start_at)}` : ""}</span>
        <span><b>Finished</b> {when(batch.finished_at)}</span>
      </div>
      {batch.error && <div className="cs-msg cs-msg-err" role="alert">{batch.error}</div>}
      <div className="cs-table-wrap">
        <table className="cs-table au-jobs">
          <thead><tr><th>Agent</th><th>From → to</th><th>Step</th><th>Elapsed</th><th>Detail</th><th aria-label="actions" /></tr></thead>
          <tbody>{(batch.jobs || []).map((j) => (
            <React.Fragment key={j.id}>
              <tr className={isActive(j.state) ? "au-row-busy" : ""}>
                <td><b>{j.agent_name}</b><div className="cs-sub">{osLabel(j.os)}</div></td>
                <td className="wo-mono">{j.from_version || "?"} → {j.to_version || "?"}</td>
                <td><span className={`au-pill ${stateClass(j.state)}`}>{label(j.state)}</span></td>
                <td>{elapsed(j.elapsed_s)}</td>
                <td className="au-detail wo-wrap">{j.error || j.steps?.[j.steps.length - 1]?.detail || "waiting"}
                  {(j.steps?.length > 0 || j.helper_log) && <button type="button" className="au-link" onClick={() => setOpen(open === j.id ? null : j.id)} aria-expanded={open === j.id}>
                    {open === j.id ? "hide" : `${j.steps?.length || 0} steps${j.helper_log ? " + helper log" : ""}`}</button>}</td>
                <td className="au-job-actions">
                  <button type="button" className="cs-btn" onClick={() => setLogJob(j)} aria-label={`Full log of ${j.agent_name}`}>Full log</button>
                  {["failed", "rolled_back", "offline", "cancelled"].includes(j.state) && (
                  <button type="button" className="cs-btn" onClick={() => retry(j.agent_name)} disabled={!!busy} aria-label={`Retry ${j.agent_name}`}><LuRefreshCw aria-hidden="true" /> Retry</button>)}</td>
              </tr>
              {open === j.id && (
                <tr className="au-steps-row"><td colSpan={6}>
                  <ol className="au-steps">{(j.steps || []).map((s, i) => <li key={i}><time dateTime={s.t}>{when(s.t)}</time> <b>{label(s.step)}</b> {s.detail}</li>)}</ol>
                  {j.helper_log && <pre className="cs-pre au-log" aria-label="Update helper log">{j.helper_log}</pre>}
                </td></tr>)}
            </React.Fragment>))}</tbody>
        </table>
      </div>
      {logJob && <JobLogDrawer job={logJob} onClose={() => setLogJob(null)} onChanged={onChanged} />}
    </section>
  );
}

/* ── the page ─────────────────────────────────────────────────────────── */
export default function AgentUpdatesPage() {
  const [f, setF] = useUrlFilters({ batch: 0, new: 0 });
  const [releases, setReleases] = useState(null);
  const [bundled, setBundled] = useState(null);
  const [fleet, setFleet] = useState(null);
  const [batches, setBatches] = useState([]);
  const [detail, setDetail] = useState(null);
  const [agents, setAgents] = useState([]);
  const [groups, setGroups] = useState([]);
  const [error, setError] = useState(null);
  const [msg, setMsg] = useState(null);
  const [drawer, setDrawer] = useState(null);
  const [confirm, setConfirm] = useState(null);
  const timer = useRef(null);
  const note = (m, e) => { setMsg(m || null); setError(e || null); };

  const load = useCallback(async () => {
    try {
      const [r, fl, b] = await Promise.all([api.get("/agent-releases", Q), api.get("/agent-releases/fleet", Q), api.get("/agent-updates/batches", Q)]);
      setReleases(r.data?.data?.releases || []); setBundled(r.data?.data); setFleet(fl.data?.data); setBatches(b.data?.data || []);
      setError((e) => (e && e.startsWith("Only an admin") ? e : null));
    } catch (e) { setError(e?.response?.status === 403 ? "Only an admin can manage agent releases and upgrades." : err(e)); }
  }, []);
  const loadDetail = useCallback(async (id) => {
    if (!id) { setDetail(null); return; }
    try { const r = await api.get(`/agent-updates/batches/${id}`, Q); setDetail(r.data?.data); } catch (e) { setDetail(null); setError(err(e)); }
  }, []);
  useEffect(() => { load(); }, [load]);
  useEffect(() => { loadDetail(Number(f.batch)); }, [f.batch, loadDetail]);
  const live = batches.some((b) => ["queued", "running"].includes(b.state)) || (detail && ["queued", "running", "paused", "cancelled"].includes(detail.state) && !detail.finished_at);
  useEffect(() => {
    clearInterval(timer.current);
    if (!live) return undefined;
    timer.current = setInterval(() => { load(); loadDetail(Number(f.batch)); }, 5000);
    return () => clearInterval(timer.current);
  }, [live, load, loadDetail, f.batch]);
  useEffect(() => {
    if (!Number(f.new)) return;
    Promise.all([api.get("/get-agents", Q), api.get("/existing-groups", Q)]).then(([a, g]) => {
      setAgents((a.data?.data?.agents || []).map((x) => ({ ...x, os_key: /windows/i.test(x.os || "") ? "windows" : "linux" })));
      setGroups(g.data?.data?.groups || []);
      setDrawer({ kind: "batch" });
    }).catch((e) => setError(err(e)));
  }, [f.new]);

  const openBatchForm = () => setF({ new: 1 });
  const closeDrawer = () => { setDrawer(null); if (Number(f.new)) setF({ new: 0 }); };
  const saved = (data, m) => { closeDrawer(); note(m); load(); if (data?.id && data?.jobs) setF({ batch: data.id, new: 0 }); };
  const setCurrent = async (r) => {
    try { const x = await api.post(`/agent-releases/${r.id}/current`, {}, Q); note(x.data?.message); load(); } catch (e) { note(null, err(e)); }
  };
  const remove = (r) => setConfirm({ text: `Delete ${osLabel(r.os)} agent ${r.version} (${r.file_name}, ${mb(r.size)}) from the server?`, run: async () => {
    setConfirm(null);
    try { const x = await api.delete(`/agent-releases/${r.id}`, Q); note(x.data?.message); load(); } catch (e) { note(null, err(e)); }
  } });

  return (
    <div className="cs-page cl-page au-page">
      <header className="cs-head">
        <div><h1>Agent updates</h1>
          <p className="cs-lede">Agent builds the server hands out and one-click upgrades of installed agents, per agent, per group or fleet-wide. Each agent downloads
            the release, verifies it, swaps the binary, restarts once and rolls back by itself if the new version does not connect.</p></div>
        <div className="wo-actions">
          <button type="button" className="cs-btn" onClick={() => setDrawer({ kind: "upload" })} disabled={releases === null}><LuUpload aria-hidden="true" /> Upload Windows build</button>
          <button type="button" className="cs-btn cs-btn-primary" onClick={openBatchForm} disabled={releases === null}><LuPlus aria-hidden="true" /> New upgrade</button>
        </div>
      </header>
      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
      {confirm && (
        <div className="wv-confirm" role="alertdialog" aria-label="Confirm"><span>{confirm.text}</span>
          <button type="button" className="cs-btn cs-btn-danger" onClick={confirm.run}>Delete</button>
          <button type="button" className="cs-btn" onClick={() => setConfirm(null)}>Cancel</button></div>)}

      <div className="au-top">
        <section className="cs-card" aria-labelledby="au-rel">
          <div className="cs-row"><h2 id="au-rel"><LuCircleArrowUp aria-hidden="true" /> Releases</h2>
            {bundled?.bundled_error && <span className="cs-sub cl-danger">{bundled.bundled_error}</span>}</div>
          {releases && releases.length === 0 && (
            <div className="cs-empty cl-howto"><b>No agent release.</b> The Linux agent (<code>src/binaries/linux_agent</code>) is registered automatically when the server
              starts. For Windows, build the exe on the build PC (<code>agent\build-and-install.ps1 -BuildOnly</code>) and upload <code>dist\window_agent.exe</code> with its <code>version.txt</code> here.</div>)}
          {releases && releases.length > 0 && (
            <p className="cs-sub">The release marked <b>“current”</b> is what <b>Upgrade</b> sends to installed agents <em>and</em> what new installs
              download from the Installation page. Uploading alone changes no installed agent: start an upgrade (agents 9.1.1+, Windows 9.2.1+)
              or reinstall older agents by hand.</p>)}
          {releases && releases.length > 0 && (
            <div className="cs-table-wrap"><table className="cs-table">
              <thead><tr><th>OS</th><th>Version</th><th>File</th><th>Uploaded</th><th aria-label="actions" /></tr></thead>
              <tbody>{releases.map((r) => (
                <tr key={r.id} className={r.is_current ? "au-current" : ""}>
                  <td>{osLabel(r.os)}</td>
                  <td><b className="wo-mono">{r.version}</b>{r.is_current && <span className="au-pill au-ok"> current</span>}{!r.present && <span className="au-pill au-bad"> file missing</span>}
                    {r.min_from_version && <div className="cs-sub">from ≥ {r.min_from_version}</div>}</td>
                  <td><span className="au-file">{r.file_name} · {mb(r.size)}</span><div className="cs-sub wo-mono au-file" title={r.sha256}>sha256 {r.sha256.slice(0, 12)}…</div></td>
                  <td>{when(r.uploaded_at)}<div className="cs-sub">{r.source === "bundled" ? (r.notes || "shipped with the server") : `${r.uploaded_by || ""}${r.notes ? ` · ${r.notes}` : ""}`}</div>
                    {r.path && <div className="cs-sub wo-mono" title="inside the sentinel-api container">{r.path}</div>}</td>
                  <td><div className="wo-actions">
                    {!r.is_current && r.present && <button type="button" className="cs-btn" onClick={() => setCurrent(r)} aria-label={`Set ${r.os} ${r.version} current`}><LuStar aria-hidden="true" /> Set current</button>}
                    {!r.is_current && r.source !== "bundled" && <button type="button" className="cs-btn cs-btn-danger" onClick={() => remove(r)} aria-label={`Delete ${r.os} ${r.version}`}><LuTrash2 aria-hidden="true" /> Delete</button>}
                  </div></td>
                </tr>))}</tbody></table></div>)}
        </section>

        <section className="cs-card" aria-labelledby="au-fleet">
          <div className="cs-row"><h2 id="au-fleet">Fleet versions</h2>
            {fleet && <span className="cs-sub">{fleet.total} agents · {fleet.up_to_date} up to date · <b>{fleet.outdated} outdated</b>{fleet.unknown ? ` · ${fleet.unknown} unknown` : ""}</span>}</div>
          {fleet && fleet.total === 0 && <div className="cs-empty">No agents enrolled yet. <Link to="/app/installation">Install an agent</Link>.</div>}
          {fleet && fleet.total > 0 && (
            <div className="au-fleet">
              {Object.entries(fleet.by_os || {}).map(([o, rows]) => {
                const cur = fleet.current?.[o]?.version;
                const max = Math.max(...rows.map((r) => r.count), 1);
                return (
                  <div key={o} className="au-fleet-os">
                    <h3>{osLabel(o)} <span className="cs-sub">{cur ? `current ${cur}` : "no release"}</span></h3>
                    <ul className="au-bars">{rows.map((r) => (
                      <li key={r.version}><span className="wo-mono au-bar-v">{r.version}</span>
                        <span className="au-bar"><span className={`au-bar-fill ${r.version === cur ? "au-bar-cur" : r.version === "unknown" ? "au-bar-unk" : "au-bar-old"}`} style={{ width: `${Math.round((r.count / max) * 100)}%` }} /></span>
                        <span className="au-bar-n">{r.count}</span></li>))}</ul>
                  </div>);
              })}
            </div>)}
          {fleet && fleet.outdated > 0 && <p className="cs-sub">Outdated: {fleet.outdated_agents.slice(0, 12).join(", ")}{fleet.outdated_agents.length > 12 ? ` … (+${fleet.outdated_agents.length - 12})` : ""}</p>}
        </section>
      </div>

      <AgentConnections />

      <section className="cs-card" aria-labelledby="au-batches">
        <div className="cs-row"><h2 id="au-batches">Upgrade batches</h2>{live && <span className="cs-sub">live · refreshes every 5 s</span>}</div>
        {batches.length === 0 && <div className="cs-empty">No upgrade yet. Start one with <b>New upgrade</b>, from the Agents page banner, an agent's Upgrade button or a group's Upgrade group.</div>}
        {batches.length > 0 && (
          <div className="cs-table-wrap"><table className="cs-table">
            <thead><tr><th>Batch</th><th>Scope</th><th>State</th><th>Progress</th><th>Created</th></tr></thead>
            <tbody>{batches.map((b) => {
              const c = b.counts || {};
              return (
                <tr key={b.id} className={Number(f.batch) === b.id ? "vp-selected" : ""}>
                  <td><button type="button" className="vp-link" onClick={() => setF({ batch: b.id })} aria-current={Number(f.batch) === b.id ? "true" : undefined}><b>#{b.id} {b.name}</b></button></td>
                  <td>{b.scope?.kind}{b.scope?.os ? ` · ${osLabel(b.scope.os)}` : ""} · {b.concurrency} at a time</td>
                  <td><span className={`au-pill ${stateClass(b.state)}`}>{label(b.state)}</span>{b.error && <div className="cs-sub cl-danger">{b.error}</div>}</td>
                  <td>{c.done || 0} done · {(c.failed || 0) + (c.rolled_back || 0)} failed · {c.active || 0} running · {c.queued || 0} queued{c.offline ? ` · ${c.offline} offline` : ""}{c.skipped ? ` · ${c.skipped} skipped` : ""} / {c.total}</td>
                  <td>{when(b.created_at)}<div className="cs-sub">{b.created_by}</div></td>
                </tr>);
            })}</tbody></table></div>)}
      </section>

      {detail && <BatchDetail batch={detail} onChanged={() => { load(); loadDetail(detail.id); }} onMsg={note} />}

      {drawer?.kind === "upload" && <UploadForm onSaved={saved} onClose={closeDrawer} />}
      {drawer?.kind === "batch" && <BatchForm agents={agents} groups={groups} releases={releases || []} onSaved={saved} onClose={closeDrawer} />}
    </div>
  );
}
