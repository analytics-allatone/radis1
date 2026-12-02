/* Pieces the Agents page embeds (v9.1):
 *   <UpgradeBanner agents={…} onStarted={…} />   "Agent 9.1.0 is available · 12 of 20 agents are older" + Upgrade all outdated / Choose…
 *   <UpgradeButton agent={…} onStarted={…} />    per agent row/card: "Update available" badge + Upgrade with in-page confirm
 *   <AgentUpdatePanel agentName="…" />           in the full view: version, update history, helper log, Retry
 * Admin only for the actions (viewers see the version and the badge). */
import React, { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { LuCircleArrowUp, LuRefreshCw } from "react-icons/lu";

import useMe from "../hooks/useMe";
import { err, fetchFleet, fetchHistory, previewBatch, retryAgent, startBatch, label, stateClass, isActive, elapsed, when, osLabel, newer } from "./upgrade";
import "./AgentUpdates.css";

const isAdmin = (role) => ["super_admin", "admin"].includes(role);

export function UpgradeBanner({ agents, onStarted }) {
  const role = useMe()?.role || null;
  const [fleet, setFleet] = useState(null);
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState(null);
  const [error, setError] = useState(null);
  const load = useCallback(() => { fetchFleet().then(setFleet).catch(() => setFleet(null)); }, []);
  useEffect(() => { load(); }, [load, agents?.length]);
  if (!fleet || !fleet.outdated) return null;
  const vers = Object.entries(fleet.current || {}).map(([o, r]) => `${osLabel(o)} ${r.version}`).join(" · ");
  const start = async () => {
    setBusy(true); setError(null);
    try {
      const d = await startBatch({ all: true, name: `Upgrade all outdated → ${Object.values(fleet.current || {}).map((r) => r.version).join("/")}` });
      setMsg(d?.message || "upgrade started"); setConfirm(false); load(); onStarted?.(d?.data);
    } catch (e) { setError(err(e)); } finally { setBusy(false); }
  };
  return (
    <div className="au-banner" role="region" aria-label="Agent update available">
      <LuCircleArrowUp aria-hidden="true" className="au-banner-icon" />
      <div className="au-banner-text">
        <strong>Agent {vers} is available</strong>
        <span> · {fleet.outdated} of {fleet.total} agents {fleet.outdated === 1 ? "is" : "are"} older
          {fleet.unknown ? ` · ${fleet.unknown} never reported a version (older than 9.1 — reinstall from the Installation page)` : ""}</span>
        {msg && <div className="cs-msg cs-msg-ok" role="status">{msg} — <Link to="/app/agent-updates">follow the progress</Link></div>}
        {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      </div>
      {isAdmin(role) && !confirm && (
        <div className="au-banner-actions">
          <button type="button" className="cs-btn cs-btn-primary" onClick={() => setConfirm(true)}>Upgrade all outdated</button>
          <Link className="cs-btn" to="/app/agent-updates?new=1">Choose…</Link>
        </div>)}
      {isAdmin(role) && confirm && (
        <div className="au-confirm" role="alertdialog" aria-label="Confirm upgrade">
          <span>Upgrade {fleet.outdated} outdated agent{fleet.outdated === 1 ? "" : "s"} to {vers}? 5 at a time; each agent restarts once and rolls back by itself if the new version does not connect.</span>
          <button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={start}>{busy ? "Starting…" : "Start upgrade"}</button>
          <button type="button" className="cs-btn" disabled={busy} onClick={() => setConfirm(false)}>Cancel</button>
        </div>)}
    </div>
  );
}

/** Version chip + Update available badge + Upgrade button for one agent (agent = /get-agents row, normalised or raw). */
export function UpgradeButton({ agent, onStarted, compact = false }) {
  const role = useMe()?.role || null;
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [done, setDone] = useState(null);
  const name = agent.agent_name || agent.name;
  const version = agent.agent_version ?? agent.agentVersion;
  const available = agent.update_available ?? agent.updateAvailable;
  const state = done || agent.update_state || agent.updateState;
  const running = isActive(state);
  const start = async (e) => {
    e?.stopPropagation?.();
    setBusy(true); setError(null);
    try {
      const d = await startBatch({ agents: [name] });
      const job = d?.data?.jobs?.[0];
      setDone(job?.state || "queued"); setConfirm(false); onStarted?.(d?.data);
      if (job?.state === "skipped") setError(job.error);
    } catch (x) { setError(err(x)); } finally { setBusy(false); }
  };
  const stop = (fn) => (e) => { e.stopPropagation(); e.preventDefault(); fn(e); };
  return (
    <span className={`au-agent ${compact ? "au-agent-compact" : ""}`} onClick={(e) => e.stopPropagation()} role="presentation">
      <span className="au-version" title="RADIS-Agent version">{version ? `v${version}` : "version unknown"}</span>
      {running && <span className={`au-pill ${stateClass(state)}`}>{label(state)}…</span>}
      {!running && available && <span className="au-pill au-warn">Update available</span>}
      {!running && isAdmin(role) && available && !confirm && (
        <button type="button" className="cs-btn au-upgrade-btn" onClick={stop(() => setConfirm(true))} aria-label={`Upgrade ${name}`}>
          <LuCircleArrowUp aria-hidden="true" /> Upgrade</button>)}
      {confirm && (
        <span className="au-confirm au-confirm-inline" role="alertdialog" aria-label={`Confirm upgrade of ${name}`}>
          <span>Upgrade {name} now? It restarts once.</span>
          <button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={stop(start)}>{busy ? "…" : "Upgrade"}</button>
          <button type="button" className="cs-btn" disabled={busy} onClick={stop(() => setConfirm(false))}>Cancel</button>
        </span>)}
      {error && <span className="au-err" role="alert">{error}</span>}
    </span>
  );
}

/** Agent full view: version, current release, the agent's own update report, history with steps and helper log. */
export function AgentUpdatePanel({ agentName }) {
  const role = useMe()?.role || null;
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [msg, setMsg] = useState(null);
  const [open, setOpen] = useState(null);
  const load = useCallback(async () => {
    try { setData(await fetchHistory(agentName)); setError(null); } catch (e) { setError(err(e)); }
  }, [agentName]);
  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    if (!data?.jobs?.some((j) => isActive(j.state))) return undefined;
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, [data, load]);
  const retry = async () => {
    setMsg(null); setError(null);
    try { const d = await retryAgent(agentName); setMsg(d?.message); load(); } catch (e) { setError(err(e)); }
  };
  if (!data && !error) return null;
  const jobs = data?.jobs || [];
  const cur = data?.current_release;
  const rep = data?.update_report;
  const last = jobs[0];
  const canRetry = isAdmin(role) && last && !isActive(last.state) && data?.update_available;
  return (
    <div className="agent-update au-panel" data-testid="agent-update">
      <div className="services-title">
        <span className="services-title-icon" aria-hidden="true" />
        <span className="services-title-text">
          Agent version &amp; updates
          <em>{data?.agent_version ? `installed ${data.agent_version}` : "version not reported (agent older than 9.1)"}
            {cur ? ` · current ${osLabel(data.os)} release ${cur.version}` : ` · no ${osLabel(data?.os)} release on the server`}
            {data?.update_available ? " · update available" : data?.agent_version && cur && !newer(cur.version, data.agent_version) ? " · up to date" : ""}</em>
        </span>
        {canRetry && <button type="button" className="services-add-btn" onClick={retry}><LuCircleArrowUp aria-hidden="true" /> {last.state === "done" ? "Upgrade" : "Retry upgrade"}</button>}
        <button type="button" className="services-add-btn" onClick={load} title="Refresh"><LuRefreshCw aria-hidden="true" /> Refresh</button>
      </div>
      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
      {rep?.failed && (
        <div className="cs-msg cs-msg-err au-report" role="alert"><b>Last self-update of {rep.failed} rolled back:</b> {rep.reason || "see the helper log"}
          {rep.log && <pre className="cs-pre au-log">{rep.log}</pre>}</div>)}
      {jobs.length === 0 && <div className="services-status">Never upgraded from the console.{data?.update_available ? " Use Upgrade on this agent, or Administration → Agent updates." : ""}</div>}
      {jobs.length > 0 && (
        <div className="cs-table-wrap au-history-wrap"><table className="cs-table au-history">
          <thead><tr><th>When</th><th>From → to</th><th>State</th><th>Took</th><th>Detail</th></tr></thead>
          <tbody>
            {jobs.map((j) => (
              <React.Fragment key={j.id}>
                <tr>
                  <td>{when(j.created_at)}<div className="cs-sub">batch #{j.batch_id}{j.created_by ? ` · ${j.created_by}` : ""}</div></td>
                  <td className="wo-mono">{j.from_version || "?"} → {j.to_version || "?"}</td>
                  <td><span className={`au-pill ${stateClass(j.state)}`}>{label(j.state)}</span></td>
                  <td>{elapsed(j.elapsed_s)}</td>
                  <td className="au-detail">{j.error || j.steps?.[j.steps.length - 1]?.detail || "—"}
                    {(j.steps?.length > 0 || j.helper_log) && (
                      <button type="button" className="au-link" onClick={() => setOpen(open === j.id ? null : j.id)} aria-expanded={open === j.id}>
                        {open === j.id ? "hide steps" : `${j.steps?.length || 0} steps${j.helper_log ? " + helper log" : ""}`}</button>)}</td>
                </tr>
                {open === j.id && (
                  <tr className="au-steps-row"><td colSpan={5}>
                    <ol className="au-steps">{(j.steps || []).map((s, i) => <li key={i}><time dateTime={s.t}>{when(s.t)}</time> <b>{label(s.step)}</b> {s.detail}</li>)}</ol>
                    {j.helper_log && <pre className="cs-pre au-log" aria-label="Update helper log">{j.helper_log}</pre>}
                  </td></tr>)}
              </React.Fragment>))}
          </tbody>
        </table></div>)}
    </div>
  );
}

/** Groups page: "Upgrade group" — the confirm shows how many agents, which OS and from → to versions. */
export function UpgradeGroupButton({ groupId, groupName, onStarted }) {
  const role = useMe()?.role || null;
  const [plan, setPlan] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [msg, setMsg] = useState(null);
  if (!isAdmin(role)) return null;
  const open = async () => {
    setBusy(true); setError(null); setMsg(null);
    try { setPlan(await previewBatch({ group_ids: [groupId] })); } catch (e) { setError(err(e)); } finally { setBusy(false); }
  };
  const start = async () => {
    setBusy(true); setError(null);
    try { const d = await startBatch({ group_ids: [groupId], name: `Group ${groupName}` }); setMsg(d?.message); setPlan(null); onStarted?.(d?.data); }
    catch (e) { setError(err(e)); } finally { setBusy(false); }
  };
  const todo = (plan?.agents || []).filter((a) => !a.skip);
  const os = {}; todo.forEach((a) => { os[osLabel(a.os)] = (os[osLabel(a.os)] || 0) + 1; });
  const from = [...new Set(todo.map((a) => a.from_version || "unknown"))].join(", ");
  const to = [...new Set(todo.map((a) => a.to_version).filter(Boolean))].join(", ");
  return (
    <span className="au-group">
      {!plan && <button type="button" className="cs-btn" onClick={open} disabled={busy} aria-label={`Upgrade group ${groupName}`}><LuCircleArrowUp aria-hidden="true" /> {busy ? "…" : "Upgrade group"}</button>}
      {plan && (
        <span className="au-confirm" role="alertdialog" aria-label={`Confirm upgrade of group ${groupName}`}>
          {todo.length === 0
            ? <span>Nothing to upgrade in {groupName}: {plan.agents?.length ? plan.agents.map((a) => `${a.agent_name} — ${a.skip}`).join("; ") : "no agents"}.</span>
            : <span>Upgrade <b>{todo.length}</b> agent{todo.length === 1 ? "" : "s"} in {groupName} ({Object.entries(os).map(([k, n]) => `${n} ${k}`).join(", ")}),
              {" "}<span className="wo-mono">{from} → {to}</span>{plan.skipped ? ` · ${plan.skipped} skipped (${plan.agents.filter((a) => a.skip).map((a) => `${a.agent_name}: ${a.skip}`).join("; ")})` : ""}?</span>}
          {todo.length > 0 && <button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={start}>{busy ? "…" : "Start upgrade"}</button>}
          <button type="button" className="cs-btn" disabled={busy} onClick={() => setPlan(null)}>Cancel</button>
        </span>)}
      {msg && <span className="cs-msg cs-msg-ok" role="status">{msg} — <Link to="/app/agent-updates">progress</Link></span>}
      {error && <span className="cs-msg cs-msg-err" role="alert">{error}</span>}
    </span>
  );
}
