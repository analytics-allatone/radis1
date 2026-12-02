/* Remove agent (v9.2.1) — Agents → full view → Remove.
 *   <RemoveAgentButton agent={…} onRemoved={…} />
 * In-page confirm with two choices (uninstall on the machine when it is online; also delete its event /
 * metric history — kept by default), then the server's per-table report. Admins only. The manual
 * uninstall command (UNINSTALL.md) is shown when the agent is offline or older than 9.2.1.
 */
import React, { useState } from "react";
import { LuTrash2 } from "react-icons/lu";
import api from "../../api/api";
import useMe from "../../hooks/useMe";
import { err, Q } from "../../AgentUpdates/upgrade";
import "./RemoveAgent.css";

const isAdmin = (role) => ["super_admin", "admin"].includes(role);

export async function removeAgent(name, { uninstall, purgeHistory, keepConfig, force }) {
  const params = { uninstall: !!uninstall, purge_history: !!purgeHistory, keep_config: !!keepConfig, force: !!force };
  const r = await api.delete(`/agents/${encodeURIComponent(name)}`, { params, ...Q });
  return r.data?.data || r.data;
}

export async function cancelRemoval(name) {
  const r = await api.delete(`/agents/${encodeURIComponent(name)}/removal`, Q);
  return r.data;
}

export default function RemoveAgentButton({ agent, onRemoved }) {
  const role = useMe()?.role || null;
  const [open, setOpen] = useState(false);
  const [uninstall, setUninstall] = useState(true);
  const [purge, setPurge] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [report, setReport] = useState(null);
  if (!isAdmin(role) || !agent) return null;
  const name = agent.name || agent.agent_name;
  const online = String(agent.status || "").toLowerCase() === "online" || agent.online === true;
  const pending = report?.pending
    ? { state: report.verifying ? "uninstalling" : "pending", detail: report.uninstall?.detail }
    : (agent.decommission || null);
  const run = async (force = false) => {
    setBusy(true); setError(null);
    try {
      const rep = await removeAgent(name, { uninstall: force ? false : uninstall, purgeHistory: purge, force });
      setReport(rep);
    } catch (e) { setError(err(e)); } finally { setBusy(false); }
  };
  const cancel = async () => {
    setBusy(true); setError(null);
    try { await cancelRemoval(name); setReport(null); setOpen(false); onRemoved && onRemoved(name, { cancelled: true }); }
    catch (e) { setError(err(e)); } finally { setBusy(false); }
  };
  if (pending && !(report && !report.pending)) {
    return (
      <span className="rm-agent">
        <div className="rm-agent-confirm" role="status">
          <b>{pending.state === "manual" ? "Removal needs you" : pending.state === "uninstalling" ? "Uninstalling" : "Removal pending"} — {name}</b>
          <p>{pending.state === "manual"
            ? (pending.kind === "still_running"
              ? "The uninstaller was started but the agent is still running on the machine. Upgrade the agent and press Remove again, or run the command from UNINSTALL.md on the machine, then press Remove now."
              : "The agent did not uninstall itself. Run the command from UNINSTALL.md on the machine, then press Remove now.")
            : pending.state === "uninstalling"
              ? "The uninstaller was started on the machine. RADIS removes the agent once it has stopped answering (checked for 5 minutes)."
              : "The agent will be uninstalled on the machine and removed from RADIS as soon as it is reachable."}</p>
          {pending.detail && <p className="cs-sub">{pending.state === "uninstalling" ? "Agent said" : "Last attempt"}: {pending.detail}</p>}
          <span className="rm-agent-actions">
            <button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={() => run(true)}>Remove now (server only)</button>
            <button type="button" className="cs-btn" disabled={busy} onClick={cancel}>Keep the agent</button>
          </span>
          {error && <span className="cs-msg cs-msg-err" role="alert">{error}</span>}
        </div>
      </span>);
  }
  const deleted = report?.deleted || {};
  const rows = Object.entries(deleted).filter(([t, n]) => n > 0 && t !== "agents");
  return (
    <span className="rm-agent">
      {!open && <button type="button" className="cs-btn cs-btn-danger rm-agent-btn" onClick={() => setOpen(true)}>
        <LuTrash2 aria-hidden="true" /> Remove</button>}
      {open && !report && (
        <div className="rm-agent-confirm" role="alertdialog" aria-label={`Remove ${name}`}>
          <b>Remove {name} from RADIS?</b>
          <p>Its broker account and enrollment tokens are revoked and its inventory, settings, blocks and
            reports are deleted. Collected events stay for forensics unless you tick the second box. If the machine
            cannot be reached now, the agent stays listed as "removal pending" and is uninstalled the moment it reconnects.</p>
          <label><input type="checkbox" checked={uninstall} onChange={(e) => setUninstall(e.target.checked)} />
            Also uninstall the agent on the machine {online ? "(it is online)" : "(it is offline — will not reach it)"}</label>
          <label><input type="checkbox" checked={purge} onChange={(e) => setPurge(e.target.checked)} />
            Also delete its event and metric history</label>
          {(!online || !uninstall) && <p className="cs-sub">To clean the machine by hand, paste the one-liner from <code>UNINSTALL.md</code>
            (Administration → Agent updates → Uninstall) on it; it works offline.</p>}
          <span className="rm-agent-actions">
            <button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={() => run(false)}>{busy ? "Removing…" : "Remove agent"}</button>
            <button type="button" className="cs-btn" disabled={busy} onClick={() => setOpen(false)}>Cancel</button>
          </span>
          {error && <span className="cs-msg cs-msg-err" role="alert">{error}</span>}
        </div>)}
      {report && (
        <div className="rm-agent-confirm" role="status">
          <b>{name} removed.</b>
          {report.uninstall && <p>Machine: {report.uninstall.detail}</p>}
          <p>Broker account: {report.access?.broker} · enrollment tokens revoked: {report.access?.enrollments_revoked}</p>
          {rows.length > 0 && <p>Deleted: {rows.map(([t, n]) => `${t} (${n})`).join(", ")}</p>}
          {(report.kept_history || []).length > 0 && <p className="cs-sub">History kept in {report.kept_history.length} event / metric tables.</p>}
          <span className="rm-agent-actions"><button type="button" className="cs-btn cs-btn-primary" onClick={() => onRemoved && onRemoved(name)}>Done</button></span>
        </div>)}
    </span>
  );
}
