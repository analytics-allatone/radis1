import React, { useState } from "react";
import { LuSkull } from "react-icons/lu";

import api from "../api/api";
import "./ResponseActions.css";

/**
 * KillProcessButton — the one Kill control of the console (v9.1).
 *
 * Renders a button; clicking it opens an in-page confirmation right under
 * the button (no window.confirm) that says exactly what will be terminated —
 * the process (pid, or every instance of a name / hash / path), on which
 * agent, optionally its children — with "also block it" (a software block so
 * it cannot start again) and the reason. Apply sends POST /response/kill; the
 * agent's answer (killed / refused / failed, or offline) is shown in place and
 * handed to `onDone(message, data)`.
 *
 * Target props (give the most precise one you have):
 *   agentName (required), pid + createTime, processName, sha256, path.
 * `label` (default "Kill"), `size` ("sm" for table rows), `tree` default.
 */
export function describeTarget(t) {
  if (t.pid) return `${t.processName || "process"} (pid ${t.pid})`;
  if (t.processName) return `every running instance of ${t.processName}`;
  if (t.path) return `every process started from ${t.path}`;
  if (t.sha256) return `every process whose executable has sha256 ${t.sha256.slice(0, 16)}…`;
  return "the process";
}

export default function KillProcessButton({ agentName, pid, createTime, processName, sha256, path, tree: treeDefault = false,
  label = "Kill", size, onDone, disabled, title }) {
  const [open, setOpen] = useState(false);
  const [tree, setTree] = useState(treeDefault);
  const [block, setBlock] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [res, setRes] = useState(null);
  const [err, setErr] = useState(null);
  const target = { agentName, pid, createTime, processName, sha256, path };
  const cls = `cs-btn cs-btn-danger ra-kill-btn${size === "sm" ? " ra-btn-sm" : ""}`;

  const apply = async () => {
    setBusy(true); setErr(null);
    try {
      const body = { agent_name: agentName, pid: pid || undefined, create_time: createTime || undefined,
        process_name: pid ? undefined : processName || undefined, sha256: pid || processName ? undefined : sha256 || undefined,
        path: pid || processName || sha256 ? undefined : path || undefined, tree, reason: reason || undefined, block_after: block };
      const r = await api.post("/response/kill", body, { skipGlobalLoader: true });
      setRes(r.data?.data);
      if (onDone) onDone(r.data?.message, r.data?.data);
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
    finally { setBusy(false); }
  };

  if (!open) {
    return (
      <button type="button" className={cls} disabled={disabled} title={title || `Terminate ${describeTarget(target)} on ${agentName}`}
        onClick={() => { setOpen(true); setRes(null); setErr(null); }}>
        <LuSkull aria-hidden="true" /> {label}
      </button>
    );
  }
  const a = res?.action;
  return (
    <div className="ra-confirm" role="group" aria-label="Confirm kill">
      {!res ? (
        <>
          <strong className="ra-confirm-title">Terminate {describeTarget(target)} on {agentName}?</strong>
          <span className="ra-hint">
            {pid ? (createTime ? "Only this process — the agent checks it is still the same one (create time) before acting." : "Only this pid, as it is on the agent right now (telemetry reported no start time to double-check it).")
              : "Every matching process on this agent."}
            {" "}Windows: TerminateProcess · Linux: SIGTERM, then SIGKILL after 3 s. The agent refuses itself and system-critical programs.
          </span>
          <label className="ra-check"><input type="checkbox" checked={tree} onChange={(e) => setTree(e.target.checked)} /> Also terminate its child processes</label>
          <label className="ra-check"><input type="checkbox" checked={block} onChange={(e) => setBlock(e.target.checked)} /> Also block it (software block on this agent so it cannot start again)</label>
          <input className="ra-reason" value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Reason (ticket, finding…)" aria-label="Reason" />
          {err && <span className="ipd-err">{String(err)}</span>}
          <div className="bo-actions">
            <button type="button" className="cs-btn" onClick={() => setOpen(false)} disabled={busy}>Cancel</button>
            <button type="button" className="cs-btn cs-btn-danger" onClick={apply} disabled={busy}>{busy ? "Terminating…" : "Apply kill"}</button>
          </div>
        </>
      ) : (
        <>
          <strong className={`ra-confirm-title ra-result-${a?.result}`}>{resultLabel(a?.result)} — {a?.summary}</strong>
          {(res.agent_reply?.killed || []).map((k) => (
            <span key={`k${k.pid}`} className="ra-line"><span className="ipd-chip ipd-chip-bad">killed</span> {k.name} pid {k.pid}{k.user ? ` · ${k.user}` : ""}{k.runtime_s != null ? ` · ran ${fmtRuntime(k.runtime_s)}` : ""}{k.signal ? ` · ${k.signal}` : ""}{k.child ? " · child" : ""}
              {k.path && <code className="ipd-code ipd-code-dim">{k.path}</code>}</span>
          ))}
          {(res.agent_reply?.refused || []).map((k) => (
            <span key={`r${k.pid}`} className="ra-line"><span className="ipd-chip ipd-chip-mid">refused</span> {k.name} pid {k.pid} — {k.reason}</span>
          ))}
          {(res.agent_reply?.failed || []).map((k) => (
            <span key={`f${k.pid}`} className="ra-line"><span className="ipd-chip ipd-chip-bad">failed</span> {k.name} pid {k.pid} — {k.error}</span>
          ))}
          {res.block && <span className="ra-line"><span className="enf enf-blocked">blocked</span> software block #{res.block.id} created — it cannot start again on this agent.</span>}
          {res.block_error && <span className="ra-line ipd-err">Block not created: {res.block_error}</span>}
          <div className="bo-actions"><button type="button" className="cs-btn" onClick={() => setOpen(false)}>Close</button></div>
        </>
      )}
    </div>
  );
}

export function resultLabel(r, kind = "kill") {
  const common = { failed: "Failed", refused: "Refused by the agent", offline: "Agent offline", pending: "Pending" };
  const byKind = {
    kill: { ok: "Killed", partial: "Partly killed" },
    trace: { ok: "Traced", partial: "History only" },
    block: { ok: "Blocked", partial: "Partly blocked" },
    deny_list: { ok: "Added", partial: "Added" },
    isolate: { ok: "Done" },          // v9.19.0: the summary says isolated / released
    quarantine: { ok: "Done" },       // v9.19.0: quarantined / restored
  };
  return (byKind[kind] || byKind.kill)[r] || common[r] || r || "—";
}

export function fmtRuntime(s) {
  const n = Number(s);
  if (!Number.isFinite(n)) return "";
  if (n < 60) return `${Math.round(n)} s`;
  if (n < 3600) return `${Math.round(n / 60)} min`;
  if (n < 86400) return `${(n / 3600).toFixed(1)} h`;
  return `${(n / 86400).toFixed(1)} d`;
}
