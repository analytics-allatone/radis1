import React, { useCallback, useEffect, useState } from "react";
import { LuX, LuCpu, LuShieldBan, LuShieldCheck, LuArrowLeft, LuListPlus } from "react-icons/lu";

import api from "../api/api";
import SoftwareBlockDialog from "../Response/SoftwareBlockDialog";
import KillProcessButton from "../Response/KillProcess";
import { TraceButton } from "../Response/TraceDrawer";
import "../Response/ResponseActions.css";
import { EnfChip, when } from "../Response/Enforcement";
import { directionLabel } from "../Response/BlockOptions";
import "../Response/IpDrillDown.css";
import "../Response/BlockOptions.css";
import { DesktopLink, IpLink, PortList } from "../Response/EntityLink";   // v9.3

function fmtBytes(n) {
  if (!n) return "0 B";
  const u = ["B", "KB", "MB", "GB", "TB"]; let v = Number(n); let i = 0;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i += 1; }
  return `${v >= 100 ? Math.round(v) : v.toFixed(1)} ${u[i]}`;
}

const ACTION = {
  killed: "terminated (was running)", blocked_start: "start blocked", blocked_connection: "connection blocked",
  exec_bit_removed: "execute permission removed", kill_failed: "could not terminate",
};

/**
 * ProcessDrillDown — one program on one agent: identity (paths, sha256,
 * command lines), every address it talked to (→ IP drill-down), the software
 * blocks that cover it with this agent's enforcement, what the agent did
 * (terminated, blocked start/connection) and Block software / Unblock.
 */
export default function ProcessDrillDown({ agentName, processName, processExecutable, onClose, onPivot, onBack }) {
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const [msg, setMsg] = useState(null);
  const [dialog, setDialog] = useState(false);
  const [confirmId, setConfirmId] = useState(null);
  const [busy, setBusy] = useState(false);
  const [deny, setDeny] = useState(null);       // v9.1: {type, value} waiting for confirmation

  const load = useCallback(() => {
    setErr(null);
    api.get("/xdr/process", { params: { agent_name: agentName, process_name: processName,
      process_executable: processExecutable || undefined, hours: 168 }, skipGlobalLoader: true })
      .then((r) => setD(r.data?.data))
      .catch((e) => setErr(e?.response?.data?.detail || e.message));
  }, [agentName, processName, processExecutable]);
  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    const onKey = (e) => { if (e.key === "Escape" && !dialog) onClose(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose, dialog]);

  const unblock = async (id) => {
    setBusy(true);
    try {
      const r = await api.post(`/response/software/${id}/unblock`, {}, { skipGlobalLoader: true });
      setMsg(r.data?.message); setConfirmId(null); load();
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
    finally { setBusy(false); }
  };

  const addDeny = async () => {
    setBusy(true);
    try {
      const r = await api.post("/response/deny-list", { type: deny.type, value: deny.value, agent_name: agentName }, { skipGlobalLoader: true });
      setMsg(r.data?.message); setDeny(null);
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
    finally { setBusy(false); }
  };

  const inst = d?.instances?.[0];
  return (
    <div className="ipd-scrim" onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <aside className="ipd" role="dialog" aria-label={`Process ${processName} on ${agentName}`}>
        <header className="ipd-head">
          <div className="ipd-id">
            {onBack ? <button type="button" className="ipd-close" onClick={onBack} aria-label="Back"><LuArrowLeft aria-hidden="true" /></button>
              : <LuCpu aria-hidden="true" />}
            <div>
              <strong className="ipd-ip">{processName}</strong>
              <span className="ipd-sub">on {onPivot ? <DesktopLink agentName={agentName} onPivot={onPivot} /> : agentName}{d?.agent ? ` · ${[d.agent.host_name, d.agent.os].filter(Boolean).join(" · ")}` : ""}</span>
            </div>
          </div>
          <div className="ipd-actions">
            <TraceButton agentName={agentName} processName={processName} />
            <button type="button" className="ipd-btn ipd-btn-danger" onClick={() => setDialog(true)} disabled={!d}>
              <LuShieldBan aria-hidden="true" /> Block software</button>
            <button type="button" className="ipd-close" onClick={onClose} aria-label="Close"><LuX aria-hidden="true" /></button>
          </div>
        </header>
        <div className="ra-actions">
          <KillProcessButton agentName={agentName} processName={processName} path={d?.paths?.[0] || processExecutable} sha256={d?.sha256?.[0]}
            onDone={(m) => { setMsg(m); load(); }} disabled={!d} />
          {d?.sha256?.[0] && <button type="button" className="cs-btn" onClick={() => setDeny({ type: "sha256", value: d.sha256[0] })}><LuListPlus aria-hidden="true" /> Add hash to deny list</button>}
          {(d?.paths?.[0] || processExecutable) && <button type="button" className="cs-btn" onClick={() => setDeny({ type: "path", value: d?.paths?.[0] || processExecutable })}><LuListPlus aria-hidden="true" /> Add path to deny list</button>}
        </div>
        {deny && (
          <div className="ra-confirm" role="group" aria-label="Confirm deny list">
            <strong className="ra-confirm-title">Add {deny.type} {deny.value} to the deny list?</strong>
            <span className="ra-hint">Hands the indicator to the threat policy engine; when that module is not installed the console says so.</span>
            <div className="bo-actions">
              <button type="button" className="cs-btn" onClick={() => setDeny(null)} disabled={busy}>Cancel</button>
              <button type="button" className="cs-btn cs-btn-primary" onClick={addDeny} disabled={busy}>{busy ? "Adding…" : "Apply"}</button>
            </div>
          </div>
        )}
        {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
        {err && <div className="ipd-err">{String(err)}</div>}
        {!d && !err && <div className="ipd-empty">Loading the process…</div>}
        {d && (
          <>
            <section className="ipd-sec">
              <h3>Identity</h3>
              {d.paths.map((p) => <code key={p} className="ipd-code">{p}</code>)}
              {d.paths.length === 0 && <div className="ipd-empty">No path reported (enable the process collector on this agent).</div>}
              {d.sha256.map((s) => <code key={s} className="ipd-code ipd-code-dim">sha256 {s}</code>)}
              {inst?.command_line && <code className="ipd-code ipd-code-dim">{inst.command_line}</code>}
              <div className="ipd-sub">
                {inst?.user ? `user ${inst.user} · ` : ""}{d.instances.reduce((n, i) => n + i.events, 0)} process event(s)
                {d.other_agents_same_sha256 ? ` · same sha256 on ${d.other_agents_same_sha256} other agent(s)` : ""}
              </div>
              {d.safety?.critical?.length > 0 && <div className="bo-hint">Safety: {d.safety.critical.join("; ")}</div>}
            </section>

            <section className="ipd-sec">
              <h3>Software blocks <span>{d.software_blocks.length}</span></h3>
              {d.software_blocks.length === 0 && <div className="ipd-empty">Not blocked.</div>}
              {d.software_blocks.map((b) => (
                <div key={b.id} className="bo-panel">
                  <div className="ipd-proc-head">
                    <span className="enf enf-blocked">{b.summary}</span>
                    <span className="ipd-sub">{b.scope_label}{b.expires_at ? ` · until ${when(b.expires_at)}` : ""}</span>
                    {b.enforcement && <EnfChip status={b.enforcement.status} title={b.enforcement.note} />}
                  </div>
                  {b.enforcement?.note && <span className="bo-hint">{b.enforcement.note}</span>}
                  {(b.enforcement?.notes || []).map((n) => <span key={n} className="bo-hint">{n}</span>)}
                  {confirmId === b.id ? (
                    <div className="bo-actions">
                      <span className="bo-hint">Remove this block on every agent in its scope?</span>
                      <button type="button" className="cs-btn" onClick={() => setConfirmId(null)}>Cancel</button>
                      <button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={() => unblock(b.id)}>Apply unblock</button>
                    </div>
                  ) : (
                    <div className="bo-actions">
                      <button type="button" className="cs-btn" onClick={() => setConfirmId(b.id)}><LuShieldCheck aria-hidden="true" /> Unblock</button>
                    </div>
                  )}
                </div>
              ))}
            </section>

            <section className="ipd-sec">
              <h3>Addresses it talked to <span>{d.remotes.length}</span></h3>
              {d.remotes.length === 0 && <div className="ipd-empty">No network activity reported for it in the last 7 days.</div>}
              {d.remotes.map((r) => (
                <div key={`${r.ip}-${r.direction}`} className="ipd-row">
                  <span className={`ipd-chip ipd-chip-${r.direction === "inbound" ? "in" : "out"}`}>{r.direction}</span>
                  <span className="ipd-row-main">
                    <IpLink ip={r.ip} onPivot={onPivot} className="ip-link" />
                    {r.country ? <span className="ipd-sub"> · {[r.city, r.country].filter(Boolean).join(", ")}</span> : null}
                    {r.ports.length ? <span className="ipd-sub"> · port <PortList ports={r.ports} ip={r.ip} onPivot={onPivot} /></span> : null}
                    {r.blocked && <span className="enf enf-blocked" title={r.blocked.scope_label}> blocked {directionLabel(r.blocked.direction)}</span>}
                  </span>
                  <span className="ipd-sub">{r.connections}× · ↑{fmtBytes(r.bytes_out)} ↓{fmtBytes(r.bytes_in)}</span>
                </div>
              ))}
            </section>

            {(d.software_events.length > 0 || d.ip_block_events.length > 0) && (
              <section className="ipd-sec">
                <h3>Enforcement on this agent</h3>
                {d.software_events.map((e, i) => (
                  <div key={`s${i}`} className="ipd-row">
                    <span className="ipd-chip ipd-chip-bad">{ACTION[e.action] || e.action}</span>
                    <span className="ipd-row-main">{e.remote_ip ? `${e.direction || ""} ${e.remote_ip}${e.remote_port ? `:${e.remote_port}` : ""}` : (e.process_executable || e.process_name)}
                      {e.process_pid ? <span className="ipd-sub"> · pid {e.process_pid}</span> : null}</span>
                    <span className="ipd-sub">{when(e.timestamp)}</span>
                  </div>
                ))}
                {d.ip_block_events.map((e, i) => (
                  <div key={`i${i}`} className="ipd-row">
                    <span className={`ipd-chip ipd-chip-${e.direction === "inbound" ? "in" : "out"}`}>{e.direction} dropped</span>
                    <span className="ipd-row-main"><IpLink ip={e.remote_ip} onPivot={onPivot} className="ip-link" />{e.remote_port ? <>:<PortList ports={[e.remote_port]} ip={e.remote_ip} onPivot={onPivot} /></> : null} <span className="ipd-sub">(blocklist {e.block_ip})</span></span>
                    <span className="ipd-sub">{e.attempts}× · {when(e.timestamp)}</span>
                  </div>
                ))}
              </section>
            )}
          </>
        )}
      </aside>
      {dialog && (
        <SoftwareBlockDialog onClose={() => setDialog(false)} onDone={(m) => { setMsg(m); load(); }}
          initial={{ name: processName, path: d?.paths?.[0] || processExecutable, sha256: d?.sha256?.[0], agent_name: agentName }} />
      )}
    </div>
  );
}
