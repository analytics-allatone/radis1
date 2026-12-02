import React, { useCallback, useEffect, useState } from "react";
import { LuArrowLeft, LuFileText, LuShieldBan, LuListPlus } from "react-icons/lu";

import api from "../api/api";
import SoftwareBlockDialog from "../Response/SoftwareBlockDialog";
import KillProcessButton from "../Response/KillProcess";
import { TraceButton } from "../Response/TraceDrawer";
import { when } from "../Response/Enforcement";
import Drawer from "../components/Drawer/Drawer";
import "../Response/IpDrillDown.css";
import "../Response/BlockOptions.css";
import "../Response/ResponseActions.css";

/**
 * FileDrillDown — one file (path and/or sha256) across the fleet (v9.1):
 * which agents have it, who wrote / ran it, the event timeline, the software
 * blocks that match it and — when the threat area has one — its verdict.
 * Actions: Kill (every process started from it, per agent), Block (software
 * block by sha256 / path), Trace (per agent), Add to deny list (hash / path).
 */
export default function FileDrillDown({ path, sha256, agentName, onClose, onPivot, onBack }) {
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const [msg, setMsg] = useState(null);
  const [dialog, setDialog] = useState(false);
  const [deny, setDeny] = useState(null);     // {type, value}
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => {
    setErr(null);
    api.get("/xdr/file", { params: { path: path || undefined, sha256: sha256 || undefined, agent: agentName || undefined, hours: 720 }, skipGlobalLoader: true })
      .then((r) => setD(r.data?.data))
      .catch((e) => setErr(e?.response?.data?.detail || e.message));
  }, [path, sha256, agentName]);
  useEffect(() => { load(); }, [load]);

  const addDeny = async () => {
    setBusy(true);
    try {
      const r = await api.post("/response/deny-list", { type: deny.type, value: deny.value, agent_name: agentName || undefined }, { skipGlobalLoader: true });
      setMsg(r.data?.message); setDeny(null);
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
    finally { setBusy(false); }
  };

  const label = path || (sha256 ? `sha256 ${sha256.slice(0, 16)}…` : "file");
  const sha = d?.sha256 || d?.sha256s?.[0] || sha256;
  const firstPath = d?.paths?.[0] || path;
  return (
    <>
      <Drawer className="ipd" label={`File ${label}`} onClose={onClose} width="wide">
        <header className="ipd-head">
          <div className="ipd-id">
            {onBack ? <button type="button" className="ipd-close" onClick={onBack} aria-label="Back"><LuArrowLeft aria-hidden="true" /></button>
              : <LuFileText aria-hidden="true" />}
            <div>
              <strong className="ipd-ip">{d?.name || label}</strong>
              <span className="ipd-sub">{d ? `${d.agents.length} agent(s) · ${d.timeline.length} event(s) in 30 days` : "…"}{agentName ? ` · on ${agentName}` : ""}</span>
            </div>
          </div>
          <div className="ipd-actions">
            <button type="button" className="ipd-btn ipd-btn-danger" onClick={() => setDialog(true)} disabled={!d || !(sha || firstPath)}>
              <LuShieldBan aria-hidden="true" /> Block</button>
          </div>
        </header>
        {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
        {err && <div className="ipd-err">{String(err)}</div>}
        {!d && !err && <div className="ipd-empty">Looking the file up across the agents…</div>}
        {d && (
          <>
            {d.threat_verdict && (
              <div className="ipd-banner"><LuShieldBan aria-hidden="true" /> Threat verdict: {d.threat_verdict.verdict || JSON.stringify(d.threat_verdict)}
                {d.threat_verdict.source ? ` (${d.threat_verdict.source})` : ""}</div>
            )}
            <section className="ipd-sec">
              <h3>Identity</h3>
              {d.paths.map((p) => <code key={p} className="ipd-code">{p}</code>)}
              {d.paths.length === 0 && path && <code className="ipd-code">{path}</code>}
              {d.sha256s.map((s) => <code key={s} className="ipd-code ipd-code-dim">sha256 {s}</code>)}
              {d.sha256s.length === 0 && sha256 && <code className="ipd-code ipd-code-dim">sha256 {sha256}</code>}
              <div className="ipd-sub">
                {d.process_names.length ? `runs as ${d.process_names.join(", ")} · ` : ""}
                {d.first_seen ? `${when(d.first_seen)} → ${when(d.last_seen)}` : "no event in the last 30 days"}
              </div>
              {d.safety?.critical?.length > 0 && <div className="bo-hint">Safety: {d.safety.critical.join("; ")}</div>}
              {!d.threat_verdict && <div className="bo-hint">No threat verdict yet — the threat-intel module fills this in when it is installed.</div>}
              <div className="ra-actions">
                {sha && <button type="button" className="cs-btn" onClick={() => setDeny({ type: "sha256", value: sha })}><LuListPlus aria-hidden="true" /> Add hash to deny list</button>}
                {firstPath && <button type="button" className="cs-btn" onClick={() => setDeny({ type: "path", value: firstPath })}><LuListPlus aria-hidden="true" /> Add path to deny list</button>}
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
            </section>

            <section className="ipd-sec">
              <h3>Agents that have it <span>{d.agents.length}</span></h3>
              {d.agents.length === 0 && <div className="ipd-empty">No agent reported this file in the last 30 days — enable the file watcher (for writes) and the process collector (for runs) on the agents.</div>}
              {d.agents.map((a) => (
                <article key={a.agent_name} className="ipd-proc">
                  <div className="ipd-proc-head">
                    <strong>{a.agent_name}</strong>
                    {a.runs > 0 && <span className="ipd-chip">{a.runs} run(s)</span>}
                    {a.file_events > 0 && <span className="ipd-chip ipd-chip-mid">{a.file_events} file event(s)</span>}
                    <span className="ipd-proc-n">{when(a.last_seen)}</span>
                  </div>
                  <div className="ipd-sub">
                    {a.writers.length ? `written by ${a.writers.join(", ")} · ` : ""}{a.runners.length ? `run by ${a.runners.join(", ")}` : ""}
                  </div>
                  {a.paths.filter((p) => !d.paths.includes(p)).map((p) => <code key={p} className="ipd-code ipd-code-dim">{p}</code>)}
                  <div className="ra-actions">
                    {d.process_names[0] && onPivot && (
                      <button type="button" className="ipd-link" onClick={() => onPivot({ type: "process", agent_name: a.agent_name, process_name: d.process_names[0], process_executable: a.paths[0] })}>Open process →</button>
                    )}
                    {(a.sha256[0] || a.paths[0]) && (
                      <KillProcessButton agentName={a.agent_name} sha256={a.sha256[0]} path={a.sha256[0] ? undefined : a.paths[0]} onDone={(m) => { setMsg(m); load(); }} />
                    )}
                    {d.process_names[0] && <TraceButton agentName={a.agent_name} processName={d.process_names[0]} />}
                  </div>
                </article>
              ))}
            </section>

            <section className="ipd-sec">
              <h3>Software blocks <span>{d.software_blocks.length}</span></h3>
              {d.software_blocks.length === 0 && <div className="ipd-empty">Not blocked.</div>}
              {d.software_blocks.map((b) => (
                <div key={b.id} className="ipd-row"><span className="enf enf-blocked">{b.summary || `block #${b.id}`}</span>
                  <span className="ipd-row-main">{b.name}{b.reason ? ` — ${b.reason}` : ""}</span><span className="ipd-sub">{b.scope_label}</span></div>
              ))}
            </section>

            <section className="ipd-sec">
              <h3>Timeline <span>{d.timeline.length}</span></h3>
              {d.timeline.length === 0 && <div className="ipd-empty">No file or process event for it in the window.</div>}
              {d.timeline.slice(0, 200).map((e, i) => (
                <div key={i} className="ipd-row">
                  <span className={`ipd-chip ${e.type === "process" ? "" : e.action === "deleted" ? "ipd-chip-bad" : "ipd-chip-mid"}`}>{e.type === "process" ? "run" : e.action}</span>
                  <span className="ipd-row-main" title={e.title}>{e.type === "process" ? `${e.process_name} (pid ${e.pid || "?"})${e.user ? ` · ${e.user}` : ""}` : (e.path || e.name)}{e.old_path ? ` ← ${e.old_path}` : ""}</span>
                  <span className="ipd-sub">{e.agent_name} · {when(e.ts)}</span>
                </div>
              ))}
            </section>
          </>
        )}
      </Drawer>
      {dialog && (
        <SoftwareBlockDialog onClose={() => setDialog(false)} onDone={(m) => { setMsg(m); load(); }}
          initial={{ name: d?.name || undefined, path: firstPath, sha256: sha, agent_name: agentName || d?.agents?.[0]?.agent_name }} />
      )}
    </>
  );
}
