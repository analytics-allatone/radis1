import React, { useCallback, useEffect, useRef, useState } from "react";

import api from "../api/api";
import { useVisibleInterval } from "./ApmBits";
import { SendButton, ThreadDump } from "./ApmWlsOps";

const errText = (e) => e?.response?.data?.detail || e?.response?.data?.message || e?.message || "The request failed.";
const STATE_TONE = { RUNNING: "cs-badge-success", SHUTDOWN: "cs-badge-neutral", STARTING: "cs-badge-warning", RESUMING: "cs-badge-warning",
  ADMIN: "cs-badge-warning", STANDBY: "cs-badge-warning", SUSPENDING: "cs-badge-warning", FORCE_SUSPENDING: "cs-badge-warning",
  SHUTTING_DOWN: "cs-badge-warning", FORCE_SHUTTING_DOWN: "cs-badge-warning", FAILED: "cs-badge-danger",
  FAILED_NOT_RESTARTABLE: "cs-badge-danger", FAILED_RESTARTING: "cs-badge-danger", UNKNOWN: "cs-badge-neutral" };
const HEALTH_TONE = { ok: "cs-badge-success", warn: "cs-badge-warning", warning: "cs-badge-warning", critical: "cs-badge-danger",
  failed: "cs-badge-danger", overloaded: "cs-badge-danger" };
const ACTION = {
  start: { label: "Start", verb: "Start", tone: "cs-btn-primary", ask: (n) => `Start ${n}?`,
    warn: "WebLogic starts it through Node Manager on the server's machine. A start can take several minutes." },
  stop: { label: "Stop", verb: "Stop", tone: "", ask: (n) => `Stop ${n}?`,
    warn: "A graceful stop: the server takes no new work and waits for the open sessions as the domain is set up to. Users of this server are disconnected." },
  restart: { label: "Restart", verb: "Restart", tone: "", ask: (n) => `Restart ${n}?`,
    warn: "The server is stopped gracefully and started again. Every user session on it ends (on WLS_FORMS: every open Forms session)." },
  force_stop: { label: "Force stop", verb: "Force stop", tone: "cs-btn-danger", ask: (n) => `Force ${n} to stop now?`,
    warn: "The server is ended at once without waiting for running requests or sessions. Work in progress on it is lost." },
};
const COMPONENT_WARN = {
  start: "WebLogic starts Oracle HTTP Server through Node Manager on its machine.",
  stop: "Oracle HTTP Server stops answering: every site and application reached through it is unreachable until it is started again.",
  restart: "Oracle HTTP Server is stopped and started again. Requests in progress are cut; the sites are unreachable for the seconds in between.",
};
const when = (t) => (t ? new Date(t * 1000).toLocaleTimeString("en-IN", { hour: "2-digit", minute: "2-digit", second: "2-digit" }) : "");

/** The exact error under a failure and what is known about it. `d` = {exact, explanations, note, read_files}. */
/** The diagnosis as plain text, to send to someone. */
export function diagnosisText({ d, lines, taskError, line, what }) {
  const out = [];
  if (what) out.push(what, "");
  if (line) out.push("Log line:", line, "");
  if (d?.exact || taskError) out.push(`Exact error: ${d?.exact || taskError}`, "");
  (d?.explanations || []).forEach((e) => { out.push(`${e.code} - ${e.title}`, `Why: ${e.cause}`, "What usually solves it:", ...(e.fix || []).map((f, i) => `  ${i + 1}. ${f}`), ""); });
  (lines || []).slice(0, 12).forEach((l) => out.push(l.file || "", l.line || "", ""));
  return out.join("\n").trim();
}

export function Diagnosis({ d, lines, taskError, line, what, send = true }) {
  if (!d && !(lines || []).length && !taskError) return null;
  const ex = d?.explanations || [];
  return (
    <div className="apm-diag" data-testid="apm-diagnosis">
      {(d?.exact || taskError) && (
        <div className="apm-diag-exact"><span className="apm-diag-k">Exact error</span>
          <code className="apm-mono apm-wrap">{d?.exact || taskError}</code></div>)}
      {ex.map((e) => (
        <div className="apm-diag-item" key={e.title}>
          <div className="apm-diag-h"><span className="cs-badge cs-badge-warning">{e.code}</span> <b>{e.title}</b></div>
          <p className="apm-diag-cause"><span className="apm-diag-k">Why</span> {e.cause}</p>
          <div><span className="apm-diag-k">What usually solves it</span>
            <ol className="apm-diag-fix">{(e.fix || []).map((f) => <li key={f}>{f}</li>)}</ol></div>
        </div>))}
      {!ex.length && (d?.exact || taskError || (lines || []).length > 0) && (
        <p className="cs-sub">This error is not in RADIS's catalogue of known WebLogic / Oracle errors. The exact text above is what to search for or send to Oracle Support.</p>)}
      {d?.note && <p className="cs-sub">{d.note}</p>}
      {(lines || []).length > 0 && (
        <details className="apm-diag-lines" open={!ex.length}>
          <summary>The error lines the agent read ({lines.length})</summary>
          {lines.map((l, i) => (
            <div key={`${l.file}-${i}`}><div className="cs-sub apm-wrap">{l.file}</div><pre className="apm-wl-line" tabIndex={0}>{l.line}</pre></div>))}
        </details>)}
      {send && (d?.exact || taskError || ex.length > 0 || line) && (
        <SendButton subject={`WebLogic error${ex[0] ? ` - ${ex[0].code}: ${ex[0].title}` : ""}`} body={diagnosisText({ d, lines, taskError, line, what })}
          label="Send this error to someone" />)}
    </div>
  );
}

function Job({ j }) {
  const tone = j.state === "done" ? "cs-badge-success" : j.state === "failed" ? "cs-badge-danger" : "cs-badge-warning";
  return (
    <li className="apm-wlc-job" data-testid={`wls-job-${j.server}`}>
      <div className="apm-wlc-job-h">
        <b>{ACTION[j.action]?.verb || j.action} {j.server}</b>
        <span className={`cs-badge ${tone}`}>{j.state === "done" ? "finished" : j.state === "failed" ? "failed" : "running"}</span>
        <span className="cs-sub">{when(j.started)}{j.ended ? ` - ${when(j.ended)}` : ""}{j.by ? ` - by ${j.by}` : ""}</span>
      </div>
      <ol className="apm-wlc-steps">{(j.steps || []).map((s, i) => <li key={`${s.at}-${i}`}><span className="cs-sub">{when(s.at)}</span> {s.text}</li>)}</ol>
      {j.state === "failed" && (<>
        <div className="cs-msg cs-msg-err" role="alert">{j.error}{j.hint ? <div className="cs-sub">{j.hint}</div> : null}</div>
        <Diagnosis d={j.diagnosis} lines={j.lines} taskError={j.task_error} what={`${ACTION[j.action]?.verb || j.action} of ${j.server} failed: ${j.error}`} />
      </>)}
    </li>
  );
}

/**
 * v9.8.0 - the servers of the WebLogic domain, live from its Administration Server, with Start / Stop / Restart.
 * Every action is confirmed in the page, runs on the agent as a job whose steps are shown, and a failure is
 * followed down to the exact error with what usually solves it. Nothing is started or stopped without a press.
 */
export default function WlsServers({ agent, service, isAdmin }) {
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const [ask, setAsk] = useState(null);            // {server, action}
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState(null);
  const [needAdmin, setNeedAdmin] = useState(false);
  const [adminUser, setAdminUser] = useState("");
  const [adminPw, setAdminPw] = useState("");
  const [ack, setAck] = useState(false);            // v9.11.0: "I understand ..." before a stop / restart
  const [dump, setDump] = useState(null);           // the server whose thread dump is open
  const alive = useRef(true);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);

  const load = useCallback(() => api.get("/apm/weblogic/servers", { params: { agent, service_name: service || undefined }, skipGlobalLoader: true })
    .then((r) => { if (alive.current) { setD(r.data?.data || null); setErr(null); } })
    .catch((e) => { if (alive.current) setErr(errText(e)); }), [agent, service]);
  useEffect(() => { setD(null); load(); }, [load]);
  const running = (d?.jobs || []).some((j) => j.state === "running");
  const moving = [...(d?.servers || []), ...(d?.components || [])].some((s) => !["RUNNING", "SHUTDOWN", "FAILED_NOT_RESTARTABLE", "UNKNOWN", "FAILED"].includes(s.state));
  useVisibleInterval(load, running || moving ? 4000 : 30000, true);
  useEffect(() => {                                 // a job that failed because the user may not control servers: ask once
    if ((d?.jobs || [])[0]?.needs_admin) setNeedAdmin(true);
  }, [d]);

  const go = async () => {
    setBusy(true); setMsg(null);
    try {
      const body = { agent_name: agent, service_name: service || null, server: ask.server, action: ask.action, kind: ask.kind || "server", acknowledged: ack };
      if (needAdmin && adminUser.trim()) { body.admin_user = adminUser.trim(); body.admin_password = adminPw; }
      const r = await api.post("/apm/weblogic/control", body, { skipGlobalLoader: true });
      const x = r.data?.data || {};
      if (x.success) { setMsg({ ok: true, text: `${ACTION[ask.action].verb} of ${ask.server} was started. The steps appear below.` }); setAsk(null); setAdminPw(""); }
      else { setMsg({ ok: false, text: x.error || "WebLogic did not accept the action.", hint: x.hint }); if (x.needs_admin) setNeedAdmin(true); if (x.refused) setAsk(null); }
      await load();
    } catch (e) { setMsg({ ok: false, text: errText(e) }); } finally { if (alive.current) setBusy(false); }
  };

  if (err && !d) return <div className="cs-msg cs-msg-err" role="alert">{err}</div>;
  if (!d) return <div className="cs-sub" role="status">Asking the Administration Server for its servers...</div>;
  if (!d.success) {
    return (
      <div className="apm-wlc">
        <div className="cs-msg cs-msg-err" role="alert">{d.error || "The Administration Server could not be asked."}{d.hint ? <div className="cs-sub">{d.hint}</div> : null}</div>
        <Diagnosis d={d.diagnosis} />
        <div><button type="button" className="cs-btn" onClick={load}>Ask again</button></div>
      </div>);
  }
  const a = ask ? ACTION[ask.action] : null;
  return (
    <div className="apm-wlc">
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      <div className="cs-table-wrap">
        <table className="cs-table apm-wl-table apm-wlc-table">
          <caption className="cs-sub">Domain {d.domain || ""} - as its Administration Server reports it now{d.user ? ` (read as ${d.user})` : ""}</caption>
          <thead><tr><th scope="col">Server</th><th scope="col">State</th><th scope="col">Health</th><th scope="col">Actions</th></tr></thead>
          <tbody>{(d.servers || []).map((s) => (
            <tr key={s.name} data-testid={`wls-server-${s.name}`}>
              <th scope="row">{s.name}<div className="cs-sub">{s.admin ? "Administration Server" : "managed server"}{s.port ? ` - port ${s.port}` : ""}{s.machine ? ` - machine ${s.machine}` : (s.admin ? "" : " - no machine")}</div></th>
              <td><span className={`cs-badge ${STATE_TONE[s.state] || "cs-badge-warning"}`}>{s.state}</span>
                {s.restart_required && <div className="cs-sub apm-warn">restart needed for a changed setting</div>}</td>
              <td>{s.health ? <span className={`cs-badge ${HEALTH_TONE[s.health] || "cs-badge-neutral"}`}>{s.health}</span> : <span className="cs-sub">-</span>}
                {(s.health_reasons || []).map((r) => <div key={r} className="cs-sub apm-wrap">{r}</div>)}</td>
              <td>{s.admin ? <span className="cs-sub">Stop and start the Administration Server on its machine: these actions go through it.</span>
                : s.job ? <span className="cs-sub">an action is running</span>
                  : !isAdmin ? <span className="cs-sub">an administrator of RADIS can start and stop</span>
                    : (<div className="apm-wlc-btns">{(s.can || []).map((k) => (
                      <button type="button" key={k} className={`cs-btn ${ACTION[k].tone}`} disabled={busy}
                        onClick={() => { setAsk({ server: s.name, action: k, kind: "server" }); setAck(false); setMsg(null); }}>{ACTION[k].label}</button>))}
                      {s.state === "RUNNING" && <button type="button" className="cs-btn" disabled={busy} onClick={() => setDump(s.name)}>Thread dump</button>}
                      {!s.machine && (s.can || []).includes("start") && <div className="cs-sub apm-warn">no machine: WebLogic can only start a server that is assigned to a machine with Node Manager</div>}
                    </div>)}</td>
            </tr>))}
          {(d.components || []).map((c) => (
            <tr key={`c-${c.name}`} data-testid={`wls-component-${c.name}`}>
              <th scope="row">{c.name}<div className="cs-sub">{c.type === "OHS" ? "Oracle HTTP Server" : c.type}{c.machine ? ` - machine ${c.machine}` : ""}</div></th>
              <td><span className={`cs-badge ${STATE_TONE[c.state] || "cs-badge-warning"}`}>{c.state}</span></td>
              <td><span className="cs-sub">-</span></td>
              <td>{c.job ? <span className="cs-sub">an action is running</span>
                : !isAdmin ? <span className="cs-sub">an administrator of RADIS can start and stop</span>
                  : (<div className="apm-wlc-btns">{(c.can || []).map((k) => (
                    <button type="button" key={k} className={`cs-btn ${ACTION[k].tone}`} disabled={busy}
                      onClick={() => { setAsk({ server: c.name, action: k, kind: "component" }); setAck(false); setMsg(null); }}>{ACTION[k].label}</button>))}</div>)}</td>
            </tr>))}</tbody>
        </table>
      </div>
      {(d.components || []).length === 0 ? (
        <div className="apm-wlc-ohs" role="note" data-testid="wls-ohs-note">
          <b>Oracle HTTP Server is not listed.</b> {d.components_note || "WebLogic lists no system component in this domain."}
          <div><button type="button" className="cs-btn" onClick={load}>Refresh</button></div>
        </div>
      ) : d.components_note ? <p className="cs-sub" data-testid="wls-ohs-note">Oracle HTTP Server: {d.components_note}</p> : null}
      {dump && <ThreadDump agent={agent} service={service} server={dump} onClose={() => setDump(null)} />}

      {ask && a && (
        <div className="apm-wlc-confirm" role="group" aria-labelledby="apm-wlc-q">
          <h3 id="apm-wlc-q" className="apm-wlc-q">{a.ask(ask.server)}</h3>
          <p className="cs-sub">{ask.kind === "component" ? COMPONENT_WARN[ask.action] : a.warn}</p>
          {ask.action !== "start" && (
            <label className="apm-check apm-wlc-ack"><input type="checkbox" checked={ack} disabled={busy} onChange={(e) => setAck(e.target.checked)} />
              {" "}I understand that {ask.kind === "component" ? `every website and application served through ${ask.server} is unreachable while it is stopped`
                : `the users of ${ask.server} are disconnected`}, and I want to {a.verb.toLowerCase()} it now.</label>)}
          {needAdmin ? (
            <fieldset className="apm-wls-admin">
              <legend>WebLogic user that may start and stop servers, for this action only</legend>
              <p className="cs-sub">A user in the group Operators or Administrators. It is sent to the agent for this action and is not stored.</p>
              <div className="cs-field"><label htmlFor="wlc-user">User name</label>
                <input id="wlc-user" autoComplete="off" value={adminUser} onChange={(e) => setAdminUser(e.target.value)} /></div>
              <div className="cs-field"><label htmlFor="wlc-pw">Password</label>
                <input id="wlc-pw" type="password" autoComplete="new-password" value={adminPw} onChange={(e) => setAdminPw(e.target.value)} /></div>
            </fieldset>
          ) : <button type="button" className="apm-link" onClick={() => setNeedAdmin(true)}>Use another WebLogic user for this action</button>}
          <div className="apm-wlc-btns">
            <button type="button" className={`cs-btn ${a.tone || "cs-btn-primary"}`} disabled={busy || (ask.action !== "start" && !ack) || (needAdmin && adminUser.trim() !== "" && !adminPw)} onClick={go}>
              {busy ? "Sending..." : `${a.verb} ${ask.server} now`}</button>
            <button type="button" className="cs-btn" disabled={busy} onClick={() => setAsk(null)}>Cancel</button>
          </div>
        </div>)}
      {msg && <div className={`cs-msg ${msg.ok ? "cs-msg-ok" : "cs-msg-err"}`} role={msg.ok ? "status" : "alert"}>{msg.text}{msg.hint ? <div className="cs-sub">{msg.hint}</div> : null}</div>}

      {(d.jobs || []).length > 0 && (<>
        <h3 className="apm-section-title">Actions <span className="cs-sub" style={{ textTransform: "none", letterSpacing: 0 }}>- newest first; kept until the agent restarts</span></h3>
        <ul className="apm-wlc-jobs">{d.jobs.slice(0, 8).map((j) => <Job key={j.id} j={j} />)}</ul>
      </>)}
    </div>
  );
}
