import React, { useCallback, useEffect, useState } from "react";
import { TraceButton } from "../Response/TraceDrawer";   // v9.1: the trace drawer of the Response area
import { LuOctagon, LuSkull, LuCircleX } from "react-icons/lu";

import api from "../api/api";
import { errText } from "./ApmConfigure";
import { fmtMs } from "./apmFormat";

let probe = null;
/**
 * Do the response area's /response/kill and /response/trace exist on this server? They are
 * delivered by another area; a POST with an empty body answers 422 (exists, body invalid) when
 * they do and 404 / 405 when they do not. Probed once per page load.
 */
export function useKillEndpoints() {
  const [have, setHave] = useState(probe?.value ?? null);
  useEffect(() => {
    if (probe) { probe.p.then((v) => setHave(v)); return; }
    const check = (path) => {
      try {
        return Promise.resolve(api.post(path, {}, { skipGlobalLoader: true, validateStatus: () => true }))
          .then((r) => [400, 422].includes(r?.status)).catch(() => false);
      } catch { return Promise.resolve(false); }
    };
    probe = { value: null, p: Promise.all([check("/response/kill"), check("/response/trace")]).then(([k, t]) => {
      probe.value = { kill: k, trace: t };
      return probe.value;
    }) };
    probe.p.then((v) => setHave(v));
  }, []);
  return have;
}

export function resetKillProbe() { probe = null; }

/**
 * Kill / Trace the process behind a hop (web worker, app-server JVM). `wholeServer` adds the
 * warning that killing the JVM stops every request of that server.
 */
export function KillTraceButtons({ agent, pid, processName, wholeServer, label }) {
  const have = useKillEndpoints();
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState(null);
  if (!have || (!have.kill && !have.trace)) {
    return have === null ? null : <p className="cs-sub">Kill / Trace need the Response area's endpoint commands (not installed on this server).</p>;
  }
  const run = async (what) => {
    setBusy(true); setMsg(null);
    try {
      const r = await api.post(`/response/${what}`, { agent_name: agent, pid, process_name: processName,
        reason: `APM request drill-down (${label || processName || pid})` }, { skipGlobalLoader: true });
      const d = r.data?.data || r.data;
      setMsg(d?.error ? `${what} failed: ${d.error}` : `${what === "kill" ? "Killed" : "Trace started"}: ${d?.message || d?.detail || "ok"}`);
      setConfirm(false);
    } catch (e) { setMsg(`${what} failed: ${errText(e)}`); }
    setBusy(false);
  };
  return (
    <div className="apm-actions" data-testid="apm-kill-trace">
      {have.trace && <TraceButton agentName={agent} processName={processName} pid={pid} disabled={busy || !agent} />}
      {have.kill && !confirm && <button type="button" className="cs-btn cs-btn-danger" disabled={busy || !agent} onClick={() => setConfirm(true)}><LuSkull aria-hidden="true" /> Kill process</button>}
      {confirm && (
        <div className="apm-confirm-box" role="alertdialog" aria-label="Confirm kill">
          <b>Kill {processName || `pid ${pid}`} on {agent}?</b>
          {wholeServer ? <div>This is the app server's JVM: killing it stops <b>every</b> request and session of that server until it is
            restarted (by its service manager, if configured).</div> : <div>The process is ended with SIGKILL / TerminateProcess; the request it serves fails.</div>}
          {!pid && <div className="apm-bad">No process id is known for this hop — the agent kills by process name.</div>}
          <button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={() => run("kill")}>{busy ? "Killing…" : "Yes, kill it"}</button>
          <button type="button" className="cs-btn" disabled={busy} onClick={() => setConfirm(false)}>Cancel</button>
        </div>
      )}
      {msg && <span className="cs-sub" role="status">{msg}</span>}
    </div>
  );
}

const ID_LABEL = { oracle: "sid,serial#", postgresql: "pid", mysql: "connection id", mariadb: "connection id", mongodb: "opid" };

/** Cancel query / Kill session for one running session (DB console rows and APM lists). */
export function SessionActions({ agent, engine, service, row, onDone, compact = true }) {
  const [mode, setMode] = useState(null);       // "cancel" | "kill" while confirming
  const [busy, setBusy] = useState(false);
  const [res, setRes] = useState(null);
  const canCancel = engine !== "mongodb";
  const run = async () => {
    setBusy(true); setRes(null);
    try {
      const r = await api.post("/apm/db/kill-session", { agent_name: agent, engine, service_name: service,
        session_id: String(row.session_id), mode, reason: `DB console (${row.user_name || ""} ${row.client_addr || ""})`.trim() },
        { skipGlobalLoader: true });
      const d = r.data?.data;
      setRes(d);
      if (d?.success && onDone) onDone(d);
    } catch (e) { setRes({ success: false, error: errText(e) }); }
    setBusy(false); setMode(null);
  };
  return (
    <div className="apm-sess-actions">
      {!mode && (<>
        {canCancel && <button type="button" className="apm-mini-btn" disabled={busy} onClick={() => setMode("cancel")} title="Stop the running statement, keep the session"><LuCircleX aria-hidden="true" /> Cancel query</button>}
        <button type="button" className="apm-mini-btn danger" disabled={busy} onClick={() => setMode("kill")} title="End the session"><LuOctagon aria-hidden="true" /> Kill session</button>
      </>)}
      {mode && (
        <div className="apm-confirm-box" role="alertdialog" aria-label={`Confirm ${mode}`}>
          <b>{mode === "kill" ? "Kill" : "Cancel the statement of"} session {row.session_id}{row.user_name ? ` (${row.user_name})` : ""} on {service}?</b>
          <div>{mode === "kill" ? `The ${engine} session (${ID_LABEL[engine] || "id"} ${row.session_id}) is ended; its open transaction is rolled back and the client sees a disconnect.`
            : "The running statement is interrupted; the session and its transaction stay open."}
            {!compact && row.statement ? ` Statement: ${row.statement.slice(0, 160)}` : ""}</div>
          <button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={run}>{busy ? "Working…" : mode === "kill" ? "Yes, kill the session" : "Yes, cancel the query"}</button>
          <button type="button" className="cs-btn" disabled={busy} onClick={() => setMode(null)}>Cancel</button>
        </div>
      )}
      {res && <div className={`cs-sub ${res.success ? "" : "apm-bad"}`} role="status">
        {res.success ? `done — ${res.command || ""}` : `${res.error || "failed"}${res.hint ? ` · ${res.hint}` : ""}`}</div>}
    </div>
  );
}

/**
 * "Kill the sessions running this statement now": lists the sessions first (fresh from the
 * agent), then each row has Cancel query / Kill session with its own confirm.
 */
export function KillStatementSessions({ agent, engine, service, digest, statement }) {
  const [open, setOpen] = useState(false);
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const load = useCallback(() => api.get("/apm/db/sessions", { params: { agent_name: agent, service_name: service, digest: digest || undefined,
    statement: digest ? undefined : statement, fresh: true }, skipGlobalLoader: true })
    .then((r) => { setD(r.data?.data); setErr(null); }).catch((e) => setErr(errText(e))), [agent, service, digest, statement]);
  useEffect(() => { if (open) load(); }, [open, load]);
  if (!agent || !service) return null;
  return (
    <div className="apm-kill-stmt">
      {!open && <button type="button" className="cs-btn cs-btn-danger" onClick={() => setOpen(true)}><LuOctagon aria-hidden="true" /> Kill the sessions running this statement now</button>}
      {open && (
        <div className="cs-card" style={{ marginTop: 8 }}>
          <h4 className="apm-section-title">Sessions running this statement now <button type="button" className="apm-mini-btn" onClick={load}>refresh</button>
            <button type="button" className="apm-mini-btn" onClick={() => setOpen(false)}>close</button></h4>
          {err && <div className="cs-msg cs-msg-err">{err}</div>}
          {d && <p className="cs-sub">Source: {d.source}{d.error ? ` — ${d.error}` : ""}. Nothing is killed until you confirm a row.</p>}
          {d && d.rows.length === 0 && <div className="cs-empty">No session runs this statement right now.</div>}
          {d && d.rows.length > 0 && (
            <div className="cs-table-wrap"><table className="cs-table">
              <thead><tr><th>Session</th><th>Client</th><th className="apm-num">Elapsed</th><th>Wait</th><th /></tr></thead>
              <tbody>{d.rows.map((x, i) => (
                <tr key={`${x.session_id}-${i}`}>
                  <td className="apm-mono">{x.session_id}<div className="cs-sub">{x.user_name}</div></td>
                  <td className="apm-mono">{x.client_addr || "—"}<div className="cs-sub">{x.program}</div></td>
                  <td className="apm-num">{fmtMs(x.elapsed_ms)}</td>
                  <td className="cs-sub">{[x.wait_class, x.wait_event].filter(Boolean).join(" · ") || "on CPU"}{x.blocked_by ? ` · blocked by ${x.blocked_by}` : ""}</td>
                  <td><SessionActions agent={agent} engine={engine || d.engine} service={service} row={x} onDone={load} /></td>
                </tr>))}</tbody>
            </table></div>
          )}
        </div>
      )}
    </div>
  );
}
