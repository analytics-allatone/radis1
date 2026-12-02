import React, { useCallback, useEffect, useState } from "react";

import api from "../api/api";
import { SessionActions } from "./ApmKill";
import { SendButton } from "./ApmWlsOps";

const errText = (e) => e?.response?.data?.detail || e?.response?.data?.message || e?.message || "The request failed.";
const WAIT = { database: "waits for the database", network: "waits for another system", lock: "waits for a lock", file: "reads or writes a file",
  running: "is executing code", sleeping: "sleeps", idle: "is idle", other: "waits" };
const WAIT_TONE = { database: "cs-badge-warning", network: "cs-badge-warning", lock: "cs-badge-danger", running: "cs-badge-neutral" };
const FILTERS = [["stuck", "Stuck"], ["hogging", "Hogging"], ["blocked", "Blocked"], ["working", "All working"]];
const KEEP = { stuck: (t) => t.stuck, hogging: (t) => t.hogging, blocked: (t) => t.state === "BLOCKED", working: () => true };

export function dur(s) {
  if (s == null) return "-";
  if (s < 60) return `${s} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min ${s % 60} s`;
  return `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
}

/** Hands a text to the browser as a file. */
export function saveText(name, text) {
  const url = URL.createObjectURL(new Blob([text || ""], { type: "text/plain" }));
  const a = document.createElement("a");
  a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
const safe = (s) => String(s || "").replace(/[^A-Za-z0-9._-]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 60) || "threads";
const stamp = () => new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");

function Stack({ t, children }) {
  return (
    <details className="apm-td-thread" data-testid="apm-td-thread">
      <summary><span className="apm-mono apm-wrap">{t.name}</span>{" "}
        <span className={`cs-badge ${WAIT_TONE[t.waits_on] || "cs-badge-neutral"}`}>{WAIT[t.waits_on] || t.waits_on}</span>
        {t.stuck && <> <span className="cs-badge cs-badge-danger">stuck</span></>}
        {t.hogging && !t.stuck && <> <span className="cs-badge cs-badge-warning">hogging</span></>}
        {t.running_s != null && <span className="cs-sub"> - running {dur(t.running_s)}</span>}</summary>
      {t.request_text && <p className="cs-sub">Request: <code className="apm-mono apm-wrap">{t.request_text}</code>{t.user ? ` - user ${t.user}` : ""}{t.work_manager ? ` - work manager ${t.work_manager}` : ""}</p>}
      {t.app_frame && <p className="cs-sub"><b>Line of the application:</b> <code className="apm-mono apm-wrap">{t.app_frame}</code></p>}
      {t.what && <p className="cs-sub">What shows it: <code className="apm-mono apm-wrap">{t.what}</code></p>}
      {t.lock_wanted && <p className="cs-sub">Waits for the lock <code className="apm-mono">{t.lock_wanted}</code></p>}
      <pre className="apm-wl-line" tabIndex={0}>{(t.frames || []).map((f) => `at ${f}`).join("\n")}{t.more_frames ? `\n... ${t.more_frames} more frame(s)` : ""}</pre>
      {children}
    </details>
  );
}

/**
 * v9.12.0 - "End these requests": what can really be done. Java cannot end one thread; a thread that waits for the
 * database is freed by ending the database session, which is listed here fresh from the database with Kill.
 */
export function EndRequests({ end, label, onClose }) {
  const [dbs, setDbs] = useState(null);
  const [pick, setPick] = useState("");
  const [rows, setRows] = useState(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  const isDb = end?.can === "db_session";
  useEffect(() => {
    if (!isDb) return;
    api.get("/apm/weblogic/databases", { skipGlobalLoader: true })
      .then((r) => { const l = r.data?.data?.databases || []; setDbs(l); if (l[0]) setPick("0"); })
      .catch((e) => { setDbs([]); setErr(errText(e)); });
  }, [isDb]);
  const chosen = (dbs || [])[Number(pick)];
  const load = async () => {
    setBusy(true); setErr(null);
    try {
      const r = await api.get("/apm/db/sessions", { params: { agent_name: chosen.agent_name, service_name: chosen.service_name, fresh: true }, skipGlobalLoader: true });
      const x = r.data?.data || {};
      setRows([...(x.rows || x.sessions || [])].sort((a, b) => (b.elapsed_ms || 0) - (a.elapsed_ms || 0)));
      if (x.error) setErr(`${x.error}${x.hint ? ` ${x.hint}` : ""}`);
    } catch (e) { setErr(errText(e)); } finally { setBusy(false); }
  };
  return (
    <div className="apm-td-end" role="group" aria-label={`End the requests of ${label}`} data-testid="apm-td-end">
      <b>End the requests of {label}</b>
      <p className="cs-sub">{end?.note}</p>
      <ol className="apm-diag-fix">{(end?.do || []).map((x) => <li key={x}>{x}</li>)}</ol>
      {!isDb && <p className="cs-sub">To free the threads now: <b>Restart</b> on the server's line in the table above. It asks for your acknowledgement and disconnects that server's users.</p>}
      {isDb && (dbs === null ? <span className="cs-sub">Loading the monitored databases...</span> : dbs.length === 0 ? (
        <div className="cs-msg cs-msg-err" role="alert">No database is monitored by RADIS, so its sessions cannot be listed or ended from here. Connect the database on its agent (Agents - the agent - Databases), or end the session in the database itself.</div>
      ) : (<>
        <div className="apm-send-grid">
          <div className="cs-field"><label htmlFor="apm-end-db">Database the threads wait for</label>
            <select id="apm-end-db" value={pick} onChange={(e) => { setPick(e.target.value); setRows(null); }} disabled={busy}>
              {dbs.map((x, i) => <option key={`${x.agent_name}/${x.service_name}`} value={i}>{x.service_name} ({x.engine}) on {x.agent_name}</option>)}</select></div>
          <div className="cs-field apm-end-go"><button type="button" className="cs-btn cs-btn-primary" disabled={busy || !chosen} onClick={load}>{busy ? "Asking the database..." : rows ? "Ask again" : "Show the sessions running now"}</button></div>
        </div>
        {rows && rows.length === 0 && !err && <div className="cs-empty">No session is executing a statement on {chosen?.service_name} right now.</div>}
        {rows && rows.length > 0 && (<>
          <p className="cs-sub">Longest running first. The session a stuck thread waits for is normally a long-running one from the application server's machine (program JDBC Thin Client, or frmweb for Forms). Nothing is ended before you confirm.</p>
          <div className="cs-table-wrap"><table className="cs-table apm-wl-table">
            <thead><tr><th scope="col">Session</th><th scope="col" className="apm-num">Running</th><th scope="col">Waiting on</th><th scope="col">Statement</th><th scope="col">End it</th></tr></thead>
            <tbody>{rows.slice(0, 40).map((r) => (
              <tr key={r.session_id}>
                <td className="apm-mono">{r.session_id}<div className="cs-sub">{r.user_name || ""}{r.program ? ` - ${r.program}` : ""}{r.client_addr ? ` - ${r.client_addr}` : ""}</div></td>
                <td className="apm-num">{r.elapsed_ms != null ? dur(Math.round(r.elapsed_ms / 1000)) : "-"}</td>
                <td>{r.wait_event || r.state || "-"}{r.blocked_by ? <div className="cs-sub apm-warn">blocked by {r.blocked_by}</div> : null}</td>
                <td><code className="apm-mono apm-wrap">{String(r.statement || "").slice(0, 200)}</code></td>
                <td><SessionActions agent={chosen.agent_name} engine={chosen.engine} service={chosen.service_name} row={r} onDone={load} /></td>
              </tr>))}</tbody>
          </table></div></>)}
      </>))}
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      <div><button type="button" className="cs-btn" onClick={onClose}>Close</button></div>
    </div>
  );
}

/**
 * v9.11.0 - a thread dump of one WebLogic server, read: the findings first, then the threads.
 * v9.12.0 - the working threads grouped by the request they work on. Press Stuck / Hogging / Blocked / All working
 * to choose which threads; open a group, then a thread. Each group and each thread has its own new dump, its dump
 * and log records as a file, and "End ...". The complete dump, the analysis and the stuck-thread log are files too.
 */
export function ThreadDump({ agent, service, server, onClose }) {
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(false);
  const [raw, setRaw] = useState(null);
  const [filter, setFilter] = useState(null);
  const [open, setOpen] = useState(null);           // key of the open group
  const [end, setEnd] = useState(null);             // key of the group / thread whose "End" panel is open
  const [note, setNote] = useState(null);
  const post = useCallback((path, extra) => api.post(path, { agent_name: agent, service_name: service || null, server, ...extra }, { skipGlobalLoader: true })
    .then((r) => r.data?.data || {}), [agent, service, server]);
  const take = useCallback(async (threads = null) => {
    setBusy(true); setErr(null); setNote(null);
    try {
      const x = await post("/apm/weblogic/thread-dump", threads ? { threads } : {});
      if (x.success === false) setErr(`${x.error || "WebLogic did not return a thread dump."}${x.hint ? ` ${x.hint}` : ""}`);
      else { setD(x); setRaw(null); setEnd(null); if (threads) setOpen((x.groups || [])[0]?.key || null); }
    } catch (e) { setErr(errText(e)); } finally { setBusy(false); }
  }, [post]);
  useEffect(() => { take(); }, [take]);

  const file = async (what, threads, name) => {
    setBusy(true); setNote(null);
    try {
      if (what === "dump") {
        const x = await post("/apm/weblogic/thread-dump", { raw: true, ...(threads ? { threads } : {}) });
        if (x.success === false || !x.dump) setNote({ ok: false, text: x.error || x.note || "These threads are not in the dump any more - they finished." });
        else { saveText(`threaddump-${safe(server)}-${name ? `${safe(name)}-` : ""}${stamp()}.txt`, x.dump); setNote({ ok: true, text: `Saved a new dump of ${threads ? `${x.scope?.found ?? threads.length} thread(s)` : `all ${x.analysis?.threads ?? ""} threads`} as a file.` }); }
      } else {
        const x = await post("/apm/weblogic/thread-logs", threads ? { threads } : {});
        if (x.success === false) setNote({ ok: false, text: `${x.error || "The agent could not read the log."}${x.hint ? ` ${x.hint}` : ""}` });
        else if (!x.count) setNote({ ok: false, text: x.note || (threads ? "The server log on the agent's machine has no record that names these threads." : "The server log on the agent's machine has no stuck-thread record.") });
        else { saveText(`threadlog-${safe(server)}-${name ? `${safe(name)}-` : ""}${stamp()}.log`, x.text); setNote({ ok: true, text: `Saved ${x.count} log record(s)${x.truncated ? ` - the newest of ${x.found}` : ""} as a file.` }); }
      }
    } catch (e) { setNote({ ok: false, text: errText(e) }); } finally { setBusy(false); }
  };
  const showRaw = async () => {
    if (raw !== null) { setRaw(null); return; }
    setBusy(true);
    try { const x = await post("/apm/weblogic/thread-dump", { raw: true, ...(d?.scope ? { threads: (d.groups || []).flatMap((g) => g.threads.map((t) => t.name)) } : {}) }); setRaw(x.dump || ""); }
    catch (e) { setErr(errText(e)); } finally { setBusy(false); }
  };

  const a = d?.analysis;
  const groups = d?.groups || [];
  const count = (k) => groups.reduce((n, g) => n + g.threads.filter(KEEP[k]).length, 0);
  const f = filter || (a && (count("stuck") ? "stuck" : count("hogging") ? "hogging" : "working"));
  const shown = f ? groups.map((g) => ({ ...g, threads: g.threads.filter(KEEP[f]) })).filter((g) => g.threads.length > 0) : [];
  const actions = (names, label, endKey, endOpt) => (
    <div className="apm-wlc-btns apm-td-acts">
      <button type="button" className="cs-btn" disabled={busy} onClick={() => take(names)}>New dump of {label}</button>
      <button type="button" className="cs-btn" disabled={busy} onClick={() => file("dump", names, label)}>Download its dump</button>
      <button type="button" className="cs-btn" disabled={busy} onClick={() => file("log", names, label)}>Download its log records</button>
      <button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={() => setEnd(end === endKey ? null : endKey)}>End {label === "this thread" ? "this request" : "these requests"}...</button>
      {end === endKey && <EndRequests end={endOpt} label={label} onClose={() => setEnd(null)} />}
    </div>);
  return (
    <div className="apm-td" role="region" aria-label={`Thread dump of ${server}`} data-testid="apm-thread-dump">
      <div className="apm-wlc-job-h"><b>Thread dump of {server}</b>
        {d?.taken_at && <span className="cs-sub">taken {new Date(d.taken_at * 1000).toLocaleTimeString("en-IN")}</span>}
        <button type="button" className="cs-btn" disabled={busy} onClick={() => take()}>{busy ? "Working..." : d?.scope ? "Show the whole dump" : "Take another"}</button>
        <button type="button" className="cs-btn" disabled={busy} onClick={onClose}>Close</button></div>
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      {!d && !err && <div className="cs-sub" role="status">Asking {server} for its threads (the server keeps running)...</div>}
      {a && (<>
        {d.scope && <div className="cs-msg cs-msg-ok" role="status">A new dump, narrowed to {d.scope.found} of {d.scope.of} threads{d.scope.found < d.scope.asked ? ` - ${d.scope.asked - d.scope.found} of the threads asked for have finished` : ""}.</div>}
        <p className="cs-sub">{a.threads} threads{a.deadlock ? " - the JVM reports a DEADLOCK" : ""}
          {d.heap_free_pct != null ? ` - heap ${100 - d.heap_free_pct} % used` : ""}{d.truncated ? " - the dump was cut at 900 KB" : ""}. Choose which threads to see:</p>
        <div className="apm-td-chips" role="group" aria-label="Which threads">
          {FILTERS.map(([k, label]) => (
            <button type="button" key={k} className={`apm-td-chip ${f === k ? "on" : ""} ${k === "stuck" && count(k) ? "bad" : ""}`} aria-pressed={f === k}
              onClick={() => { setFilter(k); setOpen(null); setEnd(null); }}><b>{count(k)}</b> {label}</button>))}
        </div>
        {d.note && <div className="cs-msg cs-msg-err" role="alert">{d.note}</div>}
        {note && <div className={`cs-msg ${note.ok ? "cs-msg-ok" : "cs-msg-err"}`} role={note.ok ? "status" : "alert"}>{note.text}</div>}

        <h4 className="apm-section-title">{FILTERS.find((x) => x[0] === f)?.[1]} threads, grouped by request ({shown.length} group{shown.length === 1 ? "" : "s"})</h4>
        {!d.requests_known && shown.length > 0 && <p className="cs-sub">WebLogic did not name the request of each thread (its thread pool gave none over REST and the server log on the agent's machine has no stuck-thread record), so the threads are grouped by the line of the application they are in.</p>}
        {shown.length === 0 ? <div className="cs-empty">No {f === "working" ? "working" : f} thread in this dump.</div> : (
          <ul className="apm-td-groups">{shown.map((g) => {
            const isOpen = open === g.key;
            const names = g.threads.map((t) => t.name);
            return (
              <li key={g.key} className={`apm-td-group ${isOpen ? "open" : ""}`} data-testid="apm-td-group">
                <button type="button" className="apm-td-group-h" aria-expanded={isOpen} onClick={() => { setOpen(isOpen ? null : g.key); setEnd(null); }}>
                  <span className="apm-td-group-n"><b>{g.threads.length}</b> thread{g.threads.length === 1 ? "" : "s"}</span>
                  <span className="apm-td-group-l"><code className="apm-mono apm-wrap">{g.label}</code>
                    <span className="cs-sub">{g.by === "request" ? "request" : "line of the application - no request named"}{g.application ? ` - application ${g.application}` : ""}</span></span>
                  <span className="apm-td-group-m">
                    {g.stuck > 0 && <span className="cs-badge cs-badge-danger">{g.stuck} stuck</span>}
                    {g.hogging > 0 && <span className="cs-badge cs-badge-warning">{g.hogging} hogging</span>}
                    <span className={`cs-badge ${WAIT_TONE[g.waits_on] || "cs-badge-neutral"}`}>{WAIT[g.waits_on] || g.waits_on}</span>
                    {g.longest_s != null && <span className="cs-sub">longest {dur(g.longest_s)}</span>}</span>
                </button>
                {isOpen && (
                  <div className="apm-td-group-b">
                    {g.app_frame && <p className="cs-sub"><b>Line of the application most of them are in:</b> <code className="apm-mono apm-wrap">{g.app_frame}</code></p>}
                    {actions(names, "this group", `g:${g.key}`, g.end)}
                    {g.threads.map((t) => (
                      <Stack key={t.name} t={t}>{actions([t.name], "this thread", `t:${t.name}`, g.end)}</Stack>))}
                  </div>)}
              </li>);
          })}</ul>)}

        {(a.findings || []).length > 0 && <h4 className="apm-section-title">What the dump shows</h4>}
        {(a.findings || []).map((x) => (
          <div className="apm-diag-item apm-diag" key={x.title}>
            <div className="apm-diag-h"><b>{x.title}</b></div>
            <p className="apm-diag-cause">{x.why}</p>
            <ol className="apm-diag-fix">{(x.do || []).map((y) => <li key={y}>{y}</li>)}</ol>
          </div>))}
        {(a.locks || []).length > 0 && (<>
          <h4 className="apm-section-title">Locks threads wait for</h4>
          <div className="cs-table-wrap"><table className="cs-table apm-wl-table">
            <thead><tr><th scope="col" className="apm-num">Waiting</th><th scope="col">Held by</th><th scope="col">The holder</th></tr></thead>
            <tbody>{a.locks.map((l) => (
              <tr key={l.lock}><td className="apm-num">{l.waiting}</td>
                <td className="apm-mono apm-wrap">{l.held_by || <span className="cs-sub">not shown in the dump</span>}<div className="cs-sub">{l.lock}</div></td>
                <td>{l.held_by ? <>{WAIT[l.holder_waits_on] || l.holder_waits_on}{l.holder_app_frame && <div className="cs-sub apm-mono apm-wrap">{l.holder_app_frame}</div>}</> : ""}</td></tr>))}</tbody>
          </table></div></>)}

        <h4 className="apm-section-title">Files</h4>
        <div className="apm-wlc-btns">
          <button type="button" className="cs-btn" disabled={busy} onClick={() => file("dump", null, "")}>Download the complete thread dump</button>
          <button type="button" className="cs-btn" disabled={busy} onClick={() => saveText(`threaddump-analysis-${safe(server)}-${stamp()}.txt`, d.text)}>Download the analysis</button>
          <button type="button" className="cs-btn" disabled={busy} onClick={() => file("log", null, "stuck")}>Download the stuck-thread log records</button>
          <button type="button" className="cs-btn" disabled={busy} onClick={showRaw}>{raw === null ? "Show the raw dump" : "Hide the raw dump"}</button>
        </div>
        <p className="cs-sub">Every download takes a new dump at that moment (a JVM dump is always of the whole server; a group's or thread's file holds only its part). Log records are read by the agent from the server's log on its machine.</p>
        {raw !== null && <pre className="apm-wl-line apm-td-raw" tabIndex={0}>{raw || "(empty)"}</pre>}
        <SendButton subject={`WebLogic thread dump - ${server}`} body={d.text} label="Send this summary to someone" />
      </>)}
    </div>
  );
}
