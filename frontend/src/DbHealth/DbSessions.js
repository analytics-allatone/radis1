import React, { useCallback, useEffect, useState } from "react";
import { LuRefreshCw, LuUsers } from "react-icons/lu";

import api from "../api/api";
import { SessionActions } from "../Apm/ApmKill";
import { fmtMs } from "../Apm/apmFormat";
import { errorText } from "./dbHealthFormat";
import "../Apm/Apm.css";

/**
 * DbHealth → Sessions: the statements running right now on this instance (fresh from the agent),
 * each with Cancel query / Kill session (admin, in-page confirm, audited).
 */
export default function DbSessions({ agent, engine, service }) {
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(false);
  const [restore, setRestore] = useState(null);   // {busy} | {ok, text}
  const load = useCallback(async () => {
    setBusy(true);
    try {
      const r = await api.get("/apm/db/sessions", { params: { agent_name: agent, service_name: service, fresh: true }, skipGlobalLoader: true });
      setD(r.data?.data); setErr(null);
    } catch (e) { setErr(errorText(e)); }
    setBusy(false);
  }, [agent, service]);
  useEffect(() => { load(); }, [load]);
  /** v9.5.1: start this monitor's inspector on the agent again (stopped by an agent restart). */
  const startInspector = async () => {
    setRestore({ busy: true });
    try {
      const r = await api.post("/monitor-credentials/restore", { agent_name: agent, service_name: service }, { skipGlobalLoader: true });
      const res = r.data?.data || {};
      setRestore({ ok: !!res.started?.length || (res.reachable && !res.failed?.length), text: r.data?.message });
      if (res.started?.length) setTimeout(load, 3000);
    } catch (e) { setRestore({ ok: false, text: errorText(e) }); }
  };
  const eng = (engine || "").toLowerCase().replace("postgres", "postgresql").replace("postgresqlql", "postgresql").replace("mongo", "mongodb").replace("mongodbdb", "mongodb");
  return (
    <section className="rt apm-root" aria-label="Sessions">
      <header className="rt-head">
        <div className="rt-title"><LuUsers aria-hidden="true" />
          <div><strong>Sessions running now</strong><span className="rt-sub">{service || "—"} on {agent}{d ? ` · source: ${d.source}` : ""}</span></div></div>
        <button type="button" className="rt-btn" onClick={load} title="Refresh now" disabled={busy}><LuRefreshCw aria-hidden="true" /></button>
      </header>
      {err && <div className="rt-err">{err}</div>}
      {d?.error && <div className="rt-err">{d.error}{d.hint && <div className="cs-sub">What to change: {d.hint}</div>}
        {d.restorable && <div className="dbs-restore">
          <button type="button" className="cs-btn cs-btn-primary" onClick={startInspector} disabled={restore?.busy}>
            {restore?.busy ? "Starting…" : "Start the inspector now"}</button>
          {restore && !restore.busy && <span role="status" className={restore.ok ? "dbs-ok" : "dbs-bad"}>{restore.text}</span>}
        </div>}</div>}
      {!service && <div className="rt-empty">This view needs a service name in the address.</div>}
      {d && d.rows.length === 0 && !d.error && <div className="rt-empty">No statement is running on this instance right now (idle sessions are not listed).</div>}
      {d && d.rows.length > 0 && (
        <div className="cs-table-wrap"><table className="cs-table">
          <thead><tr><th>Session</th><th>Client</th><th>State / wait</th><th className="apm-num">Elapsed</th><th>Statement</th><th /></tr></thead>
          <tbody>{d.rows.map((x, i) => (
            <tr key={`${x.session_id}-${i}`}>
              <td className="apm-mono">{x.session_id}<div className="cs-sub">{x.user_name}{x.db_name ? ` · ${x.db_name}` : ""}</div></td>
              <td className="apm-mono">{x.client_addr || "—"}<div className="cs-sub">{x.program}</div></td>
              <td>{x.state}{x.wait_class || x.wait_event ? <div className="cs-sub">{[x.wait_class, x.wait_event].filter(Boolean).join(" · ")}</div> : null}
                {x.blocked_by && <div className="cs-sub apm-bad">blocked by {x.blocked_by}</div>}</td>
              <td className="apm-num">{fmtMs(x.elapsed_ms)}</td>
              <td><code className="apm-stmt">{x.statement}</code></td>
              <td><SessionActions agent={agent} engine={x.engine || d.engine || eng} service={service} row={x} onDone={load} /></td>
            </tr>))}</tbody>
        </table></div>
      )}
      <p className="rt-updated">Kill session ends the session with the inspector's credential (Oracle ALTER SYSTEM KILL SESSION, pg_terminate_backend, KILL, killOp);
        Cancel query interrupts the statement only. Admin only; every action is written to the activity log.</p>
    </section>
  );
}
