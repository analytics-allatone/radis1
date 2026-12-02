import React, { useCallback, useEffect, useState } from "react";
import { LuRefreshCw } from "react-icons/lu";

import api from "../api/api";
import KillProcessButton from "./KillProcess";
import { TraceButton } from "./TraceDrawer";
import ActionHistory from "./ActionHistory";
import { when } from "./Enforcement";
import "./ResponseActions.css";

/**
 * AgentProcesses — the process list of the agent full view (v9.1): what
 * telemetry saw running on this agent in the window, with Kill and Trace per
 * row, and the response actions already taken on this agent.
 */
export default function AgentProcesses({ agentName }) {
  const [hours, setHours] = useState(24);
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const [msg, setMsg] = useState(null);
  const [q, setQ] = useState("");
  const [tick, setTick] = useState(0);

  const load = useCallback(() => {
    setErr(null);
    api.get("/response/processes", { params: { agent_name: agentName, hours }, skipGlobalLoader: true })
      .then((r) => setD(r.data?.data))
      .catch((e) => setErr(e?.response?.data?.detail || e.message));
  }, [agentName, hours]);
  useEffect(() => { load(); }, [load]);

  const rows = (d?.processes || []).filter((p) => !q || JSON.stringify(p).toLowerCase().includes(q.toLowerCase()));
  return (
    <section className="ra-procs" aria-label={`Processes on ${agentName}`}>
      <div className="ra-procs-head">
        <div className="services-title">
          <span className="services-title-icon" aria-hidden="true" />
          <span className="services-title-text">Processes<em>seen by telemetry · Kill or Trace any of them</em></span>
          {d && <span className="services-count">{d.processes.length}</span>}
        </div>
        <div className="cs-filters">
          <input type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter name, path, user…" aria-label="Filter processes" />
          <select value={hours} onChange={(e) => setHours(Number(e.target.value))} aria-label="Window">
            {[1, 6, 24, 168, 720].map((h) => <option key={h} value={h}>{h < 24 ? `${h} h` : `${h / 24} d`}</option>)}
          </select>
          <button type="button" className="cs-btn" onClick={() => { load(); setTick((t) => t + 1); }}><LuRefreshCw aria-hidden="true" /> Refresh</button>
        </div>
      </div>
      {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
      {err && <div className="cs-msg cs-msg-err">{String(err)}</div>}
      {d && d.processes.length === 0 && (
        <div className="cs-empty">No process event from {agentName} in the last {hours < 24 ? `${hours} h` : `${hours / 24} days`} — enable the process collector on this agent (Attached components → services, or the agent's config) and processes appear here as they start.</div>
      )}
      {rows.length > 0 && (
        <div className="cs-table-wrap"><table className="cs-table">
          <thead><tr><th>Process</th><th>PID</th><th>User</th><th>Last seen</th><th>Events</th><th aria-label="actions" /></tr></thead>
          <tbody>{rows.map((p, i) => (
            <tr key={i}>
              <td><strong>{p.process_name}</strong>{p.process_executable && <div><code className="ipd-code ipd-code-dim">{p.process_executable}</code></div>}</td>
              <td>{p.pid ?? "—"}{p.last_action && p.last_action !== "started" && <div className="cs-sub">{p.last_action}</div>}</td>
              <td className="cs-sub">{p.user || "—"}</td>
              <td className="cs-sub">{when(p.last_seen)}</td>
              <td>{p.events}</td>
              <td className="xdr-row-actions">
                <div className="ra-actions">
                  <TraceButton size="sm" agentName={agentName} pid={p.pid || undefined} createTime={p.create_time || undefined} processName={p.process_name} />
                  <KillProcessButton size="sm" agentName={agentName} pid={p.pid || undefined} createTime={p.create_time || undefined} processName={p.process_name}
                    path={p.process_executable} sha256={p.sha256} onDone={(m) => { setMsg(m); setTick((t) => t + 1); }} />
                </div>
              </td>
            </tr>
          ))}</tbody></table></div>
      )}
      <ActionHistory agentName={agentName} compact refreshKey={tick} />
    </section>
  );
}
