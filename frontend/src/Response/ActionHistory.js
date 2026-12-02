import React, { useCallback, useEffect, useState } from "react";
import { LuActivity, LuSkull, LuShieldBan, LuListPlus } from "react-icons/lu";

import api from "../api/api";
import TraceDrawer from "./TraceDrawer";
import { resultLabel } from "./KillProcess";
import { when } from "./Enforcement";
import "./ResponseActions.css";

const KIND_ICON = { kill: LuSkull, trace: LuActivity, block: LuShieldBan, deny_list: LuListPlus };
const KIND_LABEL = { kill: "Kill", trace: "Trace", block: "Block", deny_list: "Deny list" };

/**
 * ActionHistory — the response actions operators ran (v9.1): kill / trace /
 * block / deny-list with who, when, target, agent and the agent's answer.
 * Lives in the Blocking dashboard (every agent) and in the agent full view
 * (`agentName`, compact). A trace row re-opens the saved trace.
 */
export default function ActionHistory({ agentName, compact = false, refreshKey = 0 }) {
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const [kind, setKind] = useState("");
  const [open, setOpen] = useState(null);     // trace id

  const load = useCallback(() => {
    api.get("/response/actions", { params: { agent_name: agentName || undefined, kind: kind || undefined, hours: 24 * 30, limit: compact ? 30 : 200 }, skipGlobalLoader: true })
      .then((r) => { setD(r.data?.data); setErr(null); })
      .catch((e) => setErr(e?.response?.data?.detail || e.message));
  }, [agentName, kind, compact]);
  useEffect(() => { load(); }, [load, refreshKey]);

  const rows = d?.actions || [];
  return (
    <section className={compact ? "ra-history" : "cs-card ra-history"} aria-label="Response action history">
      <div className="cs-row">
        {compact ? <h4 className="cs-sub" style={{ margin: 0 }}>Response actions on this agent</h4> : <h2>Response actions</h2>}
        <div className="cs-filters">
          <select value={kind} onChange={(e) => setKind(e.target.value)} aria-label="Action kind">
            <option value="">all kinds</option>
            {Object.entries(KIND_LABEL).map(([k, l]) => <option key={k} value={k}>{l}{d?.counts?.[k] ? ` (${d.counts[k]})` : ""}</option>)}
          </select>
        </div>
      </div>
      {!compact && <p className="cs-lede">Every kill, trace, block and deny-list entry an operator ran from a drill-down — who, when, on which agent, and what the agent answered. Last 30 days.</p>}
      {err && <div className="cs-msg cs-msg-err">{String(err)}</div>}
      {d && rows.length === 0 && <div className="cs-empty">No response action yet{agentName ? ` on ${agentName}` : ""} — Kill and Trace live in the process, IP and file drill-downs (XDR, Events, Firewall logs, SOC, WAF).</div>}
      {rows.length > 0 && (
        <div className="cs-table-wrap"><table className="cs-table">
          <thead><tr><th>When</th><th>Action</th><th>Target</th>{!agentName && <th>Agent</th>}<th>By</th><th>Result</th><th>Reason</th></tr></thead>
          <tbody>{rows.map((a) => {
            const I = KIND_ICON[a.kind] || LuActivity;
            return (
              <tr key={a.id}>
                <td className="cs-sub">{when(a.ts)}</td>
                <td><span className="ipd-chip"><I aria-hidden="true" /> {KIND_LABEL[a.kind] || a.kind}</span></td>
                <td>{a.trace_id ? <button type="button" className="ip-link" onClick={() => setOpen(a.trace_id)}>{a.target_label}</button> : <span className="soc-mono">{a.target_label}</span>}
                  {a.target?.tree && <span className="cs-sub"> · with children</span>}</td>
                {!agentName && <td className="cs-sub">{a.agent_name || "—"}</td>}
                <td className="cs-sub">{a.actor}</td>
                <td><span className={`ra-result-${a.result}`}>{resultLabel(a.result, a.kind)}</span><div className="cs-sub">{a.summary}</div></td>
                <td className="cs-sub">{a.reason || "—"}</td>
              </tr>
            );
          })}</tbody></table></div>
      )}
      {open && <TraceDrawer traceId={open} onClose={() => setOpen(null)} />}
    </section>
  );
}
