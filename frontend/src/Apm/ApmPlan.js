import React, { useState } from "react";
import { LuListTree, LuRefreshCw } from "react-icons/lu";

import api from "../api/api";
import { flattenPlan, fmtNum, fmtWhen } from "./apmFormat";

const HEADERS = {
  oracle: ["Operation", "Object", "E-Rows", "Cost"],
  mongodb: ["Stage", "Index / collection", "—", "—"],
  default: ["Node", "Relation", "Est. rows", "Cost"],
};

/** Renders a normalised plan tree; the costliest step is highlighted. */
export function PlanView({ plan }) {
  const { rows, hotId, maxSelf } = flattenPlan(plan.tree);
  const h = HEADERS[plan.engine] || HEADERS.default;
  return (
    <div className="apm-plan">
      <div className="apm-plan-h">
        <span><b>Execution plan</b>{plan.cached ? ` · cached ${fmtWhen(plan.fetched_at)}` : " · fetched now"}
          {plan.requested_by ? ` · by ${plan.requested_by}` : ""}</span>
        <code className="apm-mono">{plan.command}</code>
      </div>
      <div className="cs-table-wrap" style={{ border: 0, borderRadius: 0 }}>
        <table className="cs-table">
          <thead><tr><th>#</th><th>{h[0]}</th><th>{h[1]}</th><th className="apm-num">{h[2]}</th>
            <th className="apm-num">{h[3]}</th><th>Details</th><th><span className="cs-sub">self cost</span></th></tr></thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.id} className={r.id === hotId ? "hot" : ""} aria-label={r.id === hotId ? "costliest step" : undefined}>
                <td className="apm-num">{r.id}</td>
                <td className="apm-plan-op">
                  {Array.from({ length: Math.max(r.depth - 1, 0) }).map((_, i) => <i key={i}>│</i>)}
                  {r.depth > 0 && <i>└</i>}{r.op}
                </td>
                <td>{r.object || ""}</td>
                <td className="apm-num">{r.rows === null ? "" : fmtNum(r.rows)}</td>
                <td className="apm-num">{r.cost === null ? "" : fmtNum(r.cost, 2)}</td>
                <td className="cs-sub apm-wrap">{r.details.join(" · ")}</td>
                <td>{r.selfCost !== null && maxSelf > 0 && (
                  <div className="apm-plan-bar" title={`self cost ${fmtNum(r.selfCost, 2)}`}>
                    <i style={{ width: `${(100 * r.selfCost) / maxSelf}%` }} /></div>)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {(plan.notes || []).length > 0 && <div className="apm-plan-notes">{plan.notes.join(" · ")}</div>}
      {hotId >= 0 && <div className="apm-plan-notes">Highlighted: the step with the highest own cost
        ({rows[hotId]?.op}{rows[hotId]?.object ? ` on ${rows[hotId].object}` : ""}).</div>}
      {plan.raw && (
        <details>
          <summary>Raw plan output</summary>
          <pre>{plan.raw}</pre>
        </details>
      )}
    </div>
  );
}

/**
 * "Plan" button + result. Plans are fetched on request only (EXPLAIN without
 * executing / the Oracle cursor cache), cached 24 h by the server.
 */
export default function PlanButton({ agent, engine, service, digest, statement, dbName, ns, label = "Plan" }) {
  const [state, setState] = useState({ open: false, busy: false, plan: null, err: null });
  const fetchPlan = async (refresh = false) => {
    setState((s) => ({ ...s, open: true, busy: true, err: null }));
    try {
      const r = await api.post("/apm/plan", {
        agent_name: agent, engine, service_name: service, digest: digest || null,
        statement: statement || null, db_name: dbName || null, ns: ns || null, refresh,
      }, { skipGlobalLoader: true });
      const d = r.data?.data || {};
      if (d.ok === false) setState({ open: true, busy: false, plan: null, err: { error: d.error, hint: d.hint } });
      else setState({ open: true, busy: false, plan: d, err: null });
    } catch (e) {
      const st = e?.response?.status;
      const detail = e?.response?.data?.detail || e.message;
      setState({ open: true, busy: false, plan: null,
        err: { error: st === 403 ? "Only analysts and admins can request execution plans." : String(detail) } });
    }
  };
  return (
    <div className="apm-planbox">
      <button type="button" className="apm-mini-btn" aria-expanded={state.open}
        onClick={() => (state.open ? setState((s) => ({ ...s, open: false })) : fetchPlan(false))}>
        <LuListTree aria-hidden="true" /> {state.open ? "Hide plan" : label}
      </button>
      {state.open && (
        <div style={{ marginTop: 8 }}>
          {state.busy && <div className="cs-sub" role="status">Asking the agent for the plan…</div>}
          {state.err && (
            <div className="cs-msg cs-msg-err">{state.err.error}
              {state.err.hint && <div className="apm-code">{state.err.hint}</div>}</div>
          )}
          {state.plan && <PlanView plan={state.plan} />}
          {state.plan && (
            <button type="button" className="apm-mini-btn" onClick={() => fetchPlan(true)}>
              <LuRefreshCw aria-hidden="true" /> Fetch again
            </button>
          )}
        </div>
      )}
    </div>
  );
}
