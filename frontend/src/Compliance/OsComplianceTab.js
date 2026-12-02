/**
 * Compliance → OS compliance (v9.1): the OS benchmark (CIS Level 1 aligned)
 * judged on the server from every agent's posture — fleet score per OS,
 * per-agent score, the control table with evidence and remediation, the
 * score trend over time, a branded PDF, and the link to schedule it.
 */
import React, { useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { LineChart, Line, XAxis, YAxis, Tooltip, Legend, ResponsiveContainer, CartesianGrid } from "recharts";

import api from "../api/api";
import StatCard from "../Reports/components/StatCard";
import useUrlFilters from "../hooks/useUrlFilters";
import { downloadFile } from "../Console/scheduleFormat";
import { relativeTime, fmtDate } from "./complianceFormat";
import { RESULT_LABEL, resultTone, scoreTone, fmtScore, trendSeries, filterControls } from "./patchFormat";

const errText = (e) => e?.response?.data?.detail || e?.message || "Request failed";
const LINE_COLOURS = ["var(--accent)", "var(--primary)", "var(--warning)", "var(--danger)", "var(--success)", "#5b8def", "#a05ac7", "#2a9d8f"];

function Badge({ tone = "muted", children, title }) {
  return <span className={`cp-badge cp-badge-${tone}`} title={title}>{children}</span>;
}

function Empty({ children }) {
  return <div className="cp-empty">{children}</div>;
}

export function TrendChart({ rows, agents }) {
  const { data, names } = trendSeries(rows, agents);
  if (!data.length) return <Empty>No score history yet — one point per agent per day is kept from each posture report (every 6 h).</Empty>;
  const shown = names.slice(0, 8);
  return (
    <div className="cp-chart" role="img" aria-label={`OS compliance score trend for ${shown.join(", ")}`}>
      <ResponsiveContainer width="100%" height={240}>
        <LineChart data={data} margin={{ left: 0, right: 16, top: 8, bottom: 4 }}>
          <CartesianGrid stroke="var(--border)" vertical={false} />
          <XAxis dataKey="day" tick={{ fontSize: 12 }} />
          <YAxis domain={[0, 100]} tick={{ fontSize: 12 }} width={36} />
          <Tooltip contentStyle={{ fontSize: 12 }} />
          <Legend wrapperStyle={{ fontSize: 12 }} />
          {shown.map((n, i) => <Line key={n} type="monotone" dataKey={n} stroke={LINE_COLOURS[i % LINE_COLOURS.length]} dot={false} connectNulls strokeWidth={2} />)}
        </LineChart>
      </ResponsiveContainer>
      {names.length > 8 && <div className="cp-cell-sub">Showing 8 of {names.length} agents — pick one agent above for its own line.</div>}
    </div>
  );
}

export default function OsComplianceTab() {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(null);
  const [f, setF] = useUrlFilters({ agent: "", result: "", category: "", q: "", days: 30 });

  const load = useCallback(async () => {
    setLoading(true); setError(null);
    try {
      const r = await api.get("/compliance/os", { params: { days: f.days }, skipGlobalLoader: true });
      setData(r.data?.data || null);
    } catch (e) { setError(errText(e)); }
    finally { setLoading(false); }
  }, [f.days]);
  useEffect(() => { load(); }, [load]);

  const s = data?.summary;
  const agents = data?.agents || [];
  const judged = agents.filter((a) => a.judged);
  const selected = f.agent ? agents.find((a) => a.agent_name === f.agent) || null : null;
  const categories = useMemo(() => [...new Set(judged.flatMap((a) => (a.results || []).map((c) => c.category)))].sort(), [judged]);
  const controls = useMemo(() => {
    if (selected) return filterControls(selected.results, f).map((c) => ({ ...c, agent_name: selected.agent_name }));
    // fleet view: one row per (agent, check) is too much — show the fleet's failed controls instead
    return filterControls(judged.flatMap((a) => (a.results || []).map((c) => ({ ...c, agent_name: a.agent_name }))), f);
  }, [selected, judged, f]);
  const trendRows = useMemo(() => (data?.trend || []).filter((t) => !f.agent || t.agent_name === f.agent), [data, f.agent]);

  const pdf = async () => {
    setBusy("pdf");
    try { await downloadFile("/compliance/os/report.pdf", `guardlynx-os-compliance${f.agent ? `-${f.agent}` : ""}.pdf`, f.agent ? { agent: f.agent, days: f.days } : { days: f.days }); }
    catch (e) { setError(errText(e)); }
    finally { setBusy(null); }
  };

  return (
    <div className="cp-tab" role="tabpanel" id="compliance-panel-os" aria-labelledby="compliance-tab-os">
      {error && <div className="cp-error" role="alert">{String(error)} <button type="button" className="cp-btn cp-btn-ghost" onClick={() => setError(null)}>Dismiss</button></div>}

      <div className="cp-section-head">
        <div>
          <h2>OS-level compliance</h2>
          <p className="cp-lede">Each agent's operating system judged against a CIS Level 1 aligned benchmark from the facts its posture collector reports (every 6 h). Score = pass ÷ (pass + fail); facts the agent could not read are “unknown” and never count.</p>
        </div>
        <div className="cp-filters">
          <select value={f.agent} onChange={(e) => setF({ agent: e.target.value })} aria-label="Agent">
            <option value="">Whole fleet</option>
            {agents.map((a) => <option key={a.agent_name} value={a.agent_name}>{a.agent_name}{a.judged ? ` · ${fmtScore(a.score)}` : " · not judged"}</option>)}
          </select>
          <select value={f.days} onChange={(e) => setF({ days: Number(e.target.value) })} aria-label="Trend window">
            {[7, 30, 90].map((d) => <option key={d} value={d}>{d} days</option>)}
          </select>
          <button type="button" className="cp-btn" onClick={pdf} disabled={busy === "pdf" || !data}>{busy === "pdf" ? "Preparing…" : "Download PDF"}</button>
          <Link className="cp-btn cp-btn-ghost" to="/app/policies">Schedule</Link>
          <button type="button" className="cp-btn cp-btn-ghost" onClick={load} disabled={loading}>{loading ? "Refreshing…" : "Refresh"}</button>
        </div>
      </div>

      <div className="cp-kpis">
        <StatCard loading={loading} label="Fleet score" value={s ? fmtScore(s.fleet_score) : "—"}
          sub={s ? `${s.judged} of ${s.agents} agents judged` : ""} subColor={s ? scoreTone(s.fleet_score) === "muted" ? "muted" : scoreTone(s.fleet_score) : "muted"} />
        {(data?.by_os || []).map((t) => (
          <StatCard key={t.os_family} loading={loading} label={`${t.os_family} score`} value={fmtScore(t.score)}
            sub={`${t.agents} agent(s) · lowest ${fmtScore(t.min_score)} · ${t.failed} failed check(s)`} subColor={scoreTone(t.score)} />
        ))}
        <StatCard loading={loading} label="Failing controls" value={s ? s.failed_controls : "—"}
          sub={s ? `${s.failed_checks} failed check(s) · ${s.unknown_checks} unknown` : ""} subColor={s && s.failed_controls ? "danger" : "success"} />
        <StatCard loading={loading} label="Lowest agent" value={s && s.lowest ? s.lowest : "—"} sub={s && s.lowest ? fmtScore(s.lowest_score) : "no agent judged yet"}
          subColor={s && s.lowest_score != null ? scoreTone(s.lowest_score) : "muted"} />
      </div>

      {data && !agents.length && <Empty>No agents enrolled. Install the RADIS-Agent (Installation page); agent v9.1 reports the benchmark facts with its posture.</Empty>}
      {data && agents.length > 0 && !judged.length && (
        <Empty>No agent has been judged yet — the benchmark needs a posture report from agent v9.1 (sent 45 s after start and every 6 h). Use “Collect now” in the Overview → Endpoint posture section once the agents are upgraded.</Empty>
      )}

      {judged.length > 0 && (
        <>
          <h3 className="cp-mt">Score trend</h3>
          <TrendChart rows={trendRows} agents={f.agent ? [f.agent] : judged.map((a) => a.agent_name)} />

          {!selected && (
            <>
              <h3 className="cp-mt">Per agent</h3>
              <div className="cp-table-wrap">
                <table className="cp-table cp-table-compact" aria-label="OS compliance per agent">
                  <thead><tr><th>Agent</th><th>OS</th><th>Score</th><th>Pass</th><th>Fail</th><th>Unknown</th><th>N/A</th><th>Judged</th></tr></thead>
                  <tbody>
                    {agents.map((a) => (
                      <tr key={a.agent_name} className="cp-row-click" onClick={() => setF({ agent: a.agent_name })}>
                        <td><div className="cp-cell-title">{a.agent_name}</div><div className="cp-cell-sub">{a.host_name || ""}</div></td>
                        <td className="cp-cell-wrap">{a.os_family || a.os || "—"}</td>
                        {a.judged ? (
                          <>
                            <td><Badge tone={scoreTone(a.score)}>{fmtScore(a.score)}</Badge></td>
                            <td>{a.passed}</td><td className={a.failed ? "cp-text-danger" : ""}>{a.failed}</td><td>{a.unknown}</td><td>{a.not_applicable}</td>
                            <td className="cp-cell-sub" title={fmtDate(a.judged_at)}>{relativeTime(a.judged_at)}</td>
                          </>
                        ) : <td colSpan={6} className="cp-cell-sub">{a.note}</td>}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}

          <div className="cp-section-head cp-mt">
            <div>
              <h3>{selected ? `Controls — ${selected.agent_name}` : "Controls across the fleet"}</h3>
              <p className="cp-lede">{selected
                ? `${selected.benchmark} · judged ${relativeTime(selected.judged_at)} from the posture collected ${fmtDate(selected.collected_at)}.`
                : "Every check of every judged agent; failed first. Pick an agent above for its own table and PDF."}</p>
            </div>
            <div className="cp-filters">
              <select value={f.result} onChange={(e) => setF({ result: e.target.value })} aria-label="Result">
                <option value="">All results</option>
                {Object.keys(RESULT_LABEL).map((r) => <option key={r} value={r}>{RESULT_LABEL[r]}</option>)}
              </select>
              <select value={f.category} onChange={(e) => setF({ category: e.target.value })} aria-label="Category">
                <option value="">All categories</option>
                {categories.map((c) => <option key={c} value={c}>{c}</option>)}
              </select>
              <input className="cp-input" value={f.q} onChange={(e) => setF({ q: e.target.value }, { replace: true })} placeholder="check / reference / evidence" aria-label="Search controls" />
            </div>
          </div>
          {controls.length ? (
            <div className="cp-table-wrap">
              <table className="cp-table cp-table-compact" aria-label="OS benchmark controls">
                <thead><tr>{!selected && <th>Agent</th>}<th>Check</th><th>Title</th><th>Reference</th><th>Result</th><th>Evidence</th></tr></thead>
                <tbody>
                  {controls.slice(0, 600).map((c) => (
                    <tr key={`${c.agent_name}-${c.id}`} className={c.result === "fail" ? "cp-row-danger" : ""}>
                      {!selected && <td className="cp-cell-title">{c.agent_name}</td>}
                      <td><code>{c.id}</code><div className="cp-cell-sub">{c.category}</div></td>
                      <td className="cp-cell-wrap">{c.title}</td>
                      <td className="cp-cell-wrap cp-cell-sub">{c.reference}</td>
                      <td><Badge tone={resultTone(c.result)}>{RESULT_LABEL[c.result] || c.result}</Badge></td>
                      <td className="cp-cell-wrap">{c.evidence}
                        {c.result !== "pass" && c.remediation && <div className="cp-cell-sub cp-remediation">Fix: {c.remediation}</div>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {controls.length > 600 && <div className="cp-cell-sub">Showing 600 of {controls.length} rows — narrow the filter or pick one agent.</div>}
            </div>
          ) : <Empty>No check matches this filter.</Empty>}
        </>
      )}
    </div>
  );
}
