/**
 * Agent health (v8.9) — what the endpoint agent itself costs the machine.
 *
 * Reads /agent-health?agent_name=… (the agent's own numbers from its last
 * resource snapshot: CPU % of one core and of the machine, the per-collector
 * breakdown, memory, event rate, and whether its CPU budget has stepped
 * collectors down) and offers "Profile now", which asks the agent over MQTT
 * (/agent-health/profile) for a 10-second breakdown plus the hottest
 * thread's top functions. Agents older than 8.9 only report the total.
 *
 * Minimal on purpose: the same meta-item tiles the full view already uses, one
 * stacked bar for the breakdown, a badge when throttled.
 */
import { useCallback, useEffect, useState } from "react";

import api from "../../api/api";
import { formatAgo } from "../../utils/timezone";
import "./AgentHealthPanel.css";

// stable colour per collector (CSS tokens, so the three themes stay consistent)
const COLLECTOR_ORDER = ["process", "network", "file", "writer", "resource", "usb", "auth", "ai_policy",
  "ip_block", "dns_cache", "posture", "apm", "inspectors", "commands", "profiler", "main", "other"];

const pct = (v, digits = 1) => (v === null || v === undefined || Number.isNaN(Number(v)) ? "—" : `${Number(v).toFixed(digits)}%`);

export function breakdownRows(breakdown, labels) {
  const entries = Object.entries(breakdown || {}).filter(([, v]) => Number(v) > 0);
  entries.sort((a, b) => Number(b[1]) - Number(a[1]));
  return entries.map(([key, value]) => ({
    key,
    label: (labels && labels[key]) || key,
    value: Number(value),
    // class index for the colour palette: by canonical order, unknown → last
    tone: Math.max(0, COLLECTOR_ORDER.indexOf(key)) % 8,
  }));
}

export default function AgentHealthPanel({ agentName }) {
  const [state, setState] = useState({ loading: true, error: null, data: null });
  const [profile, setProfile] = useState({ running: false, error: null, result: null });

  const load = useCallback(async () => {
    setState((s) => ({ ...s, loading: true, error: null }));
    try {
      const res = await api.get(`/agent-health?agent_name=${encodeURIComponent(agentName)}`, { skipGlobalLoader: true });
      setState({ loading: false, error: null, data: res.data?.data || null });
    } catch (err) {
      setState({ loading: false, data: null,
        error: err?.response?.data?.detail || err?.message || "Could not load agent health." });
    }
  }, [agentName]);

  useEffect(() => { load(); }, [load]);

  const runProfile = async () => {
    setProfile({ running: true, error: null, result: null });
    try {
      const res = await api.post("/agent-health/profile", { agent_name: agentName, seconds: 10 }, { skipGlobalLoader: true });
      setProfile({ running: false, error: null, result: res.data?.data?.profile || null });
    } catch (err) {
      setProfile({ running: false, result: null,
        error: err?.response?.data?.detail || err?.message || "The agent did not answer." });
    }
  };

  const d = state.data;
  const snap = d?.snapshot;
  const labels = d?.labels || {};
  const throttled = snap?.agent_throttled;
  const rows = breakdownRows(snap?.agent_cpu_breakdown, labels);
  const total = rows.reduce((a, r) => a + r.value, 0);
  const budget = snap?.agent_cpu_budget_percent;

  return (
    <div className="agent-health" data-testid="agent-health">
      <div className="services-title">
        <span className="services-title-icon" aria-hidden="true" />
        <span className="services-title-text">
          Agent health
          <em>what the agent itself costs this machine · from its last snapshot</em>
        </span>
        {throttled && (
          <span className="agent-health-badge agent-health-badge-throttled"
            title={`Step ${throttled.level}/${throttled.max_level}: ${(throttled.reduced || []).join("; ")}`}>
            Throttled · step {throttled.level}/{throttled.max_level}
          </span>
        )}
        <button type="button" className="services-add-btn" onClick={load} title="Reload from the last snapshot">
          ↻ Refresh
        </button>
        <button type="button" className="services-add-btn agent-health-profile-btn" onClick={runProfile}
          disabled={profile.running} title="Ask the agent to measure itself for 10 seconds">
          {profile.running ? "Profiling… (10 s)" : "Profile now"}
        </button>
      </div>

      {state.loading && !d && <div className="services-status">Loading agent health…</div>}
      {state.error && <div className="services-status services-error">{state.error}</div>}
      {d && !snap && (
        <div className="services-status">
          No resource snapshot from this agent yet — it sends one every 10 s while it runs (Resource collector).
        </div>
      )}

      {snap && (
        <>
          <div className="agent-fullview-meta agent-health-tiles">
            <div className="agent-meta-item">
              <span>Agent CPU · one core</span>
              <strong className={budget && snap.agent_cpu_core_percent > budget ? "agent-health-over" : ""}>
                {pct(snap.agent_cpu_core_percent ?? (snap.agent_cpu_percent != null && snap.cpu_count
                  ? snap.agent_cpu_percent * snap.cpu_count : null))}
              </strong>
            </div>
            <div className="agent-meta-item">
              <span>Agent CPU · machine</span>
              <strong>{pct(snap.agent_cpu_percent, 2)}</strong>
            </div>
            <div className="agent-meta-item">
              <span>Budget</span>
              <strong>{budget ? `${budget}% of one core` : (d.supports_breakdown ? "off" : "—")}</strong>
            </div>
            <div className="agent-meta-item">
              <span>Memory (RSS)</span>
              <strong>{snap.agent_rss_mb != null ? `${Number(snap.agent_rss_mb).toFixed(0)} MB` : "—"}</strong>
            </div>
            <div className="agent-meta-item">
              <span>Events / min</span>
              <strong>{snap.agent_events_per_min != null ? Number(snap.agent_events_per_min).toFixed(0) : "—"}</strong>
            </div>
            <div className="agent-meta-item">
              <span>Threads</span>
              <strong>{snap.agent_num_threads ?? "—"}</strong>
            </div>
            <div className="agent-meta-item">
              <span>Snapshot</span>
              <strong title={snap.timestamp || ""}>{snap.timestamp ? formatAgo(snap.timestamp) : "—"}</strong>
            </div>
          </div>

          {d.supports_breakdown ? (
            rows.length > 0 ? (
              <div className="agent-health-breakdown">
                <div className="agent-health-bar" role="img"
                  aria-label={`CPU by collector: ${rows.map((r) => `${r.label} ${pct(r.value)}`).join(", ")}`}>
                  {rows.map((r) => (
                    <span key={r.key} className={`agent-health-seg agent-health-tone-${r.tone}`}
                      style={{ flexGrow: r.value }} title={`${r.label}: ${pct(r.value, 2)} of one core`} />
                  ))}
                </div>
                <ul className="agent-health-legend">
                  {rows.map((r) => (
                    <li key={r.key}>
                      <i className={`agent-health-tone-${r.tone}`} aria-hidden="true" />
                      <span>{r.label}</span>
                      <b>{pct(r.value, 2)}</b>
                      <em>{total > 0 ? `${Math.round((r.value / total) * 100)}%` : ""}</em>
                    </li>
                  ))}
                </ul>
              </div>
            ) : (
              <div className="services-status">The agent was idle in its last 10-second window — no collector used measurable CPU.</div>
            )
          ) : (
            <div className="services-status">
              This agent reports its total CPU only — the per-collector breakdown, budget and profile need agent 8.9 or newer.
            </div>
          )}

          {throttled && (
            <div className="agent-health-throttled" role="status">
              <strong>Reduced to stay under its budget of {throttled.budget_percent}% of one core</strong>
              {throttled.mean_core_percent_60s != null && (
                <span> · last minute {pct(throttled.mean_core_percent_60s)}</span>
              )}
              <ol>
                {(throttled.reduced || []).map((r, i) => <li key={i}>{r}</li>)}
              </ol>
              <span className="agent-health-note">It steps back up by itself after 10 quiet minutes.</span>
            </div>
          )}
        </>
      )}

      {profile.error && <div className="services-status services-error">{profile.error}</div>}
      {profile.result && (
        <div className="agent-health-profile" data-testid="agent-health-profile">
          <div className="agent-health-profile-head">
            <strong>Profile · {Number(profile.result.seconds || 0).toFixed(0)} s</strong>
            <span>
              {pct(profile.result.agent_cpu_core_percent)} of one core · hottest: {" "}
              {labels[profile.result.hottest_collector] || profile.result.hottest_collector || "—"}
              {profile.result.hottest_thread ? ` (${profile.result.hottest_thread})` : ""}
            </span>
          </div>
          {Object.keys(profile.result.agent_cpu_breakdown || {}).length > 0 && (
            <ul className="agent-health-legend agent-health-legend-compact">
              {breakdownRows(profile.result.agent_cpu_breakdown, labels).map((r) => (
                <li key={r.key}><i className={`agent-health-tone-${r.tone}`} aria-hidden="true" /><span>{r.label}</span><b>{pct(r.value, 2)}</b></li>
              ))}
            </ul>
          )}
          {(profile.result.top || []).length > 0 ? (
            <table className="agent-health-top">
              <thead>
                <tr><th>Function</th><th>Where</th><th className="num">Self</th><th className="num">Total</th><th className="num">Self %</th></tr>
              </thead>
              <tbody>
                {profile.result.top.map((t, i) => (
                  <tr key={i}>
                    <td><code>{t.function}</code></td>
                    <td className="agent-health-where">{t.where}</td>
                    <td className="num">{t.self_samples}</td>
                    <td className="num">{t.total_samples}</td>
                    <td className="num">{pct(t.self_percent)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <div className="services-status">The hottest thread was asleep for the whole window — nothing to list.</div>
          )}
          {profile.result.note && <span className="agent-health-note">{profile.result.note}</span>}
        </div>
      )}
    </div>
  );
}
