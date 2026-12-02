/* Overview: the database by type / source / verdict and the latest hits. */
import React, { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";

import api from "../api/api";
import { Q, err, when, Verdict } from "./common";

const SOURCE_LABEL = { gti: "Google Threat Intelligence", gsb: "Google Safe Browsing", manual: "Manual" };
const ACTION_BADGE = { blocked: "cs-badge-danger", kill: "cs-badge-danger", dry_run: "cs-badge-warning", alert: "cs-badge-warning", error: "cs-badge-danger", seen: "", tag: "" };

export function HitsTable({ items, compact }) {
  if (!items.length) return null;
  return (
    <div className="cs-table-wrap">
      <table className="cs-table th-hits">
        <thead><tr><th>When</th><th>What matched</th><th>Where</th><th>Event</th><th>Action</th></tr></thead>
        <tbody>
          {items.map((h) => (
            <tr key={h.id}>
              <td className="cs-sub">{when(h.timestamp)}</td>
              <td>
                {h.kind === "rule" ? <><b>Policy:</b> {h.rule_name}</> : <>
                  <code className="th-mono">{h.indicator_value}</code> <Verdict v={h.verdict} score={h.score} />
                  <span className="cs-sub"> {SOURCE_LABEL[h.source] || h.source}</span></>}
              </td>
              <td>{h.agent_name ? <Link to={`/app/agentDetailsCard?agent=${encodeURIComponent(h.agent_name)}`}>{h.agent_name}</Link> : h.site || "server"}</td>
              <td className="cs-sub">{h.event_type}{h.entity ? ` · ${h.entity}` : ""}</td>
              <td><span className={`cs-badge ${ACTION_BADGE[h.action] || ""}`}>{h.action.replace("_", " ")}</span>
                {!compact && h.action_detail && <div className="cs-sub th-detail">{h.action_detail}</div>}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export default function OverviewTab({ stats, sources, hours, setHours, goTab }) {
  const [hits, setHits] = useState(null);
  const [error, setError] = useState(null);
  const load = useCallback(async () => {
    try {
      const r = await api.get(`/threat/hits?hours=${hours}&page_size=50`, Q);
      setHits(r.data?.data || null); setError(null);
    } catch (e) { setError(err(e)); }
  }, [hours]);
  useEffect(() => { load(); }, [load]);

  if (!stats) return <p className="cs-sub">Loading…</p>;
  const nSources = sources?.sources?.length || 0;
  const byType = Object.entries(stats.by_type || {}).sort((a, b) => b[1] - a[1]);
  const bySource = Object.entries(stats.by_source || {}).sort((a, b) => b[1].count - a[1].count);

  if (!nSources && !stats.total) {
    return (
      <div className="cs-card cs-empty th-empty">
        <h2>No threat source yet</h2>
        <p>The threat database is empty because nothing feeds it. Add at least one source under <b>Sources</b>:</p>
        <ol className="th-steps">
          <li><b>Google Threat Intelligence</b> — paste the API key from your GTI / VirusTotal account (Google Threat Intelligence → API key). Lookups of IPs, domains, URLs and file hashes, with the Google TI score when the key is GTI-enabled.</li>
          <li><b>Google Safe Browsing</b> — an API key from a Google Cloud project with the Safe Browsing API enabled. URL / domain lookups.</li>
          <li><b>Free public feeds</b> — one click adds abuse.ch URLhaus, Feodo Tracker, ThreatFox, SSL Blacklist, Spamhaus DROP, CINS Army, blocklist.de, Tor exit nodes and Emerging Threats; they download every hour. abuse.ch feeds take an optional Auth-Key.</li>
        </ol>
        <button type="button" className="cs-btn cs-btn-primary" onClick={() => goTab("sources")}>Open Sources</button>
      </div>
    );
  }

  return (
    <div className="th-grid">
      <section className="cs-card">
        <h2>Database</h2>
        <div className="th-kpis">
          <div><span className="th-kpi-n">{stats.total.toLocaleString()}</span><span className="cs-sub">indicators</span></div>
          <div><span className="th-kpi-n th-bad">{(stats.by_verdict?.malicious || 0).toLocaleString()}</span><span className="cs-sub">malicious</span></div>
          <div><span className="th-kpi-n th-warn">{(stats.by_verdict?.suspicious || 0).toLocaleString()}</span><span className="cs-sub">suspicious</span></div>
          <div><span className="th-kpi-n">{stats.expiring_24h.toLocaleString()}</span><span className="cs-sub">expire within 24 h</span></div>
          <div><span className="th-kpi-n">{stats.lookup_cache.entries.toLocaleString()}</span><span className="cs-sub">cached lookups ({stats.lookup_cache.bad} bad)</span></div>
          <div><span className="th-kpi-n">{stats.allowlist}</span><span className="cs-sub">allow-listed</span></div>
        </div>
        <div className="th-two">
          <div>
            <h3>By type</h3>
            {byType.length ? <ul className="th-list">{byType.map(([t, n]) => <li key={t}><span>{t}</span><b>{n.toLocaleString()}</b></li>)}</ul>
              : <p className="cs-sub">No indicator yet — the enabled sources download within a minute; run one from Sources to see it now.</p>}
          </div>
          <div>
            <h3>By source</h3>
            {bySource.length ? <ul className="th-list">{bySource.map(([s, v]) => (
              <li key={s}><span>{SOURCE_LABEL[s] || sources?.sources?.find((x) => x.source_id === s)?.name || s}
                <span className="cs-sub"> · updated {when(v.last_seen)}</span></span><b>{v.count.toLocaleString()}</b></li>))}</ul>
              : <p className="cs-sub">Nothing downloaded yet.</p>}
          </div>
        </div>
      </section>

      <section className="cs-card">
        <div className="cs-row th-between">
          <h2>Matches</h2>
          <label className="cs-sub">Last <select value={hours} onChange={(e) => setHours(Number(e.target.value))} aria-label="Hours">
            {[1, 6, 24, 72, 168].map((h) => <option key={h} value={h}>{h} h</option>)}</select></label>
        </div>
        {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
        {hits && hits.total > 0 && (
          <p className="cs-sub">{hits.total} match{hits.total === 1 ? "" : "es"}: {Object.entries(hits.by_action).map(([a, n]) => `${n} ${a.replace("_", " ")}`).join(", ")}</p>
        )}
        {hits && hits.total === 0 && (
          <p className="cs-empty">No event matched a threat indicator in the last {hours} h. Matches appear here as soon as an agent, the WAF, a firewall or the
            mail flow sees an address, domain, URL or file hash that a source marks malicious or suspicious — and when a custom policy fires.</p>
        )}
        {hits && <HitsTable items={hits.items} />}
      </section>
    </div>
  );
}
