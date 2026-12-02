import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";

import api from "../api/api";
import ScheduledReports from "./ScheduledReports";
import "./Console.css";

/**
 * Policies = the rules the platform enforces: alert routing, scheduled
 * reports (create / edit / run, v8.8) and the regulatory sources controls are
 * derived from.
 */
export default function PoliciesPage() {
  const [routing, setRouting] = useState([]);
  const [sources, setSources] = useState([]);
  const [error, setError] = useState(null);

  useEffect(() => {
    Promise.all([
      api.get("/compliance/routing-rules", { skipGlobalLoader: true }),
      api.get("/compliance/sources", { skipGlobalLoader: true }),
    ]).then(([r, src]) => { setRouting(r.data?.data || []); setSources(src.data?.data || []); })
      .catch((e) => setError(e?.response?.data?.detail || e.message));
  }, []);

  return (
    <div className="cs-page">
      <header className="cs-head">
        <div><h1>Policies</h1><p className="cs-lede">What the platform enforces and where its rules come from.</p></div>
        <Link className="cs-btn" to="/app/compliance#sources">Open compliance</Link>
      </header>
      {error && <div className="cs-msg cs-msg-err">{error}</div>}

      <section className="cs-card">
        <h2>Alert routing rules</h2>
        {routing.length ? (
          <div className="cs-table-wrap"><table className="cs-table">
            <thead><tr><th>Rule</th><th>Matches</th><th>Channels</th><th>Enabled</th></tr></thead>
            <tbody>
              {routing.map((r) => (
                <tr key={r.id}>
                  <td><strong>{r.name}</strong>{r.escalate_after_minutes ? <div className="cs-sub">escalate after {r.escalate_after_minutes} min</div> : null}</td>
                  <td className="cs-sub">{[r.match_severity && `severity ${r.match_severity.join("/")}`, r.match_change && `change ${r.match_change.join("/")}`, r.match_source && `source ${r.match_source.join(", ")}`, r.match_category && `category ${r.match_category.join(", ")}`].filter(Boolean).join(" · ") || "everything"}</td>
                  <td>{(r.channels || []).map((c, i) => <span key={i} className="cs-badge" style={{ marginRight: 4, textTransform: "none" }}>{c.type} → {c.target}</span>)}</td>
                  <td><span className={`cs-badge ${r.enabled ? "cs-badge-success" : ""}`}>{r.enabled ? "on" : "off"}</span></td>
                </tr>
              ))}
            </tbody>
          </table></div>
        ) : <div className="cs-empty">No routing rules yet.</div>}
      </section>

      <section className="cs-card">
        <h2>Regulatory rule sources</h2>
        {sources.length ? (
          <div className="cs-table-wrap"><table className="cs-table">
            <thead><tr><th>Source</th><th>Kind</th><th>Controls</th><th>Sync</th></tr></thead>
            <tbody>
              {sources.map((s) => (
                <tr key={s.code}>
                  <td><strong>{s.name}</strong><div className="cs-sub">{s.code}{s.version ? ` · ${s.version}` : ""}</div></td>
                  <td className="cs-sub">{String(s.kind).replace("_", " ")}</td>
                  <td>{s.verdicts?.total ?? s.controls_total}</td>
                  <td><span className={`cs-badge ${s.sync_status === "ok" ? "cs-badge-success" : s.sync_status === "stale" ? "cs-badge-warning" : ""}`}>{s.sync_status || "—"}</span></td>
                </tr>
              ))}
            </tbody>
          </table></div>
        ) : <div className="cs-empty">No sources registered yet — the compliance engine registers the built-in RBI and DPDP libraries on its first run.</div>}
      </section>

      <ScheduledReports />
    </div>
  );
}
