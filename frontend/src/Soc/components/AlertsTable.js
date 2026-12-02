import React, { useMemo, useState } from "react";
import { LuSearch, LuChevronLeft, LuChevronRight } from "react-icons/lu";

import { searchAlerts, severityMeta, relTime } from "../socFormat";
import { formatDateTime } from "../../utils/timezone";
import EntityLink from "../../Response/EntityLink";   // v9.1: entity → drill-down

const PAGE_SIZE = 10;

/**
 * Searchable alert stream. Severity filter is applied server-side by the
 * parent (it refetches); the text search filters the loaded rows instantly.
 */
export default function AlertsTable({ alerts = [], total = 0, severityMin, onSeverityMin, page, onPage, loading }) {
  const [query, setQuery] = useState("");
  const rows = useMemo(() => searchAlerts(alerts, query), [alerts, query]);
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <div className="soc-tablewrap">
      <div className="soc-tabletools">
        <label className="soc-search">
          <LuSearch aria-hidden="true" />
          <input type="search" placeholder="Search rule, agent, entity, technique…"
                 value={query} onChange={(e) => setQuery(e.target.value)} aria-label="Search alerts" />
        </label>
        <select className="soc-select" value={severityMin ?? ""} aria-label="Minimum severity"
                onChange={(e) => onSeverityMin(e.target.value ? Number(e.target.value) : null)}>
          <option value="">All severities</option>
          <option value="4">High + critical</option>
          <option value="3">Medium and up</option>
        </select>
      </div>

      {rows.length ? (
        <table className="soc-table">
          <thead>
            <tr><th>Sev</th><th>Detection</th><th>Agent</th><th>Entity</th><th>ATT&amp;CK</th><th className="soc-num">Hits</th><th>Seen</th></tr>
          </thead>
          <tbody>
            {rows.map((a) => {
              const m = severityMeta(a.severity);
              return (
                <tr key={a.id} className="soc-row">
                  <td><span className={`soc-sev soc-tone-${m.tone}`}>{m.label}</span></td>
                  <td className="soc-cell-main">
                    <span className="soc-cell-title">{a.detail || a.rule_id}</span>
                    <span className="soc-cell-sub">{a.rule_id}</span>
                  </td>
                  <td>{a.agent_name || "—"}</td>
                  <td className="soc-mono"><EntityLink value={a.entity} agentName={a.agent_name} category={a.category} /></td>
                  <td className="soc-mono">{a.technique || "—"}</td>
                  <td className="soc-num">{a.event_count ?? 1}</td>
                  <td className="soc-cell-sub" title={formatDateTime(a.last_seen)}>{relTime(a.last_seen)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      ) : (
        <div className="soc-empty">
          {loading ? "Loading alerts…"
            : query ? `Nothing on this page matches “${query}”.`
              : "No detections in this window — Sigma evaluates every ingest batch."}
        </div>
      )}

      <div className="soc-pager">
        <span>{total} detection{total === 1 ? "" : "s"} · page {page}/{pages}</span>
        <div>
          <button type="button" className="soc-icon-btn" disabled={page <= 1 || loading}
                  onClick={() => onPage(page - 1)} aria-label="Previous page"><LuChevronLeft /></button>
          <button type="button" className="soc-icon-btn" disabled={page >= pages || loading}
                  onClick={() => onPage(page + 1)} aria-label="Next page"><LuChevronRight /></button>
        </div>
      </div>
    </div>
  );
}

export { PAGE_SIZE };
