import React, { useCallback, useEffect, useMemo, useState } from "react";

import api from "../api/api";
import "./Console.css";
import useUrlFilters from "../hooks/useUrlFilters";
import { formatDateTime } from "../utils/timezone";

const PAGE = 50;

const when = (iso) => formatDateTime(iso);
const DEFAULTS = { action: "", actor: "", outcome: "", q: "", page: 1 };

export default function ActivityLogsPage() {
  const [data, setData] = useState({ items: [], total: 0, actions: [] });
  // filters and page live in the address: reload and Back keep the view,
  // "Clear filters" empties them in place
  const [view, setView, resetView, untouched] = useUrlFilters(DEFAULTS);
  const filters = useMemo(() => ({ action: view.action, actor: view.actor, outcome: view.outcome, q: view.q }),
    [view.action, view.actor, view.outcome, view.q]);
  const page = Math.max(1, view.page);
  const setFilters = (f, opts) => setView({ ...f, page: 1 }, opts);
  const setPage = (p) => setView({ page: p });
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const params = { page, page_size: PAGE };
      Object.entries(filters).forEach(([k, v]) => { if (v) params[k] = v; });
      const r = await api.get("/audit-logs", { params, skipGlobalLoader: true });
      setData(r.data?.data || { items: [], total: 0, actions: [] });
      setError(null);
    } catch (e) {
      setError(e?.response?.status === 403 ? "Only admins can read the activity log." : (e?.response?.data?.detail || e.message));
    } finally { setLoading(false); }
  }, [filters, page]);

  useEffect(() => { load(); }, [load]);

  const pages = Math.max(1, Math.ceil(data.total / PAGE));

  return (
    <div className="cs-page">
      <header className="cs-head">
        <div><h1>Activity log</h1><p className="cs-lede">Every login, user change, agent action and acknowledgement — who, what, from where.</p></div>
        <div className="cs-filters">
          <input placeholder="Search actor / target / action" value={filters.q} onChange={(e) => setFilters({ ...filters, q: e.target.value }, { replace: true })} aria-label="Search" />
          <select value={filters.action} onChange={(e) => setFilters({ ...filters, action: e.target.value })} aria-label="Action">
            <option value="">All actions</option>
            {(data.actions || []).map((a) => <option key={a} value={a}>{a}</option>)}
          </select>
          <select value={filters.outcome} onChange={(e) => setFilters({ ...filters, outcome: e.target.value })} aria-label="Outcome">
            <option value="">Any outcome</option><option value="success">success</option><option value="failure">failure</option>
          </select>
          {!untouched && <button type="button" className="cs-btn" onClick={() => resetView()}>Clear filters</button>}
          <button type="button" className="cs-btn" onClick={load} disabled={loading}>{loading ? "Loading…" : "Refresh"}</button>
        </div>
      </header>
      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      {data.items.length ? (
        <div className="cs-table-wrap">
          <table className="cs-table">
            <thead><tr><th>When</th><th>Actor</th><th>Action</th><th>Target</th><th>Outcome</th><th>From</th><th>Detail</th></tr></thead>
            <tbody>
              {data.items.map((r) => (
                <tr key={r.id}>
                  <td className="cs-sub">{when(r.created_at)}</td>
                  <td>{r.actor_email || <span className="cs-sub">anonymous</span>}<div className="cs-sub">{r.actor_role || ""}</div></td>
                  <td><code>{r.action}</code></td>
                  <td>{r.target_id || "—"}<div className="cs-sub">{r.target_type || ""}</div></td>
                  <td><span className={`cs-badge ${r.outcome === "success" ? "cs-badge-success" : "cs-badge-danger"}`}>{r.outcome}</span></td>
                  <td className="cs-sub">{r.source_ip || "—"}</td>
                  <td className="al-detail-cell"><DetailCell detail={r.detail} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : !error && <div className="cs-empty">{loading ? "Loading…" : "No activity recorded yet."}</div>}
      <div className="cs-pager">
        <span>{data.total} entries · page {page} of {pages}</span>
        <button type="button" className="cs-btn" disabled={page <= 1} onClick={() => setPage(page - 1)}>Previous</button>
        <button type="button" className="cs-btn" disabled={page >= pages} onClick={() => setPage(page + 1)}>Next</button>
      </div>
    </div>
  );
}

/** The detail of one activity-log row: key: value lines that wrap inside the column
 *  (long tokens, URLs and JSON break instead of widening the table), clamped to four
 *  lines with "Show all" / "Show less". */
export function detailLines(detail) {
  if (detail == null || detail === "") return [];
  if (typeof detail !== "object") return [String(detail)];
  return Object.entries(detail).map(([k, v]) =>
    `${k}: ${v == null ? "—" : typeof v === "object" ? JSON.stringify(v) : String(v)}`);
}

export function DetailCell({ detail }) {
  const [open, setOpen] = useState(false);
  const lines = detailLines(detail);
  if (!lines.length) return <span className="cs-sub">—</span>;
  const long = lines.length > 4 || lines.some((l) => l.length > 160);
  return (
    <div className="al-detail">
      <div className={`al-detail-text ${long && !open ? "clamped" : ""}`}>
        {lines.map((l, i) => <div key={i}>{l}</div>)}
      </div>
      {long && (
        <button type="button" className="al-detail-more" aria-expanded={open} onClick={() => setOpen((o) => !o)}>
          {open ? "Show less" : "Show all"}
        </button>
      )}
    </div>
  );
}
