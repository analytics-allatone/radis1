/* Administration → Database (v9.5.3) - /app/database.
   The indexes RADIS needs on its own PostgreSQL database (ready / building with progress / missing / failed,
   each with the query it serves), Build missing indexes (CREATE INDEX CONCURRENTLY, in the background), the
   largest tables and the slowest statements (pg_stat_statements). Tab and filter live in the URL (?tab=&show=). */
import React, { useCallback, useEffect, useState } from "react";
import { LuDatabaseZap, LuHammer, LuRefreshCw, LuTriangleAlert } from "react-icons/lu";

import api from "../api/api";
import useUrlFilters from "../hooks/useUrlFilters";
import "../Console/Console.css";
import "../Waf/WafPage.css";
import "./Database.css";

const Q = { skipGlobalLoader: true };
const TABS = [["indexes", "Indexes"], ["tables", "Largest tables"], ["queries", "Slow queries"]];
const SHOW = [["attention", "Needs attention"], ["performance", "Added for speed"], ["all", "All"]];
const STATE = {
  ready: ["Ready", "db-ok"], covered: ["Ready (same columns)", "db-ok"], building: ["Building", "db-busy"],
  missing: ["Missing", "db-warn"], invalid: ["Interrupted", "db-warn"], failed: ["Failed", "db-bad"],
};
const NEEDS = new Set(["building", "missing", "invalid", "failed"]);

export const err = (e) => {
  const d = e?.response?.data?.detail;
  if (Array.isArray(d)) return d.map((x) => x.msg || JSON.stringify(x)).join("; ");
  return d || e?.message || String(e);
};
export const bytes = (n) => {
  if (n == null) return "—";
  const v = Number(n);
  if (v < 1024) return `${v} B`;
  const u = ["KB", "MB", "GB", "TB"];
  let x = v / 1024;
  let i = 0;
  while (x >= 1024 && i < u.length - 1) { x /= 1024; i += 1; }
  return `${x.toFixed(x < 10 ? 1 : 0)} ${u[i]}`;
};
export const count = (n) => {
  if (n == null) return "—";
  const v = Number(n);
  if (v >= 1e9) return `${(v / 1e9).toFixed(1)} B`;
  if (v >= 1e6) return `${(v / 1e6).toFixed(1)} M`;
  if (v >= 1e4) return `${Math.round(v / 1e3)} k`;
  return v.toLocaleString();
};
const secs = (s) => {
  if (s == null) return "";
  const v = Number(s);
  if (v < 1) return "under 1 s";
  if (v < 120) return `${Math.round(v)} s`;
  return `${Math.round(v / 60)} min`;
};
const when = (iso) => (iso ? new Date(iso).toLocaleString() : "—");

function StatePill({ ix }) {
  const [label, cls] = STATE[ix.state] || [ix.state, ""];
  const p = ix.progress;
  return (
    <div className="db-state">
      <span className={`db-pill ${cls}`}>{label}</span>
      {ix.state === "building" && p && (
        <>
          {p.percent != null && <progress max="100" value={p.percent} aria-label={`${ix.name} ${p.percent}%`} />}
          <small>{p.phase}{p.percent != null ? ` · ${p.percent}%` : ""}</small>
        </>)}
      {ix.state === "covered" && ix.covered_by && <small>as {ix.covered_by}</small>}
    </div>
  );
}

function IndexesTab({ data, show, setShow }) {
  const all = data.indexes || [];
  const lists = {
    attention: all.filter((i) => NEEDS.has(i.state)),
    performance: all.filter((i) => i.performance),
    all,
  };
  const rows = lists[show] || lists.attention;
  return (
    <section className="cs-card" aria-label="Indexes">
      <div className="db-chips" role="group" aria-label="Show">
        {SHOW.map(([k, l]) => (
          <button type="button" key={k} className="cs-btn" aria-pressed={show === k} onClick={() => setShow(k)}>{l} ({lists[k].length})</button>))}
      </div>
      {rows.length === 0 ? (
        <p className="cs-empty">{show === "attention" ? "Every index is in place." : "No index to show."}</p>
      ) : (
        <div className="cs-table-wrap">
          <table className="cs-table db-table">
            <thead><tr><th>State</th><th>Index</th><th>Table</th><th>Columns</th><th>Last build</th></tr></thead>
            <tbody>
              {rows.map((ix) => (
                <tr key={ix.name}>
                  <td><StatePill ix={ix} /></td>
                  <td className="db-name"><code>{ix.name}</code>{ix.unique ? <span className="db-pill">unique</span> : null}
                    {ix.why && <small>{ix.why}</small>}</td>
                  <td className="db-tname"><code>{ix.table}</code><small>{count(ix.table_rows)} rows · {bytes(ix.table_bytes)}{ix.hypertable ? " · hypertable" : ""}</small></td>
                  <td><code className="db-cols">{ix.columns}</code></td>
                  <td className="db-last">{ix.last_build ? (
                    <>
                      <span>{ix.last_build.state === "done" ? "Built" : ix.last_build.state === "failed" ? "Failed" : ix.last_build.state === "building" ? "Started" : ix.last_build.state}
                        {" "}{when(ix.last_build.finished_at || ix.last_build.started_at)}</span>
                      {ix.last_build.state === "done" && (ix.state === "missing" || ix.state === "invalid") && <small className="db-err">no longer in the database (dropped since)</small>}
                      {ix.last_build.seconds != null && <small>{secs(ix.last_build.seconds)} · {ix.last_build.method === "per_chunk" ? "per chunk" : ix.last_build.method}</small>}
                      {ix.last_build.error && <small className="db-err">{ix.last_build.error}</small>}
                    </>) : <small>—</small>}</td>
                </tr>))}
            </tbody>
          </table>
        </div>)}
    </section>
  );
}

function TablesTab({ data }) {
  const rows = data.tables || [];
  return (
    <section className="cs-card" aria-label="Largest tables">
      <p className="cs-lede">The 20 largest tables. Many sequential scans on a large table mean a query reads all of it - the indexes above remove the ones the console makes.</p>
      <div className="cs-table-wrap">
        <table className="cs-table db-table">
          <thead><tr><th>Table</th><th className="db-num">Rows</th><th className="db-num">Size</th><th className="db-num">Sequential scans</th><th className="db-num">Index scans</th><th className="db-num">Dead rows</th><th>Last vacuum / analyze</th></tr></thead>
          <tbody>
            {rows.map((t) => (
              <tr key={t.table}>
                <td className="db-tname"><code>{t.table}</code>{t.hypertable && <small>hypertable</small>}</td>
                <td className="db-num">{count(t.rows)}</td>
                <td className="db-num">{bytes(t.bytes)}</td>
                <td className="db-num">{count(t.seq_scan)}</td>
                <td className="db-num">{count(t.idx_scan)}</td>
                <td className="db-num">{count(t.dead_rows)}</td>
                <td><small>{when(t.last_vacuum)}</small><small>{when(t.last_analyze)}</small></td>
              </tr>))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function QueriesTab({ data }) {
  const sq = data.slow_queries || {};
  const preload = (data.facts?.shared_preload_libraries || "").trim();
  const loaded = !!data.facts?.pg_stat_statements_loaded;
  const libs = [...preload.split(",").map((x) => x.trim()).filter(Boolean).filter((x) => x !== "pg_stat_statements"), "pg_stat_statements"].join(",");
  if (!sq.available) {
    return (
      <section className="cs-card db-howto" aria-label="Slow queries">
        <h2>Slow queries need pg_stat_statements</h2>
        <p className="cs-lede">PostgreSQL records how long every statement takes only when the pg_stat_statements extension is loaded.
          {sq.reason === "extension" ? " It is not installed in this database." : " It is installed but not loaded when PostgreSQL starts."}
          {sq.error ? ` (${sq.error})` : ""} Ask your DBA to enable it (it changes no data):</p>
        <ol>
          {!loaded && (
            <li>Load the library when PostgreSQL starts (keeps what is loaded today{preload ? `: ${preload}` : ""}), then restart PostgreSQL:
              <pre className="cs-pre"><span className="db-shell">SQL (psql, as a superuser)</span>{`ALTER SYSTEM SET shared_preload_libraries = '${libs}';`}</pre>
              <pre className="cs-pre"><span className="db-shell">bash (Linux, as root)</span>{"docker restart sentineldb    # setup-all.sh\ndocker restart sentinelpg    # docker compose"}</pre>
            </li>)}
          <li>Create the extension in the RADIS database:
            <pre className="cs-pre"><span className="db-shell">SQL (psql, as a superuser)</span>{"CREATE EXTENSION IF NOT EXISTS pg_stat_statements;"}</pre></li>
        </ol>
      </section>
    );
  }
  const rows = sq.rows || [];
  return (
    <section className="cs-card" aria-label="Slow queries">
      <p className="cs-lede">The 15 slowest statements by average time since the statistics were last reset (pg_stat_statements; values appear as $1, $2 ...).</p>
      {rows.length === 0 ? <p className="cs-empty">No statement recorded yet.</p> : (
        <ol className="db-queries">
          {rows.map((r, i) => (
            <li key={i}>
              <div className="db-qhead"><b>{r.mean_ms.toLocaleString()} ms</b><span>average · {r.calls.toLocaleString()} calls · {(r.total_ms / 1000).toFixed(1)} s in total · {count(r.rows)} rows</span></div>
              <code className="db-sql">{r.query}</code>
            </li>))}
        </ol>)}
    </section>
  );
}

export default function DatabasePage() {
  const [view, setView] = useUrlFilters({ tab: "indexes", show: "attention" });
  const [data, setData] = useState(null);
  const [loadErr, setLoadErr] = useState(null);
  const [msg, setMsg] = useState(null);
  const [error, setError] = useState(null);
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      const r = await api.get("/admin/database", Q);
      setData(r.data?.data || null);
      setLoadErr(null);
    } catch (e) {
      setLoadErr(e?.response?.status === 403 ? "Your role cannot open the Database page." : err(e));
    }
  }, []);
  const building = !!(data && (data.builder?.running || data.summary?.building > 0));
  useEffect(() => {
    load();
    const t = setInterval(load, building ? 4000 : 30000);
    return () => clearInterval(t);
  }, [load, building]);

  // when a build this page started (or watched) ends, say how it went instead of "Building ..."
  const [watching, setWatching] = useState(false);
  useEffect(() => {
    if (building) { setWatching(true); return; }
    if (watching && data) {
      const bd = data.builder || {};
      setWatching(false);
      setMsg(`Finished: ${bd.done || 0} index(es) built${bd.failed ? `, ${bd.failed} failed - see Needs attention` : ""}.`);
      if (bd.failed) setError(bd.last_error || null);
    }
  }, [building, watching, data]);

  const build = async () => {
    setBusy(true); setError(null); setMsg(null);
    try {
      const r = await api.post("/admin/database/indexes/build", {}, Q);
      const d = r.data?.data || {};
      setMsg(d.started ? `Building ${d.count} index(es) in the background - this page updates while they build.` : (r.data?.message || "Nothing to build"));
      setConfirm(false);
      await load();
    } catch (e) { setError(err(e)); } finally { setBusy(false); }
  };

  const s = data?.summary || {};
  const f = data?.facts || {};
  const b = data?.builder || {};
  const tab = TABS.some(([k]) => k === view.tab) ? view.tab : "indexes";
  const show = SHOW.some(([k]) => k === view.show) ? view.show : "attention";
  const current = b.current;
  return (
    <div className="cs-page db-page">
      <header className="cs-head">
        <div><h1><LuDatabaseZap aria-hidden="true" /> Database</h1>
          <p className="cs-lede">The indexes RADIS needs on its own PostgreSQL database, the largest tables and the slowest queries.
            Missing indexes are built in the background with CREATE INDEX CONCURRENTLY, one at a time: the console and the agents keep working while they build.</p></div>
        <div className="wo-actions">
          <button type="button" className="cs-btn" onClick={load}><LuRefreshCw aria-hidden="true" /> Check again</button>
          {data?.can_build && (
            <button type="button" className="cs-btn cs-btn-primary" onClick={() => setConfirm(true)} disabled={!s.to_build || building || busy}>
              <LuHammer aria-hidden="true" /> Build missing indexes{s.to_build ? ` (${s.to_build})` : ""}</button>)}
        </div>
      </header>
      {loadErr && <div className="cs-msg cs-msg-err" role="alert">{loadErr}</div>}
      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
      {confirm && (
        <div className="db-confirm" role="dialog" aria-label="Build missing indexes">
          <p><b>Build {s.to_build} index(es) now?</b> They are built one at a time without locking the tables; a table with tens of millions of rows can take several minutes and uses extra disk and CPU while it builds.</p>
          <div className="wo-actions">
            <button type="button" className="cs-btn cs-btn-primary" onClick={build} disabled={busy}>Build now</button>
            <button type="button" className="cs-btn" onClick={() => setConfirm(false)} disabled={busy}>Cancel</button>
          </div>
        </div>)}
      {data && (
        <>
          <div className="db-kpis" aria-label="Database summary">
            <div className="db-kpi"><span>Indexes in place</span><b>{(s.ready || 0) + (s.covered || 0)}<small> / {s.total}</small></b></div>
            <div className="db-kpi"><span>Building</span><b>{s.building || 0}</b></div>
            <div className="db-kpi"><span>To build</span><b className={s.to_build ? "db-warn-text" : ""}>{s.to_build || 0}</b>{s.failed ? <small>{s.failed} failed</small> : null}</div>
            <div className="db-kpi"><span>Database size</span><b>{bytes(f.database_bytes)}</b></div>
            <div className="db-kpi"><span>PostgreSQL</span><b className="db-kpi-small">{(f.postgres_version || "").split(" ")[0] || "—"}</b>
              <small>{f.timescaledb ? `TimescaleDB ${f.timescaledb}` : "no TimescaleDB"}</small></div>
          </div>
          {(b.running || current) && (
            <div className="cs-msg db-msg-busy" role="status">Building {current ? <><code>{current.name}</code> on <code>{current.table}</code></> : "indexes"}
              {" "}- {b.done || 0} done{b.failed ? `, ${b.failed} failed` : ""} since {when(b.started_at)}.</div>)}
          {!b.running && b.building_elsewhere && (
            <div className="cs-msg db-msg-busy" role="status">Another RADIS process is building indexes on this database.</div>)}
          {!b.auto && s.to_build > 0 && (
            <div className="cs-msg cs-msg-warn" role="note"><LuTriangleAlert aria-hidden="true" /> Automatic index builds are off on this server (AUTO_CREATE_TABLES=false):
              press Build missing indexes, run <code>alembic upgrade head</code>, or have your DBA run <code>upgrade-v9.5.3.sql</code>.</div>)}
          {!f.timescaledb && (
            <div className="cs-msg cs-msg-warn" role="note"><LuTriangleAlert aria-hidden="true" /> TimescaleDB is not installed, so the event and metric tables keep every row:
              the event / metric retention (EVENT_RETENTION_DAYS, METRICS_RETENTION_DAYS) runs only on TimescaleDB. See Largest tables.</div>)}
        </>)}
      <div className="wf-tabs" role="tablist" aria-label="Database views">
        {TABS.map(([k, l]) => <button type="button" key={k} role="tab" aria-selected={tab === k} className={`wf-tab ${tab === k ? "active" : ""}`} onClick={() => setView({ tab: k })}>{l}</button>)}
      </div>
      {!data && !loadErr && <p className="cs-empty">Reading the database…</p>}
      {data && tab === "indexes" && <IndexesTab data={data} show={show} setShow={(k) => setView({ show: k })} />}
      {data && tab === "tables" && <TablesTab data={data} />}
      {data && tab === "queries" && <QueriesTab data={data} />}
    </div>
  );
}
