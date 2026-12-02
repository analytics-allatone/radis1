import React, { useCallback, useEffect, useMemo, useState } from "react";
import { LuRefreshCw, LuSearch, LuScrollText, LuUserCog, LuTerminal, LuList, LuRadio } from "react-icons/lu";

import api from "../api/api";
import useUrlFilters from "../hooks/useUrlFilters";
import "./WafOps.css";
import "./WafOpsViews.css";
import "./WafLogs.css";

const LEVEL_TONE = { emerg: "wo-bad", alert: "wo-bad", crit: "wo-bad", error: "wo-bad", warn: "wo-warn", notice: "wo-info", info: "" };
const LINE_TONE = { emerg: "wlc-error", alert: "wlc-error", crit: "wlc-error", error: "wlc-error", warn: "wlc-warn" };
const KINDS = [
  ["", "All kinds"], ["sync", "Config sync / nginx -t"], ["nginx", "nginx errors"], ["upstream", "Origin (upstream) errors"],
  ["cert", "Certificates / TLS"], ["geo", "GeoIP database"], ["update", "Gateway updates"], ["agent", "Gateway agent"], ["ha", "High availability"], ["captcha", "CAPTCHA"],
  ["container", "Container output"], ["connectivity", "Connectivity / outages"],
];
const RANGES = [["1", "Last hour"], ["24", "Last 24 h"], ["168", "Last 7 days"], ["720", "Last 30 days"], ["custom", "Custom"]];
const PAGE = 50;
export const LIVE_MS = 5000;
const LIVE_CAP = 1000;
const ts = (iso) => (iso ? new Date(iso).toLocaleString("en-IN", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit" }) : "—");

/** WAF → Logs filters in the address (prefixed: WafPage owns tab / hours / kind). WafGateways links here. */
export const LOG_FILTERS = { ltab: "gateway", lgw: "", lview: "all", lkind: "", llevel: "warn", lclevel: "info", lq: "",
  lrange: "24", lfrom: "", lto: "", lpage: 1, llive: false };

/** first – last time of a folded entry (detail.first_ts / last_ts), else its time */
export function timeSpan(it) {
  const d = it.detail || {};
  const first = d.first_ts || it.ts;
  return it.count > 1 && d.last_ts && d.last_ts !== first ? `${ts(first)} – ${ts(d.last_ts)}` : ts(first);
}

/** `cmd` segments of a fix text → <code> */
export function FixText({ text }) {
  return <>{String(text || "").split("`").map((part, i) => (i % 2 ? <code key={i}>{part}</code> : <React.Fragment key={i}>{part}</React.Fragment>))}</>;
}

/** detail of a gateway log entry, the useful parts first */
function LogDetail({ d }) {
  if (!d) return null;
  const { nginx_test: nt, error, sites_summary: summ, sites_not_served: ns, warnings: allW, info, ...rest } = d;
  const warnings = (allW || []).filter((w) => !/^info:/i.test(w));
  const infos = [...(info || []), ...(allW || []).filter((w) => /^info:/i.test(w))];
  const { diagnosis, fix, errors, first_ts: firstTs, last_ts: lastTs, last, ...rest2 } = rest;
  const more = Object.fromEntries(Object.entries(rest2).filter(([k, v]) => v != null && v !== "" && k !== "manifest"));
  return (
    <div className="wl-detail">
      {diagnosis && <p className="wo-hint"><b>Diagnosis:</b> {diagnosis}</p>}
      {fix && <p className="wo-hint"><b>Fix:</b> <FixText text={fix} /></p>}
      {errors && typeof errors === "object" && <p className="wo-hint"><b>Failed attempts:</b> {Object.entries(errors).map(([k, n]) => `${n.toLocaleString()} ${k.replace("_", " ")}`).join(" · ")}</p>}
      {firstTs && lastTs && firstTs !== lastTs && <p className="wo-hint"><b>Seen:</b> {ts(firstTs)} – {ts(lastTs)}</p>}
      {last && <p className="wo-hint"><b>Latest line:</b> <span className="wo-mono">{last}</span></p>}
      {summ && <p className="wo-hint"><b>Bundle:</b> {summ}</p>}
      {infos.map((x) => <p key={x} className="wo-hint">{x.replace(/^info:\s*/i, "")}</p>)}
      {Array.isArray(ns) && ns.length > 0 && <ul className="wl-list">{ns.map((x) => <li key={x}>{x}</li>)}</ul>}
      {(nt || error) && <><b className="wl-label">nginx -t / error output</b><pre className="wo-pre">{nt || error}</pre></>}
      {warnings.length > 0 && <><b className="wl-label">Bundle warnings</b><ul className="wl-list">{warnings.map((w) => <li key={w}>{w}</li>)}</ul></>}
      {Object.keys(more).length > 0 && <pre className="wo-pre">{JSON.stringify(more, null, 2)}</pre>}
    </div>
  );
}

function useRange() {
  const [range, setRange] = useState("24");
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const params = range === "custom"
    ? (from && to ? { since: new Date(from).toISOString(), until: new Date(to).toISOString() } : null)
    : { hours: Number(range) };
  const ui = (
    <>
      <select aria-label="Time range" value={range} onChange={(e) => setRange(e.target.value)}>
        {RANGES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
      </select>
      {range === "custom" && (
        <>
          <input type="datetime-local" aria-label="From" value={from} onChange={(e) => setFrom(e.target.value)} />
          <input type="datetime-local" aria-label="To" value={to} onChange={(e) => setTo(e.target.value)} />
        </>
      )}
    </>
  );
  return [params, ui];
}

function Pager({ page, total, setPage }) {
  const pages = Math.max(1, Math.ceil(total / PAGE));
  return (
    <div className="wl-pager">
      <span className="cs-sub">{total.toLocaleString()} entr{total === 1 ? "y" : "ies"} · page {page} of {pages}</span>
      <button type="button" className="cs-btn" disabled={page <= 1} onClick={() => setPage(page - 1)}>Previous</button>
      <button type="button" className="cs-btn" disabled={page >= pages} onClick={() => setPage(page + 1)}>Next</button>
    </div>
  );
}

function ContainerLines({ items, showGateway, empty }) {
  return (
    <div className="wlc-box" role="log" aria-label="Container output">
      {items.length === 0 && <div className="wlc-empty">{empty}</div>}
      {items.map((it) => (
        <div key={it.id} className={`wlc-line ${LINE_TONE[it.level] || ""}`} data-testid="wlc-line">
          <span className="wlc-ts">{timeSpan(it)}</span>
          <span className="wlc-gw">{showGateway ? it.gateway : ""}</span>
          <span className="wlc-count" title={it.count > 1 ? `${it.count.toLocaleString()} identical lines folded into one` : undefined}>
            {it.count > 1 ? `×${it.count.toLocaleString()}` : ""}</span>
          <span className="wlc-msg">{it.message}{it.detail?.last && <span className="wlc-last">{"  "}(latest: {it.detail.last})</span>}</span>
        </div>
      ))}
    </div>
  );
}

const CONTAINER_EMPTY = "No container output in this window. Gateways on version 9.0 or later ship everything `podman logs sentinel-waf` "
  + "shows (repeats folded) — update older gateways with: sudo bash update-gateway.sh";

export function GatewayLogs() {
  const [f, setF] = useUrlFilters(LOG_FILTERS);
  const container = f.lview === "container";
  const level = container ? f.lclevel : f.llevel;
  const kind = container ? "container" : f.lkind;
  const [q, setQ] = useState(f.lq);
  useEffect(() => { setQ(f.lq); }, [f.lq]);
  const [d, setD] = useState(null);
  const [open, setOpen] = useState(null);
  const [error, setError] = useState(null);
  const [tail, setTail] = useState(null);           // {items (oldest first), at} — live tail of one gateway
  const params = useMemo(() => (f.lrange === "custom"
    ? (f.lfrom && f.lto ? { since: new Date(f.lfrom).toISOString(), until: new Date(f.lto).toISOString() } : null)
    : { hours: Number(f.lrange) || 24 }), [f.lrange, f.lfrom, f.lto]);
  const following = f.llive && f.lgw;                // tail endpoint: every entry as it arrives, also late uploads

  const load = useCallback(async () => {
    if (!params) return;
    const p = { ...params, page: f.lpage, page_size: PAGE };
    if (f.lgw) p.gateway_id = f.lgw;
    if (kind) p.kind = kind;
    if (level) p.level = level;
    if (f.lq) p.q = f.lq;
    try {
      const r = await api.get("/waf/gateway-logs", { params: p, skipGlobalLoader: true });
      setD(r.data?.data); setError(null);
    } catch (e) { setError(e?.response?.data?.detail || e.message); }
  }, [params, f.lgw, kind, level, f.lq, f.lpage]);
  useEffect(() => { load(); }, [load]);
  useEffect(() => {                                   // Live, all gateways: the newest page every 5 s
    if (!f.llive || f.lgw) return undefined;
    const t = setInterval(load, LIVE_MS);
    return () => clearInterval(t);
  }, [f.llive, f.lgw, load]);
  useEffect(() => {                                   // Live, one gateway: tail by id
    if (!following) { setTail(null); return undefined; }
    let stop = false; let last = null; let items = [];
    const tick = async () => {
      const p = { limit: 200 };
      if (last != null) p.after_id = last;
      if (kind) p.kind = kind;
      if (level) p.level = level;
      if (f.lq) p.q = f.lq;
      try {
        const r = await api.get(`/waf/gateways/${f.lgw}/logs/tail`, { params: p, skipGlobalLoader: true });
        if (stop) return;
        const t = r.data?.data || {};
        items = [...items, ...(t.items || [])].slice(-LIVE_CAP);
        last = t.last_id ?? last;
        setTail({ items, at: new Date() }); setError(null);
      } catch (e) { if (!stop) setError(e?.response?.data?.detail || e.message); }
    };
    tick();
    const t = setInterval(tick, LIVE_MS);
    return () => { stop = true; clearInterval(t); };
  }, [following, f.lgw, kind, level, f.lq]);

  const gateways = d?.gateways || [];
  const gwName = gateways.find((g) => String(g.id) === String(f.lgw))?.name;
  const newestFirst = following ? [...(tail?.items || [])].reverse() : (d?.items || []);
  const change = (patch) => setF({ ...patch, lpage: 1 });

  return (
    <>
      <div className="wlc-tools">
        <div className="wo-seg" role="tablist" aria-label="Gateway log view">
          <button type="button" role="tab" aria-selected={!container} className={!container ? "on" : ""} onClick={() => change({ lview: "all" })}>
            <LuList aria-hidden="true" /> All entries</button>
          <button type="button" role="tab" aria-selected={container} className={container ? "on" : ""} onClick={() => change({ lview: "container" })}>
            <LuTerminal aria-hidden="true" /> Container output</button>
        </div>
        <button type="button" className="cs-btn wlc-live" aria-pressed={!!f.llive} onClick={() => setF({ llive: !f.llive })}>
          <LuRadio aria-hidden="true" /> Live</button>
        <span className="cs-sub" role="status">
          {f.llive ? (following
            ? `Following ${gwName || `gateway ${f.lgw}`} — new entries every ${LIVE_MS / 1000} s, including entries it uploads late after an outage${tail?.at ? ` · updated ${tail.at.toLocaleTimeString("en-IN")}` : ""}`
            : `Live — the newest entries of every gateway, refreshed every ${LIVE_MS / 1000} s. Pick a gateway to follow its log entry by entry.`)
            : container ? "What `podman logs sentinel-waf` shows on each gateway; repeated lines folded (×count, first – last time)." : ""}
        </span>
      </div>
      <form className="cs-card wt-filters" onSubmit={(e) => { e.preventDefault(); change({ lq: q.trim() }); }}>
        {!following && (
          <>
            <select aria-label="Time range" value={f.lrange} onChange={(e) => change({ lrange: e.target.value })}>
              {RANGES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
            </select>
            {f.lrange === "custom" && (
              <>
                <input type="datetime-local" aria-label="From" value={f.lfrom} onChange={(e) => setF({ lfrom: e.target.value, lpage: 1 }, { replace: true })} />
                <input type="datetime-local" aria-label="To" value={f.lto} onChange={(e) => setF({ lto: e.target.value, lpage: 1 }, { replace: true })} />
              </>
            )}
          </>
        )}
        <select aria-label="Gateway" value={f.lgw} onChange={(e) => change({ lgw: e.target.value })}>
          <option value="">All gateways</option>
          {gateways.map((g) => <option key={g.id} value={String(g.id)}>{g.name}</option>)}
        </select>
        {!container && (
          <select aria-label="Kind" value={f.lkind} onChange={(e) => change({ lkind: e.target.value })}>
            {KINDS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </select>
        )}
        <select aria-label="Level" value={level} onChange={(e) => change(container ? { lclevel: e.target.value } : { llevel: e.target.value })}>
          <option value="error">Errors only</option>
          <option value="warn">Warnings and errors</option>
          <option value="info">Everything</option>
        </select>
        <div className="wl-search">
          <LuSearch aria-hidden="true" />
          <input type="search" aria-label="Search logs" placeholder="Search message, host, upstream…" value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
        <button type="submit" className="cs-btn">Search</button>
        <button type="button" className="cs-btn" onClick={load}><LuRefreshCw aria-hidden="true" /> Refresh</button>
      </form>
      {error && <div className="cs-msg cs-msg-err">{String(error)}</div>}
      {d && !following && (
        <div className="wl-counts" aria-label="Counts in this window">
          {["crit", "error", "warn", "notice", "info"].filter((l) => d.by_level[l]).map((l) => (
            <span key={l} className={`wo-pill ${LEVEL_TONE[l]}`}>{l}: {d.by_level[l].toLocaleString()}</span>))}
          {Object.entries(d.by_kind).map(([k, n]) => <span key={k} className="wo-pill">{k}: {n.toLocaleString()}</span>)}
        </div>
      )}
      {container ? (
        (d || tail) && <ContainerLines items={[...newestFirst].reverse()} showGateway={!f.lgw}
          empty={following ? "Waiting for new output from this gateway…" : CONTAINER_EMPTY} />
      ) : (
        <div className="cs-table-wrap">
          <table className="cs-table wl-table">
            <thead><tr><th>Time</th><th>Gateway</th><th>Kind</th><th>Level</th><th>Message</th><th className="num">×</th></tr></thead>
            <tbody>
              {newestFirst.map((it) => (
                <React.Fragment key={it.id}>
                  <tr className="wl-row" onClick={() => setOpen(open === it.id ? null : it.id)}>
                    <td className="wl-ts">{it.count > 1 && it.detail?.first_ts ? timeSpan(it) : ts(it.ts)}</td><td>{it.gateway || "—"}</td><td>{it.kind}</td>
                    <td><span className={`wo-pill ${LEVEL_TONE[it.level] || ""}`}>{it.level}</span></td>
                    <td className={`wl-msg${it.kind === "container" ? " wo-mono" : ""}`}>
                      <button type="button" className="wl-expand" aria-expanded={open === it.id}>{it.message}</button></td>
                    <td className="num">{it.count > 1 ? it.count.toLocaleString() : ""}</td>
                  </tr>
                  {open === it.id && <tr><td colSpan={6}><LogDetail d={it.detail} /></td></tr>}
                </React.Fragment>
              ))}
              {(following ? tail : d) && newestFirst.length === 0 && (
                <tr><td colSpan={6}><div className="cs-empty">{following ? "No entry from this gateway yet — new ones appear here as they arrive."
                  : "No gateway log entries match. Gateways on version 8.8 or later ship their nginx error log and every configuration sync result here, "
                    + "9.0 also their container output and outage records; older gateways only show their last error under WAF → Gateways."}</div></td></tr>
              )}
            </tbody>
          </table>
        </div>
      )}
      {d && !following && <Pager page={f.lpage} total={d.total} setPage={(p) => setF({ lpage: p })} />}
    </>
  );
}

export function AdminAudit() {
  const [params, rangeUi] = useRange();
  const [q, setQ] = useState("");
  const [query, setQuery] = useState("");
  const [outcome, setOutcome] = useState("");
  const [page, setPage] = useState(1);
  const [d, setD] = useState(null);
  const [open, setOpen] = useState(null);
  const [error, setError] = useState(null);
  const key = JSON.stringify(params);

  const load = useCallback(async () => {
    if (!params) return;
    const p = { ...params, page, page_size: PAGE };
    if (query) p.q = query;
    if (outcome) p.outcome = outcome;
    try {
      const r = await api.get("/waf/audit", { params: p, skipGlobalLoader: true });
      setD(r.data?.data); setError(null);
    } catch (e) { setError(e?.response?.data?.detail || e.message); }
  }, [key, query, outcome, page]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { load(); }, [load]);
  useEffect(() => { setPage(1); }, [key, query, outcome]);

  return (
    <>
      <form className="cs-card wt-filters" onSubmit={(e) => { e.preventDefault(); setQuery(q.trim()); }}>
        {rangeUi}
        <select aria-label="Outcome" value={outcome} onChange={(e) => setOutcome(e.target.value)}>
          <option value="">Success and failure</option><option value="success">Success</option><option value="failure">Failure</option>
        </select>
        <div className="wl-search">
          <LuSearch aria-hidden="true" />
          <input type="search" aria-label="Search audit" placeholder="Search user, action, target…" value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
        <button type="submit" className="cs-btn">Search</button>
        <button type="button" className="cs-btn" onClick={load}><LuRefreshCw aria-hidden="true" /> Refresh</button>
      </form>
      {error && <div className="cs-msg cs-msg-err">{String(error)}</div>}
      <div className="cs-table-wrap">
        <table className="cs-table wl-table">
          <thead><tr><th>Time</th><th>Who</th><th>What</th><th>Target</th><th>Result</th><th>From</th></tr></thead>
          <tbody>
            {(d?.items || []).map((it) => (
              <React.Fragment key={it.id}>
                <tr className="wl-row" onClick={() => setOpen(open === it.id ? null : it.id)}>
                  <td className="wl-ts">{ts(it.ts)}</td>
                  <td>{it.actor || "—"}{it.role && <div className="cs-sub">{it.role}</div>}</td>
                  <td><button type="button" className="wl-expand wo-mono" aria-expanded={open === it.id}>{it.action}</button></td>
                  <td>{it.target_type ? `${it.target_type} ` : ""}{it.target || ""}</td>
                  <td><span className={`wo-pill ${it.outcome === "success" ? "wo-ok" : "wo-bad"}`}>{it.outcome}</span></td>
                  <td className="cs-sub">{it.source_ip || "—"}</td>
                </tr>
                {open === it.id && <tr><td colSpan={6}><pre className="wo-pre">{JSON.stringify(it.detail || {}, null, 2)}</pre></td></tr>}
              </React.Fragment>
            ))}
            {d && d.items.length === 0 && <tr><td colSpan={6}><div className="cs-empty">No WAF change in this window.</div></td></tr>}
          </tbody>
        </table>
      </div>
      {d && <Pager page={page} total={d.total} setPage={setPage} />}
    </>
  );
}

export default function WafLogsTab() {
  const [f, setF] = useUrlFilters({ ltab: LOG_FILTERS.ltab });
  const view = f.ltab === "audit" ? "audit" : "gateway";
  const setView = (v) => setF({ ltab: v });
  return (
    <div className="wt-page">
      <div className="wv-head">
        <div className="wo-seg" role="tablist" aria-label="Log views">
          <button type="button" role="tab" aria-selected={view === "gateway"} className={view === "gateway" ? "on" : ""} onClick={() => setView("gateway")}>
            <LuScrollText aria-hidden="true" /> Gateway logs</button>
          <button type="button" role="tab" aria-selected={view === "audit"} className={view === "audit" ? "on" : ""} onClick={() => setView("audit")}>
            <LuUserCog aria-hidden="true" /> Admin audit</button>
        </div>
        <span className="cs-sub">{view === "gateway"
          ? "nginx errors, origin and certificate errors, configuration sync results (with nginx -t output), the gateway container's own output and outages, from every gateway"
          : "who changed what in the WAF: sites, policies, rules, proxy records, redirects, certificates, routing, gateways"}</span>
      </div>
      {view === "gateway" ? <GatewayLogs /> : <AdminAudit />}
    </div>
  );
}
