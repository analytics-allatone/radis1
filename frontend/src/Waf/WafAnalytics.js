/**
 * WAF → Analytics: Cloudflare-style dashboards (Requests · Visitors · Performance · Security ·
 * Cache · Origin · DNS) built from the gateways' per-minute traffic rollups
 * (GET /waf/analytics/{dashboard}). Filters live in the URL (view, site, gw, range, fdim/fval —
 * WafPage already owns "tab") so a view can be shared; "30 min" is live and refreshes every 10 s.
 * v9.6.1: every KPI tile and every bar-list row opens a click-through drawer (WafAnalyticsDrill)
 * with the information behind the number; the drawer offers Filter dashboard / Block / Attack
 * drill-down. The filter icon on a row still filters the dashboard directly. Requests per
 * second is a tile of its own (window average + peak).
 */
import React, { useCallback, useEffect, useMemo, useState } from "react";
import { LuRefreshCw, LuRadio, LuFilter, LuX, LuChartLine, LuUsers, LuGauge, LuShield, LuDatabase, LuServer, LuGlobe } from "react-icons/lu";

import api from "../api/api";
import useUrlFilters from "../hooks/useUrlFilters";
import { tickLabel } from "./WafAnalyticsParts";
import { RequestsView, VisitorsView, PerformanceView, SecurityView, CacheView, OriginView, DnsView } from "./WafAnalyticsViews";
import WafAnalyticsDrill from "./WafAnalyticsDrill";
import "./WafOps.css";
import "./WafOpsViews.css";
import "./WafAnalytics.css";

export const TABS = [
  { id: "requests", label: "Requests", icon: LuChartLine },
  { id: "visitors", label: "Visitors", icon: LuUsers },
  { id: "performance", label: "Performance", icon: LuGauge },
  { id: "security", label: "Security", icon: LuShield },
  { id: "cache", label: "Cache", icon: LuDatabase },
  { id: "origin", label: "Origin", icon: LuServer },
  { id: "dns", label: "DNS", icon: LuGlobe },
];
export const RANGES = [
  { id: "30m", label: "Last 30 minutes", short: "30 min", params: { minutes: 30 }, live: true },
  { id: "6h", label: "Last 6 hours", short: "6 h", params: { hours: 6 } },
  { id: "24h", label: "Last 24 hours", short: "24 h", params: { hours: 24 } },
  { id: "7d", label: "Last 7 days", short: "7 d", params: { hours: 168 } },
  { id: "30d", label: "Last 30 days", short: "30 d", params: { hours: 720 } },
  { id: "custom", label: "Custom", short: "Custom" },
];
export const FILTER_DIMS = [
  ["country", "Country"], ["path", "Path"], ["status", "Status code"], ["asn", "ASN"], ["ip", "Client IP"], ["host", "Host"],
  ["browser", "Browser"], ["os", "Operating system"], ["device", "Device type"], ["cache", "Cache status"],
  ["content_type", "Content type"], ["referer", "Referrer"], ["http_version", "HTTP version"], ["tls", "TLS version"],
  ["method", "Method"], ["city", "City"], ["origin_status", "Origin status"], ["origin_ip", "Origin IP"],
];
const LIVE_MS = 10_000;
const toLocalInput = (d) => {
  const p = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
};

export default function WafAnalyticsTab({ onDrill }) {
  const [f, setF] = useUrlFilters({ view: "requests", site: "", gw: "", range: "24h", fdim: "", fval: "", from: "", to: "" });
  const [custom, setCustom] = useState(() => ({ from: f.from || toLocalInput(new Date(Date.now() - 6 * 3600e3)), to: f.to || toLocalInput(new Date()) }));
  const [d, setD] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);
  const [msg, setMsg] = useState(null);
  const [adding, setAdding] = useState(false);
  const [draft, setDraft] = useState({ dim: "country", value: "" });
  const [drill, setDrill] = useState(null);     // v9.6.1: { kind: "dim", dim, key, label } | { kind: "metric", metric, label }
  const tab = TABS.some((t) => t.id === f.view) ? f.view : "requests";
  const r = RANGES.find((x) => x.id === f.range) || RANGES[2];

  // the range + site / gateway part of every request (dashboards and the click-through share it)
  const rangeParams = useMemo(() => {
    let params;
    if (r.id === "custom") {
      if (!f.from || !f.to) return null;
      params = { since: new Date(f.from).toISOString(), until: new Date(f.to).toISOString() };
    } else params = { ...r.params };
    if (f.site) params.site_id = f.site;
    if (f.gw) params.gateway_id = f.gw;
    return params;
  }, [r, f.site, f.gw, f.from, f.to]);

  const load = useCallback(async () => {
    if (!rangeParams) return;
    const params = { ...rangeParams };
    if (f.fdim && f.fval && tab !== "dns") { params.filter = f.fdim; params.value = f.fval; }
    setLoading(true);
    try {
      const res = await api.get(`/waf/analytics/${tab}`, { params, skipGlobalLoader: true });
      setD(res.data?.data); setError(null);
    } catch (e) { setError(e?.response?.data?.detail || e.message); }
    finally { setLoading(false); }
  }, [tab, rangeParams, f.fdim, f.fval]);

  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    if (!r.live) return undefined;
    const t = setInterval(load, LIVE_MS);
    return () => clearInterval(t);
  }, [r, load]);

  const step = d?.range?.step_seconds || 60;
  const series = useMemo(() => (d?.series || []).map((p) => ({ ...p, label: tickLabel(p.t, step) })), [d, step]);
  const empty = !series.some((p) => p.requests > 0);

  const onFilter = useCallback((dim, key) => {
    if (!FILTER_DIMS.some(([k]) => k === dim)) return;
    setF({ fdim: dim, fval: key });
    window.scrollTo?.({ top: 0, behavior: "smooth" });
  }, [setF]);
  const onBlock = useCallback(async (target, value) => {
    try {
      const body = { target, value };
      if (f.site) body.site_id = Number(f.site);
      const res = await api.post("/waf/block", body, { skipGlobalLoader: true });
      setMsg({ kind: "ok", text: res.data?.message || `${value} blocked` });
    } catch (e) { setMsg({ kind: "err", text: e?.response?.data?.detail || e.message }); }
  }, [f.site]);
  const onMessage = useCallback((text, kind = "ok") => setMsg({ kind, text }), []);
  const onDetail = useCallback((dim, key, label) => setDrill({ kind: "dim", dim, key, label }), []);
  const onMetric = useCallback((metric, label) => setDrill({ kind: "metric", metric, label }), []);
  const filterLabel = FILTER_DIMS.find(([k]) => k === f.fdim)?.[1] || f.fdim;
  const siteName = f.site ? (d?.sites || []).find((s) => String(s.id) === String(f.site))?.hostname : null;

  const common = { d, series, onFilter, onBlock, empty, onDetail, onMetric };
  const view = d && (
    tab === "requests" ? <RequestsView {...common} />
      : tab === "visitors" ? <VisitorsView {...common} />
        : tab === "performance" ? <PerformanceView {...common} />
          : tab === "security" ? <SecurityView {...common} />
            : tab === "cache" ? <CacheView {...common} siteId={f.site} onSiteChange={(site) => setF({ site })} onReload={load} onMessage={onMessage} />
              : tab === "origin" ? <OriginView {...common} />
                : <DnsView d={d} onFilter={onFilter} />);

  return (
    <div className="wa-page">
      <div className="wa-bar cs-card">
        <div className="wa-tabs" role="tablist" aria-label="Analytics dashboards">
          {TABS.map((t) => (
            <button key={t.id} type="button" role="tab" aria-selected={tab === t.id} className={`wa-tab ${tab === t.id ? "on" : ""}`}
              onClick={() => setF({ view: t.id })}><t.icon aria-hidden="true" /> {t.label}</button>
          ))}
        </div>
        <div className="wa-controls">
          <select aria-label="Site" value={f.site} onChange={(e) => setF({ site: e.target.value })}>
            <option value="">All sites</option>
            {(d?.sites || []).map((s) => <option key={s.id} value={s.id}>{s.hostname}</option>)}
          </select>
          <select aria-label="Gateway" value={f.gw} onChange={(e) => setF({ gw: e.target.value })}>
            <option value="">All gateways</option>
            {(d?.gateways || []).map((g) => <option key={g.id} value={g.id}>{g.name}{g.online ? "" : " (offline)"}</option>)}
          </select>
          <select aria-label="Time range" value={r.id} onChange={(e) => setF({ range: e.target.value })}>
            {RANGES.map((x) => <option key={x.id} value={x.id}>{x.label}</option>)}
          </select>
          {tab !== "dns" && (
            <button type="button" className={`cs-btn ${adding ? "on" : ""}`} aria-expanded={adding} onClick={() => setAdding(!adding)}><LuFilter aria-hidden="true" /> Add filter</button>
          )}
          <button type="button" className="cs-btn" onClick={load} disabled={loading}><LuRefreshCw aria-hidden="true" /> Refresh</button>
          {r.live && <span className="wt-live" role="status"><LuRadio aria-hidden="true" /> live · every {LIVE_MS / 1000} s</span>}
        </div>
        {r.id === "custom" && (
          <div className="wt-custom">
            <label>From <input type="datetime-local" value={custom.from} onChange={(e) => setCustom({ ...custom, from: e.target.value })} /></label>
            <label>To <input type="datetime-local" value={custom.to} onChange={(e) => setCustom({ ...custom, to: e.target.value })} /></label>
            <button type="button" className="cs-btn cs-btn-primary" disabled={!custom.from || !custom.to || custom.from >= custom.to}
              onClick={() => setF({ from: custom.from, to: custom.to })}>Apply</button>
          </div>
        )}
        {adding && (
          <form className="wa-addfilter" onSubmit={(e) => { e.preventDefault(); if (draft.value.trim()) { setF({ fdim: draft.dim, fval: draft.value.trim() }); setAdding(false); } }}>
            <select aria-label="Filter dimension" value={draft.dim} onChange={(e) => setDraft({ ...draft, dim: e.target.value })}>
              {FILTER_DIMS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}
            </select>
            <input aria-label="Filter value" placeholder={draft.dim === "country" ? "ISO code, e.g. IN" : "value (exact, as listed)"} value={draft.value}
              onChange={(e) => setDraft({ ...draft, value: e.target.value })} />
            <button type="submit" className="cs-btn cs-btn-primary" disabled={!draft.value.trim()}>Apply</button>
            <button type="button" className="cs-btn" onClick={() => setAdding(false)}>Cancel</button>
          </form>
        )}
        {f.fdim && f.fval && tab !== "dns" && (
          <div className="wa-chips">
            <span className="wa-chip">{filterLabel}: <strong>{f.fval}</strong>
              <button type="button" className="wa-icon" aria-label="Remove filter" onClick={() => setF({ fdim: "", fval: "" })}><LuX aria-hidden="true" /></button></span>
            {d?.filter?.note && <span className="cs-sub">{d.filter.note}</span>}
          </div>
        )}
      </div>

      {error && <div className="cs-msg cs-msg-err">Analytics error: {String(error)}</div>}
      {msg && <div className={`cs-msg ${msg.kind === "ok" ? "cs-msg-ok" : "cs-msg-err"}`} role="status">{msg.text}
        <button type="button" className="wa-icon" aria-label="Dismiss" onClick={() => setMsg(null)}><LuX aria-hidden="true" /></button></div>}
      {r.id === "custom" && (!f.from || !f.to) && <div className="cs-empty">Pick a start and end time and press Apply.</div>}
      {d && d.hint && <div className="cs-msg wv-warn" role="status">{d.hint}</div>}
      {view}
      {drill && rangeParams && (
        <WafAnalyticsDrill target={drill} rangeParams={rangeParams} siteName={siteName} onClose={() => setDrill(null)}
          onFilter={onFilter} onBlock={onBlock} onDrill={onDrill} />
      )}
    </div>
  );
}
