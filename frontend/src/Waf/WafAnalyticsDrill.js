/**
 * WAF → Analytics click-through (v9.6.1). Any KPI tile and any row of a "top" list opens
 * this drawer with the information behind the number:
 *   - a dimension value (an IP, country, path, ASN, referrer …): GET /waf/analytics/detail —
 *     its own series over the window, share of all requests, previous period, first / last
 *     seen, split per site and gateway, the WAF events (attacks) carrying it, blocklist state;
 *   - a KPI tile (requests, rps, data transfer, 5xx, mitigated …): GET /waf/analytics/metric —
 *     series against the previous period, peak, hour-of-day profile, split per site / gateway
 *     and the top lists that explain it (each row opens its own detail).
 * Actions: filter the dashboard by the value, block it (IP / country / path, in-page confirm),
 * open the attack drill-down (WAF → Overview drill with policy actions) for ip / country / path.
 */
import React, { useCallback, useEffect, useMemo, useState } from "react";
import { AreaChart, Area, LineChart, Line, BarChart, Bar, XAxis, YAxis, Tooltip, CartesianGrid, ResponsiveContainer } from "recharts";
import { LuFilter, LuBan, LuCrosshair, LuShieldAlert, LuArrowLeft, LuExternalLink } from "react-icons/lu";

import api from "../api/api";
import Drawer, { DrawerFooter } from "../components/Drawer/Drawer";
import { formatDateTime } from "../utils/timezone";
import { BarList, Kpi, fmtNum, fmtFull, fmtBytes, fmtPct, keyLabel, tickLabel, change, TIP, AX, colorAt } from "./WafAnalyticsParts";
import { KIND_LABEL } from "./WafDrill";

export const DIM_LABEL = {
  country: "Country", path: "Path", status: "Status code", asn: "ASN", ip: "Client IP", host: "Host", browser: "Browser",
  os: "Operating system", device: "Device type", cache: "Cache status", content_type: "Content type", referer: "Referrer",
  http_version: "HTTP version", tls: "TLS version", method: "Method", city: "City", origin_status: "Origin status",
  origin_ip: "Origin IP", user_agent: "User agent", slowest_path: "Path", path_bytes: "Path", mitigated_path: "Mitigated path",
  mitigated_country: "Mitigated country", mitigated_ip: "Mitigated client IP", cached_path: "Cached path", uncached_path: "Uncached path",
  origin_path: "Origin path", product: "Security product", action: "Security action", gateway: "Gateway",
  cached_content_type: "Cached content type", uncached_content_type: "Uncached content type",
};
/** list dimension → the filter dimension of the dashboards (null: not filterable) */
export const FILTER_OF = {
  slowest_path: "path", path_bytes: "path", mitigated_path: "path", mitigated_country: "country", mitigated_ip: "ip",
  cached_path: "path", uncached_path: "path", origin_path: "path", user_agent: null, product: null, action: null, gateway: null,
  cached_content_type: "content_type", uncached_content_type: "content_type",
};
export const BLOCK_OF = { ip: "ip", mitigated_ip: "ip", country: "country", mitigated_country: "country", path: "path", mitigated_path: "path",
  slowest_path: "path", path_bytes: "path", cached_path: "path", uncached_path: "path", origin_path: "path" };
/** dimensions the attack drill-down (WafDrill) understands */
const ATTACK_DRILL = { ip: "ip", mitigated_ip: "ip", country: "country", mitigated_country: "country", path: "path", mitigated_path: "path",
  slowest_path: "path", path_bytes: "path", cached_path: "path", uncached_path: "path", origin_path: "path" };
/** KPI tile id → metric of /waf/analytics/metric (tiles without one are not clickable) */
export const TILE_METRIC = {
  requests: "requests", total: "requests", rps: "rps", bytes: "bytes_out", visits: "visits", pageviews: "pageviews", "5xx": "s5xx",
  "4xx": "s4xx", mitigated: "blocked", ratelimit: "rate_limited", hitrate: "served_cache", cached: "served_cache", bots: "bots",
  "origin-failed": "origin_failed",
};
const fmtOf = (unit) => (unit === "bytes" ? fmtBytes : unit === "rate" ? (v) => (v == null ? "—" : `${Number(v).toFixed(v >= 10 ? 1 : 2)}/s`) : fmtNum);
const grid = <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />;

function filterable(dim) {
  return dim in FILTER_OF ? FILTER_OF[dim] : dim;
}

/** one line that says what and where */
function Ranged({ range }) {
  if (!range) return null;
  return <span className="cs-sub">{formatDateTime(range.from, { seconds: false })} – {formatDateTime(range.to, { seconds: false })}</span>;
}

export default function WafAnalyticsDrill({ target, rangeParams, siteName, onClose, onFilter, onBlock, onDrill }) {
  // target: { kind: "dim", dim, key, label } | { kind: "metric", metric, label }
  const [stack, setStack] = useState([target]);           // a list row inside a metric drill pushes a dimension drill
  const cur = stack[stack.length - 1];
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const [loading, setLoading] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState(null);

  useEffect(() => { setStack([target]); }, [target]);

  const load = useCallback(async () => {
    setLoading(true); setErr(null); setD(null); setConfirm(false);
    try {
      const res = cur.kind === "metric"
        ? await api.get("/waf/analytics/metric", { params: { ...rangeParams, metric: cur.metric }, skipGlobalLoader: true })
        : await api.get("/waf/analytics/detail", { params: { ...rangeParams, dim: cur.dim, key: cur.key }, skipGlobalLoader: true });
      setD(res.data?.data);
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
    finally { setLoading(false); }
  }, [cur, rangeParams]);
  useEffect(() => { load(); }, [load]);

  const step = d?.range?.step_seconds || 60;
  const series = useMemo(() => (d?.series || []).map((p) => ({ ...p, label: tickLabel(p.t, step) })), [d, step]);
  // hour-of-day profile in the browser's own time zone (the API's hour_profile is UTC)
  const hourProfile = useMemo(() => {
    const out = Array.from({ length: 24 }, (_, h) => ({ h: `${String(h).padStart(2, "0")}h`, v: 0, n: 0 }));
    (d?.series || []).forEach((p) => { if (p.value != null) { const o = out[new Date(p.t).getHours()]; o.v += Number(p.value) || 0; o.n += 1; } });
    if (d?.unit === "rate") out.forEach((o) => { o.v = o.n ? Math.round((o.v / o.n) * 1000) / 1000 : 0; });   // a rate is averaged, not summed
    return out;
  }, [d]);
  const title = cur.kind === "metric" ? (d?.label || cur.label || cur.metric) : (cur.label || keyLabel(cur.dim, cur.key));
  const sub = cur.kind === "metric" ? "Metric" : DIM_LABEL[cur.dim] || cur.dim;
  const blockTarget = cur.kind === "dim" ? BLOCK_OF[cur.dim] : null;
  const canBlock = blockTarget && cur.key !== "??" && cur.key !== "(other)" && !(blockTarget === "path" && cur.key === "/");
  const filterDim = cur.kind === "dim" ? filterable(cur.dim) : null;
  const attackDim = cur.kind === "dim" ? ATTACK_DRILL[cur.dim] : null;
  const k = d?.kpis || {};
  const ev = d?.events;

  const doBlock = async () => {
    setBusy(true);
    try { await onBlock(blockTarget, cur.key); setConfirm(false); setMsg(`${cur.key} blocked — gateways apply it on their next sync`); load(); }
    catch (e) { setErr(e?.response?.data?.detail || e.message); }
    finally { setBusy(false); }
  };
  const open = (dim, key, label) => setStack([...stack, { kind: "dim", dim, key, label }]);

  return (
    <Drawer onClose={onClose} width="xl" className="wa-drill" label={`${sub}: ${title}`} footer={false}>
      <div className="wa-drill-head">
        {stack.length > 1 && (
          <button type="button" className="cs-btn wa-drill-back" onClick={() => setStack(stack.slice(0, -1))}><LuArrowLeft aria-hidden="true" /> Back</button>
        )}
        <div className="wa-drill-id">
          <span className="cs-sub">{sub}{siteName ? ` · ${siteName}` : " · all sites"}</span>
          <h2 className="wa-drill-title" title={cur.key || ""}>{title}</h2>
          <Ranged range={d?.range} />
        </div>
      </div>
      {err && <div className="cs-msg cs-msg-err">{String(err)}</div>}
      {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
      {loading && !d && <div className="cs-empty">Loading…</div>}

      {d && cur.kind === "dim" && (
        <>
          <div className="wa-kpis wa-drill-kpis">
            <Kpi id="d-requests" label="Requests" cur={k.requests} prev={k.previous} sub={`${fmtPct(k.share_pct, 1)} of ${fmtNum(k.requests_all)} requests`} />
            <Kpi id="d-rps" label="Requests per second" value={k.rps != null ? `${Number(k.rps).toFixed(k.rps >= 10 ? 1 : 3)}/s` : "—"}
              sub={k.peak ? `peak ${fmtNum(k.peak)} in one ${step >= 3600 ? `${step / 3600} h` : `${step / 60} min`} bucket` : undefined} />
            <Kpi id="d-first" small label="First seen" value={k.first_seen ? formatDateTime(k.first_seen, { seconds: false }) : "—"}
              sub={k.last_seen ? `last ${formatDateTime(k.last_seen, { seconds: false })}` : undefined} />
            {ev && <Kpi id="d-attacks" label="WAF events" cur={ev.total} sub={ev.total ? `${fmtNum(ev.blocked)} blocked · ${ev.kinds.map((x) => KIND_LABEL[x.key] || x.key).slice(0, 3).join(", ")}` : "no attack from this value in the window"} />}
          </div>
          {d.blocked_now && (
            <div className="cs-msg wv-warn" role="status"><LuShieldAlert aria-hidden="true" /> On the RADIS blocklist since {formatDateTime(d.blocked_now.since, { seconds: false })}{d.blocked_now.reason ? ` — ${d.blocked_now.reason}` : ""}.</div>
          )}
          <div className="cs-card wa-chart">
            <div className="wa-chart-head"><h3>Requests over time</h3><span className="cs-sub">this value only</span></div>
            {k.requests ? (
              <ResponsiveContainer width="100%" height={180}>
                <AreaChart data={series} margin={{ top: 8, right: 12, bottom: 0, left: -10 }}>
                  {grid}<XAxis dataKey="label" tick={AX} interval="preserveStartEnd" minTickGap={28} /><YAxis tick={AX} allowDecimals={false} /><Tooltip contentStyle={TIP} />
                  <Area isAnimationActive={false} type="monotone" dataKey="requests" name="Requests" stroke={colorAt(0)} fill="var(--accent-soft)" strokeWidth={2} />
                </AreaChart>
              </ResponsiveContainer>
            ) : <div className="cs-empty">No request with this value in the window.</div>}
          </div>
          <div className="wa-grid wa-drill-grid">
            <BarList title="By protected site" dim="site" rows={d.by_site} emptyText="—" />
            <BarList title="By gateway" dim="gateway" rows={d.by_gateway} emptyText="—" />
          </div>
          {ev && ev.total > 0 && (
            <div className="cs-card wa-drill-events">
              <div className="wa-chart-head"><h3><LuShieldAlert aria-hidden="true" /> Attacks carrying this value</h3>
                <span className="cs-sub">{fmtFull(ev.total)} WAF events, {fmtFull(ev.blocked)} blocked</span></div>
              <div className="wa-grid wa-drill-grid">
                <BarList title="Categories" dim="kind" rows={ev.kinds.map((x) => ({ ...x, label: KIND_LABEL[x.key] || x.key }))} />
                {ev.paths && <BarList title="Paths attacked" dim="path" rows={ev.paths} onDetail={open} />}
                {ev.ips && <BarList title="Attacking IPs" dim="ip" rows={ev.ips} onDetail={open} />}
              </div>
              {ev.last && (
                <p className="cs-sub">Last: {formatDateTime(ev.last.ts, { seconds: true })} · {KIND_LABEL[ev.last.kind] || ev.last.kind} · {ev.last.action}
                  {ev.last.src_ip ? ` · ${ev.last.src_ip}` : ""}{ev.last.path ? ` · ${ev.last.path}` : ""}{ev.last.status ? ` · HTTP ${ev.last.status}` : ""}</p>
              )}
            </div>
          )}
        </>
      )}

      {d && cur.kind === "metric" && (
        <>
          <div className="wa-kpis wa-drill-kpis">
            <Kpi id="m-total" label={d.label} value={fmtOf(d.unit)(k.total)} cur={k.total} prev={k.previous} />
            <Kpi id="m-prev" label="Previous period" value={fmtOf(d.unit)(k.previous)} />
            <Kpi id="m-peak" label="Busiest bucket" value={fmtOf(d.unit)(k.peak)} sub={k.peak_at ? `at ${formatDateTime(k.peak_at, { seconds: false })}` : undefined} />
            {d.unit === "count" && d.metric !== "requests" && <Kpi id="m-share" label="Share of requests" value={fmtPct(k.requests_all ? (100 * k.total) / k.requests_all : null)} />}
          </div>
          <div className="cs-card wa-chart">
            <div className="wa-chart-head"><h3>{d.label} over time</h3><span className="cs-sub">solid: this period · dashed: previous period</span></div>
            <ResponsiveContainer width="100%" height={200}>
              <LineChart data={series} margin={{ top: 8, right: 12, bottom: 0, left: d.unit === "bytes" ? 6 : -10 }}>
                {grid}<XAxis dataKey="label" tick={AX} interval="preserveStartEnd" minTickGap={28} />
                <YAxis tick={AX} tickFormatter={d.unit === "bytes" ? fmtBytes : undefined} width={d.unit === "bytes" ? 64 : undefined} allowDecimals={d.unit === "rate"} />
                <Tooltip contentStyle={TIP} formatter={(v) => fmtOf(d.unit)(v)} />
                <Line isAnimationActive={false} type="monotone" dataKey="value" name={d.label} stroke={colorAt(0)} strokeWidth={2} dot={false} />
                <Line isAnimationActive={false} type="monotone" dataKey="previous" name="Previous period" stroke="var(--muted)" strokeDasharray="4 3" strokeWidth={1.5} dot={false} />
              </LineChart>
            </ResponsiveContainer>
          </div>
          <div className="wa-grid wa-drill-grid">
            <div className="cs-card wa-chart">
              <div className="wa-chart-head"><h3>By hour of day</h3><span className="cs-sub">{d.unit === "rate" ? "average rate" : "this period"} · your local time</span></div>
              <ResponsiveContainer width="100%" height={140}>
                <BarChart data={hourProfile} margin={{ top: 4, right: 8, bottom: 0, left: -16 }}>
                  {grid}<XAxis dataKey="h" tick={AX} interval={3} /><YAxis tick={AX} tickFormatter={d.unit === "bytes" ? fmtBytes : undefined} />
                  <Tooltip contentStyle={TIP} formatter={(v) => fmtOf(d.unit)(v)} cursor={{ fill: "var(--sunken)" }} />
                  <Bar isAnimationActive={false} dataKey="v" name={d.label} fill={colorAt(0)} />
                </BarChart>
              </ResponsiveContainer>
            </div>
            <BarList title="By protected site" dim="site" rows={d.by_site} fmt={fmtOf(d.unit === "rate" ? "count" : d.unit)} emptyText="—" />
            <BarList title="By gateway" dim="gateway" rows={d.by_gateway} fmt={fmtOf(d.unit === "rate" ? "count" : d.unit)} emptyText="—" />
            {(d.lists || []).map((name) => (
              <BarList key={name} title={`Top ${(DIM_LABEL[name] || name).toLowerCase()}s`} dim={name} rows={d.top?.[name]}
                fmt={name === "path_bytes" ? fmtBytes : fmtNum} onDetail={open} onBlock={onBlock} />
            ))}
          </div>
        </>
      )}

      <DrawerFooter onClose={onClose}>
        {cur.kind === "dim" && filterDim && (
          <button type="button" className="cs-btn" onClick={() => { onFilter(filterDim, cur.key, title); onClose(); }}><LuFilter aria-hidden="true" /> Filter dashboard</button>
        )}
        {attackDim && onDrill && (
          <button type="button" className="cs-btn" onClick={() => { onDrill(attackDim, cur.key); onClose(); }}><LuCrosshair aria-hidden="true" /> Attack drill-down <LuExternalLink aria-hidden="true" /></button>
        )}
        {canBlock && !confirm && !d?.blocked_now && (
          <button type="button" className="cs-btn cs-btn-danger" onClick={() => setConfirm(true)}><LuBan aria-hidden="true" /> Block</button>
        )}
        {confirm && (
          <span className="wa-confirm" role="group" aria-label={`Confirm block of ${cur.key}`}>
            <span>Block {title} on every protected site?</span>
            <button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={doBlock}>{busy ? "Blocking…" : "Block"}</button>
            <button type="button" className="cs-btn" onClick={() => setConfirm(false)}>Cancel</button>
          </span>
        )}
      </DrawerFooter>
    </Drawer>
  );
}

export { change };
