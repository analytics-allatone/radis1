/**
 * The seven WAF analytics dashboards (Requests, Visitors, Performance, Security, Cache,
 * Origin, DNS). Each gets the API response `d` (see src/api/v1/waf_analytics_api.py), the
 * labelled time series, and callbacks: onFilter(dim, key, label), onBlock(target, value).
 * Panels keep the titles of the Cloudflare analytics they replace.
 */
import React, { useMemo, useState } from "react";
import {
  AreaChart, Area, LineChart, Line, BarChart, Bar, XAxis, YAxis, Tooltip, CartesianGrid,
} from "recharts";
import { LuDatabase, LuTrash2 } from "react-icons/lu";

import api from "../api/api";
import { formatDateTime } from "../utils/timezone";
import WafGeoMap from "./WafGeoMap";
import { Kpi, ChartCard, BarList, fmtNum, fmtFull, fmtBytes, fmtMs, fmtPct, TIP, AX, colorAt, keyLabel } from "./WafAnalyticsParts";
import { TILE_METRIC } from "./WafAnalyticsDrill";

/** v9.6.1: a KPI tile opens its metric's click-through when the dashboard gives an onMetric */
const opener = (onMetric) => (id, label) => (onMetric && TILE_METRIC[id] ? () => onMetric(TILE_METRIC[id], label) : undefined);
export const fmtRps = (v) => (v == null ? "—" : `${Number(v).toFixed(v >= 10 ? 1 : v >= 1 ? 2 : 3)}/s`);
const bucketText = (step) => (step >= 3600 ? `${step / 3600} h` : `${step / 60} min`);
/** sub-line of the requests-per-second tile: the busiest bucket and when */
export const rpsSub = (k, step) => (k.rps_peak ? `peak ${fmtRps(k.rps_peak)} over ${bucketText(step)}${k.rps_peak_at ? ` at ${formatDateTime(k.rps_peak_at, { seconds: false, zone: false })}` : ""}` : "window average");

const grid = <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />;
const xaxis = <XAxis dataKey="label" tick={AX} interval="preserveStartEnd" minTickGap={28} />;
const sum = (series, k) => series.reduce((a, p) => a + (Number(p[k]) || 0), 0);
const sumNested = (series, obj, k) => series.reduce((a, p) => a + (Number((p[obj] || {})[k]) || 0), 0);
const nestedKeys = (series, obj) => {
  const s = new Set();
  series.forEach((p) => Object.keys(p[obj] || {}).forEach((k) => s.add(k)));
  return [...s];
};
/** flatten series[i][obj][key] into series[i][`${obj}.${key}`] for recharts */
const flatten = (series, obj, keys) => series.map((p) => {
  const o = { ...p };
  keys.forEach((k) => { o[`${obj}.${k}`] = Number((p[obj] || {})[k]) || 0; });
  return o;
});
const CACHE_KEYS = [["cache_dynamic", "Dynamic"], ["cache_hit", "Hit"], ["cache_bypass", "Bypass"], ["cache_none", "None"],
  ["cache_miss", "Miss"], ["cache_expired", "Expired"], ["cache_revalidated", "Revalidated"], ["cache_stale", "Stale"]];

function Section({ title, children }) {
  return <section className="wa-section"><h2 className="wa-section-title">{title}</h2>{children}</section>;
}

/* ── Requests ───────────────────────────────────────────────────────────── */
export function RequestsView({ d, series, onFilter, onBlock, empty, onDetail, onMetric }) {
  const k = d.kpis; const pv = d.previous || {};
  const open = opener(onMetric);
  const top = d.top || {};
  return (
    <>
      <div className="wa-kpis">
        <Kpi id="requests" label="Total requests" cur={k.requests} prev={pv.requests} spark={series} sparkKey="requests" onOpen={open('requests', "Total requests")} />
        <Kpi id="rps" label="Requests per second" cur={k.rps} prev={pv.rps} fmt={fmtRps} spark={series} sparkKey="rps" onOpen={open('rps', "Requests per second")}
          sub={rpsSub(k, d.range?.step_seconds || 60)} />
        <Kpi unfiltered={!!d.filter} id="bytes" label="Total data transfer" cur={k.bytes_out} prev={pv.bytes_out} fmt={fmtBytes} spark={series} sparkKey="bytes_out" onOpen={open('bytes', "Total data transfer")} />
        <Kpi unfiltered={!!d.filter} id="visits" label="Total visits" cur={k.visits} prev={pv.visits} spark={series} sparkKey="visits" onOpen={open('visits', "Total visits")} />
        <Kpi unfiltered={!!d.filter} id="hitrate" label="Cache hit rate" cur={k.cache_hit_rate} prev={pv.cache_hit_rate} fmt={fmtPct} spark={series} sparkKey="served_cache" onOpen={open('hitrate', "Cache hit rate")} />
        <Kpi unfiltered={!!d.filter} id="5xx" label="5xx error rate" cur={k.s5xx_rate} prev={pv.s5xx_rate} fmt={fmtPct} invert spark={series} sparkKey="s5xx" onOpen={open('5xx', "5xx error rate")} />
        <Kpi unfiltered={!!d.filter} id="ttfb" label="Edge TTFB (p95)" cur={k.rt_p95} prev={pv.rt_p95} fmt={fmtMs} invert spark={series} sparkKey="rt_p95" onOpen={open('ttfb', "Edge TTFB (p95)")} />
      </div>
      <div className="wa-grid">
        <ChartCard title="Requests over time" legend={[{ name: "Requests", value: fmtNum(k.requests) }]} empty={empty}>
          <LineChart data={series} margin={{ top: 8, right: 12, bottom: 0, left: -10 }}>
            {grid}{xaxis}<YAxis tick={AX} allowDecimals={false} /><Tooltip contentStyle={TIP} />
            <Line isAnimationActive={false} type="monotone" dataKey="requests" name="Requests" stroke={colorAt(0)} strokeWidth={2} dot={false} />
          </LineChart>
        </ChartCard>
        <ChartCard title="Data transfer" legend={[{ name: "Data transfer", value: fmtBytes(k.bytes_out) }]} empty={empty}>
          <AreaChart data={series} margin={{ top: 8, right: 12, bottom: 0, left: 6 }}>
            {grid}{xaxis}<YAxis tick={AX} tickFormatter={fmtBytes} width={64} /><Tooltip contentStyle={TIP} formatter={(v) => fmtBytes(v)} />
            <Area isAnimationActive={false} type="monotone" dataKey="bytes_out" name="Data transfer" stroke={colorAt(0)} fill="var(--accent-soft)" strokeWidth={2} />
          </AreaChart>
        </ChartCard>
        <ChartCard title="Requests by status code" empty={empty}
          legend={[["s2xx", "2xx"], ["s3xx", "3xx"], ["s4xx", "4xx"], ["s5xx", "5xx"]].map(([kk, n], i) => ({ name: n, value: fmtNum(k[kk]), color: colorAt(i) }))}>
          <BarChart data={series} margin={{ top: 8, right: 12, bottom: 0, left: -10 }}>
            {grid}{xaxis}<YAxis tick={AX} allowDecimals={false} /><Tooltip contentStyle={TIP} cursor={{ fill: "var(--sunken)" }} />
            {[["s2xx", "2xx"], ["s3xx", "3xx"], ["s4xx", "4xx"], ["s5xx", "5xx"]].map(([kk, n], i) => <Bar isAnimationActive={false} key={kk} stackId="s" dataKey={kk} name={n} fill={colorAt(i)} />)}
          </BarChart>
        </ChartCard>
        <ChartCard title="Requests by cache status" empty={empty}
          legend={CACHE_KEYS.filter(([kk]) => k[kk]).map(([kk, n]) => ({ name: n, value: fmtNum(k[kk]), color: colorAt(CACHE_KEYS.findIndex((x) => x[0] === kk)) }))}>
          <BarChart data={series} margin={{ top: 8, right: 12, bottom: 0, left: -10 }}>
            {grid}{xaxis}<YAxis tick={AX} allowDecimals={false} /><Tooltip contentStyle={TIP} cursor={{ fill: "var(--sunken)" }} />
            {CACHE_KEYS.map(([kk, n], i) => <Bar isAnimationActive={false} key={kk} stackId="c" dataKey={kk} name={n} fill={colorAt(i)} />)}
          </BarChart>
        </ChartCard>
        <ChartCard title="Edge TTFB percentiles" sub="from the gateway's request-time histogram" empty={empty}
          legend={[["rt_p50", "p50"], ["rt_p95", "p95"], ["rt_p99", "p99"]].map(([kk, n], i) => ({ name: n, value: fmtMs(k[kk]), color: colorAt(i) }))}>
          <LineChart data={series} margin={{ top: 8, right: 12, bottom: 0, left: 0 }}>
            {grid}{xaxis}<YAxis tick={AX} tickFormatter={fmtMs} width={60} /><Tooltip contentStyle={TIP} formatter={(v) => fmtMs(v)} />
            {[["rt_p50", "p50"], ["rt_p95", "p95"], ["rt_p99", "p99"]].map(([kk, n], i) => <Line isAnimationActive={false} key={kk} type="monotone" dataKey={kk} name={n} stroke={colorAt(i)} strokeWidth={2} dot={false} connectNulls />)}
          </LineChart>
        </ChartCard>
        <ChartCard title="Bots and humans" empty={empty}
          legend={[["humans", "Humans"], ["bots_good", "Crawlers"], ["bots_automation", "Automation"]].map(([kk, n], i) => ({ name: n, value: fmtNum(k[kk]), color: colorAt(i) }))}>
          <AreaChart data={series} margin={{ top: 8, right: 12, bottom: 0, left: -10 }}>
            {grid}{xaxis}<YAxis tick={AX} allowDecimals={false} /><Tooltip contentStyle={TIP} />
            {[["humans", "Humans"], ["bots_good", "Crawlers"], ["bots_automation", "Automation"]].map(([kk, n], i) => <Area isAnimationActive={false} key={kk} type="monotone" stackId="b" dataKey={kk} name={n} stroke={colorAt(i)} fill={colorAt(i)} fillOpacity={0.25} strokeWidth={2} />)}
          </AreaChart>
        </ChartCard>
      </div>
      <div className="wa-lists">
        <BarList title="Top paths" dim="path" rows={top.path} onFilter={onFilter} onBlock={onBlock} onDetail={onDetail} />
        <BarList title="Top countries" dim="country" rows={top.country} onFilter={onFilter} onBlock={onBlock} onDetail={onDetail} />
        <BarList title="Top client IPs" dim="ip" rows={top.ip} onFilter={onFilter} onBlock={onBlock} onDetail={onDetail} />
        <BarList title="Top ASNs" dim="asn" rows={top.asn} onFilter={onFilter} emptyText={d.capabilities?.asn ? "Nothing in this window." : "No ASN database on the gateways: put GeoLite2-ASN.mmdb next to the country database."} onDetail={onDetail} />
        <BarList title="Top referrers" dim="referer" rows={top.referer} onFilter={onFilter} onDetail={onDetail} />
        <BarList title="Top hosts" dim="host" rows={top.host} onFilter={onFilter} onDetail={onDetail} />
        <BarList title="Top browsers" dim="browser" rows={top.browser} onFilter={onFilter} onDetail={onDetail} />
        <BarList title="Top operating systems" dim="os" rows={top.os} onFilter={onFilter} onDetail={onDetail} />
        <BarList title="Top device types" dim="device" rows={top.device} onFilter={onFilter} onDetail={onDetail} />
        <BarList title="Top HTTP versions" dim="http_version" rows={top.http_version} onFilter={onFilter} onDetail={onDetail} />
        <BarList title="Top user agents" dim="user_agent" rows={top.user_agent} onDetail={onDetail} />
        <BarList title="Top status codes" dim="status" rows={top.status} onFilter={onFilter} onDetail={onDetail} />
        <BarList title="Top cache statuses" dim="cache" rows={top.cache} onFilter={onFilter} onDetail={onDetail} />
        <BarList title="Top content types" dim="content_type" rows={top.content_type} onFilter={onFilter} onDetail={onDetail} />
        <BarList title="Top data centres (gateways)" dim="gateway" rows={top.gateway} />
      </div>
    </>
  );
}

/* ── Visitors ───────────────────────────────────────────────────────────── */
export function VisitorsView({ d, series, onFilter, onBlock, empty, onDetail, onMetric }) {
  const k = d.kpis; const pv = d.previous || {};
  const open = opener(onMetric);
  const top = d.top || {};
  const devKeys = useMemo(() => nestedKeys(series, "devices"), [series]);
  const devSeries = useMemo(() => flatten(series, "devices", devKeys), [series, devKeys]);
  return (
    <>
      <div className="wa-kpis wa-kpis-2">
        <Kpi unfiltered={!!d.filter} id="pageviews" label="Pageviews" cur={k.pageviews} prev={pv.pageviews} spark={series} sparkKey="pageviews"
          sub="2xx HTML answers to human user agents" onOpen={open('pageviews', "Pageviews")} />
        <Kpi unfiltered={!!d.filter} id="visits" label="Total visits" cur={k.visits} prev={pv.visits} spark={series} sparkKey="visits"
          sub="a client (IP + user agent) with no request in the previous 30 minutes" onOpen={open('visits', "Total visits")} />
      </div>
      <div className="wa-grid">
        <ChartCard title="Pageviews over time" legend={[{ name: "Pageviews", value: fmtNum(k.pageviews) }]} empty={empty}>
          <LineChart data={series} margin={{ top: 8, right: 12, bottom: 0, left: -10 }}>
            {grid}{xaxis}<YAxis tick={AX} allowDecimals={false} /><Tooltip contentStyle={TIP} />
            <Line isAnimationActive={false} type="monotone" dataKey="pageviews" name="Pageviews" stroke={colorAt(0)} strokeWidth={2} dot={false} />
          </LineChart>
        </ChartCard>
        <ChartCard title="Visits over time" legend={[{ name: "Visits", value: fmtNum(k.visits) }]} empty={empty}>
          <LineChart data={series} margin={{ top: 8, right: 12, bottom: 0, left: -10 }}>
            {grid}{xaxis}<YAxis tick={AX} allowDecimals={false} /><Tooltip contentStyle={TIP} />
            <Line isAnimationActive={false} type="monotone" dataKey="visits" name="Visits" stroke={colorAt(0)} strokeWidth={2} dot={false} />
          </LineChart>
        </ChartCard>
      </div>
      <Section title="Geography">
        <div className="wa-grid wa-grid-map">
          <div className="cs-card wa-chart"><div className="wa-chart-head"><h3>Requests by country</h3></div>
            {d.capabilities?.geoip === false && !(top.country || []).some((c) => c.key !== "??")
              ? <div className="cs-empty">No GeoIP database on the gateways — countries need GeoLite2-Country.mmdb (or City) on each gateway.</div>
              : <WafGeoMap rows={top.country || []} onPick={onFilter} />}
          </div>
          <BarList title="Top countries" dim="country" rows={top.country} onFilter={onFilter} onBlock={onBlock} onDetail={onDetail} />
        </div>
      </Section>
      <Section title="Content">
        <div className="wa-grid">
          <BarList title="Top paths" dim="path" rows={top.path} onFilter={onFilter} onBlock={onBlock} onDetail={onDetail} />
          <BarList title="Top hosts" dim="host" rows={top.host} onFilter={onFilter} onDetail={onDetail} />
        </div>
      </Section>
      <Section title="Technology">
        <div className="wa-grid">
          <ChartCard title="Device types over time" empty={empty}
            legend={devKeys.map((kk, i) => ({ name: kk, value: fmtNum(sumNested(series, "devices", kk)), color: colorAt(i) }))}>
            <BarChart data={devSeries} margin={{ top: 8, right: 12, bottom: 0, left: -10 }}>
              {grid}{xaxis}<YAxis tick={AX} allowDecimals={false} /><Tooltip contentStyle={TIP} cursor={{ fill: "var(--sunken)" }} />
              {devKeys.map((kk, i) => <Bar isAnimationActive={false} key={kk} stackId="d" dataKey={`devices.${kk}`} name={kk} fill={colorAt(i)} />)}
            </BarChart>
          </ChartCard>
          <BarList title="Top operating systems" dim="os" rows={top.os} onFilter={onFilter} onDetail={onDetail} />
          <BarList title="Top browsers" dim="browser" rows={top.browser} onFilter={onFilter} onDetail={onDetail} />
          <BarList title="Top user agents" dim="user_agent" rows={top.user_agent} onDetail={onDetail} />
        </div>
      </Section>
      <Section title="Traffic & network">
        <div className="wa-grid">
          <BarList title="Top referrers" dim="referer" rows={top.referer} onFilter={onFilter} onDetail={onDetail} />
          <BarList title="Top ASNs" dim="asn" rows={top.asn} onFilter={onFilter} emptyText={d.capabilities?.asn ? "Nothing in this window." : "No ASN database on the gateways: put GeoLite2-ASN.mmdb next to the country database."} onDetail={onDetail} />
          <BarList title="Top cities" dim="city" rows={top.city} onFilter={onFilter} emptyText={d.capabilities?.city ? "Nothing in this window." : "No City database on the gateways: put GeoLite2-City.mmdb next to the country database."} onDetail={onDetail} />
          <BarList title="Top data centres (gateways)" dim="gateway" rows={top.gateway} />
        </div>
      </Section>
    </>
  );
}

/* ── Performance ────────────────────────────────────────────────────────── */
export function PerformanceView({ d, series, onFilter, empty, onDetail, onMetric }) {
  const k = d.kpis; const pv = d.previous || {};
  const open = opener(onMetric);
  const top = d.top || {};
  const protoKeys = useMemo(() => nestedKeys(series, "http_versions"), [series]);
  const protoSeries = useMemo(() => flatten(series, "http_versions", protoKeys), [series, protoKeys]);
  const pct = [["p50", 0.5], ["p95", 0.95], ["p99", 0.99]];
  return (
    <>
      <div className="wa-kpis">
        <Kpi id="rps" label="Requests per second" cur={k.rps} prev={pv.rps} fmt={fmtRps} spark={series} sparkKey="rps" onOpen={open('rps', "Requests per second")}
          sub={rpsSub(k, d.range?.step_seconds || 60)} />
        {pct.map(([n]) => <Kpi unfiltered={!!d.filter} key={n} id={`edge-${n}`} label={`Edge TTFB (${n})`} cur={k[`rt_${n}`]} prev={pv[`rt_${n}`]} fmt={fmtMs} invert spark={series} sparkKey={`rt_${n}`} />)}
        <Kpi unfiltered={!!d.filter} id="origin-p50" label="Origin response (p50)" cur={k.up_p50} prev={pv.up_p50} fmt={fmtMs} invert spark={series} sparkKey="up_p50" onOpen={open('origin-p50', "Origin response (p50)")} />
        <Kpi unfiltered={!!d.filter} id="origin-p95" label="Origin response (p95)" cur={k.up_p95} prev={pv.up_p95} fmt={fmtMs} invert spark={series} sparkKey="up_p95" onOpen={open('origin-p95', "Origin response (p95)")} />
      </div>
      <div className="wa-grid">
        <ChartCard title="Edge TTFB percentiles" sub="$request_time histogram on the gateway" empty={empty}
          legend={pct.map(([n], i) => ({ name: n, value: fmtMs(k[`rt_${n}`]), color: colorAt(i) }))}>
          <LineChart data={series} margin={{ top: 8, right: 12, bottom: 0, left: 0 }}>
            {grid}{xaxis}<YAxis tick={AX} tickFormatter={fmtMs} width={60} /><Tooltip contentStyle={TIP} formatter={(v) => fmtMs(v)} />
            {pct.map(([n], i) => <Line isAnimationActive={false} key={n} type="monotone" dataKey={`rt_${n}`} name={n} stroke={colorAt(i)} strokeWidth={2} dot={false} connectNulls />)}
          </LineChart>
        </ChartCard>
        <ChartCard title="Origin response time percentiles" sub="$upstream_response_time histogram" empty={empty}
          legend={pct.map(([n], i) => ({ name: n, value: fmtMs(k[`up_${n}`]), color: colorAt(i) }))}>
          <LineChart data={series} margin={{ top: 8, right: 12, bottom: 0, left: 0 }}>
            {grid}{xaxis}<YAxis tick={AX} tickFormatter={fmtMs} width={60} /><Tooltip contentStyle={TIP} formatter={(v) => fmtMs(v)} />
            {pct.map(([n], i) => <Line isAnimationActive={false} key={n} type="monotone" dataKey={`up_${n}`} name={n} stroke={colorAt(i)} strokeWidth={2} dot={false} connectNulls />)}
          </LineChart>
        </ChartCard>
        <ChartCard title="Requests by HTTP protocol" empty={empty}
          legend={protoKeys.map((kk, i) => ({ name: kk, value: fmtNum(sumNested(series, "http_versions", kk)), color: colorAt(i) }))}>
          <BarChart data={protoSeries} margin={{ top: 8, right: 12, bottom: 0, left: -10 }}>
            {grid}{xaxis}<YAxis tick={AX} allowDecimals={false} /><Tooltip contentStyle={TIP} cursor={{ fill: "var(--sunken)" }} />
            {protoKeys.map((kk, i) => <Bar isAnimationActive={false} key={kk} stackId="p" dataKey={`http_versions.${kk}`} name={kk} fill={colorAt(i)} />)}
          </BarChart>
        </ChartCard>
        <BarList title="TLS versions" dim="tls" rows={top.tls} onFilter={onFilter} onDetail={onDetail} />
        <BarList title="Slowest paths (average origin response)" dim="slowest_path" rows={top.slowest_path} fmt={fmtMs}
          sub="per-path averages — the gateway keeps sums per path, not a per-path histogram, so this is not a p95" onDetail={onDetail} />
        <BarList title="Top paths by data transfer" dim="path_bytes" rows={top.path_bytes} fmt={fmtBytes}
          onFilter={(dim, key, label) => onFilter("path", key, label)} onDetail={onDetail} />
      </div>
    </>
  );
}

/* ── Security ───────────────────────────────────────────────────────────── */
export function SecurityView({ d, series, onFilter, onBlock, empty, onDetail, onMetric }) {
  const k = d.kpis; const pv = d.previous || {};
  const open = opener(onMetric);
  const top = d.top || {};
  const outcomes = useMemo(() => series.map((p) => ({ ...p, served_waf_ok: (p.served_edge || 0) + (p.served_cache || 0) })), [series]);
  const actKeys = useMemo(() => nestedKeys(series, "actions"), [series]);
  const actSeries = useMemo(() => flatten(series, "actions", actKeys), [series, actKeys]);
  const prodKeys = useMemo(() => nestedKeys(series, "products"), [series]);
  const prodSeries = useMemo(() => flatten(series, "products", prodKeys), [series, prodKeys]);
  const prodName = (kk) => (top.product || []).find((p) => p.key === kk)?.label || kk;
  const actName = (kk) => (top.action || []).find((p) => p.key === kk)?.label || kk;
  return (
    <>
      <div className="wa-kpis">
        <Kpi id="total" label="Total requests" cur={k.requests} prev={pv.requests} spark={series} sparkKey="requests" onOpen={open('total', "Total requests")} />
        <Kpi unfiltered={!!d.filter} id="mitigated" label="Mitigated requests" cur={k.mitigated} prev={pv.mitigated} spark={series} sparkKey="blocked" onOpen={open('mitigated', "Mitigated requests")} />
        <Kpi unfiltered={!!d.filter} id="rate" label="Mitigated requests rate" cur={k.mitigation_rate} prev={pv.mitigation_rate} fmt={fmtPct} spark={series} sparkKey="mitigation_rate" onOpen={open('rate', "Mitigated requests rate")} />
        <Kpi unfiltered={!!d.filter} id="custom" label="Custom rule requests" cur={k.custom_rule_requests} prev={pv.custom_rule_requests} spark={prodSeries} sparkKey="products.custom" onOpen={open('custom', "Custom rule requests")} />
        <Kpi unfiltered={!!d.filter} id="ratelimit" label="Rate limiting requests" cur={k.rate_limit_requests} prev={pv.rate_limit_requests} spark={prodSeries} sparkKey="products.rate_limit" onOpen={open('ratelimit', "Rate limiting requests")} />
        <Kpi unfiltered={!!d.filter} id="managed" label="Managed rule requests" cur={k.managed_rule_requests} prev={pv.managed_rule_requests} spark={prodSeries} sparkKey="products.managed" onOpen={open('managed', "Managed rule requests")} />
      </div>
      <div className="wa-grid">
        <ChartCard title="Request outcomes over time" empty={empty}
          legend={[{ name: "Mitigated by WAF", value: fmtNum(k.mitigated), color: colorAt(0) },
            { name: "Served by WAF", value: fmtNum((k.served_edge || 0) + (k.served_cache || 0)), color: colorAt(1) },
            { name: "Served by origin", value: fmtNum(k.served_origin), color: colorAt(2) }]}>
          <LineChart data={outcomes} margin={{ top: 8, right: 12, bottom: 0, left: -10 }}>
            {grid}{xaxis}<YAxis tick={AX} allowDecimals={false} /><Tooltip contentStyle={TIP} />
            <Line isAnimationActive={false} type="monotone" dataKey="blocked" name="Mitigated by WAF" stroke={colorAt(0)} strokeWidth={2} dot={false} />
            <Line isAnimationActive={false} type="monotone" dataKey="served_waf_ok" name="Served by WAF" stroke={colorAt(1)} strokeWidth={2} dot={false} />
            <Line isAnimationActive={false} type="monotone" dataKey="served_origin" name="Served by origin" stroke={colorAt(2)} strokeWidth={2} dot={false} />
          </LineChart>
        </ChartCard>
        <ChartCard title="Mitigations by action" empty={empty}
          legend={actKeys.map((kk, i) => ({ name: actName(kk), value: fmtNum(sumNested(series, "actions", kk)), color: colorAt(i) }))}>
          <BarChart data={actSeries} margin={{ top: 8, right: 12, bottom: 0, left: -10 }}>
            {grid}{xaxis}<YAxis tick={AX} allowDecimals={false} /><Tooltip contentStyle={TIP} cursor={{ fill: "var(--sunken)" }} />
            {actKeys.map((kk, i) => <Bar isAnimationActive={false} key={kk} stackId="a" dataKey={`actions.${kk}`} name={actName(kk)} fill={colorAt(i)} />)}
          </BarChart>
        </ChartCard>
        <ChartCard title="Requests by security product" empty={empty}
          legend={prodKeys.map((kk, i) => ({ name: prodName(kk), value: fmtNum(sumNested(series, "products", kk)), color: colorAt(i) }))}>
          <LineChart data={prodSeries} margin={{ top: 8, right: 12, bottom: 0, left: -10 }}>
            {grid}{xaxis}<YAxis tick={AX} allowDecimals={false} /><Tooltip contentStyle={TIP} />
            {prodKeys.map((kk, i) => <Line isAnimationActive={false} key={kk} type="monotone" dataKey={`products.${kk}`} name={prodName(kk)} stroke={colorAt(i)} strokeWidth={2} dot={false} />)}
          </LineChart>
        </ChartCard>
        <BarList title="Top security products" dim="product" rows={top.product} onDetail={onDetail} />
        <BarList title="Security actions" dim="action" rows={top.action} onDetail={onDetail} />
        <BarList title="Top mitigated paths" dim="mitigated_path" rows={top.mitigated_path} onFilter={(dim, key, label) => onFilter("path", key, label)} onBlock={onBlock} onDetail={onDetail} />
        <BarList title="Top mitigated countries" dim="mitigated_country" rows={top.mitigated_country} onFilter={(dim, key, label) => onFilter("country", key, label)} onBlock={onBlock} onDetail={onDetail} />
        <BarList title="Top mitigated client IPs" dim="mitigated_ip" rows={top.mitigated_ip} onFilter={(dim, key, label) => onFilter("ip", key, label)} onBlock={onBlock} onDetail={onDetail} />
      </div>
    </>
  );
}

/* ── Cache ──────────────────────────────────────────────────────────────── */
export function CacheSettings({ setting, onSaved, onMessage }) {
  const [draft, setDraft] = useState(null);
  const [busy, setBusy] = useState(false);
  const [purge, setPurge] = useState(false);
  if (!setting) return null;
  const cur = draft || { enabled: setting.enabled, ttl_s: setting.ttl_s, extensions: (setting.extensions || []).join(" ") };
  const dirty = !!draft;
  const save = async () => {
    setBusy(true);
    try {
      const body = { cache: { enabled: !!cur.enabled, ttl_s: Number(cur.ttl_s), extensions: cur.extensions.split(/[\s,]+/).filter(Boolean) } };
      const res = await api.patch(`/waf/sites/${setting.id}`, body, { skipGlobalLoader: true });
      setDraft(null);
      onMessage?.(res.data?.message || "cache setting saved — gateways apply it on their next sync (~10 s)", "ok");
      onSaved?.();
    } catch (e) { onMessage?.(e?.response?.data?.detail || e.message, "err"); }
    finally { setBusy(false); }
  };
  const doPurge = async () => {
    setBusy(true);
    try {
      const res = await api.post(`/waf/sites/${setting.id}/cache/purge`, {}, { skipGlobalLoader: true });
      setPurge(false);
      onMessage?.(res.data?.message || "cache purged", "ok");
      onSaved?.();
    } catch (e) { onMessage?.(e?.response?.data?.detail || e.message, "err"); }
    finally { setBusy(false); }
  };
  return (
    <div className="cs-card wa-settings" data-testid="cache-settings">
      <div className="wa-chart-head"><h3><LuDatabase aria-hidden="true" /> Static-asset cache — {setting.hostname}</h3>
        <span className={`cs-badge ${setting.enabled ? "cs-badge-success" : ""}`}>{setting.enabled ? "on" : "off"}</span></div>
      <p className="cs-sub">Responses for these file extensions are cached on every gateway (nginx proxy_cache, one bounded zone per node, keyed by host + path).
        Dynamic requests are never cached. A client hard reload (Cache-Control: no-cache) bypasses and refreshes an entry; expired entries are revalidated at the origin.
        Origin Cache-Control: private / no-store and Set-Cookie are honoured. {setting.purged_at ? `Last purge ${formatDateTime(setting.purged_at)} (generation ${setting.generation}).` : "Never purged."}</p>
      <div className="wa-settings-form">
        <label className="wa-check"><input type="checkbox" checked={!!cur.enabled} onChange={(e) => setDraft({ ...cur, enabled: e.target.checked })} /> Cache static assets on the gateways</label>
        <label className="cs-field">TTL (seconds)<input type="number" min={30} max={2592000} value={cur.ttl_s} onChange={(e) => setDraft({ ...cur, ttl_s: e.target.value })} /></label>
        <label className="cs-field wa-ext">Extensions<textarea rows={2} value={cur.extensions} onChange={(e) => setDraft({ ...cur, extensions: e.target.value })} /></label>
      </div>
      <div className="wa-settings-actions">
        <button type="button" className="cs-btn cs-btn-primary" disabled={!dirty || busy} onClick={save}>{busy ? "Saving…" : "Save"}</button>
        <button type="button" className="cs-btn" disabled={!dirty || busy} onClick={() => setDraft(null)}>Cancel</button>
        <span className="wa-spacer" />
        {!purge ? <button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={() => setPurge(true)}><LuTrash2 aria-hidden="true" /> Purge cache</button> : (
          <span className="wa-confirm">Purge every cached object of {setting.hostname} on all gateways?
            <button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={doPurge}>{busy ? "Purging…" : "Purge"}</button>
            <button type="button" className="cs-btn" disabled={busy} onClick={() => setPurge(false)}>Cancel</button></span>
        )}
      </div>
    </div>
  );
}

export function CacheView({ d, series, onFilter, onBlock, empty, siteId, onSiteChange, onReload, onMessage, onDetail, onMetric }) {
  const k = d.kpis; const pv = d.previous || {};
  const open = opener(onMetric);
  const top = d.top || {};
  const settings = d.cache_settings || [];
  const selected = d.site_cache || null;
  const bytesSeries = useMemo(() => series.map((p) => ({ ...p, bytes_uncached: Math.max(0, (p.bytes_out || 0) - (p.bytes_cached || 0)) })), [series]);
  return (
    <>
      <div className="wa-kpis">
        <Kpi unfiltered={!!d.filter} id="hitrate" label="Cache hit rate" cur={k.cache_hit_rate} prev={pv.cache_hit_rate} fmt={fmtPct} spark={series} sparkKey="served_cache" onOpen={open('hitrate', "Cache hit rate")} />
        <Kpi unfiltered={!!d.filter} id="cached" label="Cached requests" cur={k.served_cache} prev={pv.served_cache} spark={series} sparkKey="served_cache" onOpen={open('cached', "Cached requests")} />
        <Kpi unfiltered={!!d.filter} id="uncached" label="Uncached requests" cur={k.served_origin} prev={pv.served_origin} spark={series} sparkKey="served_origin" onOpen={open('uncached', "Uncached requests")} />
        <Kpi unfiltered={!!d.filter} id="bw-cache" label="Bandwidth from cache" cur={k.bytes_cached} prev={pv.bytes_cached} fmt={fmtBytes} spark={series} sparkKey="bytes_cached" onOpen={open('bw-cache', "Bandwidth from cache")} />
        <Kpi unfiltered={!!d.filter} id="bw-total" label="Total data transfer" cur={k.bytes_out} prev={pv.bytes_out} fmt={fmtBytes} spark={series} sparkKey="bytes_out" onOpen={open('bw-total', "Total data transfer")} />
        <Kpi unfiltered={!!d.filter} id="bw-saved" label="Bandwidth saved" cur={k.bandwidth_saved_pct} prev={pv.bandwidth_saved_pct} fmt={fmtPct} spark={series} sparkKey="bytes_cached" onOpen={open('bw-saved', "Bandwidth saved")} />
      </div>
      {!d.capabilities?.cache && (
        <div className="cs-msg wv-warn" role="status">No site caches static assets yet, so every proxied request is "Dynamic". Turn the cache on per site below (pick a site) — hits, misses, expiries, revalidations and bypasses then come from the gateways' real nginx cache.</div>
      )}
      <div className="wa-grid">
        <ChartCard title="Requests by cache status" empty={empty}
          legend={CACHE_KEYS.filter(([kk]) => k[kk]).map(([kk, n]) => ({ name: n, value: fmtNum(k[kk]), color: colorAt(CACHE_KEYS.findIndex((x) => x[0] === kk)) }))}>
          <BarChart data={series} margin={{ top: 8, right: 12, bottom: 0, left: -10 }}>
            {grid}{xaxis}<YAxis tick={AX} allowDecimals={false} /><Tooltip contentStyle={TIP} cursor={{ fill: "var(--sunken)" }} />
            {CACHE_KEYS.map(([kk, n], i) => <Bar isAnimationActive={false} key={kk} stackId="c" dataKey={kk} name={n} fill={colorAt(i)} />)}
          </BarChart>
        </ChartCard>
        <ChartCard title="Cached vs uncached requests" empty={empty}
          legend={[{ name: "Cached", value: fmtNum(k.served_cache), color: colorAt(1) }, { name: "Uncached", value: fmtNum(k.served_origin), color: colorAt(0) }]}>
          <BarChart data={series} margin={{ top: 8, right: 12, bottom: 0, left: -10 }}>
            {grid}{xaxis}<YAxis tick={AX} allowDecimals={false} /><Tooltip contentStyle={TIP} cursor={{ fill: "var(--sunken)" }} />
            <Bar isAnimationActive={false} stackId="u" dataKey="served_cache" name="Cached" fill={colorAt(1)} />
            <Bar isAnimationActive={false} stackId="u" dataKey="served_origin" name="Uncached" fill={colorAt(0)} />
          </BarChart>
        </ChartCard>
        <ChartCard title="Data transfer: cached vs uncached" empty={empty}
          legend={[{ name: "Cached", value: fmtBytes(k.bytes_cached), color: colorAt(1) }, { name: "Uncached", value: fmtBytes(k.bytes_uncached), color: colorAt(0) }]}>
          <BarChart data={bytesSeries} margin={{ top: 8, right: 12, bottom: 0, left: 6 }}>
            {grid}{xaxis}<YAxis tick={AX} tickFormatter={fmtBytes} width={64} /><Tooltip contentStyle={TIP} formatter={(v) => fmtBytes(v)} cursor={{ fill: "var(--sunken)" }} />
            <Bar isAnimationActive={false} stackId="b" dataKey="bytes_cached" name="Cached" fill={colorAt(1)} />
            <Bar isAnimationActive={false} stackId="b" dataKey="bytes_uncached" name="Uncached" fill={colorAt(0)} />
          </BarChart>
        </ChartCard>
        <BarList title="Top cached paths" dim="cached_path" rows={top.cached_path} onFilter={(dim, key, label) => onFilter("path", key, label)} onDetail={onDetail} />
        <BarList title="Top uncached paths" dim="uncached_path" rows={top.uncached_path} onFilter={(dim, key, label) => onFilter("path", key, label)} onDetail={onDetail} />
        <BarList title="Top cached content types" dim="cached_content_type" rows={top.cached_content_type} onFilter={(dim, key, label) => onFilter("content_type", key, label)} onDetail={onDetail} />
        <BarList title="Top uncached content types" dim="uncached_content_type" rows={top.uncached_content_type} onFilter={(dim, key, label) => onFilter("content_type", key, label)} onDetail={onDetail} />
        <BarList title="Top cache statuses" dim="cache" rows={top.cache} onFilter={onFilter} onDetail={onDetail} />
      </div>
      <Section title="Cache settings">
        {selected ? <CacheSettings setting={selected} onSaved={onReload} onMessage={onMessage} /> : (
          <div className="cs-card wa-settings">
            <div className="wa-chart-head"><h3><LuDatabase aria-hidden="true" /> Static-asset cache per site</h3></div>
            {settings.length === 0 ? <div className="cs-empty">No protected site yet — onboard one under WAF → Protection overview.</div> : (
              <div className="cs-table-wrap"><table className="cs-table">
                <thead><tr><th>Site</th><th>Cache</th><th className="num">TTL</th><th>Extensions</th><th>Last purge</th><th /></tr></thead>
                <tbody>{settings.map((s) => (
                  <tr key={s.id}><td>{s.hostname}</td><td><span className={`cs-badge ${s.enabled ? "cs-badge-success" : ""}`}>{s.enabled ? "on" : "off"}</span></td>
                    <td className="num">{s.ttl_s} s</td><td className="wa-ellipsis">{(s.extensions || []).join(", ")}</td>
                    <td>{s.purged_at ? formatDateTime(s.purged_at) : "never"}</td>
                    <td><button type="button" className="cs-btn" onClick={() => onSiteChange(String(s.id))}>Edit</button></td></tr>
                ))}</tbody>
              </table></div>
            )}
          </div>
        )}
      </Section>
    </>
  );
}

/* ── Origin ─────────────────────────────────────────────────────────────── */
export function OriginView({ d, series, onFilter, onBlock, empty, onDetail, onMetric }) {
  const k = d.kpis; const pv = d.previous || {};
  const open = opener(onMetric);
  const top = d.top || {};
  const CLASSES = ["2xx", "3xx", "4xx", "5xx", "failed"];
  const classSeries = useMemo(() => flatten(series, "origin_classes", CLASSES), [series]);   // eslint-disable-line react-hooks/exhaustive-deps
  const conn = useMemo(() => series.map((p) => ({ ...p, reached: Math.max(0, (p.origin_requests || 0) - (p.origin_failed || 0)) })), [series]);
  const [q, setQ] = useState("");
  const eps = (d.endpoints || []).filter((e) => !q || e.path.toLowerCase().includes(q.toLowerCase()));
  return (
    <>
      <div className="wa-kpis">
        <Kpi unfiltered={!!d.filter} id="reach" label="Origin reachability" cur={k.origin_reachability} prev={pv.origin_reachability} fmt={fmtPct} spark={conn} sparkKey="reached" onOpen={open('reach', "Origin reachability")} />
        <Kpi unfiltered={!!d.filter} id="connok" label="Connection success" cur={k.origin_connection_success} prev={pv.origin_connection_success} fmt={fmtPct} spark={conn} sparkKey="reached" onOpen={open('connok', "Connection success")} />
        <Kpi unfiltered={!!d.filter} id="p50" label="Origin response (p50)" cur={k.up_p50} prev={pv.up_p50} fmt={fmtMs} invert spark={series} sparkKey="up_p50" onOpen={open('p50', "Origin response (p50)")} />
        <Kpi unfiltered={!!d.filter} id="errrate" label="Origin error rate" cur={k.origin_error_rate} prev={pv.origin_error_rate} fmt={fmtPct} invert spark={classSeries} sparkKey="origin_classes.5xx" onOpen={open('errrate', "Origin error rate")} />
        <Kpi unfiltered={!!d.filter} id="oreq" label="Requests to origin" cur={k.origin_requests} prev={pv.origin_requests} spark={series} sparkKey="origin_requests" onOpen={open('oreq', "Requests to origin")} />
        <Kpi unfiltered={!!d.filter} id="obytes" label="Origin data transfer" cur={k.origin_bytes} prev={pv.origin_bytes} fmt={fmtBytes} spark={series} sparkKey="origin_bytes" sub="bytes received from origins" onOpen={open('obytes', "Origin data transfer")} />
      </div>
      <div className="wa-grid">
        <ChartCard title="Origin connection outcomes over time" empty={empty}
          legend={[{ name: "Reached origin", value: fmtNum(k.origin_reached), color: colorAt(0) }, { name: "Connection failed", value: fmtNum(k.origin_failed), color: colorAt(2) }]}>
          <BarChart data={conn} margin={{ top: 8, right: 12, bottom: 0, left: -10 }}>
            {grid}{xaxis}<YAxis tick={AX} allowDecimals={false} /><Tooltip contentStyle={TIP} cursor={{ fill: "var(--sunken)" }} />
            <Bar isAnimationActive={false} stackId="o" dataKey="reached" name="Reached origin" fill={colorAt(0)} />
            <Bar isAnimationActive={false} stackId="o" dataKey="origin_failed" name="Connection failed" fill={colorAt(2)} />
          </BarChart>
        </ChartCard>
        <ChartCard title="Origin connection breakdown" sub="averages per bucket" empty={empty}
          legend={[{ name: "TCP/TLS connect", value: fmtMs(k.origin_connect_ms), color: colorAt(0) }, { name: "Wait for first byte", value: fmtMs(k.origin_wait_ms), color: colorAt(1) },
            { name: "Response transfer", value: fmtMs(k.origin_transfer_ms), color: colorAt(2) }]}>
          <BarChart data={series} margin={{ top: 8, right: 12, bottom: 0, left: 0 }}>
            {grid}{xaxis}<YAxis tick={AX} tickFormatter={fmtMs} width={60} /><Tooltip contentStyle={TIP} formatter={(v) => fmtMs(v)} cursor={{ fill: "var(--sunken)" }} />
            <Bar isAnimationActive={false} stackId="t" dataKey="origin_connect_ms" name="TCP/TLS connect" fill={colorAt(0)} />
            <Bar isAnimationActive={false} stackId="t" dataKey="origin_wait_ms" name="Wait for first byte" fill={colorAt(1)} />
            <Bar isAnimationActive={false} stackId="t" dataKey="origin_transfer_ms" name="Response transfer" fill={colorAt(2)} />
          </BarChart>
        </ChartCard>
        <ChartCard title="Origin response time percentiles" empty={empty}
          legend={["p50", "p95", "p99"].map((n, i) => ({ name: n, value: fmtMs(k[`up_${n}`]), color: colorAt(i) }))}>
          <LineChart data={series} margin={{ top: 8, right: 12, bottom: 0, left: 0 }}>
            {grid}{xaxis}<YAxis tick={AX} tickFormatter={fmtMs} width={60} /><Tooltip contentStyle={TIP} formatter={(v) => fmtMs(v)} />
            {["p50", "p95", "p99"].map((n, i) => <Line isAnimationActive={false} key={n} type="monotone" dataKey={`up_${n}`} name={n} stroke={colorAt(i)} strokeWidth={2} dot={false} connectNulls />)}
          </LineChart>
        </ChartCard>
        <ChartCard title="Requests to origin over time" legend={[{ name: "Requests", value: fmtNum(k.origin_requests) }]} empty={empty}>
          <LineChart data={series} margin={{ top: 8, right: 12, bottom: 0, left: -10 }}>
            {grid}{xaxis}<YAxis tick={AX} allowDecimals={false} /><Tooltip contentStyle={TIP} />
            <Line isAnimationActive={false} type="monotone" dataKey="origin_requests" name="Requests" stroke={colorAt(0)} strokeWidth={2} dot={false} />
          </LineChart>
        </ChartCard>
        <ChartCard title="Origin status codes over time" empty={empty}
          legend={CLASSES.map((c, i) => ({ name: keyLabel("origin_status", c), value: fmtNum(sumNested(series, "origin_classes", c)), color: colorAt(i) })).filter((l) => l.value !== "0")}>
          <BarChart data={classSeries} margin={{ top: 8, right: 12, bottom: 0, left: -10 }}>
            {grid}{xaxis}<YAxis tick={AX} allowDecimals={false} /><Tooltip contentStyle={TIP} cursor={{ fill: "var(--sunken)" }} />
            {CLASSES.map((c, i) => <Bar isAnimationActive={false} key={c} stackId="s" dataKey={`origin_classes.${c}`} name={keyLabel("origin_status", c)} fill={colorAt(i)} />)}
          </BarChart>
        </ChartCard>
        <BarList title="Top paths by origin requests" dim="origin_path" rows={top.origin_path} onFilter={(dim, key, label) => onFilter("path", key, label)} onDetail={onDetail} />
        <BarList title="Top reached-origin status codes" dim="origin_status" rows={top.origin_status} onFilter={onFilter} onDetail={onDetail} />
        <BarList title="Top origin IPs" dim="origin_ip" rows={top.origin_ip} onFilter={onFilter} onDetail={onDetail} />
      </div>
      <div className="cs-card wa-table-card">
        <div className="wa-chart-head"><h3>Top endpoints</h3>
          <input type="search" className="wa-search" placeholder="Search path" aria-label="Search endpoints" value={q} onChange={(e) => setQ(e.target.value)} /></div>
        {eps.length === 0 ? <div className="cs-empty">No endpoint data in this window.</div> : (
          <div className="cs-table-wrap"><table className="cs-table wa-endpoints">
            <thead><tr><th>Path</th><th className="num">Requests</th><th className="num">To origin</th><th className="num">Origin avg</th><th className="num">Origin max</th>
              <th className="num">4xx rate</th><th className="num">5xx rate</th><th className="num">Connection failures</th><th className="num">Data</th></tr></thead>
            <tbody>{eps.map((e) => (
              <tr key={e.path}>
                <td className="wa-key"><button type="button" className="wt-link" onClick={() => onFilter("path", e.path, e.path)}>{e.path}</button></td>
                <td className="num">{fmtFull(e.requests)}</td><td className="num">{fmtFull(e.origin_requests)}</td>
                <td className="num">{fmtMs(e.origin_avg_ms)}</td><td className="num">{fmtMs(e.origin_max_ms)}</td>
                <td className="num">{fmtPct(e.s4xx_rate)}</td><td className={`num ${e.s5xx ? "wa-bad" : ""}`}>{fmtPct(e.s5xx_rate)}</td>
                <td className={`num ${e.connection_failures ? "wa-bad" : ""}`}>{fmtFull(e.connection_failures)}</td><td className="num">{fmtBytes(e.bytes_out)}</td>
              </tr>
            ))}</tbody>
          </table></div>
        )}
      </div>
    </>
  );
}

/* ── DNS ────────────────────────────────────────────────────────────────── */
const DNS_STATUS = { ok: "points at the gateway", partial: "partly at the gateway", bypass: "bypasses the gateway (origin exposed)",
  elsewhere: "points elsewhere", unresolved: "does not resolve", dns_only: "DNS only (not proxied)", no_gateway: "no gateway address known" };

export function DnsView({ d, onFilter }) {
  const k = d.kpis || {};
  const statuses = d.check_statuses || [];
  const series = useMemo(() => (d.checks_series || []).map((p) => ({ ...p, label: new Date(p.t).toLocaleString("en-IN", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", hourCycle: "h23" }) })), [d]);
  return (
    <>
      <div className="cs-msg wa-info" role="note">{d.note}</div>
      <div className="wa-kpis">
        <Kpi id="records" label="Proxy records" value={fmtFull(k.records)} sub={`${fmtFull(k.proxied)} proxied through the WAF`} />
        <Kpi id="ok" label="Pointing at the gateway" value={fmtFull(k.ok)} sub="latest DNS check: ok" />
        <Kpi id="failing" label="Failing names" value={fmtFull(k.failing)} sub="latest check not ok" />
        <Kpi id="checks" label="DNS checks in window" value={fmtFull(k.checks)} sub={k.checks ? undefined : "run a check under WAF → Proxy to start the history"} />
        <Kpi id="unchecked" label="Never checked" value={fmtFull(k.unchecked)} />
      </div>
      <div className="wa-grid">
        <ChartCard title="DNS check results over time" empty={series.length === 0 || !k.checks ? "No DNS checks in this window — WAF → Proxy → Check DNS writes the history." : null}
          legend={statuses.map((s, i) => ({ name: s, value: fmtNum(sum(series, s)), color: colorAt(i) }))}>
          <BarChart data={series} margin={{ top: 8, right: 12, bottom: 0, left: -10 }}>
            {grid}{xaxis}<YAxis tick={AX} allowDecimals={false} /><Tooltip contentStyle={TIP} cursor={{ fill: "var(--sunken)" }} />
            {statuses.map((s, i) => <Bar isAnimationActive={false} key={s} stackId="d" dataKey={s} name={s} fill={colorAt(i)} />)}
          </BarChart>
        </ChartCard>
        <BarList title="Query names seen (Host header)" dim="host" rows={d.hosts_seen} onFilter={onFilter} sub="requests through the gateways in the window" />
        <BarList title="Records by type" dim="record_type" rows={d.by_type} emptyText="No proxy records yet." />
        <BarList title="Records by TTL" dim="ttl" rows={d.by_ttl} emptyText="No proxy records yet." />
        <BarList title="Proxied vs DNS only" dim="proxied" rows={d.by_proxied} />
        <BarList title="Answers by IP version" dim="ip_version" rows={d.ip_versions} emptyText="No resolved answers yet — run a DNS check." />
        <BarList title="Top failing names" dim="failing_name" rows={d.failing_names} emptyText="No failing check in this window." />
      </div>
      <div className="cs-card wa-table-card">
        <div className="wa-chart-head"><h3>Proxy records and their DNS state</h3></div>
        {(d.records || []).length === 0 ? <div className="cs-empty">No proxy records — add hosts under WAF → Proxy.</div> : (
          <div className="cs-table-wrap"><table className="cs-table">
            <thead><tr><th>Name</th><th>Type</th><th>Content</th><th>TTL</th><th>Proxied</th><th>DNS check</th><th>Answer</th><th>Checked</th></tr></thead>
            <tbody>{d.records.map((r) => (
              <tr key={r.id}><td className="wa-key">{r.name}</td><td>{r.record_type}</td><td className="wa-key">{r.content}</td><td>{r.ttl}</td>
                <td>{r.proxied ? "yes" : "DNS only"}</td>
                <td><span className={`cs-badge ${r.dns_status === "ok" ? "cs-badge-success" : r.dns_status ? (r.dns_status === "dns_only" ? "" : "cs-badge-danger") : ""}`}>{r.dns_status || "unchecked"}</span> <span className="cs-sub">{DNS_STATUS[r.dns_status] || ""}</span></td>
                <td className="wa-key">{(r.dns_answer || []).join(", ") || "—"}</td><td>{r.dns_checked_at ? formatDateTime(r.dns_checked_at) : "never"}</td></tr>
            ))}</tbody>
          </table></div>
        )}
      </div>
      <div className="cs-card wa-table-card">
        <div className="wa-chart-head"><h3>DNS provider sync history</h3><span className="cs-sub">"point to gateway" applies at GoDaddy / Hostinger / Cloudflare</span></div>
        {(d.provider_changes || []).length === 0 ? <div className="cs-empty">No provider sync yet — connect a provider under WAF → Proxy → DNS providers.</div> : (
          <div className="cs-table-wrap"><table className="cs-table">
            <thead><tr><th>When</th><th>Provider</th><th>Zone</th><th className="num">Records</th><th>Status</th><th>By</th><th>Reverted</th></tr></thead>
            <tbody>{d.provider_changes.map((c) => (
              <tr key={c.id}><td>{formatDateTime(c.applied_at)}</td><td>{c.provider}</td><td>{c.zone}</td><td className="num">{c.changes}</td>
                <td><span className={`cs-badge ${c.status === "applied" ? "cs-badge-success" : c.status === "failed" ? "cs-badge-danger" : ""}`}>{c.status}</span>{c.error ? <span className="cs-sub"> {c.error}</span> : null}</td>
                <td>{c.applied_by || "—"}</td><td>{c.reverted_at ? formatDateTime(c.reverted_at) : "—"}</td></tr>
            ))}</tbody>
          </table></div>
        )}
      </div>
    </>
  );
}
