import React, { useCallback, useEffect, useMemo, useState } from "react";
import { geoNaturalEarth1, geoPath } from "d3-geo";
import { feature } from "topojson-client";
import topo from "world-atlas/countries-110m.json";

import api from "../api/api";
import ISO_NUMERIC from "../Waf/countryNumeric";
import { countryName } from "../Waf/ListEditor";
import { fmtMs, fmtNum } from "./apmFormat";

/* v9.14.0 - APM, Geography: the average time of requests per country as a coloured map, or the share
   of requests that broke on the network; the table under it says the same in numbers. */

const COUNTRIES = feature(topo, topo.objects.countries).features;
const W = 960;
const H = 470;
const NUM_TO_ALPHA = Object.fromEntries(Object.entries(ISO_NUMERIC).map(([a, n]) => [n, a]));
const BAND_LABEL = { fast: "fast", slow: "slow", very_slow: "very slow", none: "no time" };
const errText = (e) => e?.response?.data?.detail || e?.message || "the request failed";

export function breakBand(c, legend) {
  if (!c || !c.requests) return "none";
  if (c.break_high) return "very_slow";
  return c.break_pct >= (legend?.break_high_pct || 5) / 2 ? "slow" : "fast";
}

export default function ApmGeo({ hours, tick, onCountry }) {
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const [metric, setMetric] = useState("time");     // time | breaks
  const [hover, setHover] = useState(null);
  const load = useCallback(() => {
    api.get("/apm/geo", { params: { hours }, skipGlobalLoader: true }).then((r) => { setD(r.data?.data || null); setErr(null); }).catch((e) => setErr(errText(e)));
  }, [hours]);
  useEffect(() => { load(); }, [load, tick]);
  const paths = useMemo(() => {
    const gp = geoPath(geoNaturalEarth1().fitExtent([[4, 4], [W - 4, H - 4]], { type: "Sphere" }));
    return COUNTRIES.map((f) => ({ id: String(f.id), alpha: NUM_TO_ALPHA[String(f.id)], name: f.properties?.name, d: gp(f) }));
  }, []);
  if (err) return <div className="cs-msg cs-msg-err" role="alert">{err}</div>;
  if (!d) return <div className="cs-sub" role="status">Loading the countries...</div>;
  const by = Object.fromEntries((d.countries || []).map((c) => [c.country, c]));
  const bandOf = (c) => (metric === "time" ? (c ? c.band : "none") : breakBand(c, d.legend));
  const say = (c, name) => (!c ? `${name}: no request`
    : metric === "time" ? `${name}: ${fmtMs(c.avg_ms)} on average, ${fmtNum(c.requests)} requests (${BAND_LABEL[c.band]})`
      : `${name}: ${c.break_pct} % broke on the network (${fmtNum(c.breaks)} of ${fmtNum(c.requests)})${c.break_high ? " - high" : ""}`);
  const L = d.legend || {};
  return (
    <div className="apm-geo" data-testid="apm-geo">
      <div className="cs-card">
        <div className="apm-geo-head">
          <h3>Requests by country</h3>
          <div className="apm-geo-seg" role="group" aria-label="What the colour shows">
            <button type="button" className={metric === "time" ? "on" : ""} aria-pressed={metric === "time"} onClick={() => setMetric("time")}>Time taken</button>
            <button type="button" className={metric === "breaks" ? "on" : ""} aria-pressed={metric === "breaks"} onClick={() => setMetric("breaks")}>Network breaks</button>
          </div>
        </div>
        {d.requests === 0 ? <div className="cs-empty">{d.empty_why}</div> : (<>
          <p className="cs-sub">{fmtNum(d.requests)} requests in this window, from {d.source}. {fmtNum(d.breaks)} ({d.break_pct} %) broke on the network:
            the visitor's connection closed before the answer arrived (status {(L.break_statuses || []).join(" and ")}).</p>
          <div className="apm-geo-map">
            <svg viewBox={`0 0 ${W} ${H}`} role="img" preserveAspectRatio="xMidYMid meet"
              aria-label={metric === "time" ? "World map: average request time by country" : "World map: share of requests that broke on the network, by country"}>
              {paths.map((p) => {
                const c = p.alpha ? by[p.alpha] : null;
                const nm = p.alpha ? countryName(p.alpha) : p.name;
                return (
                  <path key={p.id + (p.name || "")} d={p.d} className={`apm-geo-c apm-geo-${bandOf(c)} ${c && onCountry ? "apm-geo-click" : ""}`}
                    onMouseEnter={() => setHover(say(c, nm))} onMouseLeave={() => setHover(null)}
                    onClick={c && onCountry ? () => onCountry(p.alpha) : undefined}><title>{say(c, nm)}</title></path>);
              })}
            </svg>
          </div>
          <div className="apm-geo-foot">
            <span className="apm-geo-legend">
              {metric === "time" ? (<>
                <span><i className="apm-geo-sw apm-geo-fast" aria-hidden="true" />fast: under {fmtMs(L.fast_below_ms)}</span>
                <span><i className="apm-geo-sw apm-geo-slow" aria-hidden="true" />slow: up to {fmtMs(L.very_slow_from_ms)}</span>
                <span><i className="apm-geo-sw apm-geo-very_slow" aria-hidden="true" />very slow: {fmtMs(L.very_slow_from_ms)} or more</span>
              </>) : (<>
                <span><i className="apm-geo-sw apm-geo-fast" aria-hidden="true" />few breaks</span>
                <span><i className="apm-geo-sw apm-geo-slow" aria-hidden="true" />some: {(L.break_high_pct || 5) / 2} % or more</span>
                <span><i className="apm-geo-sw apm-geo-very_slow" aria-hidden="true" />high: {L.break_high_pct} % or more and far above the others</span>
              </>)}
              <span><i className="apm-geo-sw apm-geo-none" aria-hidden="true" />no request</span>
            </span>
            <span className="cs-sub" role="status">{hover || "Point at a country; the table under the map has every number."}</span>
          </div>
        </>)}
      </div>
      {(d.findings || []).length > 0 && (
        <div className="cs-card">
          <h3>What stands out</h3>
          <ul className="apm-geo-find">{d.findings.map((f, i) => (
            <li key={`${f.country}-${f.kind}-${i}`}><span className={`cs-badge ${f.kind === "network" ? "cs-badge-danger" : "cs-badge-warning"}`}>{f.kind === "network" ? "network" : "slow"}</span> {f.text.replace(` ${f.country} `, ` ${countryName(f.country)} `)}</li>))}</ul>
        </div>)}
      {d.requests > 0 && (
        <div className="cs-card">
          <h3>Every country</h3>
          <div className="cs-table-wrap"><table className="cs-table">
            <thead><tr><th scope="col">Country</th><th scope="col" className="apm-num">Requests</th><th scope="col" className="apm-num">Visitors</th>
              <th scope="col" className="apm-num">Average</th><th scope="col" className="apm-num">95 of 100 within</th><th scope="col">Speed</th>
              <th scope="col" className="apm-num">Network breaks</th><th scope="col" className="apm-num">Failed (5xx)</th><th scope="col" className="apm-num">DNS + connect in the browser</th></tr></thead>
            <tbody>{[...d.countries, ...(d.unknown ? [{ ...d.unknown, country: null }] : [])].map((c) => (
              <tr key={c.country || "unknown"}>
                <th scope="row">{c.country ? (onCountry ? <button type="button" className="apm-link" onClick={() => onCountry(c.country)} aria-label={`Requests from ${countryName(c.country)}`}>{countryName(c.country)}</button> : countryName(c.country)) : <span className="cs-sub">country not known</span>}</th>
                <td className="apm-num">{fmtNum(c.requests)}</td><td className="apm-num">{fmtNum(c.visitors)}</td>
                <td className="apm-num">{fmtMs(c.avg_ms)}</td><td className="apm-num">{fmtMs(c.p95_ms)}</td>
                <td><span className={`cs-badge ${c.band === "fast" ? "cs-badge-success" : c.band === "slow" ? "cs-badge-warning" : c.band === "very_slow" ? "cs-badge-danger" : "cs-badge-neutral"}`}>{BAND_LABEL[c.band]}</span></td>
                <td className="apm-num">{c.break_pct} % <span className="cs-sub">({fmtNum(c.breaks)})</span>{c.break_high && <span className="cs-badge cs-badge-danger apm-geo-high">high</span>}</td>
                <td className="apm-num">{fmtNum(c.errors_5xx)}</td>
                <td className="apm-num">{c.browser_network_ms == null ? <span className="cs-sub">no browser times</span> : fmtMs(c.browser_network_ms)}</td>
              </tr>))}</tbody>
          </table></div>
          <p className="cs-sub">A network break is a request that ended because the connection between the visitor and the site broke, not because the
            application failed. A high share for one country, with a normal share elsewhere, points at the route to that country. The last column comes
            from the browser script (APM, Browser).</p>
        </div>)}
    </div>);
}
