import React from "react";

import { fmtMs, fmtNum, fmtPct } from "./apmFormat";

const GROUP_LABEL = {
  india: "India", asia: "Asia (excl. India)", europe: "Europe", north_america: "North America",
  south_america: "South America", africa: "Africa", oceania: "Oceania", antarctica: "Antarctica",
  internal: "Internal", unknown: "Unknown",
};

let names = null;
/** "IN" → "India" (the browser's own country names); the code itself when unavailable. */
export function countryName(cc) {
  if (!cc) return "";
  try {
    if (!names && typeof Intl !== "undefined" && Intl.DisplayNames) names = new Intl.DisplayNames(["en"], { type: "region" });
    return (names && names.of(String(cc).toUpperCase())) || cc;
  } catch {
    return cc;
  }
}

/** label of a region filter value ("g:europe" / "c:IN") */
export function regionLabel(key) {
  if (!key) return "All regions";
  const [kind, val] = String(key).split(":");
  return kind === "g" ? (GROUP_LABEL[val] || val) : `${countryName(val)} (${val})`;
}

/** small "IN · India" / "Internal" tag next to a client IP */
export function RegionTag({ r }) {
  if (!r) return null;
  if (r.country) return <span className="cs-sub" title={GROUP_LABEL[r.region] || ""}>{r.country}</span>;
  if (r.region === "internal") return <span className="cs-sub">internal</span>;
  return null;
}

/** Region filter for the page header: region groups, then the countries seen in the window. */
export function RegionSelect({ value, onChange, regions }) {
  const groups = regions?.groups || [];
  const countries = regions?.countries || [];
  const known = new Set([...groups.map((g) => g.key), ...countries.map((c) => c.key)]);
  return (
    <select aria-label="Client region" value={value} onChange={(e) => onChange(e.target.value)}>
      <option value="">All regions</option>
      <optgroup label="Regions">
        {groups.map((g) => <option key={g.key} value={g.key}>{g.label} · {fmtNum(g.requests)} req</option>)}
        {value && value.startsWith("g:") && !known.has(value) && <option value={value}>{regionLabel(value)}</option>}
      </optgroup>
      {(countries.length > 0 || (value && value.startsWith("c:"))) && (
        <optgroup label="Countries">
          {countries.map((c) => <option key={c.key} value={c.key}>{countryName(c.label)} ({c.label})</option>)}
          {value && value.startsWith("c:") && !known.has(value) && <option value={value}>{regionLabel(value)}</option>}
        </optgroup>
      )}
    </select>
  );
}

/** Overview card: p50 / p95 / error rate per region (and the top countries), click a row to filter. */
export function RegionTable({ regions, value, onSelect }) {
  const groups = regions?.groups || [];
  const countries = (regions?.countries || []).slice(0, 12);
  const row = (x, isCountry) => (
    <tr key={x.key} className={`apm-row${value === x.key ? " sel" : ""}`} tabIndex={0} aria-selected={value === x.key}
      onClick={() => onSelect(value === x.key ? "" : x.key)}
      onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onSelect(value === x.key ? "" : x.key); } }}>
      <td>{isCountry ? <>{countryName(x.label)} <span className="cs-sub">{x.label} · {x.group}</span></> : <b>{x.label}</b>}</td>
      <td className="apm-num">{fmtNum(x.requests)}<div className="cs-sub">{fmtPct(x.share_pct, 0)}</div></td>
      <td className="apm-num">{fmtMs(x.p50_ms)}</td>
      <td className="apm-num">{fmtMs(x.p95_ms)}</td>
      <td className="apm-num">{fmtMs(x.avg_ms)}</td>
      <td className={`apm-num ${(x.error_pct || 0) >= 1 ? "apm-bad" : ""}`}>{fmtPct(x.error_pct, 2)}</td>
      <td className="apm-num">{x.apdex ?? "—"}</td>
    </tr>
  );
  return (
    <div className="cs-card">
      <h2>Response time by client region <small>{regions ? regions.note : "loading…"} Click a row to filter the page.</small></h2>
      {!groups.length ? <div className="cs-empty">No client addresses in this window. Regions come from the client IP of the
        request samples (or the WAF gateway's records).</div> : (
        <div className="cs-table-wrap"><table className="cs-table apm-regions">
          <thead><tr><th>Region</th><th className="apm-num">Requests</th><th className="apm-num">p50</th><th className="apm-num">p95</th>
            <th className="apm-num">Avg</th><th className="apm-num">5xx</th><th className="apm-num">Apdex</th></tr></thead>
          <tbody>{groups.map((g) => row(g, false))}</tbody>
          {countries.length > 0 && <tbody>
            <tr><td colSpan={7} className="cs-sub"><b>Countries</b></td></tr>
            {countries.map((c) => row(c, true))}
          </tbody>}
        </table></div>
      )}
      {regions?.unresolved_ips > 0 && (
        <p className="apm-region-note">{regions.unresolved_ips} client address{regions.unresolved_ips === 1 ? " is" : "es are"} not
          resolved to a country yet (shown as Unknown){regions.geo?.database ? "" : regions.geo?.online
            ? " — they resolve over the next refreshes via the online lookup; set GEOIP_DB_PATH to a MaxMind GeoLite2-City database for instant, offline lookups"
            : " — online lookup is off (APM_GEO_ONLINE=false): set GEOIP_DB_PATH to a MaxMind GeoLite2-City database"}.</p>
      )}
      <p className="apm-region-note">Private and internal addresses are grouped as Internal. Region figures are computed from the
        request samples (weighted), so they are estimates; the page totals without a region come from the exact per-minute counts.</p>
    </div>
  );
}
