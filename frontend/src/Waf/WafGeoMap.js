/**
 * WafGeoMap — choropleth of requests by country for the Visitors dashboard.
 * Offline: world-atlas countries-110m (bundled), d3-geo projection, topojson-client;
 * the same stack as Xdr/WorldMap.js, so it works air-gapped. Click a country → filter.
 */
import React, { useMemo, useState } from "react";
import { geoNaturalEarth1, geoPath } from "d3-geo";
import { feature } from "topojson-client";
import topo from "world-atlas/countries-110m.json";

import ISO_NUMERIC from "./countryNumeric";
import { countryName } from "./ListEditor";
import { fmtFull } from "./WafAnalyticsParts";

const COUNTRIES = feature(topo, topo.objects.countries).features;
const W = 960;
const H = 470;
const NUM_TO_ALPHA = Object.fromEntries(Object.entries(ISO_NUMERIC).map(([a, n]) => [n, a]));

/** 5 shades for a log scale (0 → none, then quintiles of log counts) */
export function shade(count, max) {
  if (!count || !max) return 0;
  const v = Math.log10(1 + count) / Math.log10(1 + max);
  return Math.min(5, Math.max(1, Math.ceil(v * 5)));
}

export default function WafGeoMap({ rows = [], onPick, label = "Requests" }) {
  const [hover, setHover] = useState(null);
  const counts = useMemo(() => Object.fromEntries(rows.filter((r) => r.key && r.key !== "??").map((r) => [r.key.toUpperCase(), Number(r.count) || 0])), [rows]);
  const max = useMemo(() => Math.max(0, ...Object.values(counts)), [counts]);
  const { paths } = useMemo(() => {
    const proj = geoNaturalEarth1().fitExtent([[4, 4], [W - 4, H - 4]], { type: "Sphere" });
    const gp = geoPath(proj);
    return { paths: COUNTRIES.map((f) => ({ id: String(f.id), alpha: NUM_TO_ALPHA[String(f.id)], name: f.properties?.name, d: gp(f) })) };
  }, []);
  const unknown = rows.find((r) => r.key === "??");
  return (
    <div className="wa-map">
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label={`World map: ${label.toLowerCase()} by country`} preserveAspectRatio="xMidYMid meet">
        {paths.map((p) => {
          const n = p.alpha ? counts[p.alpha] || 0 : 0;
          const s = shade(n, max);
          return (
            <path key={p.id + (p.name || "")} d={p.d} className={`wa-map-c wa-map-s${s} ${onPick && n ? "wa-map-click" : ""}`}
              onMouseEnter={() => setHover({ alpha: p.alpha, name: p.alpha ? countryName(p.alpha) : p.name, n })}
              onMouseLeave={() => setHover(null)}
              onClick={onPick && n && p.alpha ? () => onPick("country", p.alpha, countryName(p.alpha)) : undefined}>
              <title>{`${p.alpha ? countryName(p.alpha) : p.name}: ${fmtFull(n)} ${label.toLowerCase()}`}</title>
            </path>
          );
        })}
      </svg>
      <div className="wa-map-foot">
        <span className="wa-map-legend" aria-hidden="true">
          {[1, 2, 3, 4, 5].map((s) => <span key={s} className={`wa-map-swatch wa-map-s${s}`} />)} fewer → more
        </span>
        <span className="cs-sub" role="status">
          {hover ? `${hover.name}: ${fmtFull(hover.n)} ${label.toLowerCase()}` : unknown ? `${fmtFull(unknown.count)} without a country (no GeoIP match)` : "Hover a country; click to filter."}
        </span>
      </div>
    </div>
  );
}
