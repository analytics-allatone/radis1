import React, { useEffect, useRef } from "react";
import L from "leaflet";
import "leaflet/dist/leaflet.css";
import "./GeoMap.css";

/**
 * GeoMap — the Google-Maps-style live map: real tile layers with deep zoom
 * (street level, z19) and switchable views, with the XDR connection arcs,
 * site beacons and remote endpoints drawn on top.
 *
 * Each view is a chain of keyless tile providers (usage policies respected,
 * attribution shown on-map). When a provider fails (most tiles error, none
 * load) the map switches to the next one by itself and reports it through
 * `onFallback`; when the chain is exhausted `onTileTrouble` lets the page fall
 * back to the bundled offline map. Why v8.7's layers failed:
 *   Streets  tile.openstreetmap.org answers 403 "Referer is required" when no
 *            Referer is sent — the API sent `Referrer-Policy: same-origin`
 *            (fixed in src/main.py; the layer also sets referrerPolicy).
 *   Dark     CARTO basemaps (basemaps.cartocdn.com) require an API key since
 *            Aug 2026 and stamp "API KEY REQUIRED" on keyless tiles — Dark now
 *            uses Esri's Dark Gray Canvas, with OSM in a darkened style behind it.
 */
const REF = "strict-origin-when-cross-origin";
const ESRI = "https://server.arcgisonline.com/ArcGIS/rest/services";
export const PROVIDERS = {
  Streets: [
    { id: "osm", label: "OpenStreetMap", url: "https://tile.openstreetmap.org/{z}/{x}/{y}.png",
      options: { maxZoom: 19, attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors' } },
    { id: "esri-streets", label: "Esri World Street Map", url: `${ESRI}/World_Street_Map/MapServer/tile/{z}/{y}/{x}`,
      options: { maxZoom: 19, attribution: "Tiles &copy; Esri — Esri, HERE, Garmin, &copy; OpenStreetMap contributors" } },
  ],
  Satellite: [
    { id: "esri-imagery", label: "Esri World Imagery", url: `${ESRI}/World_Imagery/MapServer/tile/{z}/{y}/{x}`,
      options: { maxZoom: 19, attribution: "Tiles &copy; Esri — Source: Esri, Maxar, Earthstar Geographics" } },
  ],
  Dark: [
    { id: "esri-dark", label: "Esri Dark Gray Canvas", url: `${ESRI}/Canvas/World_Dark_Gray_Base/MapServer/tile/{z}/{y}/{x}`,
      options: { maxZoom: 16, attribution: "Tiles &copy; Esri — Esri, HERE, Garmin, &copy; OpenStreetMap contributors" } },
    { id: "osm-dark", label: "OpenStreetMap (dark style)", url: "https://tile.openstreetmap.org/{z}/{x}/{y}.png",
      className: "gm-darkify",
      options: { maxZoom: 19, attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors' } },
  ],
  Terrain: [
    { id: "opentopomap", label: "OpenTopoMap", url: "https://{s}.tile.opentopomap.org/{z}/{x}/{y}.png",
      options: { maxZoom: 17, subdomains: "abc", attribution: "&copy; OpenStreetMap contributors, SRTM — style &copy; OpenTopoMap (CC-BY-SA)" } },
    { id: "esri-topo", label: "Esri World Topographic", url: `${ESRI}/World_Topo_Map/MapServer/tile/{z}/{y}/{x}`,
      options: { maxZoom: 19, attribution: "Tiles &copy; Esri — Esri, HERE, Garmin, FAO, NOAA, USGS, &copy; OpenStreetMap contributors" } },
  ],
};
const VIEWS = PROVIDERS;

/** Is this tile layer failing? Decided on the first tiles: several errors and
    nothing loaded, or errors clearly dominating. */
export function layerFailing(loads, errors) {
  if (errors >= 4 && loads === 0) return true;
  return errors >= 12 && errors > loads * 3;
}

function fmtBytes(n) {
  if (!n) return "0 B";
  const u = ["B", "KB", "MB", "GB", "TB"]; let v = Number(n); let i = 0;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i += 1; }
  return `${v >= 100 ? Math.round(v) : v.toFixed(1)} ${u[i]}`;
}

/** Quadratic-bezier points between two lat/lngs, bulged toward the pole,
    so connections read as flight-path arcs instead of straight rules. */
function arcPoints(a, b, steps = 48) {
  const [lat1, lng1] = a; const [lat2, lng2] = b;
  // handle antimeridian the cheap way: take the shorter longitudinal path
  let dl = lng2 - lng1;
  if (dl > 180) dl -= 360;
  if (dl < -180) dl += 360;
  const mLat = (lat1 + lat2) / 2 + Math.min(28, Math.max(8, Math.abs(dl) * 0.18));
  const mLng = lng1 + dl / 2;
  const pts = [];
  for (let i = 0; i <= steps; i += 1) {
    const t = i / steps;
    const lat = (1 - t) ** 2 * lat1 + 2 * (1 - t) * t * mLat + t ** 2 * lat2;
    const lng = (1 - t) ** 2 * lng1 + 2 * (1 - t) * t * mLng + t ** 2 * (lng1 + dl);
    pts.push([lat, lng]);
  }
  return pts;
}

const TONE = { inbound: "#0ea5b7", outbound: "#8b7cf6", denied: "#e5484d" };

export default function GeoMap({ arcs = [], hq, view = "Streets", height = 520,
                                 maxArcs = 120, onTileTrouble, onFallback, onArcClick }) {
  const boxRef = useRef(null);
  const mapRef = useRef(null);     // { map, base, overlay }
  const troubleRef = useRef(onTileTrouble);
  troubleRef.current = onTileTrouble;
  const fallbackRef = useRef(onFallback);
  fallbackRef.current = onFallback;
  const clickRef = useRef(onArcClick);
  clickRef.current = onArcClick;

  // create the map once
  useEffect(() => {
    const map = L.map(boxRef.current, {
      center: [20, 10], zoom: 2, minZoom: 2, worldCopyJump: true,
      zoomControl: true, attributionControl: true,
    });
    const overlay = L.layerGroup().addTo(map);
    mapRef.current = { map, base: null, overlay, errs: 0 };
    return () => { map.remove(); mapRef.current = null; };
  }, []);

  // base layer follows the chosen view; a failing provider hands over to the next one
  useEffect(() => {
    const m = mapRef.current;
    if (!m) return undefined;
    const chain = VIEWS[view] || VIEWS.Streets;
    let idx = 0;
    let cancelled = false;
    const mount = () => {
      const spec = chain[idx];
      if (m.base) m.map.removeLayer(m.base);
      let loads = 0; let errors = 0;
      const layer = L.tileLayer(spec.url, { ...spec.options, referrerPolicy: REF, crossOrigin: false,
                                            className: spec.className || "" });
      layer.on("tileload", () => { loads += 1; });
      layer.on("tileerror", () => {
        errors += 1;
        if (cancelled || m.base !== layer || !layerFailing(loads, errors)) return;
        if (idx + 1 < chain.length) {
          const from = spec.label;
          idx += 1;
          mount();
          if (fallbackRef.current) fallbackRef.current({ view, from, to: chain[idx].label });
        } else if (troubleRef.current) {
          cancelled = true;
          troubleRef.current({ view, from: spec.label });
        }
      });
      m.base = layer.addTo(m.map);
      m.provider = spec.id;
      const mz = spec.options.maxZoom || 19;
      m.map.setMaxZoom(mz);
      if (m.map.getZoom() > mz) m.map.setZoom(mz);
    };
    mount();
    return () => { cancelled = true; };
  }, [view]);

  // overlay follows the data
  useEffect(() => {
    const m = mapRef.current;
    if (!m) return;
    m.overlay.clearLayers();

    const hqLL = hq && Number.isFinite(hq.lat) ? [hq.lat, hq.lng] : null;
    const bounds = [];

    if (hqLL) {
      bounds.push(hqLL);
      L.circleMarker(hqLL, { radius: 7, color: "#f5a623", weight: 2,
                             fillColor: "#f5a623", fillOpacity: 0.85 })
        .bindTooltip(`<b>${hq.label || "HQ"}</b><br>local site`, { className: "gm-tip" })
        .addTo(m.overlay);
    }

    [...arcs]
      .sort((x, y) => (y.count || 0) - (x.count || 0))
      .slice(0, maxArcs)
      .forEach((a) => {
        if (!Number.isFinite(a.lat) || !Number.isFinite(a.lng)) return;
        const local = Number.isFinite(a.local_lat) && Number.isFinite(a.local_lng)
          ? [a.local_lat, a.local_lng] : hqLL;
        const remote = [a.lat, a.lng];
        bounds.push(remote);
        const denied = (a.denied || 0) > 0 && a.denied >= (a.count || 1) / 2;
        const blocked = a.blocked && a.blocked.applies;
        const tone = denied || blocked ? TONE.denied : TONE[a.direction] || TONE.outbound;
        const weight = Math.min(4, 1 + Math.log10(1 + (a.count || 1)));

        if (local) {
          L.polyline(arcPoints(local, remote), {
            color: tone, weight, opacity: 0.65, className: blocked ? "gm-arc gm-arc-blocked" : "gm-arc",
          }).addTo(m.overlay);
        }
        L.circleMarker(remote, { radius: 4 + Math.min(4, Math.log10(1 + (a.count || 1)) * 2),
                                 color: tone, weight: 1.5, fillColor: tone, fillOpacity: 0.7 })
          .bindTooltip(
            `<b>${a.remote_ip}</b><br>` +
            `${[a.city, a.country].filter(Boolean).join(", ") || "unlocated"}<br>` +
            `${a.direction} · ${a.count}× · ${fmtBytes(a.bytes)}` +
            (a.denied ? `<br><span class="gm-tip-deny">${a.denied} denied</span>` : "") +
            (a.blocked ? `<br><span class="gm-tip-deny">blocked ${a.blocked.direction}` +
              `${a.blocked.dropped ? ` · ${a.blocked.dropped} dropped` : ""}</span>` : "") +
            "<br><i>click to drill down</i>",
            { className: "gm-tip", sticky: true })
          .on("click", () => { if (clickRef.current) clickRef.current(a); })
          .addTo(m.overlay);
      });

    if (bounds.length > 1 && m.map.getZoom() <= 3) {
      m.map.fitBounds(bounds, { padding: [34, 34], maxZoom: 6 });
    }
  }, [arcs, hq, maxArcs]);

  return <div className="gm-box" ref={boxRef} style={{ height }} role="application"
              aria-label="Live connection map" />;
}

export const GEO_VIEWS = Object.keys(VIEWS);
