/**
 * WorldMap — SVG world with animated connection arcs.
 *
 * Land shapes come from the bundled world-atlas package (no CDN, so it works
 * air-gapped). Arcs are quadratic curves from each local site to the remote
 * endpoint: inbound in cyan flowing toward the site, outbound in violet
 * flowing away, denied traffic in red. Animation is a dash-offset the browser
 * runs on the compositor — cheap, and disabled for reduced-motion users.
 */
import React, { useMemo, useState } from "react";
import { geoNaturalEarth1, geoPath } from "d3-geo";
import { feature } from "topojson-client";
import landTopo from "world-atlas/land-110m.json";

import "./WorldMap.css";

const LAND = feature(landTopo, landTopo.objects.land);
const W = 960;
const H = 500;

const DIR_COLOR = { inbound: "var(--wm-in)", outbound: "var(--wm-out)", external: "var(--wm-out)" };

function fmtBytes(n) {
  if (!n) return "0 B";
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i += 1; }
  return `${n.toFixed(n >= 10 || i === 0 ? 0 : 1)} ${u[i]}`;
}

export default function WorldMap({ arcs = [], hq, compact = false, maxArcs = 120, onArcClick }) {
  const [hover, setHover] = useState(null);

  const { landPath, project } = useMemo(() => {
    const proj = geoNaturalEarth1().fitExtent([[4, 4], [W - 4, H - 4]], { type: "Sphere" });
    return { landPath: geoPath(proj)(LAND), project: (lng, lat) => proj([lng, lat]) };
  }, []);

  const shown = useMemo(() => {
    const list = [];
    for (const a of arcs.slice(0, maxArcs)) {
      const from = project(a.local_lng, a.local_lat);
      const to = project(a.lng, a.lat);
      if (!from || !to) continue;
      const [x1, y1] = a.direction === "inbound" ? [to[0], to[1]] : [from[0], from[1]];
      const [x2, y2] = a.direction === "inbound" ? [from[0], from[1]] : [to[0], to[1]];
      const mx = (x1 + x2) / 2;
      const my = (y1 + y2) / 2 - Math.min(90, Math.hypot(x2 - x1, y2 - y1) * 0.25) - 8;
      list.push({ ...a, x1, y1, x2, y2, d: `M${x1},${y1} Q${mx},${my} ${x2},${y2}`,
                  denied_heavy: (a.denied > 0 && a.denied >= a.count / 2) || Boolean(a.blocked && a.blocked.applies),
                  weight: Math.min(3.2, 0.8 + Math.log10(1 + a.count)) });
    }
    return list;
  }, [arcs, maxArcs, project]);

  const sites = useMemo(() => {
    const seen = new Map();
    for (const a of shown) {
      const key = `${a.local_lat},${a.local_lng}`;
      if (!seen.has(key)) {
        const p = project(a.local_lng, a.local_lat);
        if (p) seen.set(key, { x: p[0], y: p[1], name: a.local_name });
      }
    }
    if (!seen.size && hq) {
      const p = project(hq.lng, hq.lat);
      if (p) seen.set("hq", { x: p[0], y: p[1], name: hq.label || "HQ" });
    }
    return [...seen.values()];
  }, [shown, hq, project]);

  return (
    <div className={`wm ${compact ? "wm-compact" : ""}`}>
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="World map of incoming and outgoing connections" preserveAspectRatio="xMidYMid meet">
        <path d={landPath} className="wm-land" />
        {shown.map((a, i) => (
          <g key={`${a.remote_ip}-${a.direction}-${i}`}
             onMouseEnter={() => setHover(a)} onMouseLeave={() => setHover(null)}
             onClick={onArcClick ? () => onArcClick(a) : undefined} style={onArcClick ? { cursor: "pointer" } : undefined}>
            <path d={a.d} className="wm-arc-hit" />
            <path d={a.d} className={`wm-arc ${a.denied_heavy ? "wm-arc-denied" : ""}`}
                  style={{ stroke: a.denied_heavy ? "var(--wm-deny)" : DIR_COLOR[a.direction] || "var(--wm-out)",
                           strokeWidth: a.weight, animationDelay: `${(i % 12) * -0.45}s` }} />
            <circle cx={a.direction === "inbound" ? a.x1 : a.x2} cy={a.direction === "inbound" ? a.y1 : a.y2} r={2.6}
                    className="wm-remote" style={{ fill: a.denied_heavy ? "var(--wm-deny)" : DIR_COLOR[a.direction] }} />
          </g>
        ))}
        {sites.map((s) => (
          <g key={s.name + s.x} className="wm-site">
            <circle cx={s.x} cy={s.y} r={8} className="wm-site-pulse" />
            <circle cx={s.x} cy={s.y} r={3.4} className="wm-site-dot" />
            {!compact && <text x={s.x + 7} y={s.y - 6} className="wm-site-label">{s.name}</text>}
          </g>
        ))}
      </svg>
      {!compact && (
        <div className="wm-legend" aria-hidden="true">
          <span><i className="wm-chip" style={{ background: "var(--wm-in)" }} /> Incoming</span>
          <span><i className="wm-chip" style={{ background: "var(--wm-out)" }} /> Outgoing</span>
          <span><i className="wm-chip" style={{ background: "var(--wm-deny)" }} /> Mostly denied / blocked</span>
        </div>
      )}
      {hover && (
        <div className="wm-tip" role="status">
          <strong>{hover.remote_ip}</strong>
          {hover.city || hover.country ? <> · {[hover.city, hover.country].filter(Boolean).join(", ")}</> : null}
          <div>{hover.direction} · {hover.count} conn{hover.count === 1 ? "" : "s"}
            {hover.denied ? <span className="wm-tip-deny"> · {hover.denied} denied</span> : null} · {fmtBytes(hover.bytes)}
            {hover.blocked ? <span className="wm-tip-deny"> · blocked {hover.blocked.direction}</span> : null}</div>
          <div className="wm-tip-sub">
            {hover.local_name}{hover.ports?.length ? ` · ports ${hover.ports.join(", ")}` : ""}
            {hover.detail ? ` · ${hover.detail}` : ""}
          </div>
        </div>
      )}
    </div>
  );
}
