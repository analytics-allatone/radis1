/*
 * FleetView (v9.5) — the desktop's "Fleet at a glance" widget opened full screen (click the widget,
 * Esc or × closes). The same GET /overview/summary numbers as the widget, laid out on an infinite
 * zoom canvas: agents by status and OS, detections by severity, events by kind with their timeline,
 * open compliance deviations. Every figure is a shortcut into the app behind it. Nothing is made up:
 * a part with no data says so.
 */
import React, { useEffect, useMemo, useRef, useState } from "react";
import { LuX } from "react-icons/lu";

import api from "../api/api";
import ZoomCanvas from "../components/ZoomCanvas/ZoomCanvas";
import { useDrawerEscape } from "../components/Drawer/Drawer";
import "./FleetView.css";

const SEV = { 5: ["critical", "var(--danger)"], 4: ["high", "color-mix(in srgb, var(--danger) 70%, var(--warning, #e8871e))"],
  3: ["medium", "var(--warning, #e8871e)"], 2: ["low", "var(--accent)"], 1: ["info", "var(--muted)"] };
const n = (v) => Number(v || 0).toLocaleString("en-IN");

function Bars({ rows, onPick, empty }) {
  const max = Math.max(1, ...rows.map((r) => r.value));
  if (!rows.some((r) => r.value > 0)) return <p className="flv-empty">{empty}</p>;
  return (
    <ul className="flv-bars">
      {rows.map((r) => (
        <li key={r.label}>
          <button type="button" onClick={() => onPick && onPick(r)} disabled={!onPick}>
            <span className="flv-bar-label">{r.label}</span>
            <span className="flv-bar-track"><i style={{ width: `${(r.value / max) * 100}%`, background: r.color || "var(--accent)" }} /></span>
            <b>{n(r.value)}</b>
          </button>
        </li>))}
    </ul>
  );
}

/** Stacked area-like sparkline of the events timeline (one line per kind, total on top). */
export function Timeline({ timeline }) {
  const pts = useMemo(() => (timeline || []).map((b) => {
    const { bucket, ...rest } = b;
    return { t: bucket, total: Object.values(rest).reduce((s, v) => s + (Number(v) || 0), 0) };
  }), [timeline]);
  if (pts.length < 2) return <p className="flv-empty">{pts.length ? `${n(pts[0].total)} events in one bucket so far — the line appears with the next.` : "No events in the window."}</p>;
  const W = 520; const H = 120; const max = Math.max(1, ...pts.map((p) => p.total));
  const xy = pts.map((p, i) => [(i / (pts.length - 1)) * W, H - (p.total / max) * (H - 8) - 4]);
  const line = xy.map(([x, y], i) => `${i ? "L" : "M"}${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
  return (
    <svg className="flv-spark" viewBox={`0 0 ${W} ${H}`} role="img" aria-label={`Events over the window, peak ${n(max)} per bucket`}>
      <path d={`${line} L${W},${H} L0,${H} Z`} className="flv-spark-fill" />
      <path d={line} className="flv-spark-line" />
    </svg>
  );
}

export default function FleetView({ onClose, onOpen }) {
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const [hours, setHours] = useState(24);
  const zc = useRef(null);
  const phone = typeof window !== "undefined" && window.innerWidth < 760;
  useDrawerEscape(onClose);
  // fit once the numbers are laid out (the first fit would only see "Loading…"); a phone reads it at 100 %
  useEffect(() => {
    if (!d || phone) return undefined;
    const t = setTimeout(() => zc.current && zc.current.fit(), 40);
    return () => clearTimeout(t);
  }, [d, phone]);
  useEffect(() => {
    let alive = true;
    api.get("/overview/summary", { params: { hours }, skipGlobalLoader: true })
      .then((r) => { if (alive) { setD(r.data?.data || {}); setErr(null); } })
      .catch((e) => { if (alive) setErr(e?.response?.data?.detail || e.message); });
    return () => { alive = false; };
  }, [hours]);

  const go = (id, addr) => { onClose(); onOpen(id, addr); };
  const agents = d?.agents || {};
  const sev = d?.alerts?.by_severity || {};
  const totals = d?.events?.totals || {};
  const dev = d?.compliance?.open_deviations || {};
  const verdicts = d?.compliance?.verdicts || {};
  const range = hours >= 24 ? `${hours / 24} d` : `${hours} h`;

  return (
    <div className="flv" role="dialog" aria-modal="true" aria-label="Fleet at a glance — full screen">
      <header className="flv-head">
        <div>
          <strong>Fleet at a glance</strong>
          <span>wheel or drag to move · Ctrl + wheel or pinch to zoom · Esc closes</span>
        </div>
        <div className="flv-range" role="group" aria-label="Window">
          {[1, 24, 168].map((h) => (
            <button type="button" key={h} aria-pressed={hours === h} onClick={() => setHours(h)}>{h >= 24 ? `${h / 24} d` : `${h} h`}</button>))}
        </div>
        <button type="button" className="flv-close" onClick={onClose} aria-label="Close full screen"><LuX aria-hidden="true" /></button>
      </header>
      <ZoomCanvas ref={zc} label="Fleet at a glance" className="flv-canvas" contentWidth={phone ? "100%" : "1200px"}>
        {err && <div className="flv-card flv-err">Overview unavailable: {String(err)}</div>}
        {!d && !err && <div className="flv-card">Loading…</div>}
        {d && (
          <div className="flv-grid">
            <section className="flv-card flv-hero">
              <button type="button" className="flv-kpi" onClick={() => go("dashboard", "/app/agents")}>
                <strong>{n(agents.active)}<small>/{n(agents.total)}</small></strong><span>agents active</span></button>
              <button type="button" className="flv-kpi" onClick={() => go("events", `/app/events?range=${hours}h`)}>
                <strong>{n(d.alerts?.total)}</strong><span>detections · {range}</span></button>
              <button type="button" className={`flv-kpi ${(sev[4] || 0) + (sev[5] || 0) ? "is-bad" : ""}`}
                onClick={() => go("events", `/app/events?sev=4&mode=min&range=${hours}h`)}>
                <strong>{n((sev[4] || 0) + (sev[5] || 0))}</strong><span>high / critical</span></button>
              <button type="button" className="flv-kpi" onClick={() => go("events")}>
                <strong>{n(Object.values(totals).reduce((s, v) => s + v, 0))}</strong><span>events · {range}</span></button>
              <button type="button" className={`flv-kpi ${Object.values(dev).reduce((s, v) => s + v, 0) ? "is-warn" : ""}`} onClick={() => go("compliance")}>
                <strong>{n(Object.values(dev).reduce((s, v) => s + v, 0))}</strong><span>open deviations</span></button>
            </section>

            <section className="flv-card">
              <h3>Agents by status</h3>
              <Bars rows={Object.entries(agents.by_status || {}).map(([k, v]) => ({ label: k.replace(/_/g, " "), value: v,
                color: k === "active" ? "var(--success)" : k === "offline" || k === "inactive" ? "var(--danger)" : "var(--muted)" }))}
                onPick={() => go("dashboard", "/app/agents")} empty="No agent installed yet." />
              <h3>By operating system</h3>
              <Bars rows={Object.entries(agents.by_os || {}).map(([k, v]) => ({ label: k, value: v }))} onPick={() => go("dashboard", "/app/agents")} empty="—" />
            </section>

            <section className="flv-card">
              <h3>Detections by severity · {range}</h3>
              <Bars rows={[5, 4, 3, 2, 1].map((s) => ({ label: SEV[s][0], value: sev[s] || 0, color: SEV[s][1], s }))}
                onPick={(r) => go("events", `/app/events?sev=${r.s}&mode=exact&range=${hours}h`)} empty={`No detection in the last ${range}.`} />
            </section>

            <section className="flv-card flv-wide">
              <h3>Events by kind · {range}</h3>
              <Bars rows={Object.entries(totals).sort((a, b) => b[1] - a[1]).map(([k, v]) => ({ label: k, value: v }))}
                onPick={() => go("events")} empty={`No events in the last ${range}.`} />
              <h3>Timeline</h3>
              <Timeline timeline={d.events?.timeline} />
            </section>

            <section className="flv-card">
              <h3>Compliance</h3>
              <Bars rows={["critical", "high", "medium", "low"].filter((k) => dev[k] != null).map((k) => ({ label: `${k} deviations`, value: dev[k],
                color: k === "critical" || k === "high" ? "var(--danger)" : "var(--warning, #e8871e)" }))}
                onPick={() => go("compliance")} empty="No open deviation." />
              <Bars rows={Object.entries(verdicts).map(([k, v]) => ({ label: k.replace(/_/g, " "), value: v,
                color: k === "pass" ? "var(--success)" : k === "fail" ? "var(--danger)" : "var(--muted)" }))} onPick={() => go("compliance")} empty="No control assessed yet." />
            </section>

            {(d.alerts?.recent || []).length > 0 && (
              <section className="flv-card flv-wide">
                <h3>Latest detections</h3>
                <ul className="flv-recent">
                  {d.alerts.recent.slice(0, 8).map((a) => (
                    <li key={a.id}><button type="button" onClick={() => go("events", `/app/events?sev=${a.severity}&mode=exact&range=${hours}h`)}>
                      <i style={{ background: (SEV[a.severity] || SEV[1])[1] }} aria-hidden="true" />
                      <b>{a.rule_id}</b><span>{a.agent_name || a.entity || "—"}</span><em>{a.detail}</em></button></li>))}
                </ul>
              </section>)}
          </div>
        )}
      </ZoomCanvas>
    </div>
  );
}
