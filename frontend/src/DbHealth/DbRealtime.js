import React, { useCallback, useEffect, useRef, useState } from "react";
import { AreaChart, Area, ResponsiveContainer, Tooltip, YAxis } from "recharts";
import { LuPause, LuPlay, LuRefreshCw, LuActivity } from "react-icons/lu";

import api from "../api/api";
import { fmtMetric, ENGINE_TITLE } from "./dbSeries";
import { errorText, normSeries } from "./dbHealthFormat";
import "./DbRealtime.css";

const INTERVALS = [5, 10, 30, 60];

/**
 * Real-time statistics for one component: the latest inspection's vitals with
 * deltas against the previous sample, auto-refreshed on a chosen interval,
 * with a sparkline of the last hour behind each figure.
 */
export default function DbRealtime({ agent, engine, service }) {
  const [live, setLive] = useState(null);
  const [spark, setSpark] = useState({});       // key → [{t, v}]
  const [err, setErr] = useState(null);
  const [every, setEvery] = useState(10);
  const [paused, setPaused] = useState(false);
  const [countdown, setCountdown] = useState(10);
  const [updated, setUpdated] = useState(null);
  const tick = useRef(null);

  const params = { agent_name: agent, engine, service_name: service || undefined };

  const load = useCallback(async () => {
    try {
      const [l, s] = await Promise.all([
        api.get("/api/db/live", { params, skipGlobalLoader: true }),
        api.get("/api/db/series", { params: { ...params, days: 1 / 24, step: "5m" }, skipGlobalLoader: true }),
      ]);
      const lv = l.data?.data;
      setLive(lv && typeof lv === "object" ? { ...lv, vitals: Array.isArray(lv.vitals) ? lv.vitals : [] } : null);
      const d = normSeries(s.data?.data);
      const out = {};
      Object.entries(d.series || {}).forEach(([k, vals]) => {
        out[k] = vals.map((v, i) => ({ t: d.buckets[i], v }));
      });
      setSpark(out);
      setErr(null); setUpdated(new Date()); setCountdown(every);
    } catch (e) {
      setErr(errorText(e));
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [agent, engine, service, every]);

  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    if (paused) return undefined;
    tick.current = setInterval(() => {
      setCountdown((c) => {
        if (c <= 1) { load(); return every; }
        return c - 1;
      });
    }, 1000);
    return () => clearInterval(tick.current);
  }, [paused, every, load]);

  const tone = (hs) => (["healthy", "ok"].includes(String(hs || "").toLowerCase()) ? "ok"
    : ["warning", "degraded"].includes(String(hs || "").toLowerCase()) ? "warn" : "bad");

  return (
    <section className="rt" aria-label="Real-time statistics">
      <header className="rt-head">
        <div className="rt-title">
          <LuActivity aria-hidden="true" />
          <div>
            <strong>Real-time statistics</strong>
            <span className="rt-sub">
              {ENGINE_TITLE[engine] || engine} · {service || "—"} on {agent}
              {live?.timestamp ? ` · sample ${new Date(live.timestamp).toLocaleTimeString("en-IN")}` : ""}
            </span>
          </div>
        </div>
        <div className="rt-controls">
          {live && <span className={`rt-health rt-health-${tone(live.health_status)}`}>{live.health_status || "unknown"}</span>}
          <label className="rt-every">every
            <select value={every} onChange={(e) => { setEvery(Number(e.target.value)); setCountdown(Number(e.target.value)); }}>
              {INTERVALS.map((s) => <option key={s} value={s}>{s} s</option>)}
            </select>
          </label>
          <span className="rt-count" aria-live="polite">{paused ? "paused" : `next in ${countdown}s`}</span>
          <button type="button" className="rt-btn" onClick={() => setPaused((p) => !p)}
            title={paused ? "Resume auto-refresh" : "Pause auto-refresh"}>
            {paused ? <LuPlay aria-hidden="true" /> : <LuPause aria-hidden="true" />}
          </button>
          <button type="button" className="rt-btn" onClick={load} title="Refresh now">
            <LuRefreshCw aria-hidden="true" />
          </button>
        </div>
      </header>

      {err && <div className="rt-err">{String(err)}</div>}
      {!live && !err && <div className="rt-empty">Waiting for the first sample…</div>}

      {live && (
        <div className="rt-grid">
          {live.vitals.map((v) => {
            const pts = spark[v.key] || [];
            const up = v.delta != null && v.delta > 0;
            // which direction is "good" — lower is better for these
            const lowerBetter = ["blocked", "lag", "gc", "errors", "cpu", "mem", "heap"].includes(v.key);
            const deltaTone = v.delta == null || v.delta === 0 ? "" : (up !== lowerBetter ? "good" : "bad");
            return (
              <article key={v.key} className="rt-tile">
                <span className="rt-label">{v.label}</span>
                <strong className="rt-value">{fmtMetric(v.value, v.unit)}</strong>
                <span className={`rt-delta rt-delta-${deltaTone}`}>
                  {v.delta == null ? "first sample" : v.delta === 0 ? "no change"
                    : `${up ? "▲" : "▼"} ${fmtMetric(Math.abs(v.delta), v.unit)} vs previous`}
                </span>
                <div className="rt-spark" aria-hidden="true">
                  {pts.length > 1 && (
                    <ResponsiveContainer width="100%" height={46}>
                      <AreaChart data={pts} margin={{ top: 4, right: 0, bottom: 0, left: 0 }}>
                        <defs>
                          <linearGradient id={`rt-${v.key}`} x1="0" y1="0" x2="0" y2="1">
                            <stop offset="0%" stopColor="var(--accent)" stopOpacity={0.45} />
                            <stop offset="100%" stopColor="var(--accent)" stopOpacity={0.02} />
                          </linearGradient>
                        </defs>
                        <YAxis hide domain={["auto", "auto"]} />
                        <Tooltip contentStyle={{ fontSize: 11, background: "var(--surface)", border: "1px solid var(--border-strong)", borderRadius: 6, color: "var(--text)" }}
                          labelFormatter={(l) => new Date(l).toLocaleTimeString("en-IN", { hour: "2-digit", minute: "2-digit" })}
                          formatter={(val) => [fmtMetric(val, v.unit), v.label]} />
                        <Area type="monotone" dataKey="v" stroke="var(--accent)" strokeWidth={1.5}
                          fill={`url(#rt-${v.key})`} isAnimationActive={false} connectNulls />
                      </AreaChart>
                    </ResponsiveContainer>
                  )}
                </div>
                <span className="rt-foot">last 60 min</span>
              </article>
            );
          })}
        </div>
      )}
      {updated && <p className="rt-updated">Updated {updated.toLocaleTimeString("en-IN")} — new figures appear as the agent's inspector reports them.</p>}
    </section>
  );
}
