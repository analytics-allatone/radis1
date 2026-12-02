import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  ComposedChart, Area, Line, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid,
  ReferenceLine,
} from "recharts";
import { LuMaximize2, LuX, LuTrendingUp, LuRefreshCw } from "react-icons/lu";

import api from "../api/api";
import { fmtMetric, RANGES, tickLabel, seriesStats, toRows, widgetPlan, ENGINE_TITLE } from "./dbSeries";
import { errorText, normSeries } from "./dbHealthFormat";
import "./DbTrends.css";
import BackButton from "../components/PageHeader/BackButton";

const TIP = { fontSize: 12, background: "var(--surface)", border: "1px solid var(--border-strong)", borderRadius: 8, color: "var(--text)" };

function Chart({ rows, unit, tick, big = false, forecast = false, threshold }) {
  const h = big ? 420 : 170;
  return (
    <ResponsiveContainer width="100%" height={h}>
      <ComposedChart data={rows} margin={{ top: 10, right: big ? 18 : 8, bottom: 0, left: big ? 8 : -4 }}>
        <defs>
          <linearGradient id="tr-fill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="var(--accent)" stopOpacity={0.35} />
            <stop offset="100%" stopColor="var(--accent)" stopOpacity={0.02} />
          </linearGradient>
        </defs>
        <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />
        <XAxis dataKey="t" tickFormatter={(t) => tickLabel(t, tick)} tick={{ fontSize: 11, fill: "var(--muted)" }}
          interval="preserveStartEnd" minTickGap={big ? 48 : 70} />
        <YAxis tick={{ fontSize: 11, fill: "var(--muted)" }} tickFormatter={(v) => fmtMetric(v, unit)}
          width={big ? 76 : 66} domain={["auto", "auto"]} />
        <Tooltip contentStyle={TIP}
          labelFormatter={(l) => new Date(l).toLocaleString("en-IN", { dateStyle: "medium", timeStyle: tick === "day" ? "short" : undefined })}
          formatter={(val, name) => [fmtMetric(val, unit), name === "f" ? "forecast" : "value"]} />
        {threshold != null && <ReferenceLine y={threshold} stroke="var(--danger)" strokeDasharray="4 4" />}
        <Area type="monotone" dataKey="v" stroke="var(--accent)" strokeWidth={big ? 2.2 : 1.6}
          fill="url(#tr-fill)" connectNulls isAnimationActive={false} dot={false} />
        {forecast && <Line type="monotone" dataKey="f" stroke="var(--warning)" strokeWidth={2}
          strokeDasharray="6 5" dot={false} connectNulls isAnimationActive={false} />}
      </ComposedChart>
    </ResponsiveContainer>
  );
}

function Stats({ stats, unit, forecast }) {
  if (!stats) return null;
  const chg = stats.change;
  return (
    <dl className="tr-stats">
      <div><dt>Latest</dt><dd>{fmtMetric(stats.last, unit)}</dd></div>
      <div><dt>Avg</dt><dd>{fmtMetric(stats.avg, unit)}</dd></div>
      <div><dt>Min</dt><dd>{fmtMetric(stats.min, unit)}</dd></div>
      <div><dt>Max</dt><dd>{fmtMetric(stats.max, unit)}</dd></div>
      <div><dt>Change</dt>
        <dd className={chg == null ? "" : chg > 0 ? "tr-up" : chg < 0 ? "tr-down" : ""}>
          {chg == null ? "—" : `${chg > 0 ? "+" : ""}${chg.toFixed(1)}%`}
        </dd></div>
      {forecast && (
        <div><dt>Per month</dt>
          <dd>{(forecast.per_month > 0 ? "+" : "") + fmtMetric(forecast.per_month, unit)}</dd></div>
      )}
    </dl>
  );
}

/**
 * Trends — the long-horizon view of one component: a widget board of time
 * series (storage growth with forecast, sessions, cache, locks, engine
 * extras, availability) over 7 days to 2 years. Click any widget to open it
 * full screen with the big chart, statistics and forecast.
 */
export default function DbTrends({ agent, engine, service }) {
  const [rangeId, setRangeId] = useState("1y");
  const [data, setData] = useState(null);
  const [err, setErr] = useState(null);
  const [loading, setLoading] = useState(true);
  const [full, setFull] = useState(null);        // widget key in full screen
  const range = RANGES.find((r) => r.id === rangeId) || RANGES[3];

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const r = await api.get("/api/db/series", {
        params: { agent_name: agent, engine, service_name: service || undefined, days: range.days, step: range.step },
        skipGlobalLoader: true,
      });
      setData(normSeries(r.data?.data)); setErr(null);
    } catch (e) { setErr(errorText(e)); }
    finally { setLoading(false); }
  }, [agent, engine, service, range.days, range.step]);
  useEffect(() => { load(); }, [load]);

  useEffect(() => {
    if (!full) return undefined;
    const onKey = (e) => { if (e.key === "Escape") setFull(null); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [full]);

  const plan = useMemo(() => (data ? widgetPlan(data.series, data.meta, data.forecast) : []), [data]);
  const fc = data?.forecast;

  // headline insights
  const insights = useMemo(() => {
    if (!data) return [];
    const out = [];
    const avail = seriesStats(data.series.availability || []);
    if (avail) out.push({ label: "Availability", value: `${avail.avg.toFixed(2)}%`, sub: `healthy samples over ${range.label}`,
                          tone: avail.avg >= 99.5 ? "ok" : avail.avg >= 97 ? "warn" : "bad" });
    if (fc) {
      const m = data.meta[fc.key] || {};
      out.push({ label: `${m.label || fc.key} growth`, value: fc.growth_pct == null ? "—" : `${fc.growth_pct > 0 ? "+" : ""}${fc.growth_pct}%`,
                 sub: `${(fc.per_month > 0 ? "+" : "")}${fmtMetric(fc.per_month, m.unit)} / month at current trend`,
                 tone: fc.growth_pct > 40 ? "warn" : "" });
      out.push({ label: "Projected in 1 year", value: fmtMetric(fc.projected_365d, m.unit),
                 sub: `90 days: ${fmtMetric(fc.projected_90d, m.unit)}` });
    }
    const blocked = data.series.blocked;
    if (blocked) {
      const incidents = blocked.filter((v) => v != null && v > 0).length;
      out.push({ label: "Lock incidents", value: String(incidents), sub: `buckets with blocked sessions`, tone: incidents ? "warn" : "ok" });
    }
    const sess = seriesStats(data.series.sessions || data.series.clients || []);
    if (sess) {
      const vals = data.series.sessions || data.series.clients;
      const peakIdx = vals.indexOf(Math.max(...vals.filter((v) => v != null)));
      out.push({ label: "Peak load", value: fmtMetric(sess.max, ""),
                 sub: peakIdx >= 0 ? `on ${new Date(data.buckets[peakIdx]).toLocaleDateString("en-IN", { day: "2-digit", month: "short" })}` : "" });
    }
    return out.slice(0, 5);
  }, [data, fc, range.label]);

  const fullW = full ? plan.find((w) => w.key === full) : null;
  const horizon = Math.max(4, Math.round((data?.buckets?.length || 0) * 0.15));

  return (
    <section className="tr" aria-label="Trends">
      <header className="tr-head">
        <div className="tr-title">
          <LuTrendingUp aria-hidden="true" />
          <div>
            <strong>Trends &amp; growth</strong>
            <span className="tr-sub">{ENGINE_TITLE[engine] || engine} · {service || "—"} on {agent} — behaviour over time, with forecast</span>
          </div>
        </div>
        <div className="tr-controls">
          <div className="tr-range" role="group" aria-label="Range">
            {RANGES.map((r) => (
              <button key={r.id} type="button" className={rangeId === r.id ? "on" : ""}
                onClick={() => setRangeId(r.id)} aria-pressed={rangeId === r.id}>{r.label}</button>
            ))}
          </div>
          <button type="button" className="tr-btn" onClick={load} title="Reload"><LuRefreshCw aria-hidden="true" /></button>
        </div>
      </header>

      {err && <div className="tr-err">{String(err)}</div>}
      {loading && !data && <div className="tr-empty">Loading history…</div>}
      {data && !data.buckets.length && <div className="tr-empty">No samples in this range yet — the inspector has to run for a while before trends appear.</div>}

      {insights.length > 0 && (
        <div className="tr-insights">
          {insights.map((i) => (
            <div key={i.label} className={`tr-insight ${i.tone ? `tr-insight-${i.tone}` : ""}`}>
              <span>{i.label}</span><strong>{i.value}</strong><em>{i.sub}</em>
            </div>
          ))}
        </div>
      )}

      {data && data.buckets.length > 0 && (
        <div className="tr-grid">
          {plan.map((w) => {
            const vals = data.series[w.key] || [];
            const isPrimary = fc && fc.key === w.key;
            const rows = toRows(data.buckets, vals, isPrimary ? fc.per_day * (range.step === "1h" ? 1 / 24 : range.step === "6h" ? 0.25 : range.step === "1w" ? 7 : 1) : null, isPrimary ? horizon : 0);
            const st = seriesStats(vals);
            return (
              <article key={w.key} className={`tr-widget tr-span-${w.span}`} role="button" tabIndex={0}
                title={`Open ${w.label} full screen`}
                onClick={() => setFull(w.key)}
                onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); setFull(w.key); } }}>
                <header className="tr-w-head">
                  <strong>{w.label}</strong>
                  <span className="tr-w-latest">{st ? fmtMetric(st.last, w.unit) : "—"}</span>
                  <span className="tr-w-max" aria-hidden="true"><LuMaximize2 /></span>
                </header>
                <Chart rows={rows} unit={w.unit} tick={range.tick} forecast={isPrimary}
                  threshold={w.key === "heap" ? 90 : w.key === "availability" ? 99.5 : undefined} />
                <footer className="tr-w-foot">
                  {st && st.change != null && (
                    <span className={st.change > 0 ? "tr-up" : st.change < 0 ? "tr-down" : ""}>
                      {st.change > 0 ? "▲" : st.change < 0 ? "▼" : "•"} {Math.abs(st.change).toFixed(1)}% over {range.label}
                    </span>
                  )}
                  {isPrimary && <span className="tr-w-fc">dashed = forecast</span>}
                </footer>
              </article>
            );
          })}
        </div>
      )}

      {fullW && data && (
        <div className="tr-full" role="dialog" aria-modal="true" aria-label={`${fullW.label} full screen`}>
          <header className="tr-full-head">
            <BackButton onBack={() => setFull(null)} />
            <div>
              <strong>{fullW.label}</strong>
              <span className="tr-sub">{ENGINE_TITLE[engine] || engine} · {service} · {range.label} · {data.meta[fullW.key]?.agg} per bucket</span>
            </div>
            <div className="tr-range" role="group" aria-label="Range">
              {RANGES.map((r) => (
                <button key={r.id} type="button" className={rangeId === r.id ? "on" : ""} onClick={() => setRangeId(r.id)}>{r.label}</button>
              ))}
            </div>
            <button type="button" className="tr-btn tr-close" onClick={() => setFull(null)} aria-label="Close full screen"><LuX aria-hidden="true" /></button>
          </header>
          <div className="tr-full-body">
            <Chart big rows={toRows(data.buckets, data.series[fullW.key] || [],
                                     fc && fc.key === fullW.key ? fc.per_day * (range.step === "1h" ? 1 / 24 : range.step === "6h" ? 0.25 : range.step === "1w" ? 7 : 1) : null,
                                     fc && fc.key === fullW.key ? horizon : 0)}
              unit={fullW.unit} tick={range.tick} forecast={fc && fc.key === fullW.key}
              threshold={fullW.key === "heap" ? 90 : fullW.key === "availability" ? 99.5 : undefined} />
            <Stats stats={seriesStats(data.series[fullW.key])} unit={fullW.unit} forecast={fc && fc.key === fullW.key ? fc : null} />
            <p className="tr-sub">{data.buckets.length} buckets · {data.samples.reduce((a, b) => a + b, 0).toLocaleString()} samples · Esc to close</p>
          </div>
        </div>
      )}
    </section>
  );
}
