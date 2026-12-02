import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  BarChart, Bar, LineChart, Line, XAxis, YAxis, Tooltip, Legend, ResponsiveContainer, CartesianGrid,
} from "recharts";
import { LuRefreshCw, LuDownload, LuTriangleAlert } from "react-icons/lu";

import api from "../api/api";
import { formatChartTime } from "../utils/timezone";

/* v9.38.0 — Log Analytics: interactive explorer, extra breakdowns, anomalies and CSV export over firewall
   syslog. Lives as a tab inside the Firewall logs page. All data comes from /syslog/analytics/*. */

const SERIES = ["#6366f1", "#22c55e", "#ef4444", "#f59e0b", "#06b6d4", "#a855f7", "#ec4899", "#14b8a6"];
const LABELS = {
  action: "Action", event_type: "Event type", vendor: "Vendor", direction: "Direction", protocol: "Protocol",
  severity: "Severity", src_ip: "Source IP", dst_ip: "Destination IP", src_port: "Source port",
  dst_port: "Destination port", src_zone: "Source zone", dst_zone: "Destination zone", device_name: "Device",
  source_ip: "Sender", rule: "Rule", app: "App", user_name: "User", threat: "Threat", message_id: "Message ID",
};
const label = (k) => LABELS[k] || k;
const num = (n) => (n == null ? "0" : Number(n).toLocaleString());

function Delta({ cur, prev, pct }) {
  if (pct == null) return <span className="la-delta la-flat">new</span>;
  const up = pct > 0;
  return (
    <span className={`la-delta ${up ? "la-up" : pct < 0 ? "la-down" : "la-flat"}`} title={`${num(prev)} → ${num(cur)}`}>
      {up ? "▲" : pct < 0 ? "▼" : "–"} {Math.abs(pct)}%
    </span>
  );
}

export default function LogAnalytics({ hours = 24 }) {
  const [fields, setFields] = useState({ group_by: [], metrics: ["count", "bytes"] });
  const [groupBy, setGroupBy] = useState("action");
  const [metric, setMetric] = useState("count");
  const [splitBy, setSplitBy] = useState("");
  const [filters, setFilters] = useState({ action: "", event_type: "", protocol: "", vendor: "", q: "" });
  const [explore, setExplore] = useState(null);
  const [ts, setTs] = useState(null);
  const [breakdowns, setBreakdowns] = useState(null);
  const [anomalies, setAnomalies] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  const params = useMemo(
    () => ({ hours, ...Object.fromEntries(Object.entries(filters).filter(([, v]) => v)) }),
    [hours, filters],
  );

  useEffect(() => {
    api.get("/syslog/analytics/fields", { skipGlobalLoader: true })
      .then((r) => setFields(r.data?.data || { group_by: [], metrics: ["count", "bytes"] }))
      .catch(() => {});
  }, []);

  const load = useCallback(async () => {
    setBusy(true);
    try {
      const [e, t, b, a] = await Promise.all([
        api.get("/syslog/analytics/explore", { params: { ...params, group_by: groupBy, metric }, skipGlobalLoader: true }),
        api.get("/syslog/analytics/timeseries", { params: { ...params, metric, ...(splitBy ? { split_by: splitBy } : {}) }, skipGlobalLoader: true }),
        api.get("/syslog/analytics/breakdowns", { params, skipGlobalLoader: true }),
        api.get("/syslog/analytics/anomalies", { params: { hours }, skipGlobalLoader: true }),
      ]);
      setExplore(e.data?.data); setTs(t.data?.data); setBreakdowns(b.data?.data); setAnomalies(a.data?.data);
      setError(null);
    } catch (ex) {
      setError(ex?.response?.data?.detail || ex.message);
    } finally { setBusy(false); }
  }, [params, groupBy, metric, splitBy, hours]);

  useEffect(() => { load(); }, [load]);

  const download = async (kind) => {
    try {
      const r = await api.get("/syslog/analytics/export", {
        params: { ...params, kind, group_by: groupBy, metric }, responseType: "blob", skipGlobalLoader: true,
      });
      const url = URL.createObjectURL(r.data);
      const a = document.createElement("a");
      a.href = url;
      a.download = kind === "aggregate" ? `syslog-analytics-${groupBy}.csv` : "syslog-events.csv";
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (ex) { setError(ex?.response?.data?.detail || ex.message); }
  };

  const tsData = useMemo(() => {
    if (!ts) return [];
    return (ts.points || []).map((p) => ({ ...p, t: formatChartTime(p.bucket) }));
  }, [ts]);
  const seriesKeys = ts?.series_keys || [];
  const metricLabel = metric === "bytes" ? "Bytes" : "Events";
  const cmp = breakdowns?.comparison;

  return (
    <div className="la-wrap">
      {/* controls */}
      <div className="la-controls">
        <label>Group by
          <select value={groupBy} onChange={(e) => setGroupBy(e.target.value)}>
            {(fields.group_by || []).map((f) => <option key={f} value={f}>{label(f)}</option>)}
          </select>
        </label>
        <label>Measure
          <select value={metric} onChange={(e) => setMetric(e.target.value)}>
            <option value="count">Event count</option><option value="bytes">Bytes</option>
          </select>
        </label>
        <label>Split timeline
          <select value={splitBy} onChange={(e) => setSplitBy(e.target.value)}>
            <option value="">— none —</option>
            {(fields.group_by || []).map((f) => <option key={f} value={f}>{label(f)}</option>)}
          </select>
        </label>
        <label>Action
          <input value={filters.action} placeholder="deny / allow…" onChange={(e) => setFilters({ ...filters, action: e.target.value.trim() })} />
        </label>
        <label>Protocol
          <input value={filters.protocol} placeholder="tcp / udp…" onChange={(e) => setFilters({ ...filters, protocol: e.target.value.trim() })} />
        </label>
        <label>Search raw
          <input value={filters.q} placeholder="substring of the log line" onChange={(e) => setFilters({ ...filters, q: e.target.value })} />
        </label>
        <button type="button" className="cs-btn" onClick={load} disabled={busy}><LuRefreshCw aria-hidden="true" /> Apply</button>
        <button type="button" className="cs-btn" onClick={() => download("aggregate")} title="Download the grouped totals as CSV"><LuDownload aria-hidden="true" /> CSV (grouped)</button>
        <button type="button" className="cs-btn" onClick={() => download("events")} title="Download the matching raw events as CSV"><LuDownload aria-hidden="true" /> CSV (events)</button>
      </div>

      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}

      {/* anomalies */}
      {anomalies?.findings?.length > 0 && (
        <div className="la-anoms">
          <h3><LuTriangleAlert aria-hidden="true" /> Anomalies &amp; trends ({anomalies.count})</h3>
          <ul>
            {anomalies.findings.map((f, i) => (
              <li key={i} className={`la-anom la-sev-${f.severity}`}>
                <span className="la-badge">{f.severity}</span>
                <span className="la-anom-type">{f.type.replace(/_/g, " ")}</span>
                <span className="la-anom-detail">{f.detail}{f.sample ? ` — ${f.sample.slice(0, 8).join(", ")}${f.sample.length > 8 ? "…" : ""}` : ""}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
      {anomalies && anomalies.count === 0 && <div className="cs-msg" role="note">No anomalies vs the previous {hours}h window.</div>}

      {/* period comparison */}
      {cmp && (
        <div className="la-cmp">
          {["total", "denied", "threats"].map((k) => (
            <div key={k} className="la-cmp-card">
              <div className="la-cmp-k">{k}</div>
              <div className="la-cmp-v">{num(cmp[k]?.current)}</div>
              <Delta cur={cmp[k]?.current} prev={cmp[k]?.previous} pct={cmp[k]?.pct_change} />
              <div className="la-cmp-prev">vs {num(cmp[k]?.previous)} prev {hours}h</div>
            </div>
          ))}
        </div>
      )}

      {/* timeseries */}
      <div className="la-card">
        <h3>{metricLabel} over time{splitBy ? ` · by ${label(splitBy)}` : ""}</h3>
        <ResponsiveContainer width="100%" height={240}>
          <LineChart data={tsData} margin={{ left: 0, right: 8, top: 8 }}>
            <CartesianGrid strokeDasharray="3 3" opacity={0.2} />
            <XAxis dataKey="t" fontSize={11} minTickGap={24} />
            <YAxis fontSize={11} width={48} />
            <Tooltip />
            {splitBy ? (
              <>
                <Legend />
                {seriesKeys.map((s, i) => <Line key={s} type="monotone" dataKey={s} stroke={SERIES[i % SERIES.length]} dot={false} strokeWidth={2} />)}
              </>
            ) : (
              <Line type="monotone" dataKey="value" name={metricLabel} stroke={SERIES[0]} dot={false} strokeWidth={2} />
            )}
          </LineChart>
        </ResponsiveContainer>
      </div>

      {/* explorer: top values by the chosen group-by */}
      <div className="la-card">
        <h3>Top {label(groupBy)} by {metricLabel.toLowerCase()}
          {explore ? <span className="la-sub"> · {num(explore.total)} total · {num(explore.distinct)} distinct</span> : null}</h3>
        <ResponsiveContainer width="100%" height={Math.max(160, Math.min(520, (explore?.items?.length || 1) * 28))}>
          <BarChart data={(explore?.items || []).map((it) => ({ name: String(it.value), v: it.metric }))}
                    layout="vertical" margin={{ left: 8, right: 16, top: 4, bottom: 4 }}>
            <CartesianGrid strokeDasharray="3 3" opacity={0.2} horizontal={false} />
            <XAxis type="number" fontSize={11} />
            <YAxis type="category" dataKey="name" width={150} fontSize={11} />
            <Tooltip />
            <Bar dataKey="v" name={metricLabel} fill={SERIES[0]} radius={[0, 3, 3, 0]} />
          </BarChart>
        </ResponsiveContainer>
        <div className="cs-table-wrap">
          <table className="cs-table">
            <thead><tr><th>{label(groupBy)}</th><th>{metricLabel}</th><th>Events</th></tr></thead>
            <tbody>
              {(explore?.items || []).map((it, i) => (
                <tr key={i}><td>{String(it.value)}</td><td>{num(it.metric)}</td><td>{num(it.count)}</td></tr>
              ))}
              {explore && explore.items.length === 0 && <tr><td colSpan={3} className="cs-empty">No events in this window.</td></tr>}
            </tbody>
          </table>
        </div>
      </div>

      {/* fixed breakdowns */}
      {breakdowns && (
        <div className="la-grid">
          <MiniList title="By protocol" rows={breakdowns.by_protocol} keyField="value" />
          <MiniList title="By severity" rows={breakdowns.by_severity} keyField="value" />
          <MiniList title="Top source ports" rows={breakdowns.top_source_ports} keyField="port" />
          <MiniList title="Top destination ports" rows={breakdowns.top_dest_ports} keyField="port" />
          <MiniList title="Busiest devices" rows={(breakdowns.per_device || []).map((d) => ({ value: `${d.device_name || d.source_ip}`, count: d.count }))} keyField="value" />
        </div>
      )}
    </div>
  );
}

function MiniList({ title, rows, keyField }) {
  const data = rows || [];
  return (
    <div className="la-card la-mini">
      <h3>{title}</h3>
      {data.length === 0 ? <p className="cs-empty">No data.</p> : (
        <table className="cs-table"><tbody>
          {data.map((r, i) => (
            <tr key={i}><td>{r[keyField] == null ? "(none)" : String(r[keyField])}</td><td className="la-num">{num(r.count)}</td></tr>
          ))}
        </tbody></table>
      )}
    </div>
  );
}
