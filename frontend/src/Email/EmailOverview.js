import React, { useCallback, useEffect, useState } from "react";
import { AreaChart, Area, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid, Legend } from "recharts";
import { LuRefreshCw } from "react-icons/lu";

import api from "../api/api";
import { KIND_LABEL, VERDICT_LABEL, connectorHealth, relTime, setupHint, trendPoints, verdictTone } from "./emailHelpers";

const REFRESH_MS = 60_000;

function Kpi({ n, label, tone, onClick }) {
  const body = (
    <>
      <span className={`xdr-kpi-n ${tone || ""}`}>{typeof n === "number" ? n.toLocaleString() : (n ?? "—")}</span>
      <span className="cs-sub">{label}</span>
    </>
  );
  return onClick
    ? <button type="button" className="cs-card xdr-kpi em-kpi-btn" onClick={onClick} title={`Show ${label.toLowerCase()}`}>{body}</button>
    : <div className="cs-card xdr-kpi">{body}</div>;
}

export default function EmailOverview({ onOpenMessages, onGoTo }) {
  const [hours, setHours] = useState(24);
  const [data, setData] = useState(null);
  const [err, setErr] = useState(null);

  const load = useCallback(async () => {
    try {
      const r = await api.get("/email/overview", { params: { hours }, skipGlobalLoader: true });
      setData(r.data?.data || null);
      setErr(null);
    } catch (e) {
      setErr(e?.response?.data?.detail || e.message);
    }
  }, [hours]);

  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    const t = setInterval(load, REFRESH_MS);
    return () => clearInterval(t);
  }, [load]);

  const k = data?.kpis;
  const hint = setupHint(data?.setup);
  const points = trendPoints(data?.trend, data?.bucket);
  const maxTarget = Math.max(1, ...(data?.top_targeted || []).map((t) => t.count));

  return (
    <div className="em-stack">
      <div className="cs-row">
        <span className="cs-sub">Live data from your connected mail sources · refreshes every minute</span>
        <div className="cs-filters">
          <select aria-label="Time window" value={hours} onChange={(e) => setHours(Number(e.target.value))}>
            <option value={24}>Last 24 h</option>
            <option value={168}>Last 7 days</option>
            <option value={720}>Last 30 days</option>
          </select>
          <button type="button" className="cs-btn" onClick={load}><LuRefreshCw aria-hidden="true" /> Refresh</button>
        </div>
      </div>

      {err && <div className="cs-msg cs-msg-err" role="alert">Could not load the overview: {String(err)}</div>}
      {hint && (
        <div className="cs-card em-empty-cta">
          <strong>Get started</strong>
          <p className="cs-lede">{hint}</p>
          <div className="em-actions">
            {!data?.setup?.connectors
              ? <button type="button" className="cs-btn cs-btn-primary" onClick={() => onGoTo("connectors")}>Connect a mail source</button>
              : <button type="button" className="cs-btn cs-btn-primary" onClick={() => onGoTo("policy")}>Add your domains</button>}
          </div>
        </div>
      )}

      <div className="xdr-kpis">
        <Kpi n={k?.total} label="Messages scanned" onClick={k?.total ? () => onOpenMessages({}) : null} />
        <Kpi n={k?.threats} label="Phishing + malware" tone="xdr-deny"
          onClick={k?.threats ? () => onOpenMessages({ verdict: "phish,malware" }) : null} />
        <Kpi n={k ? k.spam + k.bulk : undefined} label="Spam + bulk"
          onClick={k?.spam || k?.bulk ? () => onOpenMessages({ verdict: "spam,bulk" }) : null} />
        <Kpi n={k?.suspicious} label="Suspicious"
          onClick={k?.suspicious ? () => onOpenMessages({ verdict: "suspicious" }) : null} />
        <Kpi n={k?.quarantined_now} label="In quarantine now" tone="em-warn"
          onClick={k?.quarantined_now ? () => onGoTo("quarantine") : null} />
        <Kpi n={k?.rejected} label="Rejected at the mail server" />
      </div>

      <div className="cs-card">
        <div className="cs-row"><h2>Verdicts over time</h2><span className="cs-sub">per {data?.bucket || "hour"}</span></div>
        {points.length === 0 ? (
          <div className="cs-empty">{data?.setup?.connectors
            ? "No messages in this window yet — they appear as connectors poll and mail logs arrive."
            : "Nothing to chart until a mail source is connected."}</div>
        ) : (
          <ResponsiveContainer width="100%" height={230}>
            <AreaChart data={points} margin={{ top: 8, right: 12, bottom: 0, left: -18 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
              <XAxis dataKey="label" tick={{ fontSize: 11, fill: "var(--muted)" }} interval="preserveStartEnd" />
              <YAxis tick={{ fontSize: 11, fill: "var(--muted)" }} allowDecimals={false} />
              <Tooltip contentStyle={{ fontSize: 12, background: "var(--surface)", border: "1px solid var(--border-strong)", borderRadius: 8, color: "var(--text)" }} />
              <Legend wrapperStyle={{ fontSize: 12 }} />
              <Area type="monotone" dataKey="clean" name="clean" stackId="v" stroke="var(--success)" fill="var(--success-soft)" />
              <Area type="monotone" dataKey="junk" name="spam + bulk" stackId="v" stroke="var(--muted)" fill="var(--sunken)" />
              <Area type="monotone" dataKey="suspicious" name="suspicious" stackId="v" stroke="var(--warning)" fill="var(--warning-soft)" />
              <Area type="monotone" dataKey="threats" name="phishing + malware" stackId="v" stroke="var(--danger)" fill="var(--danger-soft)" />
            </AreaChart>
          </ResponsiveContainer>
        )}
      </div>

      <div className="cs-grid">
        <div className="cs-card">
          <h2>Most targeted users</h2>
          {(data?.top_targeted || []).length === 0 ? <div className="cs-empty">No malicious or spam mail aimed at your users in this window.</div> : (
            <ul className="wf-bars">
              {data.top_targeted.map((t) => (
                <li key={t.recipient}>
                  <button type="button" className="ip-link wf-bar-label em-linkbtn" title={`Messages to ${t.recipient}`}
                    onClick={() => onOpenMessages({ recipient: t.recipient, verdict: "phish,malware,spam,suspicious" })}>{t.recipient}</button>
                  <span className="wf-bar-track"><span className="wf-bar-fill em-fill-danger" style={{ width: `${(100 * t.count) / maxTarget}%` }} /></span>
                  <span className="wf-bar-n" title={`${t.phish} phishing, ${t.malware} malware`}>{t.count}</span>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="cs-card">
          <h2>Top bad senders</h2>
          {(data?.top_bad_senders || []).length === 0 ? <div className="cs-empty">No phishing, malware or spam senders in this window.</div> : (
            <table className="cs-table em-compact">
              <thead><tr><th>Sender</th><th>Verdicts</th><th>Msgs</th></tr></thead>
              <tbody>
                {data.top_bad_senders.map((s) => (
                  <tr key={s.sender}>
                    <td><button type="button" className="ip-link em-linkbtn" onClick={() => onOpenMessages({ sender: s.sender })}>{s.sender}</button></td>
                    <td>{(s.verdicts || []).map((v) => <span key={v} className={`cs-badge ${verdictTone(v)} em-mr`}>{VERDICT_LABEL[v] || v}</span>)}</td>
                    <td>{s.count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>

        <div className="cs-card">
          <div className="cs-row"><h2>Mail sources</h2>
            <button type="button" className="cs-btn" onClick={() => onGoTo("connectors")}>Manage</button></div>
          {(data?.connectors || []).length === 0 ? <div className="cs-empty">No connectors yet.</div> : (
            <ul className="em-list">
              {data.connectors.map((c) => {
                const h = connectorHealth(c);
                return (
                  <li key={c.id}>
                    <span><strong>{c.name}</strong> <span className="cs-sub">{KIND_LABEL[c.kind]}</span></span>
                    <span className="cs-sub">{c.kind === "mailserver" ? `${c.messages_seen} msgs` : `polled ${relTime(c.last_poll_at)}`}</span>
                    <span className={`cs-badge ${h.tone}`} title={c.last_error || ""}>{h.label}</span>
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      </div>
    </div>
  );
}
