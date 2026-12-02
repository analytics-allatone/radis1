import React, { useCallback, useEffect, useState } from "react";

import api from "../api/api";
import { saveText } from "./ApmWlsThreads";

/* v9.14.0 - WebLogic alerts a person defines (text in the server log, slow requests, HTTP 5xx, heap),
   "check now", and the request log of the period as a file. Nothing is stored before Save. */

const errText = (e) => e?.response?.data?.detail || e?.response?.data?.message || e?.message || "the request failed";
const q = { skipGlobalLoader: true };
const SEV = [[1, "1 - info"], [2, "2 - low"], [3, "3 - medium"], [4, "4 - high"], [5, "5 - critical"]];
const blank = (kinds) => ({ name: "", kind: "log_text", enabled: true, only: false, match: "", threshold: kinds?.log_text?.default ?? 1, min_count: 1,
  window_minutes: 5, severity: 3, note: "" });

export function RequestLogDownload({ agent, hours }) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  const go = async () => {
    setBusy(true); setErr(null);
    try {
      const r = await api.get("/apm/weblogic/requests-export", { params: { agent, hours }, responseType: "text", ...q });
      const text = typeof r.data === "string" ? r.data : String(r.data ?? "");
      saveText(`weblogic-requests-${String(agent).replace(/[^A-Za-z0-9_.-]/g, "_")}.csv`, text);
    } catch (e) { setErr(errText(e)); }
    setBusy(false);
  };
  return (<>
    <button type="button" className="cs-btn" disabled={busy || !agent} onClick={go}>{busy ? "Preparing the file..." : "Download the request log of this period (CSV)"}</button>
    {err && <span className="cs-sub apm-err" role="alert"> {err}</span>}
  </>);
}

export default function WlsCustomAlerts({ agent, isAdmin }) {
  const [d, setD] = useState(null);
  const [form, setForm] = useState(null);       // {id?, ...fields}
  const [del, setDel] = useState(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState(null);
  const load = useCallback(() => api.get("/apm/weblogic/custom-alerts", q).then((r) => setD(r.data?.data && Array.isArray(r.data.data.alerts) ? r.data.data : { alerts: [], kinds: {}, immediate: null }))
    .catch((e) => { setD({ alerts: [], kinds: {}, immediate: null }); setMsg({ ok: false, text: errText(e) }); }), []);
  useEffect(() => { load(); }, [load]);
  if (!d) return <div className="cs-sub" role="status">Loading your alerts...</div>;
  const kinds = d.kinds || {};
  const k = form ? kinds[form.kind] || {} : {};
  const act = async (fn, okText) => {
    setBusy(true); setMsg(null);
    try { const r = await fn(); setMsg({ ok: true, text: typeof okText === "function" ? okText(r.data?.data || {}) : okText }); setForm(null); setDel(null); await load(); }
    catch (e) { setMsg({ ok: false, text: errText(e) }); }
    setBusy(false);
  };
  const body = () => ({ name: form.name.trim(), kind: form.kind, enabled: form.enabled, agent_name: form.only ? agent : null, match: form.match.trim() || null,
    threshold: Number(form.threshold), min_count: Number(form.min_count) || 1, window_minutes: Number(form.window_minutes), severity: Number(form.severity), note: form.note.trim() || null });
  const invalid = form && (!form.name.trim() || form.threshold === "" || Number.isNaN(Number(form.threshold)) || (form.kind === "log_text" && form.match.trim().length < 3));
  return (
    <div className="apm-wlc" data-testid="wls-custom">
      <h3 className="apm-section-title">Your own alerts</h3>
      <p className="cs-sub">An alert on a text in the server log, on slow requests, on HTTP 5xx answers or on the heap. {d.immediate
        ? `Every WebLogic alert - these and the ones above - is checked the moment the agent's WebLogic data arrives (the agent sends about every 10 to 60 seconds), not on a timer.`
        : ""}</p>
      {msg && <div className={`cs-msg ${msg.ok ? "cs-msg-ok" : "cs-msg-err"}`} role={msg.ok ? "status" : "alert"}>{msg.text}</div>}
      {d.alerts.length === 0 ? <div className="cs-empty">No alert of your own yet.</div> : (
        <ul className="apm-wlcu">
          {d.alerts.map((a) => (
            <li key={a.id} data-testid={`wls-custom-${a.id}`}>
              <div><b>{a.name}</b> <span className={`cs-badge ${a.enabled ? "cs-badge-success" : "cs-badge-neutral"}`}>{a.enabled ? "on" : "off"}</span>
                <span className="cs-sub"> severity {a.severity} - {a.rule_id}</span></div>
              <div className="cs-sub">Raised at {a.sentence}.{a.last_raised ? ` Last raised ${new Date(a.last_raised).toLocaleString("en-IN")}.` : " Not raised yet."}</div>
              {a.note && <div className="cs-sub">What to do: {a.note}</div>}
              {isAdmin && del !== a.id && (
                <div className="apm-wlc-btns">
                  <button type="button" className="cs-btn" disabled={busy} aria-label={`Change ${a.name}`}
                    onClick={() => setForm({ id: a.id, name: a.name, kind: a.kind, enabled: a.enabled, only: !!a.agent_name, match: a.match || "", threshold: a.threshold,
                      min_count: a.min_count, window_minutes: a.window_minutes, severity: a.severity, note: a.note || "" })}>Change</button>
                  <button type="button" className="cs-btn cs-btn-danger" disabled={busy} aria-label={`Delete ${a.name}`} onClick={() => setDel(a.id)}>Delete</button>
                </div>)}
              {del === a.id && (
                <div className="apm-wlc-confirm" role="group" aria-label={`Delete ${a.name}`}>
                  <span>Delete the alert "{a.name}"? Alerts it already raised stay in the SOC Center.</span>
                  <button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={() => act(() => api.delete(`/apm/weblogic/custom-alerts/${a.id}`, q), "The alert was deleted.")}>Delete</button>
                  <button type="button" className="cs-btn" disabled={busy} onClick={() => setDel(null)}>Cancel</button>
                </div>)}
            </li>))}
        </ul>)}
      {isAdmin && !form && (
        <div className="apm-wlc-btns">
          <button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={() => setForm(blank(kinds))}>Add an alert</button>
          <button type="button" className="cs-btn" disabled={busy}
            onClick={() => act(() => api.post("/apm/weblogic/alerts/check-now", {}, q), (x) => (x.error ? `The check failed: ${x.error}` : `Checked now: ${x.raised} new alert(s). An alert already open for the same machine is not raised twice.`))}>
            {busy ? "Checking..." : "Check all alerts now"}</button>
        </div>)}
      {form && (
        <div className="apm-wlc-form" role="group" aria-label={form.id ? "Change the alert" : "New alert"}>
          <div className="apm-wlc-grid">
            <div className="cs-field"><label htmlFor="wcu-name">Name</label>
              <input id="wcu-name" value={form.name} disabled={busy} maxLength={120} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="Connection pool exhausted" /></div>
            <div className="cs-field"><label htmlFor="wcu-kind">Raised by</label>
              <select id="wcu-kind" value={form.kind} disabled={busy} onChange={(e) => setForm({ ...form, kind: e.target.value, threshold: kinds[e.target.value]?.default ?? 1 })}>
                {Object.entries(kinds).map(([id, x]) => <option key={id} value={id}>{x.label}</option>)}</select></div>
            {k.match && (
              <div className="cs-field"><label htmlFor="wcu-match">{k.match}</label>
                <input id="wcu-match" value={form.match} disabled={busy} maxLength={300} onChange={(e) => setForm({ ...form, match: e.target.value })}
                  placeholder={form.kind === "log_text" ? "BEA-001129 or ORA-12541" : "/forms/"} /></div>)}
            <div className="cs-field"><label htmlFor="wcu-th">{form.kind === "log_text" ? "Lines (or more)" : form.kind === "slow_request" ? "Took this long, ms (or longer)" : form.kind === "http_errors" ? "Answers with 5xx (or more)" : "Heap percent (or above)"}</label>
              <input id="wcu-th" type="number" min="1" value={form.threshold} disabled={busy} onChange={(e) => setForm({ ...form, threshold: e.target.value })} /></div>
            {form.kind === "slow_request" && (
              <div className="cs-field"><label htmlFor="wcu-mc">Such requests (or more)</label>
                <input id="wcu-mc" type="number" min="1" value={form.min_count} disabled={busy} onChange={(e) => setForm({ ...form, min_count: e.target.value })} /></div>)}
            <div className="cs-field"><label htmlFor="wcu-win">{form.kind === "heap" ? "One alert per (minutes)" : "Within (minutes)"}</label>
              <input id="wcu-win" type="number" min="1" max="1440" value={form.window_minutes} disabled={busy} onChange={(e) => setForm({ ...form, window_minutes: e.target.value })} /></div>
            <div className="cs-field"><label htmlFor="wcu-sev">Severity</label>
              <select id="wcu-sev" value={form.severity} disabled={busy} onChange={(e) => setForm({ ...form, severity: e.target.value })}>
                {SEV.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></div>
          </div>
          <div className="cs-field"><label htmlFor="wcu-note">What to do when it is raised (optional, goes into the alert)</label>
            <input id="wcu-note" value={form.note} disabled={busy} maxLength={2000} onChange={(e) => setForm({ ...form, note: e.target.value })} /></div>
          <label className="apm-check"><input type="checkbox" checked={form.only} disabled={busy || !agent} onChange={(e) => setForm({ ...form, only: e.target.checked })} /> only for {agent || "this machine"} (unticked: every WebLogic machine)</label>
          <label className="apm-check"><input type="checkbox" checked={form.enabled} disabled={busy} onChange={(e) => setForm({ ...form, enabled: e.target.checked })} /> on</label>
          <div className="apm-wlc-btns">
            <button type="button" className="cs-btn cs-btn-primary" disabled={busy || invalid}
              onClick={() => act(() => (form.id ? api.put(`/apm/weblogic/custom-alerts/${form.id}`, body(), q) : api.post("/apm/weblogic/custom-alerts", body(), q)), "The alert was saved.")}>{busy ? "Saving..." : "Save"}</button>
            <button type="button" className="cs-btn" disabled={busy} onClick={() => setForm(null)}>Cancel</button>
          </div>
        </div>)}
    </div>);
}
