import React, { useCallback, useEffect, useState } from "react";

import api from "../api/api";

const errText = (e) => e?.response?.data?.detail || e?.response?.data?.message || e?.message || "The request failed.";
/**
 * v9.11.0 - send a text (an error with its explanation, a thread-dump summary) to a person, through a sender
 * account of Administration -> Messages. Nothing is sent before Send; the text can be edited first.
 */
export function SendTo({ subject, body, onClose }) {
  const [accounts, setAccounts] = useState(null);
  const [acc, setAcc] = useState("");
  const [to, setTo] = useState("");
  const [subj, setSubj] = useState(subject || "");
  const [text, setText] = useState(body || "");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState(null);
  useEffect(() => {
    api.get("/channel-accounts", { skipGlobalLoader: true })
      .then((r) => { const a = (r.data?.accounts || []).filter((x) => x.is_active); setAccounts(a); if (a[0]) setAcc(String(a[0].id)); })
      .catch((e) => { setAccounts([]); setMsg({ ok: false, text: errText(e) }); });
  }, []);
  const chosen = (accounts || []).find((a) => String(a.id) === acc);
  const send = async () => {
    setBusy(true); setMsg(null);
    try {
      const r = await api.post(`/channel-accounts/${acc}/send`, { recipient: to.trim(), subject: subj, body: text }, { skipGlobalLoader: true });
      setMsg({ ok: true, text: `Sent to ${r.data?.sent_to || to.trim()} from ${r.data?.sent_from || chosen?.identifier}.` });
    } catch (e) { setMsg({ ok: false, text: errText(e) }); } finally { setBusy(false); }
  };
  return (
    <div className="apm-send" role="group" aria-label="Send this">
      {accounts === null ? <span className="cs-sub">Loading the sender accounts...</span> : accounts.length === 0 ? (
        <div className="cs-msg cs-msg-err" role="alert">No sender account is set up. Add one under Administration - Messages (Gmail, Outlook 365, Teams, Telegram, WhatsApp, SMS), then send from here.</div>
      ) : (<>
        <div className="apm-send-grid">
          <div className="cs-field"><label htmlFor="apm-send-acc">Send from</label>
            <select id="apm-send-acc" value={acc} onChange={(e) => setAcc(e.target.value)} disabled={busy}>
              {accounts.map((a) => <option key={a.id} value={a.id}>{a.label || a.identifier} ({a.channel_type})</option>)}</select></div>
          <div className="cs-field"><label htmlFor="apm-send-to">To</label>
            <input id="apm-send-to" value={to} onChange={(e) => setTo(e.target.value)} disabled={busy} autoComplete="off"
              placeholder={chosen && ["gmail", "outlook365", "jira"].includes(chosen.channel_type) ? "name@example.com" : "the recipient for this channel"} /></div>
        </div>
        <div className="cs-field"><label htmlFor="apm-send-subj">Subject</label>
          <input id="apm-send-subj" value={subj} onChange={(e) => setSubj(e.target.value)} disabled={busy} /></div>
        <div className="cs-field"><label htmlFor="apm-send-body">Text</label>
          <textarea id="apm-send-body" rows={8} className="apm-mono" value={text} onChange={(e) => setText(e.target.value)} disabled={busy} /></div>
      </>)}
      {msg && <div className={`cs-msg ${msg.ok ? "cs-msg-ok" : "cs-msg-err"}`} role={msg.ok ? "status" : "alert"}>{msg.text}</div>}
      <div className="apm-wlc-btns">
        {(accounts || []).length > 0 && <button type="button" className="cs-btn cs-btn-primary" disabled={busy || !acc || !to.trim() || !text.trim()} onClick={send}>{busy ? "Sending..." : "Send"}</button>}
        <button type="button" className="cs-btn" disabled={busy} onClick={onClose}>{msg?.ok ? "Close" : "Cancel"}</button>
      </div>
    </div>
  );
}

/** A "Send..." button that opens SendTo under it. */
export function SendButton({ subject, body, label = "Send this to someone" }) {
  const [open, setOpen] = useState(false);
  return (<>
    {!open && <div><button type="button" className="cs-btn" onClick={() => setOpen(true)}>{label}</button></div>}
    {open && <SendTo subject={subject} body={body} onClose={() => setOpen(false)} />}
  </>);
}

export { ThreadDump } from "./ApmWlsThreads";

const PARAM_LABEL = { minutes: "minutes", threads: "stuck threads", percent: "heap %", waiting: "waiting requests", leaked: "leaked connections (0 = off)",
  errors: "error lines", window_minutes: "one alert per (minutes)" };

/**
 * v9.11.0 - the WebLogic alert rules and the scheduled WebLogic report, on the WebLogic page. Changes are made
 * in an edit form and only stored with Save.
 */
export function WlsAlerts({ agent, isAdmin }) {
  const [rules, setRules] = useState(null);
  const [scheds, setScheds] = useState(null);
  const [edit, setEdit] = useState(null);         // {rule_id: {enabled, params}}
  const [form, setForm] = useState(null);         // new report
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState(null);
  const load = useCallback(() => Promise.all([
    api.get("/detections/rules", { skipGlobalLoader: true }).then((r) => setRules((Array.isArray(r.data?.data) ? r.data.data : []).filter((x) => x.category === "weblogic"))),
    api.get("/compliance/scheduled-reports", { skipGlobalLoader: true }).then((r) => setScheds((Array.isArray(r.data?.data) ? r.data.data : []).filter((x) => x.report_type === "weblogic"))).catch(() => setScheds([])),
  ]).catch((e) => setMsg({ ok: false, text: errText(e) })), []);
  useEffect(() => { load(); }, [load]);

  const saveRules = async () => {
    setBusy(true); setMsg(null);
    try {
      for (const r of rules) {
        const e = edit[r.rule_id];
        const params = Object.fromEntries(Object.entries(e.params).map(([k, v]) => [k, Number(v)]));
        if (e.enabled !== r.enabled || JSON.stringify(params) !== JSON.stringify(r.params)) {
          await api.patch(`/detections/rules/${r.rule_id}`, { enabled: e.enabled, params }, { skipGlobalLoader: true });
        }
      }
      setEdit(null); setMsg({ ok: true, text: "The alert rules were saved." }); await load();
    } catch (e) { setMsg({ ok: false, text: errText(e) }); } finally { setBusy(false); }
  };
  const saveReport = async () => {
    setBusy(true); setMsg(null);
    try {
      await api.post("/compliance/scheduled-reports", { name: form.name.trim() || "WebLogic daily report", report_type: "weblogic", cadence: form.cadence,
        run_time: form.run_time, timezone: form.timezone, day_of_week: form.cadence === "weekly" ? 0 : null, day_of_month: form.cadence === "monthly" ? 1 : null,
        recipients: form.recipients.split(/[,;\s]+/).filter(Boolean), filters: form.only ? { agent } : null, enabled: true }, { skipGlobalLoader: true });
      setForm(null); setMsg({ ok: true, text: "The report is scheduled. It is listed under Administration - Scheduled reports, where it can be changed, run now or removed." }); await load();
    } catch (e) { setMsg({ ok: false, text: errText(e) }); } finally { setBusy(false); }
  };
  if (!rules) return <div className="cs-sub" role="status">Loading the alert rules...</div>;
  const bad = edit && rules.some((r) => Object.values(edit[r.rule_id].params).some((v) => v === "" || Number.isNaN(Number(v)) || Number(v) < 0));
  return (
    <div className="apm-wlc">
      {msg && <div className={`cs-msg ${msg.ok ? "cs-msg-ok" : "cs-msg-err"}`} role={msg.ok ? "status" : "alert"}>{msg.text}</div>}
      <div className="cs-table-wrap">
        <table className="cs-table apm-wl-table apm-wla-table">
          <caption className="cs-sub">Alerts go to the SOC Center and to the people and channels of your alert routing, like every other alert.</caption>
          <thead><tr><th scope="col">Alert</th><th scope="col">On</th><th scope="col">Thresholds</th><th scope="col" className="apm-num">Raised</th></tr></thead>
          <tbody>{rules.map((r) => {
            const e = edit?.[r.rule_id];
            return (
              <tr key={r.rule_id} data-testid={`wls-rule-${r.rule_id}`}>
                <th scope="row">{r.name}<div className="cs-sub">{r.rule_id} - {r.description}</div></th>
                <td>{e ? <label className="apm-check"><input type="checkbox" checked={e.enabled} disabled={busy} aria-label={`${r.name} on`}
                  onChange={(ev) => setEdit({ ...edit, [r.rule_id]: { ...e, enabled: ev.target.checked } })} /> on</label>
                  : <span className={`cs-badge ${r.enabled ? "cs-badge-success" : "cs-badge-neutral"}`}>{r.enabled ? "on" : "off"}</span>}</td>
                <td>{Object.entries(e ? e.params : r.params || {}).map(([k, v]) => (e ? (
                  <label key={k} className="apm-wla-param">{PARAM_LABEL[k] || k}
                    <input type="number" min="0" value={v} disabled={busy} aria-label={`${r.name}: ${PARAM_LABEL[k] || k}`}
                      onChange={(ev) => setEdit({ ...edit, [r.rule_id]: { ...e, params: { ...e.params, [k]: ev.target.value } } })} /></label>
                ) : <div key={k} className="cs-sub">{PARAM_LABEL[k] || k}: <b>{String(v)}</b></div>))}</td>
                <td className="apm-num">{r.fired || 0}</td>
              </tr>);
          })}</tbody>
        </table>
      </div>
      {isAdmin && (edit ? (
        <div className="apm-wlc-btns">
          <button type="button" className="cs-btn cs-btn-primary" disabled={busy || bad} onClick={saveRules}>{busy ? "Saving..." : "Save"}</button>
          <button type="button" className="cs-btn" disabled={busy} onClick={() => setEdit(null)}>Cancel</button>
        </div>
      ) : <div><button type="button" className="cs-btn" onClick={() => { setMsg(null); setEdit(Object.fromEntries(rules.map((r) => [r.rule_id, { enabled: r.enabled, params: { ...(r.params || {}) } }]))); }}>Change the alerts</button></div>)}

      <h3 className="apm-section-title">Scheduled WebLogic report</h3>
      {(scheds || []).length === 0 ? <p className="cs-sub">No WebLogic report is scheduled. The report is a PDF with the servers' state, requests, the 10 slowest requests,
        stuck threads, server-log errors with their meaning, and the lines that need attention.</p> : (
        <ul className="apm-wla-scheds">{scheds.map((s) => (
          <li key={s.id}><b>{s.name}</b> - {s.cadence} at {s.run_time} ({s.timezone}) to {(s.recipients || []).join(", ") || "the chosen channels"}
            {" "}<span className={`cs-badge ${s.enabled ? "cs-badge-success" : "cs-badge-neutral"}`}>{s.enabled ? "on" : "off"}</span>
            {s.last_status && <span className="cs-sub"> - last run: {s.last_status}{s.last_error ? ` (${s.last_error})` : ""}</span>}</li>))}</ul>)}
      {isAdmin && (form ? (
        <div className="apm-wlc-confirm" role="group" aria-label="Schedule a WebLogic report">
          <div className="apm-send-grid">
            <div className="cs-field"><label htmlFor="wla-name">Name</label><input id="wla-name" value={form.name} disabled={busy} onChange={(e) => setForm({ ...form, name: e.target.value })} /></div>
            <div className="cs-field"><label htmlFor="wla-cad">How often</label>
              <select id="wla-cad" value={form.cadence} disabled={busy} onChange={(e) => setForm({ ...form, cadence: e.target.value })}>
                <option value="daily">Every day (last 24 hours)</option><option value="weekly">Every Monday (last 7 days)</option><option value="monthly">On the 1st (last 30 days)</option></select></div>
            <div className="cs-field"><label htmlFor="wla-time">At</label><input id="wla-time" type="time" value={form.run_time} disabled={busy} onChange={(e) => setForm({ ...form, run_time: e.target.value })} /></div>
            <div className="cs-field"><label htmlFor="wla-tz">Time zone</label><input id="wla-tz" value={form.timezone} disabled={busy} onChange={(e) => setForm({ ...form, timezone: e.target.value })} /></div>
          </div>
          <div className="cs-field"><label htmlFor="wla-to">Send to (email addresses, separated by commas)</label>
            <input id="wla-to" value={form.recipients} disabled={busy} placeholder="it-head@example.com, dba@example.com" onChange={(e) => setForm({ ...form, recipients: e.target.value })} /></div>
          <label className="apm-check"><input type="checkbox" checked={form.only} disabled={busy} onChange={(e) => setForm({ ...form, only: e.target.checked })} /> only {agent} (unticked: every WebLogic machine)</label>
          <p className="cs-sub">The email is sent from the server's default sender; a sender account and Slack / Teams channels can be chosen under Administration - Scheduled reports.</p>
          <div className="apm-wlc-btns">
            <button type="button" className="cs-btn cs-btn-primary" disabled={busy || !/^\S+@\S+\.\S+/.test(form.recipients.trim()) || !form.run_time} onClick={saveReport}>{busy ? "Saving..." : "Save"}</button>
            <button type="button" className="cs-btn" disabled={busy} onClick={() => setForm(null)}>Cancel</button>
          </div>
        </div>
      ) : <div><button type="button" className="cs-btn" onClick={() => { setMsg(null); setForm({ name: "WebLogic daily report", cadence: "daily", run_time: "08:00", timezone: "Asia/Kolkata", recipients: "", only: false }); }}>Schedule a report</button></div>)}
    </div>
  );
}
