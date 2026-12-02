import React, { useCallback, useEffect, useState } from "react";

import { account, accountAction, accounts, day, dayTime, errText, inr, mailAccounts, mailTest, saasSettings, saveSaasSettings } from "./saasApi";
import "./Saas.css";

/* v9.17.0 - SaaS mode, the operator's page: every customer account, its trial, its RADIS, and the actions on it.
   Nothing here changes anything without a button and, where it matters, a reason. */
const STATUS = { pending_verify: "email not verified", onboarding: "setting up", provisioning: "being created", failed: "creation failed", trial: "trial",
  confirmed: "confirmed, awaiting payment", active: "paid", suspended: "suspended", ended: "ended" };
const EVENT = { signup: "signed up", "email.verified": "email verified", "password.set": "password chosen", "payment.recorded": "payment details recorded",
  "agreement.accepted": "agreement accepted", "radis.created": "RADIS created", "radis.create_failed": "creating the RADIS failed", "radis.create_retry": "creation tried again",
  "trial.extended": "trial extended", "trial.confirm_asked": "asked how to continue", "trial.confirmed": "customer answered", paid: "payment recorded", suspended: "suspended",
  resumed: "started again", deleted: "ended and database deleted", "verify_link.new": "new verification link", "verify_mail.failed": "verification mail not sent",
  "limit.reached": "no free place" };

function Action({ a, kind, onClose, onDone }) {
  const [v, setV] = useState({ days: 7, reason: "", paid_until: "", note: "", company: "" });
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [res, setRes] = useState(null);
  const T = { extend: "Extend the trial", paid: "Record a payment", suspend: "Suspend", resume: "Start again", delete: "End the account and delete its database",
    "verify-link": "New verification link", retry: "Create the RADIS again" }[kind];
  const run = async () => {
    setBusy(true); setErr("");
    const body = kind === "extend" ? { days: Number(v.days), reason: v.reason } : kind === "paid" ? { paid_until: v.paid_until, note: v.note }
      : kind === "delete" ? { company: v.company, reason: v.reason } : ["suspend", "resume"].includes(kind) ? { reason: v.reason } : {};
    try { const r = await accountAction(a.id, kind, body); setRes(r); onDone(); } catch (x) { setErr(errText(x)); }
    setBusy(false);
  };
  const needReason = ["extend", "suspend", "resume", "delete"].includes(kind);
  const ready = (!needReason || v.reason.trim().length >= 3) && (kind !== "paid" || v.paid_until) && (kind !== "delete" || v.company === a.company)
    && (kind !== "extend" || (v.days >= 1 && v.days <= 90));
  return (
    <div className="saas-modal-wrap" onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="saas-card saas-modal" role="dialog" aria-modal="true" aria-labelledby="saas-act-title">
        <div><h1 id="saas-act-title">{T}</h1><p className="saas-lead">{a.company} · {a.email}</p></div>
        {!res && (<>
          {kind === "extend" && <label className="saas-field">More days (1 to 90)<input type="number" min={1} max={90} value={v.days} onChange={(e) => setV({ ...v, days: e.target.value })} /></label>}
          {kind === "paid" && (<>
            <label className="saas-field">Paid until (the RADIS runs until the end of that day)<input type="date" value={v.paid_until} onChange={(e) => setV({ ...v, paid_until: e.target.value })} /></label>
            <label className="saas-field">Note (invoice or PO number)<input type="text" value={v.note} maxLength={300} onChange={(e) => setV({ ...v, note: e.target.value })} /></label>
            <p className="saas-note">This records money you have received. RADIS collects nothing itself.</p></>)}
          {kind === "suspend" && <p className="saas-note">Its RADIS stops within a few seconds: nobody of {a.company} can sign in and its agents cannot deliver. The database is kept.</p>}
          {kind === "delete" && (<>
            <div className="cs-msg cs-msg-err" role="alert">This deletes the database <code>{a.database}</code> with everything {a.company} collected. It cannot be undone.</div>
            <label className="saas-field">Type the company name to confirm: {a.company}<input type="text" value={v.company} onChange={(e) => setV({ ...v, company: e.target.value })} /></label></>)}
          {kind === "verify-link" && <p className="saas-note">Makes a new link (the old ones stop being useful once this one is used), tries to mail it, and shows it once so you can pass it on.</p>}
          {kind === "retry" && <p className="saas-note">Last error: {a.provision_error || "-"}</p>}
          {needReason && <label className="saas-field">Reason (kept in the history)<input type="text" value={v.reason} maxLength={300} onChange={(e) => setV({ ...v, reason: e.target.value })} /></label>}
        </>)}
        {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
        {res && <div className="cs-msg cs-msg-ok" role="status">{res.message}</div>}
        {res?.data?.link && (<>
          <div className="saas-linkbox"><code>{res.data.link}</code></div>
          <p className="saas-note">{res.data.sent ? "The link was also mailed to the customer." : `The mail was NOT sent${res.data.mail_error ? `: ${res.data.mail_error}` : ""}. Pass the link on yourself.`} It is shown only now.</p></>)}
        <div className="saas-actions">
          {!res && <button type="button" className={`cs-btn ${kind === "delete" || kind === "suspend" ? "cs-btn-danger" : "cs-btn-primary"}`} disabled={busy || !ready} onClick={run}>{busy ? "Working…" : T}</button>}
          <button type="button" className="cs-btn" onClick={onClose}>{res ? "Close" : "Cancel"}</button>
        </div>
      </div>
    </div>);
}

function actionsFor(a) {
  const s = a.status;
  return [s === "pending_verify" && "verify-link", s === "failed" && "retry", ["trial", "confirmed", "suspended"].includes(s) && a.trial && "extend",
    ["trial", "confirmed", "active", "suspended"].includes(s) && a.slot && "paid", ["trial", "confirmed", "active"].includes(s) && "suspend",
    s === "suspended" && "resume", ["suspended", "failed", "pending_verify", "onboarding"].includes(s) && "delete"].filter(Boolean);
}
const LABEL = { "verify-link": "New verification link", retry: "Create again", extend: "Extend trial", paid: "Record payment", suspend: "Suspend", resume: "Start again", delete: "End and delete" };

function Detail({ id, onAct, tick }) {
  const [d, setD] = useState(null);
  const [err, setErr] = useState("");
  useEffect(() => { account(id).then((x) => { setD(x); setErr(""); }).catch((x) => setErr(errText(x))); }, [id, tick]);
  if (err) return <div className="cs-msg cs-msg-err">{err}</div>;
  if (!d) return <div className="cs-sub" role="status">Loading…</div>;
  const a = d.account;
  const t = a.trial;
  return (
    <div className="cs-card" data-testid="account-detail">
      <h2>{a.company} <small>{a.contact} · {a.designation} · {a.email} · {a.phone}</small></h2>
      <div className="saas-actions">{actionsFor(a).map((k) => <button key={k} type="button" className="cs-btn" onClick={() => onAct(a, k)}>{LABEL[k]}</button>)}</div>
      <div className="cs-table-wrap"><table className="saas-kv"><tbody>
        <tr><th scope="row">State</th><td><span className={`saas-status ${a.status}`}>{STATUS[a.status] || a.status}</span>{a.status_note ? ` ${a.status_note}` : ""}</td></tr>
        {t && <tr><th scope="row">Trial</th><td>day {t.day} of {t.days_total}, {t.days_left} left, until {day(t.trial_end)}{a.extended_days ? ` (extended by ${a.extended_days} days)` : ""}</td></tr>}
        {t && <tr><th scope="row">Customer's answer</th><td>{t.confirm_choice ? `${{ upi: "monthly billing by UPI", po: `purchase order ${a.po_number || ""} (${a.po_email || ""})`, end: "end the trial" }[t.confirm_choice]} - ${a.confirm_by || ""}, ${dayTime(t.confirm_at)}` : "none yet"}</td></tr>}
        {t?.paid_until && <tr><th scope="row">Paid until</th><td>{day(t.paid_until)}</td></tr>}
        <tr><th scope="row">Payment details</th><td>{a.payment_state === "not_set" ? "not entered" : `UPI ${a.upi_id}${a.gstin ? `, GSTIN ${a.gstin}` : ", no GSTIN"} (recorded only - no gateway connected)`}</td></tr>
        <tr><th scope="row">Agreement</th><td>{a.agreement ? `version ${a.agreement.version}, accepted by ${a.agreement.name} on ${dayTime(a.agreement.at)} from ${a.agreement.ip}; text SHA-256 ${a.agreement.text_sha256}` : "not accepted"}</td></tr>
        <tr><th scope="row">RADIS</th><td>{a.slot ? <>database <code>{a.database}</code> · address <code>{a.address}</code> · agent port <code>{a.agent_port}</code> ·{" "}
          {a.process.running ? `running${a.process.memory_mb ? `, ${a.process.memory_mb} MB` : ""}${a.process.restarts ? `, restarted ${a.process.restarts} time(s)` : ""}` : "not running"}</> : "none"}</td></tr>
        {a.provision_error && <tr><th scope="row">Creation error</th><td>{a.provision_error}</td></tr>}
      </tbody></table></div>
      <h2>History</h2>
      <div className="cs-table-wrap"><table className="cs-table"><thead><tr><th>When</th><th>What</th><th>Who</th><th>Details</th></tr></thead>
        <tbody>{d.events.map((e, i) => (<tr key={i}><td>{dayTime(e.at)}</td><td>{EVENT[e.action] || e.action}</td><td>{e.actor}</td>
          <td className="cs-sub">{e.detail ? Object.entries(e.detail).filter(([, v]) => v !== null && v !== "").map(([k, v]) => `${k}: ${v}`).join(" · ") : ""}</td></tr>))}</tbody></table></div>
      {d.log_tail && (<><h2>Last lines of its RADIS log</h2><pre className="saas-log">{d.log_tail.split(" | ").join("\n")}</pre></>)}
    </div>);
}

function Settings() {
  const [s, setS] = useState(null);
  const [orig, setOrig] = useState(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState(null);
  const load = useCallback(() => saasSettings().then((d) => { const v = { ...d, price: d.price_inr ?? "" }; setS(v); setOrig(v); }).catch((x) => setMsg({ err: errText(x) })), []);
  useEffect(() => { load(); }, [load]);
  if (!s) return <div className="cs-card"><h2>Sign-up settings</h2>{msg?.err ? <div className="cs-msg cs-msg-err">{msg.err}</div> : <div className="cs-sub" role="status">Loading…</div>}</div>;
  const dirty = JSON.stringify(s) !== JSON.stringify(orig);
  const textChanged = s.agreement_text !== orig.agreement_text;
  const save = async () => {
    setBusy(true); setMsg(null);
    try {
      await saveSaasSettings({ ...(textChanged ? { agreement_text: s.agreement_text, agreement_version: s.agreement_version } : {}),
        ...(s.price === "" ? { clear_price: true } : { price_inr: Number(s.price) }), gst_percent: Number(s.gst_percent), signup_open: !!s.signup_open });
      setMsg({ ok: "Saved." }); await load();
    } catch (x) { setMsg({ err: errText(x) }); }
    setBusy(false);
  };
  return (
    <div className="cs-card" data-testid="saas-settings">
      <h2>Sign-up settings <small>what new customers see</small></h2>
      {s.agreement_is_standard && <div className="cs-msg cs-msg-warn" role="status">No agreement text of your own is saved, so new customers accept the <b>standard RADIS trial terms</b> shown below. They are a general template, not legal advice: read them, and replace them with your own text (with a new version name) when you have one. Sign-up works either way.</div>}
      <div className="saas-grid">
        <label className="saas-field">Price per month before GST (INR; empty = not announced)<input type="number" min={0} value={s.price} onChange={(e) => setS({ ...s, price: e.target.value })} /></label>
        <label className="saas-field">GST percent<input type="number" min={0} max={40} value={s.gst_percent} onChange={(e) => setS({ ...s, gst_percent: e.target.value })} /></label>
        <label className="saas-field">Agreement version{textChanged ? " (a changed text needs a new name)" : ""}<input type="text" value={s.agreement_version} maxLength={40} onChange={(e) => setS({ ...s, agreement_version: e.target.value })} /></label>
      </div>
      {s.price !== "" && <p className="saas-note">Customers see {inr(Number(s.price))} + {inr(Math.round(Number(s.price) * Number(s.gst_percent) / 100))} GST = {inr(Number(s.price) + Math.round(Number(s.price) * Number(s.gst_percent) / 100))} a month.</p>}
      <label className="saas-field">Agreement text (shown exactly like this; acceptances already recorded keep their own version)
        <textarea rows={12} value={s.agreement_text} onChange={(e) => setS({ ...s, agreement_text: e.target.value })} /></label>
      <label className="saas-check"><input type="checkbox" checked={!!s.signup_open} onChange={(e) => setS({ ...s, signup_open: e.target.checked })} /><span>Sign-up is open</span></label>
      {msg?.err && <div className="cs-msg cs-msg-err" role="alert">{msg.err}</div>}
      {msg?.ok && <div className="cs-msg cs-msg-ok" role="status">{msg.ok}</div>}
      <div className="saas-actions">
        <button type="button" className="cs-btn cs-btn-primary" disabled={busy || !dirty} onClick={save}>{busy ? "Saving…" : "Save"}</button>
        <button type="button" className="cs-btn" disabled={busy || !dirty} onClick={() => { setS(orig); setMsg(null); }}>Cancel</button>
      </div>
    </div>);
}

/* v9.25.2 - which mail accounts send the verification links and reset codes, and a test that names the reason when one does not */
function MailCard() {
  const [m, setM] = useState(null);
  const [to, setTo] = useState("");
  const [busy, setBusy] = useState(false);
  const [res, setRes] = useState(null);
  const [err, setErr] = useState("");
  const load = useCallback(() => mailAccounts().then((d) => setM(d || null)).catch(() => setM(null)), []);
  useEffect(() => { load(); }, [load]);
  if (!m) return null;
  const send = async (e) => {
    e.preventDefault();
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]{2,}$/.test(to.trim())) { setErr("Enter the email address the test mail should go to."); return; }
    setBusy(true); setErr(""); setRes(null);
    try { setRes(await mailTest(to.trim())); } catch (x) { setErr(errText(x)); }
    setBusy(false); load();
  };
  const result = (key) => res?.data?.accounts?.find((a) => a.key === key);
  return (
    <div className="cs-card" data-testid="saas-mail">
      <h2>Mail for sign-up <small>sends the verification links and the password-reset codes</small></h2>
      {!m.accounts.length && <div className="cs-msg cs-msg-warn" role="status">This server has no mail account, so no verification link or reset code can be sent. Add a Gmail or Outlook 365 sender under <b>Alerts → Channels → Add Sender</b> (it is used at once), or set <code>GMAIL_USER</code> and <code>GMAIL_APP_PASSWORD</code> in <code>.env</code> and run <code>docker compose up -d</code>.</div>}
      {m.notes.map((n) => <div key={n} className="cs-msg cs-msg-warn" role="status">{n}</div>)}
      {!!m.accounts.length && (<>
        <p className="saas-note">The accounts are tried in this order; the first one that works sends the mail. Settings from <code>.env</code> are the ones the running server sees - a change counts only after <code>docker compose up -d</code>.</p>
        <div className="cs-table-wrap"><table className="cs-table">
          <thead><tr><th>#</th><th>Account</th><th>Sends as</th><th>Mail server</th><th>Test result</th></tr></thead>
          <tbody>{m.accounts.map((a, i) => { const r = result(a.key); return (
            <tr key={a.key}><td>{i + 1}</td><td>{a.label}</td><td>{a.sender}</td><td>{a.server}</td>
              <td className="saas-mailres">{!r ? <span className="cs-sub">not tested yet</span> : r.ok ? <span className="cs-badge cs-badge-success">sent</span>
                : <><span className="cs-badge cs-badge-danger">not sent</span><div className="cs-sub">{r.error}</div></>}</td></tr>); })}</tbody></table></div>
        <form className="saas-actions saas-mailform" onSubmit={send} noValidate>
          <label className="saas-field saas-mailto">Send a test mail to<input type="email" value={to} placeholder="you@company.com" autoComplete="email" onChange={(e) => { setTo(e.target.value); if (err) setErr(""); }} /></label>
          <button type="submit" className="cs-btn cs-btn-primary" disabled={busy}>{busy ? "Sending…" : "Send test mail"}</button>
        </form>
        {res && <div className={`cs-msg ${res.data.accounts.some((a) => a.ok) ? "cs-msg-ok" : "cs-msg-err"}`} role="status">{res.message}{res.data.accounts.some((a) => a.ok) ? " Look in the inbox and in the spam folder." : " No verification link can be sent until one account works."}</div>}
      </>)}
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
    </div>);
}

export default function AccountsPage() {
  const [d, setD] = useState(null);
  const [err, setErr] = useState("");
  const [sel, setSel] = useState(null);
  const [act, setAct] = useState(null);
  const [tick, setTick] = useState(0);
  const load = useCallback(() => accounts().then((x) => { setD(x); setErr(""); }).catch((x) => setErr(x?.response?.status === 404 ? "This RADIS is not a SaaS installation (DEPLOY_MODE=saas)." : errText(x))), []);
  useEffect(() => { load(); const id = setInterval(load, 15000); return () => clearInterval(id); }, [load]);
  const done = () => { load(); setTick((n) => n + 1); };
  return (
    <div className="cs-page">
      <div className="cs-card">
        <h2>Customer accounts <small>{d ? `${d.limits.used} of ${d.limits.max_accounts} places in use · trial ${d.trial_days} days, answer asked on day ${d.confirm_day}` : ""}</small></h2>
        {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
        {d?.problems?.map((p) => <div key={p} className="cs-msg cs-msg-warn" role="status">{p}</div>)}
        {d && (
          <div className="cs-table-wrap"><table className="cs-table">
            <thead><tr><th>Company</th><th>Contact</th><th>State</th><th>Trial</th><th>Answer</th><th>RADIS</th><th>Signed up</th></tr></thead>
            <tbody>
              {d.accounts.map((a) => (
                <tr key={a.id} className={sel === a.id ? "sel" : ""}>
                  <td><button type="button" className="apm-ipbtn" onClick={() => setSel(a.id)} aria-label={`Open ${a.company}`}>{a.company}</button></td>
                  <td>{a.contact}<div className="cs-sub">{a.email}</div></td>
                  <td><span className={`saas-status ${a.status}`}>{STATUS[a.status] || a.status}</span></td>
                  <td>{a.trial ? `day ${a.trial.day} of ${a.trial.days_total} · until ${day(a.trial.trial_end)}` : "-"}</td>
                  <td>{a.trial?.confirm_choice ? { upi: "UPI", po: "PO", end: "end" }[a.trial.confirm_choice] : a.trial?.confirm_due ? "asked" : "-"}</td>
                  <td>{a.slot ? (a.process.running ? `running${a.process.memory_mb ? ` · ${a.process.memory_mb} MB` : ""}` : "stopped") : "-"}</td>
                  <td>{day(a.created_at)}</td>
                </tr>))}
              {!d.accounts.length && <tr><td colSpan={7}><div className="cs-empty">No sign-ups yet. The sign-up page is {d.public_base || "this server's address"}/app/trial</div></td></tr>}
            </tbody></table></div>)}
      </div>
      {sel && <Detail id={sel} tick={tick} onAct={(a, kind) => setAct({ a, kind })} />}
      <MailCard />
      <Settings />
      {act && <Action a={act.a} kind={act.kind} onClose={() => setAct(null)} onDone={done} />}
    </div>);
}
