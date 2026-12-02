import React, { useCallback, useEffect, useState } from "react";

import useMe from "../hooks/useMe";
import { confirmTrial, day, errText, inr, trial } from "./saasApi";
import "./Saas.css";

/* v9.17.0 - shown on every console page of a customer's RADIS in SaaS mode: "Trial: day N of 30". From day 21 it asks
   the super admin how to continue (monthly billing, purchase order, end the trial). Nothing is shown on an
   on-premises RADIS or to the operator's own staff. */
const CHOICES = (t) => [
  ["upi", "Continue with monthly billing by UPI", `${t.price?.total_inr ? `${inr(t.price.total_inr)} a month including GST` : "The price is confirmed to you first"}. ${t.operator} contacts you to set up the payment; nothing is debited from this page.`],
  ["po", "We will send a purchase order", "Your RADIS keeps running while the purchase order is processed."],
  ["end", "End the trial on its last day", "Your RADIS stops on the last day. Nothing is charged."],
];

export function ConfirmBox({ t, onClose, onDone }) {
  const [choice, setChoice] = useState(t.confirm_choice || "");
  const [poNo, setPoNo] = useState(t.po_number || "");
  const [poMail, setPoMail] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState("");
  const save = async () => {
    if (!choice) { setErr("Choose one of the three."); return; }
    if (choice === "po" && (!poNo.trim() || !poMail.trim())) { setErr("Enter the purchase order number and the email of your accounts department."); return; }
    setBusy(true); setErr("");
    try { const r = await confirmTrial({ choice, po_number: poNo.trim() || null, po_email: poMail.trim() || null }); setMsg(r.message); onDone(r.data); }
    catch (x) { setErr(errText(x)); }
    setBusy(false);
  };
  return (
    <div className="saas-modal-wrap" onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="saas-card saas-modal" role="dialog" aria-modal="true" aria-labelledby="saas-confirm-title">
        <div><h1 id="saas-confirm-title">How do you want to continue?</h1>
          <p className="saas-lead">Trial of {t.company}: day {t.day} of {t.days_total}, until {day(t.trial_end)}. You can change your answer until the last day.</p></div>
        <fieldset style={{ border: 0, padding: 0, margin: 0, display: "flex", flexDirection: "column", gap: 8 }} disabled={busy}>
          <legend className="cs-sub">Choose one</legend>
          {CHOICES(t).map(([k, title, text]) => (
            <label key={k} className={`saas-choice${choice === k ? " on" : ""}`}>
              <input type="radio" name="saas-continue" checked={choice === k} onChange={() => { setChoice(k); setErr(""); setMsg(""); }} />
              <span><b>{title}</b><span>{text}</span></span></label>))}
        </fieldset>
        {choice === "po" && (
          <div className="saas-grid">
            <label className="saas-field">Purchase order number<input type="text" value={poNo} disabled={busy} onChange={(e) => setPoNo(e.target.value)} /></label>
            <label className="saas-field">Email of your accounts department<input type="email" value={poMail} disabled={busy} onChange={(e) => setPoMail(e.target.value)} /></label>
          </div>)}
        {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
        {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
        <div className="saas-actions">
          <button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={save}>{busy ? "Saving…" : "Save my answer"}</button>
          <button type="button" className="cs-btn" onClick={onClose}>{msg ? "Close" : "Cancel"}</button>
        </div>
      </div>
    </div>);
}

const ANSWER = { upi: "monthly billing by UPI", po: "a purchase order", end: "to end the trial on its last day" };

export default function TrialBanner() {
  const me = useMe();
  const tenant = me?.deployment?.mode === "tenant";
  const [t, setT] = useState(null);
  const [open, setOpen] = useState(false);
  const load = useCallback(() => Promise.resolve().then(trial).then((d) => setT(d || null)).catch(() => setT(null)), []);
  useEffect(() => { if (tenant) load(); }, [tenant, load]);
  if (!tenant || !t || !["trial", "confirmed"].includes(t.status)) return null;
  return (
    <>
      <div className={`saas-banner${t.confirm_due ? " due" : ""}`} role="status" data-testid="trial-banner">
        <span><b>Trial: day {t.day} of {t.days_total}.</b> {t.days_left} day{t.days_left === 1 ? "" : "s"} left, until {day(t.trial_end)}.
          {t.confirm_choice ? ` Your answer: ${ANSWER[t.confirm_choice]}.` : t.confirm_due ? " Please tell us how you want to continue." : ` On day ${t.confirm_day} we ask how you want to continue.`}</span>
        {t.can_confirm && (t.confirm_due || t.confirm_choice)
          && <button type="button" className={`cs-btn${t.confirm_due ? " cs-btn-primary" : ""}`} onClick={() => setOpen(true)}>{t.confirm_choice ? "Change my answer" : "Choose now"}</button>}
      </div>
      {open && <ConfirmBox t={t} onClose={() => setOpen(false)} onDone={(n) => setT({ ...t, ...n })} />}
    </>);
}
