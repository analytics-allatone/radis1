import React, { useCallback, useEffect, useState } from "react";

import { Dialog, Msg } from "./bits";
import { checkReportMailbox, errText, fmtWhen, getSettings, saveSettings, senders as loadSenders } from "./phishApi";
import Readiness from "./Readiness";

const LOCKS = [
  "External recipients are refused at import and again at launch.",
  "Landing pages never read, transmit or store a typed credential.",
  "Templates use a generic placeholder identity — they can't clone a real third party's live sign-in.",
  "Every simulated email carries a hidden RADIS marker so inbox security can tell a drill from a real attack.",
];

/* v9.21.0 - Settings: the guardrails. Verified domains bound every audience and campaign; the public base URL
   is where recipients reach the tracking endpoints. */
export default function Settings({ canEdit, onGo }) {
  const [domains, setDomains] = useState([]);
  const [baseUrl, setBaseUrl] = useState("");
  const [input, setInput] = useState("");
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState(0);          // re-reads the checklist after a save
  // v9.24.0: approval, training and follow-up, the report mailbox
  const [x, setX] = useState({ require_approval: false, training_enabled: true, training_due_days: 7, reminder_days: 3, reminder_max: 2,
    notify_managers: false, report_mailbox: "", report_account_id: "" });
  const [last, setLast] = useState(null);         // result of the last mailbox check
  const [m365, setM365] = useState([]);
  const [checking, setChecking] = useState(false);
  const [askApproval, setAskApproval] = useState(false);
  const setx = (k, v) => setX((o) => ({ ...o, [k]: v }));
  const here = `${window.location.origin}/api/v1`; // this console's own address, as a starting point

  const take = (s) => {
    setDomains(s.verified_domains || []); setBaseUrl(s.public_base_url || "");
    setX({ require_approval: !!s.require_approval, training_enabled: s.training_enabled !== false, training_due_days: s.training_due_days ?? 7,
      reminder_days: s.reminder_days ?? 3, reminder_max: s.reminder_max ?? 2, notify_managers: !!s.notify_managers,
      report_mailbox: s.report_mailbox || "", report_account_id: s.report_account_id || "" });
    setLast(s.report_last_note ? { ok: s.report_last_ok, note: s.report_last_note, at: s.report_last_check } : null);
  };
  const load = useCallback(() => getSettings().then(take).catch((e) => setMsg({ err: errText(e) })), []);
  useEffect(() => { load(); loadSenders().then((d) => setM365((d.senders || []).filter((a) => a.channel_type === "outlook365"))).catch(() => {}); }, [load]);

  const addDomain = () => {
    const d = input.trim().toLowerCase().replace(/^@/, "");
    if (!d) return;
    if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(d)) { setMsg({ err: `“${d}” doesn't look like a domain.` }); return; }
    if (!domains.includes(d)) setDomains([...domains, d].sort());
    setInput("");
  };
  const save = () => {
    setBusy(true);
    saveSettings({ verified_domains: domains, public_base_url: baseUrl.trim(), require_approval: x.require_approval, training_enabled: x.training_enabled,
      training_due_days: Number(x.training_due_days), reminder_days: Number(x.reminder_days), reminder_max: Number(x.reminder_max),
      notify_managers: x.notify_managers, report_mailbox: x.report_mailbox.trim(), report_account_id: x.report_account_id ? Number(x.report_account_id) : null })
      .then((r) => { if (r.data) take(r.data); setMsg({ ok: "Settings saved." }); setSaved((n) => n + 1); }).catch((e) => setMsg({ err: errText(e) })).finally(() => setBusy(false));
  };
  const checkNow = () => {
    setChecking(true); setMsg(null);
    checkReportMailbox().then((r) => { setMsg({ ok: r.message }); load(); }).catch((e) => { setMsg({ err: errText(e) }); load(); }).finally(() => setChecking(false));
  };

  return (
    <div className="ph-pane">
      <h2 style={{ margin: 0 }}>Settings</h2>
      <Msg m={msg} />
      <Readiness onGo={onGo} reload={saved} here="settings" />
      <div className="cs-card">
        <h2>Verified sending domains</h2>
        <p className="cs-sub">The only domains a recipient may belong to. A domain not listed here can never be imported into an audience or sent to — this is what makes external recipients impossible.</p>
        <div className="ph-row" style={{ gap: 7, marginTop: 8 }}>
          {domains.length === 0 ? <span className="cs-sub">None yet.</span> : domains.map((d) => (
            <span key={d} className="ph-b a">{d}{canEdit && <button type="button" aria-label={`Remove ${d}`} style={{ border: "none", background: "none", cursor: "pointer", color: "inherit", padding: 0, marginLeft: 2 }} onClick={() => setDomains(domains.filter((x) => x !== d))}>✕</button>}</span>))}
        </div>
        {canEdit && <div className="ph-row" style={{ marginTop: 12 }}>
          <input className="ph-input" style={{ maxWidth: 260 }} value={input} placeholder="acme-corp.com"
            onChange={(e) => setInput(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); addDomain(); } }} />
          <button type="button" className="cs-btn" onClick={addDomain}>Add domain</button>
        </div>}
      </div>

      <div className="cs-card">
        <h2>Public base URL</h2>
        <p className="cs-sub">Where recipients reach the open pixel, click and report endpoints — the server's public address including the API path. Tracked links won't resolve without it.</p>
        <input className="ph-input" value={baseUrl} disabled={!canEdit} onChange={(e) => setBaseUrl(e.target.value)} placeholder="https://radis.yourco.com/api/v1" />
        <div className="hint" style={{ fontSize: 11.5, color: "var(--muted)", marginTop: 5 }}>Example: <span className="ph-mono">https://radis.yourco.com/api/v1</span> — must include <span className="ph-mono">/api/v1</span>.</div>
        {canEdit && baseUrl.trim() !== here && <div className="ph-row" style={{ marginTop: 9, gap: 9, flexWrap: "wrap" }}>
          <button type="button" className="cs-btn ra-btn-sm" onClick={() => setBaseUrl(here)}>Use this server’s address</button>
          <span className="cs-sub">Fills in <span className="ph-mono">{here}</span> — the address you are using now. Then press Save settings.</span>
        </div>}
        <div className="ph-note" style={{ marginTop: 10 }}>The link in every simulated email starts with this address, so <b>the recipients’ computers must be able to open it</b>. If your staff reach RADIS by another name or only through a VPN, enter that address instead. An address that only works on your own PC (localhost, a private IP they cannot reach) will send emails whose links do not open.</div>
      </div>

      <div className="cs-card">
        <h2>Approval before sending</h2>
        <label className="ph-switch"><input type="checkbox" checked={x.require_approval} disabled={!canEdit}
          onChange={(e) => (e.target.checked ? setx("require_approval", true) : setAskApproval(true))} />
          <span>A second person must approve every campaign
            <small>The author asks for approval; somebody else with write access approves or rejects it. Nobody can approve their own campaign. Nothing is sent
              — by hand, by schedule or by a programme — until it is approved. Changing the audience, template, landing page or sending account afterwards
              takes the approval away again.</small></span></label>
      </div>

      <div className="cs-card">
        <h2>Training and follow-up</h2>
        <label className="ph-switch"><input type="checkbox" checked={x.training_enabled} disabled={!canEdit} onChange={(e) => setx("training_enabled", e.target.checked)} />
          <span>Give a lesson to everyone who clicks a simulation
            <small>A short lesson with a few questions, on what they fell for. They reach it from the page they see after the click.</small></span></label>
        <div className="ph-three" style={{ marginTop: 14 }}>
          <div className="ph-field"><label htmlFor="st-due">Days to finish a lesson</label>
            <input id="st-due" className="ph-input" type="number" min="1" max="90" value={x.training_due_days} disabled={!canEdit || !x.training_enabled} onChange={(e) => setx("training_due_days", e.target.value)} /></div>
          <div className="ph-field"><label htmlFor="st-every">Remind every (days)</label>
            <input id="st-every" className="ph-input" type="number" min="1" max="30" value={x.reminder_days} disabled={!canEdit || !x.training_enabled} onChange={(e) => setx("reminder_days", e.target.value)} /></div>
          <div className="ph-field"><label htmlFor="st-max">Reminders at most</label>
            <input id="st-max" className="ph-input" type="number" min="0" max="10" value={x.reminder_max} disabled={!canEdit || !x.training_enabled} onChange={(e) => setx("reminder_max", e.target.value)} />
            <div className="hint">0 = no reminder e-mails.</div></div>
        </div>
        <label className="ph-switch"><input type="checkbox" checked={x.notify_managers} disabled={!canEdit} onChange={(e) => setx("notify_managers", e.target.checked)} />
          <span>Tell the manager when a person clicks in two or more simulations
            <small>One short e-mail, at most once in 30 days per person, and only to a manager inside your verified domains (the Manager column of the audience).
              It asks for a supportive conversation, not blame. Check with HR or your works council before switching this on.</small></span></label>
        <div className="ph-note" style={{ marginTop: 12 }}>Reminders and manager notices are sent from the sending account of the campaign the person clicked in, and only to addresses inside your verified domains.</div>
      </div>

      <div className="cs-card">
        <h2>Report-phishing mailbox</h2>
        <p className="cs-sub">Staff forward suspicious e-mail to one address. RADIS reads that mailbox every five minutes and marks a forwarded simulation as <b>reported</b> for
          the person it was sent to. It also counts the forwarded messages that are not a simulation — those may be real phishing and deserve a look.</p>
        <div className="ph-two">
          <div className="ph-field"><label htmlFor="st-box">Mailbox address</label>
            <input id="st-box" className="ph-input" type="email" value={x.report_mailbox} disabled={!canEdit} onChange={(e) => setx("report_mailbox", e.target.value)} placeholder="phishing@yourcompany.com" />
            <div className="hint">Leave empty to switch this off.</div></div>
          <div className="ph-field"><label htmlFor="st-boxacct">Read it with</label>
            <select id="st-boxacct" className="ph-select" value={x.report_account_id} disabled={!canEdit} onChange={(e) => setx("report_account_id", e.target.value)}>
              <option value="">Choose a Microsoft 365 account…</option>{m365.map((a) => <option key={a.id} value={a.id}>{a.label} · {a.identifier}</option>)}</select>
            <div className="hint">{m365.length === 0 ? "No Microsoft 365 channel account yet — add one under Alerts > Channel accounts. " : ""}Its app registration needs the application permission <span className="ph-mono">Mail.Read</span> with admin consent. Gmail mailboxes are not supported.</div></div>
        </div>
        {last && <div className={`cs-msg ${last.ok ? "cs-msg-ok" : "cs-msg-err"}`} role="status">{last.ok ? `Last check ${fmtWhen(last.at)}: ` : "The last check failed: "}{last.note}</div>}
        {canEdit && <div className="ph-row" style={{ marginTop: 10, gap: 9, flexWrap: "wrap" }}>
          <button type="button" className="cs-btn ra-btn-sm" disabled={checking || !x.report_mailbox.trim()} onClick={checkNow}>{checking ? "Checking…" : "Check now"}</button>
          <span className="cs-sub">Save the settings first if you changed the address.</span></div>}
      </div>

      {canEdit && <div className="ph-row"><button type="button" className="cs-btn cs-btn-primary ph-push" disabled={busy} onClick={save}>{busy ? "Saving…" : "Save settings"}</button></div>}
      {askApproval && (
        <Dialog title="Switch approval off?" onClose={() => setAskApproval(false)}>
          <p>Anyone with write access will again be able to launch a campaign alone. Campaigns that wait for approval can then be launched without it. This takes effect when you save the settings, and the change is written to the activity log.</p>
          <div className="ph-acts"><button type="button" className="cs-btn" onClick={() => setAskApproval(false)}>Keep approval</button>
            <button type="button" className="cs-btn cs-btn-danger" onClick={() => { setx("require_approval", false); setAskApproval(false); }}>Switch off</button></div>
        </Dialog>)}

      <div className="cs-card">
        <h2>Safety locks</h2>
        <p className="cs-sub">Built into the module — not switches. They are what keep simulation a training tool.</p>
        <div style={{ display: "flex", flexDirection: "column", gap: 9, marginTop: 8 }}>
          {LOCKS.map((t) => <div key={t} style={{ display: "flex", gap: 10, alignItems: "center" }}><span className="ph-b ok">Locked</span><span style={{ fontSize: 13 }}>{t}</span></div>)}
        </div>
      </div>

      <div className="cs-card">
        <h2>Access</h2>
        <p className="cs-sub" style={{ margin: 0 }}>This module is gated behind the <span className="ph-mono">awareness</span> permission. Read-only roles see results; only a role with <b>write</b> on awareness can launch a campaign.</p>
      </div>
    </div>
  );
}
