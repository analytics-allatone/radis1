import React, { useCallback, useEffect, useMemo, useState } from "react";

import { Dialog, Msg, Outcome, StatusChip } from "./bits";
import {
  audiences as loadAudiences, campaigns as loadCampaigns, cancelCampaign, createCampaign, deleteCampaign,
  errText, landingPages as loadLanding, launchCampaign, markReported, results as loadResults,
  saveCampaign, senders as loadSenders, sendMore, templates as loadTemplates, testEmail,
  browserZone, fmtWhen, fromLocalInput, scheduleCampaign, scheduleText, toLocalInput, unscheduleCampaign,
  approveCampaign, rejectCampaign, requestApproval,
} from "./phishApi";
import { downloadFile } from "../Console/scheduleFormat";
import Readiness from "./Readiness";
import ScheduleFields from "./ScheduleFields";

// v9.23.0: `when` (now | later) and `start_local` are the wizard's own fields; the server gets start_at
const EMPTY = { name: "", audience_id: null, template_id: null, landing_page_id: null, account_id: null, auto_train: true, run_days: 5,
  when: "now", start_local: "", spread_minutes: 0, window_start: null, window_end: null, weekdays_only: false, timezone: browserZone() };
const toBody = (d) => { const { when, start_local, ...rest } = d; return { ...rest, start_at: when === "later" ? fromLocalInput(start_local) : null }; };
const STEPS = ["Audience", "Email template", "Landing page", "Sender & schedule", "Review"];

/* v9.21.0 - Campaigns: list ↔ five-step wizard ↔ results. Nothing is sent until the explicit launch confirm. */
export default function Campaigns({ canEdit, onGo }) {
  const [view, setView] = useState("list");        // list | wizard | results
  const [rows, setRows] = useState(null);
  const [msg, setMsg] = useState(null);
  const [refs, setRefs] = useState({ audiences: [], templates: [], landing: [], senders: [] });
  const [draft, setDraft] = useState(EMPTY);
  const [editId, setEditId] = useState(null);
  const [step, setStep] = useState(0);
  const [confirm, setConfirm] = useState(null);     // the campaign about to launch
  const [resId, setResId] = useState(null);
  // v9.24.0 approval: is it required, who am I, what the edited campaign was approved for, and the open dialog
  const [gate, setGate] = useState({ required: false, me: "" });
  const [approvedFor, setApprovedFor] = useState(null);
  const [decide, setDecide] = useState(null);       // { c, kind: "request" | "approve" | "reject" }

  const loadList = useCallback(() => loadCampaigns().then((d) => { setRows(d.campaigns || []); setGate({ required: !!d.require_approval, me: d.me || "" }); })
    .catch((e) => setMsg({ err: errText(e) })), []);
  const loadRefs = useCallback(() => Promise.all([loadAudiences(), loadTemplates(), loadLanding(), loadSenders()])
    .then(([a, t, l, s]) => setRefs({ audiences: a.audiences || [], templates: t.templates || [], landing: l.landing_pages || [], senders: s.senders || [] }))
    .catch(() => {}), []);
  useEffect(() => { loadList(); loadRefs(); }, [loadList, loadRefs]);

  const startNew = () => { setDraft(EMPTY); setEditId(null); setApprovedFor(null); setStep(0); setView("wizard"); setMsg(null); };
  const WHO_WHAT = ["audience_id", "template_id", "landing_page_id", "account_id"];
  // approved, and still for the same people, e-mail, page and sender
  const stillApproved = !gate.required || (!!approvedFor && WHO_WHAT.every((k) => approvedFor[k] === draft[k]));
  const editRow = (c) => {
    setDraft({ name: c.name, audience_id: c.audience_id, template_id: c.template_id, landing_page_id: c.landing_page_id, account_id: c.account_id,
      auto_train: c.auto_train, run_days: c.run_days || 5, when: c.start_at ? "later" : "now", start_local: toLocalInput(c.start_at),
      spread_minutes: c.spread_minutes || 0, window_start: c.window_start ?? null, window_end: c.window_end ?? null,
      weekdays_only: !!c.weekdays_only, timezone: c.timezone || browserZone() });
    setApprovedFor(c.approval?.status === "approved" ? c : null);
    setEditId(c.id); setStep(0); setView("wizard"); setMsg(null);
  };

  const saveDraft = async () => {
    try {
      if (editId) { await saveCampaign(editId, toBody(draft)); return editId; }
      const r = await createCampaign(toBody(draft)); setEditId(r.data.id); return r.data.id;
    } catch (e) { setMsg({ err: errText(e) }); throw e; }
  };
  const next = async () => {
    // persist progress on each step so a half-built campaign survives
    if (canEdit) { try { await saveDraft(); } catch { return; } }
    setStep((s) => Math.min(STEPS.length - 1, s + 1));
  };

  const doLaunch = async () => {
    const id = confirm.id; setConfirm(null);
    try {
      const r = await launchCampaign(id);
      setMsg(r.data?.failed ? { err: r.message } : { ok: `Launched. ${r.message || ""}` });   // v9.22.1: a refused send says why
      setView("list"); loadList();
    } catch (e) { setMsg({ err: errText(e) }); }
  };
  const launchFromWizard = async () => {
    try { const id = await saveDraft(); const c = { ...draft, id }; setConfirm(c); } catch { /* shown */ }
  };
  // v9.23.0: a start time in the future = the scheduler starts it; nothing is sent now
  const scheduleFromWizard = async () => {
    const when = fromLocalInput(draft.start_local);
    if (!when) { setMsg({ err: "Choose the date and time the campaign should start (step 4)." }); return; }
    try {
      const id = await saveDraft();
      const r = await scheduleCampaign(id, when);
      setMsg({ ok: r.message }); setView("list"); loadList();
    } catch (e) { if (e?.response) setMsg({ err: errText(e) }); }
  };

  const askFromWizard = async () => {
    try { const id = await saveDraft(); setDecide({ c: { ...draft, id }, kind: "request" }); } catch { /* shown */ }
  };
  const doDecide = async (note) => {
    const { c, kind } = decide;
    const fn = kind === "request" ? requestApproval : kind === "approve" ? approveCampaign : rejectCampaign;
    const r = await fn(c.id, note);          // an error is shown inside the dialog
    setDecide(null); setMsg({ ok: r.message }); setView("list"); loadList();
  };

  const act = async (fn, okMsg) => { try { const r = await fn(); setMsg({ ok: okMsg || "Done." }); loadList(); return r; } catch (e) { setMsg({ err: errText(e) }); } };

  if (view === "results") return <Results id={resId} canEdit={canEdit} onBack={() => { setView("list"); loadList(); }} />;

  if (view === "wizard") {
    return (
      <div className="ph-pane">
        <div className="ph-row"><h2 style={{ margin: 0 }}>{editId ? "Edit campaign" : "New campaign"}</h2>
          <button type="button" className="cs-btn ra-btn-sm ph-push" onClick={() => { setView("list"); loadList(); }}>Cancel</button></div>
        <Msg m={msg} />
        {step === STEPS.length - 1 && <Readiness onGo={onGo} onlyWhenMissing />}
        <div className="ph-steps">{STEPS.map((s, i) => (
          <div key={s} className={`st${i === step ? " on" : ""}${i < step ? " done" : ""}`}><b>{i + 1}</b> {s}</div>))}</div>
        <div className="cs-card">
          <WizardStep step={step} draft={draft} setDraft={setDraft} refs={refs} />
        </div>
        <div className="ph-row">
          <button type="button" className="cs-btn" disabled={step === 0} onClick={() => setStep((s) => Math.max(0, s - 1))}>‹ Back</button>
          <div className="ph-push" style={{ display: "flex", gap: 9 }}>
            {step < STEPS.length - 1
              ? <button type="button" className="cs-btn cs-btn-primary" onClick={next}>Next ›</button>
              : !stillApproved
                ? <button type="button" className="cs-btn cs-btn-primary" disabled={!canEdit} onClick={askFromWizard}>Save &amp; request approval</button>
              : draft.when === "later"
                ? <button type="button" className="cs-btn cs-btn-primary" disabled={!canEdit} onClick={scheduleFromWizard}>Schedule campaign</button>
                : <button type="button" className="cs-btn cs-btn-primary" disabled={!canEdit} onClick={launchFromWizard}>🚀 Review &amp; launch</button>}
          </div>
        </div>
        {step === STEPS.length - 1 && gate.required && !stillApproved && <div className="ph-note">Approval is required (Settings). When you ask for it, another person with write
          access approves or rejects this campaign; after that it can be launched or scheduled. Nothing is sent before.</div>}
        {confirm && <LaunchConfirm c={confirm} refs={refs} onClose={() => setConfirm(null)} onConfirm={doLaunch} />}
        {decide && <Decide d={decide} onClose={() => setDecide(null)} onConfirm={doDecide} />}
      </div>
    );
  }

  // ── list ──
  return (
    <div className="ph-pane">
      <div className="ph-row"><h2 style={{ margin: 0 }}>Campaigns</h2>
        {canEdit && <button type="button" className="cs-btn cs-btn-primary ph-push" onClick={startNew}>＋ New campaign</button>}</div>
      <Msg m={msg} />
      <Readiness onGo={onGo} onlyWhenMissing />
      {rows === null ? <div className="cs-sub" role="status">Loading…</div>
        : rows.length === 0 ? <div className="cs-empty">No campaign yet. {canEdit ? "Create one to get started." : ""}</div>
          : <div className="ph-list">{rows.map((c) => (
            <div className="ph-lrow" key={c.id}>
              <div className="ic">{c.status === "completed" ? "✅" : c.status === "running" ? "📨" : c.status === "scheduled" ? "🗓️" : "🎣"}</div>
              <div className="meta"><h3>{c.name} <StatusChip s={c.status} />{c.program_id ? <span className="ph-b n">Programme</span> : null}</h3>
                <p>{c.status === "scheduled" ? <>Starts <b>{fmtWhen(c.start_at)}</b> · {scheduleText(c)}</> : <>{c.target_count || c.targets || 0} recipients{c.sent ? ` · ${c.sent} sent` : ""}</>}</p>
                {c.status === "draft" && <ApprovalLine c={c} gate={gate} />}
                {c.last_error && c.status !== "completed" && <div className="ph-err-line" role="alert">{c.last_error}</div>}</div>
              <div className="nums">
                <div><b>{c.opened || 0}</b><span>Opened</span></div>
                <div><b style={{ color: c.click_rate >= 20 ? "var(--danger)" : "inherit" }}>{c.click_rate || 0}%</b><span>Clicked</span></div>
                <div><b className="good">{c.report_rate || 0}%</b><span>Reported</span></div>
              </div>
              <div style={{ display: "flex", gap: 7, flexWrap: "wrap" }}>
                {(c.status === "running" || c.status === "completed")
                  ? <button type="button" className="cs-btn ra-btn-sm" onClick={() => { setResId(c.id); setView("results"); }}>Results</button>
                  : <button type="button" className="cs-btn ra-btn-sm" onClick={() => editRow(c)} disabled={!canEdit}>Edit</button>}
                {c.status === "draft" && canEdit && !(gate.required && c.approval?.status === "pending") && <button type="button" className="cs-btn cs-btn-primary ra-btn-sm" onClick={() => editRow(c)}>Continue</button>}
                {c.status === "draft" && canEdit && c.approval?.status === "pending" && <>
                  <button type="button" className="cs-btn cs-btn-primary ra-btn-sm" disabled={sameUser(c, gate)} title={sameUser(c, gate) ? "You asked for this approval; another person has to give it." : undefined}
                    onClick={() => setDecide({ c, kind: "approve" })}>Approve</button>
                  <button type="button" className="cs-btn ra-btn-sm" onClick={() => setDecide({ c, kind: "reject" })}>Reject</button></>}
                {c.status === "draft" && canEdit && gate.required && c.approval?.status === "approved" && <button type="button" className="cs-btn ra-btn-sm" onClick={() => setConfirm(c)}>🚀 Launch</button>}
                {c.status === "scheduled" && canEdit && <button type="button" className="cs-btn ra-btn-sm" onClick={() => act(() => unscheduleCampaign(c.id), "Back to a draft. It will not start by itself.")}>Take off schedule</button>}
                {c.status === "running" && canEdit && <button type="button" className="cs-btn cs-btn-danger ra-btn-sm" onClick={() => act(() => cancelCampaign(c.id), "Campaign cancelled.")}>Cancel</button>}
                {(c.status === "draft" || c.status === "scheduled") && canEdit && <button type="button" className="cs-btn cs-btn-danger ra-btn-sm" onClick={() => act(() => deleteCampaign(c.id), "Deleted.")}>Delete</button>}
              </div>
            </div>))}</div>}
      {confirm && <LaunchConfirm c={confirm} refs={refs} onClose={() => setConfirm(null)} onConfirm={doLaunch} />}
      {decide && <Decide d={decide} onClose={() => setDecide(null)} onConfirm={doDecide} />}
    </div>
  );
}

/* ── v9.24.0: approval ────────────────────────────────────────────────────── */
const sameUser = (c, gate) => !!gate.me && (c.approval?.requested_by || "").toLowerCase() === gate.me.toLowerCase();

function ApprovalLine({ c, gate }) {
  const a = c.approval || { status: "none" };
  if (a.status === "pending") return (
    <div className="ph-approval"><span className="ph-b medium">Waiting for approval</span>
      <span>asked by {a.requested_by} {fmtWhen(a.requested_at)}{a.note ? ` — “${a.note}”` : ""}{sameUser(c, gate) ? " · another person has to approve it" : ""}</span></div>);
  if (a.status === "approved") return (
    <div className="ph-approval"><span className="ph-b ok">Approved</span><span>by {a.decided_by} {fmtWhen(a.decided_at)}</span></div>);
  if (a.status === "rejected") return (
    <div className="ph-approval"><span className="ph-b critical">Rejected</span><span>by {a.decided_by}{a.note ? ` — “${a.note}”` : ""}. Change it and ask again.</span></div>);
  return gate.required ? <div className="ph-approval"><span className="ph-b n">Needs approval</span><span>Continue to the last step to ask for it.</span></div> : null;
}

function Decide({ d, onClose, onConfirm }) {
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  const T = {
    request: { title: `Ask for approval of “${d.c.name}”?`, text: "Another person with write access to Phishing simulation approves or rejects it. Nothing is sent until then.",
      label: "Note for the approver (optional)", btn: "Request approval", cls: "cs-btn-primary" },
    approve: { title: `Approve “${d.c.name}”?`, text: d.c.program_id ? "This campaign was prepared by a recurring programme. Approving it sends it now."
      : "After approval its author can launch or schedule it.", label: "Note (optional)", btn: "Approve", cls: "cs-btn-primary" },
    reject: { title: `Reject “${d.c.name}”?`, text: "Nothing is sent. The author can change the campaign and ask again.", label: "Why (shown to the author)", btn: "Reject campaign", cls: "cs-btn-danger" },
  }[d.kind];
  const go = () => {
    if (d.kind === "reject" && !note.trim()) { setErr("Say why, so the author knows what to change."); return; }
    setBusy(true); setErr(null);
    Promise.resolve(onConfirm(note.trim())).catch((e) => { setErr(errText(e)); setBusy(false); });
  };
  return (
    <Dialog title={T.title} onClose={onClose}>
      <p className="cs-sub">{T.text}</p>
      <div className="ph-field"><label htmlFor="ap-note">{T.label}</label>
        <input id="ap-note" className="ph-input" value={note} maxLength={500} onChange={(e) => setNote(e.target.value)} autoFocus /></div>
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      <div className="ph-acts"><button type="button" className="cs-btn" onClick={onClose}>Cancel</button>
        <button type="button" className={`cs-btn ${T.cls}`} disabled={busy} onClick={go}>{busy ? "Working…" : T.btn}</button></div>
    </Dialog>
  );
}

/* ── one wizard step ──────────────────────────────────────────────────────── */
function WizardStep({ step, draft, setDraft, refs }) {
  const set = (k, v) => setDraft((d) => ({ ...d, [k]: v }));
  if (step === 0) return (
    <>
      <div className="ph-field"><label>Campaign name</label>
        <input className="ph-input" value={draft.name} onChange={(e) => set("name", e.target.value)} placeholder="Q1 Benefits enrolment" /></div>
      <div className="ph-field"><label>Audience (your own people)</label>
        {refs.audiences.length === 0 ? <div className="ph-note">No audience yet — create one under the Audiences tab first.</div>
          : <div className="ph-pick">{refs.audiences.map((a) => (
            <div key={a.id} className={`ph-pcard${draft.audience_id === a.id ? " sel" : ""}`} onClick={() => set("audience_id", a.id)}>
              <h3>{a.name}</h3><p>{a.count} recipient{a.count === 1 ? "" : "s"}{a.domain ? ` · ${a.domain}` : ""}</p></div>))}</div>}
      </div>
    </>
  );
  if (step === 1) return (
    <div className="ph-field"><label>Lure template</label>
      <div className="ph-pick">{refs.templates.map((t) => (
        <div key={t.id} className={`ph-pcard${draft.template_id === t.id ? " sel" : ""}`} onClick={() => set("template_id", t.id)}>
          <h3>{t.name} <span className={`ph-b ${t.difficulty === "hard" ? "critical" : t.difficulty === "medium" ? "medium" : "ok"}`}>{t.difficulty}</span></h3>
          <p>{t.from_subject}</p></div>))}</div>
    </div>
  );
  if (step === 2) return (
    <div className="ph-field"><label>Landing page shown after a click</label>
      <div className="ph-pick">{refs.landing.map((l) => (
        <div key={l.id} className={`ph-pcard${draft.landing_page_id === l.id ? " sel" : ""}`} onClick={() => set("landing_page_id", l.id)}>
          <h3>{l.name} <span className="ph-b a">{l.kind === "instant" ? "Instant" : "Login then reveal"}</span></h3>
          <p>{l.kind === "instant" ? "Straight to the teachable page." : "Measures who would submit, then the lesson. Credentials are discarded, never stored."}</p></div>))}</div>
    </div>
  );
  if (step === 3) return (
    <>
      <div className="ph-two">
        <div className="ph-field"><label>Sending account</label>
          {refs.senders.length === 0 ? <div className="ph-note">No e-mail account yet. Add one under Alerts → channel accounts (gmail or Microsoft 365).</div>
            : <select className="ph-select" value={draft.account_id || ""} onChange={(e) => set("account_id", Number(e.target.value) || null)}>
              <option value="">Choose…</option>
              {refs.senders.map((s) => <option key={s.id} value={s.id}>{s.label} · {s.identifier}{s.is_verified ? " (verified)" : ""}</option>)}</select>}
        </div>
        <div className="ph-field"><label>Run length (days)</label>
          <select className="ph-select" value={draft.run_days} onChange={(e) => set("run_days", Number(e.target.value))}>
            {[1, 3, 5, 7].map((n) => <option key={n} value={n}>{n} day{n === 1 ? "" : "s"}</option>)}</select></div>
      </div>
      <div className="ph-field"><label style={{ display: "flex", gap: 8, alignItems: "center" }}>
        <input type="checkbox" checked={draft.auto_train} onChange={(e) => set("auto_train", e.target.checked)} /> Auto-enrol clickers in a short lesson</label>
        <div className="hint">Clickers are shown the teachable page automatically; repeat clickers are flagged.</div></div>
      <div className="ph-field ph-test"><label htmlFor="ph-when">When to start</label>
        <div className="ph-row" style={{ gap: 9, flexWrap: "wrap" }}>
          <select id="ph-when" className="ph-select" style={{ width: "auto" }} value={draft.when} onChange={(e) => set("when", e.target.value)}>
            <option value="now">When I press Launch</option><option value="later">At a set date and time</option></select>
          {draft.when === "later" && <input className="ph-input" style={{ maxWidth: 240 }} type="datetime-local" aria-label="Start date and time" value={draft.start_local}
            onChange={(e) => set("start_local", e.target.value)} />}
        </div>
        {draft.when === "later" && <div className="hint">Your local time. RADIS starts the campaign by itself; if a check fails at that moment it goes back to a draft and shows why.</div>}</div>
      <ScheduleFields v={draft} set={set} />
      <TestEmail accountId={draft.account_id} templateId={draft.template_id} />
    </>
  );
  // review
  const a = refs.audiences.find((x) => x.id === draft.audience_id);
  const t = refs.templates.find((x) => x.id === draft.template_id);
  const l = refs.landing.find((x) => x.id === draft.landing_page_id);
  const s = refs.senders.find((x) => x.id === draft.account_id);
  return (
    <div className="ph-two">
      <ReviewCard title="Audience" value={a ? `${a.name} · ${a.count} people` : "— not set"} />
      <ReviewCard title="Lure" value={t ? `${t.name} · ${t.difficulty}` : "— not set"} />
      <ReviewCard title="Landing" value={l ? `${l.name}${l.kind === "login_reveal" ? " · credential-safe" : ""}` : "— not set"} />
      <ReviewCard title="Sender" value={s ? `${s.label} · ${s.identifier}` : "— not set"} />
      <ReviewCard title="Start" value={draft.when === "later" ? (draft.start_local ? fmtWhen(fromLocalInput(draft.start_local)) : "— choose a date and time in step 4") : "When you press Launch"} />
      <ReviewCard title="Sending" value={scheduleText(draft)} />
      <div style={{ gridColumn: "1 / -1" }}><div className="ph-note">On launch, RADIS re-checks every address against your verified domains and refuses the whole run if any external address is present. No credentials are captured at any point.</div></div>
    </div>
  );
}

const ReviewCard = ({ title, value }) => (
  <div className="cs-card" style={{ boxShadow: "none" }}><div className="k" style={{ fontSize: 11, textTransform: "uppercase", letterSpacing: ".5px", color: "var(--muted)" }}>{title}</div>
    <div style={{ fontSize: 14, marginTop: 4 }}>{value}</div></div>
);

/* ── launch confirm (in-page) ─────────────────────────────────────────────── */
function LaunchConfirm({ c, refs, onClose, onConfirm }) {
  const a = refs.audiences.find((x) => x.id === c.audience_id);
  return (
    <Dialog title={`Launch “${c.name}”?`} onClose={onClose}>
      <p className="cs-sub">{a ? `${a.count} internal recipient${a.count === 1 ? "" : "s"}` : "The audience"} will receive the simulated email
        over {c.run_days} day{c.run_days === 1 ? "" : "s"}. RADIS re-verifies every address is inside your verified domains first.
        No real credentials are captured at any point.</p>
      <div className="ph-acts">
        <button type="button" className="cs-btn" onClick={onClose}>Cancel</button>
        <button type="button" className="cs-btn cs-btn-primary" onClick={onConfirm}>Confirm launch</button>
      </div>
    </Dialog>
  );
}

/* ── results ──────────────────────────────────────────────────────────────── */
export function Results({ id, canEdit, onBack }) {
  const [d, setD] = useState(null);
  const [msg, setMsg] = useState(null);
  const load = useCallback(() => loadResults(id).then(setD).catch((e) => setMsg({ err: errText(e) })), [id]);
  useEffect(() => { load(); }, [load]);
  const f = d?.funnel;
  const sch = d?.schedule || {};
  const planned = !!sch.next_at;                       // e-mails that wait for their planned time are the scheduler's job
  const unsent = f ? (f.not_sent || 0) + (planned ? 0 : (f.waiting || 0)) : 0;
  const exportAs = (format) => downloadFile(`/phish/campaigns/${id}/export`, `radis-phishing-campaign-${id}.${format}`, { format })
    .catch((e) => setMsg({ err: errText(e, "The results could not be downloaded.") }));
  const [busy, setBusy] = useState(false);
  const again = () => {                      // v9.22.1: retry the ones the mail provider refused, and say what happened
    setBusy(true);
    sendMore(id).then((r) => setMsg(r.data?.failed ? { err: r.message } : { ok: r.message })).catch((e) => setMsg({ err: errText(e) }))
      .finally(() => { setBusy(false); load(); });
  };
  const steps = useMemo(() => f ? [
    ["Sent", f.sent, f.targets ? Math.round((f.sent / f.targets) * 100) : 100, "var(--accent)"],
    ["Opened", f.opened, f.open_rate, "var(--accent)"],
    ["Clicked", f.clicked, f.click_rate, "var(--warning)"],
    ["Submitted", f.submitted, f.submit_rate, "var(--danger)"],
    ["Reported 🏆", f.reported, f.report_rate, "var(--success)"],
  ] : [], [f]);
  return (
    <div className="ph-pane">
      <div className="ph-row"><button type="button" className="cs-btn ra-btn-sm" onClick={onBack}>‹ Campaigns</button>
        <h2 style={{ margin: 0 }}>{d?.campaign?.name || "Results"}</h2>
        {d?.campaign && <StatusChip s={d.campaign.status} />}
        <div className="ph-toolbar ph-push">
          {d && <><button type="button" className="cs-btn ra-btn-sm" onClick={() => exportAs("xlsx")}>Excel</button>
            <button type="button" className="cs-btn ra-btn-sm" onClick={() => exportAs("csv")}>CSV</button></>}
          {unsent > 0 && canEdit && <button type="button" className="cs-btn cs-btn-primary ra-btn-sm" disabled={busy} onClick={again}>{busy ? "Sending…" : `Send again to ${unsent} not sent`}</button>}
        </div></div>
      <Msg m={msg} />
      {d && sch.waiting > 0 && planned && (
        <div className="ph-note" data-testid="phish-planned"><b>{sch.waiting} e-mail{sch.waiting === 1 ? "" : "s"} still to go out</b> ({sch.description}).
          Next: {fmtWhen(sch.next_at)}{sch.last_at && sch.last_at !== sch.next_at ? `, last: ${fmtWhen(sch.last_at)}` : ""}. RADIS sends them by itself.</div>)}
      {d?.campaign?.last_error && d.campaign.status === "running" && (d.send_errors || []).length === 0 && (
        <div className="cs-msg cs-msg-err" role="alert">The last automatic send did not work: {d.campaign.last_error}</div>)}
      {d && (d.send_errors || []).length > 0 && (
        <div className="cs-msg cs-msg-err" role="alert" data-testid="phish-send-errors">
          <b>{f.not_sent} of {f.targets} e-mail(s) could not be sent.</b> The mail provider answered:
          <ul className="ph-reasons">{d.send_errors.map((e) => <li key={e.reason}>{e.reason}{e.count > 1 ? ` (${e.count} recipients)` : ""}</li>)}</ul>
          Fix this, then press <b>Send again</b>. People already sent are not sent twice.
        </div>)}
      {d && f.sent > 0 && f.opened === 0 && f.clicked === 0 && (
        <div className="ph-note" data-testid="phish-delivery-note"><b>Sent, but nobody has opened it yet?</b> “Sent” means the mail provider accepted the e-mail; it does not prove it reached the inbox.
          A simulated phishing e-mail looks like phishing, so mail security often moves it to Junk or quarantine. Look there first. To let simulations through,
          allow the sending account in your mail security (in Microsoft 365: Defender portal → Email &amp; collaboration → Policies &amp; rules → Threat policies → Advanced delivery → Phishing simulation). “Opened” also stays empty when the mail program blocks pictures.</div>)}
      {!d ? <div className="cs-sub" role="status">Loading…</div> : (
        <>
          <div className="cs-card"><h2>Engagement funnel</h2>
            <div className="ph-funnel">{steps.map(([lab, n, pct, color]) => (
              <div className="ph-fstep" key={lab}><div className="lab">{lab}</div>
                <div className="trk"><div className="fill" style={{ width: `${Math.max(2, Math.min(100, pct))}%`, background: color }}>{n}</div></div>
                <div className="pct">{pct}%</div></div>))}</div>
            <div className="ph-note" style={{ marginTop: 14 }}>“Submitted” means the person would have handed a password to a real attacker.
              The password itself was never captured — only the fact of a submission. There is no column for it.</div>
          </div>
          <div className="cs-card"><h2>Per recipient</h2>
            <div className="cs-table-wrap"><table className="cs-table" style={{ minWidth: 640 }}>
              <thead><tr><th>Person</th><th>Department</th><th>Opened</th><th>Clicked</th><th>Submitted</th><th>Reported</th><th>Outcome</th>{canEdit && <th></th>}</tr></thead>
              <tbody>{(d.targets || []).map((t, i) => (
                <tr key={t.email + i}><td><b>{t.name || t.email}</b><div className="cs-sub">{t.email}</div></td>
                  <td>{t.department || "—"}</td>
                  <td>{t.opened ? "✓" : "—"}</td><td>{t.clicked ? "✓" : "—"}</td>
                  <td>{t.submitted ? "✓" : "—"}</td><td>{t.reported ? "✓" : "—"}</td>
                  <td><Outcome o={t.outcome} />{t.send_error && <div className="cs-sub ph-why">{t.send_error}</div>}</td>
                  {canEdit && <td>{!t.reported && t.id && t.status === "sent" ? <button type="button" className="cs-btn ra-btn-sm" onClick={() => markReported(id, t.id).then(load).catch((e) => setMsg({ err: errText(e) }))}>Mark reported</button> : null}</td>}
                </tr>))}</tbody>
            </table></div>
          </div>
        </>)}
    </div>
  );
}

/* v9.22.1 - one real e-mail to yourself before the campaign: checks the sending account, the delivery and the link. */
export function TestEmail({ accountId, templateId }) {
  const [to, setTo] = useState("");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState(null);
  const send = () => {
    setBusy(true); setMsg(null);
    testEmail({ account_id: accountId, template_id: templateId, to: to.trim() })
      .then((r) => setMsg({ ok: r.message })).catch((e) => setMsg({ err: errText(e) })).finally(() => setBusy(false));
  };
  const ready = accountId && templateId && to.trim().includes("@");
  return (
    <div className="ph-field ph-test">
      <label htmlFor="ph-test-to">Send a test e-mail first</label>
      <div className="ph-row" style={{ gap: 9, flexWrap: "wrap" }}>
        <input id="ph-test-to" className="ph-input" style={{ maxWidth: 300 }} type="email" value={to} placeholder="your own work e-mail"
          onChange={(e) => setTo(e.target.value)} />
        <button type="button" className="cs-btn" disabled={busy || !ready} onClick={send}>{busy ? "Sending…" : "Send test"}</button>
      </div>
      <div className="hint">Sends the chosen template once, from the chosen account, to an address in your verified domains. If it is refused you see the mail provider’s reason here;
        if it arrives, open its link to check that the public base URL works.{!accountId || !templateId ? " Choose a template (step 2) and a sending account first." : ""}</div>
      <Msg m={msg} />
    </div>
  );
}
