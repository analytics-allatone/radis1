import React, { useCallback, useEffect, useState } from "react";

import { Dialog, Msg } from "./bits";
import {
  audiences as loadAudiences, browserZone, createProgram, deleteProgram, errText, fmtWhen, fromLocalInput, landingPages as loadLanding,
  programs as loadPrograms, saveProgram, senders as loadSenders, templates as loadTemplates, toLocalInput,
} from "./phishApi";
import ScheduleFields from "./ScheduleFields";

/* v9.23.0 - Recurring programmes: RADIS creates and sends a campaign to the same audience every week, month or
   quarter, rotating through the chosen templates. Nothing is sent when a programme is saved. */
const EVERY = [["weekly", "Every week"], ["monthly", "Every month"], ["quarterly", "Every 3 months"]];
const blank = () => ({ name: "", audience_id: "", template_ids: [], landing_page_id: "", account_id: "", every: "monthly", next_run_at: "",
  spread_minutes: 0, window_start: null, window_end: null, weekdays_only: false, timezone: browserZone(), enabled: true });

export default function Programs({ canEdit }) {
  const [rows, setRows] = useState(null);
  const [refs, setRefs] = useState({ audiences: [], templates: [], landing: [], senders: [] });
  const [msg, setMsg] = useState(null);
  const [edit, setEdit] = useState(null);
  const [ask, setAsk] = useState(null);          // the programme about to be deleted
  const load = useCallback(() => loadPrograms().then((d) => setRows(d.programs || [])).catch((e) => setMsg({ err: errText(e) })), []);
  useEffect(() => {
    load();
    Promise.all([loadAudiences(), loadTemplates(), loadLanding(), loadSenders()])
      .then(([a, t, l, s]) => setRefs({ audiences: a.audiences || [], templates: t.templates || [], landing: l.landing_pages || [], senders: s.senders || [] })).catch(() => {});
  }, [load]);

  const name = (list, id) => (list.find((x) => x.id === id) || {}).name;
  const toggle = (p) => saveProgram(p.id, { ...p, enabled: !p.enabled }).then((r) => { setMsg({ ok: r.message }); load(); }).catch((e) => setMsg({ err: errText(e) }));
  const remove = () => { const p = ask; setAsk(null); deleteProgram(p.id).then((r) => { setMsg({ ok: r.message }); load(); }).catch((e) => setMsg({ err: errText(e) })); };

  return (
    <div className="ph-pane">
      <div className="ph-row"><h2 style={{ margin: 0 }}>Programmes</h2>
        {canEdit && <button type="button" className="cs-btn cs-btn-primary ph-push" onClick={() => setEdit(blank())}>＋ New programme</button>}</div>
      <p className="ph-lede cs-sub" style={{ margin: 0 }}>A programme runs by itself: every week, month or quarter it creates a campaign for the same audience and sends it,
        using the next template in its list each time. Every run makes the same checks a manual launch makes and refuses any address outside your verified domains.</p>
      <Msg m={msg} />
      {rows === null ? <div className="cs-sub" role="status">Loading…</div>
        : rows.length === 0 ? <div className="cs-empty">No programme yet. {canEdit ? "Create one to test your people regularly without setting up each campaign by hand." : ""}</div>
          : <div className="ph-list">{rows.map((p) => (
            <div className="ph-lrow" key={p.id}>
              <div className="ic" aria-hidden="true">🔁</div>
              <div className="meta"><h3>{p.name} <span className={`ph-b ${p.enabled ? "ok" : "n"}`}>{p.enabled ? "Active" : "Paused"}</span></h3>
                <p>{(EVERY.find(([k]) => k === p.every) || [])[1] || p.every_label} · {name(refs.audiences, p.audience_id) || "audience"} · {p.template_ids.length} template{p.template_ids.length === 1 ? "" : "s"} in rotation · {p.schedule}</p>
                <p>{p.enabled ? <>Next campaign: <b>{fmtWhen(p.next_run_at)}</b></> : "Paused — no campaign will be created."}
                  {p.runs > 0 && <> · {p.runs} run{p.runs === 1 ? "" : "s"} so far, last on {fmtWhen(p.last_run_at)}</>}</p>
                {p.last_error && <div className="ph-err-line" role="alert">The last run did not send: {p.last_error}</div>}
              </div>
              {canEdit && <div style={{ display: "flex", gap: 7, flexWrap: "wrap" }}>
                <button type="button" className="cs-btn ra-btn-sm" onClick={() => setEdit({ ...p, next_run_at: toLocalInput(p.next_run_at) })}>Edit</button>
                <button type="button" className="cs-btn ra-btn-sm" onClick={() => toggle(p)}>{p.enabled ? "Pause" : "Resume"}</button>
                <button type="button" className="cs-btn cs-btn-danger ra-btn-sm" onClick={() => setAsk(p)}>Delete</button>
              </div>}
            </div>))}</div>}
      {edit && <EditProgram p={edit} refs={refs} onClose={() => setEdit(null)} onSaved={(m) => { setEdit(null); setMsg({ ok: m }); load(); }} />}
      {ask && (
        <Dialog title={`Delete “${ask.name}”?`} onClose={() => setAsk(null)}>
          <p>No more campaigns will be created by this programme. The {ask.runs} campaign{ask.runs === 1 ? "" : "s"} it already ran and their results are kept.</p>
          <div className="ph-acts"><button type="button" className="cs-btn" onClick={() => setAsk(null)}>Cancel</button>
            <button type="button" className="cs-btn cs-btn-danger" onClick={remove}>Delete programme</button></div>
        </Dialog>)}
    </div>
  );
}

function EditProgram({ p, refs, onClose, onSaved }) {
  const [f, setF] = useState(p);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  const set = (k, v) => setF((x) => ({ ...x, [k]: v }));
  const pick = (id) => set("template_ids", f.template_ids.includes(id) ? f.template_ids.filter((x) => x !== id) : [...f.template_ids, id]);
  const save = () => {
    const when = fromLocalInput(f.next_run_at);
    if (!f.name.trim()) { setErr("Give the programme a name."); return; }
    if (!f.audience_id || !f.landing_page_id || !f.account_id) { setErr("Choose an audience, a landing page and a sending account."); return; }
    if (f.template_ids.length === 0) { setErr("Choose at least one template."); return; }
    if (!when) { setErr("Choose the date and time of the first campaign."); return; }
    setBusy(true); setErr(null);
    const body = { name: f.name.trim(), audience_id: Number(f.audience_id), template_ids: f.template_ids, landing_page_id: Number(f.landing_page_id),
      account_id: Number(f.account_id), every: f.every, next_run_at: when, spread_minutes: f.spread_minutes, window_start: f.window_start,
      window_end: f.window_end, weekdays_only: f.weekdays_only, timezone: f.timezone, enabled: f.enabled };
    (f.id ? saveProgram(f.id, body) : createProgram(body)).then((r) => onSaved(r.message)).catch((e) => setErr(errText(e))).finally(() => setBusy(false));
  };
  return (
    <Dialog title={f.id ? "Edit programme" : "New programme"} onClose={onClose} wide>
      <div className="ph-two">
        <div className="ph-field"><label htmlFor="pg-name">Name</label><input id="pg-name" className="ph-input" value={f.name} onChange={(e) => set("name", e.target.value)} placeholder="Monthly awareness check" autoFocus /></div>
        <div className="ph-field"><label htmlFor="pg-aud">Audience</label><select id="pg-aud" className="ph-select" value={f.audience_id} onChange={(e) => set("audience_id", Number(e.target.value) || "")}>
          <option value="">Choose…</option>{refs.audiences.map((a) => <option key={a.id} value={a.id}>{a.name} · {a.count} people</option>)}</select></div>
      </div>
      <div className="ph-field"><label>Templates, used in turn</label>
        <div className="ph-checks">{refs.templates.map((t) => (
          <label key={t.id}><input type="checkbox" checked={f.template_ids.includes(t.id)} onChange={() => pick(t.id)} /> {t.name}</label>))}</div>
        <div className="hint">Each run uses the next one, so people do not get the same e-mail twice in a row.</div></div>
      <div className="ph-two">
        <div className="ph-field"><label htmlFor="pg-land">Landing page</label><select id="pg-land" className="ph-select" value={f.landing_page_id} onChange={(e) => set("landing_page_id", Number(e.target.value) || "")}>
          <option value="">Choose…</option>{refs.landing.map((l) => <option key={l.id} value={l.id}>{l.name}</option>)}</select></div>
        <div className="ph-field"><label htmlFor="pg-acct">Sending account</label><select id="pg-acct" className="ph-select" value={f.account_id} onChange={(e) => set("account_id", Number(e.target.value) || "")}>
          <option value="">Choose…</option>{refs.senders.map((s) => <option key={s.id} value={s.id}>{s.label} · {s.identifier}</option>)}</select></div>
      </div>
      <div className="ph-two">
        <div className="ph-field"><label htmlFor="pg-every">Repeat</label><select id="pg-every" className="ph-select" value={f.every} onChange={(e) => set("every", e.target.value)}>
          {EVERY.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select></div>
        <div className="ph-field"><label htmlFor="pg-first">{f.id ? "Next campaign starts" : "First campaign starts"}</label>
          <input id="pg-first" className="ph-input" type="datetime-local" value={f.next_run_at} onChange={(e) => set("next_run_at", e.target.value)} />
          <div className="hint">Your local time. Later runs keep this day and time.</div></div>
      </div>
      <ScheduleFields v={f} set={set} />
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      <div className="ph-acts"><button type="button" className="cs-btn" onClick={onClose}>Cancel</button>
        <button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={save}>{busy ? "Saving…" : "Save programme"}</button></div>
    </Dialog>
  );
}
