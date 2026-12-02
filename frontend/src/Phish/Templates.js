import React, { useCallback, useEffect, useState } from "react";

import { Cat, Diff, Dialog, Msg } from "./bits";
import { createTemplate, deleteTemplate, errText, saveTemplate, templates as loadTemplates } from "./phishApi";

const BLANK = { name: "", category: "link", difficulty: "medium", from_name: "IT Service Desk", from_subject: "Action required",
  body_html: "<p>Hi {{first_name}},</p>\n<p>Please review this and confirm.</p>\n<p>{{link}}</p>", landing_kind: "login_reveal" };

/* v9.21.0 - Templates: the lure library. Built-ins are read-only; custom ones need the {{link}} placeholder. */
export default function Templates({ canEdit }) {
  const [rows, setRows] = useState(null);
  const [msg, setMsg] = useState(null);
  const [edit, setEdit] = useState(null);     // template being edited/created
  const [preview, setPreview] = useState(null);
  const load = useCallback(() => loadTemplates().then((d) => setRows(d.templates || [])).catch((e) => setMsg({ err: errText(e) })), []);
  useEffect(() => { load(); }, [load]);

  const remove = (t) => deleteTemplate(t.id).then(() => { setMsg({ ok: "Template deleted." }); load(); }).catch((e) => setMsg({ err: errText(e) }));

  return (
    <div className="ph-pane">
      <div className="ph-row"><h2 style={{ margin: 0 }}>Email templates</h2>
        {canEdit && <button type="button" className="cs-btn cs-btn-primary ph-push" onClick={() => setEdit({ ...BLANK })}>＋ New template</button>}</div>
      <p className="ph-lede cs-sub">Every simulated email carries a hidden RADIS marker so your own inbox security can tell a drill apart from a real attack. Bodies use merge fields like {"{{first_name}}"} and one {"{{link}}"} for the tracked link.</p>
      <Msg m={msg} />
      {rows === null ? <div className="cs-sub" role="status">Loading…</div> : (
        <div className="ph-grid">{rows.map((t) => (
          <div className="ph-tile" key={t.id}>
            <h3>{t.name} <Diff d={t.difficulty} /></h3>
            <p><Cat c={t.category} /> · from “{t.from_name}”</p>
            <p className="ph-mono" style={{ color: "var(--muted)" }}>{t.from_subject}</p>
            <div className="foot">
              <button type="button" className="cs-btn ra-btn-sm" onClick={() => setPreview(t)}>Preview</button>
              {canEdit && !t.builtin && <button type="button" className="cs-btn ra-btn-sm" onClick={() => setEdit(t)}>Edit</button>}
              {canEdit && !t.builtin && <button type="button" className="cs-btn cs-btn-danger ra-btn-sm" onClick={() => remove(t)}>Delete</button>}
              {t.builtin && <span className="ph-b n">Built-in</span>}
            </div>
          </div>))}
          {canEdit && <div className="ph-tile click" style={{ borderStyle: "dashed", alignItems: "center", justifyContent: "center", color: "var(--muted)" }} onClick={() => setEdit({ ...BLANK })}>＋ Author a template</div>}
        </div>)}
      {edit && <EditTemplate t={edit} onClose={() => setEdit(null)} onSaved={(m) => { setEdit(null); setMsg({ ok: m }); load(); }} setMsg={setMsg} />}
      {preview && <Dialog title={`Preview · ${preview.name}`} onClose={() => setPreview(null)} wide>
        <div className="ph-mail"><div className="mh"><div className="fr">{preview.from_name}</div><div className="cs-sub">{preview.from_subject}</div></div>
          <div className="mb" dangerouslySetInnerHTML={{ __html: (preview.body_html || "").replace("{{link}}", '<a href="#">Open</a>') }} /></div>
        <div className="ph-note" style={{ marginTop: 12 }}>Merge fields are filled per recipient when the campaign sends; {"{{link}}"} becomes that person’s tracked link.</div>
      </Dialog>}
    </div>
  );
}

function EditTemplate({ t, onClose, onSaved, setMsg }) {
  const [f, setF] = useState(t);
  const [busy, setBusy] = useState(false);
  const set = (k, v) => setF((x) => ({ ...x, [k]: v }));
  const save = () => {
    if (!f.name.trim()) { setMsg({ err: "Give the template a name." }); return; }
    if (!(f.body_html || "").includes("{{link}}")) { setMsg({ err: "The body must contain the {{link}} placeholder." }); return; }
    setBusy(true);
    const body = { name: f.name.trim(), category: f.category, difficulty: f.difficulty, from_name: f.from_name, from_subject: f.from_subject, body_html: f.body_html, landing_kind: f.landing_kind };
    const p = f.id ? saveTemplate(f.id, body) : createTemplate(body);
    p.then(() => onSaved(f.id ? "Template saved." : "Template created.")).catch((e) => setMsg({ err: errText(e) })).finally(() => setBusy(false));
  };
  return (
    <Dialog title={f.id ? "Edit template" : "New template"} onClose={onClose} wide>
      <div className="ph-two">
        <div className="ph-field"><label>Name</label><input className="ph-input" aria-label="Name" value={f.name} onChange={(e) => set("name", e.target.value)} autoFocus /></div>
        <div className="ph-field"><label>From name</label><input className="ph-input" value={f.from_name} onChange={(e) => set("from_name", e.target.value)} /></div>
      </div>
      <div className="ph-field"><label>Subject</label><input className="ph-input" value={f.from_subject} onChange={(e) => set("from_subject", e.target.value)} /></div>
      <div className="ph-two">
        <div className="ph-field"><label>Category</label><select className="ph-select" value={f.category} onChange={(e) => set("category", e.target.value)}>
          <option value="link">Link</option><option value="credential">Credential</option><option value="attachment">Attachment</option></select></div>
        <div className="ph-field"><label>Difficulty</label><select className="ph-select" value={f.difficulty} onChange={(e) => set("difficulty", e.target.value)}>
          <option value="easy">Easy</option><option value="medium">Medium</option><option value="hard">Hard</option></select></div>
      </div>
      <div className="ph-field"><label>Body (HTML · must include {"{{link}}"})</label>
        <textarea className="ph-area" aria-label="Email body" value={f.body_html} onChange={(e) => set("body_html", e.target.value)} /></div>
      <div className="ph-acts"><button type="button" className="cs-btn" onClick={onClose}>Cancel</button>
        <button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={save}>{busy ? "Saving…" : "Save"}</button></div>
    </Dialog>
  );
}
