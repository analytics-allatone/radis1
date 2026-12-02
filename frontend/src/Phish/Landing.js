import React, { useCallback, useEffect, useState } from "react";

import { Dialog, Msg, SafeNote } from "./bits";
import { createLanding, deleteLanding, errText, landingPages as loadLanding, saveLanding } from "./phishApi";

const BLANK = { name: "", kind: "login_reveal", brand: "Company SSO", heading: "This was a phishing test",
  lesson_html: "<p>You were about to enter your password on a page you reached from an email. On a real attacker's page, that password would now be stolen.</p>\n<ul><li>Check the address bar before typing a password.</li><li>Use your password manager — it won't autofill on a look-alike domain.</li></ul>" };

/* v9.21.0 - Landing pages: where a click lands. The login_reveal page never reads or stores the typed password. */
export default function Landing({ canEdit }) {
  const [rows, setRows] = useState(null);
  const [msg, setMsg] = useState(null);
  const [edit, setEdit] = useState(null);
  const load = useCallback(() => loadLanding().then((d) => setRows(d.landing_pages || [])).catch((e) => setMsg({ err: errText(e) })), []);
  useEffect(() => { load(); }, [load]);
  const remove = (l) => deleteLanding(l.id).then(() => { setMsg({ ok: "Landing page deleted." }); load(); }).catch((e) => setMsg({ err: errText(e) }));

  return (
    <div className="ph-pane">
      <div className="ph-row"><h2 style={{ margin: 0 }}>Landing pages</h2>
        {canEdit && <button type="button" className="cs-btn cs-btn-primary ph-push" onClick={() => setEdit({ ...BLANK })}>＋ New landing page</button>}</div>
      <SafeNote>
        <b>The password box is a prop.</b> On a login-then-reveal page the input is never read by any script and the form has
        nowhere to submit a credential to. The only thing recorded on submit is that a submission happened. Try it below.
      </SafeNote>
      <div className="ph-cols">
        <Demo />
        <div className="cs-card"><h2>Page library</h2>
          <Msg m={msg} />
          {rows === null ? <div className="cs-sub" role="status">Loading…</div> : (
            <div className="ph-list">{rows.map((l) => (
              <div className="ph-lrow" key={l.id} style={{ padding: "11px 13px" }}>
                <div className="ic" style={{ width: 32, height: 32, flexBasis: 32, fontSize: 15 }}>{l.kind === "instant" ? "🎣" : "🔐"}</div>
                <div className="meta"><h3 style={{ fontSize: 13.5 }}>{l.name}</h3>
                  <p>{l.kind === "instant" ? "No login · straight to the lesson" : "Measures would-be submits · credential-safe"}</p></div>
                <div style={{ display: "flex", gap: 6 }}>
                  {canEdit && !l.builtin && <button type="button" className="cs-btn ra-btn-sm" onClick={() => setEdit(l)}>Edit</button>}
                  {canEdit && !l.builtin && <button type="button" className="cs-btn cs-btn-danger ra-btn-sm" onClick={() => remove(l)}>Delete</button>}
                  {l.builtin && <span className="ph-b n">Built-in</span>}
                </div>
              </div>))}</div>)}
          <div className="ph-note" style={{ marginTop: 12 }}>RADIS won’t build a landing page that copies a real third party’s live sign-in. Pages use a generic placeholder identity — enough to train the instinct without becoming a usable fake of someone else’s site.</div>
        </div>
      </div>
      {edit && <EditLanding l={edit} onClose={() => setEdit(null)} onSaved={(m) => { setEdit(null); setMsg({ ok: m }); load(); }} setMsg={setMsg} />}
    </div>
  );
}

/* client-only demonstration of the credential-safe submit — nothing is sent anywhere. */
function Demo() {
  const [done, setDone] = useState(false);
  return (
    <div className="cs-card"><h2>Live demo — login then reveal</h2>
      <div className="ph-demo">
        {!done ? (
          <form className="ph-fakelogin" onSubmit={(e) => { e.preventDefault(); setDone(true); }}>
            <div className="lg">◉ Company SSO</div>
            <div className="cs-sub" style={{ color: "#666", marginBottom: 8 }}>Sign in to continue</div>
            <input defaultValue="priya.n@acme-corp.com" aria-label="email" />
            <input type="password" defaultValue="whatever-you-type" aria-label="password" />
            <button type="submit">Sign in</button>
            <div style={{ color: "#999", marginTop: 10, fontSize: 10 }}>Simulation · nothing you type is sent</div>
          </form>
        ) : (
          <div className="ph-reveal"><div className="rb">🎣</div><h3>This was a phishing test</h3>
            <p>If this had been real, an attacker would now have your password. It wasn’t — RADIS <b>discarded what you typed</b>.</p>
            <button type="button" className="cs-btn ra-btn-sm" style={{ marginTop: 10 }} onClick={() => setDone(false)}>↺ Reset demo</button></div>
        )}
      </div>
      <div className="ph-mono cs-sub" style={{ marginTop: 10 }}>Recorded on submit: {"{ event: \"submitted\", credential: null }"}</div>
    </div>
  );
}

function EditLanding({ l, onClose, onSaved, setMsg }) {
  const [f, setF] = useState(l);
  const [busy, setBusy] = useState(false);
  const set = (k, v) => setF((x) => ({ ...x, [k]: v }));
  const save = () => {
    if (!f.name.trim()) { setMsg({ err: "Give the landing page a name." }); return; }
    setBusy(true);
    const body = { name: f.name.trim(), kind: f.kind, brand: f.brand, heading: f.heading, lesson_html: f.lesson_html };
    const p = f.id ? saveLanding(f.id, body) : createLanding(body);
    p.then(() => onSaved(f.id ? "Landing page saved." : "Landing page created.")).catch((e) => setMsg({ err: errText(e) })).finally(() => setBusy(false));
  };
  return (
    <Dialog title={f.id ? "Edit landing page" : "New landing page"} onClose={onClose} wide>
      <div className="ph-two">
        <div className="ph-field"><label>Name</label><input className="ph-input" value={f.name} onChange={(e) => set("name", e.target.value)} autoFocus /></div>
        <div className="ph-field"><label>Kind</label><select className="ph-select" value={f.kind} onChange={(e) => set("kind", e.target.value)}>
          <option value="login_reveal">Login then reveal (measures submits)</option><option value="instant">Instant teachable moment</option></select></div>
      </div>
      <div className="ph-two">
        <div className="ph-field"><label>Placeholder brand</label><input className="ph-input" value={f.brand} onChange={(e) => set("brand", e.target.value)} />
          <div className="hint">A generic identity (e.g. “Company SSO”). Not a real third party.</div></div>
        <div className="ph-field"><label>Reveal heading</label><input className="ph-input" value={f.heading} onChange={(e) => set("heading", e.target.value)} /></div>
      </div>
      <div className="ph-field"><label>Lesson (HTML)</label><textarea className="ph-area" value={f.lesson_html} onChange={(e) => set("lesson_html", e.target.value)} /></div>
      <SafeNote>A login_reveal page only records that a submission happened. The typed password is discarded in the browser and there is no field to store it.</SafeNote>
      <div className="ph-acts"><button type="button" className="cs-btn" onClick={onClose}>Cancel</button>
        <button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={save}>{busy ? "Saving…" : "Save"}</button></div>
    </Dialog>
  );
}
