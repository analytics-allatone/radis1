/**
 * Settings → "Sign-in CAPTCHA" (v9.6.3, administrators only; the card is hidden on 403).
 *
 * Whether the RADIS login page asks for a CAPTCHA: never, always, or after N failed
 * sign-ins from one address; with the built-in picture or Turnstile / hCaptcha / reCAPTCHA v2.
 * Nothing is saved until "Save"; "Cancel" puts the stored values back. The provider's secret
 * key is never sent back by the server: an empty field keeps the stored one.
 */
import React, { useCallback, useEffect, useState } from "react";

import api from "../api/api";

const MODE_LABEL = {
  off: "Off — sign in with email and password only",
  always: "Always — every sign-in solves a CAPTCHA",
  after_failures: "After failed sign-ins from the same address",
};

export default function SignInCaptcha() {
  const [saved, setSaved] = useState(null);
  const [f, setF] = useState(null);
  const [hidden, setHidden] = useState(false);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState(null);

  const fill = (d) => { setSaved(d); setF({ mode: d.mode, after: String(d.after), provider: d.provider, site_key: d.site_key || "", secret: "" }); };
  const load = useCallback(async () => {
    try { fill((await api.get("/login-captcha/settings", { skipGlobalLoader: true })).data?.data); }
    catch (e) {
      if (e?.response?.status === 403) setHidden(true);
      else setMsg({ ok: false, text: e?.response?.data?.detail || e.message });
    }
  }, []);
  useEffect(() => { load(); }, [load]);

  if (hidden || !f) return msg && !hidden ? <section className="cs-card"><h2>Sign-in CAPTCHA</h2><div className="cs-msg cs-msg-err" role="alert">{msg.text}</div></section> : null;

  const ext = f.provider !== "builtin";
  const name = (saved.providers || []).find((p) => p.id === f.provider)?.name || f.provider;
  const dirty = f.mode !== saved.mode || Number(f.after) !== saved.after || f.provider !== saved.provider
    || f.site_key !== (saved.site_key || "") || f.secret !== "";
  const keepSecret = saved.has_secret && f.provider === saved.provider;
  const afterOk = /^\d+$/.test(f.after) && Number(f.after) >= 1 && Number(f.after) <= 20;
  const problem = f.mode === "after_failures" && !afterOk ? "The number of failed sign-ins must be between 1 and 20."
    : ext && f.mode !== "off" && !f.site_key.trim() ? `${name} needs its site key.`
      : ext && f.mode !== "off" && !f.secret.trim() && !keepSecret ? `${name} needs its secret key.` : "";

  const save = async () => {
    setBusy(true); setMsg(null);
    try {
      const body = { mode: f.mode, after: afterOk ? Number(f.after) : saved.after, provider: f.provider, site_key: f.site_key.trim() || null, secret: f.secret.trim() || null };
      fill((await api.put("/login-captcha/settings", body, { skipGlobalLoader: true })).data?.data);
      setMsg({ ok: true, text: "Sign-in CAPTCHA saved. It applies from the next sign-in." });
    } catch (e) { setMsg({ ok: false, text: e?.response?.data?.detail || e.message }); }
    finally { setBusy(false); }
  };

  return (
    <section className="cs-card" aria-labelledby="s-captcha" id="sign-in-captcha">
      <h2 id="s-captcha">Sign-in CAPTCHA</h2>
      <p className="cs-sub">Asks whoever signs in to this console to solve a CAPTCHA, which stops password-guessing scripts. It applies to every user of this installation.</p>
      {msg && <div className={`cs-msg ${msg.ok ? "cs-msg-ok" : "cs-msg-err"}`} role="status">{msg.text}</div>}
      <fieldset className="cs-radio-set">
        <legend>When to ask</legend>
        {(saved.modes || Object.keys(MODE_LABEL)).map((m) => (
          <label key={m} className="cs-radio"><input type="radio" name="captcha-mode" value={m} checked={f.mode === m} onChange={() => setF({ ...f, mode: m })} /> {MODE_LABEL[m] || m}</label>
        ))}
      </fieldset>
      {f.mode === "after_failures" && (
        <div className="cs-field"><label htmlFor="cap-after">Failed sign-ins before the CAPTCHA is asked (1 – 20)</label>
          <input id="cap-after" type="number" min="1" max="20" value={f.after} onChange={(e) => setF({ ...f, after: e.target.value })} />
          <span className="cs-sub">Counted per address over {saved.window_minutes || 15} minutes. A successful sign-in resets the count.</span></div>
      )}
      {f.mode !== "off" && (
        <>
          <div className="cs-field"><label htmlFor="cap-provider">CAPTCHA</label>
            <select id="cap-provider" value={f.provider} onChange={(e) => setF({ ...f, provider: e.target.value, secret: "" })}>
              {(saved.providers || []).map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            </select>
            <span className="cs-sub">{ext
              ? `${name} is loaded from its own servers: the browser of whoever signs in, and this server, must be able to reach them. If this server cannot reach ${name}, sign-in is let through so nobody is locked out.`
              : "A picture of 5 characters drawn by this server. Nothing is loaded from outside. It stops simple scripts; it is not accessible to screen-reader users and can be read by character-recognition software."}</span></div>
          {ext && (
            <>
              <div className="cs-field"><label htmlFor="cap-key">Site key</label>
                <input id="cap-key" value={f.site_key} maxLength={200} autoComplete="off" onChange={(e) => setF({ ...f, site_key: e.target.value })} /></div>
              <div className="cs-field"><label htmlFor="cap-secret">Secret key</label>
                <input id="cap-secret" type="password" value={f.secret} maxLength={400} autoComplete="new-password"
                  placeholder={keepSecret ? "Stored — leave empty to keep it" : ""} onChange={(e) => setF({ ...f, secret: e.target.value })} />
                <span className="cs-sub">Stored encrypted and never shown again.</span></div>
            </>
          )}
        </>
      )}
      {dirty && problem && <div className="cs-msg cs-msg-err" role="alert">{problem}</div>}
      <div className="cs-row">
        <span className="cs-sub">{saved.updated_at ? `Last changed ${new Date(saved.updated_at).toLocaleString()}${saved.updated_by ? ` by ${saved.updated_by}` : ""}` : ""}</span>
        <span className="cs-actions">
          <button type="button" className="cs-btn" onClick={() => { fill(saved); setMsg(null); }} disabled={!dirty || busy}>Cancel</button>
          <button type="button" className="cs-btn cs-btn-primary" onClick={save} disabled={!dirty || busy || !!problem}>{busy ? "Saving…" : "Save"}</button>
        </span>
      </div>
    </section>
  );
}
