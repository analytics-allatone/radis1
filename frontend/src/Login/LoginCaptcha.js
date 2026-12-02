/**
 * The sign-in CAPTCHA (v9.6.3). The login page asks GET /login-captcha what this client must
 * solve right now:
 *   - nothing ({required: false})            → renders nothing;
 *   - the RADIS picture                  → the picture, "Show another picture" and a text box;
 *   - Turnstile / hCaptcha / reCAPTCHA v2    → the provider's widget (its script is loaded once).
 * `onChange({captcha_token, captcha_answer} | {captcha_response} | null)` hands the login form what
 * to send with the password. `reloadKey` changes after every sign-in attempt: a picture works once.
 */
import React, { useCallback, useEffect, useRef, useState } from "react";

import api from "../api/api";

function loadScript(src) {
  return new Promise((resolve, reject) => {
    const have = document.querySelector(`script[data-glx-captcha="${src}"]`);
    if (have) { resolve(); return; }
    const s = document.createElement("script");
    s.src = src; s.async = true; s.defer = true; s.dataset.glxCaptcha = src;
    s.onload = () => resolve();
    s.onerror = () => reject(new Error("the CAPTCHA provider's script could not be loaded"));
    document.head.appendChild(s);
  });
}

export default function LoginCaptcha({ reloadKey = 0, onChange, onRequired, disabled = false }) {
  const [ch, setCh] = useState(null);
  const [answer, setAnswer] = useState("");
  const [err, setErr] = useState("");
  const box = useRef(null);

  const load = useCallback(async () => {
    setAnswer(""); onChange(null);
    try {
      const d = (await api.get("/login-captcha", { skipGlobalLoader: true })).data?.data || { required: false };
      setCh(d); setErr("");
      onRequired?.(!!d.required);
    } catch (e) {
      // the login must stay usable when this call fails; the server still decides
      setCh({ required: false }); onRequired?.(false);
      if (e?.response?.status === 429) setErr("Too many CAPTCHA pictures were requested. Wait a minute and try again.");
    }
  }, [onChange, onRequired]);
  useEffect(() => { load(); }, [load, reloadKey]);

  // provider widget: load its script, then pick the response up from the hidden field it fills
  useEffect(() => {
    if (!ch?.required || ch.provider === "builtin") return undefined;
    let stop = false;
    loadScript(ch.script).catch((e) => { if (!stop) setErr(e.message); });
    const t = setInterval(() => {
      const f = box.current?.querySelector(`[name="${ch.field}"]`);
      onChange(f && f.value ? { captcha_response: f.value } : null);
    }, 500);
    return () => { stop = true; clearInterval(t); };
  }, [ch, onChange]);

  if (!ch?.required) return err ? <div className="error-message phi-alert phi-alert--danger" role="alert">{err}</div> : null;

  if (ch.provider !== "builtin") {
    return (
      <div className="input-group phi-field login-captcha" ref={box}>
        <span className="phi-label">Confirm you are not a robot</span>
        <div className={ch.widget_class} data-sitekey={ch.site_key} />
        {err && <div className="error-message phi-alert phi-alert--danger" role="alert">{err}</div>}
      </div>
    );
  }
  return (
    <div className="input-group phi-field login-captcha">
      <label className="phi-label" htmlFor="captcha-answer">Type the {ch.length || 5} characters in the picture</label>
      <div className="login-captcha-row">
        <img className="login-captcha-pic" src={ch.picture} width="240" height="84" alt={`CAPTCHA: ${ch.length || 5} characters to type`} />
        <button type="button" className="login-captcha-new" onClick={load} disabled={disabled}>Show another picture</button>
      </div>
      <input className="phi-input login-captcha-input" id="captcha-answer" type="text" autoComplete="off" autoCapitalize="characters" spellCheck={false}
        maxLength={(ch.length || 5) + 3} value={answer} disabled={disabled} placeholder="Characters from the picture"
        onChange={(e) => { const v = e.target.value; setAnswer(v); onChange(v.trim() ? { captcha_token: ch.token, captcha_answer: v.trim() } : null); }} />
    </div>
  );
}
