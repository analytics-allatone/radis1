import { useEffect, useRef, useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";

import api from "../api/api";
import AuthShell, { AuthAlert } from "../components/AuthShell/AuthShell";
import PasswordField from "../components/PasswordField/PasswordField";

/* Forgot password, three steps on one page.
   1. the email address - the server first checks that it has an account, and says so when it has none
   2. the 6-digit code that was mailed to it (valid 15 minutes, 5 tries)
   3. the new password
   v9.25.1: the page never says "sent" for a mail that did not go - the server's own sentence is shown. */

const STEPS = ["Email", "Code", "New password"];
const RESEND_WAIT = 30;                      // seconds before "Send a new code" can be pressed again
const SKIP = { skipGlobalLoader: true, skipAuthToken: true };
const why = (err, fallback) => {
  const d = err?.response?.data?.detail;
  if (typeof d === "string") return d;
  if (Array.isArray(d) && d[0]?.msg) return d.map((x) => x.msg).join("; ");
  if (err?.response?.status === 429) return "Too many attempts. Wait a few minutes and try again.";
  return err?.response ? fallback : "The server could not be reached. Check your connection and try again.";
};

function ForgotPage() {
  const location = useLocation();
  const navigate = useNavigate();
  const [step, setStep] = useState(0);
  const [email, setEmail] = useState(location.state?.email || "");
  const [code, setCode] = useState("");
  const [pw1, setPw1] = useState("");
  const [pw2, setPw2] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [wait, setWait] = useState(0);
  const [done, setDone] = useState(null);     // {trial} once the password is changed
  const sentTo = useRef("");

  useEffect(() => {
    if (wait <= 0) return undefined;
    const id = setTimeout(() => setWait((w) => w - 1), 1000);
    return () => clearTimeout(id);
  }, [wait]);

  const sendCode = async (address) => {
    setBusy(true); setError(""); setNote("");
    try {
      const r = await api.post("/forgot-password", { email: address }, SKIP);
      sentTo.current = address;
      setNote(r?.data?.message || `A 6-digit code is on its way to ${address}.`);
      setCode(""); setWait(RESEND_WAIT); setStep(1);
      return true;
    } catch (err) {
      setError(why(err, "The verification code could not be sent."));
      return false;
    } finally { setBusy(false); }
  };

  const submitEmail = (e) => {
    e.preventDefault();
    const address = email.trim().toLowerCase();
    if (!address) { setError("Enter your email address."); return; }
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]{2,}$/.test(address)) { setError("This does not look like an email address."); return; }
    sendCode(address);
  };

  const submitCode = async (e) => {
    e.preventDefault();
    if (code.length !== 6) { setError("Enter the 6 digits of the code."); return; }
    setBusy(true); setError(""); setNote("");
    try {
      await api.post("/verify-code", { email: sentTo.current, code }, SKIP);
      setStep(2);
    } catch (err) { setError(why(err, "That code is not right or has expired.")); }
    setBusy(false);
  };

  const submitPassword = async (e) => {
    e.preventDefault();
    if (pw1.length < 10) { setError("The password needs at least 10 characters, with a letter and a digit."); return; }
    if (pw1 !== pw2) { setError("The two passwords are not the same."); return; }
    setBusy(true); setError("");
    try {
      const r = await api.post("/reset-password", { email: sentTo.current, code, newPassword: pw1 }, SKIP);
      setDone({ trial: !!r?.data?.data?.trial_setup });
    } catch (err) {
      // 400 = the code died meanwhile (expired, or used up): back to the code step with the reason
      if (err?.response?.status === 400) { setStep(1); setCode(""); }
      setError(why(err, "The password could not be changed."));
    }
    setBusy(false);
  };

  const nav = <span>Remembered it? <Link to="/app/login">Sign in</Link></span>;

  if (done) {
    return (
      <AuthShell side="reset" nav={nav}>
        <div className="auth-head">
          <h1 className="auth-title">Your password is changed</h1>
          <p className="auth-lead">{done.trial ? "Sign in with the new password to continue setting up your trial." : "Sign in with the new password."} Codes that were sent earlier no longer work.</p>
        </div>
        <button type="button" className="auth-btn block" onClick={() => (done.trial
          ? navigate("/app/trial/setup", { state: { email: sentTo.current } }) : navigate("/app/login"))}>
          {done.trial ? "Continue setting up my trial" : "Go to sign in"}</button>
      </AuthShell>);
  }

  return (
    <AuthShell side="reset" nav={nav}>
      <div className="auth-head">
        <h1 className="auth-title">Reset your password</h1>
        <ol className="auth-stepper" aria-label="Steps">
          {STEPS.map((s, i) => <li key={s} className={i < step ? "done" : i === step ? "now" : ""} aria-current={i === step ? "step" : undefined}>{i + 1}. {s}</li>)}
        </ol>
      </div>

      {step === 0 && (
        <form className="auth-form" onSubmit={submitEmail} noValidate>
          <p className="auth-lead">Enter the email address of your account. We check that it has an account and send a 6-digit code to it.</p>
          <AuthAlert>{error}</AuthAlert>
          <div className="auth-field">
            <label htmlFor="email">Email address</label>
            <input id="email" type="email" name="email" placeholder="you@company.com" autoComplete="username" autoFocus
              value={email} onChange={(e) => { setEmail(e.target.value); setError(""); }} disabled={busy} />
          </div>
          <button type="submit" className="auth-btn block" disabled={busy} aria-busy={busy}>{busy ? "Checking…" : "Send verification code"}</button>
        </form>
      )}

      {step === 1 && (
        <form className="auth-form" onSubmit={submitCode} noValidate>
          <AuthAlert kind="ok">{note}</AuthAlert>
          <AuthAlert>{error}</AuthAlert>
          <div className="auth-field">
            <label htmlFor="code">6-digit code</label>
            <input id="code" className="auth-code" type="text" inputMode="numeric" autoComplete="one-time-code" maxLength={6} autoFocus placeholder="······"
              value={code} onChange={(e) => { setCode(e.target.value.replace(/\D/g, "").slice(0, 6)); setError(""); }} disabled={busy} />
            <p className="auth-hint">Sent to <b>{sentTo.current}</b>. It is valid for 15 minutes and works once. Nothing after a minute? Look in the spam folder.</p>
          </div>
          <button type="submit" className="auth-btn block" disabled={busy || code.length !== 6} aria-busy={busy}>{busy ? "Checking…" : "Verify code"}</button>
          <div className="auth-row">
            <button type="button" className="auth-textbtn" disabled={busy || wait > 0} onClick={() => sendCode(sentTo.current)}>
              {wait > 0 ? `Send a new code in ${wait} s` : "Send a new code"}</button>
            <button type="button" className="auth-textbtn" disabled={busy} onClick={() => { setStep(0); setError(""); setNote(""); }}>Use another email address</button>
          </div>
        </form>
      )}

      {step === 2 && (
        <form className="auth-form" onSubmit={submitPassword} noValidate>
          <p className="auth-lead">The code is right. Choose a new password for <b>{sentTo.current}</b>.</p>
          <AuthAlert>{error}</AuthAlert>
          <div className="auth-field">
            <label htmlFor="newPassword">New password</label>
            <PasswordField id="newPassword" name="newPassword" autoComplete="new-password" value={pw1} onChange={(e) => { setPw1(e.target.value); setError(""); }} disabled={busy} />
            <p className="auth-hint">At least 10 characters, with a letter and a digit. Not your email name, not a common password.</p>
          </div>
          <div className="auth-field">
            <label htmlFor="confirmPassword">New password again</label>
            <PasswordField id="confirmPassword" name="confirmPassword" autoComplete="new-password" value={pw2} onChange={(e) => { setPw2(e.target.value); setError(""); }} disabled={busy} />
          </div>
          <button type="submit" className="auth-btn block" disabled={busy} aria-busy={busy}>{busy ? "Saving…" : "Change password"}</button>
        </form>
      )}
    </AuthShell>
  );
}

export default ForgotPage;
