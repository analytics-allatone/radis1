import React, { useCallback, useEffect, useRef, useState } from "react";
import { Link, useLocation, useNavigate, useSearchParams } from "react-router-dom";

import AuthShell, { AuthAlert } from "../components/AuthShell/AuthShell";
import {
  acceptAgreement, choosePassword, day, errText, getOnboardingToken, inr, onboarding, onboardingLogin, saasInfo, savePayment,
  setOnboardingToken, signUp, verifyEmail,
} from "./saasApi";
import "./Saas.css";

/* v9.17.0 - SaaS mode: the pages a new customer walks through.
   /app/trial          the six details -> "check your email"
   /app/trial/verify   the link from the email -> choose a password
   /app/trial/setup    sign in -> payment details -> agreement -> "your RADIS is being created" -> ready */

function Shell({ children, wide, journey = 0, days }) {
  return (<AuthShell side="trial" journey={journey} days={days || 30} wide={wide}
    nav={<span>Already have an account? <Link to="/app/login">Sign in</Link></span>}>{children}</AuthShell>);
}
const Err = ({ children }) => <AuthAlert>{children}</AuthAlert>;

function NotSaas() {
  return (<Shell><div className="auth-head"><h2 className="auth-title">No trial sign-up here</h2>
    <p className="auth-lead">This RADIS belongs to one company. Ask its administrator for an account.</p></div>
    <div><Link className="auth-btn ghost" to="/app/login">Go to sign in</Link></div></Shell>);
}

function useInfo() {
  const [info, setInfo] = useState(null);
  useEffect(() => { let on = true; saasInfo().then((d) => { if (on) setInfo(d || { mode: "onprem" }); }); return () => { on = false; }; }, []);
  return info;
}

const FIELDS = [
  ["first_name", "First name", "text", "given-name", "Asha"], ["last_name", "Last name", "text", "family-name", "Verma"],
  ["email", "Work email", "email", "email", "asha@company.com"], ["phone", "Contact number", "tel", "tel", "+91 98765 43210"],
  ["company", "Company name", "text", "organization", "Example Traders Pvt. Ltd."], ["designation", "Designation", "text", "organization-title", "IT Manager"],
];
const EMPTY = { first_name: "", last_name: "", phone: "", email: "", designation: "", company: "" };

const RESEND_WAIT = 30;

export function TrialSignup() {
  const info = useInfo();
  const [f, setF] = useState(EMPTY);
  const [bad, setBad] = useState({});
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [done, setDone] = useState(null);
  // v9.25.2: the link can be sent again from the "check your email" screen, after a short wait
  const [again, setAgain] = useState(null);
  const [wait, setWait] = useState(0);
  useEffect(() => { if (wait <= 0) return undefined; const id = setTimeout(() => setWait((n) => n - 1), 1000); return () => clearTimeout(id); }, [wait]);
  if (!info) return <Shell><p className="auth-lead" role="status">Loading…</p></Shell>;
  if (info.mode !== "saas") return <NotSaas />;
  // v9.25.1: a closed sign-up shows a plain notice, never a form whose fields cannot be typed in
  const closed = !info.signup_open || info.places_left === 0;
  if (closed) {
    return (<Shell days={info.trial_days}>
      <div className="auth-head"><h1 className="auth-title">{info.signup_open ? "All trial places are taken" : "Trial sign-up is closed"}</h1>
        <p className="auth-lead">{info.signup_open ? "All trial places are taken at the moment." : "Sign-up is closed at the moment."} Please contact {info.operator} - they can open a place for you.</p></div>
      <div className="auth-row"><Link className="auth-btn ghost" to="/app/login">Go to sign in</Link></div>
    </Shell>);
  }
  const submit = async (e) => {
    e.preventDefault();
    const miss = {};
    FIELDS.forEach(([k]) => { if (!f[k].trim()) miss[k] = "Needed"; });
    if (!miss.email && !/^[^@\s]+@[^@\s]+\.[^@\s]{2,}$/.test(f.email.trim())) miss.email = "Not an email address";
    setBad(miss);
    const missing = FIELDS.filter(([k]) => miss[k] === "Needed").map(([, l]) => l.toLowerCase());
    if (missing.length) { setErr(`Please fill in: ${missing.join(", ")}.`); return; }
    if (miss.email) { setErr("The work email does not look like an email address."); return; }
    setBusy(true); setErr("");
    try { setDone(await signUp(f)); setAgain(null); setWait(RESEND_WAIT); } catch (x) { setErr(errText(x)); }
    setBusy(false);
  };
  const resend = async () => {
    setBusy(true); setAgain(null);
    try {
      const r = await signUp(f);
      setDone(r); setWait(RESEND_WAIT);
      setAgain(r.data?.sent ? { ok: `A new link was sent to ${f.email.trim().toLowerCase()}.` } : { err: "The verification email could still not be sent from this server." });
    } catch (x) { setAgain({ err: errText(x) }); }
    setBusy(false);
  };
  if (done) {
    const sent = done.data?.sent;
    return (<Shell journey={1} days={info.trial_days}>
      <div className="auth-head"><h2 className="auth-title">{sent ? "Check your email" : "Your account is waiting for verification"}</h2>
        {sent && <p className="auth-lead">If <b>{f.email.trim().toLowerCase()}</b> can start a trial, a verification link is on its way. It works once and for 24 hours. After that you choose a password and sign in.</p>}</div>
      {!sent && <AuthAlert kind="warn">The verification email could not be sent from this server. Your sign-up is saved: {info.operator} can
        see it and will send you the link.</AuthAlert>}
      {again && <AuthAlert kind={again.err ? "err" : "info"}>{again.err || again.ok}</AuthAlert>}
      <p className="auth-hint">Nothing arrived after a few minutes? Check the spam folder, then send the link again.</p>
      <div className="auth-row">
        <button type="button" className="auth-btn ghost" disabled={busy || wait > 0} onClick={resend}>{busy ? "Sending…" : wait > 0 ? `Send the link again in ${wait} s` : "Send the link again"}</button>
        <button type="button" className="auth-textbtn" onClick={() => { setDone(null); setErr(""); setAgain(null); }}>Back to the form</button>
      </div>
    </Shell>);
  }
  return (
    <Shell wide days={info.trial_days}>
      <div className="auth-head">
        <h1 className="auth-title">Start your {info.trial_days}-day RADIS trial</h1>
        <p className="auth-lead">Tell us who you are. We send a verification link to your work email; all six details are needed.</p>
      </div>
      <form className="auth-form" onSubmit={submit} noValidate>
        <div className="auth-grid">
          {FIELDS.map(([k, label, type, ac, ph], i) => (
            <div className="auth-field" key={k}>
              <label htmlFor={`trial-${k}`}>{label}</label>
              <input id={`trial-${k}`} name={k} type={type} value={f[k]} autoComplete={ac} placeholder={ph} autoFocus={i === 0} readOnly={busy}
                aria-invalid={bad[k] ? "true" : undefined} aria-describedby={bad[k] ? `trial-${k}-err` : undefined}
                onChange={(e) => { setF({ ...f, [k]: e.target.value }); if (bad[k]) setBad({ ...bad, [k]: undefined }); if (err) setErr(""); }} />
              {bad[k] && <p className="auth-fielderr" id={`trial-${k}-err`}>{bad[k]}</p>}
            </div>))}
        </div>
        <Err>{err}</Err>
        <button type="submit" className="auth-btn block" disabled={busy} aria-busy={busy}>{busy ? "Creating…" : "Create my trial account"}</button>
        <p className="auth-foot">You read and accept the trial agreement in a later step, before your RADIS is created.</p>
      </form>
    </Shell>);
}

export function TrialVerify() {
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const token = params.get("token") || "";
  const [state, setState] = useState({ phase: "checking" });
  const [pw1, setPw1] = useState("");
  const [pw2, setPw2] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const ran = useRef(false);
  useEffect(() => {
    if (ran.current) return;          // the link works once: never send it twice
    ran.current = true;
    if (!token) { setState({ phase: "bad", why: "This address has no verification token. Open the link from the email." }); return; }
    verifyEmail(token).then((d) => setState({ phase: "ok", ...d })).catch((x) => setState({ phase: "bad", why: errText(x) }));
  }, [token]);
  const save = async (e) => {
    e.preventDefault();
    if (pw1.length < 12) { setErr("The password needs 12 characters or more."); return; }
    if (pw1 !== pw2) { setErr("The two passwords are not the same."); return; }
    setBusy(true); setErr("");
    try {
      await choosePassword(state.password_token, pw1);
      const d = await onboardingLogin(state.email, pw1);
      setOnboardingToken(d.onboarding_token);
      navigate("/app/trial/setup", { replace: true });
    } catch (x) { setErr(errText(x)); }
    setBusy(false);
  };
  if (state.phase === "checking") return <Shell journey={1}><p className="auth-lead" role="status">Checking your link…</p></Shell>;
  if (state.phase === "bad") {
    return (<Shell journey={1}><div className="auth-form"><h2 className="auth-title">This link does not work</h2><Err>{state.why}</Err>
      <div className="auth-row"><Link className="auth-btn ghost" to="/app/trial">Sign up again</Link><Link className="auth-btn ghost" to="/app/login">Sign in</Link></div></div></Shell>);
  }
  return (
    <Shell journey={2}>
      <form className="auth-form" onSubmit={save} noValidate>
        <div><h2 className="auth-title">Email verified</h2><p className="auth-lead">{state.email} · {state.company}. Now choose your password.</p></div>
        <div className="saas-grid">
          <label className="saas-field">Password (12 characters or more)
            <input type="password" value={pw1} autoComplete="new-password" disabled={busy} onChange={(e) => setPw1(e.target.value)} /></label>
          <label className="saas-field">Password again
            <input type="password" value={pw2} autoComplete="new-password" disabled={busy} onChange={(e) => setPw2(e.target.value)} /></label>
        </div>
        <Err>{err}</Err>
        <div className="auth-row"><button type="submit" className="auth-btn" disabled={busy}>{busy ? "Saving…" : "Save password and continue"}</button></div>
      </form>
    </Shell>);
}

const STEPS = ["Sign in", "Payment details", "Agreement", "Your RADIS"];
function StepRail({ now }) {
  return (<ol className="saas-steps" aria-label="Steps">{STEPS.map((s, i) => (
    <li key={s} className={i < now ? "done" : i === now ? "now" : ""} aria-current={i === now ? "step" : undefined}><span className="n" aria-hidden="true">{i + 1}</span>{s}</li>))}</ol>);
}

function SetupLogin({ presetEmail, onDone }) {
  const [email, setEmail] = useState(presetEmail || "");
  const [pw, setPw] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const go = async (e) => {
    e.preventDefault();
    setBusy(true); setErr("");
    try { const d = await onboardingLogin(email.trim().toLowerCase(), pw); setOnboardingToken(d.onboarding_token); onDone(); }
    catch (x) { setErr(x?.response?.status === 409 ? "This account already has its RADIS. Use the normal sign-in page." : errText(x)); }
    setBusy(false);
  };
  return (
    <form className="auth-form" onSubmit={go} noValidate>
      <div><h2 className="auth-title">Continue setting up your trial</h2><p className="auth-lead">Sign in with the email and password of your trial account.</p></div>
      <label className="saas-field">Email<input type="email" value={email} autoComplete="email" disabled={busy} onChange={(e) => setEmail(e.target.value)} /></label>
      <label className="saas-field">Password<input type="password" value={pw} autoComplete="current-password" disabled={busy} onChange={(e) => setPw(e.target.value)} /></label>
      <Err>{err}</Err>
      <div className="auth-row"><button type="submit" className="auth-btn" disabled={busy || !email || !pw}>{busy ? "Signing in…" : "Sign in"}</button>
        <Link to="/app/login">Normal sign-in page</Link></div>
    </form>);
}

function PaymentStep({ d, onSaved }) {
  const [upi, setUpi] = useState(d.account.upi_id || "");
  const [gstin, setGstin] = useState(d.account.gstin || "");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const p = d.price || {};
  const save = async (e) => {
    e.preventDefault();
    setBusy(true); setErr("");
    try { await savePayment({ upi_id: upi.trim(), gstin: gstin.trim() || null }); onSaved(); } catch (x) { setErr(errText(x)); }
    setBusy(false);
  };
  return (
    <form className="auth-form" onSubmit={save} noValidate>
      <div><h2 className="auth-title">Payment details</h2><p className="auth-lead">Nothing is charged during the {d.trial_days}-day trial.</p></div>
      <div className="cs-msg cs-msg-warn" role="status"><b>No payment is taken on this page.</b> Online payment is not connected yet: your UPI ID is recorded for billing after the trial, and
        {" "}{d.agreement.operator} contacts you before anything is debited.</div>
      <div className="saas-grid">
        <label className="saas-field">UPI ID<input type="text" value={upi} placeholder="name@bank" disabled={busy} onChange={(e) => setUpi(e.target.value)} /></label>
        <label className="saas-field">GSTIN (leave empty if not registered)
          <input type="text" value={gstin} placeholder="22AAAAA0000A1Z5" disabled={busy} onChange={(e) => setGstin(e.target.value.toUpperCase())} /></label>
      </div>
      <div className="cs-table-wrap"><table className="saas-kv"><tbody>
        <tr><th scope="row">RADIS, per month</th><td className="saas-num">{inr(p.price_inr) || "price not announced yet"}</td></tr>
        <tr><th scope="row">GST at {p.gst_percent} %</th><td className="saas-num">{inr(p.gst_inr) || "-"}</td></tr>
        <tr><th scope="row">Monthly amount after the trial</th><td className="saas-num"><b>{inr(p.total_inr) || "-"}</b></td></tr>
      </tbody></table></div>
      <Err>{err}</Err>
      <div className="auth-row"><button type="submit" className="auth-btn" disabled={busy}>{busy ? "Saving…" : "Save and continue to the agreement"}</button></div>
    </form>);
}

function AgreementStep({ d, onDone }) {
  const [agreed, setAgreed] = useState(false);
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const go = async (e) => {
    e.preventDefault();
    if (!agreed) { setErr("Tick the box to accept the agreement."); return; }
    if (name.trim().length < 3) { setErr("Type your full name as your signature."); return; }
    setBusy(true); setErr("");
    try { await acceptAgreement({ accepted: true, full_name: name.trim(), version: d.agreement.version }); onDone(); }
    catch (x) { setErr(errText(x)); if (x?.response?.status === 409) onDone(); }
    setBusy(false);
  };
  return (
    <form className="auth-form" onSubmit={go} noValidate>
      <div><h2 className="auth-title">Agreement</h2>
        <p className="auth-lead">Between <b>{d.account.company}</b> and <b>{d.agreement.operator}</b> · version {d.agreement.version}</p></div>
      {d.account.status === "failed" && <Err>Creating your RADIS did not work last time{d.account.provision_error ? `: ${d.account.provision_error}` : ""}. Accept again to try once more.</Err>}
      <div className="saas-agreement" tabIndex={0} aria-label="Agreement text">{d.agreement.text}</div>
      <label className="saas-check"><input type="checkbox" checked={agreed} disabled={busy} onChange={(e) => { setAgreed(e.target.checked); setErr(""); }} />
        <span>I have read the agreement and accept it on behalf of {d.account.company}. I am authorised to do so.</span></label>
      <label className="saas-field">Type your full name as your signature
        <input type="text" value={name} autoComplete="name" disabled={busy} onChange={(e) => setName(e.target.value)} /></label>
      <p className="auth-hint">Recorded with your acceptance: your name, designation ({d.account.designation}), email, the date and time, your IP address and the version of this text.</p>
      <Err>{err}</Err>
      <div className="auth-row"><button type="submit" className="auth-btn" disabled={busy}>{busy ? "Starting…" : "Accept and create my RADIS"}</button></div>
    </form>);
}

const BUILD = [["queued", "Waiting to start"], ["database", "Creating your database"], ["tables", "Installing RADIS in it"], ["starting", "Starting your RADIS"], ["ready", "Ready"]];
function Creating({ a }) {
  const at = Math.max(0, BUILD.findIndex(([k]) => k === a.provision_step));
  return (
    <div className="auth-form" role="status" aria-live="polite">
      <div><h2 className="auth-title">Your RADIS is being created</h2><p className="auth-lead">This takes about a minute. You can leave this page open.</p></div>
      <ol className="saas-progress">{BUILD.map(([k, label], i) => (<li key={k} className={i < at ? "done" : i === at ? "now" : ""}>{i < at ? "✓" : i === at ? "…" : "·"} {label}</li>))}</ol>
    </div>);
}

function Ready({ a }) {
  const t = a.trial || {};
  return (
    <div className="auth-form">
      <div><h2 className="auth-title">Your RADIS is ready</h2><p className="auth-lead">A complete RADIS of its own for {a.company}: nothing is shared with any other customer.</p></div>
      <div className="cs-table-wrap"><table className="saas-kv"><tbody>
        <tr><th scope="row">Company</th><td>{a.company}</td></tr>
        <tr><th scope="row">Database</th><td><code>{a.database}</code>, used by this account only</td></tr>
        <tr><th scope="row">Your role</th><td>Super admin of this RADIS ({a.email}). You add your own users and agents.</td></tr>
        <tr><th scope="row">Agents connect on</th><td>port <code>{a.agent_port}</code> (the install command in your console already has it)</td></tr>
        <tr><th scope="row">Trial</th><td>{t.days_total} days, until {day(t.trial_end)}</td></tr>
        <tr><th scope="row">Day {t.confirm_day}</th><td>We ask you to confirm billing or send a purchase order.</td></tr>
      </tbody></table></div>
      <div className="auth-row"><a className="auth-btn" href="/app/login" onClick={() => setOnboardingToken("")}>Sign in to my RADIS</a>
        <span className="auth-hint">Use the same email and password.</span></div>
    </div>);
}

export function TrialSetup() {
  const info = useInfo();
  const location = useLocation();
  const [d, setD] = useState(null);
  const [signedIn, setSignedIn] = useState(!!getOnboardingToken());
  const [err, setErr] = useState("");
  const load = useCallback(() => onboarding().then((x) => { setD(x); setErr(""); })
    .catch((x) => { if (x?.response?.status === 401) { setOnboardingToken(""); setSignedIn(false); setD(null); } else setErr(errText(x)); }), []);
  useEffect(() => { if (signedIn) load(); }, [signedIn, load]);
  const status = d?.account?.status;
  useEffect(() => {
    if (status !== "provisioning") return undefined;
    const id = setInterval(load, 3000);
    return () => clearInterval(id);
  }, [status, load]);
  if (!info) return <Shell journey={3}><p className="auth-lead" role="status">Loading…</p></Shell>;
  if (info.mode !== "saas") return <NotSaas />;
  if (!signedIn) return <Shell journey={3} days={info.trial_days}><StepRail now={0} /><SetupLogin presetEmail={location.state?.email} onDone={() => setSignedIn(true)} /></Shell>;
  if (!d) return <Shell journey={3} days={info.trial_days}><StepRail now={0} /><Err>{err}</Err>{!err && <p className="auth-lead" role="status">Loading…</p>}</Shell>;
  const a = d.account;
  const running = ["trial", "confirmed", "active"].includes(a.status);
  const step = running || a.status === "provisioning" ? 3 : a.steps.payment ? 2 : 1;
  return (
    <Shell wide journey={running ? 5 : step === 3 ? 4 : 3} days={info.trial_days}>
      <StepRail now={step} />
      <Err>{err}</Err>
      {running ? <Ready a={a} />
        : a.status === "provisioning" ? <Creating a={a} />
          : ["suspended", "ended"].includes(a.status) ? <div className="auth-form"><h2 className="auth-title">This account is not running</h2><p className="auth-lead">Please contact {d.agreement.operator}.</p></div>
            : !a.steps.payment ? <PaymentStep d={d} onSaved={load} />
              : <AgreementStep d={d} onDone={load} />}
    </Shell>);
}
