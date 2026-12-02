import { useEffect, useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { setCookie } from "../api/api";
import {
  errorMessage,
  login as loginRequest,
  readAccessToken,
  readRefreshToken,
  readTempToken,
  readTwoFactorState,
} from "../api/twoFactor";
import { useTwoFactor } from "../TwoFactor/TwoFactorContext";
import { rememberTwoFactorEnabled } from "../TwoFactor/twoFactorPreference";
import AuthShell, { AuthAlert } from "../components/AuthShell/AuthShell";
import PasswordField from "../components/PasswordField/PasswordField";
import LoginCaptcha from "./LoginCaptcha";
import { saasInfo } from "../Saas/saasApi";
import "./Login.css";

function Login() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  // v9.6.3 sign-in CAPTCHA: what to send with the password, whether one is asked, and a counter
  // that makes the component fetch a new challenge after every attempt (a picture works once)
  const [captcha, setCaptcha] = useState(null);
  const [captchaRequired, setCaptchaRequired] = useState(false);
  const [captchaKey, setCaptchaKey] = useState(0);
  const navigate = useNavigate();
  const location = useLocation();
  const { begin } = useTwoFactor();
  // v9.17.0: on a SaaS installation the sign-in page offers the trial instead of the first-user sign-up
  const [saas, setSaas] = useState(null);
  useEffect(() => { let on = true; saasInfo().then((d) => { if (on && d && d.mode === "saas") setSaas(d); }); return () => { on = false; }; }, []);

  // A pre-auth token that ran out mid-flow sends the user back here with a
  // reason, rather than to a login page that looks like nothing happened.
  useEffect(() => {
    if (location.state && location.state.notice) setNotice(location.state.notice);
  }, [location.state]);

  const login = async (e) => {
    e.preventDefault();
    setError("");

    if (!email || !password) {
      setError("Please fill in all fields");
      return;
    }
    if (captchaRequired && !captcha) {
      setError("Complete the CAPTCHA to sign in.");
      return;
    }

    setLoading(true);
    setNotice("");
    try {
      const address = email.trim().toLowerCase();
      const response = await loginRequest(address, password, captcha);

      const challengeToken = readTempToken(response);
      const { twoFactorEnabled } = readTwoFactorState(response);

      // two_fa_enabled decides the path: an account with it on gets no session
      // here, only the short-lived challenge token, kept in memory for the
      // code page. Turning 2FA on is not offered at sign-in — that needs a
      // real session, so it lives after signup and on the sidebar switch.
      if (twoFactorEnabled || challengeToken) {
        if (!challengeToken) {
          setError("Two-step verification could not start. Please try again.");
          return;
        }
        begin(challengeToken, address);
        navigate("/app/2fa/verify");
        return;
      }

      // two_fa_enabled false: the API signed the user straight in, and the
      // tokens in this same answer are the session.
      const accessToken = readAccessToken(response);
      if (!accessToken) {
        setError("Sign-in did not complete. Please try again.");
        return;
      }

      setCookie("token", accessToken, 7);
      const refreshToken = readRefreshToken(response);
      if (refreshToken) setCookie("refresh_token", refreshToken, 30);
      localStorage.setItem("auth_email", address);
      rememberTwoFactorEnabled(twoFactorEnabled);
      navigate("/app/dashboard", { replace: true });
    } catch (err) {
      // v9.17.0 SaaS mode: a trial account whose RADIS is not created yet continues on the set-up pages
      if (err?.response?.data?.trial_setup) {
        navigate("/app/trial/setup", { state: { email: email.trim().toLowerCase() } });
        return;
      }
      setError(errorMessage(err, "Login failed. Please try again."));
      setCaptchaKey((k) => k + 1);          // a failed attempt may switch the CAPTCHA on, and uses up the picture
    } finally {
      setLoading(false);
    }
  };

  return (
    <AuthShell side="signin" nav={saas
      ? <span>New here? <Link to="/app/trial">Start a {saas.trial_days}-day trial</Link></span>
      : <span>No account yet? <Link to="/app/register">Sign up</Link></span>}>
      <div className="auth-head">
        <h1 className="auth-title">Sign in to RADIS</h1>
        <p className="auth-lead">Use the email address and password of your account.</p>
      </div>

      <form className="auth-form" onSubmit={login} noValidate>
        <AuthAlert kind="info">{notice}</AuthAlert>
        <AuthAlert>{error}</AuthAlert>

        <div className="auth-field">
          <label htmlFor="email">Email</label>
          <input id="email" type="email" name="email" placeholder="you@company.com" autoComplete="username" autoFocus
            value={email} onChange={(e) => setEmail(e.target.value)} disabled={loading} />
        </div>

        <div className="auth-field">
          <div className="auth-labelrow">
            <label className="auth-label" htmlFor="password">Password</label>
            <Link className="auth-link" to="/app/forgot-password" state={{ email: email.trim() }}>Forgot password?</Link>
          </div>
          <PasswordField id="password" name="password" placeholder="Your password" autoComplete="current-password"
            value={password} onChange={(e) => setPassword(e.target.value)} disabled={loading} />
        </div>

        <LoginCaptcha reloadKey={captchaKey} onChange={setCaptcha} onRequired={setCaptchaRequired} disabled={loading} />

        <button type="submit" className="auth-btn block" disabled={loading} aria-busy={loading}>
          {loading && <span className="phi-spinner" aria-hidden="true" />}
          {loading ? "Signing in…" : "Sign in"}
        </button>
      </form>

      {saas && (<>
        <div className="auth-or">or</div>
        <Link className="auth-btn ghost block" to="/app/trial">Start a {saas.trial_days}-day free trial</Link>
      </>)}
    </AuthShell>
  );
}

export default Login;
