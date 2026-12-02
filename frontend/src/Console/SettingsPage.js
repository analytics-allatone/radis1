import React, { useEffect, useState } from "react";
import { Link, useLocation, useSearchParams } from "react-router-dom";

import api from "../api/api";
import TwoFactorToggle from "../TwoFactor/TwoFactorToggle";
import SampleData from "./SampleData";
import SignInCaptcha from "./SignInCaptcha";
import { applyTheme, readStoredTheme, resolveTheme, THEMES, THEME_LABELS } from "../theme/theme";
import "./Console.css";
import "../AlertSettings/AlertSettings.css";   // the tab strip
import TimeZoneSelect from "../components/TimeZone/TimeZoneSelect";
import DesignSystemPage from "../DesignSystem/DesignSystemPage";   // v9.18.0: the design system is a tab of Settings

const THEME_BLURB = {
  light: "Bright, paper-like. Follows the OS when nothing is chosen.",
  dark: "Deep navy for low light.",
  zg: "Zero Gravity — black space, glass surfaces, cyan glow.",
};

export default function SettingsPage() {
  const [me, setMe] = useState(null);
  const [name, setName] = useState("");
  const [theme, setTheme] = useState(resolveTheme());
  const [stored, setStored] = useState(readStoredTheme());
  const [pw, setPw] = useState({ current_password: "", new_password: "", confirm: "" });
  const [msg, setMsg] = useState(null);

  // v9.18.0: two tabs - the settings themselves, and the design system (?tab=design; reload and Back keep it)
  const [params, setParams] = useSearchParams();
  const tab = params.get("tab") === "design" ? "design" : "settings";
  const setTab = (t) => { const n = new URLSearchParams(params); if (t === "design") n.set("tab", "design"); else n.delete("tab"); setParams(n, { replace: false }); };

  // /app/settings#profile (header → My profile) lands on the profile card
  const { hash } = useLocation();
  useEffect(() => {
    if (hash) document.getElementById(hash.slice(1))?.scrollIntoView({ block: "start" });
  }, [hash, me]);

  useEffect(() => {
    api.get("/me", { skipGlobalLoader: true }).then((r) => { setMe(r.data?.data); setName(r.data?.data?.name || ""); }).catch(() => {});
  }, []);

  const pick = (t) => { setTheme(applyTheme(t)); setStored(t); };
  const followOs = () => { setTheme(applyTheme(null)); setStored(null); };

  const saveName = async () => {
    try { const r = await api.put("/me", { name }, { skipGlobalLoader: true }); setMe(r.data?.data); setMsg({ ok: true, text: "Name saved" }); }
    catch (e) { setMsg({ ok: false, text: e?.response?.data?.detail || e.message }); }
  };
  const changePw = async (ev) => {
    ev.preventDefault();
    if (pw.new_password !== pw.confirm) { setMsg({ ok: false, text: "New passwords do not match" }); return; }
    try {
      await api.put("/me/password", { current_password: pw.current_password, new_password: pw.new_password }, { skipGlobalLoader: true });
      setPw({ current_password: "", new_password: "", confirm: "" }); setMsg({ ok: true, text: "Password changed" });
    } catch (e) { setMsg({ ok: false, text: e?.response?.data?.detail || e.message }); }
  };

  return (
    <div className="cs-page">
      <header className="cs-head">
        <div><h1>Settings</h1><p className="cs-lede">Your profile, security and how the console looks.</p></div>
      </header>
      <div className="as-tabs" role="tablist" aria-label="Settings">
        <button type="button" role="tab" aria-selected={tab === "settings"} className={`as-tab${tab === "settings" ? " on" : ""}`} onClick={() => setTab("settings")}>My settings</button>
        <button type="button" role="tab" aria-selected={tab === "design"} className={`as-tab${tab === "design" ? " on" : ""}`} onClick={() => setTab("design")}>Design system</button>
      </div>
      {tab === "design" && <div role="tabpanel" aria-label="Design system"><DesignSystemPage embedded /></div>}
      {tab === "settings" && msg && <div className={`cs-msg ${msg.ok ? "cs-msg-ok" : "cs-msg-err"}`} role="status">{msg.text}</div>}
      {tab === "settings" && <div className="cs-grid">
        <section className="cs-card" aria-labelledby="s-theme">
          <h2 id="s-theme">Appearance</h2>
          <div className="cs-theme-grid">
            {THEMES.map((t) => (
              <button type="button" key={t} className={`cs-theme ${theme === t ? "is-active" : ""}`} onClick={() => pick(t)} aria-pressed={theme === t}>
                <div className={`cs-theme-swatch cs-theme-${t}`} aria-hidden="true" />
                <strong>{THEME_LABELS[t]}</strong>
                <span className="cs-sub">{THEME_BLURB[t]}</span>
              </button>
            ))}
          </div>
          <div className="cs-row">
            <span className="cs-sub">{stored ? `Chosen: ${THEME_LABELS[stored]}` : "Following the operating system"}</span>
            {stored && <button type="button" className="cs-btn" onClick={followOs}>Follow OS</button>}
          </div>
        </section>

        <section className="cs-card" aria-labelledby="s-desktop">
          <h2 id="s-desktop">Desktop mode</h2>
          <p className="cs-lede">The whole console as an OS-style desktop: every page of the menu as an
            app, a start menu with search, a taskbar, and each app opening in its own window (full
            screen on a phone). Customise its accent color, wallpaper (including the 3D look), icon
            style and size, taskbar layout and desktop widgets; pin apps to the taskbar and choose which
            show on the wallpaper from the start menu — your choices are saved to your account.</p>
          <div className="cs-row">
            <Link className="cs-btn cs-btn-primary" to="/app/desktop">Open Desktop</Link>
            <Link className="cs-btn" to="/app/desktop#personalize">Open personalization</Link>
          </div>
        </section>

        <section className="cs-card" aria-labelledby="s-profile" id="profile">
          <h2 id="s-profile">Profile</h2>
          <div className="cs-field"><label htmlFor="s-email">Email</label><input id="s-email" value={me?.email || ""} readOnly /></div>
          <div className="cs-field"><label htmlFor="s-role">Role</label><input id="s-role" value={me?.role || ""} readOnly /></div>
          <div className="cs-field"><label htmlFor="s-name">Display name</label><input id="s-name" value={name} onChange={(e) => setName(e.target.value)} /></div>
          <div className="cs-row"><span /><button type="button" className="cs-btn cs-btn-primary" onClick={saveName} disabled={!me || name === (me?.name || "")}>Save</button></div>
          <div className="cs-field">
            <TimeZoneSelect id="s-tz" onSaved={(tz) => setMsg({ ok: true, text: `Times are now shown in ${tz}` })} />
            <span className="cs-sub">Every date and time in the console is shown in this zone, with the zone named.
              Saved to your account — it applies on any browser you sign in from.</span>
          </div>
        </section>

        <section className="cs-card" aria-labelledby="s-2fa">
          <h2 id="s-2fa">Two-step verification</h2>
          <p className="cs-sub">An authenticator code is required at every login once enabled.</p>
          <TwoFactorToggle />
        </section>

        <form className="cs-card" aria-labelledby="s-pw" onSubmit={changePw}>
          <h2 id="s-pw">Change password</h2>
          <div className="cs-field"><label htmlFor="pw-cur">Current password</label><input id="pw-cur" type="password" autoComplete="current-password" value={pw.current_password} onChange={(e) => setPw({ ...pw, current_password: e.target.value })} required /></div>
          <div className="cs-field"><label htmlFor="pw-new">New password</label><input id="pw-new" type="password" autoComplete="new-password" value={pw.new_password} onChange={(e) => setPw({ ...pw, new_password: e.target.value })} required minLength={10} /></div>
          <div className="cs-field"><label htmlFor="pw-conf">Confirm new password</label><input id="pw-conf" type="password" autoComplete="new-password" value={pw.confirm} onChange={(e) => setPw({ ...pw, confirm: e.target.value })} required /></div>
          <p className="cs-sub">At least 10 characters with a letter and a digit.</p>
          <div className="cs-row"><span /><button type="submit" className="cs-btn cs-btn-primary">Change password</button></div>
        </form>
        <SignInCaptcha />
        <SampleData />
      </div>}
    </div>
  );
}
