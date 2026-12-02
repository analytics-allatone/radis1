import React, { useEffect, useRef, useState } from "react";
import { LuImage, LuTrash2 } from "react-icons/lu";

import api from "../api/api";
import { Wordmark, useLogoUrl } from "./VaptReport";
import { errText, fileToPngDataUrl, when } from "./vapt";

/** Company name + logo printed on VAPT reports. Admins edit with explicit Save / Cancel. */
export default function VaptBranding({ branding, isAdmin, onSaved }) {
  const [name, setName] = useState(branding?.company_name || "allatone");
  const [logo, setLogo] = useState(null);           // null = unchanged, "" = remove, data URL = replace
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState(false);
  const [confirmRemove, setConfirmRemove] = useState(false);
  const [ver, setVer] = useState(0);
  const file = useRef(null);
  const current = useLogoUrl(Boolean(branding?.has_logo), `${branding?.updated_at}-${ver}`);

  useEffect(() => { setName(branding?.company_name || "allatone"); }, [branding?.company_name]);

  const dirty = name.trim() !== (branding?.company_name || "allatone") || logo !== null;
  const preview = logo === "" ? null : (logo || current);

  const pick = async (e) => {
    const f = e.target.files?.[0];
    e.target.value = "";
    if (!f) return;
    setErr(""); setMsg("");
    try { setLogo(await fileToPngDataUrl(f)); } catch (ex) { setErr(ex.message); }
  };

  const save = async () => {
    if (!name.trim()) { setErr("Enter the company name."); return; }
    setBusy(true); setErr(""); setMsg("");
    try {
      await api.put("/vapt/branding", { company_name: name.trim(), logo }, { skipGlobalLoader: true });
      setLogo(null); setConfirmRemove(false); setVer((v) => v + 1);
      setMsg("Branding saved. New reports use it.");
      onSaved();
    } catch (ex) { setErr(errText(ex)); } finally { setBusy(false); }
  };

  const cancel = () => { setName(branding?.company_name || "allatone"); setLogo(null); setErr(""); setConfirmRemove(false); };

  return (
    <section className="cs-card vapt-branding" aria-label="Report branding">
      <h2><LuImage aria-hidden="true" /> Report branding</h2>
      <p className="cs-sub">The company name and logo on the cover and every page of VAPT reports (PDF and the HTML view).
        Until a logo is uploaded the name is printed as a wordmark.</p>
      <div className="vapt-brand-preview" aria-label="Cover preview">
        {preview ? <img src={preview} alt={`${name} logo`} /> : <Wordmark name={name} />}
        <span className="cs-sub">Web Application Vulnerability Assessment</span>
      </div>
      {isAdmin ? (
        <>
          <div className="vapt-grid2">
            <div className="cs-field">
              <label htmlFor="vapt-company">Company name</label>
              <input id="vapt-company" value={name} maxLength={160} onChange={(e) => setName(e.target.value)} />
            </div>
            <div className="cs-field">
              <label htmlFor="vapt-logo">Logo (PNG or SVG, up to 1 MB)</label>
              <input id="vapt-logo" ref={file} type="file" accept="image/png,image/svg+xml,.png,.svg" onChange={pick} />
            </div>
          </div>
          <p className="cs-sub">SVG logos are converted to PNG in your browser before upload. A wide logo on a transparent
            background prints best.</p>
          {(branding?.has_logo || logo) && logo !== "" && !confirmRemove && (
            <button type="button" className="cs-btn cs-btn-danger" onClick={() => setConfirmRemove(true)}><LuTrash2 aria-hidden="true" /> Remove logo…</button>
          )}
          {confirmRemove && (
            <div role="alertdialog" aria-label="Confirm remove logo" className="vapt-inline-confirm">
              Remove the logo? Reports will show the company name as a wordmark after you save.
              <button type="button" className="cs-btn cs-btn-danger" onClick={() => { setLogo(""); setConfirmRemove(false); }}>Remove</button>
              <button type="button" className="cs-btn" onClick={() => setConfirmRemove(false)}>Keep</button>
            </div>
          )}
          {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
          {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
          <div className="vapt-btnrow">
            <button type="button" className="cs-btn cs-btn-primary" onClick={save} disabled={!dirty || busy}>{busy ? "Saving…" : "Save"}</button>
            <button type="button" className="cs-btn" onClick={cancel} disabled={!dirty || busy}>Cancel</button>
            {dirty && <span className="cs-sub">Unsaved changes</span>}
          </div>
        </>
      ) : (
        <p className="cs-sub">Only an admin can change the branding.</p>
      )}
      {branding?.updated_by && <p className="cs-sub">Last changed {when(branding.updated_at)} by {branding.updated_by}.</p>}
    </section>
  );
}
