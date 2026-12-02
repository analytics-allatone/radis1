import React, { useCallback, useEffect, useState } from "react";
import { LuCopy, LuGlobe, LuPlay, LuShieldCheck, LuTrash2, LuX } from "react-icons/lu";

import api from "../api/api";
import useCopyFlash from "../hooks/useCopyFlash";
import { AUTH_LABEL, STATUS_LABEL, errText, sevTone, statusTone, validateWritten, when } from "./vapt";

const EMPTY_WRITTEN = { authoriser_name: "", reference: "", authorised_on: "", valid_until: "", scope_note: "" };

function CopyRow({ label, value, id, flash, copy }) {
  return (
    <div className="vapt-copyrow">
      <span className="cs-sub">{label}</span>
      <code className="vapt-mono">{value}</code>
      <button type="button" className="vapt-icon-btn" onClick={() => copy(id, value)} aria-label={`Copy ${label}`}>
        <LuCopy aria-hidden="true" />
      </button>
      {flash.id === id && <span className={flash.ok ? "vapt-ok" : "vapt-bad"}>{flash.ok ? "Copied" : "Select and copy"}</span>}
    </div>
  );
}

/** Side panel for one target: authorisation (verify / written), start scan, history, delete. */
export default function VaptTarget({ id, you, onClose, onChanged, onOpenScan }) {
  const [t, setT] = useState(null);
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState("");
  const [written, setWritten] = useState(null);       // form state when open
  const [scanOpts, setScanOpts] = useState({ port_scan: false, max_duration_s: "" });
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [flash, copy] = useCopyFlash();

  const load = useCallback(() => {
    api.get(`/vapt/targets/${id}`, { skipGlobalLoader: true })
      .then((r) => setT(r.data?.data)).catch((e) => setErr(errText(e)));
  }, [id]);
  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    const onKey = (e) => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const act = async (key, fn) => {
    setBusy(key); setErr(""); setMsg("");
    try { await fn(); } catch (e) { setErr(errText(e)); } finally { setBusy(""); }
  };

  const verify = (method) => act(method, async () => {
    const r = await api.post(`/vapt/targets/${id}/verify`, { method }, { skipGlobalLoader: true });
    const d = r.data?.data;
    if (d?.verified) setMsg(`Verified: ${d.detail}`); else setErr(`Not verified: ${d?.detail || "no proof found"}`);
    load(); onChanged();
  });

  const saveWritten = () => {
    const v = validateWritten(written);
    if (v) { setErr(v); return; }
    act("written", async () => {
      await api.post(`/vapt/targets/${id}/authorisation`, { ...written, valid_until: written.valid_until || null,
        scope_note: written.scope_note || null }, { skipGlobalLoader: true });
      setWritten(null); setMsg("Written authorisation recorded. It will be printed on the report.");
      load(); onChanged();
    });
  };

  const start = () => act("scan", async () => {
    const body = { target_id: id, port_scan: scanOpts.port_scan };
    if (scanOpts.max_duration_s) body.max_duration_s = Number(scanOpts.max_duration_s);
    const r = await api.post("/vapt/scans", body, { skipGlobalLoader: true });
    onChanged();
    onOpenScan(r.data?.data?.id);
  });

  const remove = () => act("delete", async () => {
    await api.delete(`/vapt/targets/${id}`, { skipGlobalLoader: true });
    onChanged(); onClose();
  });

  const running = t?.scans?.some((s) => s.status === "queued" || s.status === "running");

  return (
    <div className="wd-scrim" onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="wd-panel vapt-panel" role="dialog" aria-label={`Target ${t?.hostname || ""}`}>
        <div className="wd-head wd-head-panel">
          <div className="wd-id">
            <LuGlobe aria-hidden="true" />
            <div>
              <span className="wd-kicker">VAPT target</span>
              <strong>{t ? (t.label || t.hostname) : "Loading…"}</strong>
              {t && <span className="cs-sub vapt-mono">{t.base_url}</span>}
            </div>
          </div>
          <button type="button" className="wd-close" onClick={onClose} aria-label="Close"><LuX aria-hidden="true" /></button>
        </div>
        {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
        {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
        {t && (
          <>
            <section className="cs-card">
              <h2><LuShieldCheck aria-hidden="true" /> Authorisation</h2>
              <div className="cs-row">
                <span className={`cs-badge ${t.authorised ? "cs-badge-success" : "cs-badge-warning"}`}>
                  {t.authorised ? AUTH_LABEL[t.auth_method] : "Not authorised"}</span>
                {t.auth_expires_at && t.authorised && <span className="cs-sub">valid until {String(t.auth_expires_at).slice(0, 10)}</span>}
              </div>
              {!t.authorised && <p className="cs-sub">{t.auth_reason}</p>}

              {you.can_scan && (
                <details className="vapt-details" open={!t.authorised}>
                  <summary>{t.authorised ? "Other ways to authorise (token file, DNS, WAF)" : "Prove ownership"}</summary>
                  <h3 className="vapt-h3">Prove ownership — HTTP token file</h3>
                  <p className="cs-sub">Publish a plain-text file at this address whose only content is the token:</p>
                  <CopyRow label="URL" value={t.instructions.http.url} id="url" flash={flash} copy={copy} />
                  <CopyRow label="Content" value={t.instructions.http.content} id="tok" flash={flash} copy={copy} />
                  <button type="button" className="cs-btn" onClick={() => verify("http_token")} disabled={!!busy}>
                    {busy === "http_token" ? "Checking…" : "Check token file"}</button>

                  <h3 className="vapt-h3">…or a DNS TXT record</h3>
                  <CopyRow label="Name" value={t.instructions.dns.name} id="dnsn" flash={flash} copy={copy} />
                  <CopyRow label="Value" value={t.instructions.dns.value} id="dnsv" flash={flash} copy={copy} />
                  <p className="cs-sub">{t.instructions.dns.alternative}. Token and DNS proofs are re-checked after
                    the validity period; private (internal) addresses need WAF protection or a written authorisation.</p>
                  <div className="cs-row" style={{ justifyContent: "flex-start" }}>
                    <button type="button" className="cs-btn" onClick={() => verify("dns_txt")} disabled={!!busy}>
                      {busy === "dns_txt" ? "Checking…" : "Check DNS record"}</button>
                    <button type="button" className="cs-btn" onClick={() => verify("waf")} disabled={!!busy}>
                      {busy === "waf" ? "Checking…" : "Re-check WAF protection"}</button>
                  </div>
                </details>
              )}

              {you.is_admin && !written && (
                <button type="button" className="cs-btn" onClick={() => setWritten({ ...EMPTY_WRITTEN })}>
                  Record written authorisation…</button>
              )}
              {you.is_admin && written && (
                <div className="vapt-form" aria-label="Written authorisation">
                  <h3 className="vapt-h3">Written authorisation</h3>
                  <div className="vapt-grid2">
                    <div className="cs-field"><label htmlFor="w-name">Authorised by (name, role)</label>
                      <input id="w-name" value={written.authoriser_name} onChange={(e) => setWritten({ ...written, authoriser_name: e.target.value })} /></div>
                    <div className="cs-field"><label htmlFor="w-ref">Reference (letter / ticket no.)</label>
                      <input id="w-ref" value={written.reference} onChange={(e) => setWritten({ ...written, reference: e.target.value })} /></div>
                    <div className="cs-field"><label htmlFor="w-on">Date given</label>
                      <input id="w-on" type="date" value={written.authorised_on} onChange={(e) => setWritten({ ...written, authorised_on: e.target.value })} /></div>
                    <div className="cs-field"><label htmlFor="w-until">Valid until (optional)</label>
                      <input id="w-until" type="date" value={written.valid_until} onChange={(e) => setWritten({ ...written, valid_until: e.target.value })} /></div>
                  </div>
                  <div className="cs-field"><label htmlFor="w-scope">Scope note (optional)</label>
                    <textarea id="w-scope" rows={2} value={written.scope_note} onChange={(e) => setWritten({ ...written, scope_note: e.target.value })} /></div>
                  <div className="vapt-btnrow">
                    <button type="button" className="cs-btn cs-btn-primary" onClick={saveWritten} disabled={!!busy}>
                      {busy === "written" ? "Saving…" : "Save"}</button>
                    <button type="button" className="cs-btn" onClick={() => setWritten(null)}>Cancel</button>
                  </div>
                </div>
              )}
            </section>

            {you.can_scan && (
              <section className="cs-card" aria-label="Start a scan">
                <h2><LuPlay aria-hidden="true" /> Start a scan</h2>
                <label className="vapt-check">
                  <input type="checkbox" checked={scanOpts.port_scan}
                    onChange={(e) => setScanOpts({ ...scanOpts, port_scan: e.target.checked })} />
                  <span>Also check 20 common TCP ports on the host (connect only — FTP, SSH, RDP, databases, Redis…)</span>
                </label>
                <div className="cs-field vapt-narrow">
                  <label htmlFor="vapt-dur">Time limit</label>
                  <select id="vapt-dur" value={scanOpts.max_duration_s}
                    onChange={(e) => setScanOpts({ ...scanOpts, max_duration_s: e.target.value })}>
                    <option value="">Server maximum</option>
                    <option value="120">2 minutes</option>
                    <option value="300">5 minutes</option>
                  </select>
                </div>
                <div className="vapt-btnrow">
                  <button type="button" className="cs-btn cs-btn-primary" onClick={start}
                    disabled={!t.authorised || running || !!busy}>
                    <LuPlay aria-hidden="true" /> {busy === "scan" ? "Starting…" : "Start scan"}</button>
                  {!t.authorised && <span className="cs-sub">Authorise the target first.</span>}
                  {running && <span className="cs-sub">A scan of this target is running.</span>}
                </div>
              </section>
            )}

            <section className="cs-card" aria-label="Scan history">
              <h2>Scan history</h2>
              {t.scans.length === 0 ? <div className="cs-empty">No scans yet.</div> : (
                <ul className="vapt-history">
                  {t.scans.map((s) => (
                    <li key={s.id}>
                      <button type="button" className="vapt-link" onClick={() => onOpenScan(s.id)}>Scan #{s.id}</button>
                      <span className={`cs-badge ${statusTone(s.status)}`}>{STATUS_LABEL[s.status] || s.status}</span>
                      {s.risk_rating && <span className={`cs-badge ${sevTone(s.risk_rating)}`}>{s.risk_rating} {s.risk_score}</span>}
                      <span className="cs-sub">{when(s.finished_at || s.created_at)} · {s.requested_by}</span>
                    </li>
                  ))}
                </ul>
              )}
            </section>

            <section className="cs-card" aria-label="Verification log">
              <h2>Authorisation log</h2>
              {t.verifications.length === 0 ? <div className="cs-empty">No verification attempts yet.</div> : (
                <ul className="vapt-history">
                  {t.verifications.map((v) => (
                    <li key={v.id}>
                      <span className={`cs-badge ${v.status === "verified" ? "cs-badge-success" : "cs-badge-danger"}`}>{v.status}</span>
                      <span>{AUTH_LABEL[v.method] || v.method}</span>
                      <span className="cs-sub vapt-wrap">{v.detail}{v.valid_until ? ` · valid until ${v.valid_until}` : ""}</span>
                      <span className="cs-sub">{when(v.created_at)} · {v.recorded_by}</span>
                    </li>
                  ))}
                </ul>
              )}
            </section>

            {you.is_admin && (
              <section className="cs-card vapt-danger" aria-label="Delete target">
                {!confirmDelete ? (
                  <button type="button" className="cs-btn cs-btn-danger" onClick={() => setConfirmDelete(true)} disabled={running}>
                    <LuTrash2 aria-hidden="true" /> Delete target…</button>
                ) : (
                  <div role="alertdialog" aria-label="Confirm delete">
                    <p>Delete <b>{t.hostname}</b> with its {t.scans.length} scan(s), findings and authorisation log? This cannot be undone.</p>
                    <div className="vapt-btnrow">
                      <button type="button" className="cs-btn cs-btn-danger" onClick={remove} disabled={!!busy}>
                        {busy === "delete" ? "Deleting…" : "Delete"}</button>
                      <button type="button" className="cs-btn" onClick={() => setConfirmDelete(false)}>Cancel</button>
                    </div>
                  </div>
                )}
              </section>
            )}
          </>
        )}
      </div>
    </div>
  );
}
