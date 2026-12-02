import React, { useCallback, useEffect, useMemo, useState } from "react";
import { LuPlus, LuRefreshCw, LuX, LuShieldCheck, LuDownload, LuLock, LuUpload } from "react-icons/lu";

import api from "../api/api";
import { copyText } from "../utils/clipboard";
import "./WafOps.css";
import Drawer from "../components/Drawer/Drawer";
import { formatDateTime } from "../utils/timezone";

const when = (iso) => formatDateTime(iso, { seconds: false });
const err = (e) => e?.response?.data?.detail || e?.message || String(e);

export const STATUS = {
  active: ["wo-ok", "active"], pending: ["wo-info wo-spin", "issuing…"], awaiting_dns: ["wo-warn", "awaiting DNS"],
  failed: ["wo-bad", "failed"], expired: ["wo-bad", "expired"], replaced: ["", "replaced"], inactive: ["", "inactive"],
};
export function daysTone(d) {
  if (d == null) return "";
  if (d < 7) return "wo-bad";
  if (d < 30) return "wo-warn";
  return "wo-ok";
}
const SOURCE = { letsencrypt: "ACME / Let's Encrypt", upload: "Uploaded", "self-signed": "Self-signed" };

/* RFC 6125: exact name, or one wildcard label (*.example.com covers a.example.com, not example.com) */
export function certCovers(domains, host) {
  const h = String(host || "").toLowerCase();
  return (domains || []).some((d) => {
    const n = String(d).toLowerCase();
    return n === h || (n.startsWith("*.") && h.includes(".") && h.slice(h.indexOf(".") + 1) === n.slice(2));
  });
}

/** An unbound library certificate that could serve a site (v9.0 "Attach to site"). */
export function attachable(c) {
  return c.site_id == null && c.has_key && ["active", "inactive", "replaced"].includes(c.status) && (c.days_left ?? 0) >= 0;
}
const CA_LABEL = { letsencrypt: "Let's Encrypt", "letsencrypt-staging": "Let's Encrypt (staging)" };

function Pill({ status }) {
  const [cls, label] = STATUS[status] || ["", status];
  return <span className={`wo-pill ${cls}`}>{label}</span>;
}

export function splitDomains(text) {
  return String(text || "").split(/[\s,;]+/).map((d) => d.trim().toLowerCase()).filter(Boolean);
}

function CopyBtn({ text }) {
  const [ok, setOk] = useState(false);
  return (
    <button type="button" className="wo-copy" onClick={async () => { if (await copyText(text)) { setOk(true); setTimeout(() => setOk(false), 1200); } }}>
      {ok ? "copied" : "copy"}
    </button>
  );
}

/** TXT records to publish for a DNS-01 order (two values under one name is normal for a wildcard). */
export function DnsRecords({ cert, onVerify, busy }) {
  return (
    <div className="wo-dns">
      <b>Publish these DNS records, then press Verify</b>
      <table>
        <thead><tr><th>Name</th><th>Type</th><th>Value</th><th aria-label="copy" /></tr></thead>
        <tbody>
          {cert.dns_records.map((r, i) => (
            <tr key={`${r.name}-${i}`}>
              <td className="wo-mono wo-wrap">{r.name}</td><td>TXT</td>
              <td className="wo-mono wo-wrap">{r.value}</td><td><CopyBtn text={r.value} /></td>
            </tr>
          ))}
        </tbody>
      </table>
      {cert.dns_records.length > 1 && new Set(cert.dns_records.map((r) => r.name)).size < cert.dns_records.length && (
        <p className="wo-hint">Two values under the same name is expected (base domain + wildcard) — publish both TXT values.</p>
      )}
      <p className="wo-hint">DNS changes can take a few minutes to be visible. Check with <code>nslookup -type=TXT {cert.dns_records[0]?.name}</code> before verifying.</p>
      <button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={onVerify}>I've added them — Verify</button>
    </div>
  );
}

const EMPTY_PART = { name: "", b64: "", text: "", paste: false };

export function toBase64(buf) {
  const bytes = new Uint8Array(buf);
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(bin);
}

/** One input of the upload form: choose a file (any format) or paste PEM text. */
function FileSlot({ id, label, hint, accept, value, onChange, required, pasteable = true }) {
  const pick = (ev) => {
    const f = ev.target.files?.[0];
    ev.target.value = "";
    if (!f) return;
    const rd = new FileReader();
    rd.onload = () => onChange({ ...EMPTY_PART, name: f.name, b64: toBase64(rd.result) });
    rd.readAsArrayBuffer(f);
  };
  const has = value.name || value.text.trim();
  return (
    <div className={`wo-slot ${has ? "filled" : ""}`} role="group" aria-labelledby={`${id}-label`}>
      <div className="wo-slot-head">
        <span className="wo-slot-label" id={`${id}-label`}>{label}{required ? "" : <span className="cs-sub"> (optional)</span>}</span>
        {has && <span className="wo-pill wo-ok">{value.name ? "file chosen" : "pasted"}</span>}
      </div>
      {hint && <span className="wo-hint">{hint}</span>}
      <div className="wo-slot-row">
        <label className="cs-btn wo-file-btn" htmlFor={`${id}-file`}>Choose file</label>
        <input id={`${id}-file`} className="wo-file-input" type="file" accept={accept} aria-label={`Choose ${label.replace(/ file$/, "")} file`} onChange={pick} />
        {value.name ? <span className="wo-mono wo-wrap">{value.name}</span> : <span className="cs-sub">no file</span>}
        {has && <button type="button" className="wo-copy" onClick={() => onChange(EMPTY_PART)}>clear</button>}
        {pasteable && !value.name && (
          <button type="button" className="wo-copy" aria-expanded={value.paste}
            onClick={() => onChange({ ...value, paste: !value.paste })}>{value.paste ? "hide text box" : "or paste text"}</button>
        )}
      </div>
      {pasteable && value.paste && !value.name && (
        <textarea aria-label={`${label} text`} value={value.text} placeholder="-----BEGIN …-----"
          onChange={(e) => onChange({ ...value, text: e.target.value })} />
      )}
    </div>
  );
}

function CheckCard({ check }) {
  return (
    <div className="wo-check-card" aria-live="polite">
      <b>✓ Certificate and private key match{check.covers_site ? ` · ✓ covers ${check.covers_site}` : ""}</b>
      <dl className="wo-kv">
        <dt>Issued to</dt><dd>{check.subject}</dd>
        <dt>Names</dt><dd className="wo-mono">{check.domains.join(", ")}</dd>
        <dt>Issued by</dt><dd>{check.issuer}</dd>
        <dt>Valid</dt><dd>{when(check.not_before)} → {when(check.not_after)} <span className={`wo-pill ${daysTone(check.days_left)}`}>{check.days_left} days left</span></dd>
        <dt>Key</dt><dd>{check.key_type}</dd>
        <dt>Chain served</dt><dd>{check.chain.filter((c) => c.role !== "root").map((c) => `${c.role}: ${c.subject}`).join(" → ")}</dd>
        <dt>SHA-256</dt><dd className="wo-mono wo-wrap">{check.fingerprint_sha256}</dd>
      </dl>
      {check.warnings.map((w) => <div key={w} className="wo-note">{w}</div>)}
    </div>
  );
}

export function AddCertDrawer({ sites, initialSite, initialMode = "acme", initialDomains, onClose, onDone }) {
  const [mode, setMode] = useState(initialMode);
  const [siteId, setSiteId] = useState(initialSite ?? (sites[0]?.id ?? ""));
  const site = sites.find((s) => String(s.id) === String(siteId));
  const [domains, setDomains] = useState(site?.hostname || initialDomains || "");
  const [email, setEmail] = useState("");
  const [ca, setCa] = useState("letsencrypt");
  const [customCa, setCustomCa] = useState("");
  const [challenge, setChallenge] = useState("http-01");
  const [autoRenew, setAutoRenew] = useState(true);
  const [up, setUp] = useState({ kind: "parts", cert: EMPTY_PART, key: EMPTY_PART, chain: EMPTY_PART, pfx: EMPTY_PART, pass: "" });
  const [check, setCheck] = useState(null);
  const setPart = (k) => (v) => { setUp((u) => ({ ...u, [k]: v })); setCheck(null); };
  const [days, setDays] = useState(365);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState(null);
  const [error, setError] = useState(null);
  const [pre, setPre] = useState({});
  const [created, setCreated] = useState(null);

  useEffect(() => { setDomains(site?.hostname || initialDomains || ""); setPre({}); }, [site?.hostname]); // eslint-disable-line react-hooks/exhaustive-deps
  const wildcard = splitDomains(domains).some((d) => d.startsWith("*."));
  useEffect(() => { if (wildcard) setChallenge("dns-01"); }, [wildcard]);

  // follow an ACME order until it is issued, fails, or needs DNS
  useEffect(() => {
    if (!created || !["pending"].includes(created.status)) return undefined;
    const t = setInterval(async () => {
      try {
        const r = await api.get(`/waf/certificates/${created.id}`, { skipGlobalLoader: true });
        setCreated(r.data?.data);
      } catch { /* keep polling */ }
    }, 2000);
    return () => clearInterval(t);
  }, [created]);

  const preflight = async () => {
    const out = {};
    for (const d of splitDomains(domains)) {
      try {
        const r = await api.get("/waf/acme/preflight", { params: { domain: d }, skipGlobalLoader: true });
        out[d] = r.data?.data;
      } catch (e) { out[d] = { http_reachable: false, detail: err(e) }; }
    }
    setPre(out);
  };

  const submit = async (ev) => {
    ev.preventDefault();
    setBusy(true); setError(null); setMsg(null);
    try {
      const sid = siteId === "" ? null : Number(siteId);
      if (mode === "acme") {
        const r = await api.post("/waf/certificates/acme", {
          site_id: sid, domains: splitDomains(domains), email: email.trim(),
          directory: ca === "custom" ? customCa.trim() : ca, challenge, auto_renew: autoRenew,
        }, { skipGlobalLoader: true });
        setCreated(r.data?.data); setMsg(r.data?.message);
      } else if (mode === "upload") {
        await runUpload(false, sid);
      } else {
        await api.post("/waf/certificates/self-signed", { site_id: sid, domains: splitDomains(domains), days: Number(days) },
          { skipGlobalLoader: true });
        setMsg("Self-signed certificate created and active"); onDone();
      }
    } catch (e) { setError(err(e)); }
    finally { setBusy(false); }
  };

  const verify = async () => {
    setBusy(true); setError(null);
    try {
      const r = await api.post(`/waf/certificates/${created.id}/verify-dns`, null, { skipGlobalLoader: true });
      setCreated(r.data?.data);
    } catch (e) { setError(err(e)); }
    finally { setBusy(false); }
  };

  const part = (v, name) => (v.name ? { [`${name}_b64`]: v.b64 } : v.text.trim() ? { [`${name}_pem`]: v.text } : {});
  const uploadBody = () => (up.kind === "pfx"
    ? { pfx_b64: up.pfx.b64, passphrase: up.pass || null, ...part(up.chain, "chain") }
    : { ...part(up.cert, "cert"), ...part(up.key, "key"), ...part(up.chain, "chain"), passphrase: up.pass || null });
  const uploadReady = up.kind === "pfx" ? !!up.pfx.name : !!(up.cert.name || up.cert.text.trim());
  const runUpload = async (dry, sid = siteId === "" ? null : Number(siteId)) => {
    const r = await api.post("/waf/certificates/upload", { site_id: sid, ...uploadBody(), dry_run: dry }, { skipGlobalLoader: true });
    setCheck(r.data?.data?.check || null);
    if (dry) setMsg("Everything checks out — review the details, then Save & activate.");
    else { setMsg("Certificate saved and active — gateways pick it up on their next sync."); onDone(); }
  };
  const checkOnly = async () => {
    setBusy(true); setError(null); setMsg(null); setCheck(null);
    try { await runUpload(true); } catch (e) { setError(err(e)); } finally { setBusy(false); }
  };

  useEffect(() => { if (created && ["active", "failed"].includes(created.status)) onDone(); }, [created?.status]); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <Drawer className="wo-drawer" label="Add certificate" onClose={onClose} closeOnScrim={false}>
        <div className="cs-row"><h2><LuLock aria-hidden="true" /> Add TLS certificate</h2>
          <button type="button" className="wo-close" aria-label="Close" onClick={onClose}><LuX aria-hidden="true" /></button></div>
        <div className="wo-seg" role="tablist" aria-label="Certificate source">
          {[["upload", "Upload certificate"], ["acme", "Let's Encrypt / ACME"], ["self", "Self-signed"]].map(([k, l]) => (
            <button key={k} type="button" role="tab" aria-selected={mode === k} className={mode === k ? "on" : ""}
              onClick={() => { setMode(k); setCreated(null); setMsg(null); setError(null); }}>{l}</button>
          ))}
        </div>
        {error && <div className="cs-msg cs-msg-err">{error}</div>}
        {msg && <div className="cs-msg cs-msg-ok">{msg}</div>}

        {created ? (
          <div className="wo-form">
            <div className="cs-row"><b>{created.domains.join(", ")}</b><Pill status={created.status} /></div>
            {created.status === "pending" && <p className="wo-hint">Talking to the CA — validating and issuing. This usually takes 5–30 seconds.</p>}
            {created.status === "awaiting_dns" && <DnsRecords cert={created} onVerify={verify} busy={busy} />}
            {created.status === "active" && <div className="cs-msg cs-msg-ok">Issued by {created.issuer}, valid until {when(created.not_after)}. {created.auto_renew ? "It renews automatically 30 days before expiry." : ""}</div>}
            {created.status === "failed" && <div className="cs-msg cs-msg-err wo-wrap">{created.last_error}</div>}
            <button type="button" className="cs-btn" onClick={onClose}>Close</button>
          </div>
        ) : (
          <form className="wo-form" onSubmit={submit}>
            <div className="cs-field"><label htmlFor="wc-site">Protected site</label>
              <select id="wc-site" value={siteId} onChange={(e) => setSiteId(e.target.value)}>
                {sites.map((s) => <option key={s.id} value={s.id}>{s.name} — {s.hostname}</option>)}
                <option value="">No site (certificate library)</option>
              </select></div>

            {mode !== "upload" && (
              <div className="cs-field"><label htmlFor="wc-domains">Domain names (comma or one per line; *.example.in for a wildcard)</label>
                <input id="wc-domains" value={domains} onChange={(e) => setDomains(e.target.value)} placeholder="netbanking.bank.in, www.netbanking.bank.in" /></div>
            )}

            {mode === "acme" && (
              <>
                <div className="wo-grid2">
                  <div className="cs-field"><label htmlFor="wc-email">Contact e-mail (expiry notices from the CA)</label>
                    <input id="wc-email" type="email" required value={email} onChange={(e) => setEmail(e.target.value)} placeholder="soc@bank.in" /></div>
                  <div className="cs-field"><label htmlFor="wc-ca">Certificate authority</label>
                    <select id="wc-ca" value={ca} onChange={(e) => setCa(e.target.value)}>
                      <option value="letsencrypt">Let's Encrypt</option>
                      <option value="letsencrypt-staging">Let's Encrypt — staging (testing, untrusted)</option>
                      <option value="custom">Other ACME CA (internal PKI, step-ca…)</option>
                    </select></div>
                </div>
                {ca === "custom" && (
                  <div className="cs-field"><label htmlFor="wc-dir">ACME directory URL</label>
                    <input id="wc-dir" required value={customCa} onChange={(e) => setCustomCa(e.target.value)} placeholder="https://ca.bank.local/acme/acme/directory" /></div>
                )}
                <div className="cs-field"><span className="wo-hint">How should the CA verify you control the domain?</span>
                  <div className="wo-seg">
                    <button type="button" className={challenge === "http-01" ? "on" : ""} disabled={wildcard} onClick={() => setChallenge("http-01")}>HTTP-01 (automatic)</button>
                    <button type="button" className={challenge === "dns-01" ? "on" : ""} onClick={() => setChallenge("dns-01")}>DNS-01 (TXT record)</button>
                  </div>
                </div>
                {challenge === "http-01" ? (
                  <>
                    <p className="wo-hint">The domain must already point at the WAF gateway and port 80 must be open from the internet — the gateway
                      forwards <code>/.well-known/acme-challenge/</code> to RADIS. Run the check first: failed attempts count towards Let's Encrypt rate limits.</p>
                    <button type="button" className="cs-btn" onClick={preflight}>Check reachability</button>
                    {Object.entries(pre).map(([d, r]) => (
                      <div key={d} className={`cs-msg ${r.http_reachable ? "cs-msg-ok" : "cs-msg-err"}`}>
                        <b>{d}</b>{r.resolves_to?.length ? ` → ${r.resolves_to.join(", ")}` : ""}: {r.detail}
                      </div>
                    ))}
                  </>
                ) : (
                  <p className="wo-hint">You'll get TXT records to add at your DNS provider. Works for wildcards and for sites not yet reachable from the internet.</p>
                )}
                <label className="wo-check"><input type="checkbox" checked={autoRenew} onChange={(e) => setAutoRenew(e.target.checked)} />
                  Renew automatically 30 days before expiry{challenge === "dns-01" ? " (DNS-01 renewals need the new TXT values each time)" : ""}</label>
              </>
            )}

            {mode === "upload" && (
              <>
                <div className="wo-seg" role="radiogroup" aria-label="What did your CA give you?">
                  <button type="button" role="radio" aria-checked={up.kind === "parts"} className={up.kind === "parts" ? "on" : ""}
                    onClick={() => { setUp({ ...up, kind: "parts", chain: EMPTY_PART, pass: "" }); setCheck(null); }}>Certificate + Private key + CA bundle</button>
                  <button type="button" role="radio" aria-checked={up.kind === "pfx"} className={up.kind === "pfx" ? "on" : ""}
                    onClick={() => { setUp({ ...up, kind: "pfx", chain: EMPTY_PART, pass: "" }); setCheck(null); }}>PFX / P12 file</button>
                </div>
                {up.kind === "parts" ? (
                  <>
                    <FileSlot id="wc-cert" label="Certificate" required value={up.cert} onChange={setPart("cert")}
                      accept=".crt,.cer,.pem,.der,.txt" hint="Your site's certificate — .crt / .cer / .pem / .der. A full-chain file is fine too." />
                    <FileSlot id="wc-key" label="Private key" required value={up.key} onChange={setPart("key")}
                      accept=".key,.pem,.der,.txt" hint="The .key generated with your CSR. Leave empty if the certificate file already contains the key." />
                    <FileSlot id="wc-chain" label="CA bundle (intermediate certificates)" value={up.chain} onChange={setPart("chain")}
                      accept=".ca-bundle,.crt,.cer,.pem,.p7b,.p7c,.txt" hint="Sent by your CA as ca-bundle / intermediate / chain — .crt, .pem or .p7b. Any order." />
                    <div className="cs-field"><label htmlFor="wc-pass">Private key passphrase (only if the key is encrypted)</label>
                      <input id="wc-pass" type="password" value={up.pass} autoComplete="off"
                        onChange={(e) => { setUp({ ...up, pass: e.target.value }); setCheck(null); }} /></div>
                  </>
                ) : (
                  <>
                    <FileSlot id="wc-pfx" label="PFX / P12 file" required pasteable={false} value={up.pfx} onChange={setPart("pfx")}
                      accept=".pfx,.p12" hint="Exported from Windows/IIS or your CA, containing the certificate, its private key and usually the CA chain." />
                    <div className="cs-field"><label htmlFor="wc-pfxpass">PFX password</label>
                      <input id="wc-pfxpass" type="password" value={up.pass} autoComplete="off"
                        onChange={(e) => { setUp({ ...up, pass: e.target.value }); setCheck(null); }} /></div>
                    <FileSlot id="wc-chain2" label="Extra CA bundle" value={up.chain} onChange={setPart("chain")}
                      accept=".ca-bundle,.crt,.cer,.pem,.p7b,.txt" hint="Only if the PFX was exported without the intermediate certificates." />
                  </>
                )}
                <p className="wo-hint">RADIS checks that the key matches, the certificate covers the site and has not expired, and
                  orders the chain. The private key is encrypted at rest and can never be downloaded.</p>
                {check && <CheckCard check={check} />}
              </>
            )}

            {mode === "self" && (
              <>
                <p className="wo-hint">For internal or test sites only — browsers will warn, because no public CA vouches for it.</p>
                <div className="cs-field"><label htmlFor="wc-days">Valid for (days)</label>
                  <input id="wc-days" type="number" min="1" max="3650" value={days} onChange={(e) => setDays(e.target.value)} /></div>
              </>
            )}

            {mode === "upload" ? (
              <div className="wo-actions">
                <button type="button" className="cs-btn" disabled={busy || !uploadReady} onClick={checkOnly}>{busy ? "Checking…" : "Check"}</button>
                <button type="submit" className="cs-btn cs-btn-primary" disabled={busy || !uploadReady}>Save &amp; activate</button>
              </div>
            ) : (
              <button type="submit" className="cs-btn cs-btn-primary" disabled={busy}>
                {busy ? "Working…" : mode === "acme" ? (challenge === "dns-01" ? "Create order" : "Issue certificate") : "Create certificate"}
              </button>
            )}
          </form>
        )}
      </Drawer>
  );
}

/** v9.0: bind an unbound library certificate to a protected site it covers (Save / Cancel). */
export function AttachCertDrawer({ cert, sites, onClose, onDone }) {
  const fits = sites.filter((s) => certCovers(cert.domains, s.hostname));
  const [siteId, setSiteId] = useState(fits[0] ? String(fits[0].id) : "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const save = async () => {
    setBusy(true); setError(null);
    try {
      const r = await api.patch(`/waf/sites/${siteId}`, { certificate_id: cert.id }, { skipGlobalLoader: true });
      onDone(r.data?.message || "Certificate attached");
    } catch (e) { setError(err(e)); setBusy(false); }
  };
  return (
    <Drawer className="wo-drawer" label="Attach certificate to a site" onClose={onClose} closeOnScrim={false}>
      <div className="cs-row"><h2><LuLock aria-hidden="true" /> Attach to a site</h2>
        <button type="button" className="wo-close" aria-label="Close" onClick={onClose}><LuX aria-hidden="true" /></button></div>
      <p className="wo-hint">'{cert.name}' covers <span className="wo-mono">{cert.domains.join(", ")}</span>
        {cert.not_after ? `, valid until ${when(cert.not_after)}` : ""}. Attaching makes it the site's active certificate;
        the gateways serve it on their next sync (~10 s).</p>
      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      {fits.length === 0 ? (
        <div className="cs-empty">No protected site has a name this certificate covers. Add the site (WAF → Protection
          overview → Protect a site) — a matching library certificate is attached automatically.</div>
      ) : (
        <div className="cs-field"><label htmlFor="wc-attach-site">Protected site</label>
          <select id="wc-attach-site" value={siteId} onChange={(e) => setSiteId(e.target.value)}>
            {fits.map((s) => <option key={s.id} value={s.id}>{s.name} — {s.hostname}{s.tls ? "" : " (TLS off)"}</option>)}
          </select></div>
      )}
      <div className="wo-actions">
        <button type="button" className="cs-btn" onClick={onClose} disabled={busy}>Cancel</button>
        <button type="button" className="cs-btn cs-btn-primary" onClick={save} disabled={busy || !siteId}>
          {busy ? "Attaching…" : "Save"}</button>
      </div>
    </Drawer>
  );
}

export default function WafCertsTab({ sites, focusSite }) {
  const [rows, setRows] = useState([]);
  const [error, setError] = useState(null);
  const [msg, setMsg] = useState(null);
  const [adding, setAdding] = useState(focusSite != null ? { site: focusSite } : null);
  const [dnsFor, setDnsFor] = useState(null);
  const [busy, setBusy] = useState(false);
  const [showOld, setShowOld] = useState(false);
  const [attachFor, setAttachFor] = useState(null);
  const [confirmDel, setConfirmDel] = useState(null);

  const load = useCallback(async () => {
    try {
      const r = await api.get("/waf/certificates", { skipGlobalLoader: true });
      setRows(r.data?.data || []); setError(null);
    } catch (e) { setError(err(e)); }
  }, []);
  useEffect(() => { load(); }, [load]);
  const pending = rows.some((r) => r.status === "pending" || r.in_flight);
  useEffect(() => {
    if (!pending) return undefined;
    const t = setInterval(load, 2500);
    return () => clearInterval(t);
  }, [pending, load]);

  const act = async (fn, ok) => {
    setBusy(true); setError(null);
    try { const r = await fn(); setMsg(ok || r?.data?.message); setTimeout(() => setMsg(null), 3500); await load(); }
    catch (e) { setError(err(e)); }
    finally { setBusy(false); }
  };

  const shown = useMemo(() => rows.filter((r) => showOld || !["replaced"].includes(r.status)), [rows, showOld]);
  const soon = rows.filter((r) => r.status === "active" && r.days_left != null && r.days_left < 30).length;
  const tlsSites = sites.filter((s) => s.tls);
  // the same choice the gateway makes: the site's own active certificate, else a usable library one covering the name
  const uncovered = tlsSites.filter((s) => !rows.some((r) => (r.site_id === s.id && r.status === "active")
    || (["active", "inactive"].includes(r.status) && r.has_key && (r.days_left ?? 0) >= 0 && certCovers(r.domains, s.hostname))));

  const download = async (c, part) => {
    const r = await api.get(`/waf/certificates/${c.id}/download`, { params: { part }, responseType: "text", skipGlobalLoader: true });
    const blob = new Blob([r.data], { type: "application/x-pem-file" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `${(c.domains[0] || "certificate").replace("*", "wildcard")}-${part}.pem`;
    a.click(); URL.revokeObjectURL(a.href);
  };

  return (
    <>
      {error && <div className="cs-msg cs-msg-err">{error}</div>}
      {msg && <div className="cs-msg cs-msg-ok">{msg}</div>}
      {uncovered.length > 0 && (
        <div className="cs-msg cs-msg-err">TLS is on but no active certificate for: {uncovered.map((s) => s.hostname).join(", ")} —
          the gateway serves these over HTTP only until one is added.</div>
      )}
      <div className="cs-card">
        <div className="cs-row">
          <div><h2>TLS certificates</h2>
            <span className="cs-sub">{rows.filter((r) => r.status === "active").length} active · {soon} expiring within 30 days · keys encrypted at rest</span></div>
          <div className="wo-actions">
            <label className="wo-check"><input type="checkbox" checked={showOld} onChange={(e) => setShowOld(e.target.checked)} /> show replaced</label>
            <button type="button" className="cs-btn" disabled={busy}
              onClick={() => act(() => api.post("/waf/certificates/sweep", null, { skipGlobalLoader: true }), "Renewal check done")}>
              <LuRefreshCw aria-hidden="true" /> Check renewals now</button>
            <button type="button" className="cs-btn cs-btn-primary" onClick={() => setAdding({ mode: "upload" })}><LuUpload aria-hidden="true" /> Upload certificate</button>
            <button type="button" className="cs-btn cs-btn-primary" onClick={() => setAdding({ mode: "acme" })}><LuPlus aria-hidden="true" /> Let's Encrypt</button>
          </div>
        </div>
        <div className="cs-table-wrap">
          <table className="cs-table">
            <thead><tr><th>Domains</th><th>Site</th><th>Source</th><th>Status</th><th>Issuer</th><th>Expires</th><th>Auto-renew</th><th aria-label="actions" /></tr></thead>
            <tbody>
              {shown.map((c) => (
                <tr key={c.id} className={c.status === "replaced" ? "wo-row-dim" : ""}>
                  <td className="wo-mono wo-wrap">{c.domains.join(", ")}</td>
                  <td>{c.site || <span className="cs-sub">library</span>}</td>
                  <td className="cs-sub">{SOURCE[c.source] || c.source}{c.source === "letsencrypt" && c.acme_challenge ? ` · ${c.acme_challenge}` : ""}
                    {c.acme_directory && c.source === "letsencrypt" ? <div className="cs-sub">{CA_LABEL[c.acme_directory] || "custom CA"}</div> : null}</td>
                  <td><Pill status={c.status} />{c.last_error && c.status === "failed" && <div className="cs-sub wo-wrap" title={c.last_error}>{c.last_error.slice(0, 120)}</div>}</td>
                  <td className="cs-sub wo-wrap">{c.issuer || "—"}</td>
                  <td>{c.not_after ? <><span className={`wo-pill ${daysTone(c.days_left)}`}><span className="wo-days">{c.days_left}</span>&nbsp;days</span>
                    <div className="cs-sub">{when(c.not_after)}</div></> : "—"}</td>
                  <td>{c.source === "letsencrypt"
                    ? <input type="checkbox" aria-label={`Auto-renew ${c.domains[0]}`} checked={c.auto_renew}
                        onChange={(e) => act(() => api.patch(`/waf/certificates/${c.id}`, { auto_renew: e.target.checked }, { skipGlobalLoader: true }))} />
                    : <span className="cs-sub">manual</span>}</td>
                  <td>
                    <div className="wo-actions">
                      {c.status === "awaiting_dns" && <button type="button" className="cs-btn cs-btn-primary" onClick={() => setDnsFor(c)}>DNS records</button>}
                      {c.status === "failed" && c.source === "letsencrypt" &&
                        <button type="button" className="cs-btn" disabled={busy} onClick={() => act(() => api.post(`/waf/certificates/${c.id}/retry`, null, { skipGlobalLoader: true }))}>Retry</button>}
                      {c.status === "active" && c.source === "letsencrypt" &&
                        <button type="button" className="cs-btn" disabled={busy} onClick={() => act(() => api.post(`/waf/certificates/${c.id}/renew`, null, { skipGlobalLoader: true }))}>Renew</button>}
                      {["replaced", "inactive"].includes(c.status) && c.days_left > 0 &&
                        <button type="button" className="cs-btn" disabled={busy} onClick={() => act(() => api.post(`/waf/certificates/${c.id}/activate`, null, { skipGlobalLoader: true }))}>
                          <LuShieldCheck aria-hidden="true" /> Activate</button>}
                      {c.has_key && <button type="button" className="cs-btn" title="Download certificate + chain (never the key)" onClick={() => download(c, "fullchain")}>
                        <LuDownload aria-hidden="true" /> PEM</button>}
                      {attachable(c) && <button type="button" className="cs-btn" onClick={() => setAttachFor(c)}>Attach to site</button>}
                      {confirmDel === c.id ? (
                        <>
                          <button type="button" className="cs-btn" onClick={() => setConfirmDel(null)}>Cancel</button>
                          <button type="button" className="cs-btn cs-btn-danger" disabled={busy} aria-label={`Confirm delete ${c.domains[0] || c.name}`}
                            onClick={() => { setConfirmDel(null); act(() => api.delete(`/waf/certificates/${c.id}`, { skipGlobalLoader: true })); }}>Delete now</button>
                        </>
                      ) : (
                        <button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={() => setConfirmDel(c.id)}>Delete</button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
              {shown.length === 0 && <tr><td colSpan={8}><div className="cs-empty">No certificates yet — upload your CA's certificate, private key and CA bundle, or get one from Let's Encrypt.</div></td></tr>}
            </tbody>
          </table>
        </div>
      </div>

      {adding && <AddCertDrawer sites={sites} initialSite={adding.site} initialMode={adding.mode || "upload"}
        onClose={() => setAdding(null)} onDone={load} />}
      {attachFor && <AttachCertDrawer cert={attachFor} sites={sites} onClose={() => setAttachFor(null)}
        onDone={(m) => { setAttachFor(null); setMsg(m); setTimeout(() => setMsg(null), 6000); load(); }} />}
      {dnsFor && (
        <Drawer className="wo-drawer" label="DNS records" onClose={() => setDnsFor(null)}>
            <div className="cs-row"><h2>DNS validation — {dnsFor.domains.join(", ")}</h2>
              <button type="button" className="wo-close" aria-label="Close" onClick={() => setDnsFor(null)}><LuX aria-hidden="true" /></button></div>
            <DnsRecords cert={dnsFor} busy={busy} onVerify={() => act(() => api.post(`/waf/certificates/${dnsFor.id}/verify-dns`, null, { skipGlobalLoader: true }))
              .then(() => setDnsFor(null))} />
          </Drawer>
      )}
    </>
  );
}
