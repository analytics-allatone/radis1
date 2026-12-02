/**
 * v9.0 — the protected-site editor, used to onboard a site and to edit one.
 *
 * Fields: name, hostname, origin (upstream), mode, TLS, owner, notes and the certificate.
 * Nothing is written until Save; the bar shows what will change ("Hostname: a → b"), Cancel
 * throws the draft away, and closing with unsaved changes asks first (in the page). After a
 * save the bar follows the deployment until every online gateway serves the change.
 *
 * Certificate: Automatic (says which certificate the gateways will use, or "none — request one"),
 * a specific certificate that covers the hostname (from /waf/sites/cert-candidates — attach,
 * share or move; refused ones are shown disabled with the reason), or "Request a new
 * certificate…" (opens the Let's Encrypt / upload flow for the site after saving).
 *
 * Origin: while the site's default pool mirrors the origin field, editing the field updates the
 * pool. Once Routing owns the origin the field is read-only and points to Routing — the two can
 * never silently disagree.
 */
import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { LuX } from "react-icons/lu";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import { DeployLine, useDeployProgress } from "./WafDeploy";
import "./WafOps.css";
import "./WafPage.css";

const MODE_LABEL = { enforce: "Enforcing", monitor: "Monitor only", off: "Off" };
const HOST_RE = /^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;
const errText = (e) => e?.response?.data?.detail || e?.message || String(e);

export const AUTO = "auto";
export const REQUEST = "request";

export function initialForm(site) {
  if (!site) return { name: "", hostname: "", upstream: "", mode: "monitor", tls: true, owner: "", notes: "", cert: AUTO };
  return { name: site.name || "", hostname: site.hostname || "", upstream: site.upstream || "", mode: site.mode || "monitor",
    tls: !!site.tls, owner: site.owner || "", notes: site.notes || "", cert: AUTO };
}

export function normHost(v) {
  return String(v || "").trim().toLowerCase().replace(/\.$/, "");
}

/** Lines describing what Save will change, and the PATCH body. certLabel(value) names a certificate choice. */
export function siteDiff(orig, draft, certLabel = (v) => v) {
  const lines = [];
  const body = {};
  const fields = [
    ["name", "Name", (v) => v.trim()], ["hostname", "Hostname", normHost], ["upstream", "Origin", (v) => v.trim()],
    ["mode", "Mode", (v) => v], ["tls", "TLS at the WAF", (v) => v], ["owner", "Owner", (v) => v.trim()],
    ["notes", "Notes", (v) => v.trim()],
  ];
  for (const [k, label, norm] of fields) {
    const a = norm(orig[k]);
    const b = norm(draft[k]);
    if (a === b) continue;
    body[k] = b;
    const show = (v) => (k === "tls" ? (v ? "on" : "off") : k === "mode" ? MODE_LABEL[v] || v : v === "" ? "(empty)" : v);
    lines.push(`${label}: ${show(a)} → ${show(b)}`);
  }
  if (draft.cert !== orig.cert) {
    if (draft.cert === REQUEST) lines.push("Certificate: request a new one after saving");
    else {
      body.certificate_id = draft.cert === AUTO ? 0 : Number(draft.cert);
      lines.push(`Certificate: ${certLabel(orig.cert)} → ${certLabel(draft.cert)}`);
    }
  }
  return { lines, body, count: lines.length };
}

const ACTION_TEXT = { keep: "this site's", attach: "attach", share: "share", move: "move here", refused: "not available" };

/** The Certificate field: Automatic / a candidate / Request a new certificate. */
export function CertificateField({ hostname, siteId, value, onChange, onCandidates, disabled }) {
  const [data, setData] = useState(null);
  const [err, setErr] = useState(null);
  const host = normHost(hostname);
  useEffect(() => {
    if (!HOST_RE.test(host)) { setData(null); return undefined; }
    let live = true;
    const t = setTimeout(async () => {
      try {
        const params = { hostname: host };
        if (siteId) params.site_id = siteId;
        const r = await api.get("/waf/sites/cert-candidates", { params, skipGlobalLoader: true });
        if (live) { setData(r.data?.data || null); setErr(null); onCandidates?.(r.data?.data || null); }
      } catch (e) { if (live) setErr(errText(e)); }
    }, 350);
    return () => { live = false; clearTimeout(t); };
  }, [host, siteId]); // eslint-disable-line react-hooks/exhaustive-deps
  const cands = data?.candidates || [];
  // a chosen certificate that does not cover a new hostname falls back to Automatic
  useEffect(() => {
    if (data && value !== AUTO && value !== REQUEST && !cands.some((c) => String(c.id) === value && c.action !== "refused")) {
      onChange(AUTO);
    }
  }, [data]); // eslint-disable-line react-hooks/exhaustive-deps
  const chosen = cands.find((c) => String(c.id) === value);
  return (
    <div className="cs-field">
      <label htmlFor="se-cert">Certificate</label>
      <select id="se-cert" value={value} disabled={disabled} onChange={(e) => onChange(e.target.value)}>
        <option value={AUTO}>Automatic — {data ? data.automatic_note : HOST_RE.test(host) ? "checking…" : "enter the hostname first"}</option>
        {cands.map((c) => (
          <option key={c.id} value={String(c.id)} disabled={c.action === "refused"}>
            {c.name} · {(c.domains || []).join(", ")} · {c.days_left != null ? `${c.days_left} days` : "no expiry"} · {ACTION_TEXT[c.action] || c.action}
          </option>
        ))}
        <option value={REQUEST}>Request a new certificate…</option>
      </select>
      {err && <span className="wo-hint wf-warn-text">{err}</span>}
      {chosen && <span className="wo-hint">{chosen.issuer ? `Issued by ${chosen.issuer}. ` : ""}{chosen.note}</span>}
      {cands.filter((c) => c.action === "refused").map((c) => (
        <span key={c.id} className="wo-hint">{c.name}: {c.note}</span>
      ))}
      {value === REQUEST && <span className="wo-hint">After saving, the Let's Encrypt / upload form opens for this hostname.</span>}
    </div>
  );
}

export default function SiteEditor({ site, onClose, onSaved, onRouting, onRequestCert }) {
  const editing = !!site;
  const [orig, setOrig] = useState(() => initialForm(site));
  const [draft, setDraft] = useState(() => initialForm(site));
  const [cands, setCands] = useState(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  const [result, setResult] = useState(null);      // {messages, warnings, message}
  const [confirmClose, setConfirmClose] = useState(false);
  const [saved, setSaved] = useState(site);        // the site as last saved (create: set after POST)
  const progress = useDeployProgress();
  const firstField = useRef(null);
  useEffect(() => { firstField.current?.focus(); }, []);

  // an explicitly pinned certificate is the starting value; otherwise "Automatic" (= keep what is used)
  useEffect(() => {
    if (!editing || !cands?.automatic || cands.automatic.how !== "pinned") return;
    const id = String(cands.automatic.id);
    setOrig((o) => (o.cert === AUTO ? { ...o, cert: id } : o));
    setDraft((d) => (d.cert === AUTO ? { ...d, cert: id } : d));
  }, [cands, editing]);

  const certLabel = useCallback((v) => {
    if (v === AUTO) return "Automatic";
    if (v === REQUEST) return "request a new one";
    const c = cands?.candidates?.find((x) => String(x.id) === v);
    return c ? `'${c.name}'` : `#${v}`;
  }, [cands]);
  const diff = useMemo(() => siteDiff(orig, draft, certLabel), [orig, draft, certLabel]);
  const dirty = diff.count > 0;
  const set = (patch) => { setDraft((d) => ({ ...d, ...patch })); setErr(null); };

  const routingOwns = editing && saved?.origin?.managed_by === "routing";
  const hostOk = HOST_RE.test(normHost(draft.hostname));
  const renamed = editing && normHost(draft.hostname) !== normHost(orig.hostname);
  const noCert = draft.tls && draft.cert === AUTO && cands && !cands.automatic;

  const save = async () => {
    if (!draft.name.trim()) { setErr("Enter an application name"); return false; }
    if (!hostOk) { setErr("Enter a valid hostname, e.g. app.example.com or *.example.com"); return false; }
    setBusy(true); setErr(null); setResult(null);
    try {
      let r;
      if (editing) {
        if (!dirty) return true;
        const body = { ...diff.body };
        r = await api.patch(`/waf/sites/${site.id}`, body, { skipGlobalLoader: true });
      } else {
        const body = { name: draft.name.trim(), hostname: normHost(draft.hostname), upstream: draft.upstream.trim() || null,
          mode: draft.mode, tls: draft.tls, owner: draft.owner.trim() || null, notes: draft.notes.trim() || null };
        if (draft.cert !== AUTO && draft.cert !== REQUEST) body.certificate_id = Number(draft.cert);
        r = await api.post("/waf/sites", body, { skipGlobalLoader: true });
      }
      const d = r.data?.data || {};
      const next = { ...initialForm(d), cert: draft.cert === REQUEST ? AUTO : draft.cert };
      setOrig(next); setDraft(next); setSaved(d);
      setResult({ message: r.data?.message, messages: d.messages || [], warnings: d.warnings || [] });
      progress.start(d.id, d.deploy_since);
      onSaved?.(d);
      if (draft.cert === REQUEST) onRequestCert?.({ siteId: d.id, hostname: d.hostname, site: d });
      return true;
    } catch (e) {
      setErr(errText(e));
      return false;
    } finally { setBusy(false); }
  };
  const cancel = () => { setDraft(orig); setErr(null); setConfirmClose(false); };
  const requestClose = () => { if (dirty) setConfirmClose(true); else onClose(); };

  const created = !editing && saved;
  return (
    <Drawer className="wf-drawer wf-drawer-wide wf-drawer-apply" label={editing ? `Edit ${site.hostname}` : "Protect a site"}
      onClose={requestClose} footer={false} closeOnScrim={false} bodyClassName="gl-drawer-body-flush-bottom">
      <div className="cs-row">
        <strong>{editing ? <>Edit site <span className="cs-sub">{saved?.hostname || site.hostname}</span></> : created ? `Protected: ${saved.hostname}` : "Protect a new site"}</strong>
        <button type="button" className="cs-btn" onClick={requestClose} aria-label="Close site editor"><LuX aria-hidden="true" /></button>
      </div>
      {!editing && !created && (
        <p className="cs-lede">Onboarding installs the managed baseline — SQLi, XSS, RCE, file inclusion, protocol, bot and
          scanner protection — plus rate-limit, geo and IP-ACL rules ready to switch on.</p>
      )}
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      {result && !dirty && (
        <div className="cs-msg cs-msg-ok" role="status">{result.message}
          {result.warnings.map((w) => <div key={w} className="wf-warn-text">⚠ {w}</div>)}</div>
      )}

      {created ? (
        <div className="wf-form">
          <p className="cs-sub">The site is saved. RADIS now follows it until every online gateway serves it — the bar
            below says when it is live, or why not. You can close this panel; the Live column keeps the state.</p>
        </div>
      ) : (
        <form className="wf-form" onSubmit={(e) => { e.preventDefault(); save(); }}>
          <div className="cs-field"><label htmlFor="se-name">Application name</label>
            <input id="se-name" ref={firstField} value={draft.name} onChange={(e) => set({ name: e.target.value })} required /></div>
          <div className="cs-field"><label htmlFor="se-host">Hostname</label>
            <input id="se-host" placeholder="app.example.in" value={draft.hostname} aria-invalid={draft.hostname !== "" && !hostOk}
              onChange={(e) => set({ hostname: e.target.value })} required />
            {renamed && hostOk && (
              <span className="wo-hint wf-warn-text">Renaming changes the name the gateways serve: {normHost(orig.hostname)} stops being
                served and {normHost(draft.hostname)} must point at the gateways in DNS. Policy, routing, events and certificates stay
                with the site; a certificate that does not cover the new name is not served for it.</span>
            )}
          </div>
          <div className="cs-field"><label htmlFor="se-up">Origin / upstream (host:port or URL)</label>
            {routingOwns ? (
              <>
                <input id="se-up" value={(saved.origin.servers || []).join(", ")} readOnly aria-readonly="true" />
                <span className="wo-hint">Routing owns this origin: {saved.origin.detail}.{" "}
                  {onRouting && <button type="button" className="ip-link" onClick={() => onRouting(saved)}>Edit under Routing</button>}</span>
              </>
            ) : (
              <input id="se-up" placeholder="10.0.0.5:8080 or https://app.internal" value={draft.upstream}
                onChange={(e) => set({ upstream: e.target.value })} />
            )}
          </div>
          <div className="wf-form-grid">
            <div className="cs-field"><label htmlFor="se-mode">Mode</label>
              <select id="se-mode" value={draft.mode} onChange={(e) => set({ mode: e.target.value })}>
                <option value="monitor">Monitor only</option>
                <option value="enforce">Enforcing</option>
                {editing && <option value="off">Off</option>}
              </select></div>
            <div className="cs-field"><label htmlFor="se-owner">Owner (optional)</label>
              <input id="se-owner" value={draft.owner} onChange={(e) => set({ owner: e.target.value })} /></div>
          </div>
          <label className="xdr-check"><input type="checkbox" checked={draft.tls}
            onChange={(e) => set({ tls: e.target.checked })} /> Terminate TLS at the WAF (HTTPS)</label>
          {draft.tls ? (
            <CertificateField hostname={draft.hostname} siteId={editing ? site.id : null} value={draft.cert}
              onChange={(v) => set({ cert: v })} onCandidates={setCands} />
          ) : <p className="cs-sub">HTTPS is off: the gateways serve this site over HTTP only.</p>}
          {noCert && <span className="wo-hint wf-warn-text">No certificate covers {normHost(draft.hostname)} yet — the gateways
            serve it over HTTP only and https:// visitors get an error until you request or upload one.</span>}
          <div className="cs-field"><label htmlFor="se-notes">Notes (optional)</label>
            <textarea id="se-notes" rows={2} value={draft.notes} onChange={(e) => set({ notes: e.target.value })} /></div>
          {dirty && editing && (
            <div className="wf-diff" aria-label="Changes to save">
              <b>Will change:</b>
              <ul>{diff.lines.map((l) => <li key={l}>{l}</li>)}</ul>
            </div>
          )}
        </form>
      )}

      <div className="wf-apply-bar" aria-live="polite">
        {confirmClose ? (
          <>
            <span className="wf-apply-state wf-apply-dirty">{diff.count} unsaved change{diff.count === 1 ? "" : "s"} — save before closing?</span>
            <button type="button" className="cs-btn" onClick={() => setConfirmClose(false)}>Keep editing</button>
            <button type="button" className="cs-btn cs-btn-danger" onClick={() => { cancel(); onClose(); }}>Discard &amp; close</button>
            <button type="button" className="cs-btn cs-btn-primary" disabled={busy}
              onClick={async () => { if (await save()) onClose(); }}>Save &amp; close</button>
          </>
        ) : (
          <>
            <span className={`wf-apply-state ${dirty ? "wf-apply-dirty" : ""}`} title={diff.lines.join("\n")}>
              {dirty ? (editing ? `${diff.count} unsaved change${diff.count === 1 ? "" : "s"}` : "Not saved yet")
                : progress.state ? <DeployLine progress={progress.state} /> : "No unsaved changes"}
            </span>
            {!created && (
              <>
                <button type="button" className="cs-btn" onClick={editing ? cancel : requestClose} disabled={busy || (editing && !dirty)}>Cancel</button>
                <button type="button" className="cs-btn cs-btn-primary" onClick={save} disabled={busy || (editing && !dirty)}>
                  {busy ? "Saving…" : editing ? "Save" : "Save & protect"}</button>
              </>
            )}
            <button type="button" className="cs-btn" onClick={requestClose}>Close</button>
          </>
        )}
      </div>
    </Drawer>
  );
}
