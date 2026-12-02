import React, { useCallback, useEffect, useState } from "react";
import { LuPlugZap, LuPlus, LuRefreshCw, LuTrash2, LuUndo2, LuX } from "react-icons/lu";

import api from "../api/api";
import { ImportPreview } from "./WafProxy";

/*
 * WAF → Proxy → DNS providers (admin only).
 * Connect GoDaddy / Hostinger / Cloudflare (or "manual" for any other registrar), then per zone:
 *   Import   — read the zone's A/AAAA/CNAME records into the Proxy tab (preview → Import)
 *   Point to gateway — preview the exact record changes, Apply explicitly, Revert later.
 */

const errText = (e) => {
  const d = e?.response?.data?.detail;
  return typeof d === "string" ? d : Array.isArray(d) ? d.map((x) => x.msg).join("; ") : e?.message || "request failed";
};
const opt = { skipGlobalLoader: true };
const TTL_CHOICES = [[300, "5 min (while switching)"], [600, "10 min"], [1800, "30 min"], [3600, "1 hour"]];

function ProviderForm({ kinds, initial, onSaved, onCancel }) {
  const [kind, setKind] = useState(initial?.kind || "godaddy");
  const [name, setName] = useState(initial?.name || "");
  const [creds, setCreds] = useState({});
  const [options, setOptions] = useState(initial?.options || {});
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  const k = kinds.find((x) => x.kind === kind);
  const save = async (ev) => {
    ev.preventDefault(); setBusy(true); setErr(null);
    try {
      const r = initial
        ? await api.patch(`/waf/dns/providers/${initial.id}`, { name, credentials: creds, options }, opt)
        : await api.post("/waf/dns/providers", { name: name || k.label, kind, credentials: creds, options }, opt);
      onSaved(r.data?.message, r.data?.data);
    } catch (e) { setErr(errText(e)); }
    finally { setBusy(false); }
  };
  return (
    <form className="wf-form wp-form" onSubmit={save} aria-label={initial ? `Edit ${initial.name}` : "Connect a DNS provider"}>
      <div className="cs-row"><strong>{initial ? `Edit ${initial.name}` : "Connect a DNS provider"}</strong>
        <button type="button" className="cs-btn" onClick={onCancel} aria-label="Close"><LuX aria-hidden="true" /></button></div>
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      <div className="wf-form-grid">
        {!initial && (
          <div className="cs-field"><label htmlFor="wdp-kind">Provider</label>
            <select id="wdp-kind" value={kind} onChange={(e) => { setKind(e.target.value); setCreds({}); setOptions({}); }}>
              {kinds.map((x) => <option key={x.kind} value={x.kind}>{x.label}</option>)}</select></div>)}
        <div className="cs-field"><label htmlFor="wdp-name">Name</label>
          <input id="wdp-name" value={name} placeholder={k?.label} maxLength={120} onChange={(e) => setName(e.target.value)} /></div>
        {(k?.fields || []).map((f) => (
          <div className="cs-field" key={f.key}><label htmlFor={`wdp-${f.key}`}>{f.label}</label>
            <input id={`wdp-${f.key}`} type={f.secret ? "password" : "text"} autoComplete="off" value={creds[f.key] || ""}
              placeholder={initial ? "leave empty to keep the stored value" : ""} required={!initial}
              onChange={(e) => setCreds({ ...creds, [f.key]: e.target.value })} /></div>))}
      </div>
      {(k?.options || []).map((o) => (
        <label key={o.key} className="xdr-check"><input type="checkbox" checked={!!options[o.key]}
          onChange={(e) => setOptions({ ...options, [o.key]: e.target.checked })} /> {o.label}</label>))}
      {kind === "cloudflare" && (
        <label className="xdr-check"><input type="checkbox" checked={!!options.cloudflare_proxied}
          onChange={(e) => setOptions({ ...options, cloudflare_proxied: e.target.checked })} /> Keep Cloudflare's own proxy (orange cloud)
          in front of the gateway — off by default so the WAF sees the visitor's real address</label>)}
      {k && <p className="wdp-note">{k.eligibility}{k.docs && <> · <a href={k.docs} target="_blank" rel="noreferrer">provider docs</a></>}</p>}
      {k?.untested && <div className="wdp-untested">{k.untested}</div>}
      <p className="wdp-note">Credentials are encrypted on the server (CRED_ENC_KEY) and never shown again.</p>
      <div className="wf-modal-actions">
        <button type="button" className="cs-btn" onClick={onCancel} disabled={busy}>Cancel</button>
        <button type="submit" className="cs-btn cs-btn-primary" disabled={busy}>{busy ? "Saving…" : "Save"}</button>
      </div>
    </form>
  );
}

function Diff({ changes }) {
  return (
    <div className="cs-table-wrap"><table className="cs-table wdp-diff">
      <thead><tr><th>Name</th><th>Type</th><th>Now</th><th>After</th><th>TTL</th></tr></thead>
      <tbody>{changes.map((c) => (
        <tr key={`${c.name}-${c.type}`}><td>{c.name}</td><td>{c.type}</td>
          <td>{c.before.length ? c.before.map((v) => <div key={v} className="wdp-before wo-mono">{v}</div>) : <span className="cs-sub">none</span>}</td>
          <td>{c.after.length ? c.after.map((v) => <div key={v} className="wdp-after wo-mono">{v}</div>) : <span className="cs-sub">deleted</span>}</td>
          <td className="cs-sub">{c.ttl_after ? `${c.ttl_after} s` : "—"}{c.ok === false ? <div className="wp-err">{c.error}</div> : null}</td></tr>))}</tbody>
    </table></div>
  );
}

function ZoneTools({ p, onImported, gatewayIps }) {
  const [zones, setZones] = useState([]);
  const [zone, setZone] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  const [msg, setMsg] = useState(null);
  const [records, setRecords] = useState(null);
  const [imp, setImp] = useState(null);
  const [proxiedDefault, setPD] = useState(true);
  const [ttl, setTtl] = useState(300);
  const [plan, setPlan] = useState(null);
  const [confirm, setConfirm] = useState(false);
  const manual = p.kind === "manual";

  const loadZones = useCallback(async (refresh) => {
    setErr(null);
    try {
      const r = await api.get(`/waf/dns/providers/${p.id}/zones`, { params: { refresh }, ...opt });
      const z = r.data?.data || [];
      setZones(z); setZone((cur) => cur || (z.find((x) => x.proxied) || z[0])?.name || "");
    } catch (e) { setErr(errText(e)); }
  }, [p.id]);
  useEffect(() => { loadZones(false); }, [loadZones]);
  useEffect(() => { setRecords(null); setImp(null); setPlan(null); setConfirm(false); }, [zone]);

  const run = async (fn) => { setBusy(true); setErr(null); setMsg(null); try { await fn(); } catch (e) { setErr(errText(e)); } finally { setBusy(false); } };
  const showRecords = () => run(async () => setRecords((await api.get(`/waf/dns/providers/${p.id}/zones/${zone}/records`, opt)).data?.data));
  const previewImport = () => run(async () => setImp((await api.post(`/waf/dns/providers/${p.id}/zones/${zone}/import`, { proxied_default: proxiedDefault }, opt)).data?.data));
  const applyImport = () => run(async () => {
    const r = await api.post(`/waf/dns/providers/${p.id}/zones/${zone}/import`, { proxied_default: proxiedDefault, apply: true }, opt);
    setImp(null); onImported(r.data?.message);
  });
  const previewPlan = () => run(async () => { setConfirm(false); setPlan((await api.post(`/waf/dns/providers/${p.id}/zones/${zone}/plan`, { ttl }, opt)).data); });
  const applyPlan = () => run(async () => {
    const r = await api.post(`/waf/dns/providers/${p.id}/zones/${zone}/apply`, { ttl, plan_hash: plan.data.plan_hash }, opt);
    setPlan(null); setConfirm(false); setMsg(r.data?.message); onImported(null);
  });
  const writes = imp ? imp.preview.filter((x) => x.action === "add" || x.action === "update").length : 0;
  return (
    <div className="wdp-section">
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
      <div className="wdp-row">
        <label htmlFor={`wdp-zone-${p.id}`}><b>Zone</b></label>
        {manual ? (
          <input id={`wdp-zone-${p.id}`} list={`wdp-zl-${p.id}`} value={zone} onChange={(e) => setZone(e.target.value.trim())} placeholder="example.com" />
        ) : (
          <select id={`wdp-zone-${p.id}`} value={zone} onChange={(e) => setZone(e.target.value)}>
            {zones.length === 0 && <option value="">no zones — press Test connection</option>}
            {zones.map((z) => <option key={z.name} value={z.name}>{z.name}{z.records ? ` · ${z.proxied}/${z.records} proxied in RADIS` : ""}</option>)}
          </select>)}
        {manual && <datalist id={`wdp-zl-${p.id}`}>{zones.map((z) => <option key={z.name} value={z.name} />)}</datalist>}
        {!manual && <button type="button" className="cs-btn" disabled={busy} onClick={() => loadZones(true)}><LuRefreshCw aria-hidden="true" /> Refresh zones</button>}
      </div>
      {zone && (
        <>
          {!manual && (
            <div className="wdp-row">
              <button type="button" className="cs-btn" disabled={busy} onClick={showRecords}>Show records at {p.label}</button>
              <label className="xdr-check"><input type="checkbox" checked={proxiedDefault} onChange={(e) => setPD(e.target.checked)} /> import as Proxied</label>
              <button type="button" className="cs-btn" disabled={busy} onClick={previewImport}>Import into Proxy…</button>
            </div>)}
          {records && (
            <div className="cs-table-wrap"><table className="cs-table">
              <thead><tr><th>Name</th><th>Records at {p.label}</th><th>In RADIS</th></tr></thead>
              <tbody>{records.names.map((n) => (
                <tr key={n.name}><td>{n.name}</td>
                  <td>{n.records.map((r) => <div key={r.type + r.content} className="wo-mono">{r.type} {r.content}{r.is_gateway ? " (gateway)" : ""}</div>)}</td>
                  <td className="cs-sub">{n.in_proxy ? (n.proxied ? (n.points_to_gateway ? "proxied · DNS points at the gateway" : "proxied · DNS not yet at the gateway") : "DNS only") : "not imported"}</td></tr>))}
                {records.names.length === 0 && <tr><td colSpan={3}><div className="cs-empty">No A, AAAA or CNAME records in this zone.</div></td></tr>}</tbody>
            </table></div>)}
          {imp && (
            <div className="wp-preview">
              <b>{imp.counts.add} to add · {imp.counts.update} to update{imp.errors.length ? ` · ${imp.errors.length} skipped` : ""}</b>
              <ImportPreview preview={imp.preview} />
              {imp.errors.map((e, i) => <div key={i} className="cs-sub wp-err">{e}</div>)}
              <div className="wf-modal-actions">
                <button type="button" className="cs-btn" onClick={() => setImp(null)} disabled={busy}>Cancel</button>
                <button type="button" className="cs-btn cs-btn-primary" onClick={applyImport} disabled={busy || writes === 0}>Import {writes}</button>
              </div>
            </div>)}
          <div className="wdp-row">
            <label htmlFor={`wdp-ttl-${p.id}`}>TTL</label>
            <select id={`wdp-ttl-${p.id}`} value={ttl} onChange={(e) => { setTtl(Number(e.target.value)); setPlan(null); }}>
              {TTL_CHOICES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>
            <button type="button" className="cs-btn cs-btn-primary" disabled={busy || !gatewayIps.length} onClick={previewPlan}
              title={gatewayIps.length ? "" : "set the gateway's public IP under Gateways first"}>
              {manual ? "Show the records to change" : "Point proxied records to the gateway…"}</button>
          </div>
          {plan && (
            <div className="wp-preview">
              <b>{plan.message}</b>
              {plan.data.warnings.map((w, i) => <div key={i} className="cs-sub wp-err">{w}</div>)}
              {plan.data.changes.length > 0 && <Diff changes={plan.data.changes} />}
              {plan.data.manual && plan.data.changes.length > 0 && (
                <p className="wdp-note">"Now" is what public DNS answers today. Make these changes in your registrar's DNS editor
                  (TTL {plan.data.ttl} s), then press Check DNS above.</p>)}
              {!plan.data.manual && plan.data.changes.length > 0 && (
                confirm ? (
                  <div className="wf-modal-actions">
                    <span className="cs-sub">Apply {plan.data.changes.length} change(s) at {p.label} now? The previous values are kept for Revert.</span>
                    <button type="button" className="cs-btn" onClick={() => setConfirm(false)} disabled={busy}>Cancel</button>
                    <button type="button" className="cs-btn cs-btn-danger" onClick={applyPlan} disabled={busy}>{busy ? "Applying…" : "Apply now"}</button>
                  </div>
                ) : (
                  <div className="wf-modal-actions">
                    {plan.data.untested && <span className="wdp-untested">{plan.data.untested}</span>}
                    <button type="button" className="cs-btn" onClick={() => setPlan(null)}>Close</button>
                    <button type="button" className="cs-btn cs-btn-primary" onClick={() => setConfirm(true)}>Apply…</button>
                  </div>))}
            </div>)}
        </>
      )}
    </div>
  );
}

function History({ providers, refreshKey }) {
  const [rows, setRows] = useState([]);
  const [err, setErr] = useState(null);
  const [ask, setAsk] = useState(null);       // {id, force}
  const [busy, setBusy] = useState(false);
  const load = useCallback(() => api.get("/waf/dns/changes", opt).then((r) => setRows(r.data?.data || [])).catch(() => {}), []);
  useEffect(() => { load(); }, [load, refreshKey, providers.length]);
  const revert = async (id, force) => {
    setBusy(true); setErr(null);
    try { await api.post(`/waf/dns/changes/${id}/revert`, { force }, opt); setAsk(null); load(); }
    catch (e) { if (e?.response?.status === 409 && !force) setAsk({ id, force: true, why: errText(e) }); else setErr(errText(e)); }
    finally { setBusy(false); }
  };
  if (!rows.length) return null;
  return (
    <div className="wdp-section">
      <h3>Changes made at DNS providers</h3>
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      {rows.map((c) => (
        <details key={c.id}>
          <summary>{new Date(c.applied_at).toLocaleString("en-IN", { dateStyle: "medium", timeStyle: "short" })} · {c.provider || "deleted provider"} · {c.zone} ·
            {" "}{c.changes.length} change(s) · <b>{c.status}</b>{c.reverted_at ? ` by ${c.reverted_by}` : ""}</summary>
          <Diff changes={c.changes} />
          {c.error && <div className="cs-sub wp-err">{c.error}</div>}
          {c.status !== "reverted" && c.provider && (
            ask?.id === c.id ? (
              <div className="wf-modal-actions">
                <span className="cs-sub">{ask.why || `Put the previous values back at ${c.provider}?`}</span>
                <button type="button" className="cs-btn" onClick={() => setAsk(null)} disabled={busy}>Cancel</button>
                <button type="button" className="cs-btn cs-btn-danger" onClick={() => revert(c.id, !!ask.force)} disabled={busy}>
                  {ask.force ? "Revert anyway" : "Revert"}</button>
              </div>
            ) : <button type="button" className="cs-btn" onClick={() => setAsk({ id: c.id, force: false })}><LuUndo2 aria-hidden="true" /> Revert…</button>)}
        </details>))}
    </div>
  );
}

export default function WafDnsProviders({ gatewayIps = [], onImported }) {
  const [kinds, setKinds] = useState([]);
  const [providers, setProviders] = useState([]);
  const [denied, setDenied] = useState(false);
  const [adding, setAdding] = useState(false);
  const [editing, setEditing] = useState(null);
  const [open, setOpen] = useState(null);
  const [confirmDel, setConfirmDel] = useState(null);
  const [busy, setBusy] = useState(null);
  const [msg, setMsg] = useState(null);
  const [err, setErr] = useState(null);
  const [tick, setTick] = useState(0);

  const load = useCallback(async () => {
    try {
      const [k, p] = await Promise.all([api.get("/waf/dns/kinds", opt), api.get("/waf/dns/providers", opt)]);
      setKinds(k.data?.data || []); setProviders(p.data?.data || []); setDenied(false);
    } catch (e) { if (e?.response?.status === 403) setDenied(true); else setErr(errText(e)); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const test = async (p) => {
    setBusy(p.id); setErr(null);
    try { const r = await api.post(`/waf/dns/providers/${p.id}/test`, null, opt); setMsg(r.data?.message); load(); }
    catch (e) { setErr(errText(e)); } finally { setBusy(null); }
  };
  const remove = async (p) => {
    setBusy(p.id);
    try { const r = await api.delete(`/waf/dns/providers/${p.id}`, opt); setMsg(r.data?.message); setConfirmDel(null); if (open === p.id) setOpen(null); load(); }
    catch (e) { setErr(errText(e)); } finally { setBusy(null); }
  };

  return (
    <div className="cs-card">
      <div className="cs-row"><h2><LuPlugZap aria-hidden="true" /> DNS providers</h2>
        {!denied && <button type="button" className="cs-btn cs-btn-primary" onClick={() => { setAdding(true); setEditing(null); }}><LuPlus aria-hidden="true" /> Connect provider</button>}</div>
      <p className="cs-lede">Connect the account that hosts your DNS (GoDaddy, Hostinger, Cloudflare — or "Other registrar" for step-by-step
        instructions) to import its records and point proxied hostnames at the gateway with a preview, an explicit Apply and a Revert.</p>
      {denied && <div className="cs-empty">Only an admin can connect DNS providers. You can still follow the guide above at any registrar.</div>}
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
      {adding && kinds.length > 0 && (
        <ProviderForm kinds={kinds} onCancel={() => setAdding(false)}
          onSaved={(m, p) => { setAdding(false); setMsg(m); load().then(() => p && p.kind !== "manual" && test(p)); setOpen(p?.id); }} />)}
      {!denied && providers.length === 0 && !adding && <div className="cs-empty">No DNS provider connected yet.</div>}
      <div className="wdp-grid">
        {providers.map((p) => (
          <div key={p.id} className={`wdp-card ${open === p.id ? "on" : ""}`}>
            <div className="cs-row"><strong>{p.name}</strong><span className="cs-badge">{p.label}</span></div>
            <div className="cs-sub">{p.credential_hint ? `credentials ${p.credential_hint}` : p.kind === "manual" ? "no API — manual changes" : "no credentials"}
              {p.options?.ote ? " · OTE test environment" : ""}</div>
            <div className={`cs-sub ${p.last_test_ok === false ? "wp-err" : ""}`}>
              {p.last_test_at ? `${p.last_test_ok ? "connected" : "failed"} ${new Date(p.last_test_at).toLocaleString("en-IN", { dateStyle: "medium", timeStyle: "short" })}`
                : p.kind === "manual" ? "" : "not tested yet"}
              {p.last_test_ok && p.zones?.length ? ` · ${p.zones.length} zone(s)` : ""}{p.last_error ? ` — ${p.last_error}` : ""}</div>
            <div className="wo-actions">
              <button type="button" className="cs-btn cs-btn-primary" onClick={() => setOpen(open === p.id ? null : p.id)}>{open === p.id ? "Close" : "Zones…"}</button>
              {p.kind !== "manual" && <button type="button" className="cs-btn" disabled={busy === p.id} onClick={() => test(p)}>{busy === p.id ? "Testing…" : "Test connection"}</button>}
              {p.kind !== "manual" && <button type="button" className="cs-btn" onClick={() => { setEditing(p); setAdding(false); }}>Edit</button>}
              <button type="button" className="cs-btn cs-btn-danger" aria-label={`Delete ${p.name}`} onClick={() => setConfirmDel(p)}><LuTrash2 aria-hidden="true" /></button>
            </div>
            {confirmDel?.id === p.id && (
              <div className="wf-modal-actions">
                <span className="cs-sub">Remove this connection and its stored credentials? Nothing changes at {p.label}.</span>
                <button type="button" className="cs-btn" onClick={() => setConfirmDel(null)}>Cancel</button>
                <button type="button" className="cs-btn cs-btn-danger" disabled={busy === p.id} onClick={() => remove(p)}>Remove</button>
              </div>)}
            {editing?.id === p.id && (
              <ProviderForm kinds={kinds} initial={p} onCancel={() => setEditing(null)}
                onSaved={(m) => { setEditing(null); setMsg(m); load(); }} />)}
          </div>
        ))}
      </div>
      {providers.filter((p) => p.id === open).map((p) => (
        <ZoneTools key={p.id} p={p} gatewayIps={gatewayIps} onImported={(m) => { if (m) onImported?.(m); else onImported?.(null); setTick((t) => t + 1); }} />))}
      {!denied && <History providers={providers} refreshKey={tick} />}
    </div>
  );
}
