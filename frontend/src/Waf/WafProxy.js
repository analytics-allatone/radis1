import React, { useCallback, useEffect, useMemo, useState } from "react";
import { LuCloud, LuCloudOff, LuPlus, LuRefreshCw, LuDownload, LuUpload, LuTriangleAlert, LuX, LuCircleCheck, LuLock, LuLockOpen } from "react-icons/lu";

import api from "../api/api";
import ListEditor from "./ListEditor";
import WafDnsProviders from "./WafDnsProviders";
import WafBackends from "./WafBackends";

/*
 * WAF → Proxy: every hostname RADIS knows about, DNS-dashboard style.
 *   Proxied  (orange cloud): served by the WAF gateways — its public DNS must point at a gateway.
 *   DNS only (grey cloud)  : kept for inventory; traffic goes straight to the origin, unprotected.
 * Each record shows, in words, what happens to it right now (state from the API): which gateway
 * serves it, which origin it forwards to, whether public DNS already points at the gateway (and
 * the exact record to set when not), and which certificate serves HTTPS.
 */

export const DNS_STATUS = {
  ok:           { tone: "wo-ok",   text: "DNS points at the WAF" },
  bypass:       { tone: "wo-bad",  text: "DNS still points at the origin — traffic bypasses the WAF" },
  partial:      { tone: "wo-bad",  text: "only some DNS answers point at the WAF" },
  elsewhere:    { tone: "wo-warn", text: "DNS points somewhere else" },
  unresolved:   { tone: "wo-warn", text: "hostname does not resolve" },
  no_gateway:   { tone: "wo-warn", text: "no gateway address known — set it under Gateways" },
  dns_only:     { tone: "",        text: "DNS only — goes straight to the origin" },
  wrong_target: { tone: "wo-warn", text: "DNS does not point at this record's content" },
};
const BAD_DNS = ["bypass", "partial", "elsewhere", "unresolved", "wrong_target"];
const TTLS = [["auto", "Auto"], ["60", "1 min"], ["300", "5 min"], ["1800", "30 min"], ["3600", "1 hour"], ["86400", "1 day"]];
const EMPTY = { name: "", record_type: "A", content: "", more: [], origin_scheme: "http", origin_port: "", proxied: true,
  ttl: "auto", tags: [], comment: "", cert_id: 0 };

const errText = (e) => {
  const d = e?.response?.data?.detail;
  return typeof d === "string" ? d : Array.isArray(d) ? d.map((x) => x.msg).join("; ") : e?.message || "request failed";
};
const typeOf = (v) => (/^[0-9.]+$/.test(v) ? "A" : v.includes(":") ? "AAAA" : "CNAME");

function ProxySwitch({ on, onChange, disabled, name }) {
  return (
    <button type="button" role="switch" aria-checked={on} disabled={disabled}
      className={`wp-cloud ${on ? "on" : ""}`}
      aria-label={on ? `${name} is proxied through the WAF — click for DNS only` : `${name} is DNS only — click to proxy it through the WAF`}
      title={on ? `${name} is proxied through the WAF — click for DNS only` : `${name} is DNS only — click to proxy it through the WAF`}
      onClick={() => onChange(!on)}>
      {on ? <LuCloud aria-hidden="true" /> : <LuCloudOff aria-hidden="true" />}
      <span>{on ? "Proxied" : "DNS only"}</span>
    </button>
  );
}

function fromRecord(r) {
  if (!r) return { ...EMPTY };
  const vals = r.values || [{ record_type: r.record_type, content: r.content }];
  return { ...EMPTY, ...r, record_type: vals[0].record_type, content: vals[0].content,
    more: vals.slice(1).map((v) => v.content), origin_port: r.origin_port ?? "", cert_id: r.cert_id || 0, comment: r.comment || "" };
}

function RecordForm({ initial, onSave, onCancel, busy, title }) {
  const start = useMemo(() => fromRecord(initial), [initial]);
  const [f, setF] = useState(start);
  const [err, setErr] = useState(null);
  const [certs, setCerts] = useState(null);
  const dirty = JSON.stringify(start) !== JSON.stringify(f);
  useEffect(() => {
    if (!initial?.id) return;
    api.get(`/waf/hosts/${initial.id}/certificates`, { skipGlobalLoader: true })
      .then((r) => setCerts(r.data?.data)).catch(() => setCerts(null));
  }, [initial?.id]);
  const submit = async (ev) => {
    ev.preventDefault(); setErr(null);
    const values = [{ record_type: f.record_type, content: f.content.trim() },
      ...f.more.map((m) => ({ record_type: typeOf(m.trim()), content: m.trim() }))];
    const body = { name: f.name.trim(), values, origin_scheme: f.origin_scheme, proxied: f.proxied, ttl: f.ttl,
      tags: f.tags, comment: f.comment, cert_id: Number(f.cert_id) || 0,
      origin_port: f.origin_port === "" ? (initial?.id ? 0 : null) : Number(f.origin_port) };
    try { await onSave(body); } catch (e) { setErr(errText(e)); }
  };
  const isCname = f.record_type === "CNAME";
  return (
    <form className="wf-form wp-form" onSubmit={submit} aria-label={title}>
      <div className="cs-row"><strong>{title}</strong>
        <button type="button" className="cs-btn" onClick={onCancel} aria-label="Close record editor"><LuX aria-hidden="true" /></button></div>
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      <div className="wf-form-grid">
        <div className="cs-field"><label htmlFor="wp-name">Name (hostname)</label>
          <input id="wp-name" value={f.name} placeholder="app.example.com" required onChange={(e) => setF({ ...f, name: e.target.value })} />
          <span className="cs-sub">Zone apex (@): type the bare domain, e.g. example.com. Wildcard: *.example.com</span></div>
        <div className="cs-field"><label htmlFor="wp-type">Type</label>
          <select id="wp-type" value={f.record_type} onChange={(e) => setF({ ...f, record_type: e.target.value, more: e.target.value === "CNAME" ? [] : f.more })}>
            <option value="A">A — IPv4 address</option><option value="AAAA">AAAA — IPv6 address</option><option value="CNAME">CNAME — another hostname</option>
          </select></div>
        <div className="cs-field"><label htmlFor="wp-content">Content (origin)</label>
          <input id="wp-content" value={f.content} required placeholder={isCname ? "origin.example.net" : f.record_type === "AAAA" ? "2001:db8::10" : "10.0.0.5"}
            onChange={(e) => setF({ ...f, content: e.target.value })} />
          <span className="cs-sub">The server behind the WAF — not the gateway's address.</span></div>
        <div className="cs-field"><label htmlFor="wp-ttl">TTL</label>
          <select id="wp-ttl" value={f.ttl} onChange={(e) => setF({ ...f, ttl: e.target.value })}>
            {TTLS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></div>
        <div className="cs-field"><label htmlFor="wp-scheme">Origin protocol</label>
          <select id="wp-scheme" value={f.origin_scheme} onChange={(e) => setF({ ...f, origin_scheme: e.target.value })}>
            <option value="http">http</option><option value="https">https</option></select></div>
        <div className="cs-field"><label htmlFor="wp-port">Origin port <span className="cs-sub">(blank = 80 / 443)</span></label>
          <input id="wp-port" type="number" min="1" max="65535" value={f.origin_port} onChange={(e) => setF({ ...f, origin_port: e.target.value })} /></div>
      </div>
      {!isCname && (
        <ListEditor kind="text" label="More origins for this name (A / AAAA — the gateway balances between them)" values={f.more}
          onChange={(more) => setF({ ...f, more })} placeholder="10.0.0.6, 2001:db8::11" />
      )}
      <ListEditor kind="text" label="Tags" values={f.tags} onChange={(tags) => setF({ ...f, tags })} placeholder="prod, finance …" />
      <div className="cs-field"><label htmlFor="wp-comment">Comment</label>
        <input id="wp-comment" value={f.comment || ""} maxLength={500} onChange={(e) => setF({ ...f, comment: e.target.value })} /></div>
      <div className="cs-field"><label htmlFor="wp-cert">HTTPS certificate</label>
        <select id="wp-cert" value={f.cert_id} onChange={(e) => setF({ ...f, cert_id: Number(e.target.value) })}>
          <option value={0}>Automatic{certs?.current && !certs?.pinned_id ? ` — now: ${certs.current.name}` : " — the site's certificate, else the best match in the library"}</option>
          {(certs?.candidates || []).filter((c) => c.usable).map((c) => (
            <option key={c.id} value={c.id}>{c.name} · {c.domains.join(", ")}{c.days_left != null ? ` · ${c.days_left} days left` : ""}</option>))}
        </select>
        {initial?.id && certs && certs.candidates.length === 0 && (
          <span className="cs-sub">No certificate covers this name yet — issue one under Certificates (Let's Encrypt works once DNS points at the gateway).</span>)}
        {!initial?.id && <span className="cs-sub">Save first to pin a specific certificate; Automatic picks a valid one that covers the name.</span>}
      </div>
      <div className="wp-proxy-row">
        <ProxySwitch on={f.proxied} name={f.name || "this host"} onChange={(v) => setF({ ...f, proxied: v })} />
        <span className="cs-sub">{f.proxied ? "Served and protected by the WAF gateways; point its public DNS at a gateway address."
          : "Kept for inventory only; traffic goes straight to the origin, unprotected."}</span>
      </div>
      <div className="wf-modal-actions">
        <span className="cs-sub">{dirty ? "Unsaved changes" : ""}</span>
        <button type="button" className="cs-btn" onClick={onCancel} disabled={busy}>Cancel</button>
        <button type="submit" className="cs-btn cs-btn-primary" disabled={busy || !dirty}>{busy ? "Saving…" : "Save"}</button>
      </div>
    </form>
  );
}

const ACTION_TEXT = { add: "add", update: "update", unchanged: "no change", keep: "keep origin", skip: "skip" };

export function ImportPreview({ preview }) {
  return (
    <div className="cs-table-wrap wp-preview-tbl"><table className="cs-table">
      <thead><tr><th>Action</th><th>Name</th><th>Values (origins)</th><th>Proxy</th><th>Note</th></tr></thead>
      <tbody>{preview.map((p) => (
        <tr key={p.name}><td>{ACTION_TEXT[p.action] || p.action}</td><td>{p.name}</td>
          <td className="wo-mono">{(p.values || []).map((v) => `${v.type} ${v.content}`).join(", ") || "—"}</td>
          <td>{p.proxied ? "proxied" : "DNS only"}</td><td className="cs-sub">{p.note || ""}</td></tr>))}</tbody>
    </table></div>
  );
}

function ImportDialog({ onClose, onDone }) {
  const [text, setText] = useState("");
  const [zone, setZone] = useState("");
  const [proxiedDefault, setPD] = useState(false);
  const [preview, setPreview] = useState(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  const run = async (apply) => {
    setBusy(true); setErr(null);
    try {
      const r = await api.post("/waf/hosts/import", { text, apply, proxied_default: proxiedDefault, zone: zone.trim() || null }, { skipGlobalLoader: true });
      if (apply) onDone(r.data?.message); else setPreview(r.data?.data);
    } catch (e) { setErr(errText(e)); }
    finally { setBusy(false); }
  };
  const onFile = (ev) => { const f = ev.target.files?.[0]; if (f) f.text().then((t) => { setText(t); setPreview(null); }); };
  const writes = preview ? preview.preview.filter((p) => p.action === "add" || p.action === "update").length : 0;
  return (
    <div className="wf-modal-scrim" role="presentation" onClick={(e) => { if (e.target === e.currentTarget && !busy) onClose(); }}>
      <div className="wf-modal wf-modal-wide" role="dialog" aria-modal="true" aria-labelledby="wp-imp-t"
        onKeyDown={(e) => { if (e.key === "Escape" && !busy) onClose(); }}>
        <h2 id="wp-imp-t">Import records</h2>
        <p className="cs-lede">Paste a BIND zone file (GoDaddy, Hostinger, Cloudflare and most registrars can export one) or a CSV exported
          from this page. A, AAAA and CNAME records are imported; several records for one name become several origins. Values that are
          already a gateway address are not taken as origins. Nothing is written until you press Import.</p>
        {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
        <div className="wp-toolbar">
          <label className="cs-btn wo-file-btn"><LuUpload aria-hidden="true" /> Choose a file
            <input type="file" accept=".txt,.zone,.csv,.db" className="wo-file-input" onChange={onFile} /></label>
          <input aria-label="Zone (for @ and relative names)" placeholder="Zone, e.g. example.com (needed when the file has no $ORIGIN)"
            value={zone} onChange={(e) => { setZone(e.target.value); setPreview(null); }} />
        </div>
        <textarea aria-label="Zone or CSV text" rows={8} value={text} onChange={(e) => { setText(e.target.value); setPreview(null); }}
          placeholder={"$ORIGIN example.com.\n@     300  IN  A      203.0.113.5\nwww        IN  CNAME  example.com.\napp        IN  A      10.0.0.5   ; proxied"} />
        <label className="xdr-check"><input type="checkbox" checked={proxiedDefault} onChange={(e) => setPD(e.target.checked)} />
          Proxy every imported record through the WAF (otherwise only lines marked <code>; proxied</code> or <code>cf-proxied:true</code>)</label>
        {preview && (
          <div className="wp-preview">
            <b>{preview.counts?.add ?? preview.adds} to add · {preview.counts?.update ?? preview.updates} to update
              {preview.counts?.unchanged ? ` · ${preview.counts.unchanged} unchanged` : ""}{preview.errors.length ? ` · ${preview.errors.length} skipped` : ""}</b>
            <ImportPreview preview={preview.preview} />
            {preview.errors.map((e, i) => <div key={i} className="cs-sub wp-err">{e}</div>)}
          </div>
        )}
        <div className="wf-modal-actions">
          <button type="button" className="cs-btn" onClick={onClose} disabled={busy}>Cancel</button>
          <button type="button" className="cs-btn" onClick={() => run(false)} disabled={busy || !text.trim()}>Preview</button>
          <button type="button" className="cs-btn cs-btn-primary" onClick={() => run(true)} disabled={busy || !preview || writes === 0}>
            {busy ? "Importing…" : `Import ${preview ? writes : ""}`}</button>
        </div>
      </div>
    </div>
  );
}

/* Provider-agnostic: what to change at any registrar / DNS host. */
export function DnsGuide({ gatewayIps }) {
  const v4 = gatewayIps.filter((ip) => !ip.includes(":"));
  const v6 = gatewayIps.filter((ip) => ip.includes(":"));
  const gw = gatewayIps.length ? gatewayIps.join(", ") : "your gateway's public IP (set it under Gateways)";
  return (
    <details className="wp-guide">
      <summary>How to put a domain behind the WAF (any DNS provider)</summary>
      <ol>
        <li><b>Add the hostname here as Proxied</b> with the origin as content — the server your site runs on today (its current A record
          value, or the hostname of your hosting/PaaS as a CNAME). The gateway serves it on its next sync (≈10 s).</li>
        <li><b>Lower the TTL first</b> (optional, recommended): a day before switching, set the record's TTL at your DNS provider to 300 s
          (5 min) so a mistake can be undone quickly. GoDaddy's minimum is 600 s.</li>
        <li><b>Change the record at your DNS provider</b> (GoDaddy: My Products → DNS; Hostinger: Domains → DNS / Nameservers;
          Cloudflare: DNS → Records, set the cloud to grey "DNS only"; any other registrar: its DNS zone editor):
          <ul>
            <li>Set the <b>A</b> record for the name to <code>{v4.length ? v4.join(", ") : gw}</code>{v4.length > 1 ? " (one record per address)" : ""}.</li>
            <li>{v6.length ? <>Set the <b>AAAA</b> record to <code>{v6.join(", ")}</code>.</> : <>Delete any <b>AAAA</b> record for the name — otherwise IPv6 visitors skip the WAF.</>}</li>
            <li>A <b>CNAME</b> on the name must be replaced by the A record (a name cannot have both). For the zone apex (@) use A records.</li>
            <li>Do not leave the old origin IP in any other record that points to the same site (e.g. <code>direct.</code>, <code>origin.</code>) if you want it hidden.</li>
          </ul></li>
        <li><b>Verify:</b> press <b>Check DNS</b> here. "DNS points at the WAF" means every answer is a gateway address; old answers can be
          cached for the previous TTL.</li>
        <li><b>HTTPS:</b> once DNS points at the gateway, issue a certificate under <b>Certificates</b> (Let's Encrypt HTTP-01), or upload one /
          use a wildcard from the library. Until then the gateway serves HTTP only.</li>
        <li><b>Lock the origin</b> (recommended): allow ports 80/443 on the origin only from the gateway's address, so nobody can bypass the WAF.</li>
        <li>Afterwards raise the TTL again (e.g. 1 hour). To undo, set the A record back to the origin and switch the record to DNS only.</li>
      </ol>
      <p className="cs-sub">With a connected DNS provider below (GoDaddy, Hostinger, Cloudflare) RADIS can make step 3 for you, with a preview and a revert.</p>
    </details>
  );
}

function StateBox({ s }) {
  if (!s) return null;
  const good = s.code === "served" && s.dns?.status === "ok";
  return (
    <div className={`wp-state ${good ? "wp-state-ok" : s.code === "dns_only" ? "" : "wp-state-todo"}`}>
      <div>{good ? <LuCircleCheck aria-hidden="true" /> : null} {s.headline}</div>
      {s.dns && <div className={`cs-sub ${s.dns.status === "ok" ? "" : "wp-err"}`}>{s.dns.text}</div>}
      {s.https && <div className="cs-sub">{s.https.on ? <LuLock aria-hidden="true" /> : <LuLockOpen aria-hidden="true" />} {s.https.text}</div>}
      {s.actions?.length > 0 && s.code !== "dns_only" && (
        <ul className="wp-next">{s.actions.map((a, i) => <li key={i}>{a}</li>)}</ul>)}
    </div>
  );
}

export default function WafProxyTab({ onPolicy }) {
  const [data, setData] = useState({ records: [], gateway_addresses: [], public_ips: [], gateways: [], tags: [] });
  const [q, setQ] = useState("");
  const [filter, setFilter] = useState("all");   // all | proxied | dns | todo
  const [tag, setTag] = useState("");
  const [editing, setEditing] = useState(null);  // "new" | record
  const [importing, setImporting] = useState(false);
  const [confirmDel, setConfirmDel] = useState(null);
  const [backends, setBackends] = useState(null); // {id: site_id, hostname} → Backends panel (v8.9)
  const [busy, setBusy] = useState(false);
  const [checking, setChecking] = useState(false);
  const [msg, setMsg] = useState(null);
  const [err, setErr] = useState(null);
  const flash = (m) => { setMsg(m); setTimeout(() => setMsg(null), 9000); };

  const load = useCallback(async () => {
    try {
      const r = await api.get("/waf/hosts", { skipGlobalLoader: true });
      setData({ public_ips: [], gateways: [], ...(r.data?.data || {}) }); setErr(null);
    } catch (e) { setErr(errText(e)); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const todo = (r) => r.proxied && (r.state ? !(r.state.code === "served" && r.state.dns?.status === "ok") : BAD_DNS.includes(r.dns_status));
  const rows = useMemo(() => data.records.filter((r) =>
    (filter === "all" || (filter === "todo" ? todo(r) : (filter === "proxied") === !!r.proxied)) &&
    (!tag || (r.tags || []).includes(tag)) &&
    (!q || `${r.name} ${(r.values || []).map((v) => v.content).join(" ")} ${r.content} ${r.comment || ""} ${(r.tags || []).join(" ")}`.toLowerCase().includes(q.toLowerCase()))),
  [data, filter, tag, q]);

  const save = async (body) => {
    setBusy(true);
    try {
      const r = editing === "new"
        ? await api.post("/waf/hosts", body, { skipGlobalLoader: true })
        : await api.patch(`/waf/hosts/${editing.id}`, body, { skipGlobalLoader: true });
      flash(r.data?.message); setEditing(null); load();
    } finally { setBusy(false); }
  };
  const toggle = async (rec, proxied) => {
    try {
      const r = await api.patch(`/waf/hosts/${rec.id}`, { proxied }, { skipGlobalLoader: true });
      flash(r.data?.message); load();
    } catch (e) { setErr(errText(e)); }
  };
  const del = async (rec) => {
    setBusy(true);
    try {
      const r = await api.delete(`/waf/hosts/${rec.id}`, { skipGlobalLoader: true });
      flash(r.data?.message); setConfirmDel(null); load();
    } catch (e) { setErr(errText(e)); }
    finally { setBusy(false); }
  };
  const dnsCheck = async () => {
    setChecking(true);
    try {
      const r = await api.post("/waf/hosts/dns-check", null, { skipGlobalLoader: true });
      const s = r.data?.data?.summary || {};
      flash(`DNS checked: ${s.ok || 0} pointing at the WAF, ${(s.bypass || 0) + (s.partial || 0)} bypassing it, `
        + `${s.elsewhere || 0} pointing elsewhere, ${s.unresolved || 0} unresolved`);
      load();
    } catch (e) { setErr(errText(e)); }
    finally { setChecking(false); }
  };
  // the API needs the login token, so download through the API client (window.open would get 403)
  const exportAs = async (fmt) => {
    try {
      const r = await api.get("/waf/hosts/export", { params: { fmt }, responseType: "text", skipGlobalLoader: true });
      const blob = new Blob([r.data], { type: fmt === "csv" ? "text/csv" : "text/plain" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = fmt === "csv" ? "guardlynx-proxy.csv" : "guardlynx-proxy.zone";
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 2000);
    } catch (e) { setErr(errText(e)); }
  };

  const bypass = data.records.filter((r) => r.proxied && ["bypass", "partial"].includes(r.dns_status)).length;
  const pending = data.records.filter(todo).length;
  const gwLine = data.gateways.length
    ? data.gateways.map((g) => `${g.name} (${g.status}${g.public_ips?.length ? ` · ${g.public_ips.join(", ")}` : " · no public IP set"})`).join(", ")
    : "no gateway registered yet";
  return (
    <>
      {err && <div className="cs-msg cs-msg-err" role="alert">{String(err)}</div>}
      {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}

      <div className="cs-card">
        <div className="cs-row"><h2><LuCloud aria-hidden="true" /> Proxy records</h2>
          <span className="cs-sub">{data.records.length} record{data.records.length === 1 ? "" : "s"} · gateways: {gwLine}</span></div>
        <p className="cs-lede">Switch a hostname to <b>Proxied</b> and the WAF gateways serve it (policy, routing and certificates come from the
          site's Policy). Then point its public DNS at a gateway address. <b>DNS only</b> records are tracked but go straight to the origin.</p>
        {!data.public_ips.length && (
          <div className="cs-msg wp-msg-warn"><LuTriangleAlert aria-hidden="true" /> No gateway public IP is set — enter it under
            WAF → Gateways so this page can tell you which A record to create and check it.</div>)}
        {bypass > 0 && (
          <div className="cs-msg cs-msg-err"><LuTriangleAlert aria-hidden="true" /> {bypass} proxied host{bypass === 1 ? "" : "s"} still
            resolve{bypass === 1 ? "s" : ""} to the origin — attackers can bypass the WAF until the DNS is changed.</div>
        )}
        <DnsGuide gatewayIps={data.public_ips} />
        <div className="wp-toolbar">
          <input type="search" aria-label="Search records" placeholder="Search records" value={q} onChange={(e) => setQ(e.target.value)} />
          <div className="wo-seg" role="group" aria-label="Filter">
            {[["all", "All"], ["proxied", "Proxied"], ["dns", "DNS only"], ["todo", `Needs action${pending ? ` (${pending})` : ""}`]].map(([v, l]) => (
              <button key={v} type="button" className={filter === v ? "on" : ""} aria-pressed={filter === v} onClick={() => setFilter(v)}>{l}</button>))}
          </div>
          {data.tags.length > 0 && (
            <select aria-label="Tag" value={tag} onChange={(e) => setTag(e.target.value)}>
              <option value="">All tags</option>{data.tags.map((t) => <option key={t} value={t}>{t}</option>)}</select>
          )}
          <span className="wp-spacer" />
          <button type="button" className="cs-btn" onClick={dnsCheck} disabled={checking}><LuRefreshCw aria-hidden="true" /> {checking ? "Checking DNS…" : "Check DNS"}</button>
          <button type="button" className="cs-btn" onClick={() => setImporting(true)}><LuUpload aria-hidden="true" /> Import</button>
          <button type="button" className="cs-btn" onClick={() => exportAs("csv")} title="CSV"><LuDownload aria-hidden="true" /> Export CSV</button>
          <button type="button" className="cs-btn" onClick={() => exportAs("bind")} title="BIND zone file"><LuDownload aria-hidden="true" /> Zone file</button>
          <button type="button" className="cs-btn cs-btn-primary" onClick={() => setEditing("new")}><LuPlus aria-hidden="true" /> Add record</button>
        </div>

        {editing === "new" && <RecordForm title="Add record" onSave={save} onCancel={() => setEditing(null)} busy={busy} />}

        <div className="cs-table-wrap">
          <table className="cs-table wp-table">
            <thead><tr><th aria-label="warning" /><th>Name</th><th>Type</th><th>Content (origin)</th><th>Proxy status</th><th>TTL</th><th>Tags</th><th aria-label="actions" /></tr></thead>
            <tbody>
              {rows.map((r) => {
                const ds = DNS_STATUS[r.dns_status];
                const warn = r.proxied ? BAD_DNS.includes(r.dns_status) || (r.state && r.state.code !== "served") : false;
                const vals = r.values || [{ record_type: r.record_type, content: r.content }];
                return (
                  <React.Fragment key={r.id}>
                    <tr className={editing?.id === r.id ? "wp-editing" : ""}>
                      <td>{warn && <span className="wp-warn" title={r.state?.dns?.text || ds?.text} role="img" aria-label={r.state?.dns?.text || ds?.text}><LuTriangleAlert aria-hidden="true" /></span>}</td>
                      <td className="wp-name-cell"><strong>{r.name}</strong>
                        {r.wildcard && <span className="cs-badge wp-tag">wildcard</span>}
                        {r.comment && <div className="cs-sub">{r.comment}</div>}
                        {r.state ? <StateBox s={r.state} />
                          : ds && <div className={`cs-sub ${warn ? "wp-err" : ""}`}>{ds.text}{r.dns_answer?.length ? ` (${r.dns_answer.join(", ")})` : ""}</div>}
                      </td>
                      <td>{[...new Set(vals.map((v) => v.record_type))].join(" + ")}</td>
                      <td>{vals.map((v) => <div key={v.content} className="wo-mono">{v.content}</div>)}
                        <div className="cs-sub">{(r.origins || [r.origin]).join(", ")}</div></td>
                      <td><ProxySwitch on={r.proxied} name={r.name} onChange={(v) => toggle(r, v)} /></td>
                      <td>{TTLS.find(([v]) => v === r.ttl)?.[1] || r.ttl}</td>
                      <td>{(r.tags || []).length ? r.tags.map((t) => <span key={t} className="cs-badge wp-tag">{t}</span>) : <span className="cs-sub">—</span>}</td>
                      <td><div className="wo-actions">
                        <button type="button" className="cs-btn" onClick={() => setEditing(editing?.id === r.id ? null : r)}>Edit</button>
                        {r.site_id && onPolicy && <button type="button" className="cs-btn" onClick={() => onPolicy(r.site_id)}>Policy</button>}
                        {r.site_id && <button type="button" className="cs-btn" onClick={() => setBackends({ id: r.site_id, hostname: r.name, name: r.name })}>Backends</button>}
                        <button type="button" className="cs-btn cs-btn-danger" onClick={() => setConfirmDel(r)}>Delete</button>
                      </div></td>
                    </tr>
                    {editing?.id === r.id && (
                      <tr><td colSpan={8}><RecordForm title={`Edit ${r.name}`} initial={r} onSave={save} onCancel={() => setEditing(null)} busy={busy} /></td></tr>
                    )}
                  </React.Fragment>
                );
              })}
              {rows.length === 0 && <tr><td colSpan={8}><div className="cs-empty">{data.records.length ? "No records match." : "No records yet — add one, import your DNS zone, or connect your DNS provider below."}</div></td></tr>}
            </tbody>
          </table>
        </div>
      </div>

      <WafDnsProviders gatewayIps={data.public_ips} onImported={(m) => { flash(m); load(); }} />

      {importing && <ImportDialog onClose={() => setImporting(false)} onDone={(m) => { setImporting(false); flash(m); load(); }} />}
      {backends && <WafBackends site={backends} onClose={() => { setBackends(null); load(); }} />}
      {confirmDel && (
        <div className="wf-modal-scrim" role="presentation" onClick={(e) => { if (e.target === e.currentTarget) setConfirmDel(null); }}>
          <div className="wf-modal" role="dialog" aria-modal="true" aria-labelledby="wp-del-t">
            <h2 id="wp-del-t">Delete {confirmDel.name}?</h2>
            <p className="cs-lede">{confirmDel.site_id ? "The WAF gateways stop serving it on their next sync; its policy, routing and redirect rules are removed. Its attack history and certificates are kept."
              : "The record is removed from RADIS."} Nothing changes at your DNS provider — if public DNS points at the gateway, change it first.</p>
            <div className="wf-modal-actions">
              <button type="button" className="cs-btn" onClick={() => setConfirmDel(null)} disabled={busy}>Cancel</button>
              <button type="button" className="cs-btn cs-btn-danger" onClick={() => del(confirmDel)} disabled={busy}>{busy ? "Deleting…" : "Delete"}</button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
