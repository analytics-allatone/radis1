import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  LuShieldCheck, LuRefreshCw, LuPlus, LuPencil, LuTrash2, LuPlay, LuFlaskConical, LuLink, LuSend,
} from "react-icons/lu";

import api from "../api/api";
import Drawer, { DrawerFooter } from "../components/Drawer/Drawer";
import useMe from "../hooks/useMe";
import useUrlFilters from "../hooks/useUrlFilters";
import { formatDateTime, formatAgo } from "../utils/timezone";
import { StatePill } from "./IntegrationsPage";
import "./Antivirus.css";

const CAP_LABEL = {
  detections: "detections", block_hash: "block hash", block_ip: "block IP", block_domain: "block domain",
  block_url: "block URL", unblock: "remove indicators", isolate: "isolate host", scan: "scan",
  quarantine: "quarantine", exclusions: "exclusions", policies: "policies", hosts: "hosts",
};
const SEV = { 1: "info", 2: "low", 3: "medium", 4: "high", 5: "critical" };
const SEV_CLS = { 1: "", 2: "", 3: "cs-badge-warning", 4: "cs-badge-danger", 5: "cs-badge-danger" };
const PAGE_SIZE = 50;
const REFRESH_MS = 30_000;

export const when = (iso) => (iso ? formatDateTime(iso) : "—");
export const ago = (iso) => (iso ? formatAgo(iso) : "never");
const errText = (e) => e?.response?.data?.detail || e?.message || "request failed";

/** One connector's card: state, capabilities, what the vendor cannot do, Test / Sync / Edit / Delete. */
function ConnectorCard({ c, vendor, canAdmin, canOperate, busy, onTest, onSync, onEdit, onToggle, onDelete }) {
  const [confirm, setConfirm] = useState(false);
  const [showUnsupported, setShowUnsupported] = useState(false);
  const unsupported = Object.values(c.unsupported || {});
  return (
    <article className="cs-card av-card" data-testid={`av-connector-${c.id}`} aria-label={c.name}>
      <header className="av-card-head">
        <div>
          <h3>{c.name}</h3>
          <span className="cs-sub">{c.label}{vendor?.family ? ` · ${vendor.family}` : ""}</span>
        </div>
        <StatePill state={c.state} label={c.state === "off" ? "Disabled" : c.state === "warn" ? "Not tested" : undefined} />
      </header>
      {c.error && <div className="cs-msg cs-msg-err av-err" role="alert">{c.error}</div>}
      <div className="av-caps" aria-label="Capabilities">
        {(c.caps || []).map((k) => <span key={k} className="av-cap">{CAP_LABEL[k] || k}</span>)}
      </div>
      {unsupported.length > 0 && (
        <div className="av-unsupported">
          <button type="button" className="ipd-link av-link" onClick={() => setShowUnsupported((v) => !v)} aria-expanded={showUnsupported}>
            {showUnsupported ? "Hide" : "Show"} what this vendor cannot do ({unsupported.length})
          </button>
          {showUnsupported && <ul>{unsupported.map((u) => <li key={u}>{u}</li>)}</ul>}
        </div>
      )}
      <dl className="av-facts">
        <div><dt>Last test</dt><dd>{c.last_test ? `${c.last_test_ok ? "ok" : "failed"} · ${ago(c.last_test)}` : "never"}</dd></div>
        <div><dt>Last sync</dt><dd>{c.last_sync ? `${ago(c.last_sync)} · ${c.last_sync_count} read` : "never"}</dd></div>
        <div><dt>Detections</dt><dd>{c.detections}</dd></div>
        <div><dt>Push blocks</dt><dd>{c.config?.push_blocks === false ? "off" : "on"} · every {c.config?.sync_minutes || 10} min</dd></div>
      </dl>
      <footer className="av-card-foot">
        {confirm ? (
          <>
            <span className="cs-sub">{`Delete ${c.name} and its synced detections? Indicators already at the vendor stay there.`}</span>
            <button type="button" className="cs-btn" onClick={() => setConfirm(false)}>Cancel</button>
            <button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={() => onDelete(c)} aria-label={`Confirm delete ${c.name}`}>Delete</button>
          </>
        ) : (
          <>
            {canAdmin && <button type="button" className="cs-btn" disabled={busy} onClick={() => onTest(c)} aria-label={`Test ${c.name}`}><LuFlaskConical aria-hidden="true" /> Test</button>}
            {canOperate && <button type="button" className="cs-btn" disabled={busy || !c.enabled} onClick={() => onSync(c)} aria-label={`Sync ${c.name}`}><LuPlay aria-hidden="true" /> Sync now</button>}
            {canAdmin && <button type="button" className="cs-btn" disabled={busy} onClick={() => onEdit(c)} aria-label={`Edit ${c.name}`}><LuPencil aria-hidden="true" /> Edit</button>}
            {canAdmin && <button type="button" className="cs-btn" disabled={busy} onClick={() => onToggle(c)}>{c.enabled ? "Disable" : "Enable"}</button>}
            {canAdmin && <button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={() => setConfirm(true)} aria-label={`Delete ${c.name}`}><LuTrash2 aria-hidden="true" /> Delete</button>}
          </>
        )}
      </footer>
    </article>
  );
}

/** Add / edit drawer: vendor, name, credentials (never shown back), options, push / sync. Explicit Save / Cancel. */
function ConnectorDrawer({ vendors, agents, existing, onClose, onSaved }) {
  const [vendorKey, setVendorKey] = useState(existing?.vendor || vendors[0]?.vendor || "");
  const vendor = vendors.find((v) => v.vendor === vendorKey);
  const [name, setName] = useState(existing?.name || "");
  const [creds, setCreds] = useState({});
  const [cfg, setCfg] = useState(() => ({ push_blocks: true, sync_minutes: 10, ...(existing?.config || {}) }));
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (!existing && vendor) {
      const defaults = {};
      (vendor.options || []).forEach((o) => { if (o.default !== undefined && o.default !== "") defaults[o.key] = o.default; });
      setCfg((c) => ({ push_blocks: true, sync_minutes: 10, ...defaults, ...c }));
    }
  }, [vendorKey, existing, vendor]);

  const save = async () => {
    setBusy(true); setErr(null);
    try {
      const body = { name: name.trim(), config: cfg };
      const filled = Object.fromEntries(Object.entries(creds).filter(([, v]) => String(v || "").trim()));
      if (existing) {
        if (Object.keys(filled).length) body.credentials = filled;
        const r = await api.patch(`/av/connectors/${existing.id}`, body, { skipGlobalLoader: true });
        onSaved(r.data?.message);
      } else {
        const r = await api.post("/av/connectors", { ...body, vendor: vendorKey, credentials: filled }, { skipGlobalLoader: true });
        onSaved(r.data?.message);
      }
    } catch (e) { setErr(errText(e)); } finally { setBusy(false); }
  };
  const field = (o) => {
    const id = `av-opt-${o.key}`;
    if (o.type === "bool") {
      return <label key={o.key} className="xdr-check"><input type="checkbox" checked={cfg[o.key] !== false && cfg[o.key] !== undefined ? !!cfg[o.key] : false} onChange={(e) => setCfg({ ...cfg, [o.key]: e.target.checked })} /> {o.label}</label>;
    }
    if (o.type === "select") {
      return (
        <div key={o.key} className="cs-field"><label htmlFor={id}>{o.label}</label>
          <select id={id} value={cfg[o.key] ?? o.default ?? ""} onChange={(e) => setCfg({ ...cfg, [o.key]: e.target.value })}>
            {(o.choices || []).map((ch) => <option key={ch} value={ch}>{ch}</option>)}
          </select></div>
      );
    }
    if (o.type === "agents") {
      const sel = new Set(cfg[o.key] || []);
      return (
        <fieldset key={o.key} className="av-agents"><legend className="cs-sub">{o.label}</legend>
          {agents.length === 0 ? <span className="cs-sub">No Windows agent enrolled yet — every Windows agent will be covered once enrolled.</span> :
            agents.map((a) => (
              <label key={a} className="xdr-check"><input type="checkbox" checked={sel.has(a)} onChange={(e) => {
                const n = new Set(sel); if (e.target.checked) n.add(a); else n.delete(a); setCfg({ ...cfg, [o.key]: [...n] });
              }} /> {a}</label>
            ))}
        </fieldset>
      );
    }
    return (
      <div key={o.key} className="cs-field"><label htmlFor={id}>{o.label}</label>
        <input id={id} type={o.type === "number" ? "number" : "text"} value={cfg[o.key] ?? ""} placeholder={o.default !== undefined ? String(o.default) : ""}
          onChange={(e) => setCfg({ ...cfg, [o.key]: e.target.value })} /></div>
    );
  };
  return (
    <Drawer onClose={onClose} title={existing ? `Edit ${existing.name}` : "Add antivirus connector"} subtitle={vendor?.summary} width="wide"
      className="av-drawer" footer={false}>
      <form className="av-form" onSubmit={(e) => { e.preventDefault(); save(); }}>
        {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
        {!existing && (
          <div className="cs-field"><label htmlFor="av-vendor">Vendor</label>
            <select id="av-vendor" value={vendorKey} onChange={(e) => { setVendorKey(e.target.value); setCreds({}); setCfg({ push_blocks: true, sync_minutes: 10 }); }}>
              {vendors.map((v) => <option key={v.vendor} value={v.vendor}>{v.label}</option>)}
            </select></div>
        )}
        <div className="cs-field"><label htmlFor="av-name">Name</label>
          <input id="av-name" value={name} onChange={(e) => setName(e.target.value)} placeholder={vendor?.label} required /></div>
        {vendor?.needs && <p className="cs-sub av-needs"><strong>You need:</strong> {vendor.needs}. <a href={vendor.docs} target="_blank" rel="noopener noreferrer">Vendor documentation ↗</a></p>}
        {(vendor?.fields || []).length > 0 && (
          <fieldset className="av-fieldset"><legend>Credentials {existing ? <span className="cs-sub">(leave empty to keep the stored value · {existing.credential_hint || "set"})</span> : null}</legend>
            {vendor.fields.map((f) => (
              <div key={f.key} className="cs-field"><label htmlFor={`av-cred-${f.key}`}>{f.label}{f.optional ? " (optional)" : ""}</label>
                <input id={`av-cred-${f.key}`} type={f.secret ? "password" : "text"} autoComplete="off" value={creds[f.key] || ""}
                  onChange={(e) => setCreds({ ...creds, [f.key]: e.target.value })} required={!existing && !f.optional} /></div>
            ))}
          </fieldset>
        )}
        {(vendor?.options || []).length > 0 && <fieldset className="av-fieldset"><legend>Options</legend>{vendor.options.map(field)}</fieldset>}
        <fieldset className="av-fieldset"><legend>RADIS</legend>
          <label className="xdr-check"><input type="checkbox" checked={cfg.push_blocks !== false} onChange={(e) => setCfg({ ...cfg, push_blocks: e.target.checked })} />
            Also push RADIS blocks (software hashes, IPs) to this vendor</label>
          <div className="cs-field"><label htmlFor="av-sync">Sync detections every (minutes)</label>
            <input id="av-sync" type="number" min={1} max={1440} value={cfg.sync_minutes ?? 10} onChange={(e) => setCfg({ ...cfg, sync_minutes: e.target.value })} /></div>
        </fieldset>
        {vendor && Object.keys(vendor.unsupported || {}).length > 0 && (
          <div className="av-unsupported"><strong className="cs-sub">Not available through this vendor's API:</strong>
            <ul>{Object.values(vendor.unsupported).map((u) => <li key={u}>{u}</li>)}</ul></div>
        )}
        <DrawerFooter onClose={onClose} closeLabel="Cancel">
          <button type="submit" className="cs-btn cs-btn-primary" disabled={busy || !name.trim()}>{busy ? "Saving…" : existing ? "Save" : "Save connector"}</button>
        </DrawerFooter>
      </form>
    </Drawer>
  );
}

/** AV hosts of one connector with their matched agent and a manual override. */
function HostMapping({ connectors, maps, canOperate, onChanged, flash, setErr }) {
  const [cid, setCid] = useState("");
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(false);
  const [pick, setPick] = useState({});
  const load = useCallback(async (id) => {
    if (!id) { setData(null); return; }
    setLoading(true);
    try { const r = await api.get(`/av/connectors/${id}/hosts`, { skipGlobalLoader: true }); setData(r.data?.data); setErr(null); }
    catch (e) { setErr(errText(e)); setData(null); } finally { setLoading(false); }
  }, [setErr]);
  useEffect(() => { load(cid); }, [cid, load]);
  const save = async (h) => {
    const agent = pick[h.id];
    if (!agent) return;
    try {
      const r = await api.put("/av/hosts/map", { connector_id: Number(cid), av_host_id: h.id, av_hostname: h.hostname, agent_name: agent }, { skipGlobalLoader: true });
      flash(r.data?.message); onChanged(); load(cid);
    } catch (e) { setErr(errText(e)); }
  };
  const unmap = async (m) => {
    try { await api.delete(`/av/hosts/map/${m.id}`, { skipGlobalLoader: true }); flash("mapping removed"); onChanged(); if (cid) load(cid); }
    catch (e) { setErr(errText(e)); }
  };
  return (
    <section className="cs-card" aria-labelledby="av-hosts-h">
      <div className="cs-row">
        <h2 id="av-hosts-h"><LuLink aria-hidden="true" /> AV hosts → RADIS-Agents</h2>
        <div className="cs-filters">
          <select aria-label="Connector" value={cid} onChange={(e) => setCid(e.target.value)}>
            <option value="">Choose a connector…</option>
            {connectors.filter((c) => c.enabled && (c.caps || []).includes("hosts")).map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
          </select>
          {cid && <button type="button" className="cs-btn" onClick={() => load(cid)} disabled={loading}><LuRefreshCw aria-hidden="true" /> Reload</button>}
        </div>
      </div>
      <p className="cs-lede">Hosts are matched to agents by manual map, then hostname (short name, any case), then MAC address. Map a host by hand when the vendor names it differently.</p>
      {maps.length > 0 && (
        <div className="av-maps">
          {maps.map((m) => (
            <span key={m.id} className="av-map">{m.av_hostname || m.av_host_id} → <strong>{m.agent_name}</strong> <span className="cs-sub">({m.connector})</span>
              {canOperate && <button type="button" className="ipd-link av-link" onClick={() => unmap(m)} aria-label={`Remove mapping of ${m.av_hostname || m.av_host_id}`}>remove</button>}</span>
          ))}
        </div>
      )}
      {!cid ? <div className="cs-empty">Choose a connector to list the hosts it knows.</div> : loading && !data ? <p className="cs-sub">Loading hosts…</p> : data && (
        data.hosts.length === 0 ? <div className="cs-empty">The vendor lists no host for this connector.</div> : (
          <div className="cs-table-wrap">
            <table className="cs-table">
              <thead><tr><th>AV host</th><th>OS</th><th>Addresses</th><th>Last seen</th><th>RADIS-Agent</th><th aria-label="actions" /></tr></thead>
              <tbody>
                {data.hosts.map((h) => (
                  <tr key={h.id}>
                    <td><strong>{h.hostname || h.id}</strong><div className="cs-sub">{h.id}{h.isolated ? " · isolated" : ""}</div></td>
                    <td className="cs-sub">{h.os || "—"}</td>
                    <td className="cs-sub">{[h.mac, ...(h.ips || [])].filter(Boolean).join(" · ") || "—"}</td>
                    <td className="cs-sub">{h.last_seen ? ago(h.last_seen) : "—"}</td>
                    <td>{h.agent_name ? <>{h.agent_name} <span className="cs-sub">({h.mapped ? "manual" : "auto"})</span></> : <span className="cs-badge cs-badge-warning">no match</span>}</td>
                    <td className="xdr-row-actions">
                      {canOperate && (
                        <>
                          <select aria-label={`Map ${h.hostname || h.id} to agent`} value={pick[h.id] || ""} onChange={(e) => setPick({ ...pick, [h.id]: e.target.value })}>
                            <option value="">map to…</option>
                            {(data.agents || []).map((a) => <option key={a} value={a}>{a}</option>)}
                          </select>
                          <button type="button" className="cs-btn" disabled={!pick[h.id]} onClick={() => save(h)}>Save</button>
                        </>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )
      )}
    </section>
  );
}

/**
 * Integrations → Antivirus (v9.1): one card per connector (Microsoft Defender on the agents
 * or Defender for Endpoint, CrowdStrike Falcon, Trend Vision One, Sophos Central, Kaspersky
 * Security Center, ESET PROTECT) with add / edit / Test / Sync / Delete, the synced detections
 * with filters (selection in the URL), the AV host → agent mapping and a manual indicator push.
 */
export default function Antivirus() {
  const role = useMe()?.role || null;
  const canAdmin = role === "super_admin" || role === "admin";
  const canOperate = canAdmin || role === "analyst";
  const [f, setF] = useUrlFilters({ av_conn: "", av_q: "", av_sev: "", av_hours: 168, av_page: 1 });
  const [vendors, setVendors] = useState([]);
  const [connectors, setConnectors] = useState(null);
  const [maps, setMaps] = useState([]);
  const [dets, setDets] = useState(null);
  const [agents, setAgents] = useState([]);
  const [err, setErr] = useState(null);
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState(false);
  const [drawer, setDrawer] = useState(null);                  // "new" | connector
  const [q, setQ] = useState(f.av_q);
  const [push, setPush] = useState({ kind: "hash", value: "", open: false, results: null });

  const flash = (m) => { setMsg(m); setTimeout(() => setMsg(null), 8000); };

  const loadBase = useCallback(async () => {
    try {
      const [v, c, m] = await Promise.all([
        api.get("/av/vendors", { skipGlobalLoader: true }), api.get("/av/connectors", { skipGlobalLoader: true }),
        api.get("/av/hosts/map", { skipGlobalLoader: true })]);
      const arr = (x) => (Array.isArray(x?.data?.data) ? x.data.data : []);
      setVendors(arr(v)); setConnectors(arr(c)); setMaps(arr(m)); setErr(null);
    } catch (e) { setErr(errText(e)); }
  }, []);
  const loadDets = useCallback(async () => {
    try {
      const params = { page: f.av_page, page_size: PAGE_SIZE, hours: f.av_hours };
      if (f.av_conn) params.connector_id = f.av_conn;
      if (f.av_q) params.q = f.av_q;
      if (f.av_sev) params.severity = f.av_sev;
      const r = await api.get("/av/detections", { params, skipGlobalLoader: true });
      const d = r.data?.data;
      setDets(d && Array.isArray(d.items) ? d : { items: [], total: 0, page: 1, pages: 1, by_severity: {} });
    } catch (e) { setErr(errText(e)); }
  }, [f.av_page, f.av_hours, f.av_conn, f.av_q, f.av_sev]);
  useEffect(() => { loadBase(); const t = setInterval(loadBase, REFRESH_MS); return () => clearInterval(t); }, [loadBase]);
  useEffect(() => { loadDets(); }, [loadDets]);
  useEffect(() => {
    if (!canAdmin) return;
    api.get("/get-agents", { skipGlobalLoader: true }).then((r) => {
      const rows = r.data?.data?.agents || [];
      setAgents(rows.filter((a) => /win/i.test(a.os || "")).map((a) => a.agent_name).filter(Boolean));
    }).catch(() => setAgents([]));
  }, [canAdmin]);

  const run = async (fn) => {
    setBusy(true); setErr(null);
    try { const r = await fn(); if (r?.data?.message) flash(r.data.message); await loadBase(); return r; }
    catch (e) { setErr(errText(e)); return null; } finally { setBusy(false); }
  };
  const test = (c) => run(() => api.post(`/av/connectors/${c.id}/test`, {}, { skipGlobalLoader: true }));
  const sync = async (c) => { const r = await run(() => api.post(`/av/connectors/${c.id}/sync`, {}, { skipGlobalLoader: true })); if (r) loadDets(); };
  const toggle = (c) => run(() => api.patch(`/av/connectors/${c.id}`, { enabled: !c.enabled }, { skipGlobalLoader: true }));
  const del = async (c) => { const r = await run(() => api.delete(`/av/connectors/${c.id}`, { skipGlobalLoader: true })); if (r) loadDets(); };
  const doPush = async () => {
    setBusy(true); setErr(null);
    try {
      const r = await api.post("/av/push", { kind: push.kind, value: push.value.trim() }, { skipGlobalLoader: true });
      setPush({ ...push, results: r.data?.data?.results || [] }); flash(r.data?.message);
    } catch (e) { setErr(errText(e)); } finally { setBusy(false); }
  };
  const onSearch = (v) => { setQ(v); clearTimeout(onSearch.t); onSearch.t = setTimeout(() => setF({ av_q: v, av_page: 1 }, { replace: true }), 300); };

  const byVendor = useMemo(() => Object.fromEntries(vendors.map((v) => [v.vendor, v])), [vendors]);
  const total = dets?.total ?? 0;
  const pages = dets?.pages ?? 1;

  return (
    <section className="av-section" id="antivirus" aria-labelledby="av-h">
      <header className="cs-head">
        <div>
          <h2 id="av-h"><LuShieldCheck aria-hidden="true" /> Antivirus / EDR</h2>
          <p className="cs-lede">Connect the antivirus the endpoints run: RADIS reads its detections (SOC alerts AV-DETECTION), pushes
            every block it makes (software hashes, IPs) to the vendors that can enforce it, and isolates or scans a host from the agent page.</p>
        </div>
        <div className="cs-filters">
          <button type="button" className="cs-btn" onClick={() => { loadBase(); loadDets(); }} disabled={busy}><LuRefreshCw aria-hidden="true" /> Refresh</button>
          {canOperate && <button type="button" className="cs-btn" onClick={() => setPush({ ...push, open: !push.open })}><LuSend aria-hidden="true" /> Push an indicator</button>}
          {canAdmin && <button type="button" className="cs-btn cs-btn-primary" onClick={() => setDrawer("new")}><LuPlus aria-hidden="true" /> Add connector</button>}
        </div>
      </header>
      {err && <div className="cs-msg cs-msg-err" role="alert">{String(err)}</div>}
      {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}

      {push.open && (
        <div className="cs-card av-push">
          <div className="cs-filters">
            <select aria-label="Indicator kind" value={push.kind} onChange={(e) => setPush({ ...push, kind: e.target.value })}>
              <option value="hash">sha256</option><option value="ip">IP address</option><option value="domain">domain</option><option value="url">URL</option>
            </select>
            <input aria-label="Indicator value" value={push.value} onChange={(e) => setPush({ ...push, value: e.target.value })} placeholder="value to block at every connector that supports it" className="av-push-input" />
            <button type="button" className="cs-btn cs-btn-danger" disabled={busy || !push.value.trim()} onClick={doPush}>Push now</button>
            <button type="button" className="cs-btn" onClick={() => setPush({ ...push, open: false, results: null })}>Close</button>
          </div>
          {push.results && (
            <ul className="av-results">
              {push.results.length === 0 && <li className="cs-sub">No enabled connector supports this kind.</li>}
              {push.results.map((r) => <li key={r.connector_id}><strong>{r.name}</strong>: {r.ok ? "✓ accepted" : r.ok === null ? `— ${r.error}` : `✗ ${r.error}`}</li>)}
            </ul>
          )}
        </div>
      )}

      {connectors === null ? <p className="cs-sub">Loading…</p> : connectors.length === 0 ? (
        <div className="cs-empty">No antivirus connected yet. Add Microsoft Defender (through the endpoint agents — no account needed — or Defender for
          Endpoint), CrowdStrike Falcon, SentinelOne Singularity, Trend Vision One, Sophos Central, Kaspersky Security Center or ESET PROTECT with “Add connector”.</div>
      ) : (
        <div className="av-grid">
          {connectors.map((c) => (
            <ConnectorCard key={c.id} c={c} vendor={byVendor[c.vendor]} canAdmin={canAdmin} canOperate={canOperate} busy={busy}
              onTest={test} onSync={sync} onEdit={(x) => setDrawer(x)} onToggle={toggle} onDelete={del} />
          ))}
        </div>
      )}

      <section className="cs-card" aria-labelledby="av-dets-h">
        <div className="cs-row">
          <h2 id="av-dets-h">Detections</h2>
          <span className="cs-sub">{dets ? `${total} in the last ${f.av_hours >= 24 ? `${Math.round(f.av_hours / 24)} day(s)` : `${f.av_hours} h`}` : ""}</span>
        </div>
        <div className="cs-filters">
          <input type="search" value={q} onChange={(e) => onSearch(e.target.value)} placeholder="Search threat, file, host, user, hash…" aria-label="Search detections" />
          <select aria-label="Connector filter" value={f.av_conn} onChange={(e) => setF({ av_conn: e.target.value, av_page: 1 })}>
            <option value="">All connectors</option>
            {(connectors || []).map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
          </select>
          <select aria-label="Minimum severity" value={f.av_sev} onChange={(e) => setF({ av_sev: e.target.value, av_page: 1 })}>
            <option value="">Any severity</option>
            {[5, 4, 3, 2].map((s) => <option key={s} value={s}>{SEV[s]} and above</option>)}
          </select>
          <select aria-label="Time range" value={f.av_hours} onChange={(e) => setF({ av_hours: Number(e.target.value), av_page: 1 })}>
            <option value={24}>last 24 h</option><option value={168}>last 7 days</option><option value={720}>last 30 days</option><option value={2160}>last 90 days</option>
          </select>
        </div>
        {!dets ? <p className="cs-sub">Loading…</p> : dets.items.length === 0 ? (
          <div className="cs-empty">{connectors && connectors.length === 0 ? "Detections appear here once a connector is added and synced." :
            total === 0 && !f.av_q && !f.av_sev && !f.av_conn ? "No detection synced in this period — press Sync now on a connector, or widen the time range." :
              "No detection matches these filters."}</div>
        ) : (
          <div className="cs-table-wrap">
            <table className="cs-table av-dets">
              <thead><tr><th>When</th><th>Severity</th><th>Threat</th><th>Host / agent</th><th>File</th><th>User</th><th>Action</th><th>Vendor</th></tr></thead>
              <tbody>
                {dets.items.map((d) => (
                  <tr key={d.id}>
                    <td className="cs-sub av-ts" title={when(d.ts)}>{ago(d.ts)}</td>
                    <td><span className={`cs-badge ${SEV_CLS[d.severity] || ""}`}>{SEV[d.severity] || d.severity}</span></td>
                    <td><strong>{d.threat || "—"}</strong>{d.hash && <div className="cs-sub av-hash" title={d.hash}>{d.hash.slice(0, 16)}…</div>}</td>
                    <td>{d.host || "—"}{d.agent_name ? <div className="cs-sub">agent {d.agent_name}</div> : <div className="cs-sub">no agent matched</div>}</td>
                    <td className="cs-sub av-file">{d.file || "—"}</td>
                    <td className="cs-sub">{d.user || "—"}</td>
                    <td className="cs-sub">{[d.action, d.status].filter(Boolean).join(" · ") || "—"}</td>
                    <td className="cs-sub">{d.vendor_label}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {pages > 1 && (
          <div className="cs-pager">
            <button type="button" className="cs-btn" disabled={f.av_page <= 1} onClick={() => setF({ av_page: f.av_page - 1 })}>Previous</button>
            <span>page {f.av_page} of {pages}</span>
            <button type="button" className="cs-btn" disabled={f.av_page >= pages} onClick={() => setF({ av_page: f.av_page + 1 })}>Next</button>
          </div>
        )}
      </section>

      {connectors && connectors.length > 0 && (
        <HostMapping connectors={connectors} maps={maps} canOperate={canOperate} onChanged={loadBase} flash={flash} setErr={setErr} />
      )}

      {drawer && (
        <ConnectorDrawer vendors={vendors} agents={agents} existing={drawer === "new" ? null : drawer} onClose={() => setDrawer(null)}
          onSaved={(m) => { setDrawer(null); flash(m); loadBase(); }} />
      )}
    </section>
  );
}
