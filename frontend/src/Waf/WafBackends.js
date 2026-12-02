/* WAF → Backends of a hostname (v8.9). Full-screen panel opened from the site table
   ("Routing") and the Proxy tab ("Backends"):
     * the domain's backends (default pool) and the pools its routes use — origins (IP or
       domain, http/https, port, weight, backup, down, max_fails/fail_timeout), balancing
       method, active health check, live origin health per gateway, request share and 5xx
       rate (last 5 min), failover order;
     * named backend groups shared by several hostnames (a pool links to one);
     * the routing rules (first match wins) and the "where does it go?" simulator;
     * Test: a gateway fetches the hostname through its own nginx and names the origin.
   Explicit Save / Cancel everywhere; destructive actions confirm in the page. */
import React, { useCallback, useEffect, useRef, useState } from "react";
import { LuX, LuPlus, LuTrash2, LuRoute, LuServer, LuPencil, LuHeartPulse, LuLayers, LuPlay, LuRefreshCw } from "react-icons/lu";

import api from "../api/api";
import "./WafOps.css";
import "./WafOpsViews.css";
import BackButton from "../components/PageHeader/BackButton";
import Drawer from "../components/Drawer/Drawer";
import { describeMatch, describeAction, RouteForm, Simulator } from "./WafRouteRules";

const err = (e) => e?.response?.data?.detail || e?.message || String(e);
const REFRESH_MS = 10000;
export const STATE_TONE = { up: "wo-ok", down: "wo-bad", partial: "wo-warn", unknown: "" };
export const STATE_LABEL = { up: "up", down: "down", partial: "partly down", unknown: "no probe" };
const HEALTH_BLANK = { enabled: false, path: "/", interval_s: 10, timeout_s: 3, expected: "200-399", rise: 2, fall: 3, host: "" };
const SERVER_BLANK = { url: "", weight: 1, backup: false, enabled: true, max_fails: "", fail_timeout_s: "" };

/** "weight 2 · backup · down · 5 fails / 10 s" */
export function describeServer(s) {
  const bits = [`weight ${s.weight}`];
  if (s.backup) bits.push("backup");
  if (!s.enabled) bits.push("down (disabled)");
  if (s.max_fails != null || s.fail_timeout_s != null) bits.push(`${s.max_fails ?? "pool"} fails / ${s.fail_timeout_s ?? "pool"} s`);
  if (!s.is_ip) bits.push("DNS name");
  return bits.join(" · ");
}

function Confirm({ text, action, onYes, onNo }) {
  return (
    <div className="wv-confirm" role="alertdialog" aria-label="Confirm">
      <span>{text}</span>
      <button type="button" className="cs-btn cs-btn-danger" onClick={onYes}>{action}</button>
      <button type="button" className="cs-btn" onClick={onNo}>Cancel</button>
    </div>
  );
}

/* ── shared editor body for pools and backend groups ────────────────────────── */
function serversToForm(servers) {
  return (servers || []).map((s) => ({ url: s.url, weight: s.weight ?? 1, backup: !!s.backup, enabled: s.enabled !== false,
    max_fails: s.max_fails ?? "", fail_timeout_s: s.fail_timeout_s ?? "" }));
}
function serversFromForm(list) {
  return list.filter((s) => s.url.trim()).map((s) => {
    const o = { url: s.url.trim(), weight: Number(s.weight) || 1, backup: !!s.backup, enabled: !!s.enabled };
    if (s.max_fails !== "") o.max_fails = Number(s.max_fails);
    if (s.fail_timeout_s !== "") o.fail_timeout_s = Number(s.fail_timeout_s);
    return o;
  });
}

export function BackendFields({ f, setF, lbMethods, idp }) {
  const https = f.servers.some((s) => /^https:\/\//i.test(s.url.trim()) || /:(443|8443)$/.test(s.url.trim()));
  const setSrv = (i, patch) => setF({ ...f, servers: f.servers.map((s, j) => (j === i ? { ...s, ...patch } : s)) });
  const noBackup = ["ip_hash", "sticky_cookie", "random"].includes(f.lb_method);
  const h = f.health;
  const setH = (p) => setF({ ...f, health: { ...h, ...p } });
  return (
    <>
      <div className="cs-field"><label>Origins — IP or domain, with http:// or https:// and port</label>
        <div className="wo-servers wb-servers">
          <div className="wb-server-head cs-sub"><span>origin</span><span>weight</span><span>fails</span><span>for (s)</span><span /></div>
          {f.servers.map((s, i) => (
            <div key={i} className="wo-server wb-server">
              <input aria-label={`Backend ${i + 1}`} value={s.url} placeholder="https://10.20.0.21:8443  or  http://app01.bank.local:8080"
                onChange={(e) => setSrv(i, { url: e.target.value })} />
              <input type="number" min="1" max="100" aria-label={`Weight ${i + 1}`} title="weight" value={s.weight}
                onChange={(e) => setSrv(i, { weight: e.target.value })} />
              <input type="number" min="0" max="100" aria-label={`Max fails ${i + 1}`} title="max_fails (empty = pool setting)" placeholder="pool" value={s.max_fails}
                onChange={(e) => setSrv(i, { max_fails: e.target.value })} />
              <input type="number" min="1" max="3600" aria-label={`Fail timeout ${i + 1}`} title="fail_timeout seconds (empty = pool setting)" placeholder="pool" value={s.fail_timeout_s}
                onChange={(e) => setSrv(i, { fail_timeout_s: e.target.value })} />
              <span className="wb-flags">
                <label className="wo-mini" title={noBackup ? "backup servers are not possible with hash / random balancing" : "used only when every primary is down"}>
                  <input type="checkbox" checked={s.backup} disabled={noBackup} onChange={(e) => setSrv(i, { backup: e.target.checked })} />backup</label>
                <label className="wo-mini" title="unchecked = marked down, receives no traffic"><input type="checkbox" checked={s.enabled} onChange={(e) => setSrv(i, { enabled: e.target.checked })} />on</label>
                <button type="button" className="wo-x" aria-label={`Remove backend ${i + 1}`} disabled={f.servers.length === 1}
                  onClick={() => setF({ ...f, servers: f.servers.filter((_, j) => j !== i) })}><LuX aria-hidden="true" /></button>
              </span>
            </div>
          ))}
        </div>
        <button type="button" className="cs-btn" onClick={() => setF({ ...f, servers: [...f.servers, { ...SERVER_BLANK }] })}>
          <LuPlus aria-hidden="true" /> Add origin</button>
        <p className="wo-hint">No scheme given → http (https for ports 443/8443). All origins of one set share http or https.
          "fails / for" = nginx max_fails / fail_timeout per origin (empty = the set's defaults below). Domain names are resolved when the gateway loads its configuration.</p>
      </div>
      <div className="wo-grid2">
        <div className="cs-field"><label htmlFor={`${idp}-lb`}>Load balancing</label>
          <select id={`${idp}-lb`} value={f.lb_method} onChange={(e) => setF({ ...f, lb_method: e.target.value })}>
            {lbMethods.map((m) => <option key={m.id} value={m.id}>{m.label}</option>)}</select>
          {noBackup && <span className="wo-hint">hash / random balancing: nginx does not allow backup origins</span>}</div>
        <div className="cs-field"><label htmlFor={`${idp}-hh`}>Host header sent to the origin</label>
          <select id={`${idp}-hh`} value={f.host_header} onChange={(e) => setF({ ...f, host_header: e.target.value })}>
            <option value="client">Visitor's host (preserve)</option><option value="backend">Origin's own name</option>
            <option value="custom">Custom…</option></select></div>
      </div>
      {f.host_header === "custom" && (
        <div className="cs-field"><label htmlFor={`${idp}-hhv`}>Custom Host header</label>
          <input id={`${idp}-hhv`} value={f.host_header_value} onChange={(e) => setF({ ...f, host_header_value: e.target.value })} placeholder="internal.bank.local" /></div>
      )}
      {https && (
        <div className="wo-grid2">
          <label className="wo-check"><input type="checkbox" checked={f.verify_origin_cert} onChange={(e) => setF({ ...f, verify_origin_cert: e.target.checked })} />
            Verify the origin's TLS certificate</label>
          <div className="cs-field"><label htmlFor={`${idp}-sni`}>SNI name (optional)</label>
            <input id={`${idp}-sni`} value={f.sni_name} onChange={(e) => setF({ ...f, sni_name: e.target.value })} placeholder="defaults to the origin's domain" /></div>
        </div>
      )}
      <div className="wo-grid3">
        <div className="cs-field"><label htmlFor={`${idp}-mf`}>Default: mark down after N failures</label>
          <input id={`${idp}-mf`} type="number" min="0" value={f.max_fails} onChange={(e) => setF({ ...f, max_fails: Number(e.target.value) })} /></div>
        <div className="cs-field"><label htmlFor={`${idp}-ft`}>…for (seconds)</label>
          <input id={`${idp}-ft`} type="number" min="1" value={f.fail_timeout_s} onChange={(e) => setF({ ...f, fail_timeout_s: Number(e.target.value) })} /></div>
        <div className="cs-field"><label htmlFor={`${idp}-ct`}>Connect / read timeout (s)</label>
          <span className="wb-two"><input type="number" min="1" aria-label="Connect timeout" value={f.connect_timeout_s} onChange={(e) => setF({ ...f, connect_timeout_s: Number(e.target.value) })} />
            <input id={`${idp}-ct`} type="number" min="1" aria-label="Read timeout" value={f.read_timeout_s} onChange={(e) => setF({ ...f, read_timeout_s: Number(e.target.value) })} /></span></div>
      </div>
      <fieldset className="wb-health">
        <legend><LuHeartPulse aria-hidden="true" /> Active health check
          <label className="wo-check"><input type="checkbox" checked={h.enabled} onChange={(e) => setH({ enabled: e.target.checked })} /> enabled</label></legend>
        <p className="wo-hint">The gateway agent requests this path on every origin; after <b>fall</b> consecutive failures the origin is marked down
          on that gateway (nginx stops sending it traffic), after <b>rise</b> successes it is back. Needs gateway 8.9; nginx's passive
          checks (max_fails) stay in place either way.</p>
        {h.enabled && (
          <div className="wo-grid3">
            <div className="cs-field"><label htmlFor={`${idp}-hp`}>Path</label><input id={`${idp}-hp`} value={h.path} onChange={(e) => setH({ path: e.target.value })} placeholder="/health" /></div>
            <div className="cs-field"><label htmlFor={`${idp}-hi`}>Every (s)</label><input id={`${idp}-hi`} type="number" min="2" max="3600" value={h.interval_s} onChange={(e) => setH({ interval_s: Number(e.target.value) })} /></div>
            <div className="cs-field"><label htmlFor={`${idp}-ht`}>Timeout (s)</label><input id={`${idp}-ht`} type="number" min="1" max="60" value={h.timeout_s} onChange={(e) => setH({ timeout_s: Number(e.target.value) })} /></div>
            <div className="cs-field"><label htmlFor={`${idp}-he`}>Expected status</label><input id={`${idp}-he`} value={h.expected} onChange={(e) => setH({ expected: e.target.value })} placeholder="200-399" /></div>
            <div className="cs-field"><label htmlFor={`${idp}-hr`}>Rise / fall</label>
              <span className="wb-two"><input type="number" min="1" max="10" aria-label="Rise" value={h.rise} onChange={(e) => setH({ rise: Number(e.target.value) })} />
                <input id={`${idp}-hr`} type="number" min="1" max="10" aria-label="Fall" value={h.fall} onChange={(e) => setH({ fall: Number(e.target.value) })} /></span></div>
            <div className="cs-field"><label htmlFor={`${idp}-hh2`}>Host header for the probe</label><input id={`${idp}-hh2`} value={h.host || ""} onChange={(e) => setH({ host: e.target.value })} placeholder="defaults to the origin / custom Host" /></div>
          </div>
        )}
      </fieldset>
    </>
  );
}

const blankForm = (src) => ({
  name: src?.name || "", servers: src?.servers?.length ? serversToForm(src.servers) : [{ ...SERVER_BLANK }],
  lb_method: src?.lb_method || "round_robin", host_header: src?.host_header || "client", host_header_value: src?.host_header_value || "",
  verify_origin_cert: !!src?.verify_origin_cert, sni_name: src?.sni_name || "", max_fails: src?.max_fails ?? 3, fail_timeout_s: src?.fail_timeout_s ?? 30,
  connect_timeout_s: src?.connect_timeout_s ?? 5, read_timeout_s: src?.read_timeout_s ?? 60,
  health: { ...HEALTH_BLANK, ...(src?.health || {}), host: src?.health?.host || "" },
});
const formBody = (f) => ({
  servers: serversFromForm(f.servers), lb_method: f.lb_method, host_header: f.host_header, host_header_value: f.host_header_value,
  verify_origin_cert: f.verify_origin_cert, sni_name: f.sni_name, max_fails: f.max_fails, fail_timeout_s: f.fail_timeout_s,
  connect_timeout_s: f.connect_timeout_s, read_timeout_s: f.read_timeout_s, health: { ...f.health, host: f.health.host || null },
});

/* ── origins table (live health, share, errors) ─────────────────────────────── */
export function OriginsTable({ servers, probing }) {
  if (!servers?.length) return <div className="cs-msg cs-msg-err">No origins — requests routed here get 502. Edit to add one.</div>;
  return (
    <div className="cs-table-wrap"><table className="cs-table wb-origins">
      <thead><tr><th>Origin</th><th>Health</th><th>Share (5 min)</th><th>5xx</th><th>Upstream</th></tr></thead>
      <tbody>{servers.map((s) => {
        const bad = (s.probes || []).filter((p) => p.up === false);
        return (
          <tr key={s.url} className={s.enabled ? "" : "wo-row-dim"}>
            <td><span className="wo-mono">{s.url}</span><div className="cs-sub">{describeServer(s)}</div></td>
            <td><span className={`wo-pill ${STATE_TONE[s.state] || ""}`}>{STATE_LABEL[s.state] || s.state}</span>
              {s.probe_latency_ms != null && <span className="cs-sub"> {s.probe_latency_ms} ms</span>}
              {s.down_on?.length > 0 && <div className="cs-sub">down on {s.down_on.join(", ")}</div>}
              {bad.map((p) => <div key={p.gateway} className="cs-sub wo-wrap" title={p.error}>{p.gateway}: {p.error || "down"}</div>)}
              {s.state === "up" && s.up_on?.length > 0 && <div className="cs-sub">{s.up_on.length} gateway{s.up_on.length > 1 ? "s" : ""} ok</div>}
              {s.state === "unknown" && <div className="cs-sub">{probing ? "no health check on this set" : "needs gateway 8.9"}</div>}</td>
            <td>{s.share_pct != null ? <span className="wb-share"><span className="wf-bar-track"><span className="wf-bar-fill" style={{ width: `${s.share_pct}%` }} /></span>{s.share_pct}%</span> : <span className="cs-sub">—</span>}
              {s.requests_5m ? <div className="cs-sub">{s.requests_5m.toLocaleString()} req</div> : null}</td>
            <td className={s.error_rate_pct ? "wf-danger" : ""}>{s.error_rate_pct != null ? `${s.error_rate_pct}%` : "—"}</td>
            <td className="cs-sub">{s.avg_upstream_ms != null ? `${s.avg_upstream_ms} ms` : "—"}</td>
          </tr>);
      })}</tbody>
    </table></div>
  );
}

/* ── one pool ───────────────────────────────────────────────────────────────── */
function PoolCard({ pool, siteId, groups, lbMethods, probing, onSaved, onDelete, startOpen }) {
  const [open, setOpen] = useState(!pool || !!startOpen);
  const [f, setF] = useState(() => blankForm(pool ? (pool.backend_group_id ? { ...pool.own, name: pool.name, host_header: pool.host_header,
    max_fails: pool.max_fails, fail_timeout_s: pool.fail_timeout_s, connect_timeout_s: pool.connect_timeout_s, read_timeout_s: pool.read_timeout_s } : pool) : null));
  const [link, setLink] = useState(pool?.backend_group_id || 0);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const idp = `p${pool?.id || "new"}`;

  const save = async (ev) => {
    ev.preventDefault();
    setBusy(true); setError(null);
    const body = { ...formBody(f), backend_group_id: Number(link) || 0 };
    if (Number(link) && !body.servers.length) delete body.servers;
    if (!pool) body.name = f.name.trim();
    else if (!pool.is_default && f.name.trim() !== pool.name) body.name = f.name.trim();
    try {
      if (pool) await api.patch(`/waf/pools/${pool.id}`, body, { skipGlobalLoader: true });
      else await api.post(`/waf/sites/${siteId}/pools`, body, { skipGlobalLoader: true });
      setOpen(false); onSaved();
    } catch (e) { setError(err(e)); }
    finally { setBusy(false); }
  };

  if (pool && !open) {
    return (
      <div className="wo-pool wb-pool">
        <div className="wo-pool-head">
          <LuServer aria-hidden="true" /><b>{pool.is_default ? "Backends of this domain" : pool.name}</b>
          {pool.is_default && <span className="cs-sub">(pool “default”)</span>}
          <span className={`wo-pill ${pool.scheme === "https" ? "wo-ok" : ""}`}>{pool.scheme}</span>
          <span className="cs-sub">{pool.lb_label || pool.lb_method}</span>
          {pool.backend_group && <span className="wo-pill wo-info" title="origins, method and health check come from this shared backend group"><LuLayers aria-hidden="true" /> shared: {pool.backend_group}</span>}
          {pool.backend_group_missing && <span className="wo-pill wo-bad">shared group deleted — own origins used</span>}
          {pool.health?.enabled && <span className="wo-pill wo-ok" title={`GET ${pool.health.path} every ${pool.health.interval_s} s, expect ${pool.health.expected}, fall ${pool.health.fall} / rise ${pool.health.rise}`}><LuHeartPulse aria-hidden="true" /> health {pool.health.path}</span>}
          <span style={{ marginLeft: "auto" }} className="wo-actions">
            <button type="button" className="cs-btn" onClick={() => setOpen(true)}><LuPencil aria-hidden="true" /> Edit</button>
            {!pool.is_default && <button type="button" className="cs-btn cs-btn-danger" onClick={() => onDelete(pool)}>Delete</button>}
          </span>
        </div>
        <OriginsTable servers={pool.servers} probing={probing} />
        <div className="cs-sub">Failover order: {pool.failover_order?.join(" → ") || "—"}</div>
        <span className="cs-sub">Host header: {pool.host_header === "custom" ? pool.host_header_value : pool.host_header === "client" ? "visitor's (preserved)" : "origin's own"}
          {pool.scheme === "https" ? ` · origin cert ${pool.verify_origin_cert ? "verified" : "not verified"}${pool.sni_name ? ` · SNI ${pool.sni_name}` : ""}` : ""}
          {pool.used_by_routes?.length ? ` · used by route${pool.used_by_routes.length > 1 ? "s" : ""} ${pool.used_by_routes.map((r) => r.name + (r.canary ? " (canary)" : "")).join(", ")}` : pool.is_default ? "" : " · no route uses this pool yet"}</span>
      </div>
    );
  }
  return (
    <form className="wo-pool wo-form" onSubmit={save} aria-label={pool ? `Edit pool ${pool.name}` : "New backend pool"}>
      <div className="wo-pool-head"><LuServer aria-hidden="true" /><b>{pool ? `Edit ${pool.is_default ? "the backends of this domain" : pool.name}` : "New backend pool"}</b></div>
      {error && <div className="cs-msg cs-msg-err">{error}</div>}
      {!pool?.is_default && (
        <div className="cs-field"><label htmlFor={`${idp}-name`}>Pool name</label>
          <input id={`${idp}-name`} required value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="core-api" /></div>
      )}
      <div className="cs-field"><label htmlFor={`${idp}-link`}>Use a shared backend group</label>
        <select id={`${idp}-link`} value={link} onChange={(e) => setLink(e.target.value)}>
          <option value={0}>— own origins (below) —</option>
          {groups.map((g) => <option key={g.id} value={g.id}>{g.name} ({g.servers} origin{g.servers === 1 ? "" : "s"}, {g.lb_method.replace("_", " ")})</option>)}
        </select>
        <span className="wo-hint">A shared group's origins, balancing method and health check apply to every hostname that uses it; its own settings below are kept but not used while linked.</span></div>
      {!Number(link) && <BackendFields f={f} setF={setF} lbMethods={lbMethods} idp={idp} />}
      <div className="wo-actions">
        <button type="submit" className="cs-btn cs-btn-primary" disabled={busy}>{pool ? "Save pool" : "Create pool"}</button>
        <button type="button" className="cs-btn" onClick={() => (pool ? setOpen(false) : onSaved(true))}>Cancel</button>
      </div>
    </form>
  );
}

/* ── shared backend groups ──────────────────────────────────────────────────── */
export function BackendGroupEditor({ group, lbMethods, onSaved, onClose }) {
  const [f, setF] = useState(() => blankForm(group));
  const [description, setDescription] = useState(group?.description || "");
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const save = async (e) => {
    e.preventDefault(); setBusy(true); setError(null);
    const body = { ...formBody(f), name: f.name.trim(), description };
    try {
      if (group) await api.patch(`/waf/backend-groups/${group.id}`, body, { skipGlobalLoader: true });
      else await api.post("/waf/backend-groups", body, { skipGlobalLoader: true });
      onSaved();
    } catch (x) { setError(err(x)); setBusy(false); }
  };
  return (
    <Drawer className="wo-drawer" label={group ? `Edit backend group ${group.name}` : "New backend group"} onClose={onClose} closeOnScrim={false} width="xl">
      <form className="wo-form" onSubmit={save} aria-label={group ? `Edit backend group ${group.name}` : "New backend group"}>
        <div className="cs-row"><h2><LuLayers aria-hidden="true" /> {group ? `Backend group “${group.name}”` : "New shared backend group"}</h2></div>
        <p className="wo-hint">A named set of origins any number of hostnames can use: link it from a hostname's Backends panel. Edits here reach every linked hostname on the gateways' next sync.</p>
        {error && <div className="cs-msg cs-msg-err">{error}</div>}
        <div className="wo-grid2">
          <div className="cs-field"><label htmlFor="bg-name">Group name</label>
            <input id="bg-name" required pattern="[A-Za-z0-9 _.\-]{1,80}" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="core-banking" /></div>
          <div className="cs-field"><label htmlFor="bg-desc">Description</label>
            <input id="bg-desc" value={description} onChange={(e) => setDescription(e.target.value)} placeholder="app servers DC1" /></div>
        </div>
        <BackendFields f={f} setF={setF} lbMethods={lbMethods} idp="bg" />
        <div className="wo-actions">
          <button type="submit" className="cs-btn cs-btn-primary" disabled={busy}>{group ? "Save group" : "Create group"}</button>
          <button type="button" className="cs-btn" onClick={onClose}>Cancel</button>
        </div>
      </form>
    </Drawer>
  );
}

function SharedGroups({ groups, lbMethods, probing, onChanged }) {
  const [editing, setEditing] = useState(null);     // "new" | group
  const [confirm, setConfirm] = useState(null);
  const [error, setError] = useState(null);
  const del = async (g) => {
    setConfirm(null);
    try { await api.delete(`/waf/backend-groups/${g.id}`, { skipGlobalLoader: true }); setError(null); onChanged(); } catch (e) { setError(err(e)); }
  };
  return (
    <div className="cs-card">
      <div className="cs-row"><h3><LuLayers aria-hidden="true" /> Shared backend groups <span className="cs-sub">— reusable across hostnames</span></h3>
        <button type="button" className="cs-btn" onClick={() => setEditing("new")}><LuPlus aria-hidden="true" /> New group</button></div>
      {error && <div className="cs-msg cs-msg-err">{error}</div>}
      {confirm && <Confirm text={`Delete backend group “${confirm.name}”?`} action="Delete group" onYes={() => del(confirm)} onNo={() => setConfirm(null)} />}
      {groups.length === 0 && <div className="cs-empty">No shared group yet. Create one when several hostnames use the same origin servers — one edit then updates all of them.</div>}
      {groups.map((g) => (
        <div key={g.id} className="wo-pool wb-pool">
          <div className="wo-pool-head"><b>{g.name}</b><span className="cs-sub">{g.lb_label}</span>
            {g.health?.enabled && <span className="wo-pill wo-ok"><LuHeartPulse aria-hidden="true" /> health {g.health.path}</span>}
            <span className="cs-sub">{g.used_by.length ? `used by ${g.used_by.map((u) => u.hostname || `site ${u.site_id}`).join(", ")}` : "not used yet"}</span>
            <span style={{ marginLeft: "auto" }} className="wo-actions">
              <button type="button" className="cs-btn" onClick={() => setEditing(g)}><LuPencil aria-hidden="true" /> Edit</button>
              <button type="button" className="cs-btn cs-btn-danger" aria-label={`Delete group ${g.name}`} disabled={g.used_by.length > 0}
                title={g.used_by.length ? "unlink it from every hostname first" : ""} onClick={() => setConfirm(g)}><LuTrash2 aria-hidden="true" /></button>
            </span></div>
          {g.description && <div className="cs-sub">{g.description}</div>}
          <OriginsTable servers={g.servers} probing={probing} />
        </div>
      ))}
      {editing && <BackendGroupEditor group={editing === "new" ? null : editing} lbMethods={lbMethods}
        onSaved={() => { setEditing(null); onChanged(); }} onClose={() => setEditing(null)} />}
    </div>
  );
}

/* ── test through a gateway ─────────────────────────────────────────────────── */
export function GatewayTest({ site, gateways, hostnames }) {
  const [f, setF] = useState({ path: "/", host: hostnames?.[0] || site.hostname, gateway_id: "" });
  const [state, setState] = useState(null);      // {phase: waiting|done|error, ...}
  const timer = useRef(null);
  useEffect(() => () => clearTimeout(timer.current), []);
  const capable = (gateways || []).filter((g) => g.status === "online" && g.supports?.commands);

  const poll = (gid, cid, tries) => {
    timer.current = setTimeout(async () => {
      try {
        const r = await api.get(`/waf/admin/nodes/${gid}/commands`, { skipGlobalLoader: true });
        const hit = (r.data?.data?.results || []).find((x) => x.id === cid);
        if (hit) { setState({ phase: "done", ...hit }); return; }
        if (tries <= 0) { setState({ phase: "error", error: "the gateway did not answer within 60 s — is it online and syncing?" }); return; }
        poll(gid, cid, tries - 1);
      } catch (e) { setState({ phase: "error", error: err(e) }); }
    }, 3000);
  };
  const run = async (ev) => {
    ev.preventDefault();
    setState({ phase: "queue" });
    try {
      const r = await api.post(`/waf/sites/${site.id}/backends/test`, { path: f.path, host: f.host, gateway_id: Number(f.gateway_id) || null }, { skipGlobalLoader: true });
      const d = r.data?.data;
      setState({ phase: "waiting", gateway: d.gateway.name, message: r.data?.message });
      poll(d.gateway.id, d.command.id, 20);
    } catch (e) { setState({ phase: "error", error: err(e) }); }
  };
  const res = state?.result;
  return (
    <form className="cs-card wo-form" onSubmit={run} aria-label="Test through a gateway">
      <h3><LuPlay aria-hidden="true" /> Test through the gateway</h3>
      <p className="wo-hint">A gateway requests the hostname through its own nginx (policy, routing and balancing included) and reports the status, the time and the origin that answered.</p>
      <div className="wo-grid3">
        <div className="cs-field"><label htmlFor="gt-host">Hostname</label>
          <select id="gt-host" value={f.host} onChange={(e) => setF({ ...f, host: e.target.value })}>{(hostnames || [site.hostname]).map((h) => <option key={h}>{h}</option>)}</select></div>
        <div className="cs-field"><label htmlFor="gt-path">Path</label><input id="gt-path" value={f.path} onChange={(e) => setF({ ...f, path: e.target.value })} placeholder="/api/health" /></div>
        <div className="cs-field"><label htmlFor="gt-gw">Gateway</label>
          <select id="gt-gw" value={f.gateway_id} onChange={(e) => setF({ ...f, gateway_id: e.target.value })}>
            <option value="">first online 8.9 node</option>{capable.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}</select></div>
      </div>
      <button type="submit" className="cs-btn cs-btn-primary" disabled={!capable.length || state?.phase === "waiting" || state?.phase === "queue"}>Fetch through gateway</button>
      {!capable.length && <span className="wo-hint">Needs an online gateway running 8.9 (sudo bash update-gateway.sh).</span>}
      {state?.phase === "waiting" && <div className="cs-msg" role="status">Waiting for {state.gateway} — it picks the request up on its next sync (≤ 10 s)…</div>}
      {state?.phase === "error" && <div className="cs-msg cs-msg-err">{state.error}</div>}
      {state?.phase === "done" && (
        <div className="wo-sim-res" aria-live="polite">
          <dl className="wo-kv">
            <dt>Result</dt><dd>{state.ok ? <span className="wo-pill wo-ok">reached</span> : <span className="wo-pill wo-bad">failed</span>} {state.output}</dd>
            {res?.status != null && <><dt>Status</dt><dd>HTTP {res.status}{res.location ? ` → ${res.location}` : ""}</dd></>}
            {res?.upstream && <><dt>Origin</dt><dd className="wo-mono">{res.upstream}{res.upstream_status ? ` (HTTP ${res.upstream_status}, ${res.urt || "?"} s)` : ""}</dd></>}
            {res?.route && <><dt>Route</dt><dd>{res.route}</dd></>}
            {res?.hit && <><dt>WAF hit</dt><dd>{res.hit}</dd></>}
            {res?.body_head && <><dt>Body</dt><dd className="wo-mono wo-wrap">{res.body_head.slice(0, 160)}</dd></>}
          </dl>
        </div>
      )}
    </form>
  );
}

/* ── the panel ──────────────────────────────────────────────────────────────── */
export default function WafBackends({ site, onClose }) {
  const [d, setD] = useState(null);
  const [error, setError] = useState(null);
  const [editing, setEditing] = useState(null);       // "new" | route
  const [newPool, setNewPool] = useState(false);
  const [confirm, setConfirm] = useState(null);
  const [msg, setMsg] = useState(null);

  const load = useCallback(async () => {
    try {
      const r = await api.get(`/waf/sites/${site.id}/backends`, { skipGlobalLoader: true });
      setD(r.data?.data); setError(null);
    } catch (e) { setError(err(e)); }
  }, [site.id]);
  useEffect(() => { load(); const t = setInterval(load, REFRESH_MS); return () => clearInterval(t); }, [load]);
  useEffect(() => {
    const k = (e) => { if (e.key === "Escape" && !editing && !newPool) onClose(); };
    window.addEventListener("keydown", k); return () => window.removeEventListener("keydown", k);
  }, [onClose, editing, newPool]);

  const call = async (fn, okMsg) => { setConfirm(null); try { await fn(); setError(null); if (okMsg) setMsg(okMsg); await load(); } catch (e) { setError(err(e)); } };
  const move = (idx, dir) => {
    const ids = d.routes.map((r) => r.id);
    const j = idx + dir;
    [ids[idx], ids[j]] = [ids[j], ids[idx]];
    call(() => api.post(`/waf/sites/${site.id}/routes/reorder`, { ids }, { skipGlobalLoader: true }));
  };
  const pools = d?.pools || [];
  const def = pools.find((p) => p.is_default);
  const probing = (d?.probing_gateways || []).length > 0;
  const lbMethods = d?.lb_methods || [{ id: "round_robin", label: "round robin (weighted)" }, { id: "least_conn", label: "least connections" },
    { id: "ip_hash", label: "sticky by client IP (ip_hash)" }, { id: "sticky_cookie", label: "sticky by cookie" }, { id: "random", label: "random (two choices)" }];
  const groups = d?.backend_groups || [];
  const [fullGroups, setFullGroups] = useState([]);
  const loadGroups = useCallback(() => api.get("/waf/backend-groups", { skipGlobalLoader: true })
    .then((r) => setFullGroups(Array.isArray(r.data?.data) ? r.data.data : [])).catch(() => {}), []);
  useEffect(() => { loadGroups(); }, [loadGroups]);

  return (
    <div className="wo-full" role="dialog" aria-modal="true" aria-label={`Backends for ${site.hostname}`}>
      <div className="wo-full-head">
        <BackButton onBack={onClose} />
        <div><span className="cs-sub">Backends &amp; routing</span><strong><LuRoute aria-hidden="true" /> {site.name && site.name !== site.hostname ? `${site.name} — ` : ""}{site.hostname}</strong>
          {d?.hostnames?.length > 1 && <span className="cs-sub">also serves {d.hostnames.slice(1).join(", ")}</span>}</div>
        <span className="cs-sub">Changes reach the gateways on their next sync (≈10 s)</span>
        <button type="button" className="cs-btn" onClick={load}><LuRefreshCw aria-hidden="true" /> Refresh</button>
        <button type="button" className="wo-close" aria-label="Close" onClick={onClose}><LuX aria-hidden="true" /></button>
      </div>
      <div className="wo-full-body wb-body">
        <div className="wo-col">
          {error && <div className="cs-msg cs-msg-err">{error}</div>}
          {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
          {(d?.hints || []).map((h) => <div key={h} className="cs-msg wv-warn">{h}</div>)}
          <div className="cs-card">
            <div className="cs-row"><h3>Backends <span className="cs-sub">— origins, balancing, health</span></h3>
              <button type="button" className="cs-btn" onClick={() => setNewPool(true)} disabled={newPool}><LuPlus aria-hidden="true" /> Add pool</button></div>
            {confirm && <Confirm text={confirm.text} action={confirm.action} onYes={confirm.run} onNo={() => setConfirm(null)} />}
            {!d ? <div className="cs-empty">Loading…</div> : (
              <>
                {newPool && <PoolCard siteId={site.id} groups={groups} lbMethods={lbMethods} probing={probing} onSaved={(cancel) => { setNewPool(false); if (!cancel) load(); }} />}
                {pools.map((p) => <PoolCard key={`${p.id}-${p.backend_group_id}-${JSON.stringify(p.own?.servers || p.servers)}`} pool={p} siteId={site.id} groups={groups}
                  lbMethods={lbMethods} probing={probing} onSaved={load}
                  onDelete={(x) => setConfirm({ text: `Delete pool “${x.name}”?`, action: "Delete pool",
                    run: () => call(() => api.delete(`/waf/pools/${x.id}`, { skipGlobalLoader: true }), `pool ${x.name} deleted`) })} />)}
              </>
            )}
          </div>
          <SharedGroups groups={fullGroups} lbMethods={lbMethods} probing={probing} onChanged={() => { loadGroups(); load(); }} />
        </div>
        <div className="wo-col">
          <div className="cs-card">
            <div className="cs-row"><h3>Routing rules <span className="cs-sub">— first match wins</span></h3>
              <button type="button" className="cs-btn cs-btn-primary" onClick={() => setEditing("new")} disabled={!d || !!editing}><LuPlus aria-hidden="true" /> Add route</button></div>
            {editing && <RouteForm route={editing === "new" ? null : editing} pools={pools} siteId={site.id}
              onDone={(saved) => { setEditing(null); if (saved) load(); }} />}
            <ol className="wo-routes">
              {(d?.routes || []).map((r, i) => (
                <li key={r.id} className={`wo-route ${r.enabled ? "" : "off"}`}>
                  <span className="wo-updown">
                    <button type="button" aria-label={`Move ${r.name} up`} disabled={i === 0} onClick={() => move(i, -1)}>▲</button>
                    <button type="button" aria-label={`Move ${r.name} down`} disabled={i === d.routes.length - 1} onClick={() => move(i, 1)}>▼</button>
                  </span>
                  <input type="checkbox" aria-label={`Enable ${r.name}`} checked={r.enabled}
                    onChange={(e) => call(() => api.patch(`/waf/routes/${r.id}`, { enabled: e.target.checked }, { skipGlobalLoader: true }))} />
                  <span className="wo-route-main"><b>{i + 1}. {r.name}</b>
                    <span className="wo-route-sum">{describeMatch(r.match)}<span className="wo-arrow">→</span>{describeAction(r, pools)}</span></span>
                  <span className="wo-actions">
                    <button type="button" className="cs-btn" onClick={() => setEditing(r)} aria-label={`Edit ${r.name}`}><LuPencil aria-hidden="true" /></button>
                    <button type="button" className="cs-btn cs-btn-danger" aria-label={`Delete ${r.name}`}
                      onClick={() => setConfirm({ text: `Delete route “${r.name}”?`, action: "Delete route",
                        run: () => call(() => api.delete(`/waf/routes/${r.id}`, { skipGlobalLoader: true }), `route ${r.name} deleted`) })}><LuTrash2 aria-hidden="true" /></button>
                  </span>
                </li>
              ))}
              <li className="wo-route wo-default">
                <span className="wo-route-n">∗</span><span />
                <span className="wo-route-main"><b>Everything else</b>
                  <span className="wo-route-sum">every request no rule matched<span className="wo-arrow">→</span>forward to the domain's backends ({def?.backend_group ? `shared group ${def.backend_group}` : def?.name || "default"})
                    {def && def.servers.length === 0 ? " (no origins yet!)" : ""}</span></span><span />
              </li>
            </ol>
          </div>
          {d && <Simulator siteId={site.id} />}
          {d && <GatewayTest site={site} gateways={d.gateways} hostnames={d.hostnames} />}
        </div>
      </div>
    </div>
  );
}
