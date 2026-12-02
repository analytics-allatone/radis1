import React, { useCallback, useEffect, useState } from "react";
import { LuPlus, LuRefreshCw, LuX, LuServerCog, LuFileCode, LuNetwork, LuDownload, LuPencil, LuTrash2, LuScrollText } from "react-icons/lu";

import api from "../api/api";
import { copyText } from "../utils/clipboard";
import WafConfigWarnings from "./WafConfigWarnings";
import "./WafOps.css";
import Drawer from "../components/Drawer/Drawer";
import BackButton from "../components/PageHeader/BackButton";
import useUrlFilters from "../hooks/useUrlFilters";
import { FixText } from "./WafLogs";
import { NodeRestart, NodeRemote, NodeOpsButtons, GatewayUpdates } from "./WafNodeOps";   // v9.13.0
import "./WafOpsViews.css";
import "./WafLogs.css";

const err = (e) => e?.response?.data?.detail || e?.message || String(e);
export const ago = (iso) => {
  if (!iso) return "never";
  const s = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000));
  return s < 60 ? `${s}s ago` : s < 3600 ? `${Math.round(s / 60)} min ago` : s < 172800 ? `${Math.round(s / 3600)} h ago` : `${Math.round(s / 86400)} d ago`;
};
export const GW_TONE = { online: "wo-ok", pending: "wo-info", error: "wo-bad", offline: "wo-warn" };
export const GROUP_TONE = { healthy: "wo-ok", degraded: "wo-warn", down: "wo-bad", empty: "wo-info" };
const SYNC_LABEL = { in_sync: "current", behind: "update pending", failing: "failing", unknown: "—" };
const SYNC_TONE = { in_sync: "wo-ok", behind: "wo-warn", failing: "wo-bad" };
const MODE_LABEL = { active_passive: "Active-passive (virtual IP)", active_active: "Active-active (DNS / load balancer)" };

function Copyable({ label, text }) {
  const [ok, setOk] = useState(false);
  return (
    <div className="cs-field">
      <div className="cs-row"><label>{label}</label>
        <button type="button" className="wo-copy" onClick={async () => { if (await copyText(text)) { setOk(true); setTimeout(() => setOk(false), 1200); } }}>
          {ok ? "copied" : "copy"}</button></div>
      <pre className="wo-pre">{text}</pre>
    </div>
  );
}

function Secret({ data, onClose }) {
  const compose = `# in the RADIS folder (.env):\nWAF_GATEWAY_TOKEN=${data.token}\n\ndocker compose --profile waf up -d --build`;
  const separate = `# on the gateway server, inside the copied "gateway" folder:\nsudo bash setup-waf.sh --url ${data.control_url} --token ${data.token}`;
  const ha = `# HA pair (active-passive): on BOTH nodes, same virtual IP / router id / password\nexport WAF_HA_AUTH_PASS='<8 chars>'\nsudo -E bash setup-waf.sh --url ${data.control_url} --token <this node's token> \\\n  --ha-vip 203.0.113.10/24 --ha-priority 150 --ha-peer <other node IP>   # 100 on the standby`;
  return (
    <Drawer className="wo-drawer" label="Gateway token" onClose={onClose} closeOnScrim={false}>
        <div className="cs-row"><h2>Gateway “{data.name}” registered</h2>
          <button type="button" className="wo-close" aria-label="Close" onClick={onClose}><LuX aria-hidden="true" /></button></div>
        <div className="wo-secret">
          <b>Copy the token now — it is shown only once.</b>
          <span className="wo-hint">If it is lost, use “Rotate token” to issue a new one (the old one stops working).</span>
        </div>
        <Copyable label="Gateway token" text={data.token} />
        <h3>Option A — pilot on the RADIS server</h3>
        <p className="wo-hint">Runs the gateway next to RADIS using the compose file. Fine for testing; for production keep the
          internet-facing gateway on its own server.</p>
        <Copyable label="Commands" text={compose} />
        <h3>Option B — dedicated gateway server (recommended)</h3>
        <p className="wo-hint">Copy the <code>gateway</code> folder (or “Download gateway package”) to a Linux VM in your DMZ
          with Docker. It must reach RADIS at the URL below. The script finds a GeoLite2 / DB-IP database anywhere under
          /u01, /opt, /srv … or takes <code>--geoip /path/file.mmdb</code>.</p>
        <Copyable label="Command" text={separate} />
        <h3>High availability</h3>
        <p className="wo-hint">Register one gateway per server and put them in the same group. Active-passive shares a floating IP
          (keepalived): </p>
        <Copyable label="Commands" text={ha} />
        <button type="button" className="cs-btn cs-btn-primary" onClick={onClose}>Done</button>
      </Drawer>
  );
}

function ConfigPreview({ groupId, onClose }) {
  const [d, setD] = useState(null);
  const [file, setFile] = useState("http.conf");
  const [error, setError] = useState(null);
  useEffect(() => {
    api.get("/waf/gateway/preview", { params: groupId ? { group_id: groupId } : {}, skipGlobalLoader: true })
      .then((r) => setD(r.data?.data)).catch((e) => setError(err(e)));
  }, [groupId]);
  const names = d ? Object.keys(d.files).sort((a, b) => (a.split("/").length - b.split("/").length) || a.localeCompare(b)) : [];
  return (
    <div className="wo-full" role="dialog" aria-modal="true" aria-label="Gateway configuration">
      <div className="wo-full-head">
        <BackButton onBack={onClose} />
        <div><span className="cs-sub">Generated by RADIS — what {groupId ? "every node of this group" : "ungrouped gateways"} run{groupId ? "s" : ""}</span>
          <strong><LuFileCode aria-hidden="true" /> Gateway configuration {d ? <span className="wo-mono">v{d.version}</span> : ""}</strong></div>
        <button type="button" className="wo-close" aria-label="Close" onClick={onClose}><LuX aria-hidden="true" /></button>
      </div>
      <div className="wo-full-body" style={{ gridTemplateColumns: "1fr" }}>
        {error && <div className="cs-msg cs-msg-err">{error}</div>}
        {d?.warnings?.filter((w) => !/^info:/i.test(w)).map((w) => <div key={w} className="cs-msg wv-warn">{w}</div>)}
        {d?.warnings?.filter((w) => /^info:/i.test(w)).map((w) => <p key={w} className="wo-hint">{w.replace(/^info:\s*/i, "")}</p>)}
        {d && (
          <div className="wo-files">
            <ul aria-label="files">{names.map((n) => (
              <li key={n}><button type="button" className={n === file ? "on" : ""} onClick={() => setFile(n)}>{n}</button></li>))}</ul>
            <pre className="wo-pre" aria-label={file}>{d.files[file]}</pre>
          </div>
        )}
      </div>
    </div>
  );
}

/* ── group editor (explicit Save / Cancel) ─────────────────────────────── */
function GroupEditor({ group, sites, onSaved, onClose }) {
  const [f, setF] = useState(() => ({
    name: group?.name || "", description: group?.description || "", mode: group?.mode || "active_passive",
    virtual_ip: group?.virtual_ip || "", all: group ? group.site_ids == null : true, site_ids: group?.site_ids || [],
  }));
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const save = async (e) => {
    e.preventDefault();
    setBusy(true);
    const body = { name: f.name.trim(), description: f.description, mode: f.mode, virtual_ip: f.virtual_ip.trim(),
      all_sites: f.all, site_ids: f.all ? null : f.site_ids };
    try {
      if (group) await api.patch(`/waf/gateway-groups/${group.id}`, body, { skipGlobalLoader: true });
      else await api.post("/waf/gateway-groups", body, { skipGlobalLoader: true });
      onSaved();
    } catch (x) { setError(err(x)); setBusy(false); }
  };
  const toggle = (id) => setF({ ...f, site_ids: f.site_ids.includes(id) ? f.site_ids.filter((x) => x !== id) : [...f.site_ids, id] });
  return (
    <div className="wo-scrim" onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <form className="wo-drawer wo-form" role="dialog" aria-label={group ? `Edit group ${group.name}` : "New gateway group"} onSubmit={save}>
        <div className="cs-row"><h2>{group ? `Edit group “${group.name}”` : "New gateway group"}</h2>
          <button type="button" className="wo-close" aria-label="Close" onClick={onClose}><LuX aria-hidden="true" /></button></div>
        <p className="wo-hint">Every gateway in a group receives the same configuration (the group's sites) and the console compares them.
          Active-passive: one node holds a floating virtual IP (keepalived, set up by <code>setup-waf.sh --ha-vip</code>).
          Active-active: all nodes serve at once behind several DNS A records or a load balancer.</p>
        {error && <div className="cs-msg cs-msg-err">{error}</div>}
        <div className="cs-field"><label htmlFor="gg-name">Name</label>
          <input id="gg-name" required pattern="[A-Za-z0-9 _.\-]{2,120}" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="dmz-pair" /></div>
        <div className="cs-field"><label htmlFor="gg-desc">Description</label>
          <input id="gg-desc" value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} placeholder="DC1 internet edge" /></div>
        <div className="cs-field"><label>Mode</label>
          <div className="wo-seg" role="radiogroup" aria-label="Mode">
            {Object.entries(MODE_LABEL).map(([v, l]) => (
              <button key={v} type="button" role="radio" aria-checked={f.mode === v} className={f.mode === v ? "on" : ""} onClick={() => setF({ ...f, mode: v })}>{l}</button>))}
          </div></div>
        <div className="cs-field"><label htmlFor="gg-vip">Virtual IP {f.mode === "active_active" && "(optional)"}</label>
          <input id="gg-vip" value={f.virtual_ip} onChange={(e) => setF({ ...f, virtual_ip: e.target.value })} placeholder="203.0.113.10/24" />
          <span className="wo-hint">The address DNS points at. Use the same value for <code>--ha-vip</code> on every node.</span></div>
        <div className="cs-field"><label>Sites served by this group</label>
          <label className="wo-check"><input type="checkbox" checked={f.all} onChange={(e) => setF({ ...f, all: e.target.checked })} /> Every proxied site</label>
          {!f.all && (
            <div className="wv-sitelist">
              {sites.map((s) => <label key={s.id} className="wo-check"><input type="checkbox" checked={f.site_ids.includes(s.id)} onChange={() => toggle(s.id)} /> {s.hostname}</label>)}
              {sites.length === 0 && <span className="wo-hint">No protected sites yet.</span>}
            </div>
          )}
        </div>
        <div className="wo-actions">
          <button type="submit" className="cs-btn cs-btn-primary" disabled={busy}>Save</button>
          <button type="button" className="cs-btn" onClick={onClose}>Cancel</button>
        </div>
      </form>
    </div>
  );
}

function NodeEditor({ node, groups, onSaved, onClose }) {
  const [name, setName] = useState(node.name);
  const [groupId, setGroupId] = useState(node.group_id || 0);
  const [error, setError] = useState(null);
  const save = async (e) => {
    e.preventDefault();
    try {
      await api.patch(`/waf/gateways/${node.id}`, { name: name.trim(), group_id: Number(groupId) }, { skipGlobalLoader: true });
      onSaved();
    } catch (x) { setError(err(x)); }
  };
  return (
    <div className="wo-scrim" onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <form className="wo-drawer wo-form" role="dialog" aria-label={`Edit gateway ${node.name}`} onSubmit={save}>
        <div className="cs-row"><h2>Edit gateway “{node.name}”</h2>
          <button type="button" className="wo-close" aria-label="Close" onClick={onClose}><LuX aria-hidden="true" /></button></div>
        {error && <div className="cs-msg cs-msg-err">{error}</div>}
        <div className="cs-field"><label htmlFor="gn-name">Name</label>
          <input id="gn-name" required value={name} onChange={(e) => setName(e.target.value)} /></div>
        <div className="cs-field"><label htmlFor="gn-group">HA group</label>
          <select id="gn-group" value={groupId} onChange={(e) => setGroupId(e.target.value)}>
            <option value={0}>No group (serves every proxied site)</option>
            {groups.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
          </select>
          <span className="wo-hint">The node fetches its group's configuration on its next sync (~10 s).</span></div>
        <div className="wo-actions">
          <button type="submit" className="cs-btn cs-btn-primary">Save</button>
          <button type="button" className="cs-btn" onClick={onClose}>Cancel</button>
        </div>
      </form>
    </div>
  );
}

/* ── v9.0: why a node could not reach RADIS ─────────────────────────── */
const CAUSE = {   // failure class → [what the attempts were, short diagnosis]
  timeout: ["timeouts", "firewall on gateway host"], no_route: ["no route to host", "firewall on gateway host"],
  refused: ["connection refused", "RADIS down or restarting"], http_401: ["token rejected", "gateway token wrong or rotated"],
  dns: ["DNS failures", "gateway cannot resolve RADIS"], tls: ["TLS errors", "certificate / CA not trusted"],
  http_5xx: ["HTTP 502/503/504", "proxy in front of RADIS"], reset: ["connection resets", "connection reset on the way"],
  other: ["errors", "see the gateway's container output"],
};
export function fmtDuration(s) {
  const n = Math.max(0, Math.round(Number(s) || 0));
  if (n < 120) return `${n} s`;
  if (n < 7200) return `${Math.round(n / 60)} min`;
  return `${Math.round(n / 3600)} h`;
}

export function OutageLine({ c }) {
  const o = c?.last_outage;
  if (!o) return null;
  const [what, short] = CAUSE[o.cause] || CAUSE.other;
  const ended = o.to ? (Date.now() - new Date(o.to).getTime()) / 1000 : Infinity;
  return (
    <div className="wg-outage">
      <span className={`wg-outage-head${ended > 86400 ? " old" : ""}`} title={o.diagnosis || ""}>
        Last outage: {fmtDuration(o.duration_s)} ({what}) — {short}</span>
      <span className="cs-sub">ended {ago(o.to)}{o.attempts ? ` · ${o.attempts.toLocaleString()} failed attempts` : ""}
        {c.outages_24h > 1 ? ` · ${c.outages_24h} outages in 24 h` : ""}</span>
      {o.fix && (
        <details className="wg-fix">
          <summary>fix: <FixText text={o.fix.split(/ \(|; /)[0]} /></summary>
          <span className="cs-sub wo-wrap"><FixText text={o.fix} /></span>
        </details>
      )}
    </div>
  );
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

function GeoCell({ g }) {
  const geo = g.geo;
  if (g.status === "pending") return <span className="cs-sub">—</span>;
  if (geo?.loaded) {
    const dbs = geo.databases || {};
    const extra = [["City", dbs.city], ["ASN", dbs.asn]].filter(([, v]) => v);
    return (<><span className="wo-pill wo-ok">GeoIP</span>
      <div className="cs-sub" title={geo.file}>{geo.type || "database"} · built {geo.build_date || "?"}</div>
      {extra.length > 0 && <div className="cs-sub">{extra.map(([n, v]) => `${n} built ${v.build_date || "?"}`).join(" · ")}</div>}
      {geo.databases && extra.length < 2 && <div className="cs-sub wo-wrap">no {["City", "ASN"].filter((n) => !extra.some(([e]) => e === n)).join(" / ")} database (cities / ASNs stay empty in analytics)</div>}</>);
  }
  return (<><span className={`wo-pill ${g.geo_warning ? "wo-bad" : "wo-warn"}`}>no GeoIP</span>
    <div className="cs-sub wo-wrap">{g.geo_warning ? "geo blocks NOT enforced here" : (geo?.error || "no database loaded")}</div></>);
}

async function downloadPackage(setError) {
  try {
    const r = await api.get("/waf/gateway/package", { responseType: "blob", skipGlobalLoader: true });
    const ver = r.headers?.["x-gateway-version"] || "latest";
    const url = URL.createObjectURL(r.data);
    const a = document.createElement("a");
    a.href = url; a.download = `guardlynx-gateway-${ver}.tar.gz`;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (e) { setError(err(e)); }
}

export default function WafGatewaysTab() {
  const [rows, setRows] = useState([]);
  const [groups, setGroups] = useState([]);
  const [sites, setSites] = useState([]);
  const [name, setName] = useState("");
  const [regGroup, setRegGroup] = useState(0);
  const [secret, setSecret] = useState(null);
  const [preview, setPreview] = useState(null);       // {groupId}
  const [editGroup, setEditGroup] = useState(null);   // "new" | group
  const [editNode, setEditNode] = useState(null);
  const [ops, setOps] = useState(null);               // v9.13.0 {kind: restart|remote, node}
  const [confirm, setConfirm] = useState(null);       // {text, action, run}
  const [error, setError] = useState(null);
  const [msg, setMsg] = useState(null);
  // "Logs" opens WAF → Logs filtered to the gateway (keys of WafPage + WafLogs in the address)
  const [, setNav] = useUrlFilters({ tab: "overview", ltab: "gateway", lgw: "", lview: "all", lpage: 1 });
  const openLogs = (g) => setNav({ tab: "logs", ltab: "gateway", lgw: String(g.id), lview: "all", lpage: 1 });

  const load = useCallback(async () => {
    try {
      const [g, gg] = await Promise.all([api.get("/waf/gateways", { skipGlobalLoader: true }),
        api.get("/waf/gateway-groups", { skipGlobalLoader: true })]);
      setRows(g.data?.data || []); setGroups(gg.data?.data?.groups || []); setError(null);
    } catch (e) { setError(err(e)); }
  }, []);
  useEffect(() => { load(); const t = setInterval(load, 10000); return () => clearInterval(t); }, [load]);
  useEffect(() => { api.get("/waf/sites", { skipGlobalLoader: true }).then((r) => setSites(r.data?.data || [])).catch(() => {}); }, []);

  const register = async (ev) => {
    ev.preventDefault();
    try {
      const r = await api.post("/waf/gateways", { name: name.trim(), group_id: Number(regGroup) || null }, { skipGlobalLoader: true });
      setSecret(r.data?.data); setName(""); load();
    } catch (e) { setError(err(e)); }
  };
  const run = async (fn, okMsg) => {
    setConfirm(null);
    try { const r = await fn(); if (r?.data?.data?.token) setSecret(r.data.data); setMsg(okMsg); load(); } catch (e) { setError(err(e)); }
  };
  const latest = rows.find((g) => g.latest_version)?.latest_version;

  return (
    <>
      {error && <div className="cs-msg cs-msg-err">{error}</div>}
      {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
      <WafConfigWarnings scope="gateways" />

      <div className="cs-card">
        <div className="cs-row">
          <div><h2><LuNetwork aria-hidden="true" /> High availability groups</h2>
            <span className="cs-sub">Nodes of a group get the same configuration. A node that stops syncing raises WAF-GATEWAY-DOWN in the SOC feed.</span></div>
          <div className="wo-actions">
            <button type="button" className="cs-btn cs-btn-primary" onClick={() => setEditGroup("new")}><LuPlus aria-hidden="true" /> New group</button>
          </div>
        </div>
        {groups.length === 0 && <div className="cs-empty">No group yet. Gateways without a group each serve every proxied site — create a group to run
          two or more gateways as an HA pair (active-passive with a virtual IP, or active-active behind DNS / a load balancer).</div>}
        <div className="wv-groups">
          {groups.map((g) => (
            <div key={g.id} className="wv-group">
              <div className="cs-row">
                <div><b>{g.name}</b> <span className={`wo-pill ${GROUP_TONE[g.status.state]}`}>{g.status.state}</span>
                  <div className="cs-sub">{MODE_LABEL[g.mode]}{g.virtual_ip ? ` · VIP ${g.virtual_ip}` : ""}
                    {" · "}{g.sites ? `${g.sites.length} site(s)` : "every proxied site"}</div></div>
                <div className="wo-actions">
                  <button type="button" className="cs-btn" onClick={() => setPreview({ groupId: g.id })}><LuFileCode aria-hidden="true" /> Configuration</button>
                  <button type="button" className="cs-btn" aria-label={`Edit group ${g.name}`} onClick={() => setEditGroup(g)}><LuPencil aria-hidden="true" /> Edit</button>
                  <button type="button" className="cs-btn cs-btn-danger" aria-label={`Delete group ${g.name}`}
                    onClick={() => setConfirm({ text: `Delete group “${g.name}”? Its ${g.nodes.length} node(s) stay registered and serve every proxied site from their next sync.`,
                      action: "Delete group", run: () => run(() => api.delete(`/waf/gateway-groups/${g.id}`, { skipGlobalLoader: true }), `group ${g.name} deleted`) })}>
                    <LuTrash2 aria-hidden="true" /></button>
                </div>
              </div>
              <p className="wo-hint">{g.status.detail}{!g.status.consistent && ` — nodes run different configurations: ${g.status.versions.join(", ")}`}</p>
              <div className="wv-nodes">
                {g.nodes.map((n) => (
                  <span key={n.id} className={`wo-pill ${GW_TONE[n.status] || ""}`} title={`${n.status}, ${SYNC_LABEL[n.sync_state]}`}>
                    {n.name}{n.ha_state ? ` · ${n.ha_state}` : ""}</span>))}
                {g.nodes.length === 0 && <span className="cs-sub">no node — register a gateway into this group or move one here (Edit on its row)</span>}
              </div>
            </div>
          ))}
        </div>
      </div>

      <div className="cs-card">
        <div className="cs-row">
          <div><h2><LuServerCog aria-hidden="true" /> Gateways</h2>
            <span className="cs-sub">nginx + ModSecurity + OWASP CRS nodes that enforce these policies. They pull configuration from
              RADIS every ~10 s and send detections, traffic and errors back.{latest ? ` Current gateway version: ${latest}.` : ""}</span></div>
          <div className="wo-actions">
            <button type="button" className="cs-btn" onClick={load}><LuRefreshCw aria-hidden="true" /> Refresh</button>
            <button type="button" className="cs-btn" onClick={() => setPreview({ groupId: null })}><LuFileCode aria-hidden="true" /> View generated configuration</button>
            <button type="button" className="cs-btn" onClick={() => downloadPackage(setError)}><LuDownload aria-hidden="true" /> Download gateway package</button>
          </div>
        </div>
        <form className="wo-inline" onSubmit={register}>
          <div className="cs-field"><label htmlFor="gw-name">New gateway name</label>
            <input id="gw-name" required pattern="[A-Za-z0-9 _.\-]{2,120}" value={name} onChange={(e) => setName(e.target.value)} placeholder="dmz-waf-01" /></div>
          <div className="cs-field"><label htmlFor="gw-group">Group</label>
            <select id="gw-group" value={regGroup} onChange={(e) => setRegGroup(e.target.value)}>
              <option value={0}>No group</option>{groups.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
            </select></div>
          <button type="submit" className="cs-btn cs-btn-primary"><LuPlus aria-hidden="true" /> Register gateway</button>
        </form>
        {confirm && <Confirm text={confirm.text} action={confirm.action} onYes={confirm.run} onNo={() => setConfirm(null)} />}
        <div className="cs-table-wrap">
          <table className="cs-table">
            <thead><tr><th>Gateway</th><th>Status</th><th>Configuration</th><th>Last sync</th><th>GeoIP</th><th>HA</th><th>Traffic</th><th aria-label="actions" /></tr></thead>
            <tbody>
              {rows.map((g) => (
                <tr key={g.id}>
                  <td><b>{g.name}</b>
                    <div className="cs-sub">{g.node?.hostname && g.node.hostname !== g.name ? `${g.node.hostname} · ` : ""}{g.remote_ip || "—"} · token …{g.token_hint}</div>
                    <div className="cs-sub">{g.agent_version ? `gateway ${g.agent_version}` : g.status === "pending" ? "" : "gateway before 8.8"}
                      {g.nginx_version ? ` · nginx ${g.nginx_version}` : ""}</div>
                    {g.update_available && <div><span className="wo-pill wo-warn" title="use Update gateways below, or run on the gateway server: sudo bash update-gateway.sh">update available → {g.latest_version}</span>
                      <div className="cs-sub">on the gateway: <code>sudo bash update-gateway.sh</code></div></div>}</td>
                  <td><span className={`wo-pill ${GW_TONE[g.status] || ""}`}>{g.status}</span>
                    {g.last_error && <div className="cs-sub wo-wrap" title={g.last_error}>{g.last_error.slice(0, 220)}</div>}
                    {g.last_error && g.last_error_at && <div className="cs-sub">{ago(g.last_error_at)}</div>}
                    {g.status === "offline" && <div className="wg-hint">not reporting — if the gateway host is up, run <code>sudo bash waf-firewall.sh status</code> there
                      (tests the container's way to RADIS)</div>}
                    <OutageLine c={g.connectivity} /></td>
                  <td>{g.applied_version
                    ? <><span className="wo-mono">v{g.applied_version}</span> <span className={`wo-pill ${SYNC_TONE[g.sync_state] || ""}`}>{SYNC_LABEL[g.sync_state]}</span>
                      <div className="cs-sub">applied {ago(g.applied_at)}{g.served_version && g.served_version !== g.applied_version ? ` · served v${g.served_version} ${ago(g.served_at)}` : ""}</div></>
                    : <span className="cs-sub">not applied yet</span>}</td>
                  <td className="cs-sub">{ago(g.last_seen)}
                    {g.last_sync_result && <div>{g.last_sync_result}{g.sync_failures ? ` · ${g.sync_failures} failed` : ""}</div>}</td>
                  <td><GeoCell g={g} /></td>
                  <td>{g.group_name ? <><b>{g.group_name}</b><div className="cs-sub">{g.node?.ha_state || "role not reported"}</div></> : <span className="cs-sub">—</span>}</td>
                  <td className="cs-sub">{g.stats?.requests_total != null ? `${g.stats.requests_total.toLocaleString()} requests · ${g.stats.active_connections} open` : "—"}
                    <div>{g.events_received.toLocaleString()} events · {(g.logs_received || 0).toLocaleString()} log entries</div></td>
                  <td><div className="wo-actions">
                    <button type="button" className="cs-btn" aria-label={`Logs of gateway ${g.name}`} onClick={() => openLogs(g)}>
                      <LuScrollText aria-hidden="true" /> Logs</button>
                    {g.status !== "pending" && <NodeOpsButtons node={g} onRestart={(x) => setOps({ kind: "restart", node: x })} onRemote={(x) => setOps({ kind: "remote", node: x })} />}
                    <button type="button" className="cs-btn" aria-label={`Edit gateway ${g.name}`} onClick={() => setEditNode(g)}><LuPencil aria-hidden="true" /> Edit</button>
                    <button type="button" className="cs-btn" onClick={() => setConfirm({ text: `Rotate the token of ${g.name}? The running gateway stops syncing until it gets the new token (rerun setup-waf.sh with it).`,
                      action: "Rotate token", run: () => run(() => api.post(`/waf/gateways/${g.id}/rotate`, null, { skipGlobalLoader: true }), `token of ${g.name} rotated`) })}>Rotate token</button>
                    <button type="button" className="cs-btn cs-btn-danger" onClick={() => setConfirm({ text: `Remove gateway ${g.name}? It can no longer fetch configuration or send data.`,
                      action: "Remove", run: () => run(() => api.delete(`/waf/gateways/${g.id}`, { skipGlobalLoader: true }), `${g.name} removed`) })}>Remove</button></div></td>
                </tr>
              ))}
              {rows.length === 0 && <tr><td colSpan={8}><div className="cs-empty">No gateway yet — register one to start enforcing these policies on live traffic.
                Until then the WAF pages show policy and any events sent by integrations.</div></td></tr>}
            </tbody>
          </table>
        </div>
      </div>
      {rows.length > 0 && <GatewayUpdates onChanged={load} />}
      {secret && <Secret data={secret} onClose={() => setSecret(null)} />}
      {preview && <ConfigPreview groupId={preview.groupId} onClose={() => setPreview(null)} />}
      {editGroup && <GroupEditor group={editGroup === "new" ? null : editGroup} sites={sites}
        onSaved={() => { setEditGroup(null); setMsg("group saved — its nodes pick the change up on their next sync"); load(); }} onClose={() => setEditGroup(null)} />}
      {ops?.kind === "restart" && <NodeRestart node={ops.node} onClose={() => { setOps(null); load(); }} onDone={load} />}
      {ops?.kind === "remote" && <NodeRemote node={ops.node} onClose={() => setOps(null)} />}
      {editNode && <NodeEditor node={editNode} groups={groups} onSaved={() => { setEditNode(null); setMsg("gateway saved"); load(); }} onClose={() => setEditNode(null)} />}
    </>
  );
}
