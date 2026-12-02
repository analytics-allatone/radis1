/* WAF → Admin (v8.9): the gateway nodes dashboard with HA enablement and load-based scaling.
     * every node: role (active / standby / standalone / draining), group + virtual IP, load
       (req/s, CPU, memory, connections, latency p95, 5xx, bandwidth), configuration version,
       update available, GeoIP, last error; load history charts; Drain / Failover now /
       Restore priority / Probe now (through the gateway agent, confirmed in the page)
     * groups: Enable HA in one click (group + nodes + the exact setup-waf.sh command per
       node), add a node, scaling thresholds with a sustain window → banner + WAF-SCALE-UP,
       active-active "add / remove node in DNS" (preview → apply) with an API DNS provider.
     * v9.0: every way of adding a node offers Automatic in Oracle Cloud (VM + OCI Network Load
       Balancer, also on a scaling breach) and Manual on any server (one-line installer); both
       are tracked under Node jobs (WafCloudNodes.js). */
import React, { useCallback, useEffect, useState } from "react";
import { LineChart, Line, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid, Legend } from "recharts";
import { LuRefreshCw, LuPlus, LuX, LuGauge, LuNetwork, LuTriangleAlert, LuChartLine, LuPencil, LuServerCog, LuGlobe } from "react-icons/lu";

import api from "../api/api";
import { copyText } from "../utils/clipboard";
import Drawer from "../components/Drawer/Drawer";
import { formatChartTime } from "../utils/timezone";
import { fmtBytes, fmtMs } from "./WafTraffic";
import { ago, GW_TONE, GROUP_TONE } from "./WafGateways";
import { MethodChoice, AutoFields, initialAuto, autoBody, existingBody, InstallerCopy, JobsPanel, LbDrawer, EXPIRY, errText } from "./WafCloudNodes";
import WafAutoscale, { useScalingRoute } from "./WafAutoscale";   // v9.4 group → Scaling tab
import { WhereChoice, CloudEnableFields, CLOUDS, initialCloud, cloudEnableBody, LbPairFields, DnsFailoverFields, LbNodeCommands, lbBody, dnsBody } from "./EnableHaClouds";   // v9.5.1
import { NodeRestart, NodeRemote, NodeOpsButtons, RestartList, GatewayUpdates } from "./WafNodeOps";   // v9.13.0
import "./WafOps.css";
import "./WafOpsViews.css";

const err = (e) => e?.response?.data?.detail || e?.message || String(e);
const REFRESH_MS = 10000;
export const ROLE_TONE = { active: "wo-ok", standby: "wo-info", standalone: "wo-ok", draining: "wo-warn", fault: "wo-bad", offline: "wo-warn", pending: "", unknown: "" };
export const ROLE_LABEL = { active: "active", standby: "standby", standalone: "standalone", draining: "draining", fault: "fault", offline: "offline", pending: "never connected", unknown: "role unknown" };
const MODE_LABEL = { active_passive: "Active-passive (virtual IP, keepalived)", active_active: "Active-active (DNS round-robin / load balancer)" };
const METRICS = [["rps", "requests/s", ""], ["cpu_pct", "CPU", "%"], ["mem_pct", "memory", "%"], ["connections", "open connections", ""],
  ["latency_p95_ms", "latency p95", "ms"], ["error_5xx_pct", "5xx rate", "%"]];
const TIP = { fontSize: 12, background: "var(--surface)", border: "1px solid var(--border-strong)", borderRadius: 8, color: "var(--text)" };
const AX = { fontSize: 11, fill: "var(--muted)" };
const n1 = (v, unit = "") => (v == null ? "—" : `${Number(v) >= 100 ? Math.round(v) : Number(v).toFixed(1).replace(/\.0$/, "")}${unit}`);

export function Copyable({ label, text }) {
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

function Confirm({ text, action, onYes, onNo, danger = true }) {
  return (
    <div className="wv-confirm" role="alertdialog" aria-label="Confirm">
      <span>{text}</span>
      <button type="button" className={`cs-btn ${danger ? "cs-btn-danger" : "cs-btn-primary"}`} onClick={onYes}>{action}</button>
      <button type="button" className="cs-btn" onClick={onNo}>Cancel</button>
    </div>
  );
}

/* ── load history ───────────────────────────────────────────────────────────── */
export function LoadCharts({ series }) {
  const data = (series || []).map((p) => ({ ...p, label: formatChartTime(p.t) }));
  if (!data.some((p) => p.rps != null || p.cpu_pct != null)) {
    return <div className="cs-empty">No load samples in this window yet. 8.9 gateways report CPU, memory, connections and requests/s every sync (~10 s); traffic rollups add latency and 5xx.</div>;
  }
  return (
    <div className="wa-charts">
      <div><h4>Requests/s &amp; connections</h4>
        <ResponsiveContainer width="100%" height={180}>
          <LineChart data={data} margin={{ top: 8, right: 12, bottom: 0, left: -8 }}>
            <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
            <XAxis dataKey="label" tick={AX} interval="preserveStartEnd" /><YAxis yAxisId="l" tick={AX} /><YAxis yAxisId="r" orientation="right" tick={AX} />
            <Tooltip contentStyle={TIP} /><Legend wrapperStyle={{ fontSize: 12 }} />
            <Line yAxisId="l" type="monotone" dataKey="rps" name="req/s" stroke="var(--accent)" dot={false} strokeWidth={2} connectNulls />
            <Line yAxisId="r" type="monotone" dataKey="connections" name="connections" stroke="var(--muted)" dot={false} strokeWidth={2} connectNulls />
          </LineChart></ResponsiveContainer></div>
      <div><h4>CPU &amp; memory (%)</h4>
        <ResponsiveContainer width="100%" height={180}>
          <LineChart data={data} margin={{ top: 8, right: 12, bottom: 0, left: -8 }}>
            <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
            <XAxis dataKey="label" tick={AX} interval="preserveStartEnd" /><YAxis domain={[0, 100]} tick={AX} />
            <Tooltip contentStyle={TIP} /><Legend wrapperStyle={{ fontSize: 12 }} />
            <Line type="monotone" dataKey="cpu_pct" name="CPU %" stroke="var(--warning)" dot={false} strokeWidth={2} connectNulls />
            <Line type="monotone" dataKey="mem_pct" name="memory %" stroke="var(--accent)" dot={false} strokeWidth={2} connectNulls />
          </LineChart></ResponsiveContainer></div>
      <div><h4>Latency p95 (ms) &amp; 5xx (%)</h4>
        <ResponsiveContainer width="100%" height={180}>
          <LineChart data={data} margin={{ top: 8, right: 12, bottom: 0, left: -8 }}>
            <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
            <XAxis dataKey="label" tick={AX} interval="preserveStartEnd" /><YAxis yAxisId="l" tick={AX} /><YAxis yAxisId="r" orientation="right" tick={AX} />
            <Tooltip contentStyle={TIP} /><Legend wrapperStyle={{ fontSize: 12 }} />
            <Line yAxisId="l" type="monotone" dataKey="latency_p95_ms" name="p95 ms" stroke="var(--accent)" dot={false} strokeWidth={2} connectNulls />
            <Line yAxisId="r" type="monotone" dataKey="error_5xx_pct" name="5xx %" stroke="var(--danger)" dot={false} strokeWidth={2} connectNulls />
          </LineChart></ResponsiveContainer></div>
    </div>
  );
}

function HistoryDrawer({ target, onClose }) {
  const [minutes, setMinutes] = useState(60);
  const [d, setD] = useState(null);
  const [error, setError] = useState(null);
  useEffect(() => {
    const url = target.kind === "group" ? `/waf/admin/groups/${target.id}/load` : `/waf/admin/nodes/${target.id}/load`;
    api.get(url, { params: { minutes }, skipGlobalLoader: true }).then((r) => { setD(r.data?.data); setError(null); }).catch((e) => setError(err(e)));
  }, [target, minutes]);
  return (
    <Drawer className="wo-drawer" title={`Load history — ${target.name}`} onClose={onClose} width="xl">
      <div className="wo-seg" role="radiogroup" aria-label="Range">
        {[[60, "1 h"], [360, "6 h"], [1440, "24 h"]].map(([m, l]) => (
          <button key={m} type="button" role="radio" aria-checked={minutes === m} className={minutes === m ? "on" : ""} onClick={() => setMinutes(m)}>{l}</button>))}
      </div>
      {error && <div className="cs-msg cs-msg-err">{error}</div>}
      {d && <LoadCharts series={d.series} />}
      {d?.evaluation && <p className="wo-hint">Scaling: {d.evaluation.recommendation}{d.evaluation.reasons?.length ? ` — ${d.evaluation.reasons.join("; ")}` : ""}</p>}
    </Drawer>
  );
}

/* ── Enable HA wizard ───────────────────────────────────────────────────────── */
const MANUAL_DOORS = { none: "DNS round-robin / your own load balancer", lb_pair: "RADIS LB pair (virtual IP + PROXY protocol)",
  dns: "DNS only with automatic failover" };

function EnableHa({ sites, providers, ungrouped, cloud, onDone, onAutoDone, onCloudDone, onClose }) {
  const [where, setWhereRaw] = useState("manual");          // oci | aws | azure | gcp | manual
  const method = where === "oci" ? "automatic" : where === "manual" ? "manual" : "cloud";
  const [f, setF] = useState({ name: "", description: "", mode: "active_passive", virtual_ip: "", ha_router_id: 51, ha_interface: "",
    all: true, site_ids: [], dns_provider_id: "", trusted_proxies: "", installer_hours: 24,
    nodes: [{ name: "", node_id: "", priority: 150 }, { name: "", node_id: "", priority: 100 }],
    door: "none", lb: { vip: "", router_id: 52, interface: "" }, lb_nodes: true, dns: { ttl: 60, fail_checks: 2, ok_checks: 2 } });
  const [auto, setAuto] = useState(() => initialAuto(cloud));
  const [cl, setCl] = useState(null);                       // the AWS / Azure / Google Cloud form
  const [opts, setOpts] = useState(null);                   // GET /waf/frontdoor/options
  const [ask, setAsk] = useState(false);                    // in-page billing confirm
  const [existing, setExisting] = useState(() => ungrouped.map((g) => ({ node_id: g.id, name: g.name, include: true, instance_ocid: "", private_ip: "" })));
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    api.get("/waf/frontdoor/options", { skipGlobalLoader: true }).then((r) => setOpts(r.data?.data)).catch(() => setOpts({ accounts: [], fields: {}, provider_labels: {}, dns_providers: [] }));
  }, []);
  const setWhere = (w) => { setWhereRaw(w); setAsk(false); setError(null); if (CLOUDS.includes(w)) setCl((c) => (c?.provider === w ? c : initialCloud(w))); };
  const setNode = (i, p) => setF({ ...f, nodes: f.nodes.map((n, j) => (j === i ? { ...n, ...p } : n)) });
  const lab = opts?.provider_labels?.[where] || where;
  const sitesBody = { all_sites: f.all, site_ids: f.all ? null : f.site_ids };

  const submitCloud = async () => {
    setBusy(true); setError(null);
    try {
      const r = await api.post("/waf/frontdoor/enable-ha", cloudEnableBody({ name: f.name.trim(), description: f.description || null, ...sitesBody }, cl, true),
        { skipGlobalLoader: true });
      onCloudDone(r.data?.data);
    } catch (x) { setError(errText(x)); setBusy(false); setAsk(false); }
  };
  const submit = async (e) => {
    e.preventDefault();
    if (method === "cloud") {
      if (Number(cl.count) > 0 && !ask) { setAsk(true); return; }
      await submitCloud();
      return;
    }
    setBusy(true); setError(null);
    if (method === "automatic") {
      try {
        const r = await api.post("/waf-cloud/enable-ha", { name: f.name.trim(), description: f.description || null, ...sitesBody,
          dns_provider_id: Number(f.dns_provider_id) || null, existing: existingBody(existing),
          automatic: autoBody(auto) }, { skipGlobalLoader: true });
        onAutoDone(r.data?.data);
      } catch (x) { setError(errText(x)); setBusy(false); }
      return;
    }
    const door = f.mode === "active_active" ? f.door : "none";
    const body = { name: f.name.trim(), description: f.description || null, mode: f.mode, virtual_ip: f.virtual_ip.trim() || null, installer_hours: Number(f.installer_hours) || 24,
      ha_router_id: Number(f.ha_router_id) || 51, ha_interface: f.ha_interface.trim() || null, ...sitesBody,
      dns_provider_id: Number(f.dns_provider_id) || null, trusted_proxies: f.trusted_proxies.trim() || null,
      nodes: f.nodes.filter((n) => n.name.trim() || n.node_id).map((n) => (n.node_id ? { node_id: Number(n.node_id), priority: Number(n.priority) || null }
        : { name: n.name.trim(), priority: Number(n.priority) || null })) };
    if (door === "lb_pair") Object.assign(body, { front_door: "lb_pair", lb_pair: lbBody(f.lb), lb_nodes: !!f.lb_nodes });
    if (door === "dns") Object.assign(body, { front_door: "dns", dns_failover: dnsBody(f.dns) });
    try {
      const r = await api.post("/waf/admin/enable-ha", body, { skipGlobalLoader: true });
      onDone(r.data?.data);
    } catch (x) { setError(err(x)); setBusy(false); }
  };
  const hint = { automatic: "Creates an active-active group; RADIS creates the VM(s) in Oracle Cloud, installs the gateway and puts a Network Load Balancer in front. Progress shows under Node jobs.",
    manual: "Creates a gateway group and registers its nodes. Each new node gets a one-line installer (and the setup-waf.sh command) to run on its Linux server.",
    cloud: `Creates an active-active group whose nodes RADIS creates in ${lab} from the template below (cloud-init: the same one-line bootstrap as Oracle Cloud). Progress shows under Node jobs; later nodes: Scaling → Front door & clouds, or automatically with a scaling policy.` }[method];
  return (
    <Drawer className="wo-drawer" label="Enable HA" onClose={onClose} closeOnScrim={false} width="xl">
      <form className="wo-form" onSubmit={submit} aria-label="Enable HA">
        <h2><LuNetwork aria-hidden="true" /> Enable high availability</h2>
        <WhereChoice where={where} onChange={setWhere} cloud={cloud} opts={opts} />
        <p className="wo-hint">{hint}</p>
        {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
        <div className="wo-grid2">
          <div className="cs-field"><label htmlFor="ha-name">Group name</label>
            <input id="ha-name" required pattern="[A-Za-z0-9 _.\-]{2,120}" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="dmz-pair" /></div>
          <div className="cs-field"><label htmlFor="ha-desc">Description</label>
            <input id="ha-desc" value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} placeholder="internet edge DC1" /></div>
        </div>
        {method === "manual" && <div className="cs-field"><label>Mode</label>
          <div className="wo-seg" role="radiogroup" aria-label="Mode">
            {Object.entries(MODE_LABEL).map(([v, l]) => (
              <button key={v} type="button" role="radio" aria-checked={f.mode === v} className={f.mode === v ? "on" : ""} onClick={() => setF({ ...f, mode: v })}>{l}</button>))}
          </div>
          <span className="wo-hint">{f.mode === "active_passive"
            ? "One node holds a floating virtual IP (VRRP); the other takes it over within ~3 s when its gateway stops answering. DNS points at the virtual IP."
            : "Every node serves at once, behind DNS round-robin, your own load balancer, the RADIS LB pair or DNS with automatic failover. Rate limits count per node."}</span></div>}
        {method === "cloud" && !opts && <div className="cs-empty">Loading the {lab} accounts…</div>}
        {method === "cloud" && opts && cl && <CloudEnableFields opts={opts} f={cl} setF={setCl} />}
        {method === "automatic" ? (
          <div className="cs-field"><label htmlFor="ha-dns">DNS provider for pointing the hostnames at the load balancer (optional)</label>
            <select id="ha-dns" value={f.dns_provider_id} onChange={(e) => setF({ ...f, dns_provider_id: e.target.value })}>
              <option value="">— none (change DNS by hand) —</option>
              {providers.filter((p) => p.api).map((p) => <option key={p.id} value={p.id}>{p.name} ({p.kind})</option>)}</select></div>
        ) : method === "cloud" ? null : f.mode === "active_passive" ? (
          <div className="wo-grid3">
            <div className="cs-field"><label htmlFor="ha-vip">Virtual IP</label>
              <input id="ha-vip" required value={f.virtual_ip} onChange={(e) => setF({ ...f, virtual_ip: e.target.value })} placeholder="203.0.113.10/24" /></div>
            <div className="cs-field"><label htmlFor="ha-rid">VRRP router id</label>
              <input id="ha-rid" type="number" min="1" max="255" value={f.ha_router_id} onChange={(e) => setF({ ...f, ha_router_id: e.target.value })} /></div>
            <div className="cs-field"><label htmlFor="ha-if">Interface (optional)</label>
              <input id="ha-if" value={f.ha_interface} onChange={(e) => setF({ ...f, ha_interface: e.target.value })} placeholder="default-route NIC" /></div>
          </div>
        ) : (<>
          <div className="cs-field"><label htmlFor="ha-door">How visitors reach the nodes</label>
            <select id="ha-door" value={f.door} onChange={(e) => setF({ ...f, door: e.target.value })}>
              {Object.entries(MANUAL_DOORS).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select></div>
          {f.door === "lb_pair" && <LbPairFields lb={f.lb} onChange={(lb) => setF({ ...f, lb })} lbNodes={f.lb_nodes} onLbNodes={(v) => setF({ ...f, lb_nodes: v })} idPrefix="ha" />}
          {f.door === "dns" ? <DnsFailoverFields providers={providers} providerId={f.dns_provider_id} onProvider={(v) => setF({ ...f, dns_provider_id: v })}
            dns={f.dns} onChange={(dns) => setF({ ...f, dns })} idPrefix="ha" />
            : f.door === "none" && <div className="wo-grid2">
              <div className="cs-field"><label htmlFor="ha-dns">DNS provider for automatic record changes</label>
                <select id="ha-dns" value={f.dns_provider_id} onChange={(e) => setF({ ...f, dns_provider_id: e.target.value })}>
                  <option value="">— none (change DNS by hand) —</option>
                  {providers.filter((p) => p.api).map((p) => <option key={p.id} value={p.id}>{p.name} ({p.kind})</option>)}</select>
                <span className="wo-hint">With an API provider (Proxy → DNS providers) the Admin page can add / remove a node's addresses in the hostnames' A records.</span></div>
              <div className="cs-field"><label htmlFor="ha-tp">Load balancer addresses (optional)</label>
                <input id="ha-tp" value={f.trusted_proxies} onChange={(e) => setF({ ...f, trusted_proxies: e.target.value })} placeholder="10.1.0.5,10.1.0.6" />
                <span className="wo-hint">Trusted X-Forwarded-For sources (--trusted-proxies).</span></div>
            </div>}
        </>)}
        <div className="cs-field"><label>Sites served by this group</label>
          <label className="wo-check"><input type="checkbox" checked={f.all} onChange={(e) => setF({ ...f, all: e.target.checked })} /> Every proxied site</label>
          {!f.all && <div className="wv-sitelist">{sites.map((s) => <label key={s.id} className="wo-check">
            <input type="checkbox" checked={f.site_ids.includes(s.id)} onChange={() => setF({ ...f, site_ids: f.site_ids.includes(s.id) ? f.site_ids.filter((x) => x !== s.id) : [...f.site_ids, s.id] })} /> {s.hostname}</label>)}</div>}
        </div>
        {method === "automatic" && <AutoFields cloud={cloud} f={auto} setF={setAuto} existing={existing} setExisting={setExisting} hasLb={false} />}
        {method === "manual" && <div className="cs-field"><label>Nodes</label>
          {f.nodes.map((n, i) => (
            <div key={i} className="wa-node-row">
              <input aria-label={`Node ${i + 1} name`} value={n.name} disabled={!!n.node_id} onChange={(e) => setNode(i, { name: e.target.value })} placeholder={`dmz-waf-0${i + 1}`} />
              {ungrouped.length > 0 && <select aria-label={`Node ${i + 1} existing gateway`} value={n.node_id} onChange={(e) => setNode(i, { node_id: e.target.value })}>
                <option value="">new gateway</option>{ungrouped.map((g) => <option key={g.id} value={g.id}>existing: {g.name}</option>)}</select>}
              {f.mode === "active_passive" && <input type="number" min="1" max="254" aria-label={`Node ${i + 1} priority`} title="VRRP priority (higher holds the virtual IP)" value={n.priority} onChange={(e) => setNode(i, { priority: e.target.value })} />}
              <button type="button" className="wo-x" aria-label={`Remove node ${i + 1}`} disabled={f.nodes.length === 1} onClick={() => setF({ ...f, nodes: f.nodes.filter((_, j) => j !== i) })}><LuX aria-hidden="true" /></button>
            </div>))}
          <button type="button" className="cs-btn" onClick={() => setF({ ...f, nodes: [...f.nodes, { name: "", node_id: "", priority: Math.max(10, 100 - 10 * (f.nodes.length - 1)) }] })}><LuPlus aria-hidden="true" /> Add node</button>
          <span className="wo-hint">{f.mode === "active_passive" ? "Priority: the highest holds the virtual IP (150 primary, 100 standby). " : ""}Existing ungrouped gateways can be moved in; their token is not shown again.</span></div>}
        {method === "manual" && <div className="cs-field"><label htmlFor="ha-exp">One-line installer valid for</label>
          <select id="ha-exp" value={f.installer_hours} onChange={(e) => setF({ ...f, installer_hours: e.target.value })}>
            {EXPIRY.map(([h, l]) => <option key={h} value={h}>{l}</option>)}</select></div>}
        {ask && <div className="wv-confirm" role="alertdialog" aria-label="Confirm">
          <span>Create {cl.count} {lab} VM(s) for {f.name.trim() || "this group"}? {lab} bills them until they are removed.</span>
          <button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={submitCloud}>Create the group and the VM(s)</button>
          <button type="button" className="cs-btn" onClick={() => setAsk(false)}>Cancel</button></div>}
        <div className="wo-actions">
          <button type="submit" className="cs-btn cs-btn-primary" disabled={busy || (method === "cloud" && !cl)}>
            {method === "automatic" ? "Enable HA and create the VM(s)" : method === "cloud" ? (Number(cl?.count) > 0 ? `Enable HA and create ${cl.count} ${lab} VM(s)` : "Enable HA") : "Enable HA"}</button>
          <button type="button" className="cs-btn" onClick={onClose}>Cancel</button>
        </div>
      </form>
    </Drawer>
  );
}

export function CommandsDrawer({ data, onClose, title }) {
  return (
    <Drawer className="wo-drawer" label={title} onClose={onClose} closeOnScrim={false} width="xl">
      <h2>{title}</h2>
      {data.notes?.map((n) => <p key={n} className="wo-hint">{n}</p>)}
      {(data.nodes || [data]).map((n) => (
        <div key={n.node?.id || n.node?.name} className="wo-secret">
          <b>{n.node?.name}{n.priority ? ` — priority ${n.priority}` : ""}</b>
          <InstallerCopy installer={n.installer} />
          {n.token ? <span className="wo-hint">Token shown once: it is already in the command below.</span> : <span className="wo-hint">{n.token_note}</span>}
          <Copyable label={n.installer ? "…or the setup-waf.sh command (inside the copied gateway folder)" : "Run on this node's server (inside the copied gateway folder)"} text={n.command} />
        </div>))}
      <LbNodeCommands lbNodes={data.lb_nodes} />
      <button type="button" className="cs-btn cs-btn-primary" onClick={onClose}>Done</button>
    </Drawer>
  );
}

function CloudResult({ data, title, onClose }) {
  return (
    <Drawer className="wo-drawer" label={title} onClose={onClose} closeOnScrim={false} width="xl">
      <h2>{title}</h2>
      {(data.notes || []).map((n) => <p key={n} className="wo-hint">{n}</p>)}
      {(data.jobs || []).length > 0 && <ul className="cl-checks">{data.jobs.map((j) => <li key={j.id} className="ok"><LuServerCog aria-hidden="true" />
        <span><b>{j.gateway_name}</b> — follow it under Node jobs</span></li>)}</ul>}
      <LbNodeCommands lbNodes={data.lb_nodes} />
      <button type="button" className="cs-btn cs-btn-primary" onClick={onClose}>Done</button>
    </Drawer>
  );
}

function AutoResult({ data, title, onClose }) {
  return (
    <Drawer className="wo-drawer" label={title} onClose={onClose} closeOnScrim={false} width="xl">
      <h2>{title}</h2>
      {(data.notes || []).map((n) => <p key={n} className="wo-hint">{n}</p>)}
      {(data.warnings || []).map((w) => <div key={w.message} className="cs-msg wv-warn">{w.message}{w.fix ? ` — ${w.fix}` : ""}</div>)}
      <ul className="cl-checks">{(data.jobs || []).map((j) => <li key={j.id} className="ok"><LuServerCog aria-hidden="true" />
        <span><b>{j.gateway.name}</b> — {j.shape}, {j.availability_domain}; follow it under Node jobs</span></li>)}</ul>
      {data.load_balancer && <p className="wo-hint">Load balancer: {data.load_balancer.state}{data.load_balancer.backends?.length
        ? ` with ${data.load_balancer.backends.map((b) => b.ip).join(", ")} already planned as backend(s)` : ""}.</p>}
      <button type="button" className="cs-btn cs-btn-primary" onClick={onClose}>Done</button>
    </Drawer>
  );
}

/* ── per group: add node, scaling & DNS settings, DNS node changes ──────────── */
function AddNode({ group, ungrouped, members, cloud, lb, onDone, onAutoDone, onClose }) {
  const [method, setMethod] = useState("manual");
  const [f, setF] = useState({ name: "", node_id: "", priority: group.mode === "active_passive" ? 100 : "", rotate: false, installer_hours: 24,
    lb_backend: !!lb, private_ip: "" });
  const [auto, setAuto] = useState(() => initialAuto(cloud));
  const [existing, setExisting] = useState(() => members.map((g) => ({ node_id: g.id, name: g.name, include: true, instance_ocid: "", private_ip: "" })));
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const submit = async (e) => {
    e.preventDefault(); setError(null); setBusy(true);
    try {
      if (method === "automatic") {
        const r = await api.post(`/waf-cloud/groups/${group.id}/nodes`, { automatic: autoBody(auto), existing: lb ? [] : existingBody(existing) },
          { skipGlobalLoader: true });
        onAutoDone(r.data?.data);
        return;
      }
      const lbPart = lb && f.lb_backend ? { lb_backend: true, private_ip: f.private_ip.trim() || null } : {};
      const r = await api.post(`/waf/admin/groups/${group.id}/join-command`, f.node_id
        ? { node_id: Number(f.node_id), priority: Number(f.priority) || null, rotate: f.rotate, ...lbPart }
        : { name: f.name.trim(), priority: Number(f.priority) || null, installer_hours: Number(f.installer_hours) || 24, ...lbPart }, { skipGlobalLoader: true });
      onDone(r.data?.data);
    } catch (x) { setError(errText(x)); setBusy(false); }
  };
  return (
    <Drawer className="wo-drawer" label={`Add node to ${group.name}`} onClose={onClose} closeOnScrim={false} width="xl">
      <form className="wo-form" onSubmit={submit} aria-label={`Add node to ${group.name}`}>
        <h2>Add a node to “{group.name}”</h2>
        <MethodChoice method={method} onChange={setMethod} cloud={cloud} />
        {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
        {method === "automatic" && <>
          {group.mode === "active_passive" && <p className="wo-hint">The group becomes active-active behind the load balancer: every node serves and DNS points at
            the load balancer instead of the virtual IP.</p>}
          <AutoFields cloud={cloud} f={auto} setF={setAuto} existing={existing} setExisting={setExisting} hasLb={!!lb} groupId={group.id} />
        </>}
        {method === "manual" && <>
        <div className="cs-field"><label htmlFor="an-name">New gateway name</label>
          <input id="an-name" value={f.name} disabled={!!f.node_id} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder={`${group.name}-0${(group.nodes?.length || 0) + 1}`} /></div>
        {ungrouped.length > 0 && <div className="cs-field"><label htmlFor="an-existing">…or move an existing ungrouped gateway</label>
          <select id="an-existing" value={f.node_id} onChange={(e) => setF({ ...f, node_id: e.target.value })}>
            <option value="">—</option>{ungrouped.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}</select>
          {f.node_id && <label className="wo-check"><input type="checkbox" checked={f.rotate} onChange={(e) => setF({ ...f, rotate: e.target.checked })} /> rotate its token so the command is complete (the running gateway must be set up again)</label>}</div>}
        {group.mode === "active_passive" && <div className="cs-field"><label htmlFor="an-prio">VRRP priority</label>
          <input id="an-prio" type="number" min="1" max="254" value={f.priority} onChange={(e) => setF({ ...f, priority: e.target.value })} /></div>}
        {!f.node_id && <div className="cs-field"><label htmlFor="an-exp">One-line installer valid for</label>
          <select id="an-exp" value={f.installer_hours} onChange={(e) => setF({ ...f, installer_hours: e.target.value })}>
            {EXPIRY.map(([h, l]) => <option key={h} value={h}>{l}</option>)}</select></div>}
        {lb && <>
          <label className="wo-check"><input type="checkbox" checked={f.lb_backend} onChange={(e) => setF({ ...f, lb_backend: e.target.checked })} />
            Put it behind the group's Network Load Balancer once it is online</label>
          {f.lb_backend && <div className="cs-field"><label htmlFor="an-pip">The node's private IP (the load balancer reaches it there)</label>
            <input id="an-pip" required value={f.private_ip} onChange={(e) => setF({ ...f, private_ip: e.target.value })} /></div>}
        </>}
        </>}
        <div className="wo-actions">
          <button type="submit" className="cs-btn cs-btn-primary" disabled={busy || (method === "manual" && !f.name.trim() && !f.node_id)}>
            {method === "automatic" ? "Create the VM(s)" : "Generate installer + command"}</button>
          <button type="button" className="cs-btn" onClick={onClose}>Cancel</button>
        </div>
      </form>
    </Drawer>
  );
}

function ScalingEditor({ group, providers, cloud, onSaved, onClose }) {
  const sc = group.scaling || {};
  const ac0 = sc.auto_create || {};
  const plan = cloud?.autoscale?.[group.id];
  const [ac, setAc] = useState({ enabled: !!ac0.enabled, max_nodes: ac0.max_nodes ?? 4, cooldown_minutes: ac0.cooldown_minutes ?? 30,
    account_id: ac0.account_id || "" });
  const hasAccount = (cloud?.accounts_count || 0) > 0;
  const [f, setF] = useState({ enabled: !!sc.enabled, rps: sc.rps ?? "", cpu_pct: sc.cpu_pct ?? "", mem_pct: sc.mem_pct ?? "", connections: sc.connections ?? "",
    latency_p95_ms: sc.latency_p95_ms ?? "", error_5xx_pct: sc.error_5xx_pct ?? "", sustain_minutes: sc.sustain_minutes ?? 5,
    dns_provider_id: group.dns_provider_id || "", ha_router_id: group.ha_router_id || 51, ha_interface: group.ha_interface || "" });
  const [error, setError] = useState(null);
  const save = async (e) => {
    e.preventDefault(); setError(null);
    const scaling = { enabled: f.enabled, sustain_minutes: Number(f.sustain_minutes) || 5,
      auto_create: { enabled: hasAccount && ac.enabled, max_nodes: Number(ac.max_nodes) || 4, cooldown_minutes: Number(ac.cooldown_minutes) || 30,
        account_id: Number(ac.account_id) || null } };
    METRICS.forEach(([k]) => { scaling[k] = f[k] === "" ? null : Number(f[k]); });
    try {
      await api.patch(`/waf/admin/groups/${group.id}/scaling`, { scaling, dns_provider_id: Number(f.dns_provider_id) || 0,
        ha_router_id: Number(f.ha_router_id) || 51, ha_interface: f.ha_interface }, { skipGlobalLoader: true });
      onSaved();
    } catch (x) { setError(err(x)); }
  };
  return (
    <Drawer className="wo-drawer" label={`Scaling settings ${group.name}`} onClose={onClose} closeOnScrim={false}>
      <form className="wo-form" onSubmit={save} aria-label={`Scaling settings ${group.name}`}>
        <h2><LuGauge aria-hidden="true" /> Load-based scaling — {group.name}</h2>
        <p className="wo-hint">When any threshold stays exceeded for the sustain window, RADIS raises <b>WAF-SCALE-UP</b> in the SOC feed and shows a
          banner here with the one-line installer for one more node; with automatic node creation below it also creates the VM in Oracle Cloud.
          Leave a field empty to ignore that metric.</p>
        {error && <div className="cs-msg cs-msg-err">{error}</div>}
        <label className="wo-check"><input type="checkbox" checked={f.enabled} onChange={(e) => setF({ ...f, enabled: e.target.checked })} /> Enable load-based scaling alerts</label>
        <div className="wo-grid3">
          {METRICS.map(([k, label, unit]) => (
            <div key={k} className="cs-field"><label htmlFor={`sc-${k}`}>{label}{unit ? ` (${unit})` : ""} ≥</label>
              <input id={`sc-${k}`} type="number" min="0" step="any" value={f[k]} onChange={(e) => setF({ ...f, [k]: e.target.value })} placeholder="off" /></div>))}
          <div className="cs-field"><label htmlFor="sc-sustain">Sustained for (minutes)</label>
            <input id="sc-sustain" type="number" min="1" max="120" value={f.sustain_minutes} onChange={(e) => setF({ ...f, sustain_minutes: e.target.value })} /></div>
        </div>
        <h3>Automatic node creation (Oracle Cloud)</h3>
        {hasAccount ? (<>
          <label className="wo-check"><input type="checkbox" checked={ac.enabled} onChange={(e) => setAc({ ...ac, enabled: e.target.checked })} />
            Create one node in Oracle Cloud when the thresholds stay exceeded</label>
          <div className="wo-grid3">
            <div className="cs-field"><label htmlFor="ac-max">At most nodes in the group</label>
              <input id="ac-max" type="number" min="2" max="16" value={ac.max_nodes} onChange={(e) => setAc({ ...ac, max_nodes: e.target.value })} /></div>
            <div className="cs-field"><label htmlFor="ac-cool">Cooldown between nodes (minutes)</label>
              <input id="ac-cool" type="number" min="5" max="1440" value={ac.cooldown_minutes} onChange={(e) => setAc({ ...ac, cooldown_minutes: e.target.value })} /></div>
            <div className="cs-field"><label htmlFor="ac-acct">Account</label>
              <select id="ac-acct" value={ac.account_id} onChange={(e) => setAc({ ...ac, account_id: e.target.value })}>
                <option value="">the load balancer's account</option>
                {(cloud.accounts || []).map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select></div>
          </div>
          <span className="wo-hint">One node at a time, behind the group's load balancer, copying the settings of its last automatic node.
            {plan ? ` Now: ${plan.reason}.` : ""}</span>
        </>) : <p className="wo-hint">No Oracle Cloud account: on a breach WAF-SCALE-UP shows the manual one-line installer for any server. Add an account
          under <a href="/app/cloud">Cloud &amp; SSH keys</a> to let RADIS create the VM itself.</p>}
        <h3>DNS &amp; VRRP</h3>
        <div className="wo-grid3">
          <div className="cs-field"><label htmlFor="sc-dns">API DNS provider (active-active)</label>
            <select id="sc-dns" value={f.dns_provider_id} onChange={(e) => setF({ ...f, dns_provider_id: e.target.value })}>
              <option value="">— none —</option>{providers.filter((p) => p.api).map((p) => <option key={p.id} value={p.id}>{p.name} ({p.kind})</option>)}</select></div>
          <div className="cs-field"><label htmlFor="sc-rid">VRRP router id</label>
            <input id="sc-rid" type="number" min="1" max="255" value={f.ha_router_id} onChange={(e) => setF({ ...f, ha_router_id: e.target.value })} /></div>
          <div className="cs-field"><label htmlFor="sc-if">Interface</label>
            <input id="sc-if" value={f.ha_interface} onChange={(e) => setF({ ...f, ha_interface: e.target.value })} placeholder="default-route NIC" /></div>
        </div>
        <div className="wo-actions">
          <button type="submit" className="cs-btn cs-btn-primary">Save</button>
          <button type="button" className="cs-btn" onClick={onClose}>Cancel</button>
        </div>
      </form>
    </Drawer>
  );
}

function DnsNodeChange({ group, nodes, onDone, onClose }) {
  const [f, setF] = useState({ action: "add", node_id: nodes[0]?.id || "" });
  const [plan, setPlan] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const preview = async (e) => {
    e?.preventDefault(); setError(null); setPlan(null); setBusy(true);
    try { const r = await api.post(`/waf/admin/groups/${group.id}/dns/plan`, { action: f.action, node_id: Number(f.node_id) }, { skipGlobalLoader: true }); setPlan(r.data?.data); }
    catch (x) { setError(err(x)); } finally { setBusy(false); }
  };
  const apply = async () => {
    setBusy(true); setError(null);
    try {
      const r = await api.post(`/waf/admin/groups/${group.id}/dns/apply`, { action: f.action, node_id: Number(f.node_id), plan_hash: plan.plan_hash }, { skipGlobalLoader: true });
      onDone(r.data?.message || "DNS updated");
    } catch (x) { setError(err(x)); setBusy(false); }
  };
  return (
    <Drawer className="wo-drawer" label={`DNS changes ${group.name}`} onClose={onClose} closeOnScrim={false} width="xl">
      <form className="wo-form" onSubmit={preview} aria-label={`DNS changes ${group.name}`}>
        <h2><LuGlobe aria-hidden="true" /> Add / remove a node in DNS — {group.name}</h2>
        <p className="wo-hint">The hostnames this group serves get exactly the public addresses of its non-draining nodes (plus / minus the chosen node) at
          the linked DNS provider. Preview first; applying is recorded under Proxy → DNS changes and can be reverted.</p>
        {error && <div className="cs-msg cs-msg-err">{error}</div>}
        <div className="wo-grid2">
          <div className="cs-field"><label htmlFor="dn-action">Action</label>
            <select id="dn-action" value={f.action} onChange={(e) => { setF({ ...f, action: e.target.value }); setPlan(null); }}>
              <option value="add">add node to DNS</option><option value="remove">remove node from DNS</option></select></div>
          <div className="cs-field"><label htmlFor="dn-node">Node</label>
            <select id="dn-node" value={f.node_id} onChange={(e) => { setF({ ...f, node_id: e.target.value }); setPlan(null); }}>
              {nodes.map((n) => <option key={n.id} value={n.id}>{n.name} ({n.public_ips?.join(", ") || "no public IP set"})</option>)}</select></div>
        </div>
        <div className="wo-actions"><button type="submit" className="cs-btn" disabled={busy || !f.node_id}>Preview</button></div>
        {plan && (
          <div className="wo-dns">
            <b>{plan.changes.length ? `${plan.changes.length} record change(s) at ${plan.provider.name}` : "DNS already matches"} — addresses: {plan.addresses.join(", ")}</b>
            {plan.warnings.map((w) => <span key={w} className="wo-hint">{w}</span>)}
            {plan.changes.length > 0 && <table><thead><tr><th>Record</th><th>Before</th><th>After</th></tr></thead>
              <tbody>{plan.changes.map((c) => <tr key={`${c.name}-${c.type}`}><td className="wo-mono">{c.type} {c.name}</td>
                <td className="wo-mono">{c.before.join(", ") || "—"}</td><td className="wo-mono">{c.after.join(", ") || "(removed)"}</td></tr>)}</tbody></table>}
            {plan.provider.manual ? <span className="wo-hint">Manual provider: make these changes at your registrar, then Check DNS on the Proxy tab.</span>
              : plan.changes.length > 0 && <div className="wo-actions"><button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={apply}>Apply at {plan.provider.name}</button></div>}
          </div>
        )}
        <div className="wo-actions"><button type="button" className="cs-btn" onClick={onClose}>Close</button></div>
      </form>
    </Drawer>
  );
}

/* ── scaling status of a group ──────────────────────────────────────────────── */
function ScalingSummary({ ev }) {
  if (!ev) return null;
  const rows = METRICS.filter(([k]) => ev.thresholds?.[k] != null);
  return (
    <div className="wa-scaling">
      {!ev.enabled && <span className="cs-sub">Load-based scaling off — set thresholds under “Scaling &amp; DNS”.</span>}
      {ev.enabled && rows.length === 0 && <span className="cs-sub">no threshold set</span>}
      {ev.enabled && rows.map(([k, label, unit]) => {
        const m = ev.per_metric?.[k] || {};
        const pctv = m.threshold ? Math.min(100, Math.round(100 * (m.current || 0) / m.threshold)) : 0;
        return (
          <div key={k} className={`wa-metric ${m.breached ? "breached" : ""}`} title={`${m.exceeded_minutes || 0} of the last ${ev.window_minutes} min over the threshold`}>
            <span className="wa-metric-label">{label}</span>
            <span className="wf-bar-track"><span className="wf-bar-fill" style={{ width: `${pctv}%`, background: m.breached ? "var(--danger)" : pctv >= 80 ? "var(--warning)" : "var(--success)" }} /></span>
            <span className="wa-metric-n">{n1(m.current, unit)} / {n1(m.threshold, unit)}</span>
          </div>);
      })}
      {ev.enabled && <span className="cs-sub">{ev.samples} of {ev.window_minutes} min sampled · {ev.active_nodes} active node(s)</span>}
    </div>
  );
}

/* ── the tab ────────────────────────────────────────────────────────────────── */
export default function WafAdminTab() {
  const [d, setD] = useState(null);
  const [error, setError] = useState(null);
  const [msg, setMsg] = useState(null);
  const [confirm, setConfirm] = useState(null);
  const [drawer, setDrawer] = useState(null);     // {kind: enable|commands|addNode|scaling|dns|history, ...}

  const [cloud, setCloud] = useState(null);
  const [restarts, setRestarts] = useState([]);   // v9.13.0
  const load = useCallback(async () => {
    try { const r = await api.get("/waf/admin/nodes", { skipGlobalLoader: true }); setD(r.data?.data); setError(null); }
    catch (e) { setError(err(e)); }
    try { const r = await api.get("/waf-cloud/overview", { skipGlobalLoader: true }); setCloud(r.data?.data || null); }
    catch (e) { setCloud(null); }
    try { const r = await api.get("/waf/admin/restarts", { params: { limit: 5 }, skipGlobalLoader: true }); setRestarts(Array.isArray(r.data?.data) ? r.data.data : []); }
    catch (e) { setRestarts([]); }
  }, []);
  useEffect(() => { load(); const t = setInterval(load, REFRESH_MS); return () => clearInterval(t); }, [load]);

  const run = async (fn, okMsg) => {
    setConfirm(null);
    try { const r = await fn(); setMsg(okMsg || r?.data?.message); setError(null); load(); } catch (e) { setError(err(e)); }
  };
  const cmd = (node, body) => api.post(`/waf/admin/nodes/${node.id}/commands`, body, { skipGlobalLoader: true });
  const nodes = d?.nodes || [];
  const groups = d?.groups || [];
  const ungrouped = nodes.filter((n) => !n.group_id);
  const byId = Object.fromEntries(nodes.map((n) => [n.id, n]));
  const breached = groups.filter((g) => g.evaluation?.breached);
  const lbs = Object.fromEntries((cloud?.load_balancers || []).map((l) => [l.group_id, l]));
  const cloudLbs = Object.fromEntries((cloud?.cloud_load_balancers || []).map((l) => [l.group_id, l]));   // v9.11.0: Linode NodeBalancer
  const jobs = cloud?.jobs || [];
  const autoDone = (res, title) => { setDrawer({ kind: "autoResult", data: res, title }); load(); };
  const scaling = useScalingRoute();
  if (scaling.groupId) return <WafAutoscale route={scaling} />;

  return (
    <div className="wt-page">
      {error && <div className="cs-msg cs-msg-err">{error}</div>}
      {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
      {d?.hint && <div className="cs-msg wv-warn">{d.hint}</div>}
      {breached.map((g) => (
        <div key={g.id} className="cs-msg wv-warn wv-banner" role="alert">
          <LuTriangleAlert aria-hidden="true" />
          <div className="wv-banner-body">
            <b>Capacity threshold exceeded in group {g.name} — add a node.</b>
            <span className="wv-line">{g.evaluation.reasons.join("; ")}. WAF-SCALE-UP is raised in the SOC feed.{" "}
              {g.scaling?.auto_create?.enabled && cloud?.autoscale?.[g.id]?.ready ? "RADIS is adding a node in Oracle Cloud — see Node jobs."
                : `Automatic node creation ${g.scaling?.auto_create?.enabled ? `cannot act: ${cloud?.autoscale?.[g.id]?.reason || "unknown"}` : "is off for this group"}. `
                + "“Add node” gives a one-line installer for any server, or creates the VM in Oracle Cloud. The command below needs the token “Add node” registers."}</span>
            <Copyable label={`Command for ${g.evaluation.suggested_node_name}`} text={g.evaluation.add_node_command} />
            <div className="wo-actions">
              <button type="button" className="cs-btn cs-btn-primary" onClick={() => run(async () => {
                const r = await api.post(`/waf/admin/groups/${g.id}/join-command`, { name: g.evaluation.suggested_node_name, installer_hours: 24 },
                  { skipGlobalLoader: true });
                setDrawer({ kind: "commands", data: { nodes: [r.data?.data], notes: [] }, title: `One-line installer for ${g.evaluation.suggested_node_name}` });
                return r;
              })}><LuPlus aria-hidden="true" /> One-line installer for {g.evaluation.suggested_node_name}</button>
              <button type="button" className="cs-btn" onClick={() => setDrawer({ kind: "addNode", group: g })}><LuPlus aria-hidden="true" /> Add node…</button>
              {g.mode === "active_active" && g.dns_provider_id && <button type="button" className="cs-btn" onClick={() => setDrawer({ kind: "dns", group: g })}><LuGlobe aria-hidden="true" /> Add node to DNS</button>}
            </div>
          </div>
        </div>))}

      <div className="cs-card">
        <div className="cs-row">
          <div><h2><LuNetwork aria-hidden="true" /> HA groups &amp; scaling</h2>
            <span className="cs-sub">{d?.vm_note || ""}</span></div>
          <div className="wo-actions">
            <button type="button" className="cs-btn" onClick={load}><LuRefreshCw aria-hidden="true" /> Refresh</button>
            <button type="button" className="cs-btn cs-btn-primary" onClick={() => setDrawer({ kind: "enable" })}><LuPlus aria-hidden="true" /> Enable HA</button>
          </div>
        </div>
        {d && groups.length === 0 && <div className="cs-empty">No HA group yet. “Enable HA” creates a group (active-passive with a virtual IP, or active-active behind DNS / a load balancer),
          registers its nodes and prints the exact setup-waf.sh command for each server.</div>}
        <div className="wv-groups">
          {groups.map((g) => {
            const members = g.nodes.map((id) => byId[id]).filter(Boolean);
            return (
              <div key={g.id} className="wv-group">
                <div className="cs-row">
                  <div><b>{g.name}</b> <span className={`wo-pill ${GROUP_TONE[g.status.state]}`}>{g.status.state}</span>
                    <div className="cs-sub">{MODE_LABEL[g.mode]}{g.virtual_ip ? ` · VIP ${g.virtual_ip}` : ""}{g.mode === "active_passive" ? ` · router id ${g.ha_router_id}` : ""}
                      {" · "}{g.site_ids ? `${g.site_ids.length} site(s)` : "every proxied site"}</div></div>
                  <div className="wo-actions">
                    <button type="button" className="cs-btn" onClick={() => setDrawer({ kind: "history", target: { kind: "group", id: g.id, name: g.name } })}><LuChartLine aria-hidden="true" /> Load</button>
                    <button type="button" className="cs-btn cs-btn-primary" onClick={() => scaling.open(g.id)}><LuGauge aria-hidden="true" /> Scaling</button>
                    <button type="button" className="cs-btn" onClick={() => setDrawer({ kind: "scaling", group: g })}><LuPencil aria-hidden="true" /> Scaling &amp; DNS</button>
                    <button type="button" className="cs-btn" onClick={() => setDrawer({ kind: "addNode", group: g })}><LuPlus aria-hidden="true" /> Add node</button>
                    {g.mode === "active_active" && !lbs[g.id] && <button type="button" className="cs-btn" disabled={!g.dns_provider_id} title={g.dns_provider_id ? "" : "link an API DNS provider under Scaling & DNS"}
                      onClick={() => setDrawer({ kind: "dns", group: g })}><LuGlobe aria-hidden="true" /> DNS nodes</button>}
                    {lbs[g.id] && <button type="button" className="cs-btn" onClick={() => setDrawer({ kind: "lb", group: g })}><LuGlobe aria-hidden="true" /> Load balancer</button>}
                  </div>
                </div>
                <p className="wo-hint">{g.status.detail}{!g.status.consistent && ` — nodes run different configurations: ${g.status.versions.join(", ")}`}</p>
                {lbs[g.id] && <p className="wo-hint">OCI Network Load Balancer <b className="wo-mono">{lbs[g.id].public_ip || lbs[g.id].state}</b>
                  {" · "}{lbs[g.id].backends.filter((b) => b.state === "added").length}/{lbs[g.id].backends.length} backend(s){lbs[g.id].dns_hint ? ` — ${lbs[g.id].dns_hint}` : ""}</p>}
                {cloudLbs[g.id] && <p className="wo-hint" data-testid={`cloud-lb-${g.id}`}>{cloudLbs[g.id].kind} <b className="wo-mono">{cloudLbs[g.id].public_ip || "address not known"}</b>
                  {cloudLbs[g.id].name ? ` · ${cloudLbs[g.id].name}` : ""}{` · ports ${(cloudLbs[g.id].ports || []).join(", ")}`}
                  {cloudLbs[g.id].created_by_guardlynx ? " · created by RADIS" : ""}{cloudLbs[g.id].dns_hint ? ` — ${cloudLbs[g.id].dns_hint}` : ""}
                  {cloudLbs[g.id].error ? <span className="wo-bad"> — {cloudLbs[g.id].error}</span> : null}</p>}
                <div className="wv-nodes">
                  {members.map((n) => <span key={n.id} className={`wo-pill ${ROLE_TONE[n.role] || GW_TONE[n.status] || ""}`}>{n.name} · {ROLE_LABEL[n.role] || n.role}</span>)}
                  {members.length === 0 && <span className="cs-sub">no node yet — Add node</span>}
                </div>
                <ScalingSummary ev={g.evaluation} />
              </div>);
          })}
        </div>
      </div>

      <div className="cs-card">
        <div className="cs-row"><div><h2><LuServerCog aria-hidden="true" /> Node jobs</h2>
          <span className="cs-sub">Nodes being added or removed — automatically in Oracle Cloud or with the one-line installer — step by step.</span></div></div>
        <JobsPanel jobs={jobs} onChanged={load} setMsg={setMsg} setError={setError}
          confirmBox={(c) => setConfirm({ ...c, run: () => { setConfirm(null); c.run(); } })} />
      </div>

      <div className="cs-card">
        <div className="cs-row"><div><h2><LuServerCog aria-hidden="true" /> Nodes</h2>
          <span className="cs-sub">Live load from the 8.9 agent (every ~10 s) and traffic of the last 5 min from the rollups.{d?.latest_version ? ` Current gateway version ${d.latest_version}.` : ""}</span></div></div>
        {confirm && <Confirm text={confirm.text} action={confirm.action} danger={confirm.danger} onYes={confirm.run} onNo={() => setConfirm(null)} />}
        <div className="cs-table-wrap">
          <table className="cs-table wa-nodes">
            <thead><tr><th>Node</th><th>Role</th><th>Load</th><th>Traffic (5 min)</th><th>Configuration</th><th>HA</th><th>State</th><th aria-label="actions" /></tr></thead>
            <tbody>
              {nodes.map((n) => {
                const l = n.load || {}; const t = n.traffic || {};
                const canHa = n.supports?.ha_control && n.status === "online";
                return (
                  <tr key={n.id}>
                    <td><b>{n.name}</b><div className="cs-sub">{n.group?.name ? `${n.group.name}${n.group.virtual_ip ? ` · VIP ${n.group.virtual_ip}` : ""}` : "no group"}</div>
                      <div className="cs-sub">{n.agent_version ? `gateway ${n.agent_version}` : n.status === "pending" ? "" : "before 8.8"}{n.remote_ip ? ` · ${n.remote_ip}` : ""}</div>
                      {n.update_available && <span className="wo-pill wo-warn" title="sudo bash update-gateway.sh on the gateway server">update available → {n.latest_version}</span>}</td>
                    <td><span className={`wo-pill ${ROLE_TONE[n.role] || ""}`}>{ROLE_LABEL[n.role] || n.role}</span>
                      {n.drain && <div className="cs-sub">draining: out of DNS plans, low VRRP priority</div>}</td>
                    <td className="cs-sub wa-load">{l.cpu_pct != null || l.rps != null ? (<>
                      <div><b>{n1(l.rps)}</b> req/s · <b>{n1(l.cpu_pct, "%")}</b> CPU</div>
                      <div>{n1(l.mem_pct, "%")} memory{l.mem_used_mb ? ` (${Math.round(l.mem_used_mb)} / ${Math.round(l.mem_total_mb || 0)} MB)` : ""}</div>
                      <div>{l.connections ?? "—"} connections · load {n1(l.load1)}</div>
                      {l.ts && <div>reported {ago(l.ts)}</div>}</>)
                      : n.supports?.load ? "waiting for the first report" : n.status === "pending" ? "—" : "needs gateway 8.9"}</td>
                    <td className="cs-sub">{t.requests != null ? (<>
                      <div><b>{t.rps}</b> req/s · p95 <b>{fmtMs(t.latency_p95_ms)}</b></div>
                      <div className={t.error_5xx_pct ? "wf-danger" : ""}>5xx {t.error_5xx_pct != null ? `${t.error_5xx_pct}%` : "—"} · {fmtBytes(t.bandwidth_bps / 8)}/s</div></>) : "no requests"}</td>
                    <td className="cs-sub">{n.applied_version ? <><span className="wo-mono">v{n.applied_version}</span> <span className={`wo-pill ${n.sync_state === "in_sync" ? "wo-ok" : n.sync_state === "failing" ? "wo-bad" : "wo-warn"}`}>{n.sync_state === "in_sync" ? "current" : n.sync_state}</span></> : "not applied yet"}
                      <div>{n.geoip ? "GeoIP loaded" : "no GeoIP"}{n.geo_warning ? " — geo blocks not enforced" : ""}</div></td>
                    <td className="cs-sub">{n.ha?.configured ? <><div>{n.ha.state || "state unknown"}{n.ha.priority != null ? ` · priority ${n.ha.priority}` : ""}</div>
                      <div>{n.ha.commands ? "console control ready" : "no host helper — rerun setup-waf.sh 8.9"}</div></> : n.group?.mode === "active_passive" ? "keepalived not configured" : "—"}</td>
                    <td><span className={`wo-pill ${GW_TONE[n.status] || ""}`}>{n.status}</span><div className="cs-sub">seen {ago(n.last_seen)}</div>
                      {n.last_error && <div className="cs-sub wo-wrap wf-danger" title={n.last_error}>{n.last_error.slice(0, 140)}</div>}
                      {n.last_command && <div className="cs-sub" title={n.last_command.output}>last command {n.last_command.cmd}: {n.last_command.ok ? "ok" : "failed"}</div>}
                      {n.pending_commands?.length > 0 && <div className="cs-sub">{n.pending_commands.length} command(s) waiting for the agent</div>}</td>
                    <td><div className="wo-actions">
                      <button type="button" className="cs-btn" onClick={() => setDrawer({ kind: "history", target: { kind: "node", id: n.id, name: n.name } })}><LuChartLine aria-hidden="true" /> Load</button>
                      {n.group && !n.drain && <button type="button" className="cs-btn" onClick={() => setConfirm({ text: `Drain ${n.name}? It leaves DNS plans and gives up the virtual IP (priority 10) but keeps serving what still reaches it.`,
                        action: "Drain", run: () => run(() => api.post(`/waf/admin/nodes/${n.id}/drain`, { drain: true }, { skipGlobalLoader: true })) })}>Drain</button>}
                      {n.drain && <button type="button" className="cs-btn" onClick={() => run(() => api.post(`/waf/admin/nodes/${n.id}/drain`, { drain: false }, { skipGlobalLoader: true }))}>Undrain</button>}
                      {canHa && n.ha?.state === "MASTER" && <button type="button" className="cs-btn cs-btn-danger" onClick={() => setConfirm({ text: `Failover now: ${n.name} lowers its VRRP priority to 10 and the standby takes the virtual IP within ~3 s. Use “Restore priority” to make it preferred again.`,
                        action: "Failover now", run: () => run(() => cmd(n, { cmd: "failover" })) })}>Failover now</button>}
                      {canHa && n.ha?.priority != null && n.ha.priority <= 10 && !n.drain && <button type="button" className="cs-btn" onClick={() => run(() => cmd(n, { cmd: "ha_priority", restore: true }))}>Restore priority</button>}
                      {n.supports?.commands && n.status === "online" && <button type="button" className="cs-btn" onClick={() => run(() => cmd(n, { cmd: "probe_now" }))}>Probe origins</button>}
                      {n.status !== "pending" && <NodeOpsButtons node={n} onRestart={(x) => setDrawer({ kind: "restart", node: x })} onRemote={(x) => setDrawer({ kind: "remote", node: x })} />}
                    </div></td>
                  </tr>);
              })}
              {d && nodes.length === 0 && <tr><td colSpan={8}><div className="cs-empty">No gateway node yet — “Enable HA” registers them, or register a single gateway under WAF → Gateways.</div></td></tr>}
            </tbody>
          </table>
        </div>
        {restarts.length > 0 && (<><h3 className="wn-h">Restarts asked from the console</h3><RestartList rows={restarts} /></>)}
      </div>
      {nodes.length > 0 && <GatewayUpdates onChanged={load} />}

      {drawer?.kind === "enable" && <EnableHa sites={d?.sites || []} providers={d?.dns_providers || []} ungrouped={ungrouped} cloud={cloud || {}}
        onDone={(res) => { setDrawer({ kind: "commands", data: res, title: `Group ${res.group.name} created — run these commands` }); load(); }}
        onAutoDone={(res) => autoDone(res, `Group ${res.group.name} created — RADIS is creating the VM(s)`)}
        onCloudDone={(res) => { setDrawer({ kind: "cloudResult", data: res, title: `Group ${res.group.name} created` }); load(); }} onClose={() => setDrawer(null)} />}
      {drawer?.kind === "restart" && <NodeRestart node={drawer.node} onClose={() => { setDrawer(null); load(); }} onDone={load} />}
      {drawer?.kind === "remote" && <NodeRemote node={drawer.node} onClose={() => setDrawer(null)} />}
      {drawer?.kind === "cloudResult" && <CloudResult data={drawer.data} title={drawer.title} onClose={() => setDrawer(null)} />}
      {drawer?.kind === "autoResult" && <AutoResult data={drawer.data} title={drawer.title} onClose={() => setDrawer(null)} />}
      {drawer?.kind === "lb" && lbs[drawer.group.id] && <LbDrawer lb={lbs[drawer.group.id]} group={drawer.group}
        onChanged={(m) => { setDrawer(null); setMsg(m); load(); }} onClose={() => setDrawer(null)} />}
      {drawer?.kind === "commands" && <CommandsDrawer data={drawer.data} title={drawer.title} onClose={() => setDrawer(null)} />}
      {drawer?.kind === "addNode" && <AddNode group={drawer.group} ungrouped={ungrouped} cloud={cloud || {}} lb={lbs[drawer.group.id] || null}
        members={drawer.group.nodes.map((id) => byId[id]).filter(Boolean)}
        onDone={(res) => { setDrawer({ kind: "commands", data: { nodes: [res], notes: [res.token_note].filter(Boolean) }, title: `Add ${res.node.name} to ${drawer.group.name}` }); load(); }}
        onAutoDone={(res) => autoDone(res, `RADIS is creating the VM(s) for ${drawer.group.name}`)} onClose={() => setDrawer(null)} />}
      {drawer?.kind === "scaling" && <ScalingEditor group={drawer.group} providers={d?.dns_providers || []} cloud={cloud} onSaved={() => { setDrawer(null); setMsg("scaling settings saved"); load(); }} onClose={() => setDrawer(null)} />}
      {drawer?.kind === "dns" && <DnsNodeChange group={drawer.group} nodes={drawer.group.nodes.map((id) => byId[id]).filter(Boolean)}
        onDone={(m) => { setDrawer(null); setMsg(m); load(); }} onClose={() => setDrawer(null)} />}
      {drawer?.kind === "history" && <HistoryDrawer target={drawer.target} onClose={() => setDrawer(null)} />}
    </div>
  );
}
