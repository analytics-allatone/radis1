/* WAF → Admin → Enable HA (v9.5.1): where the nodes run and how visitors reach them, in one window.
     where   oci     Automatic in Oracle Cloud (VMs + OCI Network Load Balancer, as before)
             aws / azure / gcp / linode   RADIS creates the VMs from a template; front door = your cloud load
                     balancer, the RADIS LB pair or DNS only (POST /waf/frontdoor/enable-ha)
             manual  any server with the one-line installer; active-active can sit behind the RADIS LB pair
                     or DNS only with failover (POST /waf/admin/enable-ha + front_door)
   Nothing is created before Enable HA; VMs that the cloud bills are confirmed in the page first. */
import React from "react";
import { LuCloud, LuServer } from "react-icons/lu";

import { CopyLine } from "./WafCloudNodes";
import { TemplateFields, templateBody } from "./WafFrontDoor";
import "../Cloud/Cloud.css";
import "./WafFrontDoor.css";
import "./EnableHaClouds.css";

export const CLOUDS = ["aws", "azure", "gcp", "linode"];   // linode: v9.6.6
const CLOUD_TEXT = {
  aws: "RADIS creates EC2 instances from your template, installs the gateway and registers them in your Network Load Balancer target groups.",
  azure: "RADIS creates the VMs (NIC, public IP) from your template, installs the gateway and adds them to your Load Balancer backend pool.",
  gcp: "RADIS creates Compute Engine VMs from your template, installs the gateway and adds them to your instance group behind a passthrough Network Load Balancer.",
  linode: "RADIS creates Linodes from your template, installs the gateway and adds them as nodes of a NodeBalancer (ports 80 and 443) - one it creates for you, or one you already have.",
};
export const CLOUD_NAME = { aws: "AWS", azure: "Azure", gcp: "Google Cloud", linode: "Linode" };
export const DOORS = {
  cloud_lb: (lab) => [`Your ${lab} load balancer`, `RADIS registers each node in it once the node serves your sites. DNS points at the load balancer.`],
  lb_pair: () => ["RADIS LB pair", "Two small LB nodes share a virtual IP and pass connections (TLS untouched) to the WAF nodes with the PROXY protocol. DNS points at the virtual IP."],
  dns: () => ["DNS only (automatic failover)", "No load balancer: the hostnames resolve to every healthy node; RADIS removes / re-adds a node at your DNS provider."],
};

/** The five ways, as cards. Oracle Cloud needs its API key (Cloud & SSH keys); the others are always offered. */
export function WhereChoice({ where, onChange, cloud, opts }) {
  const oci = (cloud?.accounts_count || 0) > 0;
  const n = (p) => (opts?.accounts || []).filter((a) => a.provider === p).length;
  const card = (k, icon, title, text, extra, disabled = false) => (
    <button key={k} type="button" role="radio" aria-checked={where === k} className="cl-method" disabled={disabled} onClick={() => onChange(k)}>
      <b>{icon} {title}</b><span>{text}</span>{extra}
    </button>);
  return (
    <div className="cs-field">
      <label id="eh-where-l">Where should the WAF nodes run?</label>
      <div className="cl-methods eh-where" role="radiogroup" aria-labelledby="eh-where-l">
        {card("oci", <LuCloud aria-hidden="true" />, "Automatic in Oracle Cloud",
          "RADIS creates the VM(s), installs the gateway and puts an OCI Network Load Balancer in front.",
          !oci && <span>Needs an Oracle Cloud API key: <a href="/app/cloud">add one under Cloud &amp; SSH keys</a>.</span>, !oci)}
        {CLOUDS.map((p) => card(p, <LuCloud aria-hidden="true" />, `Automatic in ${CLOUD_NAME[p]}`, CLOUD_TEXT[p],
          opts && !n(p) && <span className="eh-note">No account yet — add one under Cloud monitoring → Accounts.</span>))}
        {card("manual", <LuServer aria-hidden="true" />, "Manual on my own servers",
          "Any server — another cloud, on-prem, VMware, an existing VM. You get a one-line installer and the setup-waf.sh command per node.")}
      </div>
    </div>);
}

export function initialCloud(provider) {
  return { provider, front_door: "cloud_lb", account_id: "", control_url: typeof window !== "undefined" ? window.location.origin : "",
    template: {}, count: 2, lb: { vip: "", router_id: 52, interface: "" }, lb_nodes: true,
    dns_provider_id: "", dns: { ttl: 60, fail_checks: 2, ok_checks: 2 } };
}

/** POST /waf/frontdoor/enable-ha body from the shared group fields + the cloud form. */
export function cloudEnableBody(base, c, confirm) {
  const body = { ...base, front_door: c.front_door, count: Number(c.count) || 0, confirm: !!confirm,
    cloud: { provider: c.provider, account_id: Number(c.account_id) || null, template: templateBody(c.template), control_url: c.control_url.trim() } };
  if (c.front_door === "lb_pair") {
    body.lb_pair = lbBody(c.lb);
    body.lb_nodes = !!c.lb_nodes;
  }
  if (c.front_door === "dns") {
    body.dns_provider_id = Number(c.dns_provider_id) || null;
    body.dns_failover = dnsBody(c.dns);
  }
  return body;
}

export const lbBody = (lb) => ({ vip: String(lb.vip || "").trim(), router_id: Number(lb.router_id) || 52, interface: String(lb.interface || "").trim() || null });
export const dnsBody = (d) => ({ enabled: true, ttl: Number(d.ttl) || 60, fail_checks: Number(d.fail_checks) || 2, ok_checks: Number(d.ok_checks) || 2 });

export function LbPairFields({ lb, onChange, lbNodes, onLbNodes, idPrefix = "eh" }) {
  return (<>
    <h4 className="eh-sub">RADIS LB pair</h4>
    <div className="wo-grid3">
      <div className="cs-field"><label htmlFor={`${idPrefix}-vip`}>Virtual IP *</label>
        <input id={`${idPrefix}-vip`} required value={lb.vip} onChange={(e) => onChange({ ...lb, vip: e.target.value })} placeholder="10.0.0.100" />
        <span className="wo-hint">A free address in the LB nodes' subnet; DNS points at it.</span></div>
      <div className="cs-field"><label htmlFor={`${idPrefix}-lbrid`}>VRRP router id</label>
        <input id={`${idPrefix}-lbrid`} type="number" min={1} max={255} value={lb.router_id} onChange={(e) => onChange({ ...lb, router_id: e.target.value })} />
        <span className="wo-hint">Not 51 (the WAF nodes' id).</span></div>
      <div className="cs-field"><label htmlFor={`${idPrefix}-lbif`}>Interface</label>
        <input id={`${idPrefix}-lbif`} value={lb.interface} onChange={(e) => onChange({ ...lb, interface: e.target.value })} placeholder="default route NIC" /></div>
    </div>
    <label className="wo-check"><input type="checkbox" checked={lbNodes} onChange={(e) => onLbNodes(e.target.checked)} /> Also give me the two LB node installers now (primary and backup; 2 vCPU / 2 GB Linux servers)</label>
  </>);
}

export function DnsFailoverFields({ providers, providerId, onProvider, dns, onChange, idPrefix = "eh" }) {
  return (<>
    <h4 className="eh-sub">DNS failover</h4>
    <div className="wo-grid3">
      <div className="cs-field"><label htmlFor={`${idPrefix}-dnsp`}>DNS provider *</label>
        <select id={`${idPrefix}-dnsp`} value={providerId} onChange={(e) => onProvider(e.target.value)}>
          <option value="">— pick (WAF → Proxy → DNS providers) —</option>
          {providers.map((p) => <option key={p.id} value={p.id}>{p.name} ({p.kind}{p.kind === "manual" ? ": alerts only" : ""})</option>)}</select></div>
      <div className="cs-field"><label htmlFor={`${idPrefix}-ttl`}>Record TTL (s)</label>
        <input id={`${idPrefix}-ttl`} type="number" min={1} max={86400} value={dns.ttl} onChange={(e) => onChange({ ...dns, ttl: e.target.value })} /></div>
      <div className="cs-field"><label htmlFor={`${idPrefix}-fc`}>Remove after failed checks / re-add after good checks</label>
        <div className="eh-pair">
          <input id={`${idPrefix}-fc`} aria-label="Remove after failed checks" type="number" min={1} max={10} value={dns.fail_checks} onChange={(e) => onChange({ ...dns, fail_checks: e.target.value })} />
          <input aria-label="Re-add after good checks" type="number" min={1} max={10} value={dns.ok_checks} onChange={(e) => onChange({ ...dns, ok_checks: e.target.value })} /></div>
        <span className="wo-hint">One check every 30 s.</span></div>
    </div>
  </>);
}

/** The AWS / Azure / Google Cloud / Linode part of Enable HA. */
export function CloudEnableFields({ opts, f, setF }) {
  const lab = opts.provider_labels[f.provider];
  const accounts = opts.accounts.filter((a) => a.provider === f.provider);
  const set = (p) => setF({ ...f, ...p });
  return (<>
    <div className="cs-field"><label id="eh-door-l">How visitors reach the nodes</label>
      <div className="wfd-doors eh-doors" role="radiogroup" aria-labelledby="eh-door-l">
        {Object.entries(DOORS).map(([k, fn]) => { const [t, h] = fn(lab); return (
          <button key={k} type="button" role="radio" aria-checked={f.front_door === k} className={`wfd-door${f.front_door === k ? " on" : ""}`}
            onClick={() => set({ front_door: k })}><strong>{t}</strong><span>{h}</span></button>); })}
      </div></div>
    <div className="wo-grid3">
      <div className="cs-field"><label htmlFor="eh-acct">{lab} account *</label>
        <select id="eh-acct" value={f.account_id} onChange={(e) => set({ account_id: e.target.value })}>
          <option value="">— pick (Cloud monitoring → Accounts) —</option>
          {accounts.map((a) => <option key={a.id} value={a.id}>{a.name}{a.last_test_ok === false ? " (last test failed)" : ""}</option>)}</select>
        {!accounts.length && <span className="wo-hint">None yet: add one under <a href="/app/cloud-monitoring">Cloud monitoring → Accounts</a>
          ({f.provider === "linode" ? "a Linode token with Linodes and NodeBalancers Read/Write" : "with the write permissions in UPGRADE-v9.5-waf-ha.md"}).</span>}
        {f.provider === "linode" && accounts.length > 0 && <span className="wo-hint">The account's API token needs <strong>Linodes: Read/Write</strong> and
          <strong> NodeBalancers: Read/Write</strong>; a read-only monitoring token cannot create nodes.</span>}</div>
      <div className="cs-field"><label htmlFor="eh-url">RADIS address the VMs reach *</label>
        <input id="eh-url" value={f.control_url} onChange={(e) => set({ control_url: e.target.value })} placeholder="https://guardlynx.example.com" /></div>
      <div className="cs-field"><label htmlFor="eh-count">WAF nodes to create now</label>
        <select id="eh-count" value={f.count} onChange={(e) => set({ count: Number(e.target.value) })}>
          {[0, 1, 2, 3, 4].map((n) => <option key={n} value={n}>{n === 0 ? "none yet (save the group only)" : n}</option>)}</select></div>
    </div>
    <h4 className="eh-sub">{lab} node template</h4>
    <TemplateFields fields={opts.fields[f.provider] || []} template={f.template} onChange={(t) => set({ template: t })} idPrefix="eh-t" label={`${lab} node template`}
      provider={f.provider} accountId={f.account_id} />
    {f.provider === "linode" && !f.account_id && <p className="cs-sub">Pick the Linode account first: regions, plans, images, firewalls and NodeBalancers are read from it.</p>}
    {f.front_door === "lb_pair" && <LbPairFields lb={f.lb} onChange={(lb) => set({ lb })} lbNodes={f.lb_nodes} onLbNodes={(v) => set({ lb_nodes: v })} />}
    {f.front_door === "dns" && <DnsFailoverFields providers={opts.dns_providers} providerId={f.dns_provider_id} onProvider={(v) => set({ dns_provider_id: v })}
      dns={f.dns} onChange={(dns) => set({ dns })} />}
  </>);
}

/** LB pair node installers returned by Enable HA (shown once). */
export function LbNodeCommands({ lbNodes }) {
  if (!lbNodes?.length) return null;
  return (
    <div className="wo-secret">
      <b>RADIS LB nodes</b>
      <span className="wo-hint">Run each on its own Linux server (bash, as root). Replace the VRRP password with the SAME 1-8 characters on both.</span>
      {lbNodes.map((n) => <CopyLine key={n.gateway} label={`${n.gateway} — ${n.priority} (priority ${n.priority === "primary" ? 150 : 100})`} text={n.command} />)}
    </div>);
}
