import React, { useState } from "react";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import "./WafNodeOps.css";

/* v9.14 - which gateways serve a site (a cell of the Protected applications table) and the
   panel that attaches the site to gateway groups. Nothing is saved before Save. */

const errText = (e) => e?.response?.data?.detail || e?.response?.data?.message || e?.message || "the request failed";
const tone = (n) => (n.live ? "wo-ok" : n.status === "online" ? "wo-warn" : "wo-bad");
const nodeTitle = (n) => (n.live ? `${n.name}: serving this site now`
  : n.status === "online" ? `${n.name}: connected, but its running configuration does not contain this site yet`
    : n.standby ? `${n.name}: a stopped standby` : `${n.name}: ${n.status}`);

export function SiteGatewaysCell({ info, onOpen, hostname }) {
  if (!info) return <span className="cs-sub">loading</span>;
  const every = [...info.groups.flatMap((g) => g.nodes), ...info.ungrouped_nodes];
  return (
    <button type="button" className="wsg-cell" onClick={onOpen} aria-label={`Gateways of ${hostname}`} title="Show and change the gateways of this site">
      {info.groups.length === 0 && info.ungrouped_nodes.length === 0 && <span className="wo-pill wo-bad">no gateway</span>}
      {info.groups.map((g) => (
        <span key={g.id} className="wsg-line"><b>{g.name}</b> <span className="cs-sub">{g.nodes.filter((n) => n.live).length} of {g.nodes.length} live</span></span>))}
      {info.ungrouped_nodes.length > 0 && (
        <span className="wsg-line"><b>no group</b> <span className="cs-sub">{info.ungrouped_nodes.filter((n) => n.live).length} of {info.ungrouped_nodes.length} live</span></span>)}
      <span className="wsg-nodes">{every.slice(0, 6).map((n) => <span key={n.id} className={`wo-pill ${tone(n)}`} title={nodeTitle(n)}>{n.name}</span>)}
        {every.length > 6 && <span className="cs-sub">+{every.length - 6} more</span>}</span>
      {info.dns_failover && <span className="wo-pill wo-ok" title="The DNS records of this site follow the healthy nodes">DNS failover</span>}
    </button>);
}

export default function SiteGateways({ site, data, canWrite, onClose, onSaved }) {
  const info = data.sites[site.id] || { groups: [], ungrouped_nodes: [] };
  const start = info.groups.map((g) => g.id);
  const [sel, setSel] = useState(start);
  const [ack, setAck] = useState(false);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState(null);
  const dirty = [...sel].sort().join() !== [...start].sort().join();
  const nodesAfter = data.groups.filter((g) => sel.includes(g.id)).reduce((a, g) => a + g.node_count, 0) + data.ungrouped_nodes.length;
  const picked = data.groups.filter((g) => sel.includes(g.id));
  const failover = picked.some((g) => g.dns_failover.active);
  const toggle = (id) => { setSel((x) => (x.includes(id) ? x.filter((i) => i !== id) : [...x, id])); setAck(false); setMsg(null); };
  const save = async () => {
    setBusy(true); setMsg(null);
    try {
      const r = await api.put(`/waf/sites/${site.id}/gateways`, { group_ids: sel, acknowledged: ack }, { skipGlobalLoader: true });
      setMsg({ ok: true, text: r.data?.message || "Saved." });
      await onSaved();
    } catch (e) { setMsg({ ok: false, text: errText(e) }); }
    setBusy(false);
  };
  return (
    <Drawer className="wo-drawer" title={`Gateways of ${site.hostname}`} subtitle={`${info.live_count ?? 0} of ${info.node_count ?? 0} gateway node(s) serve it now`}
      onClose={onClose} closeOnScrim={false} width="xl">
      <div className="wn-body" data-testid="wsg">
        {msg && <div className={`cs-msg ${msg.ok ? "cs-msg-ok" : "cs-msg-err"}`} role={msg.ok ? "status" : "alert"}>{msg.text}</div>}
        <p className="cs-sub">A site is served by every node of the gateway groups it is attached to, and by nodes that are in no group. Attach it to a
          group with two or more nodes for a second gateway; when that group's front door is "DNS only", the DNS records follow the healthy nodes.</p>
        {data.groups.length === 0 && <div className="cs-empty">There is no gateway group yet. Create one in WAF, Admin (Enable HA); nodes in no group serve every site.</div>}
        <ul className="wsg-groups">
          {data.groups.map((g) => {
            const on = sel.includes(g.id);
            const cur = info.groups.find((x) => x.id === g.id);
            return (
              <li key={g.id} className={on ? "on" : ""}>
                <label className="wn-check"><input type="checkbox" checked={on} disabled={busy || !canWrite} onChange={() => toggle(g.id)} />
                  <span><b>{g.name}</b> <span className="cs-sub">{g.node_count} node(s) - {g.mode === "active_active" ? "all active" : "one active, others standby"} - front door: {g.front_door_label}</span></span></label>
                {g.all_sites && <div className="cs-sub wsg-in">This group serves every site. Unticking it changes the group to a list of every other site.</div>}
                <div className="wsg-in">
                  {g.dns_failover.active
                    ? <span className="wo-pill wo-ok">DNS failover through {g.dns_failover.provider.label} "{g.dns_failover.provider.name}", TTL {g.dns_failover.ttl} s</span>
                    : <span className="cs-sub">No DNS failover: {g.dns_failover.why_not}.</span>}
                </div>
                {cur && cur.nodes.length > 0 && (
                  <div className="wsg-in wsg-nodes">{cur.nodes.map((n) => (
                    <span key={n.id} className={`wo-pill ${tone(n)}`} title={nodeTitle(n)}>{n.name}{n.address ? ` ${n.address}` : ""} - {n.live ? "serving" : n.status}</span>))}</div>)}
              </li>);
          })}
        </ul>
        {info.ungrouped_nodes.length > 0 && (<>
          <h4 className="wn-h">Nodes in no group (they serve every site)</h4>
          <div className="wsg-nodes">{info.ungrouped_nodes.map((n) => (
            <span key={n.id} className={`wo-pill ${tone(n)}`} title={nodeTitle(n)}>{n.name}{n.address ? ` ${n.address}` : ""} - {n.live ? "serving" : n.status}</span>))}</div>
        </>)}
        <h4 className="wn-h">After Save</h4>
        <p className="cs-sub">{nodesAfter} gateway node(s) will serve {site.hostname}
          {nodesAfter >= 2 ? (failover ? ", and its DNS records follow the healthy ones." : ". For automatic failover between them the group needs a front door: WAF, Admin, the group, Front door (a load balancer, a virtual IP, or DNS only with Cloudflare / AWS Route 53).")
            : nodesAfter === 1 ? ". One node: if it fails, the site is down." : "."}</p>
        {nodesAfter === 0 && (
          <div className="wn-ack danger"><label className="wn-check"><input type="checkbox" checked={ack} disabled={busy} onChange={(e) => setAck(e.target.checked)} />
            <span>This leaves {site.hostname} on no gateway: nothing serves it. I want that.</span></label></div>)}
        {!canWrite && <p className="cs-sub">Only an admin can change the gateways of a site.</p>}
        <div className="wn-btns">
          <button type="button" className="cs-btn cs-btn-primary" disabled={!canWrite || !dirty || busy || (nodesAfter === 0 && !ack)} onClick={save}>{busy ? "Saving..." : "Save"}</button>
          <button type="button" className="cs-btn" disabled={busy} onClick={onClose}>{dirty ? "Cancel" : "Close"}</button>
        </div>
      </div>
    </Drawer>);
}
