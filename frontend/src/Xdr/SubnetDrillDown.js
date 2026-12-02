import React, { useCallback, useEffect, useState } from "react";
import { LuArrowLeft, LuNetwork, LuShieldBan, LuShieldCheck, LuListPlus, LuX, LuTriangleAlert } from "react-icons/lu";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import { when } from "../Response/Enforcement";
import BlockOptions, { DEFAULT_BLOCK, blockBody, blockValid, directionLabel, resetTargetsCache } from "../Response/BlockOptions";
import { IpLink, DesktopLink, PortLink, PortList } from "../Response/EntityLink";
import { countryName } from "./CountryDrillDown";
import { AlertRows, ConnTimeline, Kpis, WindowSelect, fmtBytes } from "./drillParts";
import "../Response/IpDrillDown.css";
import "../Response/BlockOptions.css";
import "../Response/ResponseActions.css";
import "./XdrDrill.css";

/**
 * SubnetDrillDown (v9.3) — one CIDR: every host seen inside it (agents with
 * machine names, unknown hosts), traffic in / out / internal, top talkers, top
 * ports, outside peers with their country, alerts, blocklist entries that touch
 * it, and three actions, each confirmed in the page:
 *   Block subnet      → the blocklist (agents + gateways, optional WAF site deny lists),
 *                       after a preview of what else is inside (agents, server address)
 *   Allow list        → the threat-intelligence allow list (never flagged / auto-blocked)
 *   Deny list         → the threat-intelligence indicators (malicious)
 */
export default function SubnetDrillDown({ cidr, onClose, onPivot, onBack }) {
  const [hours, setHours] = useState(24);
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const [msg, setMsg] = useState(null);
  const [mode, setMode] = useState(null);           // null | block | allow | deny
  const [opts, setOpts] = useState(DEFAULT_BLOCK);
  const [onSites, setOnSites] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => {
    setErr(null);
    api.get("/xdr/subnet", { params: { cidr, hours }, skipGlobalLoader: true })
      .then((r) => setD(r.data?.data))
      .catch((e) => setErr(e?.response?.data?.detail || e.message));
  }, [cidr, hours]);
  useEffect(() => { load(); }, [load]);

  const net = d?.cidr || cidr;
  const open = (m) => { setMode(m); setReason(""); setMsg(null); setErr(null); if (m === "block") { setOpts(DEFAULT_BLOCK); setOnSites(false); } };
  const apply = async () => {
    setBusy(true); setErr(null);
    try {
      let r;
      if (mode === "block") {
        r = await api.post("/response/block", { ip: net, reason: reason || "subnet blocked from the XDR subnet drill-down",
          deny_on_sites: onSites, ...blockBody(opts) }, { skipGlobalLoader: true });
        resetTargetsCache();
      } else if (mode === "allow") {
        r = await api.post("/threat/allowlist", { type: "cidr", value: net, note: reason || "allow-listed from the XDR subnet drill-down" }, { skipGlobalLoader: true });
      } else {
        r = await api.post("/response/deny-list", { type: "cidr", value: net, reason: reason || undefined }, { skipGlobalLoader: true });
      }
      setMsg(r.data?.message || "Done"); setMode(null); load();
    } catch (e) {
      const status = e?.response?.status;
      setErr(status === 404 && mode === "allow" ? "The threat-intelligence allow list is not installed on this server." : (e?.response?.data?.detail || e.message));
    } finally { setBusy(false); }
  };

  const t = d?.totals;
  const bp = d?.block_preview;
  const covered = (d?.blocklist || []).some((e) => e.relation === "same" || e.relation === "covers");

  return (
    <Drawer className="ipd xdd" label={`Drill-down for subnet ${net}`} onClose={onClose}>
      <header className="ipd-head">
        <div className="ipd-id">
          {onBack ? <button type="button" className="ipd-close" onClick={onBack} aria-label="Back"><LuArrowLeft aria-hidden="true" /></button>
            : <LuNetwork aria-hidden="true" />}
          <div>
            <strong className="ipd-ip">{net}</strong>
            <span className="ipd-sub">
              {d ? `${d.private ? "private" : d.public ? "public" : "reserved"} · ${Number(d.addresses).toLocaleString("en-IN")} addresses` : "…"}
              {d?.geo?.country ? ` · ${countryName(d.geo.country)}${d.geo.city ? `, ${d.geo.city}` : ""}` : ""}
              {" "}· last <WindowSelect value={hours} onChange={setHours} />
            </span>
          </div>
        </div>
        <div className="ipd-actions">
          <button type="button" className="ipd-close" onClick={onClose} aria-label="Close"><LuX aria-hidden="true" /></button>
        </div>
      </header>
      <div className="ra-actions">
        <button type="button" className="cs-btn cs-btn-danger" disabled={!d || covered} title={covered ? "already covered by a blocklist entry" : undefined}
          onClick={() => open("block")}><LuShieldBan aria-hidden="true" /> Block subnet</button>
        <button type="button" className="cs-btn" disabled={!d} onClick={() => open("allow")}><LuShieldCheck aria-hidden="true" /> Add to allow list</button>
        <button type="button" className="cs-btn" disabled={!d} onClick={() => open("deny")}><LuListPlus aria-hidden="true" /> Add to deny list</button>
      </div>

      {mode === "block" && bp && (
        <section className="bo-panel" aria-label="Block subnet">
          <h4>Block {net}?</h4>
          <div className="xdd-preview">
            <span><b>{Number(bp.addresses).toLocaleString("en-IN")}</b> addresses, <b>{bp.hosts_seen}</b> seen in the window</span>
            {bp.agents_inside.length > 0 && <span>Agents inside: {bp.agents_inside.map((a, i) => (
              <React.Fragment key={a.agent_name}>{i ? ", " : ""}<DesktopLink agentName={a.agent_name} label={a.host_name || a.agent_name} onPivot={onPivot} /></React.Fragment>))}</span>}
            {bp.existing.length > 0 && <span>Blocklist entries inside: {bp.existing.map((e) => `${e.entry} (${directionLabel(e.direction)})`).join(", ")}</span>}
          </div>
          {bp.warnings.map((w) => <div key={w} className="xdd-warn"><LuTriangleAlert aria-hidden="true" /> <span>{w}</span></div>)}
          <BlockOptions value={opts} onChange={setOpts} idPrefix="sdd" />
          <label className="xdr-check"><input type="checkbox" checked={onSites} onChange={(e) => setOnSites(e.target.checked)} /> Also add to every protected WAF site's deny list</label>
          <div className="cs-field"><label htmlFor="sdd-reason">Reason (optional)</label>
            <input id="sdd-reason" value={reason} onChange={(e) => setReason(e.target.value)} placeholder="ticket, finding…" /></div>
          <div className="bo-actions">
            <span className="bo-hint">The gateways apply it on their next sync; agents in scope within seconds.</span>
            <button type="button" className="cs-btn" onClick={() => setMode(null)} disabled={busy}>Cancel</button>
            <button type="button" className="cs-btn cs-btn-danger" onClick={apply} disabled={busy || !blockValid(opts)}>{busy ? "Applying…" : "Apply block"}</button>
          </div>
        </section>
      )}
      {(mode === "allow" || mode === "deny") && (
        <section className="bo-panel" aria-label={mode === "allow" ? "Confirm allow list" : "Confirm deny list"}>
          <h4>{mode === "allow" ? `Add ${net} to the allow list?` : `Add ${net} to the deny list?`}</h4>
          <span className="bo-hint">{mode === "allow"
            ? "Threat intelligence never flags or automatically blocks an address in this range, and lifts the automatic blocks it already made for it. Manual blocks stay."
            : "Records the range as a malicious indicator in threat intelligence; its policy decides whether that blocks it."}</span>
          <div className="cs-field"><label htmlFor="sdd-note">{mode === "allow" ? "Note" : "Reason"} (optional)</label>
            <input id="sdd-note" value={reason} onChange={(e) => setReason(e.target.value)} /></div>
          <div className="bo-actions">
            <button type="button" className="cs-btn" onClick={() => setMode(null)} disabled={busy}>Cancel</button>
            <button type="button" className="cs-btn cs-btn-primary" onClick={apply} disabled={busy}>{busy ? "Saving…" : "Apply"}</button>
          </div>
        </section>
      )}
      {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
      {err && <div className="ipd-err">{String(err)}</div>}
      {!d && !err && <div className="ipd-empty">Collecting the hosts of {cidr}…</div>}

      {d && (
        <>
          <Kpis items={[[t.hosts, "hosts"], [t.agents, "agents"], [t.inbound, "in", "xdr-in"], [t.outbound, "out", "xdr-out"],
            [t.denied, "denied", t.denied ? "xdr-deny" : ""]]} />
          <div className="ipd-sub">internal {t.internal} · {fmtBytes(t.bytes_in)} in · {fmtBytes(t.bytes_out)} out · {t.unknown_hosts} unknown host(s)</div>
          <ConnTimeline timeline={d.timeline} />
          {covered && <div className="ipd-banner"><LuShieldBan aria-hidden="true" /> Blocked: {d.blocklist.filter((e) => e.relation !== "inside").map((e) =>
            `${e.entry} (${directionLabel(e.direction)} on ${e.scope_label})`).join(", ")}</div>}

          <section className="ipd-sec">
            <h3>Hosts <span>{d.hosts.length}</span></h3>
            {d.hosts.length === 0 && <div className="ipd-empty">No host of {net} was seen in the window and no enrolled agent has an address in it.</div>}
            {d.hosts.length > 0 && (
              <div className="cs-table-wrap"><table className="cs-table xdd-table">
                <thead><tr><th>Address</th><th>Machine</th><th>Conns</th><th>Bytes</th><th>Ports served</th><th>Processes</th><th>Last seen</th></tr></thead>
                <tbody>{d.hosts.slice(0, 300).map((h) => (
                  <tr key={h.ip}>
                    <td><IpLink ip={h.ip} onPivot={onPivot} subnet={false} />{h.country ? <div className="cs-sub">{h.country}{h.city ? `, ${h.city}` : ""}</div> : null}</td>
                    <td>{h.agent ? <><DesktopLink agentName={h.agent.agent_name} label={h.agent.host_name || h.agent.agent_name} onPivot={onPivot} />
                      <div className="cs-sub">{h.agent.online ? "online" : "offline"}</div></> : <span className="cs-sub">unknown host</span>}</td>
                    <td>{h.connections}{h.denied ? <span className="xdr-deny"> · {h.denied} denied</span> : null}</td>
                    <td className="cs-sub">{fmtBytes(h.bytes)}</td>
                    <td><PortList ports={h.ports} ip={h.ip} onPivot={onPivot} /></td>
                    <td className="cs-sub">{h.processes.join(", ") || "—"}</td>
                    <td className="cs-sub">{when(h.last_seen)}</td>
                  </tr>
                ))}</tbody>
              </table></div>
            )}
          </section>

          <section className="ipd-sec">
            <h3>Top talkers <span>{d.top_talkers.length}</span></h3>
            {d.top_talkers.length === 0 && <div className="ipd-empty">No traffic in the window.</div>}
            {d.top_talkers.map((h) => (
              <div key={h.ip} className="ipd-row">
                <span className="ipd-row-main"><IpLink ip={h.ip} onPivot={onPivot} subnet={false} />
                  {h.agent ? <> · <DesktopLink agentName={h.agent.agent_name} label={h.agent.host_name || h.agent.agent_name} onPivot={onPivot} /></> : null}</span>
                <span className="ipd-sub">{fmtBytes(h.bytes)} · {h.connections} conn · {h.peers} peer(s)</span>
              </div>
            ))}
          </section>

          <section className="ipd-sec">
            <h3>Top ports <span>{d.top_ports.length}</span></h3>
            {d.top_ports.length === 0 && <div className="ipd-empty">No port seen.</div>}
            <div className="ipd-fwv">{d.top_ports.map((p) => (
              <span key={`${p.port}-${p.transport}`} className="ipd-chip">{p.transport || "?"}/<PortLink port={p.port} onPivot={onPivot} />
                {p.service ? ` ${p.service}` : ""} <b>{p.connections}</b>{p.denied ? <span className="xdr-deny"> {p.denied}✕</span> : null}</span>
            ))}</div>
          </section>

          <section className="ipd-sec">
            <h3>Outside peers <span>{d.peers.length}</span></h3>
            {d.peers.length === 0 && <div className="ipd-empty">No traffic to or from outside {net}.</div>}
            {d.peers.slice(0, 50).map((p) => (
              <div key={p.ip} className="ipd-row">
                <span className="ipd-row-main"><IpLink ip={p.ip} onPivot={onPivot} />
                  {p.country ? <span className="ipd-sub"> · {[p.city, p.country].filter(Boolean).join(", ")}</span> : null}
                  {p.agent ? <> · <DesktopLink agentName={p.agent.agent_name} label={p.agent.host_name || p.agent.agent_name} onPivot={onPivot} /></> : null}</span>
                <span className="ipd-sub">{p.connections} conn{p.denied ? ` · ${p.denied} denied` : ""} · {p.inside_hosts.length} inside host(s)</span>
              </div>
            ))}
          </section>

          <section className="ipd-sec">
            <h3>Alerts <span>{d.alerts.length}</span></h3>
            <AlertRows alerts={d.alerts} onPivot={onPivot} when={when} empty={`No alert on a host of ${net} in the window.`} />
          </section>

          {d.blocklist.length > 0 && (
            <section className="ipd-sec">
              <h3>Blocklist entries touching it <span>{d.blocklist.length}</span></h3>
              {d.blocklist.map((e) => (
                <div key={e.entry} className="ipd-row">
                  <span className="enf enf-blocked">{e.relation === "inside" ? "inside" : e.relation === "same" ? "this subnet" : "covers it"}</span>
                  <span className="ipd-row-main"><code>{e.entry}</code> · {directionLabel(e.direction)} on {e.scope_label}</span>
                  <span className="ipd-sub">{e.reason || e.source || ""}</span>
                </div>
              ))}
            </section>
          )}
        </>
      )}
    </Drawer>
  );
}
