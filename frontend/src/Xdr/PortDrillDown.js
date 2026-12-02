import React, { useCallback, useEffect, useMemo, useState } from "react";
import { LuArrowLeft, LuPlug, LuShieldBan, LuX, LuTriangleAlert } from "react-icons/lu";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import { when } from "../Response/Enforcement";
import BlockOptions, { blockBody, blockValid, resetTargetsCache } from "../Response/BlockOptions";
import SoftwareBlockDialog from "../Response/SoftwareBlockDialog";
import KillProcessButton from "../Response/KillProcess";
import { TraceButton } from "../Response/TraceDrawer";
import { IpLink, DesktopLink, DrillLink } from "../Response/EntityLink";
import { AlertRows, ConnTimeline, CopyBlock, Kpis, WindowSelect, fmtBytes } from "./drillParts";
import "../Response/IpDrillDown.css";
import "../Response/BlockOptions.css";
import "../Response/ResponseActions.css";
import "./XdrDrill.css";

/**
 * PortDrillDown (v9.3) — one port, everywhere or on one host (`ip`): the agents
 * that listen on it (process, user — Trace / Kill / Block software), who
 * connects to it (sources with machine names, processes, bytes, denied),
 * timeline, alerts naming it, and Block: the agents' firewall enforcer has no
 * port rules, so the panel says so and offers what IS supported — block the
 * sources inbound on the listening agents, block the listener as software, or
 * the host firewall commands per OS.
 */
export default function PortDrillDown({ port, ip, onClose, onPivot, onBack }) {
  const [hours, setHours] = useState(24);
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const [msg, setMsg] = useState(null);
  const [mode, setMode] = useState(null);            // null | "block"
  const [sw, setSw] = useState(null);                // listener to block as software
  const [picked, setPicked] = useState(() => new Set());
  const [opts, setOpts] = useState({ direction: "inbound", scope: "all", scope_groups: [], scope_agents: [] });
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => {
    setErr(null);
    api.get(`/xdr/port/${port}`, { params: { ip: ip || undefined, hours }, skipGlobalLoader: true })
      .then((r) => setD(r.data?.data))
      .catch((e) => setErr(e?.response?.data?.detail || e.message));
  }, [port, ip, hours]);
  useEffect(() => { load(); }, [load]);

  const openBlock = () => {
    const b = d?.block || {};
    setPicked(new Set(b.source_ips || []));
    setOpts({ direction: "inbound", scope: b.listener_agents?.length ? "agents" : "all", scope_groups: [], scope_agents: b.listener_agents || [] });
    setReason(""); setMode("block"); setMsg(null);
  };
  const applyBlock = async () => {
    setBusy(true); setErr(null);
    try {
      const r = await api.post("/response/block", { ips: [...picked], reason: reason || `sources of port ${port}${ip ? ` on ${ip}` : ""} (port drill-down)`,
        deny_on_sites: false, ...blockBody(opts) }, { skipGlobalLoader: true });
      setMsg(r.data?.message); setMode(null); resetTargetsCache(); load();
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
    finally { setBusy(false); }
  };
  const toggle = (s) => setPicked((cur) => { const n = new Set(cur); if (n.has(s)) n.delete(s); else n.add(s); return n; });

  const t = d?.totals;
  const lis0 = d?.listeners?.[0];
  const label = `Port ${port}${ip ? ` on ${ip}` : ""}`;
  const commands = useMemo(() => (d?.block?.commands || []), [d]);

  return (
    <>
      <Drawer className="ipd xdd" label={`Drill-down for ${label}`} onClose={onClose}>
        <header className="ipd-head">
          <div className="ipd-id">
            {onBack ? <button type="button" className="ipd-close" onClick={onBack} aria-label="Back"><LuArrowLeft aria-hidden="true" /></button>
              : <LuPlug aria-hidden="true" />}
            <div>
              <strong className="ipd-ip">{port}{d?.service ? <span className="ipd-sub"> {d.service}</span> : null}</strong>
              <span className="ipd-sub">
                {ip ? <>on <IpLink ip={ip} onPivot={onPivot} />{d?.host?.agents?.length ? <> · {d.host.agents.map((a) => (
                  <DesktopLink key={a.agent_name} agentName={a.agent_name} label={a.host_name || a.agent_name} onPivot={onPivot} />))}</> : null}</>
                  : "every host"} · {(d?.transports || []).join(" / ") || "tcp"} · last <WindowSelect value={hours} onChange={setHours} />
              </span>
            </div>
          </div>
          <div className="ipd-actions">
            {lis0?.process_name && <TraceButton agentName={lis0.agent_name} processName={lis0.process_name} label="Trace listener"
              title={`Trace ${lis0.process_name} on ${lis0.agent_name}, the program listening on ${port}`} />}
            <button type="button" className="ipd-btn ipd-btn-danger" disabled={!d} onClick={openBlock}>
              <LuShieldBan aria-hidden="true" /> Block port</button>
            <button type="button" className="ipd-close" onClick={onClose} aria-label="Close"><LuX aria-hidden="true" /></button>
          </div>
        </header>

        {mode === "block" && d && (
          <section className="bo-panel" aria-label="Block port">
            <h4>Block port {port}{ip ? ` on ${ip}` : ""}</h4>
            <div className="xdd-warn" role="note"><LuTriangleAlert aria-hidden="true" /> <span>{d.block.endpoint_port_block.reason}</span></div>
            <h4 className="xdd-h4">1 · Block the sources that connect to it</h4>
            {d.block.source_ips.length === 0 ? <div className="ipd-empty">No source address outside your agents was seen connecting to this port.</div> : (
              <div className="xdd-picks">
                {d.block.source_ips.slice(0, 200).map((s) => (
                  <label key={s} className="xdr-check"><input type="checkbox" checked={picked.has(s)} onChange={() => toggle(s)} /> <code>{s}</code></label>
                ))}
              </div>
            )}
            <BlockOptions value={opts} onChange={setOpts} idPrefix="pdd" />
            <div className="cs-field"><label htmlFor="pdd-reason">Reason (optional)</label>
              <input id="pdd-reason" value={reason} onChange={(e) => setReason(e.target.value)} placeholder="ticket, finding…" /></div>
            <div className="bo-actions">
              <span className="bo-hint">{picked.size} address(es) go on the blocklist; agents in scope drop them within seconds.</span>
              <button type="button" className="cs-btn" onClick={() => setMode(null)} disabled={busy}>Cancel</button>
              <button type="button" className="cs-btn cs-btn-danger" disabled={busy || !picked.size || !blockValid(opts)} onClick={applyBlock}>
                {busy ? "Applying…" : `Apply block (${picked.size})`}</button>
            </div>
            <h4 className="xdd-h4">2 · Block the listening program</h4>
            <span className="bo-hint">{d.listeners.length ? "Use Block software on a listener below (its network access and/or running it)." : "No listener was seen."}</span>
            <h4 className="xdd-h4">3 · Host firewall commands (run on the machine)</h4>
            {commands.map((c) => (
              <div key={c.os} className="xdd-cmds">
                <strong>{c.shell}</strong>
                {c.inbound ? <>
                  <CopyBlock label="Block inbound" text={c.inbound} />
                  <CopyBlock label="Block outbound" text={c.outbound} />
                  <CopyBlock label="Undo" text={c.undo} />
                </> : null}
                <span className="bo-hint">{c.note}</span>
              </div>
            ))}
          </section>
        )}
        {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
        {err && <div className="ipd-err">{String(err)}</div>}
        {!d && !err && <div className="ipd-empty">Looking for the port in the telemetry…</div>}

        {d && (
          <>
            <Kpis items={[[t.connections, "connections"], [t.sources, "sources"], [t.denied, "denied", t.denied ? "xdr-deny" : ""],
              [t.listeners, "listeners"], [fmtBytes(t.bytes), "transferred"]]} />
            <ConnTimeline timeline={d.timeline} />

            <section className="ipd-sec">
              <h3>Listening on it <span>{d.listeners.length}</span></h3>
              {d.listeners.length === 0 && <div className="ipd-empty">No agent reported a listener on {port} — the network collector reports listening sockets; firewall syslog cannot tell.</div>}
              {d.listeners.map((l, i) => (
                <article key={i} className="ipd-proc">
                  <div className="ipd-proc-head">
                    <DesktopLink agentName={l.agent_name} label={l.host_name ? `${l.host_name} (${l.agent_name})` : l.agent_name} onPivot={onPivot} />
                    {l.process_name ? <DrillLink target={{ type: "process", agent_name: l.agent_name, process_name: l.process_name, process_executable: l.process_executable }}
                      onPivot={onPivot}>{l.process_name}</DrillLink> : <span className="ipd-sub">process not identified</span>}
                    {l.inferred && <span className="ipd-chip ipd-chip-mid" title="accepted connections on the port, no LISTEN row reported">inferred</span>}
                    <span className="ipd-proc-n">{l.user ? `user ${l.user} · ` : ""}{l.pid ? `pid ${l.pid} · ` : ""}{l.local_ip || ""} · {when(l.last_seen)}</span>
                  </div>
                  {l.process_executable && <code className="ipd-code">{l.process_executable}</code>}
                  <div className="ra-actions">
                    {l.process_name && <TraceButton size="sm" agentName={l.agent_name} processName={l.process_name} />}
                    {l.process_name && <button type="button" className="cs-btn cs-btn-danger ra-btn-sm" onClick={() => setSw(l)}><LuShieldBan aria-hidden="true" /> Block software</button>}
                    {l.process_name && <KillProcessButton size="sm" agentName={l.agent_name} processName={l.pid ? undefined : l.process_name}
                      pid={l.pid || undefined} path={l.process_executable} onDone={(m) => { setMsg(m); load(); }} />}
                  </div>
                </article>
              ))}
            </section>

            <section className="ipd-sec">
              <h3>Who connects to it <span>{d.connections.length}</span></h3>
              {d.connections.length === 0 && <div className="ipd-empty">No connection to {port} in the window (endpoint network collector and firewall syslog).</div>}
              {d.connections.length > 0 && (
                <div className="cs-table-wrap"><table className="cs-table xdd-table">
                  <thead><tr><th>Source</th><th>Destination</th><th>Seen by</th><th>Conns</th><th>Denied</th><th>Bytes</th><th>Last seen</th></tr></thead>
                  <tbody>{d.connections.slice(0, 300).map((c, i) => (
                    <tr key={i}>
                      <td>{c.source_ip ? <IpLink ip={c.source_ip} onPivot={onPivot} /> : "—"}
                        {c.source_agent && <div><DesktopLink agentName={c.source_agent.agent_name} label={c.source_agent.host_name || c.source_agent.agent_name} onPivot={onPivot} /></div>}
                        {c.source_process && <div className="cs-sub">{c.source_agent ? <DrillLink target={{ type: "process", agent_name: c.source_agent.agent_name, process_name: c.source_process }}
                          onPivot={onPivot}>{c.source_process}</DrillLink> : c.source_process}{c.source_user ? ` · ${c.source_user}` : ""}</div>}</td>
                      <td>{c.dest_ip ? <IpLink ip={c.dest_ip} onPivot={onPivot} subnet={false} /> : "—"}
                        {c.dest_agent && <div><DesktopLink agentName={c.dest_agent.agent_name} label={c.dest_agent.host_name || c.dest_agent.agent_name} onPivot={onPivot} /></div>}
                        {c.dest_process && <div className="cs-sub">{c.dest_process}</div>}</td>
                      <td className="cs-sub">{c.seen_by}</td>
                      <td>{c.connections}</td>
                      <td>{c.denied ? <span className="xdr-deny">{c.denied}</span> : "0"}</td>
                      <td className="cs-sub">{fmtBytes(c.bytes)}</td>
                      <td className="cs-sub">{when(c.last_seen)}</td>
                    </tr>
                  ))}</tbody>
                </table></div>
              )}
            </section>

            <section className="ipd-sec">
              <h3>Alerts naming it <span>{d.alerts.length}</span></h3>
              <AlertRows alerts={d.alerts} onPivot={onPivot} when={when} empty={`No alert mentions port ${port} in the window.`} />
            </section>
          </>
        )}
      </Drawer>
      {sw && (
        <SoftwareBlockDialog onClose={() => setSw(null)} onDone={(m) => { setMsg(m); load(); }}
          initial={{ name: sw.process_name, path: sw.process_executable, agent_name: sw.agent_name }} />
      )}
    </>
  );
}
