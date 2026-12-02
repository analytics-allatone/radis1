import React, { useCallback, useEffect, useMemo, useState } from "react";
import { LuArrowLeft, LuListPlus, LuMonitor, LuRefreshCw, LuShieldBan } from "react-icons/lu";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import { when } from "../Response/Enforcement";
import SoftwareBlockDialog from "../Response/SoftwareBlockDialog";
import KillProcessButton from "../Response/KillProcess";
import { TraceButton } from "../Response/TraceDrawer";
import ActionHistory from "../Response/ActionHistory";
import HostContainers from "../Containers/HostContainers";   // v9.4 containers tab
import MachineMap from "./MachineMap";                         // v9.5 zoomable network map
import { AddrLink, DesktopLink, DrillLink, IpLink, PortLink, PortList, SubnetLink } from "../Response/EntityLink";
import { AlertRows, RiskChip, fmtBytes, WindowSelect } from "./drillParts";
import "../Response/IpDrillDown.css";
import "../Response/BlockOptions.css";
import "../Response/ResponseActions.css";
import "./XdrDrill.css";

export const DESKTOP_TABS = [
  ["overview", "Overview"], ["map", "Map"], ["processes", "Processes"], ["software", "Software"], ["network", "Network"],
  ["logins", "Logins"], ["alerts", "Alerts"], ["history", "Response history"],
  ["containers", "Containers"],   // v9.4
];

const baseName = (p) => String(p || "").replace(/\\/g, "/").split("/").pop();

/**
 * "Block software ▾" → this agent | its group | all agents, then the shared
 * SoftwareBlockDialog with that scope preset (its Apply is the confirmation).
 */
export function BlockSoftwareMenu({ agentName, group, ident, onDone, size = "sm", disabled, title }) {
  const [open, setOpen] = useState(false);
  const [dialog, setDialog] = useState(null);
  const cls = `cs-btn cs-btn-danger${size === "sm" ? " ra-btn-sm" : ""}`;
  const pick = (scope) => {
    setOpen(false);
    setDialog({ ...ident, agent_name: agentName,
      ...(scope === "agent" ? { scope: "agents", scope_agents: [agentName] } : scope === "group" ? { scope: "groups", scope_groups: [group] } : { scope: "all" }) });
  };
  return (
    <>
      {!open ? (
        <button type="button" className={cls} disabled={disabled} title={title} onClick={() => setOpen(true)}>
          <LuShieldBan aria-hidden="true" /> Block software</button>
      ) : (
        <span className="xdd-scope" role="group" aria-label={`Block ${ident.name || "software"} on`}>
          <span className="cs-sub">Block on</span>
          <button type="button" className="cs-btn ra-btn-sm" onClick={() => pick("agent")}>this agent</button>
          <button type="button" className="cs-btn ra-btn-sm" onClick={() => pick("group")} disabled={!group}
            title={group ? `every agent of group ${group}` : "this agent is in no group"}>{group ? `group ${group}` : "its group"}</button>
          <button type="button" className="cs-btn ra-btn-sm" onClick={() => pick("all")}>all agents</button>
          <button type="button" className="ipd-link" onClick={() => setOpen(false)}>Cancel</button>
        </span>
      )}
      {dialog && <SoftwareBlockDialog initial={dialog} onClose={() => setDialog(null)} onDone={(m) => onDone?.(m)} />}
    </>
  );
}

/** "Add hash / Add path to deny list" with the in-page confirmation. */
export function DenyListButtons({ agentName, sha256, path, onDone }) {
  const [ask, setAsk] = useState(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  const apply = async () => {
    setBusy(true); setErr(null);
    try {
      const r = await api.post("/response/deny-list", { type: ask.type, value: ask.value, agent_name: agentName }, { skipGlobalLoader: true });
      setAsk(null); onDone?.(r.data?.message);
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
    finally { setBusy(false); }
  };
  if (ask) {
    return (
      <div className="ra-confirm" role="group" aria-label="Confirm deny list">
        <strong className="ra-confirm-title">Add {ask.type === "sha256" ? "hash" : "path"} {ask.type === "sha256" ? `${ask.value.slice(0, 16)}…` : ask.value} to the deny list?</strong>
        <span className="ra-hint">Hands the indicator to the threat policy engine; when that module is not installed the console says so.</span>
        {err && <span className="ipd-err">{String(err)}</span>}
        <div className="bo-actions">
          <button type="button" className="cs-btn" onClick={() => setAsk(null)} disabled={busy}>Cancel</button>
          <button type="button" className="cs-btn cs-btn-primary" onClick={apply} disabled={busy}>{busy ? "Adding…" : "Apply"}</button>
        </div>
      </div>
    );
  }
  return (
    <>
      {sha256 && <button type="button" className="cs-btn ra-btn-sm" onClick={() => setAsk({ type: "sha256", value: sha256 })}><LuListPlus aria-hidden="true" /> Add hash</button>}
      {path && <button type="button" className="cs-btn ra-btn-sm" onClick={() => setAsk({ type: "path", value: path })}><LuListPlus aria-hidden="true" /> Add path</button>}
    </>
  );
}

function ProcActions({ agentName, group, p, onMsg }) {
  return (
    <div className="ra-actions">
      <TraceButton size="sm" agentName={agentName} pid={p.pid || undefined} createTime={p.create_time || undefined} processName={p.name} />
      <KillProcessButton size="sm" agentName={agentName} pid={p.pid || undefined} createTime={p.create_time || undefined} processName={p.name}
        path={p.exe} sha256={p.sha256} onDone={onMsg} />
      <BlockSoftwareMenu agentName={agentName} group={group} ident={{ name: p.name, path: p.exe, sha256: p.sha256 }} onDone={onMsg} />
      <DenyListButtons agentName={agentName} sha256={p.sha256} path={p.exe} onDone={onMsg} />
    </div>
  );
}

/**
 * DesktopDrillDown (v9.3) — one desktop / server (agent): overview, live
 * processes (Refresh asks the agent) + the process history telemetry saw,
 * installed software (inventory from the agent, Refresh asks it again), network
 * connections and listening ports (every address / port / subnet a link),
 * logins and logged-on users, alerts and the response actions taken on it.
 * Every process row: Kill / Trace / Block software (this agent | its group | all
 * agents) / Add hash or path to the deny list; every software row: Block (by
 * path / hash / name). Uninstall is not offered: no agent command exists for it.
 */
export default function DesktopDrillDown({ agentName, tab: initialTab, onClose, onPivot, onBack }) {
  const [tab, setTab] = useState(DESKTOP_TABS.some(([k]) => k === initialTab) ? initialTab : "overview");
  const [hours, setHours] = useState(24);
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const [msg, setMsg] = useState(null);
  const [live, setLive] = useState(null);
  const [liveBusy, setLiveBusy] = useState(false);
  const [swBusy, setSwBusy] = useState(false);
  const [q, setQ] = useState("");
  const [tick, setTick] = useState(0);

  const load = useCallback(() => {
    setErr(null);
    api.get(`/xdr/desktop/${encodeURIComponent(agentName)}`, { params: { hours }, skipGlobalLoader: true })
      .then((r) => setD(r.data?.data))
      .catch((e) => setErr(e?.response?.data?.detail || e.message));
  }, [agentName, hours]);
  useEffect(() => { load(); }, [load]);

  const loadLive = useCallback(async () => {
    setLiveBusy(true);
    try {
      const r = await api.get(`/xdr/desktop/${encodeURIComponent(agentName)}/live`, { skipGlobalLoader: true });
      setLive(r.data?.data);
    } catch (e) { setLive({ live: false, live_error: e?.response?.data?.detail || e.message, processes: [], users: [] }); }
    finally { setLiveBusy(false); }
  }, [agentName]);
  useEffect(() => { if (tab === "processes" && !live && !liveBusy) loadLive(); }, [tab, live, liveBusy, loadLive]);

  const refreshSoftware = async () => {
    setSwBusy(true); setErr(null);
    try {
      const r = await api.post(`/xdr/desktop/${encodeURIComponent(agentName)}/software/refresh`, {}, { skipGlobalLoader: true });
      setMsg(r.data?.message); load();
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
    finally { setSwBusy(false); }
  };
  const done = (m) => { if (m) setMsg(m); setTick((x) => x + 1); load(); };

  const a = d?.agent;
  const group = a?.group || null;
  const hostIp = a?.main_ip || a?.ips?.[0];
  const needle = q.trim().toLowerCase();
  const match = (o) => !needle || JSON.stringify(o).toLowerCase().includes(needle);
  const liveRows = useMemo(() => (live?.processes || []).filter(match), [live, needle]); // eslint-disable-line react-hooks/exhaustive-deps
  const histRows = useMemo(() => (d?.processes || []).filter(match), [d, needle]); // eslint-disable-line react-hooks/exhaustive-deps
  const swRows = useMemo(() => (d?.software || []).filter(match), [d, needle]); // eslint-disable-line react-hooks/exhaustive-deps

  const title = a ? (a.host_name || a.agent_name) : agentName;
  return (
    <Drawer className="ra-trace xdd xdd-desktop xdd-full" title={title} width="100vw"
      subtitle={a ? `${a.agent_name} · ${[a.os, a.release].filter(Boolean).join(" ")}` : agentName} onClose={onClose}
      headerActions={<>
        {onBack && <button type="button" className="cs-btn" onClick={onBack}><LuArrowLeft aria-hidden="true" /> Back</button>}
        <label className="cs-sub">last <WindowSelect value={hours} onChange={setHours} /></label>
      </>}>
      {err && <div className="ipd-err">{String(err)}</div>}
      {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
      {!d && !err && <div className="ipd-empty">Loading the desktop…</div>}
      {d && (
        <>
          <div className="ra-head">
            <div className="ra-head-id">
              <div className="ra-head-facts">
                <LuMonitor aria-hidden="true" className="xdd-icon" />
                <span className={`ra-live ${a.online ? "ra-live-on" : "ra-live-off"}`}>{a.online ? "online" : (a.status || "offline")}</span>
                <RiskChip risk={d.risk} />
                <span>addresses {a.ips.length ? a.ips.map((ip, i) => <React.Fragment key={ip}>{i ? ", " : " "}<IpLink ip={ip} onPivot={onPivot} /></React.Fragment>) : <b>none reported</b>}</span>
                <span>agent <b>{a.agent_version || "?"}</b></span>
                {group && <span>group <b>{group}</b></span>}
                <span>last seen <b>{when(a.last_seen)}</b></span>
              </div>
            </div>
          </div>

          <div className="ra-tabs" role="tablist" aria-label="Desktop views">
            {DESKTOP_TABS.map(([k, l]) => {
              const n = { processes: live?.live ? live.processes.length : d.processes.length, software: d.software.length || null,
                map: null,
                network: d.connections.length, logins: d.logins.length, alerts: d.alerts.length }[k];
              return <button key={k} type="button" role="tab" className="ra-tab" aria-selected={tab === k} onClick={() => setTab(k)}>
                {l}{n != null && <span>{n}</span>}</button>;
            })}
          </div>
          {["processes", "software", "network"].includes(tab) && (
            <div className="ra-filters"><input type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter name, path, user, address…" aria-label="Filter" /></div>
          )}

          {tab === "map" && (
            <MachineMap connections={d.connections} listening={d.listening} hostLabel={title} agentName={agentName} onPivot={onPivot} />
          )}

          {tab === "overview" && (
            <div className="xdd-grid">
              <section className="ipd-sec">
                <h3>Machine</h3>
                <dl className="xdd-facts">
                  <dt>Machine name</dt><dd>{a.host_name || "—"}</dd>
                  <dt>Agent</dt><dd>{a.agent_name} {a.agent_version ? `(${a.agent_version})` : ""}</dd>
                  <dt>OS</dt><dd>{[a.os, a.release, a.os_version].filter(Boolean).join(" · ") || "—"}{a.arch ? ` · ${a.arch}` : ""}</dd>
                  <dt>Addresses</dt><dd>{a.ips.map((ip, i) => <React.Fragment key={ip}>{i ? ", " : ""}<IpLink ip={ip} onPivot={onPivot} /></React.Fragment>)}{a.ips.length ? "" : "—"}</dd>
                  <dt>Subnets</dt><dd>{d.subnets.map((s, i) => <React.Fragment key={s}>{i ? ", " : ""}<SubnetLink cidr={s} onPivot={onPivot} /></React.Fragment>)}{d.subnets.length ? "" : "—"}</dd>
                  <dt>MAC</dt><dd>{a.mac_address || "—"}</dd>
                  <dt>Group</dt><dd>{group || "none"}</dd>
                  <dt>Enrolled</dt><dd>{when(a.created_at)}</dd>
                  <dt>Risk</dt><dd><RiskChip risk={d.risk} /> <span className="cs-sub">{d.risk.why}</span></dd>
                </dl>
              </section>
              <section className="ipd-sec">
                <h3>Users <span>{d.users.length}</span></h3>
                {d.users.length === 0 && <div className="ipd-empty">No interactive or SSH logon in the window — the auth collector reports logons (Windows Security log / Linux auth log).</div>}
                {d.users.map((u) => (
                  <div key={u.user} className="ipd-row"><span className="ipd-row-main"><b>{u.user}</b>{u.source_ip ? <> from <IpLink ip={u.source_ip} onPivot={onPivot} /></> : null}</span>
                    <span className="ipd-sub">{u.logons}× · last {when(u.last_logon)}</span></div>
                ))}
                {live?.users?.length > 0 && <div className="cs-sub">Logged on now: {live.users.map((u) => u.name).join(", ")}</div>}
                <h3>Patches</h3>
                {d.patch ? <div className="ipd-sub">{d.patch.pending_security ?? "?"} security / {d.patch.pending_total ?? "?"} pending update(s){d.patch.reboot_pending ? " · reboot pending" : ""} · scanned {when(d.patch.scanned_at)}</div>
                  : <div className="ipd-empty">No patch inventory from this agent yet.</div>}
                <h3>Software blocks in its scope <span>{d.software_blocks.length}</span></h3>
                {d.software_blocks.length === 0 && <div className="ipd-empty">None.</div>}
                {d.software_blocks.map((b) => <div key={b.id} className="ipd-row"><span className="enf enf-blocked">{b.summary}</span><span className="ipd-row-main">{b.name}</span><span className="ipd-sub">{b.scope_label}</span></div>)}
                <h3>Last 24 h</h3>
                <div className="ipd-sub">{d.alerts_24h} alert(s) · {d.listening.length} listening port(s) · {d.connections.length} connection group(s) in the window</div>
              </section>
            </div>
          )}

          {tab === "processes" && (
            <>
              <div className="cs-row">
                <h4 className="xdd-h4">Running now {live?.live ? <span className="cs-sub">· {live.processes.length} process(es) at {when(live.collected_at)}</span> : null}</h4>
                <button type="button" className="cs-btn" onClick={loadLive} disabled={liveBusy}><LuRefreshCw aria-hidden="true" /> {liveBusy ? "Asking the agent…" : "Refresh"}</button>
              </div>
              {live && !live.live && <div className="ra-note">No live list: {live.live_error}. The process history below is what telemetry saw.</div>}
              {live?.errors && Object.values(live.errors).map((e) => <div key={e} className="ra-note">{e}</div>)}
              {live?.live && (
                <div className="cs-table-wrap"><table className="cs-table xdd-table">
                  <thead><tr><th>Process</th><th>PID</th><th>User</th><th>CPU</th><th>Memory</th><th>Listening</th><th>Conns</th><th>Started</th><th aria-label="actions" /></tr></thead>
                  <tbody>{liveRows.slice(0, 400).map((p) => (
                    <tr key={p.pid}>
                      <td><DrillLink target={{ type: "process", agent_name: agentName, process_name: p.name, process_executable: p.exe || undefined }} onPivot={onPivot}>{p.name}</DrillLink>
                        {p.agent && <span className="ipd-chip"> agent</span>}{p.exe && <div><code className="ipd-code ipd-code-dim">{p.exe}</code></div>}</td>
                      <td>{p.pid}<div className="cs-sub">ppid {p.ppid ?? "—"}</div></td>
                      <td className="cs-sub">{p.user || "—"}</td>
                      <td>{p.cpu_percent ?? "—"}{p.cpu_percent != null ? "%" : ""}</td>
                      <td className="cs-sub">{p.memory_rss_mb != null ? `${p.memory_rss_mb} MB` : "—"}</td>
                      <td>{p.listening?.length ? <PortList ports={p.listening.map((l) => l.port)} ip={hostIp} onPivot={onPivot} /> : "—"}</td>
                      <td>{p.connections || 0}</td>
                      <td className="cs-sub">{when(p.started_at)}</td>
                      <td className="xdr-row-actions">{p.agent ? <span className="cs-sub">RADIS-Agent</span>
                        : <ProcActions agentName={agentName} group={group} p={p} onMsg={done} />}</td>
                    </tr>
                  ))}</tbody>
                </table></div>
              )}
              <h4 className="xdd-h4">Process history <span className="cs-sub">· telemetry, last {hours < 24 ? `${hours} h` : `${hours / 24} d`}</span></h4>
              {d.processes.length === 0 && <div className="ipd-empty">No process event from {agentName} in the window — enable the process collector on this agent.</div>}
              {histRows.length > 0 && (
                <div className="cs-table-wrap"><table className="cs-table xdd-table">
                  <thead><tr><th>Process</th><th>PID</th><th>User</th><th>Last seen</th><th>Events</th><th aria-label="actions" /></tr></thead>
                  <tbody>{histRows.slice(0, 300).map((p, i) => (
                    <tr key={i}>
                      <td><DrillLink target={{ type: "process", agent_name: agentName, process_name: p.process_name, process_executable: p.process_executable || undefined }}
                        onPivot={onPivot}>{p.process_name}</DrillLink>{p.process_executable && <div><code className="ipd-code ipd-code-dim">{p.process_executable}</code></div>}</td>
                      <td>{p.pid ?? "—"}{p.last_action && p.last_action !== "started" && <div className="cs-sub">{p.last_action}</div>}</td>
                      <td className="cs-sub">{p.user || "—"}</td>
                      <td className="cs-sub">{when(p.last_seen)}</td>
                      <td>{p.events}</td>
                      <td className="xdr-row-actions"><ProcActions agentName={agentName} group={group}
                        p={{ pid: p.pid, create_time: p.create_time, name: p.process_name, exe: p.process_executable, sha256: p.sha256 }} onMsg={done} /></td>
                    </tr>
                  ))}</tbody>
                </table></div>
              )}
            </>
          )}

          {tab === "software" && (
            <>
              <div className="cs-row">
                <h4 className="xdd-h4">Installed software {d.software_inventory?.collected_at
                  ? <span className="cs-sub">· {d.software_inventory.count} entr{d.software_inventory.count === 1 ? "y" : "ies"} from the agent, {when(d.software_inventory.collected_at)}</span> : null}</h4>
                <button type="button" className="cs-btn" onClick={refreshSoftware} disabled={swBusy}><LuRefreshCw aria-hidden="true" /> {swBusy ? "Asking the agent…" : "Refresh from the agent"}</button>
              </div>
              {d.software_inventory?.error && <div className="ra-note">Last refresh failed ({when(d.software_inventory.error_at)}): {d.software_inventory.error}</div>}
              <div className="ra-note">Block stops the program's network access and/or running it on the chosen agents. Uninstall is not offered: the agent has no uninstall command.</div>
              {d.software.length === 0 && (
                <div className="ipd-empty">No software inventory from {agentName} yet — press "Refresh from the agent" (agents 9.3 or newer; Windows reads the Uninstall registry keys, Linux rpm / dpkg).
                  {d.patch_packages.length > 0 ? " Until then, the packages / updates the patch collector reported:" : ""}</div>
              )}
              {d.software.length > 0 && (
                <div className="cs-table-wrap"><table className="cs-table xdd-table">
                  <thead><tr><th>Name</th><th>Version</th><th>Publisher</th><th>Installed</th><th>Program files</th><th aria-label="actions" /></tr></thead>
                  <tbody>{swRows.slice(0, 1000).map((s) => {
                    const exe = s.executables[0];
                    return (
                      <tr key={s.id}>
                        <td><strong>{s.name}</strong><div className="cs-sub">{[s.source, s.arch].filter(Boolean).join(" · ")}</div>
                          {s.blocked.map((b) => <div key={b.id}><span className="enf enf-blocked" title={b.scope_label}>blocked: {b.summary}</span></div>)}</td>
                        <td className="cs-sub">{s.version || "—"}</td>
                        <td className="cs-sub">{s.publisher || "—"}</td>
                        <td className="cs-sub">{s.install_date || "—"}</td>
                        <td>{s.executables.length ? s.executables.slice(0, 3).map((e) => <code key={e.path} className="ipd-code ipd-code-dim">{e.path}{e.sha256 ? ` · ${e.sha256.slice(0, 10)}…` : ""}</code>)
                          : <span className="cs-sub">{s.install_location || "no program file reported"}</span>}</td>
                        <td className="xdr-row-actions">
                          <BlockSoftwareMenu agentName={agentName} group={group} disabled={!exe}
                            title={exe ? `Block ${baseName(exe.path)}` : "No program file is known for this entry — block it from a process row, or with Block software on the XDR Blocking tab"}
                            ident={exe ? { name: exe.name || baseName(exe.path), path: exe.path, sha256: exe.sha256 } : {}} onDone={done} />
                        </td>
                      </tr>
                    );
                  })}</tbody>
                </table></div>
              )}
              {d.software.length === 0 && d.patch_packages.length > 0 && (
                <div className="cs-table-wrap"><table className="cs-table xdd-table">
                  <thead><tr><th>Package / update</th><th>Version</th><th>Installed</th><th>Source</th></tr></thead>
                  <tbody>{d.patch_packages.filter(match).slice(0, 500).map((p, i) => (
                    <tr key={i}><td>{p.title || p.item_id}</td><td className="cs-sub">{p.version || "—"}</td><td className="cs-sub">{when(p.date)}</td><td className="cs-sub">{p.source}</td></tr>
                  ))}</tbody>
                </table></div>
              )}
            </>
          )}

          {tab === "network" && (
            <>
              <h4 className="xdd-h4">Listening ports <span className="cs-sub">· {d.listening.length}</span></h4>
              {d.listening.length === 0 && <div className="ipd-empty">No listening socket reported in the window (network collector).</div>}
              <div className="ipd-fwv">{d.listening.map((l) => (
                <span key={`${l.port}-${l.transport}-${l.process_name}`} className="ipd-chip">{l.transport || "?"}/<PortLink port={l.port} ip={hostIp} onPivot={onPivot} />
                  {l.service ? ` ${l.service}` : ""} · {l.process_name || "?"}{l.user ? ` (${l.user})` : ""}</span>
              ))}</div>
              <h4 className="xdd-h4">Connections <span className="cs-sub">· {d.connections.length}</span></h4>
              {d.connections.length === 0 && <div className="ipd-empty">No connection in the window — enable the network collector on this agent.</div>}
              {d.connections.length > 0 && (
                <div className="cs-table-wrap"><table className="cs-table xdd-table">
                  <thead><tr><th>Dir</th><th>Local</th><th>Remote</th><th>Process</th><th>Conns</th><th>Denied</th><th>Bytes</th><th>Last seen</th></tr></thead>
                  <tbody>{d.connections.filter(match).slice(0, 400).map((c, i) => (
                    <tr key={i}>
                      <td><span className={`ipd-chip ipd-chip-${c.direction === "inbound" ? "in" : "out"}`}>{c.direction === "inbound" ? "in" : "out"}</span></td>
                      <td><AddrLink ip={c.local_ip} port={c.direction === "inbound" ? c.local_port : null} onPivot={onPivot} /></td>
                      <td><AddrLink ip={c.remote_ip} port={c.direction === "inbound" ? null : c.remote_port} onPivot={onPivot} subnet />
                        {c.service && c.direction !== "inbound" ? <span className="cs-sub"> {c.service}</span> : null}
                        {c.remote_agent && <div><DesktopLink agentName={c.remote_agent.agent_name} label={c.remote_agent.host_name || c.remote_agent.agent_name} onPivot={onPivot} /></div>}</td>
                      <td>{c.process_name ? <DrillLink target={{ type: "process", agent_name: agentName, process_name: c.process_name, process_executable: c.process_executable || undefined }}
                        onPivot={onPivot}>{c.process_name}</DrillLink> : "—"}{c.user ? <div className="cs-sub">{c.user}</div> : null}</td>
                      <td>{c.connections}</td>
                      <td>{c.denied ? <span className="xdr-deny">{c.denied}</span> : "0"}</td>
                      <td className="cs-sub">{fmtBytes(c.bytes)}</td>
                      <td className="cs-sub">{when(c.last_seen)}</td>
                    </tr>
                  ))}</tbody>
                </table></div>
              )}
            </>
          )}

          {tab === "logins" && (
            <>
              {d.logins.length === 0 && <div className="ipd-empty">No authentication event from {agentName} in the window — the auth collector reports them.</div>}
              {d.logins.length > 0 && (
                <div className="cs-table-wrap"><table className="cs-table xdd-table">
                  <thead><tr><th>When</th><th>Event</th><th>User</th><th>From</th><th>Session</th><th>Detail</th></tr></thead>
                  <tbody>{d.logins.map((l, i) => (
                    <tr key={i}>
                      <td className="cs-sub">{when(l.ts)}</td>
                      <td><span className={`ipd-chip ${l.outcome === "failure" ? "ipd-chip-bad" : ""}`}>{l.action}</span></td>
                      <td>{l.user || "—"}</td>
                      <td>{l.source_ip ? <IpLink ip={l.source_ip} onPivot={onPivot} /> : "—"}</td>
                      <td className="cs-sub">{l.session || l.method || "—"}</td>
                      <td className="cs-sub">{l.reason || l.sudo || ""}</td>
                    </tr>
                  ))}</tbody>
                </table></div>
              )}
            </>
          )}

          {tab === "alerts" && <AlertRows alerts={d.alerts} onPivot={onPivot} when={when} empty={`No alert on ${agentName} in the window.`} />}

          {tab === "history" && <ActionHistory agentName={agentName} compact refreshKey={tick} />}
          {tab === "containers" && <HostContainers agentName={agentName} onPivot={onPivot} />}
        </>
      )}
    </Drawer>
  );
}

