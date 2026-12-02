import React, { useCallback, useEffect, useMemo, useState } from "react";
import { LuActivity, LuArrowLeft, LuCpu, LuDownload, LuFileText, LuGlobe, LuKeyRound, LuNetwork, LuRefreshCw,
  LuShieldBan, LuTerminal, LuRoute } from "react-icons/lu";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import KillProcessButton from "./KillProcess";
import { when } from "./Enforcement";
import { AddrLink, DesktopLink, PortLink, PortList } from "./EntityLink";   // v9.3 ports / addresses / agents as links
import { downloadFile } from "../Console/scheduleFormat";
import "./IpDrillDown.css";
import "./BlockOptions.css";
import "./ResponseActions.css";

/**
 * TraceDrawer — the full-width "what did this process do" view (v9.1).
 *
 * POST /response/trace builds it: the agent's live snapshot (tree, connections,
 * open files, modules, DNS names, per-second deltas) merged with the stored
 * history of that process on that agent — process / network / file / auth /
 * WAF / enforcement events — into one ordered timeline. An address (`ip`)
 * gives the same drawer over everything seen for it, with the processes that
 * talked to it as Kill / Trace targets. An offline agent gives history only
 * (the header says why there is no live part).
 *
 * Tabs: Timeline (filter by type, search), Network (per remote IP: hits,
 * bytes, denied, country, Block IP / Drill IP), Files, Tree (parent →
 * children, Kill per node), Live (raw snapshot). v9.3: Export downloads the saved
 * trace as PDF, CSV (a ZIP of one CSV per section), JSON or HTML from
 * GET /response/traces/{id}/export (audited); every address, port and agent in
 * the tabs is a drill-down link.
 *
 * `target`: { agentName, processName?, pid?, createTime?, ip?, seconds?, hours? }
 * or `traceId` to re-open a saved trace.
 */
const TYPES = [
  ["process", "Process", LuCpu], ["network", "Network", LuNetwork], ["file", "File", LuFileText],
  ["auth", "Auth", LuKeyRound], ["waf", "WAF", LuGlobe], ["firewall", "Firewall", LuRoute],
  ["block", "Enforcement", LuShieldBan], ["action", "Actions", LuTerminal],
];
const ICON = Object.fromEntries(TYPES.map(([k, , I]) => [k, I]));

function fmtBytes(n) {
  if (!n) return "0 B";
  const u = ["B", "KB", "MB", "GB", "TB"]; let v = Number(n); let i = 0;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i += 1; }
  return `${v >= 100 ? Math.round(v) : v.toFixed(1)} ${u[i]}`;
}

export function TraceButton({ agentName, processName, pid, createTime, ip, label = "Trace", size, seconds = 0, onOpen, disabled, title }) {
  const [open, setOpen] = useState(false);
  const target = { agentName, processName, pid, createTime, ip, seconds };
  return (
    <>
      <button type="button" className={`cs-btn ra-trace-btn${size === "sm" ? " ra-btn-sm" : ""}`} disabled={disabled}
        title={title || (ip ? `Trace everything seen for ${ip}` : `Trace ${processName || `pid ${pid}`} on ${agentName}: live snapshot + history`)}
        onClick={() => { setOpen(true); if (onOpen) onOpen(target); }}>
        <LuActivity aria-hidden="true" /> {label}
      </button>
      {open && <TraceDrawer target={target} onClose={() => setOpen(false)} />}
    </>
  );
}

export default function TraceDrawer({ target, traceId, onClose }) {
  // a stack of targets: Trace from inside the drawer (a child, a process that talked to an IP) pushes
  const [stack, setStack] = useState([traceId ? { traceId } : target]);
  const top = stack[stack.length - 1];
  return (
    <TraceView key={`${stack.length}-${JSON.stringify(top)}`} target={top} onClose={onClose}
      onPivot={(t) => setStack((s) => [...s, t])} onBack={stack.length > 1 ? () => setStack((s) => s.slice(0, -1)) : undefined} />
  );
}

export const EXPORT_FORMATS = [
  ["pdf", "PDF report", "title, entity, agent, summary, tree, network, files, timeline"],
  ["csv", "CSV (ZIP)", "one CSV per section: summary, tree, network, files, timeline"],
  ["json", "JSON", "the trace exactly as stored"],
  ["html", "HTML page", "one self-contained page with the same tables"],
];

/** Export ▾ — the saved trace in one of EXPORT_FORMATS, from the server. */
export function TraceExportMenu({ traceId, data, name }) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(null);
  const [err, setErr] = useState(null);
  const safe = String(name || "").replace(/[^a-z0-9.]+/gi, "_");
  const go = async (fmt) => {
    setBusy(fmt); setErr(null);
    try {
      if (traceId) {
        await downloadFile(`/response/traces/${traceId}/export`, `trace-${traceId}-${safe}.${fmt === "csv" ? "csv.zip" : fmt}`, { format: fmt });
      } else {                                            // not saved (cannot happen for POST /response/trace): JSON from memory
        const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob); a.download = `trace-new-${safe}.json`; a.click();
        setTimeout(() => URL.revokeObjectURL(a.href), 2000);
      }
      setOpen(false);
    } catch (e) { setErr(e?.response?.status === 404 ? "This server cannot export traces yet (upgrade to 9.3)." : (e?.message || "export failed")); }
    finally { setBusy(null); }
  };
  return (
    <span className="ra-export">
      <button type="button" className="cs-btn" onClick={() => setOpen((o) => !o)} disabled={!data} aria-expanded={open} aria-haspopup="menu">
        <LuDownload aria-hidden="true" /> Export</button>
      {open && (
        <div className="ra-export-menu" role="menu" aria-label="Export format">
          {(traceId ? EXPORT_FORMATS : EXPORT_FORMATS.filter(([k]) => k === "json")).map(([k, l, hint]) => (
            <button key={k} type="button" role="menuitem" className="ra-export-item" onClick={() => go(k)} disabled={!!busy}>
              <b>{busy === k ? "Preparing…" : l}</b><span>{hint}</span></button>
          ))}
          {err && <span className="ipd-err">{err}</span>}
        </div>
      )}
    </span>
  );
}

function body(t, seconds) {
  if (t.ip && !t.agentName) return { ip: t.ip, hours: t.hours || 168, live: false };
  return { agent_name: t.agentName, process_name: t.pid ? undefined : t.processName, pid: t.pid || undefined,
    create_time: t.createTime || undefined, seconds: seconds ?? t.seconds ?? 0, hours: t.hours || 168, live: true };
}

export function TraceView({ target, onClose, onPivot, onBack }) {
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(false);
  const [tab, setTab] = useState("timeline");
  const [types, setTypes] = useState(() => new Set());
  const [q, setQ] = useState("");
  const [seconds, setSeconds] = useState(target.seconds || 0);
  const [drillIp, setDrillIp] = useState(null);
  const [msg, setMsg] = useState(null);

  const load = useCallback(async (secs) => {
    setBusy(true); setErr(null);
    try {
      const r = target.traceId
        ? await api.get(`/response/trace/${target.traceId}`, { skipGlobalLoader: true })
        : await api.post("/response/trace", body(target, secs), { skipGlobalLoader: true });
      setD(r.data?.data); setMsg(r.data?.message);
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
    finally { setBusy(false); }
  }, [target]);
  useEffect(() => { load(target.seconds || 0); }, [load, target.seconds]);

  const h = d?.header || {};
  const isIp = d?.kind === "ip";
  const timeline = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return (d?.timeline || []).filter((e) => (!types.size || types.has(e.type)) &&
      (!needle || JSON.stringify(e).toLowerCase().includes(needle)));
  }, [d, types, q]);
  const counts = d?.counts || {};
  const name = isIp ? d?.ip : (h.process_name || target.processName || (target.pid ? `pid ${target.pid}` : "process"));
  const agent = h.agent_name || target.agentName;

  const toggleType = (k) => setTypes((s) => { const n = new Set(s); if (n.has(k)) n.delete(k); else n.add(k); return n; });

  const title = isIp ? `Trace of ${d?.ip || target.ip}` : `Trace of ${name}`;
  const subtitle = isIp ? "everything the platform saw for this address" : `on ${agent}`;
  return (
    <>
      <Drawer className="ra-trace" title={title} subtitle={subtitle} onClose={onClose} width="min(1180px, 100vw)"
        headerActions={<>
          {onBack && <button type="button" className="cs-btn" onClick={onBack}><LuArrowLeft aria-hidden="true" /> Back</button>}
          <TraceExportMenu traceId={d?.id} data={d} name={name} />
        </>}>
        {err && <div className="ipd-err">{String(err)}</div>}
        {!d && !err && <div className="ipd-empty">{busy ? "Asking the agent and reading the history…" : "Loading…"}</div>}
        {d && (
          <>
            <div className="ra-head">
              <div className="ra-head-id">
                <strong>{isIp ? d.ip : name}</strong>
                <div className="ra-head-facts">
                  {isIp ? (
                    <>
                      <span>{[h.city, h.country].filter(Boolean).join(", ") || "location unknown"}</span>
                      <span>agents <b>{(h.agents || []).length}</b></span>
                      {h.blocked && <span className="enf enf-blocked">blocked {h.blocked.direction} · {h.blocked.scope_label}</span>}
                    </>
                  ) : (
                    <>
                      <span>agent <b>{agent}</b></span>
                      {(h.live_user || h.users?.length > 0) && <span>user <b>{h.live_user || h.users.join(", ")}</b></span>}
                      {h.live_pid && <span>pid <b>{h.live_pid}</b>{h.live_started_at ? ` since ${when(h.live_started_at)}` : ""}</span>}
                      {(h.live_path || h.paths?.[0]) && <span><code>{h.live_path || h.paths[0]}</code></span>}
                      {(h.live_sha256 || h.sha256?.[0]) && <span>sha256 <code>{(h.live_sha256 || h.sha256[0]).slice(0, 16)}…</code></span>}
                    </>
                  )}
                  <span>first seen <b>{when(h.first_seen)}</b></span>
                  <span>last seen <b>{when(h.last_seen)}</b></span>
                  <span>events <b>{h.events ?? d.timeline.length}</b></span>
                  {d.id && <span>trace #{d.id} · {d.created_by} · {when(d.created_at)}</span>}
                </div>
                {(h.live_cmdline || h.cmdline) && <code className="ipd-code ipd-code-dim">{h.live_cmdline || h.cmdline}</code>}
              </div>
              <div className="ra-head-actions">
                {d.live ? <span className="ra-live ra-live-on">live snapshot</span>
                  : <span className="ra-live ra-live-off" title={d.live_error || ""}>history only</span>}
                {!isIp && !target.traceId && (
                  <>
                    <label className="cs-sub">watch
                      <select className="cdd-win" value={seconds} onChange={(e) => setSeconds(Number(e.target.value))} aria-label="Live sampling seconds">
                        {[0, 5, 10, 30, 60].map((s) => <option key={s} value={s}>{s ? `${s} s` : "snapshot"}</option>)}
                      </select>
                    </label>
                    <button type="button" className="cs-btn" disabled={busy} onClick={() => load(seconds)}><LuRefreshCw aria-hidden="true" /> {busy ? "Tracing…" : "Trace again"}</button>
                    {(h.live_pid || h.process_name) && (
                      <KillProcessButton agentName={agent} pid={h.live_pid} createTime={h.live_create_time} processName={h.process_name}
                        sha256={h.live_sha256 || h.sha256?.[0]} path={h.live_path || h.paths?.[0]} onDone={() => load(0)} />
                    )}
                  </>
                )}
              </div>
            </div>
            {d.live_error && !d.live && <div className="ra-note">No live part: {d.live_error}</div>}
            {msg && <div className="cs-sub" role="status">{msg}</div>}

            <div className="ra-tabs" role="tablist">
              {[["timeline", "Timeline", d.timeline.length], ["network", "Network", d.network.length], ["files", "Files", d.files.length],
                ...(isIp ? [["processes", "Processes", (d.processes || []).length]] : [["tree", "Tree", null]]),
                ...(d.snapshot ? [["live", "Live", (d.snapshot.instances || []).length]] : [])].map(([k, l, n]) => (
                <button key={k} type="button" role="tab" className="ra-tab" aria-selected={tab === k} onClick={() => setTab(k)}>
                  {l}{n != null && <span>{n}</span>}</button>
              ))}
            </div>

            {tab === "timeline" && (
              <>
                <div className="ra-filters">
                  <input type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search the timeline (address, path, user…)" aria-label="Search timeline" />
                  {TYPES.filter(([k]) => counts[k]).map(([k, l, I]) => (
                    <button key={k} type="button" className="ra-type" aria-pressed={types.has(k)} onClick={() => toggleType(k)}>
                      <I aria-hidden="true" /> {l} {counts[k]}</button>
                  ))}
                </div>
                {timeline.length === 0 && <div className="ipd-empty">
                  {d.timeline.length ? "Nothing matches the filter." : isIp
                    ? "Nothing stored for this address in the window — no endpoint connection, WAF hit or firewall log mentions it."
                    : "No stored events for this process on this agent — enable the process and network collectors on the agent, and the file watcher for file activity."}
                </div>}
                <ol className="ra-timeline">
                  {timeline.slice(0, 500).map((e, i) => <TimelineEvent key={i} e={e} onIp={setDrillIp} />)}
                </ol>
                {timeline.length > 500 && <div className="cs-sub">Showing the first 500 of {timeline.length} — narrow with the filter, or Export (CSV / JSON) for everything.</div>}
              </>
            )}

            {tab === "network" && <NetworkTab rows={d.network} onDrill={setDrillIp} onDone={(m) => { setMsg(m); load(0); }} />}

            {tab === "files" && (
              <>
                {d.files.length === 0 && <div className="ipd-empty">No file events in the window{isIp ? " on the involved agents" : " for this user on this agent"}.</div>}
                {d.files.length > 0 && !isIp && <div className="ra-note">File telemetry carries no process id: these are the files changed by the same user on this agent while the process was active.</div>}
                <div className="cs-table-wrap"><table className="cs-table">
                  <thead><tr><th>When</th><th>Action</th><th>Path</th><th>User</th><th>Size</th><th>sha256</th><th>Agent</th></tr></thead>
                  <tbody>{d.files.map((f, i) => (
                    <tr key={i}><td className="cs-sub">{when(f.ts)}</td>
                      <td><span className={`ipd-chip ${f.action === "deleted" ? "ipd-chip-bad" : "ipd-chip-mid"}`}>{f.action}</span></td>
                      <td><code className="ipd-code">{f.path || f.name}</code>{f.old_path && <div className="cs-sub">from {f.old_path}</div>}</td>
                      <td>{f.user || "—"}</td><td className="cs-sub">{f.size != null ? fmtBytes(f.size) : "—"}</td>
                      <td className="cs-sub">{f.sha256 ? `${f.sha256.slice(0, 12)}…` : "—"}</td><td className="cs-sub">{f.agent_name}</td></tr>
                  ))}</tbody></table></div>
              </>
            )}

            {tab === "tree" && !isIp && <TreeTab d={d} agent={agent} onReload={() => load(0)} onPivot={onPivot} />}

            {tab === "processes" && isIp && (
              <>
                {(d.processes || []).length === 0 && <div className="ipd-empty">No endpoint process talked to this address in the window — it was only seen at the perimeter (WAF / firewall).</div>}
                {(d.processes || []).map((p, i) => (
                  <article key={i} className="ipd-proc">
                    <div className="ipd-proc-head">
                      <strong>{p.process_name}</strong><span className="ipd-chip"><DesktopLink agentName={p.agent_name} /></span>
                      {p.pid && <span className="cs-sub">pid {p.pid}</span>}{p.user && <span className="cs-sub">· {p.user}</span>}
                      {p.denied > 0 && <span className="enf enf-blocked">{p.denied} denied</span>}
                      <span className="ipd-proc-n">{p.events}× · {when(p.first_seen)} → {when(p.last_seen)}</span>
                    </div>
                    {p.process_executable && <code className="ipd-code">{p.process_executable}</code>}
                    <div className="ra-actions">
                      <button type="button" className="cs-btn" onClick={() => onPivot({ agentName: p.agent_name, processName: p.process_name, hours: 168 })}>
                        <LuActivity aria-hidden="true" /> Trace</button>
                      <KillProcessButton agentName={p.agent_name} processName={p.process_name} path={p.process_executable} onDone={(m) => { setMsg(m); }} />
                    </div>
                  </article>
                ))}
              </>
            )}

            {tab === "live" && d.snapshot && (
              <>
                {(d.snapshot.instances || []).map((inst, i) => (
                  <section key={i} className="ipd-sec">
                    <h3>{inst.name} <span>pid {inst.pid}</span></h3>
                    {inst.error && <div className="ipd-err">{inst.error}</div>}
                    {!inst.error && (
                      <>
                        <div className="ra-head-facts">
                          <span>user <b>{inst.user}</b></span><span>cpu <b>{inst.cpu_percent ?? "—"}%</b></span>
                          <span>memory <b>{inst.memory_rss_mb ?? "—"} MB</b></span><span>threads <b>{inst.threads ?? "—"}</b></span>
                          <span>status <b>{inst.status}</b></span><span>started <b>{when(inst.started_at)}</b></span>
                        </div>
                        <code className="ipd-code">{inst.path}</code>
                        {inst.cmdline && <code className="ipd-code ipd-code-dim">{inst.cmdline}</code>}
                        <h4 className="cs-sub">Connections ({inst.connections.length})</h4>
                        {inst.connections.map((c, j) => (
                          <div key={j} className="ipd-row"><span className="ipd-chip">{c.transport} {c.state || ""}</span>
                            <span className="ipd-row-main"><AddrLink ip={c.local_ip} port={c.local_port} className="ip-link" /> → {c.remote_ip ? <AddrLink ip={c.remote_ip} port={c.remote_port} className="ip-link" subnet /> : "—"}
                              {inst.dns?.[c.remote_ip] && <span className="cs-sub"> · {inst.dns[c.remote_ip].join(", ")}</span>}</span></div>
                        ))}
                        <h4 className="cs-sub">Open files ({inst.open_files.length})</h4>
                        {inst.open_files.slice(0, 100).map((f, j) => <code key={j} className="ipd-code ipd-code-dim">{f.path}</code>)}
                        <h4 className="cs-sub">Loaded modules ({inst.modules.length})</h4>
                        <details><summary className="cs-sub">show</summary>{inst.modules.map((m, j) => <code key={j} className="ipd-code ipd-code-dim">{m}</code>)}</details>
                        {inst.samples?.length > 0 && (
                          <>
                            <h4 className="cs-sub">Watched for {inst.sampled_seconds} s — {inst.samples.length} change(s)</h4>
                            {inst.samples.map((s, j) => (
                              <div key={j} className="ipd-row"><span className="ipd-chip">t+{s.t}s</span>
                                <span className="ipd-row-main">{s.exited ? "process exited" : [
                                  ...(s.connections_added || []).map((c) => `+${c.remote_ip}:${c.remote_port}`),
                                  ...(s.connections_closed || []).map((c) => `−${c.remote_ip}:${c.remote_port}`),
                                  ...(s.files_opened || []).map((f) => `opened ${f}`),
                                  ...(s.files_closed || []).map((f) => `closed ${f}`)].join(" · ")}</span></div>
                            ))}
                          </>
                        )}
                      </>
                    )}
                  </section>
                ))}
              </>
            )}
          </>
        )}
      </Drawer>
      {drillIp && <LazyIpDrill ip={drillIp} onClose={() => setDrillIp(null)} />}
    </>
  );
}

// IpDrillDown imports DrillHost which imports … this file (Trace in the process view):
// resolve the cycle at render time instead of at module load.
function LazyIpDrill({ ip, onClose }) {
  const Mod = require("./IpDrillDown");
  const IpDrillDown = Mod.default;
  return <IpDrillDown ip={ip} onClose={onClose} />;
}

function TimelineEvent({ e, onIp }) {
  const I = ICON[e.type] || LuActivity;
  const sub = [e.agent_name, e.user && `user ${e.user}`, e.pid && `pid ${e.pid}`, e.parent_name && `parent ${e.parent_name}`,
    e.path, e.cmdline && e.type === "process" ? e.cmdline : null, e.note].filter(Boolean).join(" · ");
  const extra = Object.fromEntries(Object.entries(e).filter(([k]) => !["ts", "type", "title", "agent_name", "user", "pid", "path", "cmdline", "note", "parent_name", "live"].includes(k)));
  return (
    <li className={`ra-ev ra-ev-${e.type}${e.live ? " ra-ev-live" : ""}`}>
      <span className="ra-ev-icon" aria-hidden="true"><I /></span>
      <div className="ra-ev-main">
        <span className={`ra-ev-title${e.denied ? " ra-denied" : ""}`}>
          {e.remote_ip ? (
            <>{e.title.split(e.remote_ip)[0]}<button type="button" className="ip-link" onClick={() => onIp(e.remote_ip)}>{e.remote_ip}</button>
              <PortAfter rest={e.title.split(e.remote_ip)[1]} port={e.remote_port} ip={e.remote_ip} /></>
          ) : e.title}
          {e.live && <span className="cs-sub"> · live</span>}
        </span>
        {sub && <span className="ra-ev-sub">{sub}</span>}
        {Object.keys(extra).length > 0 && <details><summary className="cs-sub">details</summary><pre>{JSON.stringify(extra, null, 1)}</pre></details>}
      </div>
      <time className="ra-ev-when" dateTime={e.ts}>{when(e.ts)}</time>
    </li>
  );
}

/** The rest of a timeline title after the address: ":443 (denied)" → a port link + the text. */
function PortAfter({ rest, port, ip }) {
  const r = rest || "";
  const head = port ? `:${port}` : null;
  if (!head || !r.startsWith(head)) return <>{r}</>;
  return <>:<PortLink port={port} ip={ip} className="ip-link" />{r.slice(head.length)}</>;
}

function NetworkTab({ rows, onDrill, onDone }) {
  const [confirm, setConfirm] = useState(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  const block = async (ip) => {
    setBusy(true); setErr(null);
    try {
      const r = await api.post("/response/block", { ip, reason: "blocked from a trace" }, { skipGlobalLoader: true });
      setConfirm(null); onDone(r.data?.message);
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
    finally { setBusy(false); }
  };
  if (!rows.length) return <div className="ipd-empty">No remote address in the window.</div>;
  return (
    <div className="cs-table-wrap"><table className="cs-table">
      <thead><tr><th>Remote IP</th><th>Country</th><th>Hits</th><th>Bytes ↑ / ↓</th><th>Denied</th><th>Ports</th><th>Process / agent</th><th>Last seen</th><th aria-label="actions" /></tr></thead>
      <tbody>{rows.map((n) => (
        <tr key={n.ip}>
          <td><button type="button" className="ip-link" onClick={() => onDrill(n.ip)}>{n.ip}</button>
            {n.dns_names?.length > 0 && <div className="cs-sub">{n.dns_names.join(", ")}</div>}
            {n.blocked && <div><span className="enf enf-blocked" title={n.blocked.scope_label}>blocked {n.blocked.direction}</span></div>}
            {n.live && <div><span className="ra-live ra-live-on">live</span></div>}</td>
          <td className="cs-sub">{[n.city, n.country].filter(Boolean).join(", ") || "—"}</td>
          <td>{n.hits}</td><td className="cs-sub">{fmtBytes(n.bytes_out)} / {fmtBytes(n.bytes_in)}</td>
          <td>{n.denied ? <span className="xdr-deny">{n.denied}</span> : "0"}</td>
          <td className="cs-sub"><PortList ports={n.ports} ip={n.ip} className="ip-link" /></td>
          <td className="cs-sub">{n.processes.join(", ")}{n.agents.length ? <> @ {n.agents.map((a, i) => <React.Fragment key={a}>{i ? ", " : ""}<DesktopLink agentName={a} className="ip-link" /></React.Fragment>)}</> : ""}</td>
          <td className="cs-sub">{when(n.last_seen)}</td>
          <td className="xdr-row-actions">
            {confirm === n.ip ? (
              <div className="ra-confirm">
                <strong className="ra-confirm-title">Block {n.ip} on the blocklist, every WAF site and the agents?</strong>
                {err && <span className="ipd-err">{String(err)}</span>}
                <div className="bo-actions">
                  <button type="button" className="cs-btn" onClick={() => setConfirm(null)} disabled={busy}>Cancel</button>
                  <button type="button" className="cs-btn cs-btn-danger" onClick={() => block(n.ip)} disabled={busy}>{busy ? "Blocking…" : "Apply block"}</button>
                </div>
              </div>
            ) : (
              <div className="ra-actions">
                <button type="button" className="cs-btn ra-btn-sm" onClick={() => onDrill(n.ip)}>Drill IP</button>
                {!n.blocked && <button type="button" className="cs-btn cs-btn-danger ra-btn-sm" onClick={() => setConfirm(n.ip)}><LuShieldBan aria-hidden="true" /> Block IP</button>}
              </div>
            )}
          </td>
        </tr>
      ))}</tbody></table></div>
  );
}

function TreeTab({ d, agent, onReload, onPivot }) {
  const h = d.header || {};
  const inst = (d.snapshot?.instances || []).find((x) => !x.error);
  const Node = ({ p, me, live }) => (
    <li>
      <div className={`ra-node${me ? " ra-node-me" : ""}`}>
        <LuCpu aria-hidden="true" /> {p.name} <span className="cs-sub">pid {p.pid}{p.user ? ` · ${p.user}` : ""}{p.last_seen ? ` · ${when(p.last_seen)}` : ""}</span>
        {p.path && <code>{p.path}</code>}
        {!me && p.pid && (
          <>
            <button type="button" className="cs-btn ra-btn-sm" onClick={() => onPivot({ agentName: agent, pid: p.pid, createTime: p.create_time, processName: p.name, hours: 168 })}>
              <LuActivity aria-hidden="true" /> Trace</button>
            <KillProcessButton size="sm" agentName={agent} pid={p.pid} createTime={p.create_time} processName={p.name} path={p.path} sha256={p.sha256} onDone={onReload}
              title={live ? undefined : "From stored telemetry — the agent checks the pid is still this process"} />
          </>
        )}
      </div>
      {p.children?.length > 0 && <ul>{p.children.map((c) => <Node key={c.pid} p={c} live={live} />)}</ul>}
    </li>
  );
  if (inst) {
    const parents = [...(inst.tree?.parents || [])].reverse();        // root first
    const render = (i) => {
      if (i >= parents.length) return <Node p={{ ...inst, children: inst.tree?.children || [] }} me live />;
      const p = parents[i];
      return (
        <li key={p.pid}>
          <div className="ra-node"><LuCpu aria-hidden="true" /> {p.name} <span className="cs-sub">pid {p.pid}{p.user ? ` · ${p.user}` : ""}</span>{p.path && <code>{p.path}</code>}
            {p.pid > 1 && <KillProcessButton size="sm" agentName={agent} pid={p.pid} createTime={p.create_time} processName={p.name} path={p.path} onDone={onReload} />}</div>
          <ul>{render(i + 1)}</ul>
        </li>
      );
    };
    return (
      <>
        <div className="ra-note">Live tree from the agent: parents above, the traced process highlighted, its children below. Kill acts on one node (the agent checks the pid still belongs to it).</div>
        <ul className="ra-tree">{render(0)}</ul>
      </>
    );
  }
  const st = d.stored_tree || { parents: [], children: [] };
  return (
    <>
      <div className="ra-note">No live snapshot ({d.live_error || "agent offline"}) — this is the tree stored telemetry saw: the parent names reported with the process events and the processes whose parent pid was one of this process's pids.</div>
      {st.parents.length === 0 && st.children.length === 0 && <div className="ipd-empty">No parent or child recorded for {h.process_name} on {agent} in the window.</div>}
      <ul className="ra-tree">
        {st.parents.map((p) => <li key={`p${p.pid}`}><div className="ra-node"><LuCpu aria-hidden="true" /> {p.name} <span className="cs-sub">pid {p.pid} · parent</span></div></li>)}
        <li><div className="ra-node ra-node-me"><LuCpu aria-hidden="true" /> {h.process_name} <span className="cs-sub">pids {(h.pids || []).join(", ") || "—"}</span></div>
          <ul>{st.children.map((c) => <Node key={c.pid} p={c} />)}</ul></li>
      </ul>
    </>
  );
}

export { ICON as TRACE_ICONS };
