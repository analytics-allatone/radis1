/* Container drill-down (v9.4): Overview / Processes (Kill, Trace) / Logs (tail, follow, search, download) /
   Network (flows with drill-down links, peers incl. other containers) / Events / Actions.
   Live tabs ask the agent through the API (container_processes, container_logs); everything else is what the
   agent reported. Destructive actions confirm in the page and are audited on the server. */
import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { LuBox, LuDownload, LuPause, LuPlay, LuRefreshCw, LuSkull, LuSquare, LuRotateCw, LuTrash2, LuZap } from "react-icons/lu";
import { Area, AreaChart, CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import useMe from "../hooks/useMe";
import useCan from "../hooks/useCan";
import { TraceButton } from "../Response/TraceDrawer";
import { fmtRuntime, resultLabel } from "../Response/KillProcess";
import { AddrLink, DesktopLink, IpLink, PortLink } from "../Response/EntityLink";
import { downloadFile } from "../Console/scheduleFormat";
import { ACTION_TEXT, Q, RUNTIME_LABEL, STATE_TONE, ago, canAct, errText, fmtBytes, fmtPct, fmtRate, k8sLabel, short, when } from "./containers";
import "../Response/IpDrillDown.css";
import "../Response/BlockOptions.css";
import "../Response/ResponseActions.css";
import "./Containers.css";

export const CONTAINER_TABS = [["overview", "Overview"], ["processes", "Processes"], ["logs", "Logs"], ["network", "Network"],
  ["events", "Events"], ["actions", "Actions"]];
const ACTION_ICON = { stop: LuSquare, start: LuPlay, restart: LuRotateCw, kill: LuZap, pause: LuPause, unpause: LuPlay, remove: LuTrash2 };

export function StateChip({ state }) {
  return <span className={`ct-state ct-state-${STATE_TONE[state] || "muted"}`}>{state || "unknown"}</span>;
}

const tickTime = (iso) => { const d = new Date(iso); return `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`; };

function ChartCard({ title, children, table }) {
  const [asTable, setAsTable] = useState(false);
  return (
    <section className="ct-chart">
      <div className="ct-chart-head"><h4>{title}</h4>
        <button type="button" className="ct-link" onClick={() => setAsTable((v) => !v)}>{asTable ? "Chart" : "Table"}</button></div>
      {asTable ? table : <div className="ct-chart-body">{children}</div>}
    </section>
  );
}

/** CPU, memory and network of one container (recharts, one axis per chart, tooltip on hover). */
export function StatsCharts({ series }) {
  if (!series?.length) {
    return <div className="ipd-empty">No CPU / memory sample yet - the agent sends them every 30 s while the container runs (agents 9.4+).</div>;
  }
  const rows = series.map((s) => ({ ...s, t: tickTime(s.ts), memMb: s.mem != null ? +(s.mem / 1048576).toFixed(1) : null }));
  const axis = { stroke: "var(--muted)", fontSize: 11, tickLine: false, axisLine: false };
  const num = (v) => (Math.abs(v) >= 100 ? Math.round(v) : Math.abs(v) >= 1 ? +v.toFixed(1) : +v.toFixed(2));
  const tip = { contentStyle: { background: "var(--surface)", border: "1px solid var(--border)", borderRadius: 8, fontSize: 12, color: "var(--text)" } };
  const tbl = (cols) => (
    <div className="cs-table-wrap ct-mini-table"><table className="cs-table"><thead><tr><th>Time</th>{cols.map(([, l]) => <th key={l}>{l}</th>)}</tr></thead>
      <tbody>{series.slice(-60).map((s) => <tr key={s.ts}><td>{when(s.ts)}</td>{cols.map(([f, l, fmt]) => <td key={l}>{fmt(s[f])}</td>)}</tr>)}</tbody></table></div>
  );
  return (
    <div className="ct-charts">
      <ChartCard title="CPU (% of one core)" table={tbl([["cpu", "CPU", fmtPct]])}>
        <ResponsiveContainer width="100%" height={140}>
          <AreaChart data={rows} margin={{ top: 6, right: 8, bottom: 0, left: 0 }}>
            <CartesianGrid stroke="var(--border)" vertical={false} />
            <XAxis dataKey="t" {...axis} minTickGap={24} /><YAxis {...axis} width={46} tickFormatter={num} />
            <Tooltip {...tip} formatter={(v) => [fmtPct(v), "CPU"]} />
            <Area type="monotone" dataKey="cpu" stroke="var(--accent)" strokeWidth={2} fill="var(--accent-soft)" isAnimationActive={false} />
          </AreaChart>
        </ResponsiveContainer>
      </ChartCard>
      <ChartCard title="Memory in use (MB)" table={tbl([["mem", "Memory", fmtBytes], ["lim", "Limit", fmtBytes]])}>
        <ResponsiveContainer width="100%" height={140}>
          <AreaChart data={rows} margin={{ top: 6, right: 8, bottom: 0, left: 0 }}>
            <CartesianGrid stroke="var(--border)" vertical={false} />
            <XAxis dataKey="t" {...axis} minTickGap={24} /><YAxis {...axis} width={46} tickFormatter={num} />
            <Tooltip {...tip} formatter={(v) => [`${v} MB`, "Memory"]} />
            <Area type="monotone" dataKey="memMb" stroke="var(--accent)" strokeWidth={2} fill="var(--accent-soft)" isAnimationActive={false} />
          </AreaChart>
        </ResponsiveContainer>
      </ChartCard>
      <ChartCard title="Network (bytes / s)" table={tbl([["rx", "Received", fmtRate], ["tx", "Sent", fmtRate]])}>
        <ResponsiveContainer width="100%" height={140}>
          <LineChart data={rows} margin={{ top: 6, right: 8, bottom: 0, left: 0 }}>
            <CartesianGrid stroke="var(--border)" vertical={false} />
            <XAxis dataKey="t" {...axis} minTickGap={24} /><YAxis {...axis} width={52} tickFormatter={(v) => fmtBytes(v).replace(" ", "")} />
            <Tooltip {...tip} formatter={(v, n) => [fmtRate(v), n]} />
            <Legend wrapperStyle={{ fontSize: 11, color: "var(--muted)" }} iconType="plainline" />
            <Line type="monotone" dataKey="rx" name="received" stroke="var(--accent)" strokeWidth={2} dot={false} isAnimationActive={false} />
            <Line type="monotone" dataKey="tx" name="sent" stroke="var(--warning)" strokeWidth={2} strokeDasharray="5 3" dot={false} isAnimationActive={false} />
          </LineChart>
        </ResponsiveContainer>
      </ChartCard>
    </div>
  );
}

/** Kill one process inside the container (host PID) - in-page confirmation, admin / analyst. */
export function ContainerKillButton({ agentName, containerId, containerName, p, onDone, disabled, title }) {
  const [open, setOpen] = useState(false);
  const [tree, setTree] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [res, setRes] = useState(null);
  const [err, setErr] = useState(null);
  const apply = async () => {
    setBusy(true); setErr(null);
    try {
      const r = await api.post(`/containers/agent/${encodeURIComponent(agentName)}/${containerId}/kill-process`,
        { pid: p.pid, create_time: p.create_time || undefined, tree, reason: reason || undefined }, Q);
      setRes(r.data?.data); onDone?.(r.data?.message);
    } catch (e) { setErr(errText(e)); } finally { setBusy(false); }
  };
  if (!open) {
    return <button type="button" className="cs-btn cs-btn-danger ra-btn-sm" disabled={disabled} title={title || `Terminate ${p.name} (pid ${p.pid}) in ${containerName}`}
      onClick={() => { setOpen(true); setRes(null); setErr(null); }}><LuSkull aria-hidden="true" /> Kill</button>;
  }
  const a = res?.action;
  return (
    <div className="ra-confirm" role="group" aria-label="Confirm kill">
      {!res ? (<>
        <strong className="ra-confirm-title">Terminate {p.name} (host pid {p.pid}) in container {containerName}?</strong>
        <span className="ra-hint">The agent first checks the pid is still in this container{p.create_time ? " and still the same process" : ""}. Linux: SIGTERM, SIGKILL after 3 s.
          The agent refuses itself and system-critical programs (a shell such as sh / bash counts as one).{p.main ? " This is the container's main process: the container stops (and its restart policy or the kubelet may start it again)." : ""}</span>
        <label className="ra-check"><input type="checkbox" checked={tree} onChange={(e) => setTree(e.target.checked)} /> Also terminate its child processes</label>
        <input className="ra-reason" value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Reason (ticket, finding…)" aria-label="Reason" />
        {err && <span className="ipd-err">{String(err)}</span>}
        <div className="bo-actions">
          <button type="button" className="cs-btn" onClick={() => setOpen(false)} disabled={busy}>Cancel</button>
          <button type="button" className="cs-btn cs-btn-danger" onClick={apply} disabled={busy}>{busy ? "Terminating…" : "Apply kill"}</button>
        </div>
      </>) : (<>
        <strong className={`ra-confirm-title ra-result-${a?.result}`}>{resultLabel(a?.result)} — {a?.summary}</strong>
        {(res.agent_reply?.killed || []).map((k) => <span key={`k${k.pid}`} className="ra-line"><span className="ipd-chip ipd-chip-bad">killed</span> {k.name} pid {k.pid}{k.runtime_s != null ? ` · ran ${fmtRuntime(k.runtime_s)}` : ""}{k.signal ? ` · ${k.signal}` : ""}</span>)}
        {(res.agent_reply?.refused || []).map((k) => <span key={`r${k.pid}`} className="ra-line"><span className="ipd-chip ipd-chip-mid">refused</span> {k.name} pid {k.pid} — {k.reason}</span>)}
        {(res.agent_reply?.failed || []).map((k) => <span key={`f${k.pid}`} className="ra-line"><span className="ipd-chip ipd-chip-bad">failed</span> {k.name} pid {k.pid} — {k.error}</span>)}
        {res.error && <span className="ra-line ipd-err">{res.error}</span>}
        <div className="bo-actions"><button type="button" className="cs-btn" onClick={() => setOpen(false)}>Close</button></div>
      </>)}
    </div>
  );
}

function ProcessesTab({ c, actOk, onMsg }) {
  const [d, setD] = useState(null);
  const [busy, setBusy] = useState(false);
  const base = `/containers/agent/${encodeURIComponent(c.agent_name)}/${c.container_id}`;
  const load = useCallback(async () => {
    setBusy(true);
    try { setD((await api.get(`${base}/processes`, Q)).data?.data); } catch (e) { setD({ live: false, live_error: errText(e), processes: [] }); }
    finally { setBusy(false); }
  }, [base]);
  useEffect(() => { load(); }, [load]);
  return (
    <>
      <div className="cs-row"><h4 className="xdd-h4">Running in the container {d?.live ? <span className="cs-sub">· {d.processes.length} process(es) · host PIDs ({d.source === "cgroup" ? "from the cgroup" : "runtime top"})</span> : null}</h4>
        <button type="button" className="cs-btn" onClick={load} disabled={busy}><LuRefreshCw aria-hidden="true" /> {busy ? "Asking the agent…" : "Refresh"}</button></div>
      {d && !d.live && <div className="ra-note">No live list: {d.live_error}.</div>}
      {d?.note && <div className="ra-note">{d.note}</div>}
      {c.state !== "running" && <div className="ra-note">The container is {c.state}: nothing runs in it.</div>}
      {d?.live && d.processes.length > 0 && (
        <div className="cs-table-wrap"><table className="cs-table xdd-table">
          <thead><tr><th>Process</th><th>PID (host / in container)</th><th>User</th><th>CPU</th><th>Memory</th><th>Started</th><th aria-label="actions" /></tr></thead>
          <tbody>{d.processes.map((p) => (
            <tr key={p.pid}>
              <td><strong>{p.name}</strong>{p.main && <span className="ipd-chip"> main</span>}{p.cmdline && <div><code className="ipd-code ipd-code-dim">{p.cmdline}</code></div>}</td>
              <td>{p.pid}{p.ns_pid != null && <span className="cs-sub"> / {p.ns_pid}</span>}<div className="cs-sub">ppid {p.ppid ?? "—"}</div></td>
              <td className="cs-sub">{p.user || "—"}</td>
              <td>{p.cpu_percent != null ? fmtPct(p.cpu_percent) : "—"}</td>
              <td className="cs-sub">{p.memory_rss_mb != null ? `${p.memory_rss_mb} MB` : "—"}</td>
              <td className="cs-sub">{when(p.started_at)}</td>
              <td className="xdr-row-actions"><div className="ra-actions">
                <TraceButton size="sm" agentName={c.agent_name} pid={p.pid} createTime={p.create_time || undefined} processName={p.name} disabled={!actOk || !d.host_pids}
                  title={!actOk ? "read-only access" : undefined} />
                <ContainerKillButton agentName={c.agent_name} containerId={c.container_id} containerName={c.name || short(c.container_id)} p={p}
                  disabled={!actOk || !d.host_pids} title={!actOk ? "read-only access" : !d.host_pids ? "the runtime gave no host PIDs (Windows / Podman CLI)" : undefined} onDone={onMsg} />
              </div></td>
            </tr>))}</tbody>
        </table></div>
      )}
    </>
  );
}

const TAILS = [100, 200, 500, 1000, 5000];

function LogsTab({ c }) {
  const [tail, setTail] = useState(200);
  const [since, setSince] = useState("");
  const [q, setQ] = useState("");
  const [follow, setFollow] = useState(false);
  const [d, setD] = useState(null);
  const [busy, setBusy] = useState(false);
  const [dl, setDl] = useState(null);
  const base = `/containers/agent/${encodeURIComponent(c.agent_name)}/${c.container_id}`;
  const box = useRef(null);
  const load = useCallback(async () => {
    setBusy(true);
    try {
      const r = await api.get(`${base}/logs`, { ...Q, params: { tail, since: since.trim() || undefined } });
      setD(r.data?.data);
    } catch (e) { setD({ live: false, live_error: errText(e), lines: [] }); }
    finally { setBusy(false); }
  }, [base, tail, since]);
  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    if (!follow) return undefined;
    const id = setInterval(load, 5000);
    return () => clearInterval(id);
  }, [follow, load]);
  useEffect(() => { if (follow && box.current) box.current.scrollTop = box.current.scrollHeight; }, [d, follow]);
  const needle = q.trim().toLowerCase();
  const lines = useMemo(() => (d?.lines || []).filter((l) => !needle || l.text.toLowerCase().includes(needle)), [d, needle]);
  const download = async () => {
    setDl("…");
    try { await downloadFile(`${base}/logs`, `${c.name || short(c.container_id)}.log`, { tail, since: since.trim() || undefined, q: q.trim() || undefined, format: "text" }); setDl(null); }
    catch (e) { setDl(errText(e)); }
  };
  return (
    <>
      <div className="ct-logbar">
        <label className="cs-field">Lines<select value={tail} onChange={(e) => setTail(Number(e.target.value))} aria-label="Lines">{TAILS.map((t) => <option key={t} value={t}>last {t}</option>)}</select></label>
        <label className="cs-field">Since<input value={since} onChange={(e) => setSince(e.target.value)} placeholder="15m, 2h, 1d or ISO time" aria-label="Since" /></label>
        <label className="cs-field ct-grow">Search<input type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter lines…" aria-label="Search logs" /></label>
        <label className="ra-check ct-follow"><input type="checkbox" checked={follow} onChange={(e) => setFollow(e.target.checked)} /> Follow (every 5 s)</label>
        <button type="button" className="cs-btn" onClick={load} disabled={busy}><LuRefreshCw aria-hidden="true" /> {busy ? "Reading…" : "Refresh"}</button>
        <button type="button" className="cs-btn" onClick={download} disabled={!!dl && dl === "…"}><LuDownload aria-hidden="true" /> Download</button>
      </div>
      {dl && dl !== "…" && <div className="ipd-err">{dl}</div>}
      {d && !d.live && <div className="ra-note">No logs: {d.live_error}.</div>}
      {d?.live && <div className="cs-sub">{lines.length} of {d.lines.length} line(s){d.truncated ? " · capped at 512 KB - narrow with Since" : ""} · read {when(d.collected_at)} · every read is in the audit log</div>}
      {d?.live && (
        <div className="ct-log" ref={box} role="log" aria-label="Container log">
          {lines.length === 0 && <div className="ipd-empty">No line{needle ? " matches the search" : " in this range"}.</div>}
          {lines.map((l, i) => (
            <div key={i} className={`ct-logline ${l.stream === "stderr" ? "ct-err" : ""}`}>
              <span className="ct-logts">{l.ts ? new Date(l.ts).toLocaleTimeString() : ""}</span>
              <span className="ct-logtext">{l.text}</span>
            </div>))}
        </div>
      )}
    </>
  );
}

function NetworkTab({ c, onOpen, onPivot }) {
  const [hours, setHours] = useState(24);
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  useEffect(() => {
    let live = true;
    api.get(`/containers/agent/${encodeURIComponent(c.agent_name)}/${c.container_id}/network`, { ...Q, params: { hours } })
      .then((r) => { if (live) { setD(r.data?.data); setErr(null); } }).catch((e) => live && setErr(errText(e)));
    return () => { live = false; };
  }, [c.agent_name, c.container_id, hours]);
  const peer = (g) => {
    const p = g.peer;
    if (p?.kind === "container") {
      return <button type="button" className="ra-entity" onClick={() => onOpen?.(p.agent_name, p.container_id)}
        title="Open this container">{p.name || short(p.container_id)}{p.pod ? ` (${p.namespace}/${p.pod})` : ""}</button>;
    }
    if (p?.kind === "host") return <DesktopLink agentName={p.agent_name} label={p.host_name || p.agent_name} onPivot={onPivot} />;
    if (p?.kind === "self") return <span className="cs-sub">this container</span>;
    return <span className="cs-sub">{g.external ? "internet" : "unknown"}</span>;
  };
  return (
    <>
      <div className="cs-row"><h4 className="xdd-h4">Listening {d ? <span className="cs-sub">· {d.listening.length}</span> : null}</h4>
        <label className="cs-sub">last <select value={hours} onChange={(e) => setHours(Number(e.target.value))} aria-label="Window">
          {[1, 6, 24, 72, 168].map((h) => <option key={h} value={h}>{h < 24 ? `${h} h` : `${h / 24} d`}</option>)}</select></label></div>
      {err && <div className="ipd-err">{err}</div>}
      {d && d.listening.length === 0 && <div className="ipd-empty">No listening socket reported in the window.</div>}
      {d && <div className="ipd-fwv">{d.listening.map((l) => (
        <span key={`${l.transport}-${l.port}`} className="ipd-chip">{l.transport}/<PortLink port={l.port} ip={(d.own_ips || [])[0]} onPivot={onPivot} /> · {l.process_name || "?"}</span>))}</div>}
      {d?.own_ips?.length > 0 && <div className="cs-sub">Container addresses: {d.own_ips.map((ip, i) => <React.Fragment key={ip}>{i ? ", " : ""}<IpLink ip={ip} onPivot={onPivot} /></React.Fragment>)}</div>}
      <h4 className="xdd-h4">Connections {d ? <span className="cs-sub">· {d.connections.length} peer group(s) from {d.events} event(s)</span> : null}</h4>
      {d && d.connections.length === 0 && (
        <div className="ipd-empty">No connection attributed to this container in the window. The agent (9.4+) reads the sockets of each container network
          namespace every 10 s on Linux; containers on the host network are attributed through their processes.</div>)}
      {d?.connections.length > 0 && (
        <div className="cs-table-wrap"><table className="cs-table xdd-table">
          <thead><tr><th>Dir</th><th>Peer</th><th>Who</th><th>Port</th><th>Process</th><th>Conns</th><th>Last seen</th></tr></thead>
          <tbody>{d.connections.map((g, i) => (
            <tr key={i}>
              <td><span className={`ipd-chip ipd-chip-${g.direction === "inbound" ? "in" : "out"}`}>{g.direction === "inbound" ? "in" : "out"}</span></td>
              <td><AddrLink ip={g.peer_ip} port={g.peer_port} onPivot={onPivot} subnet /></td>
              <td>{peer(g)}</td>
              <td>{g.port ? <PortLink port={g.port} ip={g.direction === "inbound" ? g.local_ip : g.peer_ip} onPivot={onPivot} /> : "—"}<span className="cs-sub"> {g.transport}</span></td>
              <td>{g.process_name || "—"}{g.pid ? <span className="cs-sub"> pid {g.pid}</span> : null}</td>
              <td>{g.connections}</td>
              <td className="cs-sub">{when(g.last_seen)}</td>
            </tr>))}</tbody>
        </table></div>
      )}
    </>
  );
}

const EVENT_TEXT = {
  seen: "first seen", started: "started", stopped: "stopped", restarted: "restarted", oom: "killed out of memory",
  privileged: "runs privileged", gone: "removed (no longer reported)", action: "console action", paused: "paused", restarting: "restarting",
};

function EventsTab({ d }) {
  return (
    <>
      <h4 className="xdd-h4">Alerts <span className="cs-sub">· {d.alerts.length}</span></h4>
      {d.alerts.length === 0 && <div className="ipd-empty">No CONTAINER-* alert for this container.</div>}
      {d.alerts.map((a) => (
        <div key={a.id} className="ipd-row"><span className={`ct-sev ct-sev-${a.severity}`}>{a.rule_id}</span>
          <span className="ipd-row-main">{a.detail}</span><span className="ipd-sub">{a.event_count}× · {when(a.last_seen)}</span></div>))}
      <h4 className="xdd-h4">Lifecycle <span className="cs-sub">· {d.events.length}</span></h4>
      {d.events.length === 0 && <div className="ipd-empty">No event yet.</div>}
      <ul className="ct-timeline">{d.events.map((e, i) => (
        <li key={i}><span className="ct-tl-ts">{when(e.ts)}</span>
          <span className={`ct-tl-kind ct-tl-${e.kind}`}>{EVENT_TEXT[e.kind] || e.kind}</span>
          <span className="cs-sub">{e.kind === "action" ? `${e.detail.action}${e.detail.pid ? ` pid ${e.detail.pid}` : ""} by ${e.actor || "?"}: ${e.detail.ok === false ? `failed - ${e.detail.error}` : (e.detail.summary || `${e.detail.before || "?"} -> ${e.detail.after || "?"}`)}${e.detail.reason ? ` (${e.detail.reason})` : ""}`
            : [e.detail.exit_code != null ? `exit code ${e.detail.exit_code}` : null, e.detail.reason, e.detail.restarts ? `+${e.detail.restarts} restart(s), count ${e.detail.restart_count}` : null,
              e.detail.previous ? `was ${e.detail.previous}` : null, e.detail.image].filter(Boolean).join(" · ")}</span></li>))}</ul>
      {d.process_history.length > 0 && (<>
        <h4 className="xdd-h4">Process starts / stops <span className="cs-sub">· telemetry attributed to this container</span></h4>
        <div className="cs-table-wrap"><table className="cs-table xdd-table"><thead><tr><th>When</th><th>Event</th><th>Process</th><th>PID</th><th>User</th></tr></thead>
          <tbody>{d.process_history.slice(0, 200).map((p, i) => (
            <tr key={i}><td className="cs-sub">{when(p.ts)}</td><td>{p.action}</td><td>{p.process_name}{p.cmdline ? <div><code className="ipd-code ipd-code-dim">{p.cmdline}</code></div> : null}</td>
              <td>{p.pid ?? "—"}</td><td className="cs-sub">{p.user || "—"}</td></tr>))}</tbody></table></div>
      </>)}
    </>
  );
}

function ActionsTab({ c, actOk, onDone }) {
  const [ask, setAsk] = useState(null);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [res, setRes] = useState(null);
  const apply = async () => {
    setBusy(true); setRes(null);
    try {
      const r = await api.post(`/containers/agent/${encodeURIComponent(c.agent_name)}/${c.container_id}/action`, { action: ask, reason: reason || undefined }, Q);
      setRes({ ok: r.data?.data?.ok, text: r.data?.message, note: r.data?.data?.note }); setAsk(null); setReason(""); onDone?.();
    } catch (e) { setRes({ ok: false, text: errText(e) }); } finally { setBusy(false); }
  };
  const actions = c.actions || [];
  return (
    <>
      <p className="cs-sub">What {RUNTIME_LABEL[c.runtime] || c.runtime} can do to this container, through the agent on {c.agent_name}. Every action asks first and is written to the audit log.</p>
      {c.k8s && <div className="ra-note">This container belongs to the Kubernetes pod {c.k8s.namespace}/{c.k8s.pod}: the kubelet starts it again or recreates the pod.
        To restart a workload, delete the pod or run a rollout restart from the Kubernetes page.</div>}
      {!actOk && <div className="ra-note">Read-only access: only an admin or analyst with write access to Containers can run actions.</div>}
      {actions.length === 0 && <div className="ipd-empty">The runtime offers no action for a container in state {c.state}.</div>}
      <div className="ct-actions">
        {actions.map((a) => {
          const I = ACTION_ICON[a] || LuBox;
          return <button key={a} type="button" className={`cs-btn ${["stop", "kill", "remove"].includes(a) ? "cs-btn-danger" : ""}`} disabled={!actOk || busy || c.gone_at}
            onClick={() => { setAsk(a); setRes(null); }}><I aria-hidden="true" /> {a[0].toUpperCase() + a.slice(1)}</button>;
        })}
      </div>
      {ask && (
        <div className="ra-confirm" role="group" aria-label={`Confirm ${ask}`}>
          <strong className="ra-confirm-title">{ask[0].toUpperCase() + ask.slice(1)} {c.name || short(c.container_id)} on {c.agent_name}?</strong>
          <span className="ra-hint">{ACTION_TEXT[ask]}</span>
          <input className="ra-reason" value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Reason (ticket, finding…)" aria-label="Reason" />
          <div className="bo-actions">
            <button type="button" className="cs-btn" onClick={() => setAsk(null)} disabled={busy}>Cancel</button>
            <button type="button" className={`cs-btn ${["stop", "kill", "remove"].includes(ask) ? "cs-btn-danger" : "cs-btn-primary"}`} onClick={apply} disabled={busy}>
              {busy ? "Working…" : `Apply ${ask}`}</button>
          </div>
        </div>
      )}
      {res && <div className={`cs-msg ${res.ok ? "cs-msg-ok" : "cs-msg-err"}`} role="status">{res.text}{res.note ? ` - ${res.note}` : ""}</div>}
    </>
  );
}

/**
 * ContainerDrawer — one container on one agent. `agentName` + `containerId` (id or prefix), `tab` (URL) and
 * `onTab`, `onOpen(agent, cid)` to jump to a peer container, `onPivot` for the shared drill-down links.
 */
export default function ContainerDrawer({ agentName, containerId, tab: tabProp, onTab, onClose, onOpen, onPivot }) {
  const me = useMe();
  const { write } = useCan("containers");
  const actOk = canAct(me?.role) && write !== false;
  const [tabState, setTabState] = useState("overview");
  const tab = CONTAINER_TABS.some(([k]) => k === tabProp) ? tabProp : tabState;
  const setTab = (t) => { setTabState(t); onTab?.(t); };
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const [msg, setMsg] = useState(null);
  const load = useCallback(() => {
    api.get(`/containers/agent/${encodeURIComponent(agentName)}/${containerId}`, { ...Q, params: { hours: 24 } })
      .then((r) => { setD(r.data?.data); setErr(null); }).catch((e) => setErr(errText(e)));
  }, [agentName, containerId]);
  useEffect(() => { setD(null); load(); }, [load]);
  const c = d?.container;
  return (
    <Drawer className="ra-trace xdd ct-drawer" width="min(1180px, 100vw)" onClose={onClose}
      title={c ? (c.name || short(c.container_id)) : short(containerId)}
      subtitle={c ? `${RUNTIME_LABEL[c.runtime] || c.runtime} · ${c.image || "?"} · on ${c.host_name || c.agent_name}` : agentName}>
      {err && <div className="ipd-err">{String(err)}</div>}
      {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
      {!d && !err && <div className="ipd-empty">Loading the container…</div>}
      {c && (
        <>
          <div className="ra-head"><div className="ra-head-id"><div className="ra-head-facts">
            <LuBox aria-hidden="true" className="xdd-icon" />
            <StateChip state={c.gone_at ? "gone" : c.state} />
            {c.privileged && <span className="ct-flag ct-flag-bad">privileged</span>}
            {c.stale && <span className="ct-flag" title="the agent has not sent an inventory for 20 minutes">stale</span>}
            <span className="ct-inline">id <code className="ipd-code">{short(c.container_id)}</code></span>
            <span>restarts <b>{c.restart_count ?? "—"}</b></span>
            {c.k8s && <span>pod <b>{k8sLabel(c.k8s)}</b></span>}
            <span>agent <DesktopLink agentName={c.agent_name} label={c.host_name || c.agent_name} onPivot={onPivot} /></span>
          </div></div></div>
          <div className="ra-tabs" role="tablist" aria-label="Container drill-down">
            {CONTAINER_TABS.map(([k, l]) => (
              <button key={k} type="button" role="tab" className="ra-tab" aria-selected={tab === k} onClick={() => setTab(k)}>{l}
                {k === "events" && (d.alerts.length + d.events.length) > 0 && <span>{d.alerts.length + d.events.length}</span>}</button>))}
          </div>
          {tab === "overview" && (
            <div className="xdd-grid">
              <section className="ipd-sec">
                <h3>Container</h3>
                <dl className="xdd-facts">
                  <dt>Name</dt><dd>{c.name || "—"}</dd>
                  <dt>Id</dt><dd><code className="ipd-code ct-wrap">{c.container_id}</code></dd>
                  <dt>Runtime</dt><dd>{RUNTIME_LABEL[c.runtime] || c.runtime}</dd>
                  <dt>Image</dt><dd className="ct-wrap">{c.image || "—"}{c.image_digest && <div className="cs-sub ct-wrap">{c.image_digest}</div>}</dd>
                  <dt>State</dt><dd><StateChip state={c.gone_at ? "gone" : c.state} /> {c.status_text && <span className="cs-sub">{c.status_text}</span>}</dd>
                  <dt>Started</dt><dd>{when(c.started_at)}</dd>
                  {c.finished_at && <><dt>Finished</dt><dd>{when(c.finished_at)}{c.exit_code != null ? ` · exit code ${c.exit_code}` : ""}{c.reason ? ` · ${c.reason}` : ""}</dd></>}
                  <dt>Restarts</dt><dd>{c.restart_count ?? "—"}</dd>
                  <dt>Privileged</dt><dd>{c.privileged == null ? "unknown" : c.privileged ? <span className="ct-flag ct-flag-bad">yes</span> : "no"}</dd>
                  <dt>Main PID</dt><dd>{c.pid || "—"}</dd>
                  <dt>Command</dt><dd><code className="ipd-code ipd-code-dim ct-wrap">{c.command || "—"}</code></dd>
                  <dt>Last report</dt><dd>{when(c.last_seen)} ({ago(c.last_seen)})</dd>
                  {c.gone_at && <><dt>Gone</dt><dd>{when(c.gone_at)}</dd></>}
                </dl>
              </section>
              <section className="ipd-sec">
                <h3>Network & storage</h3>
                <dl className="xdd-facts">
                  <dt>Addresses</dt><dd>{c.ips.length ? c.ips.map((ip, i) => <React.Fragment key={ip}>{i ? ", " : ""}<IpLink ip={ip} onPivot={onPivot} /></React.Fragment>) : "—"}</dd>
                  <dt>Networks</dt><dd>{c.networks.join(", ") || c.network_mode || "—"}</dd>
                  <dt>Ports</dt><dd>{c.ports.length ? c.ports.map((p, i) => <div key={i}>{p.host_port ? <>{p.ip || "*"}:<PortLink port={p.host_port} onPivot={onPivot} /> → </> : null}{p.container_port}/{p.protocol || "tcp"}</div>) : "—"}</dd>
                  <dt>Mounts</dt><dd>{c.mounts.length ? c.mounts.map((m, i) => <div key={i} className="ct-wrap"><code className="ipd-code ipd-code-dim">{m.source || "(volume)"}</code> → {m.destination}{m.rw === false ? " (ro)" : ""}</div>) : "—"}</dd>
                </dl>
                {c.k8s && (<><h3>Kubernetes</h3>
                  <dl className="xdd-facts">
                    <dt>Cluster</dt><dd>{c.k8s.cluster || "—"}</dd><dt>Namespace</dt><dd>{c.k8s.namespace}</dd><dt>Pod</dt><dd>{c.k8s.pod}</dd>
                    <dt>Container</dt><dd>{c.k8s.container || "—"}</dd>
                    <dt>Workload</dt><dd>{c.k8s.owner_kind ? `${c.k8s.owner_kind} ${c.k8s.owner_name}` : "—"}</dd>
                    <dt>Pod IP</dt><dd>{c.k8s.pod_ip ? <IpLink ip={c.k8s.pod_ip} onPivot={onPivot} /> : "—"}</dd>
                  </dl></>)}
                {Object.keys(c.labels || {}).length > 0 && (
                  <details className="ct-labels"><summary>Labels ({Object.keys(c.labels).length})</summary>
                    {Object.entries(c.labels).map(([k, v]) => <div key={k} className="ct-wrap"><code className="ipd-code ipd-code-dim">{k}</code> = {v}</div>)}</details>)}
              </section>
              <section className="ipd-sec ct-span">
                <h3>Resources</h3>
                <div className="cs-sub">Last sample: {c.cpu_percent != null ? `CPU ${fmtPct(c.cpu_percent)} · memory ${fmtBytes(c.mem_bytes)}${c.mem_limit ? ` of ${fmtBytes(c.mem_limit)}` : ""} · ${when(c.stats_at)}` : "none yet"}</div>
                <StatsCharts series={d.stats} />
              </section>
            </div>
          )}
          {tab === "processes" && <ProcessesTab c={c} actOk={actOk} onMsg={(m) => { if (m) setMsg(m); load(); }} />}
          {tab === "logs" && <LogsTab c={c} />}
          {tab === "network" && <NetworkTab c={c} onOpen={onOpen} onPivot={onPivot} />}
          {tab === "events" && <EventsTab d={d} />}
          {tab === "actions" && <ActionsTab c={c} actOk={actOk} onDone={load} />}
        </>
      )}
    </Drawer>
  );
}
