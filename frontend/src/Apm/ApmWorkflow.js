import React, { useCallback, useEffect, useMemo, useState } from "react";
import { LuClock, LuDatabase, LuGitCompare, LuList, LuNetwork, LuOctagon, LuCircleX, LuRefreshCw, LuSkull } from "react-icons/lu";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import { TraceButton } from "../Response/TraceDrawer";
import { AddrLink, PortList } from "../Response/EntityLink";
import { errText } from "./ApmConfigure";
import { collapseGraph, edgePath, edgeText, fmtAge, fmtMb, fmtPct, killGroups, layoutWorkflow, nodeName, ROLE_LABEL, scopeOf,
  scopeText } from "./workflowFormat";
import "./ApmWorkflow.css";

/**
 * APM → Process workflow (v9.4): who calls whom on one host, down to the OS processes and the DB
 * sessions behind each connection — live from the agents (GET /apm/workflow), or as recorded at a
 * time (`at`, the clock) with a diff against now. Process node → Kill (kill_process safety rules,
 * "also block it") / Trace; DB session → Cancel query / Kill session; connection → "Kill the sessions
 * behind this connection". Every action confirms in the page; the server audits it.
 *
 * Address state: agent, wf (scope), at (ISO time), view (graph | list), wsel (selected node / edge).
 */
export default function ApmWorkflow({ agent, scope, at, view, onPatch, tick }) {
  const [targets, setTargets] = useState(null);
  const [g, setG] = useState(null);
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(false);
  const [services, setServices] = useState([]);
  const [sel, setSel] = useState(null);           // {type: node|edge, id}
  const [snaps, setSnaps] = useState(null);
  const [diff, setDiff] = useState(null);
  const [diffErr, setDiffErr] = useState(null);
  const [diffBusy, setDiffBusy] = useState(false);
  const [stale, setStale] = useState(false);       // an action changed the system: reload when its drawer closes
  const live = !at;

  const loadTargets = useCallback(() => api.get("/apm/workflow/targets", { skipGlobalLoader: true })
    .then((r) => setTargets(r.data?.data || null)).catch((e) => setErr(errText(e))), []);
  useEffect(() => { loadTargets(); }, [loadTargets]);

  const load = useCallback(async () => {
    if (!agent) { setG(null); return; }
    setBusy(true);
    try {
      const r = await api.get("/apm/workflow", { params: { agent_name: agent, scope: scope || "", ...(at ? { at } : {}) },
        skipGlobalLoader: true });
      const d = r.data?.data;
      setG(d); setErr(null);
      if (d?.live && d.services?.length) setServices(d.services);
    } catch (e) { setErr(errText(e)); setG(null); }
    setBusy(false);
  }, [agent, scope, at]);
  const loadSnaps = useCallback(() => {
    if (!agent) { setSnaps(null); return; }
    api.get("/apm/workflow/snapshots", { params: { agent_name: agent, scope: scope || "", hours: 72 }, skipGlobalLoader: true })
      .then((r) => setSnaps(r.data?.data || null)).catch(() => setSnaps(null));
  }, [agent, scope]);
  useEffect(() => { load(); loadSnaps(); setDiff(null); setDiffErr(null); }, [load, loadSnaps]);
  // the page's 30 s refresh: live only, and never while a drawer (or a confirm in it) is open
  useEffect(() => { if (tick && live && !sel) load(); }, [tick]); // eslint-disable-line react-hooks/exhaustive-deps

  const agents = targets?.agents || [];
  const setting = snaps?.setting || (targets?.targets || []).find((t) => t.agent_name === agent && t.scope === (scope || "")) || null;
  const graph = useMemo(() => collapseGraph(g || { nodes: [], edges: [] }), [g]);
  const byId = useMemo(() => Object.fromEntries((g?.nodes || []).concat(graph.nodes.filter((n) => n.kind === "group"))
    .map((n) => [n.id, n])), [g, graph]);
  const edgesById = useMemo(() => Object.fromEntries(graph.edges.map((e) => [e.id, e])), [graph]);
  const scopeOptions = useMemo(() => {
    const opts = services.map((s) => ({ value: scopeOf(s), text: `${s.label}${s.label !== s.name ? ` (${s.name})` : ""}${s.ports?.length ? ` :${s.ports.slice(0, 4).join(" :")}` : ""}` }));
    (targets?.targets || []).filter((t) => t.agent_name === agent && t.scope && !opts.some((o) => o.value === t.scope))
      .forEach((t) => opts.push({ value: t.scope, text: `${t.label || scopeText(t.scope)} (recorded)` }));
    if (scope && !opts.some((o) => o.value === scope)) opts.push({ value: scope, text: scopeText(scope) });
    return opts;
  }, [services, targets, agent, scope]);

  const runDiff = async (from) => {
    setDiffBusy(true); setDiffErr(null);
    try {
      const r = await api.get("/apm/workflow/diff", { params: { agent_name: agent, scope: scope || "", from, to: "now" }, skipGlobalLoader: true });
      setDiff(r.data?.data);
    } catch (e) { setDiffErr(errText(e)); setDiff(null); }
    setDiffBusy(false);
  };

  if (!agent) {
    return (
      <div className="apm-view">
        <div className="cs-card">
          <h2>Process workflow <small>pick the host of the application</small></h2>
          {err && <div className="cs-msg cs-msg-err">{err}</div>}
          {!targets && !err && <div className="cs-empty">Loading agents…</div>}
          {targets && agents.length === 0 && <div className="cs-empty">No agent is enrolled yet. Install the RADIS-Agent (9.4 or
            later) on the web, application and database servers: Agents → Installation.</div>}
          {agents.length > 0 && (
            <ul className="wf-agents">
              {agents.map((a) => {
                const rec = (targets.targets || []).filter((t) => t.agent_name === a.agent_name && t.record);
                return (
                  <li key={a.agent_name}><button type="button" className="wf-agent" onClick={() => onPatch({ agent: a.agent_name })}>
                    <b>{a.agent_name}</b>
                    <span className="cs-sub">{[a.host_name, a.ip, a.os].filter(Boolean).join(" · ")}</span>
                    <span className="cs-sub">agent {a.agent_version || "?"} · {a.status || "?"}{rec.length ? ` · recording ${rec.length}` : ""}</span>
                  </button></li>
                );
              })}
            </ul>
          )}
        </div>
      </div>
    );
  }

  // the result of a Kill / Cancel stays readable in its drawer; the graph is asked again once it closes
  const closeDrawer = () => { setSel(null); if (stale) { setStale(false); load(); } };
  const selNode = sel?.type === "node" ? byId[sel.id] : null;
  const selEdge = sel?.type === "edge" ? (edgesById[sel.id] || (g?.edges || []).find((e) => e.id === sel.id)) : null;
  const hist = (snaps?.snapshots || []);

  return (
    <div className="apm-view wf-root">
      <div className="cs-card wf-bar">
        <div className="wf-controls">
          <label className="cs-field"><span>Host (agent)</span>
            <select aria-label="Workflow agent" value={agent} onChange={(e) => onPatch({ agent: e.target.value, wf: null, at: null })}>
              {!agents.some((a) => a.agent_name === agent) && <option value={agent}>{agent}</option>}
              {agents.map((a) => <option key={a.agent_name} value={a.agent_name}>{a.agent_name}{a.host_name ? ` (${a.host_name})` : ""}</option>)}
            </select></label>
          <label className="cs-field"><span>Service</span>
            <select aria-label="Workflow service" value={scope || ""} onChange={(e) => onPatch({ wf: e.target.value || null })}>
              <option value="">Every application listener</option>
              {scopeOptions.map((o) => <option key={o.value} value={o.value}>{o.text}</option>)}
            </select></label>
          <div className="cs-field"><span>Time</span>
            <div className="wf-clock">
              <div className="apm-seg" role="group" aria-label="Live or recorded">
                <button type="button" aria-pressed={live} onClick={() => onPatch({ at: null })}>Live</button>
                <button type="button" aria-pressed={!live} disabled={!hist.length} title={hist.length ? "" : "Nothing recorded yet for this service"}
                  onClick={() => onPatch({ at: hist[0]?.taken_at })}><LuClock aria-hidden="true" /> Recorded</button>
              </div>
              {!live && (
                <select aria-label="Recorded snapshot" value={g?.snapshot?.taken_at || at} onChange={(e) => onPatch({ at: e.target.value })}>
                  {!hist.some((s) => s.taken_at === (g?.snapshot?.taken_at || at)) && <option value={g?.snapshot?.taken_at || at}>{new Date(at).toLocaleString()}</option>}
                  {hist.map((s) => <option key={s.taken_at} value={s.taken_at}>{new Date(s.taken_at).toLocaleString()}{s.partial ? " (partial)" : ""} · {s.summary?.processes ?? "?"} proc</option>)}
                </select>
              )}
              {!live && <input type="datetime-local" aria-label="Show the workflow at" onChange={(e) => e.target.value && onPatch({ at: new Date(e.target.value).toISOString() })} />}
            </div>
          </div>
          <div className="apm-seg wf-view" role="group" aria-label="View">
            <button type="button" aria-pressed={view !== "list"} onClick={() => onPatch({ view: null })}><LuNetwork aria-hidden="true" /> Graph</button>
            <button type="button" aria-pressed={view === "list"} onClick={() => onPatch({ view: "list" })}><LuList aria-hidden="true" /> List</button>
          </div>
          <button type="button" className="cs-btn" onClick={() => { load(); loadSnaps(); }} disabled={busy}>
            <LuRefreshCw aria-hidden="true" /> {busy ? "Asking the agents…" : live ? "Refresh now" : "Reload"}</button>
        </div>
        <RecordEditor agent={agent} scope={scope || ""} setting={setting} onSaved={() => { loadSnaps(); loadTargets(); }} />
      </div>

      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      {g && <Status g={g} />}

      {g && g.ok === false && g.live && (
        <div className="cs-card"><div className="cs-empty">{agent} did not answer: {g.sources?.[0]?.error}. The workflow needs the agent online
          and on 9.4 or later (agent command <code>apm_workflow</code>). Recorded snapshots stay available under Recorded.</div></div>
      )}
      {g && g.missing && (
        <div className="cs-card"><div className="cs-empty">Nothing was recorded for {scopeText(scope)} on {agent} at or before
          {" "}{new Date(g.at).toLocaleString()}. Turn on <b>Record workflow</b> above: a snapshot is stored every 5 minutes from then on.</div></div>
      )}
      {g && (g.ok !== false || !g.live) && !g.missing && g.nodes?.length === 0 && (
        <div className="cs-card"><div className="cs-empty">No application process found for {scopeText(scope)} on {agent}. Pick another
          service above (every TCP listener of the host is listed), or check that the agent runs as root / LocalSystem so it can read
          every process's sockets.</div></div>
      )}

      {g && g.nodes?.length > 0 && (view === "list"
        ? <ListView g={g} byId={byId} onOpen={setSel} />
        : <GraphView graph={graph} byId={byId} sel={sel} onOpen={setSel} />)}

      {g && g.nodes?.length > 0 && (
        <div className="cs-card">
          <h2>What changed <small>{hist.length ? `${hist.length} snapshot(s) in the last 72 h` : "record the workflow to compare"}</small></h2>
          {!hist.length && <div className="cs-empty">Nothing recorded yet for this service. With Record workflow on, a snapshot is stored every
            5 minutes; pick one to see the processes and connections that appeared or disappeared since.</div>}
          {hist.length > 0 && (
            <div className="wf-diffbar">
              <label className="cs-field"><span>Compare the snapshot of</span>
                <select aria-label="Compare from" defaultValue="" onChange={(e) => e.target.value && runDiff(e.target.value)}>
                  <option value="">choose a time…</option>
                  {hist.map((s) => <option key={s.taken_at} value={s.taken_at}>{new Date(s.taken_at).toLocaleString()}</option>)}
                </select></label>
              <span className="cs-sub">with the live workflow now</span>
              {diffBusy && <span className="cs-sub">comparing…</span>}
            </div>
          )}
          {diffErr && <div className="cs-msg cs-msg-err">{diffErr}</div>}
          {diff && <DiffView d={diff} />}
        </div>
      )}

      {selNode && (
        <NodeDrawer node={selNode} g={g} byId={byId} live={live} scope={scope} onClose={closeDrawer}
          onOpen={setSel} onChanged={() => setStale(true)} />
      )}
      {selEdge && (
        <EdgeDrawer edge={selEdge} byId={byId} live={live} onClose={closeDrawer} onOpen={setSel} onChanged={() => setStale(true)} />
      )}
    </div>
  );
}

function RecordEditor({ agent, scope, setting, onSaved }) {
  const saved = { record: !!setting?.record, label: setting?.label || "" };
  const [draft, setDraft] = useState(saved);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState(null);
  useEffect(() => { setDraft({ record: !!setting?.record, label: setting?.label || "" }); }, [setting?.record, setting?.label, agent, scope]);
  const dirty = draft.record !== saved.record || draft.label !== saved.label;
  const save = async () => {
    setBusy(true); setMsg(null);
    try {
      await api.put("/apm/workflow/settings", { agent_name: agent, scope, record: draft.record, label: draft.label || null }, { skipGlobalLoader: true });
      setMsg({ ok: true, text: draft.record ? "Saved: recording every 5 minutes." : "Saved: recording off." });
      onSaved();
    } catch (e) { setMsg({ ok: false, text: errText(e) }); }
    setBusy(false);
  };
  return (
    <div className="wf-record" aria-label="Record workflow">
      <label className="wf-check"><input type="checkbox" checked={draft.record} onChange={(e) => setDraft({ ...draft, record: e.target.checked })} />
        Record workflow for {scopeText(scope)} on {agent} (a snapshot every 5 minutes, kept for the retention period)</label>
      <input className="wf-label-in" aria-label="Label" placeholder="Label (optional)" value={draft.label} maxLength={160}
        onChange={(e) => setDraft({ ...draft, label: e.target.value })} />
      <button type="button" className="cs-btn cs-btn-primary" disabled={!dirty || busy} onClick={save}>{busy ? "Saving…" : "Save"}</button>
      <button type="button" className="cs-btn" disabled={!dirty || busy} onClick={() => { setDraft(saved); setMsg(null); }}>Cancel</button>
      <span className="cs-sub">{setting?.last_snapshot_at ? `last snapshot ${fmtAge(setting.last_snapshot_at)} ago` : setting?.record ? "first snapshot within 5 minutes" : "off"}
        {setting?.last_error ? ` · last attempt: ${setting.last_error}` : ""}</span>
      {msg && <span className={`cs-sub ${msg.ok ? "apm-good" : "apm-bad"}`} role="status">{msg.text}</span>}
    </div>
  );
}

function Status({ g }) {
  const bad = (g.sources || []).filter((s) => !s.ok || (s.partial || []).length);
  return (
    <div className={`wf-status${g.partial ? " partial" : ""}`} role="status">
      <span><b>{g.live ? "Live" : "Recorded"}</b> · {g.live ? `asked ${new Date(g.taken_at).toLocaleTimeString()}` : `snapshot of ${new Date(g.snapshot?.taken_at).toLocaleString()}`}
        {g.scope_label ? ` · ${g.scope_label}` : ""}</span>
      {g.counts && <span className="cs-sub">{g.counts.processes} processes · {g.counts.connections} connections · {g.counts.databases} databases
        · {g.counts.sessions} DB sessions · {g.counts.agents} agent(s)</span>}
      {(g.sources || []).map((s) => (
        <span key={s.agent} className={`wf-src ${s.ok ? "ok" : "bad"}`} title={(s.partial || []).join("; ")}>
          {s.agent} ({s.role}) {s.ok ? `${s.ms} ms` : "no answer"}
        </span>
      ))}
      {g.partial && <div className="wf-partial">Partial result: {bad.map((s) => `${s.agent}: ${s.error || (s.partial || []).join("; ")}`).join(" · ")}
        {(g.notes || []).length ? ` ${g.notes.join(" · ")}` : ""}</div>}
      {!g.partial && (g.notes || []).length > 0 && <div className="cs-sub">{g.notes.join(" · ")}</div>}
    </div>
  );
}

const SHAPE_R = { process: 20, group: 22, host: 16, db: 20, session: 12 };

function GraphView({ graph, byId, sel, onOpen }) {
  const { pos, width, height, columns } = useMemo(() => layoutWorkflow(graph.nodes, graph.edges), [graph]);
  return (
    <div className="cs-card">
      <h2>Workflow <small>click a process, database, session or connection · dashed = child process · edge = protocol/port · connections · sessions · p95</small></h2>
      <p className="cs-sub wf-scrollhint">The graph is wider than the screen: scroll it sideways, or use the List view.</p>
      <div className="apm-graphwrap wf-graphwrap">
        <svg className="apm-graph wf-graph" viewBox={`0 0 ${width} ${height}`} role="group" aria-label="Process workflow graph"
          style={{ minWidth: Math.min(width, 900) }}>
          <defs>
            <marker id="wf-ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">
              <path d="M0,0L10,5L0,10z" fill="var(--muted)" />
            </marker>
          </defs>
          {columns.map((c) => <text key={c.col} x={c.x} y={22} textAnchor="middle" className="wf-col">{c.title}</text>)}
          {graph.edges.map((e) => {
            const A = pos[e.from];
            const B = pos[e.to];
            if (!A || !B) return null;
            const { d, lx, ly } = edgePath(A, B, SHAPE_R[byId[e.from]?.kind] || 18, (SHAPE_R[byId[e.to]?.kind] || 18) + 4);
            const passive = e.kind === "child" || e.kind === "server";
            const w = passive || e.kind === "session" ? 1 : 1 + Math.min(4, Math.sqrt(e.count || 1));
            const open = () => !passive && onOpen({ type: "edge", id: e.id });
            return (
              <g key={e.id} className={`wf-edge k-${e.kind}`} data-sel={sel?.id === e.id ? 1 : 0}
                tabIndex={passive ? -1 : 0} role={passive ? undefined : "button"}
                aria-label={passive ? undefined : `${byId[e.from]?.label} to ${byId[e.to]?.label}: ${edgeText(e)}`}
                onClick={open} onKeyDown={(ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); open(); } }}>
                <path d={d} className="hit" />
                <path d={d} className="ln" strokeWidth={w} markerEnd={passive ? undefined : "url(#wf-ah)"} />
                {!passive && e.kind !== "session" && (
                  <text x={lx} y={ly} textAnchor="middle" className="edge-l">
                    {`${e.port_label || e.port || ""} ×${e.count}${e.sessions?.length ? ` · ${e.sessions.length}s` : ""}${e.latency_p95_ms != null ? ` · ${Math.round(e.latency_p95_ms)}ms` : ""}`}
                  </text>
                )}
              </g>
            );
          })}
          {graph.nodes.map((n) => {
            const p = pos[n.id];
            if (!p) return null;
            const r = SHAPE_R[n.kind] || 18;
            const go = () => onOpen({ type: "node", id: n.id });
            const st = n.data?.state || (n.kind === "db" && n.data?.ok === false ? "error" : "");
            return (
              <g key={n.id} className={`node wf-node k-${n.kind} r-${n.role || "other"}`} data-sel={sel?.id === n.id ? 1 : 0} data-state={st}
                tabIndex={0} role="button" aria-label={`${ROLE_LABEL[n.kind === "process" || n.kind === "group" ? n.role : n.kind] || n.kind}: ${n.label} ${n.sub || ""}${n.agent ? ` on ${n.agent}` : ""}`}
                onClick={go} onKeyDown={(ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); go(); } }}>
                {n.kind === "host" ? <circle className="c" cx={p.x} cy={p.y} r={r} />
                  : n.kind === "session" ? <rect className="c" x={p.x - r} y={p.y - r} width={2 * r} height={2 * r} rx={4} />
                    : n.kind === "db" ? <rect className="c" x={p.x - r} y={p.y - r} width={2 * r} height={2 * r} rx={r / 2.2} />
                      : <rect className="c" x={p.x - r} y={p.y - r} width={2 * r} height={2 * r} rx={6} strokeDasharray={n.kind === "group" ? "5 3" : undefined} />}
                {n.kind === "group" && <text x={p.x} y={p.y + 4} textAnchor="middle" className="cnt">{n.members.length}</text>}
                <text x={p.x} y={p.y + r + 13} textAnchor="middle" className="lbl">{String(n.label).slice(0, 26)}</text>
                <text x={p.x} y={p.y + r + 25} textAnchor="middle" className="sub">{String(n.kind === "process" && n.agent ? `${n.sub} · ${n.agent}` : n.sub || n.agent || "").slice(0, 34)}</text>
              </g>
            );
          })}
        </svg>
      </div>
      <div className="apm-legend wf-legend">
        <span><b className="wf-sw r-web" /> web</span><span><b className="wf-sw r-app" /> application / JVM / Forms</span>
        <span><b className="wf-sw r-db" /> database process</span><span><b className="wf-sw k-db" /> DB service (inspector)</span>
        <span><b className="wf-sw k-session" /> DB session</span><span><b className="wf-sw k-host" /> address without an agent</span>
        {graph.hiddenSessions > 0 && <span>{graph.hiddenSessions} DB sessions of this workflow are not drawn (too many): open a database or use the list view</span>}
        {graph.otherSessions > 0 && <span>{graph.otherSessions} other session(s) of these databases (other clients) are listed on the database nodes</span>}
      </div>
    </div>
  );
}

function ListView({ g, byId, onOpen }) {
  const procs = g.nodes.filter((n) => n.kind === "process");
  const sess = g.nodes.filter((n) => n.kind === "session");
  const edges = g.edges.filter((e) => e.kind !== "session" && e.kind !== "server");
  return (
    <>
      <div className="cs-card">
        <h2>Processes <small>{procs.length}</small></h2>
        <div className="cs-table-wrap"><table className="cs-table">
          <thead><tr><th>Process</th><th>Agent</th><th>User</th><th className="apm-num">CPU</th><th className="apm-num">Memory</th>
            <th className="apm-num">Threads</th><th className="apm-num">Conns</th><th>Started</th><th>Container / pod</th><th /></tr></thead>
          <tbody>{procs.map((n) => (
            <tr key={n.id}>
              <td><b>{n.label}</b><div className="cs-sub">pid {n.data?.pid} · {ROLE_LABEL[n.role] || n.role} · {n.data?.why}</div></td>
              <td className="apm-mono">{n.agent}</td>
              <td>{n.data?.user || "—"}</td>
              <td className="apm-num">{fmtPct(n.data?.cpu_percent)}</td>
              <td className="apm-num">{fmtMb(n.data?.memory_rss_mb)}</td>
              <td className="apm-num">{n.data?.threads ?? "—"}</td>
              <td className="apm-num">{n.data?.connections ?? "—"}</td>
              <td className="cs-sub">{n.data?.started_at ? new Date(n.data.started_at).toLocaleString() : "—"}</td>
              <td className="apm-mono">{[n.data?.container_id, n.data?.k8s_pod].filter(Boolean).join(" / ") || "—"}</td>
              <td><button type="button" className="apm-mini-btn" onClick={() => onOpen({ type: "node", id: n.id })}>Open</button></td>
            </tr>))}</tbody>
        </table></div>
      </div>
      <div className="cs-card">
        <h2>Connections <small>{edges.length}</small></h2>
        <div className="cs-table-wrap"><table className="cs-table">
          <thead><tr><th>From</th><th>To</th><th>Protocol / port</th><th className="apm-num">Conns</th><th className="apm-num">Sessions</th>
            <th className="apm-num">p95</th><th /></tr></thead>
          <tbody>{edges.map((e) => (
            <tr key={e.id}>
              <td>{byId[e.from]?.label}<div className="cs-sub">{byId[e.from]?.agent || byId[e.from]?.sub}</div></td>
              <td>{byId[e.to]?.label}<div className="cs-sub">{byId[e.to]?.agent || byId[e.to]?.sub}</div></td>
              <td className="apm-mono">{e.protocol || "tcp"}/{e.port}{e.port_label ? ` ${e.port_label}` : ""} · {e.kind}</td>
              <td className="apm-num">{e.count}</td>
              <td className="apm-num">{e.sessions?.length || 0}</td>
              <td className="apm-num">{e.latency_p95_ms != null ? `${Math.round(e.latency_p95_ms)} ms` : "—"}</td>
              <td><button type="button" className="apm-mini-btn" onClick={() => onOpen({ type: "edge", id: e.id })}>Open</button></td>
            </tr>))}</tbody>
        </table></div>
      </div>
      <div className="cs-card">
        <h2>DB sessions <small>{sess.length}</small></h2>
        {sess.length === 0 ? <div className="cs-empty">No DB session was read. Sessions come from the DB inspector of an agent (Agents → attach a
          database credential) for a database the workflow reaches.</div> : (
          <div className="cs-table-wrap"><table className="cs-table">
            <thead><tr><th>Session</th><th>Database</th><th>Client</th><th>State</th><th>Server process</th><th /></tr></thead>
            <tbody>{sess.map((n) => (
              <tr key={n.id}>
                <td className="apm-mono">{n.data?.session_id}<div className="cs-sub">{n.data?.user_name}</div></td>
                <td>{n.data?.engine} {n.data?.service_name}<div className="cs-sub">via {n.data?.inspector_agent}</div></td>
                <td className="apm-mono">{n.data?.client_addr || n.data?.machine || "—"}:{n.data?.client_port ?? "?"}<div className="cs-sub">{n.data?.program}</div></td>
                <td>{n.data?.state}{n.data?.attached ? "" : <div className="cs-sub">not from this workflow</div>}</td>
                <td className="apm-mono">{n.data?.server_pid ?? "—"}</td>
                <td><button type="button" className="apm-mini-btn" onClick={() => onOpen({ type: "node", id: n.id })}>Open</button></td>
              </tr>))}</tbody>
          </table></div>
        )}
      </div>
    </>
  );
}

function Kv({ rows }) {
  return (
    <dl className="apm-kv">
      {rows.filter(([, v]) => v !== undefined && v !== null && v !== "").map(([k, v]) => <React.Fragment key={k}><dt>{k}</dt><dd>{v}</dd></React.Fragment>)}
    </dl>
  );
}

function HistoryNote({ live }) {
  if (live) return null;
  return <p className="cs-sub apm-warn">This is the recorded workflow. Kill / Cancel act on the live system: switch to Live first.</p>;
}

function NodeDrawer({ node, g, byId, live, scope, onClose, onOpen, onChanged }) {
  const d = node.data || {};
  const related = (g?.edges || []).filter((e) => e.from === node.id || e.to === node.id || (node.members || []).includes(e.from) || (node.members || []).includes(e.to));
  const title = node.kind === "group" ? node.label : node.kind === "session" ? `DB session ${d.session_id}` : node.label;
  return (
    <Drawer onClose={onClose} title={title} subtitle={`${ROLE_LABEL[node.kind === "process" || node.kind === "group" ? node.role : node.kind] || node.kind}${node.agent ? ` on ${node.agent}` : ""}`}
      width="wide" className="wf-drawer apm-root">
      {node.kind === "process" && (<>
        <Kv rows={[["pid", d.pid], ["parent pid", d.ppid], ["user", d.user], ["started", d.started_at ? new Date(d.started_at).toLocaleString() : null],
          ["CPU", fmtPct(d.cpu_percent)], ["memory (RSS)", fmtMb(d.memory_rss_mb)], ["threads", d.threads], ["open connections", d.connections],
          ["listening", d.listening?.length ? <PortList ports={d.listening.map((l) => l.port)} /> : null], ["container", d.container_id],
          ["pod (uid)", d.k8s_pod], ["executable", d.exe], ["command line", d.cmdline], ["host", d.host], ["found as", d.why]]} />
        {d.own_agent && <p className="cs-sub">This is the RADIS-Agent itself: the agent refuses to kill it.</p>}
        <HistoryNote live={live} />
        <ProcessActions node={node} live={live} scope={scope} onDone={onChanged} />
      </>)}
      {node.kind === "group" && (<>
        <Kv rows={[["processes", node.members.length], ["CPU (sum)", fmtPct(d.cpu_percent)], ["memory (sum)", fmtMb(d.memory_rss_mb)],
          ["connections (sum)", d.connections]]} />
        <div className="cs-table-wrap"><table className="cs-table">
          <thead><tr><th>pid</th><th>user</th><th className="apm-num">CPU</th><th className="apm-num">Memory</th><th /></tr></thead>
          <tbody>{node.members.map((id) => byId[id]).filter(Boolean).map((m) => (
            <tr key={m.id}><td className="apm-mono">{m.data?.pid}</td><td>{m.data?.user}</td><td className="apm-num">{fmtPct(m.data?.cpu_percent)}</td>
              <td className="apm-num">{fmtMb(m.data?.memory_rss_mb)}</td>
              <td><button type="button" className="apm-mini-btn" onClick={() => onOpen({ type: "node", id: m.id })}>Open</button></td></tr>))}</tbody>
        </table></div>
      </>)}
      {node.kind === "host" && (<>
        <Kv rows={[["address", <AddrLink ip={d.ip} />], ["agent", d.agent_name || "none (no RADIS-Agent owns this address)"],
          ["ports", d.ports?.length ? <PortList ports={d.ports} ip={d.ip} /> : null], ["state", d.state === "hidden" ? "agent outside your scope" : d.state]]} />
        {d.state === "did not answer" && <p className="cs-sub">The agent of this host did not answer within 10 s: the process at this end is unknown.</p>}
      </>)}
      {node.kind === "db" && <DbNode node={node} g={g} byId={byId} live={live} onOpen={onOpen} onChanged={onChanged} />}
      {node.kind === "session" && (<>
        <Kv rows={[["session", d.session_id], ["database", `${d.engine} ${d.service_name}`], ["inspector agent", d.inspector_agent], ["user", d.user_name],
          ["os user", d.os_user], ["client", `${d.client_addr || d.machine || "?"}:${d.client_port ?? "?"}`], ["client pid", d.client_pid],
          ["program", d.program], ["state", d.state], ["wait", [d.wait_class, d.wait_event].filter(Boolean).join(" · ")],
          ["elapsed", d.elapsed_ms != null ? `${Math.round(d.elapsed_ms)} ms` : null], ["blocked by", d.blocked_by], ["logon", d.logon_time],
          ["server process", d.server_pid], ["statement", d.statement ? <code className="apm-stmt">{d.statement}</code> : null]]} />
        {d.server_node && byId[d.server_node] && <p className="cs-sub">Server process: <button type="button" className="apm-link"
          onClick={() => onOpen({ type: "node", id: d.server_node })}>{nodeName(byId[d.server_node])}</button></p>}
        <HistoryNote live={live} />
        <SessionKill sessionIds={[node.id]} byId={byId} live={live} label={`session ${d.session_id}`} onDone={onChanged} />
      </>)}
      {related.length > 0 && node.kind !== "db" && (<>
        <h4 className="apm-section-title wf-h">Connections</h4>
        <ul className="wf-rel">{related.filter((e) => e.kind !== "session" && e.kind !== "server").map((e) => (
          <li key={e.id}><button type="button" className="apm-link" onClick={() => onOpen({ type: "edge", id: e.id })}>
            {byId[e.from]?.label} → {byId[e.to]?.label}</button> <span className="cs-sub">{edgeText(e)}</span></li>))}</ul>
      </>)}
    </Drawer>
  );
}

function DbNode({ node, g, byId, live, onOpen, onChanged }) {
  const d = node.data || {};
  const sess = (g?.nodes || []).filter((n) => n.kind === "session" && n.data?.inspector_agent === node.agent && n.data?.service_name === d.service_name);
  return (<>
    <Kv rows={[["engine", d.engine], ["service", d.service_name], ["endpoint", `${d.host || "?"}:${d.port || "?"}`], ["inspector agent", d.inspector_agent],
      ["sessions read", `${d.sessions}${d.truncated ? " (capped)" : ""}`], ["statements p95 (1 h)", d.latency_p95_ms != null ? `${d.latency_p95_ms} ms` : null]]} />
    {d.ok === false && <div className="cs-msg cs-msg-err">Sessions not read: {d.error}{d.hint ? <pre className="apm-code">{d.hint}</pre> : null}</div>}
    {sess.length > 0 && (
      <div className="cs-table-wrap"><table className="cs-table">
        <thead><tr><th>Session</th><th>Client</th><th>State</th><th /></tr></thead>
        <tbody>{sess.map((s) => (
          <tr key={s.id}><td className="apm-mono">{s.data.session_id}<div className="cs-sub">{s.data.user_name}</div></td>
            <td className="apm-mono">{s.data.client_addr || s.data.machine || "?"}:{s.data.client_port ?? "?"}<div className="cs-sub">{s.data.program}</div></td>
            <td>{s.data.state}{s.data.attached ? "" : <div className="cs-sub">other client</div>}</td>
            <td><button type="button" className="apm-mini-btn" onClick={() => onOpen({ type: "node", id: s.id })}>Open</button></td></tr>))}</tbody>
      </table></div>
    )}
    <HistoryNote live={live} />
    {sess.length > 0 && <SessionKill sessionIds={sess.filter((s) => s.data.attached).map((s) => s.id)} byId={byId} live={live}
      label="the sessions of this workflow on this database" onDone={onChanged} />}
  </>);
}

function EdgeDrawer({ edge, byId, live, onClose, onOpen, onChanged }) {
  const from = byId[edge.from];
  const to = byId[edge.to];
  const via = edge.via && byId[edge.via];
  return (
    <Drawer onClose={onClose} title={`${from?.label || "?"} → ${to?.label || "?"}`} subtitle={edgeText(edge)} width="wide" className="wf-drawer apm-root">
      <Kv rows={[["from", from ? <button type="button" className="apm-link" onClick={() => onOpen({ type: "node", id: from.id })}>{nodeName(from)}</button> : null],
        ["to", to ? <button type="button" className="apm-link" onClick={() => onOpen({ type: "node", id: to.id })}>{nodeName(to)}</button> : null],
        ["through", via ? <button type="button" className="apm-link" onClick={() => onOpen({ type: "node", id: via.id })}>{nodeName(via)}</button> : null],
        ["kind", { local: "same host (4-tuple)", remote: "host to host (agents on both ends)", external: "to an address", db: "to a database (sessions joined)" }[edge.kind] || edge.kind],
        ["protocol / port", `${edge.protocol || "tcp"}/${edge.port}${edge.port_label ? ` (${edge.port_label})` : ""}`],
        ["connections", edge.count], ["states", Object.entries(edge.states || {}).map(([k, v]) => `${k} ${v}`).join(", ")],
        ["client ports", (edge.client_ports || []).slice(0, 30).join(", ") + ((edge.client_ports || []).length > 30 ? " …" : "")],
        ["bytes", edge.bytes ?? "not measured per connection by the OS"],
        ["latency p95", edge.latency_p95_ms != null ? `${Math.round(edge.latency_p95_ms)} ms (${edge.latency_source})` : null]]} />
      {(edge.sessions || []).length > 0 ? (<>
        <h4 className="apm-section-title wf-h">DB sessions behind this connection</h4>
        <ul className="wf-rel">{edge.sessions.map((sid) => byId[sid]).filter(Boolean).map((s) => (
          <li key={s.id}><button type="button" className="apm-link" onClick={() => onOpen({ type: "node", id: s.id })}>{nodeName(s)}</button>
            <span className="cs-sub"> {s.data?.state}{s.data?.statement ? ` · ${s.data.statement.slice(0, 80)}` : ""}</span></li>))}</ul>
        <HistoryNote live={live} />
        <SessionKill sessionIds={edge.sessions} byId={byId} live={live} label="the sessions behind this connection" many onDone={onChanged}
          edgeLabel={`${from?.label} -> ${to?.label}`} />
      </>) : (
        <p className="cs-sub">{edge.kind === "db" ? "" : "No DB session is joined to this connection (it does not reach an inspected database, or the inspector could not read its sessions)."}</p>
      )}
    </Drawer>
  );
}

function ProcessActions({ node, live, scope, onDone }) {
  const d = node.data || {};
  const [open, setOpen] = useState(false);
  const [tree, setTree] = useState(false);
  const [block, setBlock] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [res, setRes] = useState(null);
  const run = async () => {
    setBusy(true); setRes(null);
    try {
      const r = await api.post("/apm/workflow/kill-process", { agent_name: node.agent, pid: d.pid, create_time: d.create_time || undefined,
        process_name: d.name || undefined, tree, block_after: block, reason: reason || undefined, scope: scope || "" }, { skipGlobalLoader: true });
      setRes({ ok: true, msg: r.data?.message, data: r.data?.data });
      setOpen(false);
      if (onDone) onDone();
    } catch (e) { setRes({ ok: false, msg: errText(e) }); }
    setBusy(false);
  };
  const reply = res?.data?.agent_reply || {};
  return (
    <div className="apm-actions wf-actions">
      <TraceButton agentName={node.agent} pid={d.pid} processName={d.name} createTime={d.create_time} disabled={!live} />
      {!open && <button type="button" className="cs-btn cs-btn-danger" disabled={!live || d.own_agent} onClick={() => { setOpen(true); setRes(null); }}>
        <LuSkull aria-hidden="true" /> Kill</button>}
      {open && (
        <div className="apm-confirm-box" role="alertdialog" aria-label="Confirm kill">
          <b>Kill {d.name} (pid {d.pid}) on {node.agent}?</b>
          <div>{d.create_time ? "The agent first checks the pid still belongs to this process (start time); " : ""}
            Windows: TerminateProcess · Linux: SIGTERM, then SIGKILL after 3 s. The agent refuses itself and system-critical programs.
            {node.role === "app" ? " Killing an app server stops every request and session it serves until it is restarted." : ""}
            {node.role === "db" || node.role === "listener" ? " Killing a database process can end every session of the database: prefer Kill session." : ""}</div>
          <label className="wf-check"><input type="checkbox" checked={tree} onChange={(e) => setTree(e.target.checked)} /> Also its child processes</label>
          <label className="wf-check"><input type="checkbox" checked={block} onChange={(e) => setBlock(e.target.checked)} /> Also block it (software block on this agent so it cannot start again)</label>
          <input className="wf-reason" aria-label="Reason" placeholder="Reason (ticket, incident…)" value={reason} onChange={(e) => setReason(e.target.value)} />
          <button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={run}>{busy ? "Killing…" : "Yes, kill it"}</button>
          <button type="button" className="cs-btn" disabled={busy} onClick={() => setOpen(false)}>Cancel</button>
        </div>
      )}
      {res && (
        <div className={`wf-result ${res.ok ? "" : "apm-bad"}`} role="status">
          <div>{res.msg}</div>
          {(reply.killed || []).map((k) => <div key={`k${k.pid}`} className="cs-sub">killed {k.name} pid {k.pid}{k.signal ? ` · ${k.signal}` : ""}</div>)}
          {(reply.refused || []).map((k) => <div key={`r${k.pid}`} className="cs-sub apm-warn">refused {k.name} pid {k.pid}: {k.reason}</div>)}
          {(reply.failed || []).map((k) => <div key={`f${k.pid}`} className="cs-sub apm-bad">failed {k.name} pid {k.pid}: {k.error}</div>)}
          {res.data?.block && <div className="cs-sub">software block #{res.data.block.id} created</div>}
          {res.data?.block_error && <div className="cs-sub apm-bad">block not created: {res.data.block_error}</div>}
        </div>
      )}
    </div>
  );
}

function SessionKill({ sessionIds, byId, live, label, many, onDone, edgeLabel }) {
  const [mode, setMode] = useState(null);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [res, setRes] = useState(null);
  const groups = killGroups(sessionIds, byId);
  const n = groups.reduce((a, x) => a + x.session_ids.length, 0);
  const engines = new Set(groups.map((x) => x.engine));
  if (!n) return null;
  const run = async () => {
    setBusy(true); setRes(null);
    const out = { done: 0, failed: 0, lines: [], hint: null };
    for (const grp of groups) {
      try {
        const r = await api.post("/apm/workflow/db-kill", { ...grp, mode, reason: reason || undefined, edge: edgeLabel || undefined }, { skipGlobalLoader: true });
        const d = r.data?.data || {};
        out.done += d.done || 0; out.failed += d.failed || 0; out.hint = out.hint || d.hint;
        (d.results || []).forEach((x) => out.lines.push(`${grp.service_name} ${x.session_id}: ${x.success ? `done (${x.command || ""})` : x.error || "failed"}`));
      } catch (e) { out.failed += grp.session_ids.length; out.lines.push(`${grp.service_name}: ${errText(e)}`); }
    }
    setRes(out); setBusy(false); setMode(null);
    if (out.done && onDone) onDone();
  };
  return (
    <div className="apm-actions wf-actions">
      {!mode && (<>
        {!(engines.size === 1 && engines.has("mongodb")) && <button type="button" className="cs-btn" disabled={!live || busy} onClick={() => setMode("cancel")}>
          <LuCircleX aria-hidden="true" /> Cancel query{many || n > 1 ? ` (${n})` : ""}</button>}
        <button type="button" className="cs-btn cs-btn-danger" disabled={!live || busy} onClick={() => setMode("kill")}>
          <LuOctagon aria-hidden="true" /> {many ? `Kill the sessions behind this connection (${n})` : n > 1 ? `Kill ${n} sessions` : "Kill session"}</button>
      </>)}
      {mode && (
        <div className="apm-confirm-box" role="alertdialog" aria-label={`Confirm ${mode}`}>
          <b>{mode === "kill" ? "Kill" : "Cancel the running statement of"} {n} session{n === 1 ? "" : "s"} ({label})?</b>
          <div>{mode === "kill" ? "Each session is ended with the DB inspector's credential (ALTER SYSTEM KILL SESSION … IMMEDIATE, pg_terminate_backend, KILL, killOp): its open transaction rolls back and the client sees a disconnect."
            : "The running statement is interrupted (ALTER SYSTEM CANCEL SQL, pg_cancel_backend, KILL QUERY); the sessions and their transactions stay open."}
            {" "}Admin only; each session is written to the activity log.</div>
          <ul className="wf-rel">{groups.map((x) => <li key={`${x.agent_name}|${x.service_name}`} className="apm-mono">{x.engine} {x.service_name} via {x.agent_name}: {x.session_ids.join(", ")}</li>)}</ul>
          <input className="wf-reason" aria-label="Reason" placeholder="Reason (ticket, incident…)" value={reason} onChange={(e) => setReason(e.target.value)} />
          <button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={run}>{busy ? "Working…" : mode === "kill" ? "Yes, kill" : "Yes, cancel"}</button>
          <button type="button" className="cs-btn" disabled={busy} onClick={() => setMode(null)}>Cancel</button>
        </div>
      )}
      {res && (
        <div className={`wf-result ${res.failed ? "apm-bad" : ""}`} role="status">
          <div>{res.done} done, {res.failed} failed</div>
          {res.lines.map((l) => <div key={l} className="cs-sub">{l}</div>)}
          {res.hint && <><div className="cs-sub">The monitoring user needs this grant:</div><pre className="apm-code">{res.hint}</pre></>}
        </div>
      )}
    </div>
  );
}

function DiffView({ d }) {
  const sec = (title, rows, render, Icon) => (
    <div className="wf-diffsec">
      <h4 className="apm-section-title">{Icon && <Icon aria-hidden="true" />} {title} <small>({rows.length})</small></h4>
      {rows.length === 0 ? <div className="cs-sub">none</div> : <ul className="wf-rel">{rows.slice(0, 200).map(render)}</ul>}
    </div>
  );
  return (
    <div className="wf-diff" aria-label="Workflow diff">
      <p className="cs-sub">From {new Date(d.from).toLocaleString()} to {new Date(d.to).toLocaleString()}</p>
      <div className="wf-diffgrid">
        {sec("New processes", d.processes_added, (p) => <li key={p.id + p.pid} className="wf-add">{p.label} pid {p.pid} on {p.agent}{p.started_at ? ` · started ${new Date(p.started_at).toLocaleString()}` : ""}</li>, LuGitCompare)}
        {sec("Disappeared processes", d.processes_removed, (p) => <li key={p.id + p.pid} className="wf-del">{p.label} pid {p.pid} on {p.agent}</li>)}
        {sec("New connections", d.connections_added, (c) => <li key={`${c.from}>${c.to}${c.port}`} className="wf-add">{c.from_label} → {c.to_label} :{c.port} ×{c.count}</li>, LuDatabase)}
        {sec("Disappeared connections", d.connections_removed, (c) => <li key={`${c.from}>${c.to}${c.port}`} className="wf-del">{c.from_label} → {c.to_label} :{c.port} ×{c.count}</li>)}
        {sec("Connection count changed", d.connections_changed, (c) => <li key={`${c.from}>${c.to}${c.port}`}>{c.from_label} → {c.to_label} :{c.port} {c.before} → {c.after}</li>)}
      </div>
    </div>
  );
}
