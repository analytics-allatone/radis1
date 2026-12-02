/* Container flow map (v9.4): who talked to whom - containers (or pods / workloads), hosts with an agent and
   outside addresses - in the window that ends at the console clock (?at=, shared with Cloud flows, Identity,
   WAF, APM). Built from the network events agents attributed to containers. Click a container to open it,
   a host or an address for its drill-down, an edge for its connections. */
import React, { useCallback, useEffect, useMemo, useState } from "react";
import { LuChevronLeft, LuChevronRight, LuClock } from "react-icons/lu";

import api from "../api/api";
import useClock from "../hooks/useClock";
import DrillHost from "../Xdr/DrillHost";
import { PortList } from "../Response/EntityLink";
import { Q, errText, when } from "./containers";

const W = 176;
const NH = 40;
const COLW = 236;
const ROWH = 54;

/** Columns: senders-only hosts / addresses, client containers, containers that receive, outside addresses. */
export function layoutFlow(nodes, edges) {
  const inc = new Set(edges.map((e) => e.target));
  const out = new Set(edges.map((e) => e.source));
  const col = (n) => {
    const ctr = ["container", "pod", "workload"].includes(n.type);
    if (!ctr) return inc.has(n.id) && !out.has(n.id) ? 3 : 0;
    return inc.has(n.id) ? 2 : 1;
  };
  const cols = [[], [], [], []];
  [...nodes].sort((a, b) => String(a.label).localeCompare(String(b.label))).forEach((n) => cols[col(n)].push(n));
  const used = cols.map((c, i) => (c.length ? i : -1)).filter((i) => i >= 0);
  const pos = {};
  used.forEach((ci, x) => cols[ci].forEach((n, y) => { pos[n.id] = { x: 12 + x * COLW, y: 12 + y * ROWH, w: W, h: NH }; }));
  const height = 24 + Math.max(1, ...cols.map((c) => c.length)) * ROWH;
  return { pos, width: 24 + Math.max(1, used.length) * COLW - (COLW - W), height };
}

const TYPE_LABEL = { container: "container", pod: "pod", workload: "workload", host: "host", external: "internet", address: "address" };

function toLocalInput(iso) {
  const d = iso ? new Date(iso) : new Date();
  const p = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
}

export default function FlowMap({ filters, setFilters, onOpen }) {
  const { at, setAt, clearAt, live } = useClock();
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const [sel, setSel] = useState(null);
  const [drill, setDrill] = useState(null);
  const win = Number(filters.window) || 15;
  const load = useCallback(async () => {
    try {
      const r = await api.get("/containers/flow-map", { ...Q, params: { at: at || undefined, window: win, group_by: filters.group || "container",
        agent: filters.agent || undefined, namespace: filters.namespace || undefined, k8s_cluster: filters.k8s_cluster || undefined } });
      setD(r.data?.data); setErr(null);
    } catch (e) { setErr(errText(e)); }
  }, [at, win, filters.group, filters.agent, filters.namespace, filters.k8s_cluster]);
  useEffect(() => { load(); }, [load]);
  useEffect(() => { setSel(null); }, [d]);
  const nodes = useMemo(() => d?.nodes || [], [d]);
  const edges = useMemo(() => d?.edges || [], [d]);
  const { pos, width, height } = useMemo(() => layoutFlow(nodes, edges), [nodes, edges]);
  const maxC = Math.max(1, ...edges.map((e) => e.connections));
  const byId = Object.fromEntries(nodes.map((n) => [n.id, n]));
  const step = (dir) => setAt(new Date((at ? new Date(at) : new Date()).getTime() + dir * win * 60000));
  const clickNode = (n) => {
    if (n.type === "container") onOpen?.(n.agent_name, n.container_id);
    else if (n.type === "host") setDrill({ type: "desktop", agent_name: n.agent_name, _at: Date.now() });
    else if (n.ip) setDrill({ type: "ip", ip: n.ip, _at: Date.now() });
    else if (n.type === "pod" || n.type === "workload") setFilters({ view: "list", namespace: n.namespace, pod: n.type === "pod" ? n.label : "" });
  };
  return (
    <div className="ct-panel">
      <div className="ct-toolbar" aria-label="Flow map clock and grouping">
        <LuClock aria-hidden="true" />
        <button type="button" className="cs-btn" onClick={() => step(-1)} aria-label="Earlier window"><LuChevronLeft aria-hidden="true" /></button>
        <input type="datetime-local" value={toLocalInput(at)} onChange={(e) => e.target.value && setAt(new Date(e.target.value))} aria-label="Clock (end of the window)" />
        <button type="button" className="cs-btn" onClick={() => step(1)} aria-label="Later window" disabled={live}><LuChevronRight aria-hidden="true" /></button>
        <button type="button" className="cs-btn" onClick={clearAt} disabled={live}>Now</button>
        <select value={win} onChange={(e) => setFilters({ window: Number(e.target.value) }, { replace: true })} aria-label="Window">
          {[5, 15, 60, 240, 1440].map((m) => <option key={m} value={m}>{m < 60 ? `${m} min` : `${m / 60} h`} window</option>)}</select>
        <select value={filters.group || "container"} onChange={(e) => setFilters({ group: e.target.value }, { replace: true })} aria-label="Group by">
          <option value="container">Nodes: containers</option><option value="pod">Nodes: pods</option><option value="workload">Nodes: workloads</option></select>
        <span className="cs-sub">{live ? "live (last " : "window ending "}{live ? `${win} min)` : when(d?.at)}</span>
      </div>
      {err && <div className="cs-msg cs-msg-err">{err}</div>}
      {d && nodes.length === 0 && (
        <div className="ipd-empty">No container connection in this window{filters.agent ? ` on ${filters.agent}` : ""}. Flows come from agents 9.4+ on Linux that run
          Docker, Podman, containerd or CRI-O: they read each container network namespace every 10 s. Move the clock or widen the window.</div>)}
      {nodes.length > 0 && (
        <div className="ct-flow-wrap">
          <svg className="ct-flow" viewBox={`0 0 ${width} ${height}`} width={width} height={height} role="img" aria-label="Container flow map">
            <defs><marker id="ct-arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="9" markerHeight="9" markerUnits="userSpaceOnUse" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="var(--muted)" /></marker></defs>
            {edges.map((e, i) => {
              const s = pos[e.source]; const t = pos[e.target];
              if (!s || !t) return null;
              const back = t.x <= s.x;
              const x1 = back ? s.x : s.x + s.w; const y1 = s.y + s.h / 2; const x2 = back ? t.x + t.w : t.x; const y2 = t.y + t.h / 2;
              const mx = back ? Math.min(x1, x2) - 40 : (x1 + x2) / 2;
              const w = 1.5 + 6 * Math.sqrt(e.connections / maxC);
              return (
                <g key={i} className={`ct-edge ${sel === i ? "sel" : ""} ${e.external ? "ext" : ""}`} onClick={() => setSel(i)} role="button" tabIndex={0}
                  onKeyDown={(ev) => ev.key === "Enter" && setSel(i)} aria-label={`${byId[e.source]?.label} to ${byId[e.target]?.label}: ${e.connections} connection(s)`}>
                  <path d={`M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}`} className="ct-edge-hit" />
                  <path d={`M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}`} strokeWidth={w} markerEnd="url(#ct-arr)" className="ct-edge-line" />
                  <title>{`${byId[e.source]?.label} -> ${byId[e.target]?.label}: ${e.connections} connection(s)${e.ports.length ? `, port ${e.ports.join(", ")}` : ""}`}</title>
                </g>);
            })}
            {nodes.map((n) => {
              const p = pos[n.id];
              if (!p) return null;
              return (
                <g key={n.id} className={`ct-node ct-node-${n.type}`} transform={`translate(${p.x},${p.y})`} onClick={() => clickNode(n)} role="button" tabIndex={0}
                  onKeyDown={(ev) => ev.key === "Enter" && clickNode(n)}>
                  <rect width={p.w} height={p.h} rx="8" />
                  <text x="10" y="16" className="ct-node-t">{String(n.label).slice(0, 22)}</text>
                  <text x="10" y="31" className="ct-node-s">{TYPE_LABEL[n.type]}{n.namespace ? ` · ${n.namespace}` : n.agent_name && n.type === "container" ? ` · ${n.agent_name}` : ""}</text>
                  <title>{`${n.label} (${TYPE_LABEL[n.type]}) - ${n.connections} connection(s)`}</title>
                </g>);
            })}
          </svg>
        </div>
      )}
      {nodes.length > 0 && <div className="ct-legend"><span><i className="ct-lg-ctr" />container / pod / workload</span><span><i className="ct-lg-host" />host with an agent</span>
        <span><i className="ct-lg-ext" />internet / address</span><span>line width = connections; a connection seen from both ends counts once</span></div>}
      <div className="cs-table-wrap"><table className="cs-table">
        <thead><tr><th>From</th><th>To</th><th>Ports</th><th>Connections</th><th>Last seen</th></tr></thead>
        <tbody>{(sel != null ? [edges[sel]] : edges.slice(0, 200)).filter(Boolean).map((e, i) => (
          <tr key={i} className={sel != null ? "ct-sel" : ""}>
            <td><button type="button" className="ra-entity" onClick={() => clickNode(byId[e.source])}>{byId[e.source]?.label}</button></td>
            <td><button type="button" className="ra-entity" onClick={() => clickNode(byId[e.target])}>{byId[e.target]?.label}</button></td>
            <td><PortList ports={e.ports} ip={byId[e.target]?.ip} /> <span className="cs-sub">{e.transport.join("/")}</span></td>
            <td>{e.connections}</td><td className="cs-sub">{when(e.last_seen)}</td>
          </tr>))}</tbody>
      </table></div>
      {sel != null && <button type="button" className="ct-link" onClick={() => setSel(null)}>Show every flow</button>}
      {drill && <DrillHost key={drill._at} initial={drill} onClose={() => setDrill(null)} />}
    </div>
  );
}
