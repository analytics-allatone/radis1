/** Kubernetes tabs: Overview, Nodes, Workloads, Pods, Services & Ingress, Events, Security. Every tab reads what the
    collector stored (or the node agents reported); empty states say what to enable. Filters live in the URL. */
import React, { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { LuLayoutDashboard, LuRotateCw, LuScaling, LuBan, LuCircleCheck } from "react-icons/lu";

import api from "../api/api";
import { Q, errText, Kpi, Pill, Empty, SeriesChart, Timeline } from "../CloudMon/CloudMonParts";
import { chartRows } from "../CloudMon/cloudmonFormat";
import AddToDashboard from "../CloudMon/AddToDashboard";
import { AddrLink } from "../Response/EntityLink";
import { ActionConfirm, StatusPill, UsageCell } from "./K8sParts";
import { WORKLOAD_KINDS, age, fmtBytes, fmtCores, hhmm, phaseList, readyRatio, replicas, statusTone } from "./k8sFormat";

function useLoad(url, params, deps) {
  const [data, setData] = useState(null);
  const [err, setErr] = useState(null);
  const load = useCallback(async () => {
    try { const r = await api.get(url, { ...Q, params }); setData(r.data?.data); setErr(null); } catch (e) { setErr(errText(e)); }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  useEffect(() => { load(); }, [load]);
  return [data, err, load];
}

const apiNote = (c) => (c.mode === "agent" ? "This cluster is in agent mode: switch it to API or Both (Edit) to read workloads, events and metrics from the Kubernetes API." : null);

/* ── Overview ─────────────────────────────────────────────────────────────── */
export function OverviewTab({ cluster, setView, openPod }) {
  const [d, err] = useLoad(`/k8s/clusters/${cluster.id}/overview`, undefined, [cluster.id, cluster.last_sync]);
  const [cpu] = useLoad(`/k8s/clusters/${cluster.id}/series`, { scope: "cluster", metrics: "cpu_cores,memory_bytes", hours: 6 }, [cluster.id, cluster.last_sync]);
  const [pods] = useLoad(`/k8s/clusters/${cluster.id}/series`, { scope: "cluster", metrics: "pods_running,pods_pending,pods_failed,pods_crashloop", hours: 6 }, [cluster.id, cluster.last_sync]);
  const [panel, setPanel] = useState(null);
  if (err) return <div className="cs-msg cs-msg-err">{err}</div>;
  if (!d) return <div className="cs-empty">Loading…</div>;
  const n = readyRatio(d.nodes.ready, d.nodes.total);
  const ph = d.pods.by_phase || {};
  if (!d.api) {
    return (
      <>
        <div className="cm-kpis">
          <Kpi title="Node agents" value={`${d.agents.length}`} sub={d.agents.length ? `${d.agents.filter((a) => a.last_seen).length} reported` : "none yet"} />
          <Kpi title="Pods seen by the agents" value={d.agent_pods?.length ?? "—"} />
        </div>
        {!d.agents.length && <Empty>No node agent has reported for <b>{cluster.name}</b> yet. Edit the cluster → <b>Agent on each node</b> shows the DaemonSet to apply; its agents appear as <span className="cm-mono">{cluster.name}-&lt;node&gt;</span>.</Empty>}
        {d.agent_note && <div className="cm-note">{d.agent_note}</div>}
        {d.agent_pods?.length > 0 && <PodsFromAgents pods={d.agent_pods} cluster={cluster} />}
        <div className="cm-note">{apiNote(cluster)}</div>
      </>
    );
  }
  if (!d.has_inventory) return <Empty>Nothing collected yet. {cluster.last_error ? <>Last error: <b>{cluster.last_error}</b>. </> : null}Press <b>Test</b> and <b>Sync now</b>; the collector also runs every minute.</Empty>;
  const cpuRows = cpu?.has_data ? chartRows(cpu.buckets, { cpu_cores: cpu.series.cpu_cores }) : [];
  const memRows = cpu?.has_data ? chartRows(cpu.buckets, { memory_bytes: cpu.series.memory_bytes }) : [];
  const podRows = pods?.has_data ? chartRows(pods.buckets, pods.series) : [];
  const addPanel = (title, metric, groupBy) => setPanel({ type: "timeseries", title, query: { source: "k8s", metric, agg: "avg", filters: { cluster: String(cluster.id) }, group_by: groupBy || [], limit: 10 } });
  return (
    <>
      <div className="cm-kpis">
        <Kpi title="Nodes ready" value={n.text} tone={n.tone} sub={d.nodes.cordoned.length ? `${d.nodes.cordoned.length} cordoned` : d.nodes.not_ready.length ? `not ready: ${d.nodes.not_ready.slice(0, 3).join(", ")}` : "all schedulable"} />
        <Kpi title="Pods" value={d.pods.total} sub={phaseList(ph).map(([k, v]) => `${v} ${k.toLowerCase()}`).join(" · ")} />
        <Kpi title="Pods with problems" value={d.pods.problem_count} tone={d.pods.problem_count ? "danger" : "success"} sub="not running / not ready / crash-looping" />
        <Kpi title="Workloads not healthy" value={d.workloads.unhealthy.length} tone={d.workloads.unhealthy.length ? "warning" : "success"} sub={`${d.workloads.total} workloads · ${d.namespaces} namespaces`} />
        <Kpi title="Warnings (6 h)" value={d.warnings.length} tone={d.warnings.length ? "warning" : undefined} sub={Object.keys(d.alerts).length ? `${Object.values(d.alerts).reduce((a, b) => a + b, 0)} K8S-* alerts in 24 h (${Object.keys(d.alerts).length} rules)` : "no K8S-* alert in 24 h"} />
        <Kpi title="Node agents" value={`${d.agents.length}`} sub={d.agents.length ? "processes, flows, container logs" : "API only — deploy the DaemonSet for inside-pod data"} />
      </div>
      <div className="cm-grid">
        <div className="cs-card"><div className="cm-card-title"><h2>Cluster CPU (cores)</h2><button type="button" className="cs-btn" onClick={() => addPanel(`${cluster.name} CPU by namespace`, "cpu_cores", ["namespace"])}><LuLayoutDashboard aria-hidden="true" /> Add to dashboard</button></div>
          {d.metrics_absent ? <Empty>metrics.k8s.io is not served by this cluster — install metrics-server for CPU and memory per node and pod.</Empty> : <SeriesChart rows={cpuRows} series={[{ key: "cpu_cores", label: "CPU", unit: "" }]} />}</div>
        <div className="cs-card"><div className="cm-card-title"><h2>Cluster memory</h2><button type="button" className="cs-btn" onClick={() => addPanel(`${cluster.name} memory by namespace`, "memory_bytes", ["namespace"])}><LuLayoutDashboard aria-hidden="true" /> Add to dashboard</button></div>
          {d.metrics_absent ? <Empty>Install metrics-server for memory usage.</Empty> : <SeriesChart rows={memRows} series={[{ key: "memory_bytes", label: "Memory", unit: "bytes" }]} unit="bytes" />}</div>
        <div className="cs-card"><div className="cm-card-title"><h2>Pods by status</h2><button type="button" className="cs-btn" onClick={() => addPanel(`${cluster.name} pods running`, "pods_running", ["namespace"])}><LuLayoutDashboard aria-hidden="true" /> Add to dashboard</button></div>
          <SeriesChart rows={podRows} series={[{ key: "pods_running", label: "running", color: "#16a34a" }, { key: "pods_pending", label: "pending", color: "#d97706" }, { key: "pods_failed", label: "failed", color: "#dc2626" }, { key: "pods_crashloop", label: "crash-looping", color: "#7c3aed" }]} /></div>
      </div>
      <div className="cm-grid-2 k8-grid-2">
        <div className="cs-card"><h2>Pods with problems</h2>
          {!d.pods.problems.length ? <Empty>Every pod is running and ready.</Empty> : (
            <div className="cs-table-wrap cm-table-wrap"><table className="cs-table"><thead><tr><th>Pod</th><th>Status</th><th>Ready</th><th className="cm-num">Restarts</th><th className="cm-mobile-hide">Node</th></tr></thead>
              <tbody>{d.pods.problems.map((p) => (
                <tr key={`${p.namespace}/${p.name}`}><td><button type="button" className="cm-link" onClick={() => openPod(p.namespace, p.name)}>{p.namespace}/{p.name}</button></td>
                  <td><StatusPill status={p.status} /></td><td>{p.ready}</td><td className="cm-num">{p.restarts}</td><td className="cm-mobile-hide">{p.node || "—"}</td></tr>))}</tbody></table></div>)}
        </div>
        <div className="cs-card"><h2>Workloads not healthy</h2>
          {!d.workloads.unhealthy.length ? <Empty>All deployments, statefulsets and daemonsets have their replicas available.</Empty> : (
            <ul className="k8-list">{d.workloads.unhealthy.map((w) => (
              <li key={`${w.kind}/${w.namespace}/${w.name}`}><Pill tone="warning">{w.ready}</Pill> <button type="button" className="cm-link" onClick={() => setView({ tab: "pods", ns: w.namespace, workload: `${w.kind}/${w.name}` })}>{w.kind} {w.namespace}/{w.name}</button>{w.why ? <span className="cm-muted"> · {w.why}</span> : null}</li>))}</ul>)}
          {d.top_restarts.length > 0 && <><h3 className="k8-h3">Most restarts</h3><ul className="k8-list">{d.top_restarts.map((p) => (
            <li key={`${p.namespace}/${p.name}`}><b className="cm-mono">{p.restarts}</b> <button type="button" className="cm-link" onClick={() => openPod(p.namespace, p.name)}>{p.namespace}/{p.name}</button> <StatusPill status={p.status} /></li>))}</ul></>}
        </div>
      </div>
      <div className="cm-grid-2 k8-grid-2">
        <div className="cs-card"><div className="cm-card-title"><h2>Namespaces</h2></div>
          {!d.namespace_usage.length ? <Empty>No namespace data yet (the first inventory pass writes it).</Empty> : (
            <div className="cs-table-wrap cm-table-wrap"><table className="cs-table"><thead><tr><th>Namespace</th><th className="cm-num">CPU</th><th className="cm-num">Memory</th><th className="cm-num">Running</th><th className="cm-num">Pending</th><th className="cm-num">Restarts</th></tr></thead>
              <tbody>{d.namespace_usage.map((r) => (
                <tr key={r.namespace}><td><button type="button" className="cm-link" onClick={() => setView({ tab: "pods", ns: r.namespace })}>{r.namespace}</button></td>
                  <td className="cm-num">{fmtCores(r.cpu_cores)}</td><td className="cm-num">{r.memory_bytes == null ? "—" : fmtBytes(r.memory_bytes)}</td>
                  <td className="cm-num">{r.pods_running ?? "—"}</td><td className={`cm-num ${r.pods_pending ? "cm-tone-warning" : ""}`}>{r.pods_pending ?? "—"}</td><td className="cm-num">{r.restarts ?? "—"}</td></tr>))}</tbody></table></div>)}
        </div>
        <div className="cs-card"><h2>Latest warnings</h2>
          <Timeline items={d.warnings.slice(0, 15).map((e, i) => ({ id: i, when: hhmm(e.at), tone: "warning", text: `${e.reason} · ${e.kind || ""} ${e.namespace ? `${e.namespace}/` : ""}${e.name || ""}${e.count > 1 ? ` ×${e.count}` : ""} — ${e.message || ""}` }))}
            empty="No Warning event in the last 6 hours." />
          <button type="button" className="cm-link" onClick={() => setView({ tab: "events", etype: "Warning" })}>All events</button>
        </div>
      </div>
      {panel && <AddToDashboard panel={panel} onClose={() => setPanel(null)} />}
    </>
  );
}

function PodsFromAgents({ pods, cluster }) {
  return (
    <div className="cs-card"><h2>Pods seen by the node agents</h2>
      <div className="cs-table-wrap cm-table-wrap"><table className="cs-table"><thead><tr><th>Pod</th><th>Status</th><th>Containers</th><th>Node agent</th><th /></tr></thead>
        <tbody>{pods.map((p) => (
          <tr key={`${p.namespace}/${p.name}`}><td>{p.namespace}/{p.name}</td><td><StatusPill status={p.status} /></td>
            <td className="wrap">{p.containers.map((c) => `${c.name} (${c.state || "?"})`).join(", ")}</td><td className="cm-mono">{p.node_agent}</td>
            <td><Link className="cs-btn" to={`/app/containers?k8s_cluster=${encodeURIComponent(cluster.name)}&namespace=${encodeURIComponent(p.namespace || "")}&pod=${encodeURIComponent(p.name || "")}`}>Containers</Link></td></tr>))}</tbody></table></div>
    </div>
  );
}

/* ── Nodes ───────────────────────────────────────────────────────────────── */
export function NodesTab({ cluster, canAct, setView, flash }) {
  const [d, err, reload] = useLoad(`/k8s/clusters/${cluster.id}/nodes`, undefined, [cluster.id, cluster.last_sync]);
  const [act, setAct] = useState(null);
  if (err) return <div className="cs-msg cs-msg-err">{err}</div>;
  if (!d) return <div className="cs-empty">Loading…</div>;
  const nodes = d.nodes || [];
  return (
    <div className="cs-card">
      {act && <ActionConfirm clusterId={cluster.id} act={act} onCancel={() => setAct(null)} onDone={(m) => { setAct(null); flash(m); reload(); }} />}
      {!nodes.length ? <Empty>{d.api ? "No node in the inventory yet — press Sync now." : "No node agent has reported yet — apply the DaemonSet (Edit → Agent on each node)."}</Empty> : (
        <div className="cs-table-wrap cm-table-wrap"><table className="cs-table">
          <thead><tr><th>Node</th><th>Status</th><th className="cm-mobile-hide">Roles</th><th className="cm-mobile-hide">Kubelet / OS</th><th>CPU</th><th>Memory</th><th className="cm-num">Pods</th><th className="cm-mobile-hide">IP</th><th>Node agent</th>{canAct && d.api && <th />}</tr></thead>
          <tbody>{nodes.map((n) => {
            const status = n.agent_only ? "agent only" : n.ready ? (n.unschedulable ? "Ready, cordoned" : "Ready") : "NotReady";
            return (
              <tr key={n.name}>
                <td><button type="button" className="cm-link" onClick={() => setView({ tab: "pods", node: n.name })}>{n.name}</button>{n.pressure?.length ? <div className="cm-muted">{n.pressure.join(", ")}</div> : null}</td>
                <td><Pill tone={n.agent_only ? "muted" : n.ready ? (n.unschedulable ? "warning" : "success") : "danger"}>{status}</Pill></td>
                <td className="cm-mobile-hide">{(n.roles || []).join(", ") || "—"}</td>
                <td className="cm-mobile-hide cm-muted">{n.kubelet || "—"}{n.os_image ? ` · ${n.os_image}` : ""}</td>
                <td><UsageCell used={n.usage?.cpu_cores} limit={n.cpu_allocatable} kind="cpu" /></td>
                <td><UsageCell used={n.usage?.memory_bytes} limit={n.memory_allocatable} kind="mem" /></td>
                <td className="cm-num">{n.pods ?? "—"}{n.pods_allocatable ? <span className="cm-muted">/{n.pods_allocatable}</span> : null}</td>
                <td className="cm-mobile-hide">{n.internal_ip ? <AddrLink ip={n.internal_ip} /> : "—"}</td>
                <td>{n.agent ? <Link className="cm-link" to={`/app/xdr/desktop/${encodeURIComponent(n.agent.agent_name)}`} title={`last contact ${n.agent.last_seen || "never"}`}>{n.agent.agent_name}</Link> : <span className="cm-muted">none</span>}</td>
                {canAct && d.api && <td>{!n.agent_only && (n.unschedulable
                  ? <button type="button" className="cs-btn" onClick={() => setAct({ action: "uncordon", kind: "Node", name: n.name })}><LuCircleCheck aria-hidden="true" /> Uncordon</button>
                  : <button type="button" className="cs-btn" onClick={() => setAct({ action: "cordon", kind: "Node", name: n.name })}><LuBan aria-hidden="true" /> Cordon</button>)}</td>}
              </tr>);
          })}</tbody></table></div>)}
      {d.metrics_absent && <div className="cm-note">CPU / memory usage needs metrics.k8s.io (metrics-server) in the cluster.</div>}
    </div>
  );
}

/* ── Workloads ───────────────────────────────────────────────────────────── */
export function WorkloadsTab({ cluster, view, setView, canAct, flash }) {
  const [d, err, reload] = useLoad(`/k8s/clusters/${cluster.id}/workloads`, { kind: view.kind || undefined, namespace: view.ns || undefined, q: view.q || undefined }, [cluster.id, view.kind, view.ns, view.q, cluster.last_sync]);
  const [act, setAct] = useState(null);
  const items = d?.items || [];
  return (
    <>
      <div className="cs-card">
        <div className="cm-toolbar">
          <select value={view.kind} onChange={(e) => setView({ kind: e.target.value })} aria-label="Kind"><option value="">All kinds</option>{WORKLOAD_KINDS.map((k) => <option key={k} value={k}>{k}</option>)}</select>
          <input placeholder="search name or image…" value={view.q} onChange={(e) => setView({ q: e.target.value }, { replace: true })} aria-label="Search workloads" />
          {view.ns && <span className="cm-pill info">namespace {view.ns} <button type="button" className="cm-link" onClick={() => setView({ ns: "" })} aria-label="Clear namespace">×</button></span>}
          <span className="cm-muted">{d ? `${items.length} workloads` : "…"}</span>
        </div>
        {err && <div className="cs-msg cs-msg-err">{err}</div>}
        {act && <ActionConfirm clusterId={cluster.id} act={act} onCancel={() => setAct(null)} onDone={(m) => { setAct(null); flash(m); reload(); }} />}
        {d && !items.length && <Empty>{d.api ? "No workload matches." : apiNote(cluster)}</Empty>}
        {items.length > 0 && (
          <div className="cs-table-wrap cm-table-wrap"><table className="cs-table">
            <thead><tr><th>Workload</th><th>Kind</th><th>Status</th><th className="cm-num">Replicas</th><th className="cm-num">Restarts</th><th className="cm-mobile-hide">Image</th><th className="cm-num">Age</th>{canAct && <th />}</tr></thead>
            <tbody>{items.map((w) => (
              <tr key={`${w.kind}/${w.namespace}/${w.name}`}>
                <td><button type="button" className="cm-link" onClick={() => setView({ tab: "pods", ns: w.namespace, workload: `${w.kind}/${w.name}` })}>{w.namespace}/{w.name}</button></td>
                <td>{w.kind}</td><td><StatusPill status={w.status} /></td>
                <td className="cm-num">{replicas(w.kind, w.summary)}</td><td className={`cm-num ${w.restarts > 5 ? "cm-tone-danger" : ""}`}>{w.restarts}</td>
                <td className="cm-mobile-hide cm-mono wrap">{(w.summary.images || []).join(", ")}</td><td className="cm-num">{age(w.created)}</td>
                {canAct && <td className="k8-row-actions">
                  {["Deployment", "StatefulSet", "DaemonSet"].includes(w.kind) && <button type="button" className="cs-btn" onClick={() => setAct({ action: "rollout_restart", kind: w.kind, namespace: w.namespace, name: w.name })}><LuRotateCw aria-hidden="true" /> Restart</button>}
                  {["Deployment", "StatefulSet"].includes(w.kind) && <button type="button" className="cs-btn" onClick={() => setAct({ action: "scale", kind: w.kind, namespace: w.namespace, name: w.name, replicas: w.summary.desired })}><LuScaling aria-hidden="true" /> Scale</button>}
                </td>}
              </tr>))}</tbody></table></div>)}
      </div>
      {(d?.hpas?.length > 0 || d?.pvcs?.length > 0) && (
        <div className="cm-grid-2 k8-grid-2">
          <div className="cs-card"><h2>Autoscalers (HPA)</h2>{!d.hpas.length ? <Empty>None.</Empty> : <ul className="k8-list">{d.hpas.map((h) => (
            <li key={`${h.namespace}/${h.name}`}><b>{h.namespace}/{h.name}</b> → {h.target} · {h.current ?? "?"} of {h.min}–{h.max}{h.desired != null && h.desired !== h.current ? ` (wants ${h.desired})` : ""}</li>))}</ul>}</div>
          <div className="cs-card"><h2>Volume claims (PVC)</h2>{!d.pvcs.length ? <Empty>None.</Empty> : <ul className="k8-list">{d.pvcs.map((p) => (
            <li key={`${p.namespace}/${p.name}`}><StatusPill status={p.phase === "Bound" ? "ready" : p.phase} /> {p.namespace}/{p.name} · {p.capacity ? fmtBytes(p.capacity) : "—"} · {p.storage_class || "default class"}</li>))}</ul>}</div>
        </div>)}
    </>
  );
}

/* ── Pods ────────────────────────────────────────────────────────────────── */
const STATUSES = ["", "problem", "Running", "Pending", "Failed", "Succeeded", "CrashLoopBackOff", "ImagePullBackOff", "OOMKilled", "Terminating"];

export function PodsTab({ cluster, view, setView, openPod }) {
  const [d, err] = useLoad(`/k8s/clusters/${cluster.id}/pods`, { namespace: view.ns || undefined, status: view.status || undefined, node: view.node || undefined, workload: view.workload || undefined, q: view.q || undefined },
    [cluster.id, view.ns, view.status, view.node, view.workload, view.q, cluster.last_sync]);
  const items = d?.items || [];
  return (
    <div className="cs-card">
      <div className="cm-toolbar">
        <select value={view.ns} onChange={(e) => setView({ ns: e.target.value })} aria-label="Namespace"><option value="">All namespaces</option>{(d?.namespaces || []).map((n) => <option key={n} value={n}>{n}</option>)}</select>
        <select value={view.status} onChange={(e) => setView({ status: e.target.value })} aria-label="Status">{STATUSES.map((s) => <option key={s} value={s}>{s === "" ? "Any status" : s === "problem" ? "Problems only" : s}</option>)}</select>
        {d?.api !== false && <select value={view.node} onChange={(e) => setView({ node: e.target.value })} aria-label="Node"><option value="">All nodes</option>{(d?.nodes || []).map((n) => <option key={n} value={n}>{n}</option>)}</select>}
        <input placeholder="search name, image, IP…" value={view.q} onChange={(e) => setView({ q: e.target.value }, { replace: true })} aria-label="Search pods" />
        {view.workload && <span className="cm-pill info">{view.workload} <button type="button" className="cm-link" onClick={() => setView({ workload: "" })} aria-label="Clear workload">×</button></span>}
        <span className="cm-muted">{d ? `${d.total} pods` : "…"}</span>
      </div>
      {err && <div className="cs-msg cs-msg-err">{err}</div>}
      {d?.note && <div className="cm-note">{d.note}</div>}
      {d && !items.length && <Empty>{d.api ? "No pod matches these filters." : "No pod reported by the node agents yet."}</Empty>}
      {items.length > 0 && (
        <div className="cs-table-wrap cm-table-wrap"><table className="cs-table">
          <thead><tr><th>Pod</th><th>Status</th><th>Ready</th><th className="cm-num">Restarts</th><th className="cm-num">CPU</th><th className="cm-num">Memory</th><th className="cm-mobile-hide">Node</th><th className="cm-mobile-hide">IP</th><th className="cm-num">Age</th></tr></thead>
          <tbody>{items.map((p) => (
            <tr key={`${p.namespace}/${p.name}`}>
              <td><button type="button" className="cm-link" onClick={() => openPod(p.namespace, p.name)}>{p.namespace}/{p.name}</button>
                {p.workload && <div className="cm-muted">{p.workload.kind} {p.workload.name}</div>}</td>
              <td><StatusPill status={p.status} />{p.privileged ? <> <Pill tone="danger">privileged</Pill></> : null}</td>
              <td>{p.ready || (p.containers ? `${p.containers.length} containers` : "—")}</td><td className={`cm-num ${p.restarts > 5 ? "cm-tone-danger" : ""}`}>{p.restarts ?? "—"}</td>
              <td className="cm-num">{fmtCores(p.cpu)}</td><td className="cm-num">{p.memory == null ? "—" : fmtBytes(p.memory)}</td>
              <td className="cm-mobile-hide">{p.node || p.node_agent || "—"}{p.node_agent === true ? <span className="cm-muted" title="a node agent runs on this node"> · agent</span> : null}</td>
              <td className="cm-mobile-hide">{p.pod_ip ? <AddrLink ip={p.pod_ip} /> : "—"}</td><td className="cm-num">{age(p.created)}</td>
            </tr>))}</tbody></table></div>)}
    </div>
  );
}

/* ── Services & Ingress ──────────────────────────────────────────────────── */
export function ServicesTab({ cluster, view, setView }) {
  const [d, err] = useLoad(`/k8s/clusters/${cluster.id}/services`, { namespace: view.ns || undefined, q: view.q || undefined }, [cluster.id, view.ns, view.q, cluster.last_sync]);
  if (err) return <div className="cs-msg cs-msg-err">{err}</div>;
  if (!d) return <div className="cs-empty">Loading…</div>;
  return (
    <>
      <div className="cs-card"><div className="cm-toolbar"><h2 style={{ margin: 0 }}>Services</h2>
        <input placeholder="search…" value={view.q} onChange={(e) => setView({ q: e.target.value }, { replace: true })} aria-label="Search services" /></div>
        {!d.services.length ? <Empty>{d.api ? "No service in the inventory." : apiNote(cluster)}</Empty> : (
          <div className="cs-table-wrap cm-table-wrap"><table className="cs-table">
            <thead><tr><th>Service</th><th>Type</th><th>Cluster IP</th><th className="cm-mobile-hide">External</th><th>Ports</th><th>Endpoints</th></tr></thead>
            <tbody>{d.services.map((s) => {
              const r = readyRatio(s.endpoints_ready, s.endpoints_total);
              return (
                <tr key={`${s.namespace}/${s.name}`}><td>{s.namespace}/{s.name}</td><td>{s.type}</td><td className="cm-mono">{s.cluster_ip || "—"}</td>
                  <td className="cm-mobile-hide">{(s.external_ips || []).length ? s.external_ips.map((ip) => <AddrLink key={ip} ip={ip} />) : "—"}</td>
                  <td className="cm-mono">{(s.ports || []).map((p) => `${p.port}${p.node_port ? `:${p.node_port}` : ""}/${p.protocol}`).join(", ")}</td>
                  <td>{s.selector && Object.keys(s.selector).length === 0 && !s.endpoints_total ? <span className="cm-muted">no selector</span> : <Pill tone={r.tone}>{r.text}</Pill>}
                    {s.pods?.length ? <button type="button" className="cm-link k8-ml" onClick={() => setView({ tab: "pods", ns: s.namespace, q: "" })}>pods</button> : null}</td></tr>);
            })}</tbody></table></div>)}
      </div>
      <div className="cm-grid-2 k8-grid-2">
        <div className="cs-card"><h2>Ingresses</h2>{!d.ingresses.length ? <Empty>No ingress.</Empty> : <ul className="k8-list">{d.ingresses.map((i) => (
          <li key={`${i.namespace}/${i.name}`}><b>{i.namespace}/{i.name}</b>{i.class ? <span className="cm-muted"> · {i.class}</span> : null}{(i.addresses || []).length ? <> · {i.addresses.join(", ")}</> : null}
            <div className="cm-mono">{(i.rules || []).flatMap((r) => (r.paths || []).map((p) => `${i.tls_hosts?.includes(r.host) ? "https" : "http"}://${r.host}${p.path} → ${p.service}:${p.port}`)).join("\n")}</div></li>))}</ul>}</div>
        <div className="cs-card"><h2>Network policies</h2>{!d.network_policies.length ? <Empty>No NetworkPolicy — every pod accepts traffic from every other pod (see Security).</Empty> : <ul className="k8-list">{d.network_policies.map((p) => (
          <li key={`${p.namespace}/${p.name}`}><b>{p.namespace}/{p.name}</b> · {(p.policy_types || []).join(" + ") || "Ingress"} · selects {Object.entries(p.pod_selector || {}).map(([k, v]) => `${k}=${v}`).join(",") || "all pods"}</li>))}</ul>}</div>
      </div>
    </>
  );
}

/* ── Events ──────────────────────────────────────────────────────────────── */
export function EventsTab({ cluster, view, setView, openPod }) {
  const [d, err] = useLoad(`/k8s/clusters/${cluster.id}/events`, { hours: view.hours || 24, type: view.etype || undefined, namespace: view.ns || undefined, q: view.q || undefined, at: view.at || undefined },
    [cluster.id, view.hours, view.etype, view.ns, view.q, view.at, cluster.last_sync]);
  const ev = d?.events || [];
  return (
    <div className="cs-card">
      <div className="cm-toolbar">
        <select value={view.etype} onChange={(e) => setView({ etype: e.target.value })} aria-label="Type"><option value="">Normal + Warning</option><option value="Warning">Warning</option><option value="Normal">Normal</option></select>
        <select value={view.hours} onChange={(e) => setView({ hours: Number(e.target.value) })} aria-label="Hours"><option value={1}>last hour</option><option value={6}>6 h</option><option value={24}>24 h</option><option value={168}>7 days</option></select>
        <input placeholder="search reason, object, message…" value={view.q} onChange={(e) => setView({ q: e.target.value }, { replace: true })} aria-label="Search events" />
        {view.ns && <span className="cm-pill info">namespace {view.ns} <button type="button" className="cm-link" onClick={() => setView({ ns: "" })} aria-label="Clear namespace">×</button></span>}
        {view.at && <span className="cm-pill info">until {new Date(view.at).toLocaleString("en-IN")} <button type="button" className="cm-link" onClick={() => setView({ at: "" })} aria-label="Clear clock">×</button></span>}
      </div>
      {err && <div className="cs-msg cs-msg-err">{err}</div>}
      {d?.reasons?.length > 0 && <div className="cm-legend">{d.reasons.map((r) => <span key={r.reason}><b>{r.reason}</b> {r.count}</span>)}</div>}
      {d && !ev.length && <Empty>{d.api ? "No event in this window." : apiNote(cluster)}</Empty>}
      {ev.length > 0 && (
        <div className="cs-table-wrap cm-table-wrap"><table className="cs-table">
          <thead><tr><th>Time</th><th>Type</th><th>Reason</th><th>Object</th><th>Message</th><th className="cm-num">Count</th></tr></thead>
          <tbody>{ev.map((e, i) => (
            <tr key={i}><td className="cm-mono">{new Date(e.at).toLocaleString("en-IN")}</td><td><Pill tone={e.type === "Warning" ? "warning" : "muted"}>{e.type}</Pill></td><td>{e.reason}</td>
              <td>{e.kind === "Pod" ? <button type="button" className="cm-link" onClick={() => openPod(e.namespace, e.name)}>Pod {e.namespace}/{e.name}</button> : `${e.kind || ""} ${e.namespace ? `${e.namespace}/` : ""}${e.name || ""}`}</td>
              <td className="wrap">{e.message}</td><td className="cm-num">{e.count}</td></tr>))}</tbody></table></div>)}
    </div>
  );
}

/* ── Security ────────────────────────────────────────────────────────────── */
export function SecurityTab({ cluster, openPod }) {
  const [d, err] = useLoad(`/k8s/clusters/${cluster.id}/security`, undefined, [cluster.id, cluster.last_sync]);
  if (err) return <div className="cs-msg cs-msg-err">{err}</div>;
  if (!d) return <div className="cs-empty">Loading…</div>;
  return (
    <div className="cs-card">
      <div className="cm-kpis">
        <Kpi title="High" value={d.counts.high} tone={d.counts.high ? "danger" : "success"} />
        <Kpi title="Medium" value={d.counts.medium} tone={d.counts.medium ? "warning" : undefined} />
        <Kpi title="Low" value={d.counts.low} />
      </div>
      {d.denied?.length > 0 && <div className="cm-explain">The service account may not read {d.denied.join(", ")} — findings that need them are missing. Apply the read-only ClusterRole from Help.</div>}
      <div className="cm-note">Namespaces treated as system ({d.ignore_namespaces.join(", ")}) keep their findings at low severity and raise no alert; change the list in Policies → Detection rules (K8S-PRIVILEGED-POD / K8S-HOSTPATH-MOUNT).</div>
      {!d.has_inventory ? <Empty>{d.api ? "Nothing collected yet — press Sync now." : apiNote(cluster)}</Empty> : !d.findings.length ? <Empty>No posture finding.</Empty> : (
        <div className="cs-table-wrap cm-table-wrap"><table className="cs-table">
          <thead><tr><th>Severity</th><th>Finding</th><th>Object</th><th>Detail</th><th className="cm-mobile-hide">Alert rule</th></tr></thead>
          <tbody>{d.findings.map((f) => (
            <tr key={f.id}><td><Pill tone={statusTone(f.severity)}>{f.severity}</Pill></td><td>{f.title}</td>
              <td>{f.kind === "Pod" ? <button type="button" className="cm-link" onClick={() => openPod(f.namespace, f.name)}>{f.namespace}/{f.name}</button> : `${f.kind} ${f.namespace && f.kind !== "Namespace" ? `${f.namespace}/` : ""}${f.name}`}</td>
              <td className="wrap">{f.detail}</td><td className="cm-mobile-hide cm-mono">{f.rule || "—"}</td></tr>))}</tbody></table></div>)}
    </div>
  );
}
