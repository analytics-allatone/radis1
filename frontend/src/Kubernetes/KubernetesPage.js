/* Kubernetes (v9.4) — /app/kubernetes, sidebar → Monitoring.
     Clusters monitored through the Kubernetes API (service-account token or kubeconfig) and / or the RADIS-Agent
     on every node (DaemonSet). Clusters list (cards) → one cluster: Overview / Nodes / Workloads / Pods / Services &
     Ingress / Events / Security / Service map, pod drill-down in a drawer (containers, logs, events, YAML, metrics,
     link to the Containers page for processes / network / container logs). Real data only; the cluster, tab,
     filters, open pod and clock value live in the URL (?cluster=&tab=&ns=&status=&node=&workload=&q=&pod=&at=). */
import React, { useCallback, useEffect, useState } from "react";
import { LuArrowLeft, LuPencil, LuPlugZap, LuPlus, LuRefreshCw, LuTrash2 } from "react-icons/lu";

import api from "../api/api";
import useUrlFilters from "../hooks/useUrlFilters";
import useMe from "../hooks/useMe";
import useCan from "../hooks/useCan";
import "../Console/Console.css";
import "../Waf/WafPage.css";
import "../Waf/WafOps.css";
import "../CloudMon/CloudMon.css";
import "./Kubernetes.css";
import { Q, errText, Pill, Confirm, Empty } from "../CloudMon/CloudMonParts";
import ClusterWizard, { ApiHelp } from "./ClusterWizard";
import { OverviewTab, NodesTab, WorkloadsTab, PodsTab, ServicesTab, EventsTab, SecurityTab } from "./K8sViews";
import ServiceMap from "./ServiceMap";
import PodDrawer from "./PodDrawer";
import { MODES, TABS, phaseList, readyRatio, rel, statusTone } from "./k8sFormat";

function TestResult({ d }) {
  if (!d) return null;
  const denied = d.checks.filter((c) => c.for === "read" && !c.allowed);
  return (
    <details className="k8-test">
      <summary className="cm-muted">{d.version} · read permissions {d.read_allowed}/{d.read_total}{d.operator_allowed.length ? ` · actions: ${d.operator_allowed.length}` : " · no action permissions"}{d.metrics_api ? ` · ${d.metrics_api}` : " · no metrics API"}</summary>
      {d.secrets_readable && <div className="cm-explain">This account can list Secrets — use the read-only role from Help instead.</div>}
      {denied.length > 0 && <div className="cm-note">Missing: {denied.map((c) => c.label).join(", ")}</div>}
      <ul className="k8-checks">{d.checks.map((c) => (
        <li key={`${c.verb}-${c.resource}-${c.group}`}><Pill tone={c.allowed ? (c.for === "never" ? "danger" : "success") : c.for === "read" ? "warning" : "muted"}>{c.allowed ? "allowed" : c.allowed === false ? "denied" : "?"}</Pill> {c.label} <span className="cm-muted">({c.verb} {c.group}/{c.resource})</span></li>))}</ul>
      {d.rules?.incomplete && <div className="cm-note">The API server says the rules list for {d.rules.namespace} is incomplete (another authorizer is in use).</div>}
    </details>
  );
}

function ClusterCard({ c, open, onTest, onSync, onEdit, onDelete, busy, canManage, canAct }) {
  const s = c.stats || {};
  const n = readyRatio(s.nodes_ready || 0, s.nodes || 0);
  const pods = phaseList(s.pods || {});
  const api = c.mode !== "agent";
  return (
    <div className="cs-card k8-card">
      <div className="cm-card-title"><button type="button" className="cm-link k8-card-name" onClick={open}><b>{c.name}</b></button><Pill tone={statusTone(c.status)}>{c.status}</Pill></div>
      <div className="cm-muted">{MODES[c.mode]?.label || c.mode}{c.version ? ` · ${c.version}` : ""}{api && c.api_server ? ` · ${c.api_server}` : ""}</div>
      <div className="k8-card-stats">
        <span><b className={`cm-tone-${n.tone}`}>{n.text}</b> nodes ready</span>
        <span>{pods.length ? pods.map(([k, v]) => `${v} ${k.toLowerCase()}`).join(" · ") : "no pods yet"}</span>
        {s.crashloop > 0 && <span className="cm-tone-danger">{s.crashloop} crash-looping</span>}
        <span className={s.warnings_1h ? "cm-tone-warning" : ""}>{s.warnings_1h || 0} warnings (1 h)</span>
        <span>{s.agents ? `${s.agents_online}/${s.agents} node agents online` : "no node agent"}</span>
      </div>
      {api && <div className="cm-muted">{c.last_sync ? `last sync ${rel(c.last_sync)}` : "never synced"}{c.metrics_absent ? " · metrics-server not found" : ""}{c.denied?.length ? ` · cannot read ${c.denied.join(", ")}` : ""}</div>}
      {c.last_error && <div className="cs-msg cs-msg-err">{c.last_error}</div>}
      {c.last_test_at && <div className="cm-muted">test {c.last_test_ok ? "ok" : "failed"} {rel(c.last_test_at)}{c.last_test_error ? ` · ${c.last_test_error}` : ""}</div>}
      {c.last_test_ok && <TestResult d={c.last_test_detail} />}
      <div className="cm-actions">
        <button type="button" className="cs-btn cs-btn-primary" onClick={open}>Open</button>
        {canManage && api && <button type="button" className="cs-btn" onClick={onTest} disabled={busy}><LuPlugZap aria-hidden="true" /> Test</button>}
        {canAct && api && <button type="button" className="cs-btn" onClick={onSync} disabled={busy}><LuRefreshCw aria-hidden="true" /> Sync</button>}
        {canManage && <button type="button" className="cs-btn" onClick={onEdit}><LuPencil aria-hidden="true" /> Edit</button>}
        {canManage && <button type="button" className="cs-btn cs-btn-danger" onClick={onDelete}><LuTrash2 aria-hidden="true" /> Delete</button>}
      </div>
    </div>
  );
}

export default function KubernetesPage() {
  const [view, setView] = useUrlFilters({ cluster: 0, tab: "overview", ns: "", status: "", node: "", workload: "", kind: "", q: "", pod: "", at: "", window: 5, etype: "", hours: 24 });
  const [clusters, setClusters] = useState(null);
  const [err, setErr] = useState(null);
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState(null);
  const [editing, setEditing] = useState(null);       // null | "new" | cluster
  const [confirm, setConfirm] = useState(null);
  const [help, setHelp] = useState(null);
  const me = useMe();
  const can = useCan("kubernetes");
  const role = me?.role || me?.data?.role;
  const canManage = ["super_admin", "admin"].includes(role) && can.write;
  const canAct = ["super_admin", "admin", "analyst"].includes(role) && can.write;
  const reload = useCallback(() => {
    api.get("/k8s/clusters", Q).then((r) => { setClusters(r.data?.data || []); setErr(null); }).catch((e) => setErr(errText(e)));
  }, []);
  useEffect(() => { reload(); const t = setInterval(reload, 30000); return () => clearInterval(t); }, [reload]);
  useEffect(() => { if (clusters && !clusters.length) api.get("/k8s/help", Q).then((r) => setHelp(r.data?.data)).catch(() => {}); }, [clusters]);
  const flash = (text, ok = true) => setMsg({ ok, text });
  const cluster = (clusters || []).find((c) => c.id === view.cluster);
  const act = async (c, what) => {
    setBusy(c.id); setMsg(null);
    try {
      const r = await api.post(`/k8s/clusters/${c.id}/${what}`, what === "sync" ? {} : undefined, Q);
      const d = r.data?.data;
      const ok = what === "test" ? d.ok : d.result?.ok;
      flash(`${c.name}: ${r.data?.message}${!ok ? ` — ${what === "test" ? d.last_test_error : d.result?.error}` : ""}`, ok);
      reload();
    } catch (e) { flash(errText(e), false); }
    finally { setBusy(null); }
  };
  const del = async (c) => {
    try { await api.delete(`/k8s/clusters/${c.id}`, Q); setConfirm(null); flash(`${c.name} deleted`); if (view.cluster === c.id) setView({ cluster: 0 }); reload(); } catch (e) { flash(errText(e), false); }
  };
  const openPod = (ns, name) => setView({ pod: `${ns}/${name}` });
  const [podNs, podName] = view.pod ? [view.pod.split("/")[0], view.pod.split("/").slice(1).join("/")] : [null, null];
  const tab = TABS.some(([k]) => k === view.tab) ? view.tab : "overview";
  const common = { cluster, view, setView, openPod, canAct, flash: (m) => { flash(m); reload(); } };

  return (
    <div className="cs-page cm-page k8-page">
      <div className="cs-head">
        <div><h1>Kubernetes</h1><p className="cs-lede">Clusters through the Kubernetes API and the RADIS-Agent on every node — workloads, pods, logs, events, metrics, posture and the service map.</p></div>
        <div className="cm-head-actions">
          {cluster && <button type="button" className="cs-btn" onClick={() => setView({ cluster: 0, tab: "overview", pod: "", ns: "", status: "", node: "", workload: "", q: "", at: "" })}><LuArrowLeft aria-hidden="true" /> All clusters</button>}
          {cluster && canAct && cluster.mode !== "agent" && <button type="button" className="cs-btn" onClick={() => act(cluster, "sync")} disabled={busy === cluster.id}><LuRefreshCw aria-hidden="true" /> {busy === cluster.id ? "Syncing…" : "Sync now"}</button>}
          {cluster && canManage && <button type="button" className="cs-btn" onClick={() => setEditing(cluster)}><LuPencil aria-hidden="true" /> Edit</button>}
          {!cluster && canManage && <button type="button" className="cs-btn cs-btn-primary" onClick={() => setEditing("new")}><LuPlus aria-hidden="true" /> Add cluster</button>}
        </div>
      </div>
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      {msg && <div className={`cs-msg ${msg.ok ? "cs-msg-ok" : "cs-msg-err"}`} role="status">{msg.text}</div>}
      {confirm && <Confirm text={`Delete ${confirm.name} and everything collected for it (inventory, events, metrics)? The node agents and the DaemonSet stay in the cluster.`} action="Delete cluster" onYes={() => del(confirm)} onNo={() => setConfirm(null)} />}

      {!cluster && clusters && (
        !clusters.length ? (
          <>
            <Empty>No Kubernetes cluster is monitored yet. {canManage
              ? <>Press <b>+ Add cluster</b>: <b>API</b> needs a read-only service-account token or a kubeconfig; <b>Agent on each node</b> deploys the RADIS-Agent as a DaemonSet (processes, flows and container logs inside the pods); <b>Both</b> combines them.</>
              : "Ask an admin to add one."}</Empty>
            {canManage && help && <div className="cs-card"><h2>Before you add a cluster</h2><ApiHelp help={help} /></div>}
          </>
        ) : (
          <div className="cm-cards">
            {clusters.map((c) => <ClusterCard key={c.id} c={c} busy={busy === c.id} canManage={canManage} canAct={canAct} open={() => setView({ cluster: c.id, tab: "overview" })}
              onTest={() => act(c, "test")} onSync={() => act(c, "sync")} onEdit={() => setEditing(c)} onDelete={() => setConfirm(c)} />)}
          </div>
        )
      )}
      {view.cluster > 0 && clusters && !cluster && <Empty>This cluster no longer exists.</Empty>}

      {cluster && (
        <>
          <div className="cm-toolbar k8-cluster-bar">
            <select value={cluster.id} onChange={(e) => setView({ cluster: Number(e.target.value), pod: "", ns: "", node: "", workload: "" })} aria-label="Cluster">
              {clusters.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}</select>
            <Pill tone={statusTone(cluster.status)}>{cluster.status}</Pill>
            <span className="cm-muted">{MODES[cluster.mode]?.label}{cluster.version ? ` · ${cluster.version}` : ""}{cluster.last_sync ? ` · synced ${rel(cluster.last_sync)}` : ""}</span>
            {cluster.last_error && <span className="cm-tone-danger k8-err">{cluster.last_error}</span>}
          </div>
          <div className="wf-tabs" role="tablist" aria-label="Kubernetes views">
            {TABS.map(([k, l]) => <button type="button" key={k} role="tab" aria-selected={tab === k} className={`wf-tab ${tab === k ? "active" : ""}`} onClick={() => setView({ tab: k })}>{l}</button>)}
          </div>
          {tab === "overview" && <OverviewTab {...common} />}
          {tab === "nodes" && <NodesTab {...common} />}
          {tab === "workloads" && <WorkloadsTab {...common} />}
          {tab === "pods" && <PodsTab {...common} />}
          {tab === "services" && <ServicesTab {...common} />}
          {tab === "events" && <EventsTab {...common} />}
          {tab === "security" && <SecurityTab {...common} />}
          {tab === "map" && <ServiceMap {...common} />}
          {podName && <PodDrawer cluster={cluster} namespace={podNs} name={podName} canAct={canAct} onClose={() => setView({ pod: "" })} flash={common.flash} />}
        </>
      )}
      {editing && <ClusterWizard cluster={editing === "new" ? null : editing} onClose={() => setEditing(null)}
        onSaved={(d, m) => { setEditing(null); flash(`${d?.name}: ${m}`); reload(); }} />}
    </div>
  );
}
