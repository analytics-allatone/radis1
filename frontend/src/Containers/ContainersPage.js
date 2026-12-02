/* Containers (v9.4) — /app/containers, under Monitoring. Docker, Podman, containerd and CRI-O containers the
   agents report (also the agent running as a Kubernetes DaemonSet on every node): Containers list, Hosts with
   runtimes, Flow map (container <-> container <-> outside, clock ?at=), Kubernetes nodes (DaemonSet manifest).
   Every filter, the tab and the open container (?c=agent/id&ctab=) live in the URL. The Kubernetes page links
   here with ?k8s_cluster=&namespace=&pod= (that pod's containers). Nothing here is sample data. */
import React, { useCallback, useEffect, useMemo, useState } from "react";
import { LuBox, LuServer, LuNetwork, LuShip, LuRefreshCw, LuX, LuTriangleAlert } from "react-icons/lu";

import api from "../api/api";
import useUrlFilters from "../hooks/useUrlFilters";
import useMe from "../hooks/useMe";
import ContainerDrawer, { StateChip } from "./ContainerDrawer";
import FlowMap from "./FlowMap";
import K8sNodesTab from "./K8sNodesTab";
import { Q, RUNTIME_LABEL, ago, canAct, errText, fmtBytes, fmtPct, fmtRate, k8sLabel, short, splitRef, when } from "./containers";
import "../Console/Console.css";
import "../Waf/WafPage.css";
import "../Xdr/XdrDrill.css";
import "../Vulnerabilities/Vuln.css";
import "./Containers.css";

const TABS = [
  { id: "list", label: "Containers", icon: LuBox },
  { id: "hosts", label: "Hosts", icon: LuServer },
  { id: "flows", label: "Flow map", icon: LuNetwork },
  { id: "k8s", label: "Kubernetes nodes", icon: LuShip },
];
export const DEFAULTS = { view: "list", agent: "", runtime: "", state: "", image: "", namespace: "", pod: "", k8s_cluster: "", q: "", gone: false,
  c: "", ctab: "", window: 15, group: "container" };

function Kpi({ title, value, sub, tone, onClick }) {
  const Tag = onClick ? "button" : "div";
  return <Tag type={onClick ? "button" : undefined} className={`vu-kpi ${tone || ""}`} onClick={onClick}>
    <span className="vu-kpi-t">{title}</span><span className="vu-kpi-v">{value}</span>{sub && <span className="vu-kpi-d">{sub}</span>}</Tag>;
}

function HostsTab({ setF, onMsg }) {
  const me = useMe();
  const [hosts, setHosts] = useState(null);
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(null);
  const load = useCallback(() => {
    api.get("/containers/hosts", Q).then((r) => { setHosts(r.data?.data?.hosts || []); setErr(null); }).catch((e) => setErr(errText(e)));
  }, []);
  useEffect(() => { load(); }, [load]);
  const refresh = async (agent) => {
    setBusy(agent);
    try { const r = await api.post(`/containers/agent/${encodeURIComponent(agent)}/refresh`, {}, Q); onMsg(r.data?.message, !r.data?.data?.ok); load(); }
    catch (e) { onMsg(errText(e), true); } finally { setBusy(null); }
  };
  if (err) return <div className="cs-msg cs-msg-err">{err}</div>;
  if (!hosts) return <div className="ipd-empty">Loading…</div>;
  if (!hosts.length) {
    return <div className="ipd-empty">No agent has reported a container runtime yet. Upgrade the agents of hosts that run Docker, Podman, containerd or CRI-O to 9.4
      (Administration → Agent updates), or deploy the node agent on a Kubernetes cluster (tab Kubernetes nodes). Hosts without a runtime send nothing.</div>;
  }
  return (
    <div className="cs-table-wrap"><table className="cs-table ct-table">
      <thead><tr><th>Host</th><th>Runtimes</th><th>Kubernetes</th><th>Containers</th><th>Last inventory</th><th aria-label="actions" /></tr></thead>
      <tbody>{hosts.map((h) => (
        <tr key={h.agent_name}>
          <td><strong>{h.host_name || h.agent_name}</strong><div className="cs-sub">{h.agent_name} · {h.os || "?"} {h.release || ""}</div>
            <span className={`ra-live ${h.online ? "ra-live-on" : "ra-live-off"}`}>{h.online ? "online" : "offline"}</span>{h.stale && <span className="ct-flag"> stale</span>}</td>
          <td>{h.runtimes.length === 0 && <span className="cs-sub">none answers any more</span>}
            {h.runtimes.map((r) => <div key={`${r.label}-${r.endpoint}`}><span className={`ct-rt ${r.ok ? "" : "ct-rt-bad"}`}>{r.label}</span> <span className="cs-sub">{r.version || ""} · {r.endpoint}</span>
              {r.error && <div className="ipd-err">{r.error}</div>}</div>)}
            {Object.keys(h.absent || {}).length > 0 && <details className="ct-labels"><summary>not found ({Object.keys(h.absent).length})</summary>
              {Object.entries(h.absent).map(([k, v]) => <div key={k} className="cs-sub"><b>{k}</b>: {v}</div>)}</details>}</td>
          <td>{h.k8s_cluster ? <><b>{h.k8s_cluster}</b><div className="cs-sub">node {h.k8s_node || "?"}{h.k8s?.node_info?.kubelet_version ? ` · ${h.k8s.node_info.kubelet_version}` : ""}</div>
            {h.k8s?.api_error && <div className="ipd-err">{h.k8s.api_error}</div>}</> : <span className="cs-sub">—</span>}</td>
          <td><button type="button" className="ra-entity" onClick={() => setF({ view: "list", agent: h.agent_name })}>{h.containers_running ?? 0} running / {h.containers_total ?? 0}</button></td>
          <td className="cs-sub">{when(h.inventory_at)}<div>{ago(h.inventory_at)}</div></td>
          <td className="xdr-row-actions"><button type="button" className="cs-btn ra-btn-sm" disabled={!canAct(me?.role) || busy === h.agent_name}
            title={canAct(me?.role) ? "Ask the agent for its containers now" : "read-only access"} onClick={() => refresh(h.agent_name)}>
            <LuRefreshCw aria-hidden="true" /> {busy === h.agent_name ? "Asking…" : "Refresh"}</button></td>
        </tr>))}</tbody>
    </table></div>
  );
}

export default function ContainersPage() {
  const [f, setF, resetF] = useUrlFilters(DEFAULTS);
  const tab = TABS.some((t) => t.id === f.view) ? f.view : "list";
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [msg, setMsg] = useState(null);
  const [q, setQ] = useState(f.q);
  const [image, setImage] = useState(f.image);
  const [pod, setPod] = useState(f.pod);
  useEffect(() => { setQ(f.q); setImage(f.image); setPod(f.pod); }, [f.q, f.image, f.pod]);
  const params = useMemo(() => {
    const p = {};
    ["agent", "runtime", "state", "image", "namespace", "pod", "k8s_cluster", "q"].forEach((k) => { if (f[k]) p[k] = f[k]; });
    if (f.gone) p.include_gone = true;
    return p;
  }, [f.agent, f.runtime, f.state, f.image, f.namespace, f.pod, f.k8s_cluster, f.q, f.gone]); // eslint-disable-line react-hooks/exhaustive-deps
  const key = JSON.stringify(params);
  const load = useCallback(async () => {
    try {
      const r = await api.get("/containers", { ...Q, params: JSON.parse(key) });
      setData(r.data?.data); setError("");
    } catch (e) { setError(errText(e)); }
  }, [key]);
  useEffect(() => { if (tab === "list") load(); }, [load, tab]);
  const [openAgent, openCid] = splitRef(f.c);
  const open = (agent, cid) => setF({ c: `${agent}/${cid}`, ctab: "" });
  // the Kubernetes page links here with one pod: open its container right away when there is exactly one
  useEffect(() => {
    if (!f.pod || f.c || !data) return;
    const live = (data.containers || []).filter((x) => !x.gone_at && x.state === "running");
    const pick = live.length === 1 ? live : (data.containers || []).length === 1 ? data.containers : [];
    if (pick.length === 1) setF({ c: `${pick[0].agent_name}/${pick[0].container_id}` }, { replace: true });
  }, [data, f.pod, f.c, setF]);
  const opts = data?.options || {};
  const sum = data?.summary || {};
  const rows = data?.containers || [];
  const chips = [
    f.agent && ["agent", `Host: ${f.agent}`], f.runtime && ["runtime", `Runtime: ${RUNTIME_LABEL[f.runtime] || f.runtime}`], f.state && ["state", `State: ${f.state}`],
    f.k8s_cluster && ["k8s_cluster", `Cluster: ${f.k8s_cluster}`], f.namespace && ["namespace", `Namespace: ${f.namespace}`], f.pod && ["pod", `Pod: ${f.pod}`],
    f.image && ["image", `Image: ${f.image}`], f.q && ["q", `Search: ${f.q}`], f.gone && ["gone", "with removed"],
  ].filter(Boolean);
  const say = (m, bad) => setMsg(m ? { text: m, bad } : null);
  return (
    <div className="cs-page ct-page">
      <header className="cs-head">
        <div>
          <h1><LuBox aria-hidden="true" /> Containers</h1>
          <p className="cs-lede">Docker, Podman, containerd and CRI-O containers on your hosts and Kubernetes nodes, as the RADIS-Agents report them: state,
            restarts, resources, processes, logs and who they talk to.</p>
        </div>
        {tab === "list" && <button type="button" className="cs-btn" onClick={load} aria-label="Refresh"><LuRefreshCw aria-hidden="true" /></button>}
      </header>

      <div className="wf-tabs vu-tabs" role="tablist" aria-label="Container views">
        {TABS.map(({ id, label, icon: Icon }) => (
          <button key={id} type="button" role="tab" aria-selected={tab === id} className={`wf-tab ${tab === id ? "active" : ""}`}
            onClick={() => setF({ view: id })}><Icon aria-hidden="true" /> {label}</button>))}
      </div>
      {msg && <div className={`cs-msg ${msg.bad ? "cs-msg-err" : "cs-msg-ok"}`} role="status">{msg.text}</div>}

      {(tab === "list" || tab === "flows") && (
        <form className="vu-filters" aria-label="Filters" onSubmit={(e) => { e.preventDefault(); setF({ q: q.trim(), image: image.trim(), pod: pod.trim() }); }}>
          <div className="cs-field"><label htmlFor="ct-f-agent">Host</label>
            <select id="ct-f-agent" value={f.agent} onChange={(e) => setF({ agent: e.target.value })}><option value="">All hosts</option>
              {[...new Set([...(opts.agents || []), f.agent].filter(Boolean))].map((a) => <option key={a} value={a}>{a}</option>)}</select></div>
          {tab === "list" && <div className="cs-field"><label htmlFor="ct-f-rt">Runtime</label>
            <select id="ct-f-rt" value={f.runtime} onChange={(e) => setF({ runtime: e.target.value })}><option value="">All</option>
              {["docker", "podman", "containerd", "cri-o"].map((r) => <option key={r} value={r}>{RUNTIME_LABEL[r]}</option>)}</select></div>}
          {tab === "list" && <div className="cs-field"><label htmlFor="ct-f-st">State</label>
            <select id="ct-f-st" value={f.state} onChange={(e) => setF({ state: e.target.value })}><option value="">Any</option>
              {["running", "paused", "restarting", "created", "exited", "dead", "gone"].map((s) => <option key={s} value={s}>{s === "gone" ? "removed" : s}</option>)}</select></div>}
          <div className="cs-field"><label htmlFor="ct-f-cl">Cluster</label>
            <select id="ct-f-cl" value={f.k8s_cluster} onChange={(e) => setF({ k8s_cluster: e.target.value })}><option value="">Any</option>
              {[...new Set([...(opts.clusters || []), f.k8s_cluster].filter(Boolean))].map((c) => <option key={c} value={c}>{c}</option>)}</select></div>
          <div className="cs-field"><label htmlFor="ct-f-ns">Namespace</label>
            <select id="ct-f-ns" value={f.namespace} onChange={(e) => setF({ namespace: e.target.value })}><option value="">Any</option>
              {[...new Set([...(opts.namespaces || []), f.namespace].filter(Boolean))].map((n) => <option key={n} value={n}>{n}</option>)}</select></div>
          {tab === "list" && <div className="cs-field"><label htmlFor="ct-f-pod">Pod</label><input id="ct-f-pod" value={pod} onChange={(e) => setPod(e.target.value)} placeholder="pod name" /></div>}
          {tab === "list" && <div className="cs-field"><label htmlFor="ct-f-img">Image</label><input id="ct-f-img" value={image} onChange={(e) => setImage(e.target.value)} placeholder="nginx" /></div>}
          {tab === "list" && <div className="cs-field vu-grow"><label htmlFor="ct-f-q">Search</label><input id="ct-f-q" type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="name, id, pod…" /></div>}
          {tab === "list" && <label className="vu-check"><input type="checkbox" checked={f.gone} onChange={(e) => setF({ gone: e.target.checked })} /> show removed</label>}
          {tab === "list" && <button type="submit" className="cs-btn cs-btn-primary">Apply</button>}
        </form>
      )}
      {chips.length > 0 && (tab === "list" || tab === "flows") && (
        <div className="vu-chips" aria-label="Active filters">{chips.map(([k, l]) => (
          <span key={k} className="vu-chip">{l}<button type="button" aria-label={`Remove ${l}`} onClick={() => setF({ [k]: k === "gone" ? false : "" })}><LuX aria-hidden="true" /></button></span>))}
          <button type="button" className="ct-link" onClick={() => resetF()}>Clear all</button></div>
      )}

      {tab === "list" && (
        <div className="ct-panel">
          {error && <div className="cs-msg cs-msg-err">{error}</div>}
          {sum.stale_hosts?.length > 0 && (
            <div className="vu-banner" role="status"><LuTriangleAlert aria-hidden="true" />
              <p>No inventory for 20 minutes from {sum.stale_hosts.join(", ")}: their containers are shown as last reported (agent offline or stopped?).</p></div>)}
          <div className="vu-kpis">
            <Kpi title="Running" value={sum.by_state?.running ?? 0} sub={`${data?.total ?? 0} shown`} onClick={() => setF({ state: "running" })} />
            <Kpi title="Stopped" value={(sum.by_state?.exited ?? 0) + (sum.by_state?.dead ?? 0)} onClick={() => setF({ state: "exited" })} />
            <Kpi title="Restarted" value={sum.restarting ?? 0} sub="restart count above 0" tone={sum.restarting ? "medium" : ""} />
            <Kpi title="Privileged" value={sum.privileged ?? 0} sub="root on the host" tone={sum.privileged ? "critical" : ""} />
            <Kpi title="Runtimes" value={Object.keys(sum.by_runtime || {}).length} sub={Object.entries(sum.by_runtime || {}).map(([k, v]) => `${RUNTIME_LABEL[k] || k} ${v}`).join(" · ") || "none"} />
          </div>
          {f.pod && <div className="cs-sub">Pod <b>{f.namespace ? `${f.namespace}/` : ""}{f.pod}</b>{f.k8s_cluster ? ` in cluster ${f.k8s_cluster}` : ""}: its containers as the node agent reports them
            (processes, logs and network in each container's drill-down).</div>}
          {data && rows.length === 0 && (
            <div className="ipd-empty">{chips.length ? "No container matches these filters." : "No container reported yet. Agents 9.4+ report the containers of Docker, Podman, containerd and CRI-O "
              + "on their host (Hosts tab); on Kubernetes deploy the node agent (Kubernetes nodes tab)."}</div>)}
          {rows.length > 0 && (
            <div className="cs-table-wrap"><table className="cs-table ct-table">
              <thead><tr><th>Container</th><th>Host</th><th>Image</th><th>State</th><th className="vu-num">Restarts</th><th className="vu-num">CPU</th>
                <th className="vu-num">Memory</th><th className="vu-num">Net in / out</th><th>Kubernetes</th></tr></thead>
              <tbody>{rows.map((c) => (
                <tr key={`${c.agent_name}/${c.container_id}`} className={`ct-click ${f.c === `${c.agent_name}/${c.container_id}` ? "ct-sel" : ""}`}
                  onClick={() => open(c.agent_name, c.container_id)}>
                  <td><button type="button" className="ra-entity" onClick={(e) => { e.stopPropagation(); open(c.agent_name, c.container_id); }}>{c.name || short(c.container_id)}</button>
                    {c.privileged && <span className="ct-flag ct-flag-bad"> privileged</span>}<div className="cs-sub">{RUNTIME_LABEL[c.runtime] || c.runtime} · {short(c.container_id)}</div></td>
                  <td>{c.host_name || c.agent_name}{c.stale && <span className="ct-flag"> stale</span>}<div className="cs-sub">{c.agent_name}</div></td>
                  <td className="ct-wrap ct-img">{c.image || "—"}</td>
                  <td><StateChip state={c.gone_at ? "gone" : c.state} /><div className="cs-sub">{c.gone_at ? `removed ${ago(c.gone_at)}` : c.state === "running" ? `since ${ago(c.started_at)}` : (c.exit_code != null ? `exit ${c.exit_code}${c.reason ? ` · ${c.reason}` : ""}` : "")}</div></td>
                  <td className="vu-num">{c.restart_count ?? "—"}</td>
                  <td className="vu-num">{c.state === "running" ? fmtPct(c.cpu_percent) : "—"}</td>
                  <td className="vu-num">{c.state === "running" ? fmtBytes(c.mem_bytes) : "—"}{c.state === "running" && c.mem_limit ? <div className="cs-sub">of {fmtBytes(c.mem_limit)}</div> : null}</td>
                  <td className="vu-num cs-sub">{c.state === "running" ? `${fmtRate(c.rx_rate)} / ${fmtRate(c.tx_rate)}` : "—"}</td>
                  <td>{c.k8s ? <><span className="ct-wrap">{k8sLabel(c.k8s)}</span>{c.k8s.owner_name && <div className="cs-sub">{c.k8s.owner_kind} {c.k8s.owner_name}</div>}</> : <span className="cs-sub">—</span>}</td>
                </tr>))}</tbody>
            </table></div>
          )}
          {data?.truncated && <div className="cs-sub">Only the first {rows.length} containers are shown - narrow the filters.</div>}
        </div>
      )}
      {tab === "hosts" && <HostsTab setF={setF} onMsg={say} />}
      {tab === "flows" && <FlowMap filters={f} setFilters={setF} onOpen={open} />}
      {tab === "k8s" && <K8sNodesTab />}

      {openAgent && openCid && (
        <ContainerDrawer key={f.c} agentName={openAgent} containerId={openCid} tab={f.ctab || undefined}
          onTab={(t) => setF({ ctab: t }, { replace: true })} onOpen={open} onClose={() => { setF({ c: "", ctab: "" }); if (tab === "list") load(); }} />
      )}
    </div>
  );
}
