/** Pod drill-down (shared Drawer): Containers (image, state, restarts, last termination, requests / limits vs usage),
    Logs (live from the API: container, tail, since, previous container, search, follow, download), Events, YAML
    (read-only, secrets redacted), Metrics, and the link to the Containers page for what the node agent sees inside
    the pod (processes, network, container logs). Delete pod (= restart through its controller) with an in-page
    confirmation for admins / analysts with write access. */
import React, { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { LuDownload, LuCopy, LuPlay, LuPause, LuTrash2, LuBoxes } from "react-icons/lu";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import { Q, errText, Pill, Empty, SeriesChart, Timeline } from "../CloudMon/CloudMonParts";
import { chartRows } from "../CloudMon/cloudmonFormat";
import useCopyFlash from "../hooks/useCopyFlash";
import { AddrLink } from "../Response/EntityLink";
import { ActionConfirm, StatusPill, UsageCell } from "./K8sParts";
import { age, containersLink, downloadText, hhmm, logLevel, mergeLines } from "./k8sFormat";

const PTABS = [["containers", "Containers"], ["logs", "Logs"], ["events", "Events"], ["yaml", "YAML"], ["metrics", "Metrics"]];

function Containers({ d }) {
  return (
    <div className="k8-stack">
      {d.containers.map((c) => (
        <div key={c.name} className="cs-card k8-container">
          <div className="cm-card-title"><b>{c.name}</b><StatusPill status={c.reason || c.state} /></div>
          <div className="cm-mono k8-break">{c.image}</div>
          <div className="k8-kv">
            <span>Ready</span><span>{c.ready ? "yes" : "no"}</span>
            <span>Restarts</span><span className={c.restarts > 5 ? "cm-tone-danger" : ""}>{c.restarts}</span>
            {c.last_reason && <><span>Last termination</span><span>{c.last_reason}{c.last_exit_code != null ? ` (exit ${c.last_exit_code})` : ""}{c.last_finished ? ` · ${new Date(c.last_finished).toLocaleString("en-IN")}` : ""}</span></>}
            {c.detail?.message && <><span>Message</span><span className="k8-break">{c.detail.message}</span></>}
            <span>CPU (used / limit)</span><span><UsageCell used={c.usage?.cpu} limit={c.resources?.limits?.cpu} kind="cpu" />{c.resources?.requests?.cpu != null && <span className="cm-muted"> · request {Math.round(c.resources.requests.cpu * 1000)}m</span>}</span>
            <span>Memory (used / limit)</span><span><UsageCell used={c.usage?.memory} limit={c.resources?.limits?.memory} kind="mem" /></span>
            {c.privileged && <><span>Security</span><span><Pill tone="danger">privileged</Pill></span></>}
            {c.ports?.length > 0 && <><span>Ports</span><span className="cm-mono">{c.ports.map((p) => `${p.port}/${p.protocol}`).join(", ")}</span></>}
          </div>
        </div>))}
      {d.metrics_absent && <div className="cm-note">Usage needs metrics-server (metrics.k8s.io) in the cluster.</div>}
    </div>
  );
}

function Logs({ clusterId, d }) {
  const names = d.containers.map((c) => c.name);
  const restarted = d.containers.some((c) => c.restarts > 0);
  const [o, setO] = useState({ container: names[0] || "", tail: 500, since: "", previous: false, q: "" });
  const [lines, setLines] = useState([]);
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(false);
  const [follow, setFollow] = useState(false);
  const box = useRef(null);
  const url = `/k8s/clusters/${clusterId}/pods/${d.namespace}/${d.name}/logs`;
  const params = useCallback((extra = {}) => ({ container: o.container || undefined, tail: o.tail, since: o.since || undefined, previous: o.previous ? 1 : undefined, q: o.q || undefined, ...extra }), [o]);
  const load = useCallback(async () => {
    setBusy(true);
    try { const r = await api.get(url, { ...Q, params: params() }); setLines(r.data?.data?.lines || []); setErr(null); } catch (e) { setErr(errText(e)); setLines([]); }
    finally { setBusy(false); }
  }, [url, params]);
  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    if (!follow) return undefined;
    const t = setInterval(async () => {
      try { const r = await api.get(url, { ...Q, params: params({ tail: 200, follow: 1 }) }); setLines((prev) => mergeLines(prev, r.data?.data?.lines || [])); } catch (e) { setErr(errText(e)); setFollow(false); }
    }, 3000);
    return () => clearInterval(t);
  }, [follow, url, params]);
  useEffect(() => { if (follow && box.current) box.current.scrollTop = box.current.scrollHeight; }, [lines, follow]);
  const download = async () => {
    try {
      const r = await api.get(url, { ...Q, params: params({ download: 1, tail: 5000 }), responseType: "text" });
      downloadText(`${d.namespace}_${d.name}_${o.container}${o.previous ? "_previous" : ""}.log`, typeof r.data === "string" ? r.data : JSON.stringify(r.data));
    } catch (e) { setErr(errText(e)); }
  };
  if (!d.api) return <Empty>Logs through the Kubernetes API need API mode. The node agent's container logs are on the <Link to={containersLink(d.containers_link)}>Containers page</Link>.</Empty>;
  return (
    <div className="k8-stack">
      <div className="cm-toolbar">
        <select value={o.container} onChange={(e) => setO({ ...o, container: e.target.value })} aria-label="Container">{names.map((n) => <option key={n} value={n}>{n}</option>)}</select>
        <select value={o.tail} onChange={(e) => setO({ ...o, tail: Number(e.target.value) })} aria-label="Lines"><option value={100}>last 100 lines</option><option value={500}>last 500</option><option value={1000}>last 1000</option><option value={5000}>last 5000</option></select>
        <select value={o.since} onChange={(e) => setO({ ...o, since: e.target.value })} aria-label="Since"><option value="">any time</option><option value={300}>last 5 min</option><option value={3600}>last hour</option><option value={21600}>last 6 h</option><option value={86400}>last 24 h</option></select>
        <label className="k8-inline"><input type="checkbox" checked={o.previous} onChange={(e) => setO({ ...o, previous: e.target.checked })} disabled={!restarted && !o.previous} /> previous container{!restarted ? " (no restart)" : ""}</label>
        <input placeholder="search (regex)…" value={o.q} onChange={(e) => setO({ ...o, q: e.target.value })} aria-label="Search logs" />
        <span className="cm-right">
          <button type="button" className="cs-btn" onClick={() => setFollow(!follow)} aria-pressed={follow} disabled={o.previous}>{follow ? <><LuPause aria-hidden="true" /> Stop</> : <><LuPlay aria-hidden="true" /> Follow</>}</button>
          <button type="button" className="cs-btn" onClick={download}><LuDownload aria-hidden="true" /> Download</button>
        </span>
      </div>
      {err && <div className="cs-msg cs-msg-err">{err}</div>}
      <pre className="cm-pre k8-log" ref={box} aria-label="Log lines" aria-busy={busy}>
        {!lines.length ? (busy ? "Loading…" : "No log lines.") : lines.map((l, i) => (
          <div key={i} className={`lvl-${logLevel(l.message)}`}><span className="cm-muted">{l.at ? `${l.at.slice(11, 23)} ` : ""}</span>{l.message}</div>))}
      </pre>
      <div className="cm-note">{lines.length} lines{follow ? " · following (every 3 s)" : ""} · read live from the API server, at most 2 MB per read.</div>
    </div>
  );
}

function Yaml({ clusterId, d }) {
  const [y, setY] = useState(null);
  const [err, setErr] = useState(null);
  const [flash, copy] = useCopyFlash();
  useEffect(() => {
    api.get(`/k8s/clusters/${clusterId}/pods/${d.namespace}/${d.name}/yaml`, Q).then((r) => setY(r.data?.data)).catch((e) => setErr(errText(e)));
  }, [clusterId, d.namespace, d.name]);
  if (err) return <div className="cs-msg cs-msg-err">{err}</div>;
  if (!y) return <div className="cs-empty">Loading…</div>;
  return (
    <div className="k8-stack">
      <div className="cm-toolbar"><span className="cm-note">Read-only. {y.source === "api" ? "Live from the API server" : y.note}; managedFields removed, secret-looking values replaced by (redacted).</span>
        <span className="cm-right"><button type="button" className="cs-btn" onClick={() => copy("yaml", y.yaml)}><LuCopy aria-hidden="true" /> {flash.id === "yaml" ? "Copied" : "Copy"}</button></span></div>
      <pre className="cm-pre k8-yaml">{y.yaml}</pre>
    </div>
  );
}

function Metrics({ clusterId, d }) {
  const [s, setS] = useState(null);
  const [hours, setHours] = useState(6);
  useEffect(() => {
    api.get(`/k8s/clusters/${clusterId}/series`, { ...Q, params: { scope: "pod", namespace: d.namespace, name: d.name, metrics: "cpu_cores,memory_bytes", hours } }).then((r) => setS(r.data?.data)).catch(() => setS({ has_data: false }));
  }, [clusterId, d.namespace, d.name, hours]);
  const lim = (k) => d.containers.reduce((a, c) => (c.resources?.limits?.[k] != null && a != null ? a + c.resources.limits[k] : null), 0);
  if (!s) return <div className="cs-empty">Loading…</div>;
  if (!s.has_data) return <Empty>{d.metrics_absent ? "metrics.k8s.io is not served — install metrics-server." : "No metric point for this pod in this window yet."}</Empty>;
  return (
    <div className="k8-stack">
      <div className="cm-toolbar"><select value={hours} onChange={(e) => setHours(Number(e.target.value))} aria-label="Window"><option value={1}>1 h</option><option value={6}>6 h</option><option value={24}>24 h</option><option value={168}>7 days</option></select>
        <span className="cm-note">dashed line = sum of the containers' limits</span></div>
      <h3 className="k8-h3">CPU (cores)</h3>
      <SeriesChart rows={chartRows(s.buckets, { cpu_cores: s.series.cpu_cores })} series={[{ key: "cpu_cores", label: "CPU" }]} threshold={lim("cpu")} />
      <h3 className="k8-h3">Memory</h3>
      <SeriesChart rows={chartRows(s.buckets, { memory_bytes: s.series.memory_bytes })} series={[{ key: "memory_bytes", label: "Memory" }]} unit="bytes" threshold={lim("memory")} />
    </div>
  );
}

export default function PodDrawer({ cluster, namespace, name, canAct, onClose, flash }) {
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const [tab, setTab] = useState("containers");
  const [act, setAct] = useState(null);
  useEffect(() => {
    setD(null); setErr(null);
    api.get(`/k8s/clusters/${cluster.id}/pods/${namespace}/${name}`, Q).then((r) => setD(r.data?.data)).catch((e) => setErr(errText(e)));
  }, [cluster.id, namespace, name]);
  const sub = d ? [namespace, d.node && `node ${d.node}`, d.workload?.kind && `${d.workload.kind} ${d.workload.name}`, d.created && `age ${age(d.created)}`].filter(Boolean).join(" · ") : namespace;
  return (
    <Drawer title={`Pod ${name}`} subtitle={sub} onClose={onClose} width="xl" className="k8-drawer">
      {err && <div className="cs-msg cs-msg-err">{err}</div>}
      {!d && !err && <div className="cs-empty">Loading…</div>}
      {d && (
        <div className="k8-stack">
          <div className="cm-toolbar">
            <StatusPill status={d.status || (d.agent_containers?.length ? "node agent" : "—")} />
            {d.ready && <span className="cm-muted">ready {d.ready}</span>}
            {d.pod_ip && <span className="cm-muted">IP <AddrLink ip={d.pod_ip} /></span>}
            {d.qos && <span className="cm-muted">QoS {d.qos}</span>}
            {d.deleted_at && <Pill tone="warning">deleted {new Date(d.deleted_at).toLocaleString("en-IN")}</Pill>}
            <span className="cm-right">
              <Link className="cs-btn" to={containersLink(d.containers_link)}><LuBoxes aria-hidden="true" /> Processes, network &amp; container logs (node agent)</Link>
              {canAct && d.api && !d.deleted_at && <button type="button" className="cs-btn cs-btn-danger" onClick={() => setAct({ action: "delete_pod", kind: "Pod", namespace, name })}><LuTrash2 aria-hidden="true" /> Delete pod</button>}
            </span>
          </div>
          {!d.node_agent && d.api && <div className="cm-note">No node agent on {d.node || "this node"}: processes, flows and container logs inside the pod need the DaemonSet (cluster mode Agent on each node / Both).</div>}
          {act && <ActionConfirm clusterId={cluster.id} act={act} onCancel={() => setAct(null)} onDone={(m) => { setAct(null); flash(m); onClose(); }} />}
          {d.alerts?.length > 0 && <div className="cm-explain">{d.alerts.map((a) => `${a.rule_id}: ${a.detail}`).join(" · ")} <Link to="/app/events">Events</Link></div>}
          {d.api === false ? (
            <div className="cs-card"><h2>Containers reported by the node agent</h2>
              <ul className="k8-list">{(d.agent_containers || []).map((c) => <li key={c.container_id}>{c.k8s_container || c.name} · {c.image} · <StatusPill status={c.state} /></li>)}</ul></div>
          ) : (
            <>
              <div className="wf-tabs" role="tablist" aria-label="Pod views">
                {PTABS.map(([k, l]) => <button type="button" key={k} role="tab" aria-selected={tab === k} className={`wf-tab ${tab === k ? "active" : ""}`} onClick={() => setTab(k)}>{l}</button>)}
              </div>
              {tab === "containers" && <Containers d={d} />}
              {tab === "logs" && <Logs clusterId={cluster.id} d={d} />}
              {tab === "events" && <Timeline items={(d.events || []).map((e, i) => ({ id: i, when: hhmm(e.at), tone: e.type === "Warning" ? "warning" : "", text: `${e.reason}${e.count > 1 ? ` ×${e.count}` : ""} — ${e.message || ""}`, action: e.source }))} empty="No event stored for this pod." />}
              {tab === "yaml" && <Yaml clusterId={cluster.id} d={d} />}
              {tab === "metrics" && <Metrics clusterId={cluster.id} d={d} />}
            </>
          )}
        </div>
      )}
    </Drawer>
  );
}
