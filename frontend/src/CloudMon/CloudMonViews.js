/** Inventory, Resource / Service drill-down, Managed services, Security findings and Events tabs. */
import React, { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { LuLayoutDashboard, LuDatabase, LuActivity } from "react-icons/lu";

import api from "../api/api";
import { Q, errText, Kpi, Pill, Timeline, Empty, SeriesChart } from "./CloudMonParts";
import { PROVIDERS, fmtMetric, fmtMoney, fmtBytes, hhmm, rel, chartRows, severityTone } from "./cloudmonFormat";
import AddToDashboard from "./AddToDashboard";

const SERVICE_TYPES = ["db", "cache", "queue", "lb", "k8s", "function"];

/* ── Inventory ───────────────────────────────────────────────────────────── */
export function InventoryTab({ view, setView, accounts, openResource }) {
  const [data, setData] = useState(null);
  const [err, setErr] = useState(null);
  const load = useCallback(async () => {
    try {
      const r = await api.get("/cloudmon/inventory", { ...Q, params: { q: view.q || undefined, provider: view.provider || undefined, type: view.type || undefined, region: view.region || undefined, account: view.account || undefined } });
      setData(r.data?.data); setErr(null);
    } catch (e) { setErr(errText(e)); }
  }, [view.q, view.provider, view.type, view.region, view.account]);
  useEffect(() => { load(); }, [load]);
  const rows = data?.resources || [];
  return (
    <div className="cs-card">
      <div className="cm-toolbar">
        <input placeholder="search name, id, tag (key=value)…" value={view.q} onChange={(e) => setView({ q: e.target.value }, { replace: true })} aria-label="Search resources" />
        <select value={view.provider} onChange={(e) => setView({ provider: e.target.value })} aria-label="Provider"><option value="">All providers</option>{Object.entries(PROVIDERS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select>
        <select value={view.account} onChange={(e) => setView({ account: e.target.value })} aria-label="Account"><option value="">All accounts</option>{accounts.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select>
        <select value={view.type} onChange={(e) => setView({ type: e.target.value })} aria-label="Type"><option value="">All types</option>
          {["instance", "db", "volume", "bucket", "lb", "sg", "cache", "queue", "k8s", "function", "vcn", "subnet", "key"].map((t) => <option key={t} value={t}>{t}</option>)}</select>
        <select value={view.region} onChange={(e) => setView({ region: e.target.value })} aria-label="Region"><option value="">All regions</option>{(data?.regions || []).map((r) => <option key={r} value={r}>{r}</option>)}</select>
        <span className="cm-muted">{data ? `${data.total} resources` : "…"}</span>
      </div>
      {err && <div className="cs-msg cs-msg-err">{err}</div>}
      {data && !rows.length && <Empty>{accounts.length ? "No resources match. If the account was just added, press Sync on the Accounts tab." : "No accounts connected yet — add one on the Accounts tab."}</Empty>}
      {rows.length > 0 && (
        <div className="cs-table-wrap cm-table-wrap"><table className="cs-table">
          <thead><tr><th>Name</th><th>Type</th><th>Provider / region</th><th>State</th><th className="cm-num">CPU</th><th className="cm-mobile-hide">Tags</th><th /></tr></thead>
          <tbody>{rows.map((r) => {
            const a = r.attributes || {};
            const type = r.resource_type === "instance" ? `${a.shape || a.instance_type || a.size || "instance"}${a.ocpus ? ` ${a.ocpus}/${a.memory_gb || "?"}` : ""}`
              : r.resource_type === "db" ? `${a.engine || "db"} ${a.class || a.shape || a.version || ""}` : r.resource_type === "bucket" ? "Object storage" : r.resource_type === "volume" ? `Volume ${a.size_gb ? `${a.size_gb} GB` : ""}` : r.type_label;
            const st = a.public === true && r.resource_type === "bucket" ? "public" : r.state;
            return (
              <tr key={r.id}>
                <td><button type="button" className="cm-link" onClick={() => openResource(r.id)}>{r.name || r.resource_id}</button></td>
                <td>{type}</td><td>{PROVIDERS[r.provider] || r.provider} · {r.region || "—"}</td>
                <td><Pill status={st} tone={a.world_open_sensitive_ports?.length ? "warning" : undefined} /></td>
                <td className={`cm-num ${r.cpu >= 80 ? "cm-tone-danger" : ""}`}>{r.cpu == null ? "—" : `${Math.round(r.cpu)}%`}</td>
                <td className="cm-mono cm-mobile-hide">{Object.entries(r.tags || {}).slice(0, 3).map(([k, v]) => `${k}=${v}`).join(" ")}</td>
                <td><button type="button" className="cs-btn" onClick={() => openResource(r.id)}>Open</button></td>
              </tr>);
          })}</tbody></table></div>
      )}
    </div>
  );
}

/* ── Resource / service drill-down ───────────────────────────────────────── */
function Logs({ resourceId }) {
  const [q, setQ] = useState("");
  const [level, setLevel] = useState("all");
  const [hours, setHours] = useState(1);
  const [source, setSource] = useState("");
  const [data, setData] = useState(null);
  const [err, setErr] = useState(null);
  const [tail, setTail] = useState(false);
  const timer = useRef(null);
  const load = useCallback(async () => {
    try {
      const r = await api.get(`/cloudmon/resources/${resourceId}/logs`, { ...Q, params: { q: q || undefined, level, hours, source: source || undefined } });
      setData(r.data?.data); setErr(null);
    } catch (e) { setErr(errText(e)); }
  }, [resourceId, q, level, hours, source]);
  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    clearInterval(timer.current);
    if (tail) timer.current = setInterval(load, 5000);
    return () => clearInterval(timer.current);
  }, [tail, load]);
  return (
    <div className="cs-card">
      <div className="cm-toolbar">
        <select value={source} onChange={(e) => setSource(e.target.value)} aria-label="Log source"><option value="">all sources</option>{(data?.sources || []).map((s) => <option key={s} value={s}>{s}</option>)}</select>
        <input placeholder="search (regex)…" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search logs" />
        <select value={level} onChange={(e) => setLevel(e.target.value)} aria-label="Level"><option value="all">all levels</option><option value="warning">warning+</option><option value="error">errors</option></select>
        <select value={hours} onChange={(e) => setHours(Number(e.target.value))} aria-label="Range"><option value={1}>Last 1 h</option><option value={6}>Last 6 h</option><option value={24}>Last 24 h</option><option value={168}>Last 7 d</option></select>
        <span className="cm-muted">from the provider's log API — no agent needed</span>
        <button type="button" className={`cs-btn ${tail ? "cs-btn-primary" : ""}`} style={{ marginLeft: "auto" }} onClick={() => setTail(!tail)} aria-pressed={tail}>{tail ? "Stop tail" : "Live tail"}</button>
      </div>
      {err && <div className="cs-msg cs-msg-err">{err}</div>}
      {data?.note && !data.lines?.length && <div className="cs-empty">{data.note}</div>}
      {data?.lines?.length > 0 && <pre className="cm-pre">{data.lines.map((l, i) => <div key={i} className={`lvl-${l.level}`}>{l.at ? new Date(l.at).toLocaleString("en-IN") : ""} [{l.level}] {l.message}</div>)}</pre>}
    </div>
  );
}

export function ResourceTab({ resourceId, setClock, onAddPanel }) {
  const [d, setD] = useState(null);
  const [ser, setSer] = useState(null);
  const [ser30, setSer30] = useState(null);
  const [err, setErr] = useState(null);
  const [sub, setSub] = useState("usage");
  const [addPanel, setAddPanel] = useState(null);
  useEffect(() => {
    if (!resourceId) return;
    setD(null); setErr(null);
    api.get(`/cloudmon/resources/${resourceId}`, Q).then((r) => setD(r.data?.data)).catch((e) => setErr(errText(e)));
    api.get(`/cloudmon/resources/${resourceId}/series`, { ...Q, params: { hours: 24 } }).then((r) => setSer(r.data?.data)).catch(() => setSer(null));
    api.get(`/cloudmon/resources/${resourceId}/series`, { ...Q, params: { hours: 24 * 30 } }).then((r) => setSer30(r.data?.data)).catch(() => setSer30(null));
  }, [resourceId]);
  if (!resourceId) return <Empty>Open a resource from the Inventory or Managed services tab to see its drill-down here.</Empty>;
  if (err) return <div className="cs-msg cs-msg-err">{err}</div>;
  if (!d) return <Empty>Loading…</Empty>;
  const a = d.attributes || {};
  const m = d.metrics || {};
  const isService = SERVICE_TYPES.includes(d.resource_type);
  const cpu = m.cpu_percent || m.db_cpu_percent;
  const mem = m.mem_percent || m.db_mem_percent;
  const rows24 = ser ? chartRows(ser.buckets, ser.series) : [];
  const rows30 = ser30 ? chartRows(ser30.buckets, ser30.series, ser30.forecast) : [];
  const keys = Object.keys(ser?.series || {});
  const pick = (ks) => ks.filter((k) => keys.includes(k)).map((k) => ({ key: k, label: ser.meta?.[k]?.label || k, unit: ser.meta?.[k]?.unit }));
  const related = [
    ...d.alerts.map((x) => ({ id: `al${x.id}`, when: hhmm(x.last_seen), tone: x.severity >= 4 ? "danger" : "warning", text: `Alert ${x.rule_id} — ${x.detail}` })),
    ...d.events.map((x, i) => ({ id: `ev${i}`, when: hhmm(x.at), tone: x.severity >= 3 ? "warning" : "info", text: `${PROVIDERS[d.provider]} audit: ${x.action} by ${x.actor || "?"}${x.source_ip ? ` from ${x.source_ip}` : ""}` })),
  ];
  if (d.cost?.has_data) related.push({ id: "cost", when: "month", tone: "muted", text: `Cost this month ${fmtMoney(d.cost.month_to_date, d.cost.currency)} (forecast ${fmtMoney(d.cost.forecast, d.cost.currency)}, last month ${fmtMoney(d.cost.last_month, d.cost.currency)})` });
  const head = (
    <div className="cm-toolbar">
      <h2 style={{ margin: 0 }}>{d.name || d.resource_id}</h2><Pill status={d.state} />
      <span className="cm-muted">{PROVIDERS[d.provider]} · {d.region} · {a.shape || a.instance_type || a.engine || d.type_label}{a.ocpus ? ` (${a.ocpus} OCPU${a.memory_gb ? ` / ${a.memory_gb} GB` : ""})` : ""}{a.private_ip ? ` · ${a.private_ip}` : ""}{a.public_ip ? ` / ${a.public_ip}` : ""}{a.endpoint ? ` · ${a.endpoint}` : ""}</span>
      <span className="cm-right">
        <button type="button" className="cs-btn" onClick={() => setAddPanel({ title: `${d.name} — ${isService ? "usage" : "CPU"}`, type: "timeseries",
          query: { source: "cloud", metric: isService ? (keys[0] || "db_cpu_percent") : "cpu_percent", agg: "avg", filters: { resource: d.resource_id }, legend: "{{resource}}" }, options: { unit: "%" } })}>
          <LuLayoutDashboard aria-hidden="true" /> Add to dashboard</button>
        {d.links?.agent && <Link className="cs-btn" to={`/app/apm?agent=${encodeURIComponent(d.links.agent.agent_name)}`}><LuActivity aria-hidden="true" /> APM / agent</Link>}
        {d.links?.db_credential && <Link className="cs-btn" to={`/app/db-health?agent_name=${encodeURIComponent(d.links.db_credential.agent_name || "")}&engine=${encodeURIComponent(d.links.db_credential.engine || "")}&service_name=${encodeURIComponent(d.links.db_credential.service_name || "")}`}><LuDatabase aria-hidden="true" /> Database health (RADIS credential)</Link>}
        {isService && !d.links?.db_credential && d.resource_type === "db" && <span className="cm-note">No RADIS DB credential matches {a.endpoint || "this endpoint"} — add one under Dashboard → Databases to get sessions / kill / replication.</span>}
      </span>
    </div>
  );
  const kpis = isService ? (
    <div className="cm-kpis">
      {d.resource_type === "db" && <>
        <Kpi title="Connections" value={m.db_connections ? `${fmtMetric(m.db_connections.value)}${a.connections_limit ? ` / ${a.connections_limit}` : ""}` : "—"} sub={m.db_connections ? `at ${rel(m.db_connections.at)}` : "no connection metric"} />
        <Kpi title="Storage" value={m.db_storage_percent ? fmtMetric(m.db_storage_percent.value, "%") : m.db_free_storage_bytes ? `${fmtBytes(m.db_free_storage_bytes.value)} free` : "—"}
          sub={ser30?.forecast?.db_storage_percent ? `${ser30.forecast.db_storage_percent.per_day > 0 ? "+" : ""}${ser30.forecast.db_storage_percent.per_day.toFixed(2)} pts/day` : a.storage_gb ? `${a.storage_gb} GB allocated` : ""} tone={m.db_storage_percent?.value >= 85 ? "warning" : undefined} />
        <Kpi title="IOPS / latency" value={m.db_read_iops || m.db_write_iops ? fmtMetric((m.db_read_iops?.value || 0) + (m.db_write_iops?.value || 0)) : "—"} sub={m.db_read_latency_ms ? `read ${fmtMetric(m.db_read_latency_ms.value, "ms")} · write ${fmtMetric(m.db_write_latency_ms?.value, "ms")}` : ""} />
        <Kpi title="Replica lag" value={m.db_replica_lag_s ? fmtMetric(m.db_replica_lag_s.value, "s") : a.data_guard ? "Data Guard" : "—"} sub={m.db_backup_age_h ? `last backup ${fmtMetric(m.db_backup_age_h.value, "h")} ago` : a.ha ? "HA" : ""} tone={m.db_replica_lag_s?.value >= 300 ? "danger" : undefined} />
      </>}
      {d.resource_type === "lb" && <>
        <Kpi title="Requests" value={fmtMetric(m.lb_requests?.value)} sub="per 5 min" /><Kpi title="5xx" value={fmtMetric(m.lb_5xx?.value)} tone={m.lb_5xx?.value > 0 ? "warning" : undefined} />
        <Kpi title="Latency" value={fmtMetric(m.lb_latency_ms?.value, "ms")} /><Kpi title="Unhealthy backends" value={fmtMetric(m.lb_unhealthy_hosts?.value)} tone={m.lb_unhealthy_hosts?.value > 0 ? "danger" : "success"} sub={a.targets != null ? `${a.targets} targets` : ""} />
      </>}
      {d.resource_type === "queue" && <><Kpi title="Depth" value={fmtMetric(m.queue_depth?.value)} /><Kpi title="Oldest message" value={fmtMetric(m.queue_oldest_s?.value, "s")} /><Kpi title="Dead letters" value={fmtMetric(m.queue_dlq?.value)} tone={m.queue_dlq?.value > 0 ? "warning" : undefined} /></>}
      {d.resource_type === "cache" && <><Kpi title="Hit ratio" value={fmtMetric(m.cache_hit_percent?.value, "%")} /><Kpi title="Memory" value={fmtMetric(m.cache_mem_percent?.value, "%")} /><Kpi title="Evictions" value={fmtMetric(m.cache_evictions?.value)} /><Kpi title="Connections" value={fmtMetric(m.cache_connections?.value)} /></>}
      {d.resource_type === "k8s" && <><Kpi title="Nodes" value={m.k8s_nodes_total ? `${fmtMetric(m.k8s_nodes_ready?.value ?? m.k8s_nodes_total.value)} / ${fmtMetric(m.k8s_nodes_total.value)}` : "—"} sub={a.version} /><Kpi title="Pods pending" value={fmtMetric(m.k8s_pods_pending?.value)} tone={m.k8s_pods_pending?.value > 0 ? "warning" : undefined} /><Kpi title="Crash-looping" value={fmtMetric(m.k8s_pods_crashloop?.value)} tone={m.k8s_pods_crashloop?.value > 0 ? "danger" : undefined} /><Kpi title="Restarts" value={fmtMetric(m.k8s_restarts?.value)} /></>}
      {d.resource_type === "function" && <><Kpi title="Invocations" value={fmtMetric(m.function_invocations?.value)} /><Kpi title="Errors" value={fmtMetric(m.function_errors?.value)} tone={m.function_errors?.value > 0 ? "warning" : undefined} /><Kpi title="Throttles" value={fmtMetric(m.function_throttles?.value)} /><Kpi title="Duration" value={fmtMetric(m.function_duration_ms?.value, "ms")} /></>}
    </div>
  ) : (
    <div className="cm-kpis">
      <Kpi title="CPU" value={cpu ? fmtMetric(cpu.value, "%") : "—"} sub={cpu ? `at ${rel(cpu.at)}` : "no CPU metric yet"} tone={cpu?.value >= 80 ? "danger" : undefined} />
      <Kpi title="Memory" value={mem ? fmtMetric(mem.value, "%") : "—"} sub={a.memory_gb ? `of ${a.memory_gb} GB` : ""} />
      <Kpi title="Network" value={m.net_in_bytes ? `${fmtBytes(m.net_in_bytes.value)} in` : "—"} sub={m.net_out_bytes ? `${fmtBytes(m.net_out_bytes.value)} out (per 5 min)` : ""} />
      <Kpi title="Disk I/O" value={m.disk_iops ? `${fmtMetric(m.disk_iops.value)} IOPS` : m.disk_read_bytes ? `${fmtBytes(m.disk_read_bytes.value)} read` : "—"} sub={m.disk_write_bytes ? `${fmtBytes(m.disk_write_bytes.value)} written` : ""} />
    </div>
  );
  return (
    <>
      {head}
      {isService && (
        <div className="cm-sub-tabs wf-tabs" role="tablist">
          {[["usage", "Usage"], ["cpu", "CPU & RAM"], ["logs", "Logs"], ["events", "Events & cost"]].map(([k, l]) => (
            <button type="button" key={k} role="tab" aria-selected={sub === k} className={`wf-tab ${sub === k ? "active" : ""}`} onClick={() => setSub(k)}>{l}</button>))}
        </div>
      )}
      {(!isService || sub === "usage") && <>
        {kpis}
        <div className="cm-grid-2">
          <div className="cs-card"><h2>{isService ? "Usage — last 24 h" : "CPU / memory — last 24 h"}</h2>
            <SeriesChart rows={rows24} series={pick(isService ? ["db_connections", "db_cpu_percent", "lb_requests", "lb_5xx", "queue_depth", "function_invocations", "function_errors", "cache_hit_percent", "k8s_pods_running", "k8s_pods_pending"] : ["cpu_percent", "mem_percent"])} threshold={isService ? undefined : 80} /></div>
          <div className="cs-card"><h2>{isService ? "Storage & IOPS — 30 days (dashed = forecast)" : "Related"}</h2>
            {isService ? <SeriesChart rows={rows30} series={(ser30 ? Object.keys(ser30.series) : []).filter((k) => ["db_storage_percent", "db_free_storage_bytes", "db_read_iops", "db_write_iops", "lb_latency_ms", "queue_oldest_s", "function_duration_ms", "cache_mem_percent"].includes(k)).map((k) => ({ key: k, label: ser30.meta?.[k]?.label || k, unit: ser30.meta?.[k]?.unit }))} />
              : <Timeline items={related} empty="No alerts, audit events or cost rows for this resource yet." />}</div>
        </div>
        {!isService && ser30 && <div className="cs-card"><h2>30 days (dashed = forecast)</h2><SeriesChart rows={rows30} series={pick(["cpu_percent", "mem_percent"]).map((s) => ({ ...s }))} threshold={80} /></div>}
      </>}
      {isService && sub === "cpu" && (
        <div className="cm-grid-2">
          <div className="cs-card"><h2>CPU — 24 h</h2><SeriesChart rows={rows24} series={pick(["db_cpu_percent", "cpu_percent", "k8s_cpu_percent"])} threshold={80} /></div>
          <div className="cs-card"><h2>Memory — 24 h</h2><SeriesChart rows={rows24} series={pick(["db_mem_percent", "mem_percent", "cache_mem_percent", "k8s_mem_percent", "db_free_storage_bytes"])} /></div>
          {d.links?.db_credential ? <div className="cs-card"><h2>Top statements</h2><p className="cm-note">Sessions, statements, Explain and Kill session for this database live on its <Link to={`/app/db-health?agent_name=${encodeURIComponent(d.links.db_credential.agent_name || "")}&engine=${encodeURIComponent(d.links.db_credential.engine || "")}`}>Database health page</Link> (same database, RADIS credential).</p></div>
            : <div className="cs-card"><h2>Top statements</h2><p className="cm-note">Statements and sessions need a RADIS database credential for this endpoint (Dashboard → Databases → add). The provider API gives CPU / memory / connections only.</p></div>}
        </div>
      )}
      {isService && sub === "logs" && <Logs resourceId={resourceId} />}
      {isService && sub === "events" && (
        <div className="cm-grid-2">
          <div className="cs-card"><h2>Events</h2><Timeline items={related.filter((x) => x.id !== "cost")} empty="No audit events or alerts for this service in the last 30 days." /></div>
          <div className="cs-card"><h2>Cost for this service</h2>
            {d.cost?.has_data ? <><div className="cm-kpi"><div className="v">{fmtMoney(d.cost.month_to_date, d.cost.currency)}</div><div className="d">month to date · forecast {fmtMoney(d.cost.forecast, d.cost.currency)}{d.cost.last_month ? <> · <span className={d.cost.forecast > d.cost.last_month ? "cm-delta-up" : "cm-delta-down"}>{d.cost.forecast > d.cost.last_month ? "+" : ""}{Math.round((d.cost.forecast - d.cost.last_month) / d.cost.last_month * 100)}% vs last month</span></> : null}</div></div></>
              : <Empty>The provider's cost API does not group cost by this resource (or the cost feed has not run yet). Account-level cost is on the Cost tab.</Empty>}
          </div>
        </div>
      )}
      {addPanel && <AddToDashboard panel={addPanel} onClose={() => setAddPanel(null)} />}
    </>
  );
}

/* ── Managed services ────────────────────────────────────────────────────── */
export function ServicesTab({ accounts, openResource }) {
  const [kind, setKind] = useState("");
  const [provider, setProvider] = useState("");
  const [data, setData] = useState(null);
  const [err, setErr] = useState(null);
  useEffect(() => {
    api.get("/cloudmon/services", { ...Q, params: { kind: kind || undefined, provider: provider || undefined } }).then((r) => setData(r.data?.data)).catch((e) => setErr(errText(e)));
  }, [kind, provider]);
  const sv = data?.services || [];
  const dbs = sv.filter((s) => s.resource_type === "db");
  const others = sv.filter((s) => s.resource_type !== "db");
  const c = data?.counts || {};
  const stat = (list, bad) => list.filter((s) => bad.includes(s.status)).length;
  return (
    <>
      <div className="cm-toolbar">
        <select value={kind} onChange={(e) => setKind(e.target.value)} aria-label="Service kind"><option value="">All services</option><option value="db">Databases</option><option value="cache">Caches</option><option value="queue">Queues</option><option value="lb">Load balancers</option><option value="k8s">Kubernetes</option><option value="function">Serverless</option></select>
        <select value={provider} onChange={(e) => setProvider(e.target.value)} aria-label="Provider"><option value="">All providers</option>{Object.entries(PROVIDERS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select>
        <span className="cm-muted">{data ? `${data.total} managed services · metrics from the provider's monitoring API, no agent needed` : "…"}</span>
      </div>
      {err && <div className="cs-msg cs-msg-err">{err}</div>}
      <div className="cm-kpis">
        <Kpi title="Managed databases" value={c.db || 0} sub={<><Pill tone="success">{dbs.filter((s) => s.status === "healthy").length} healthy</Pill> {stat(dbs, ["storage"]) > 0 && <Pill tone="warning">{stat(dbs, ["storage"])} storage</Pill>} {stat(dbs, ["replica lag"]) > 0 && <Pill tone="danger">{stat(dbs, ["replica lag"])} replica lag</Pill>}</>} />
        <Kpi title="Caches & queues" value={(c.cache || 0) + (c.queue || 0)} sub={`${c.cache || 0} caches · ${c.queue || 0} queues${stat(others, ["backlog", "dead letters"]) ? ` · ${stat(others, ["backlog", "dead letters"])} with backlog` : ""}`} />
        <Kpi title="Load balancers" value={c.lb || 0} sub={stat(others, ["backends", "5xx"]) ? `${stat(others, ["backends", "5xx"])} with unhealthy backends / 5xx` : "all backends healthy"} />
        <Kpi title="Serverless / containers" value={(c.k8s || 0) + (c.function || 0)} sub={`${c.k8s || 0} clusters · ${c.function || 0} functions${stat(others, ["errors", "throttled", "pods", "pending"]) ? ` · ${stat(others, ["errors", "throttled", "pods", "pending"])} with issues` : ""}`} />
      </div>
      {data && !sv.length && <Empty>{accounts.length ? "No managed services found in the connected accounts yet (databases, caches, queues, load balancers, Kubernetes, functions appear after an inventory sync)." : "Connect a cloud account first."}</Empty>}
      {dbs.length > 0 && (
        <div className="cs-card"><h2>Managed databases</h2>
          <div className="cs-table-wrap cm-table-wrap"><table className="cs-table">
            <thead><tr><th>Service</th><th>Engine</th><th>Provider</th><th className="cm-num">CPU</th><th className="cm-num">Connections</th><th className="cm-num">Storage</th><th>Replication</th><th>Backup</th><th>Status</th><th /></tr></thead>
            <tbody>{dbs.map((s) => {
              const k = s.kpis || {}; const a = s.attributes || {};
              const storage = k.db_storage_percent ?? (k.db_free_storage_bytes != null && a.allocated_storage_bytes ? 100 - k.db_free_storage_bytes / a.allocated_storage_bytes * 100 : null);
              return (
                <tr key={s.id}>
                  <td><button type="button" className="cm-link" onClick={() => openResource(s.id)}>{s.name}</button>{s.links?.db_credential && <span title="RADIS database credential linked"> <LuDatabase aria-hidden="true" /></span>}</td>
                  <td>{a.engine || "—"} {a.version || ""}</td><td>{PROVIDERS[s.provider]}</td>
                  <td className="cm-num">{k.db_cpu_percent != null ? `${Math.round(k.db_cpu_percent)}%` : "—"}</td>
                  <td className="cm-num">{k.db_connections != null ? `${Math.round(k.db_connections)}${k.db_connections_limit || a.connections_limit ? ` / ${k.db_connections_limit || a.connections_limit}` : ""}` : "—"}</td>
                  <td className={`cm-num ${storage >= 85 ? "cm-tone-warning" : ""}`}>{storage != null ? `${Math.round(storage)}%` : "—"}</td>
                  <td>{k.db_replica_lag_s != null ? <>{a.data_guard ? "Data Guard" : a.ha ? "HA" : "replica"} <Pill tone={k.db_replica_lag_s >= 300 ? "danger" : "success"}>lag {fmtMetric(k.db_replica_lag_s, "s")}</Pill></> : a.ha ? <Pill tone="success">HA</Pill> : a.data_guard ? "Data Guard" : "—"}</td>
                  <td>{k.db_backup_age_h != null ? <Pill tone={k.db_backup_age_h > 36 ? "warning" : "success"}>{fmtMetric(k.db_backup_age_h, "h")} ago</Pill> : "—"}</td>
                  <td><Pill status={s.status} />{s.status_why && <span className="cm-muted"> {s.status_why}</span>}</td>
                  <td><button type="button" className="cs-btn" onClick={() => openResource(s.id)}>Open</button></td>
                </tr>);
            })}</tbody></table></div>
          <p className="cm-note">Per-engine detail from the provider API: CPU, memory, connections, IOPS / latency, storage and free space, replica / Data Guard lag, failover events, backup age. Where a RADIS database credential exists for the same endpoint, its Database health page (sessions, statements, kill session, Replication) is linked.</p>
        </div>
      )}
      {others.length > 0 && (
        <div className="cm-grid-2">
          <div className="cs-card"><h2>Caches, queues, load balancers, containers, functions</h2>
            <div className="cs-table-wrap cm-table-wrap"><table className="cs-table">
              <thead><tr><th>Service</th><th>Type</th><th>Key metrics</th><th>Status</th></tr></thead>
              <tbody>{others.map((s) => {
                const k = s.kpis || {}; const a = s.attributes || {};
                const km = s.resource_type === "cache" ? `hit ${fmtMetric(k.cache_hit_percent, "%")} · mem ${fmtMetric(k.cache_mem_percent, "%")} · evictions ${fmtMetric(k.cache_evictions)}`
                  : s.resource_type === "queue" ? `depth ${fmtMetric(k.queue_depth)} · oldest ${fmtMetric(k.queue_oldest_s, "s")} · DLQ ${fmtMetric(k.queue_dlq)}`
                    : s.resource_type === "lb" ? `${a.targets != null ? `${a.targets - (a.unhealthy_targets || 0)}/${a.targets} backends healthy · ` : ""}5xx ${fmtMetric(k.lb_5xx)} · p95 ${fmtMetric(k.lb_latency_ms, "ms")}`
                      : s.resource_type === "k8s" ? `${fmtMetric(k.k8s_nodes_total)} nodes · ${fmtMetric(k.k8s_pods_running)} pods · ${fmtMetric(k.k8s_pods_crashloop)} crash-looping`
                        : `${fmtMetric(k.function_invocations)} invocations · errors ${fmtMetric(k.function_errors)} · p95 ${fmtMetric(k.function_duration_ms, "ms")} · ${fmtMetric(k.function_throttles)} throttles`;
                return <tr key={s.id}><td><button type="button" className="cm-link" onClick={() => openResource(s.id)}>{s.name}</button></td><td>{PROVIDERS[s.provider]} {a.kind || a.engine || s.type_label}</td><td className="wrap">{km}</td><td><Pill status={s.status} /></td></tr>;
              })}</tbody></table></div></div>
          <div className="cs-card"><h2>Alerts for managed services</h2>
            <table className="cs-table"><tbody>
              {[["CLOUD-DB-REPLICA-LAG", "danger", "replica / Data Guard / geo-replica lag over the threshold"], ["CLOUD-DB-STORAGE", "warning", "storage above 85% or free space forecast < 30 days"],
                ["CLOUD-DB-CONNECTIONS", "warning", "connections above 80% of the limit"], ["CLOUD-DB-BACKUP-MISSED", "warning", "last successful backup older than the schedule allows"],
                ["CLOUD-DB-FAILOVER", "warning", "failover / role change / maintenance restart event"], ["CLOUD-LB-UNHEALTHY", "warning", "unhealthy backends or 5xx rate"],
                ["CLOUD-QUEUE-BACKLOG", "warning", "queue depth or oldest message age, dead-letter messages"], ["CLOUD-FUNCTION-ERRORS", "warning", "serverless error rate, throttles, duration"],
                ["CLOUD-K8S-PODS", "warning", "pods crash-looping / nodes not ready"]].map(([r, t, w]) => <tr key={r}><td><Pill tone={t}>{r}</Pill></td><td className="wrap">{w}</td></tr>)}
            </tbody></table>
            <p className="cm-note">Thresholds are edited under <Link to="/app/policies">Policies → Detection rules</Link>. All of these appear in Trends too and can be placed on any dashboard.</p></div>
        </div>
      )}
    </>
  );
}

/* ── Security findings ───────────────────────────────────────────────────── */
export function FindingsTab({ accounts, openResource }) {
  const [status, setStatus] = useState("active");
  const [rows, setRows] = useState(null);
  const [err, setErr] = useState(null);
  useEffect(() => { api.get("/cloudmon/findings", { ...Q, params: { status } }).then((r) => setRows(r.data?.data)).catch((e) => setErr(errText(e))); }, [status]);
  return (
    <div className="cs-card">
      <div className="cm-toolbar"><h2 style={{ margin: 0 }}>Security findings</h2>
        <select value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Status"><option value="active">open</option><option value="resolved">resolved</option><option value="all">all</option></select>
        <span className="cm-muted">open security groups / lists / firewalls, public buckets and databases, old access keys, no backup policy — plus the providers' own findings (GuardDuty, Security Hub, Defender, SCC, Cloud Guard)</span></div>
      {err && <div className="cs-msg cs-msg-err">{err}</div>}
      {rows && !rows.length && <Empty>{accounts.length ? "No open findings. Findings appear after an inventory sync (and from the providers' security services when their read permission is granted)." : "Connect a cloud account first."}</Empty>}
      {rows?.length > 0 && <div className="cs-table-wrap cm-table-wrap"><table className="cs-table">
        <thead><tr><th>Severity</th><th>Finding</th><th>Resource</th><th>Account</th><th>Since</th><th>Source</th><th /></tr></thead>
        <tbody>{rows.map((f) => (
          <tr key={f.id}><td><Pill tone={severityTone(f.severity)}>{f.severity}</Pill></td><td className="wrap">{f.title}{f.description && <div className="cm-muted">{f.description}</div>}</td>
            <td className="cm-mono">{f.resource}</td><td>{f.account}</td><td>{rel(f.first_seen)}</td><td>{f.source === "GuardLynx" ? "RADIS" : f.source}</td>
            <td>{f.resource_row_id ? <button type="button" className="cs-btn" onClick={() => openResource(f.resource_row_id)}>Open</button> : null}</td></tr>))}</tbody></table></div>}
    </div>
  );
}

/* ── Events ──────────────────────────────────────────────────────────────── */
export function EventsTab({ accounts, at }) {
  const [hours, setHours] = useState(24);
  const [cat, setCat] = useState("");
  const [q, setQ] = useState("");
  const [rows, setRows] = useState(null);
  const [err, setErr] = useState(null);
  useEffect(() => {
    api.get("/cloudmon/events", { ...Q, params: { hours, category: cat || undefined, q: q || undefined, at: at || undefined, min_severity: 1 } }).then((r) => setRows(r.data?.data)).catch((e) => setErr(errText(e)));
  }, [hours, cat, q, at]);
  const items = (rows || []).map((e) => ({ id: e.id, when: hhmm(e.at), tone: e.severity >= 4 ? "danger" : e.severity >= 3 ? "warning" : "info",
    text: <><b>{e.account}</b> {e.action} {e.resource ? <>on <span className="cm-mono">{e.resource}</span> </> : ""}by {e.actor || "?"}{e.source_ip ? ` (${e.source_ip})` : ""}{e.outcome === "failure" ? " → failed" : ""}{e.category === "iam" ? " → CLOUD-AUDIT-SENSITIVE" : ""}</> }));
  return (
    <div className="cs-card">
      <div className="cm-toolbar"><h2 style={{ margin: 0 }}>Audit / activity events</h2>
        <select value={hours} onChange={(e) => setHours(Number(e.target.value))} aria-label="Window"><option value={1}>Last 1 h</option><option value={24}>Last 24 h</option><option value={168}>Last 7 d</option><option value={720}>Last 30 d</option></select>
        <select value={cat} onChange={(e) => setCat(e.target.value)} aria-label="Category"><option value="">All categories</option>{["login", "iam", "network", "storage", "compute", "database", "other"].map((c) => <option key={c} value={c}>{c}</option>)}</select>
        <input placeholder="search actor, action, resource, IP…" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search events" />
        {at && <span className="cm-muted">centred on the shared clock {new Date(at).toLocaleString("en-IN")}</span>}</div>
      {err && <div className="cs-msg cs-msg-err">{err}</div>}
      <Timeline items={items} empty={accounts.length ? "No audit events in this window — the events feed runs every 5 minutes (OCI Audit, CloudTrail, Activity Log, GCP admin activity, Linode events)." : "Connect a cloud account first."} />
    </div>
  );
}
