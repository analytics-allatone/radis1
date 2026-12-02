/** Panel editor drawer: visualisation, the query builder per data source (no code), display options, "alert from
    this panel" and a live preview. Save applies to the dashboard (unsaved until the dashboard's Save). */
import React, { useEffect, useMemo, useRef, useState } from "react";
import { LuX } from "react-icons/lu";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import Panel from "./Panel";
import { PANEL_TYPES, UNITS, buildQueryBody, variableValues } from "./dashboardModel";

const Q = { skipGlobalLoader: true };
const FILTER_LABEL = { provider: "Provider", account: "Account", resource_type: "Resource type", resource: "Resources (name, /regex/ or tag:k=v)", region: "Region", tag: "Tag (k=v)", agent: "Agent",
  group: "Group", engine: "Engine", service: "Service", site: "Site", gateway: "Gateway", route: "Route", rule: "Rule (CLOUD-*)", min_severity: "Min severity", category: "Category", actor: "Actor", outcome: "Outcome", state: "State" };

function Field({ label, children, hint }) {
  const id = `pe-${String(label).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/(^-|-$)/g, "")}`;
  return <div className="cs-field"><label htmlFor={id}>{label}</label>{React.cloneElement(children, { id })}{hint && <span className="wo-hint">{hint}</span>}</div>;
}

export default function PanelEditor({ panel: initial, sources, variables, timeRange, isAdmin, dashboardId, onSave, onClose, onRemove, onDuplicate }) {
  const [p, setP] = useState(() => JSON.parse(JSON.stringify(initial)));
  const [preview, setPreview] = useState(null);
  const [previewErr, setPreviewErr] = useState(null);
  const [alert, setAlert] = useState(p.options?.alert || null);
  const [alertMsg, setAlertMsg] = useState(null);
  const timer = useRef(null);
  const src = useMemo(() => sources?.sources?.[p.query?.source] || {}, [sources, p.query?.source]);
  const values = sources?.values || {};
  const q = p.query || {};
  const setQ = (patch) => setP({ ...p, query: { ...q, ...patch } });
  const setF = (k, v) => setQ({ filters: { ...(q.filters || {}), [k]: v } });
  const setO = (patch) => setP({ ...p, options: { ...(p.options || {}), ...patch } });
  const metrics = useMemo(() => {
    if (q.source === "db") return sources?.sources?.db?.metrics_by_engine?.[q.filters?.engine] || [];
    if (q.source === "cloud" && q.filters?.resource_type) { const rt = src.resource_types?.find((t) => t.id === q.filters.resource_type); return (src.metrics || []).filter((m) => rt?.metrics?.includes(m.id)); }
    return src.metrics || [];
  }, [q.source, q.filters?.engine, q.filters?.resource_type, src, sources]);
  useEffect(() => {
    clearTimeout(timer.current);
    if (p.type === "text" || !q.source) return undefined;
    timer.current = setTimeout(async () => {
      try {
        const r = await api.post("/dashboards/query", buildQueryBody([p], timeRange, variableValues(variables), 120), Q);
        setPreview(r.data?.data?.results?.[p.id] || null); setPreviewErr(null);
      } catch (e) { setPreviewErr(e?.response?.data?.detail || e.message); }
    }, 500);
    return () => clearTimeout(timer.current);
  }, [p, timeRange, variables]);  // eslint-disable-line react-hooks/exhaustive-deps
  const varOpts = (type) => (variables || []).filter((v) => v.type === type || type === "any").map((v) => <option key={v.name} value={`$${v.name}`}>${v.name}</option>);
  const saveAlert = async () => {
    if (!dashboardId) { setAlertMsg("save the dashboard first, then alerts can be attached"); return; }
    try { await api.post(`/dashboards/${dashboardId}/panels/${p.id}/alert`, alert, Q); setAlertMsg("alert rule saved under DASHBOARD-THRESHOLD"); setO({ alert }); } catch (e) { setAlertMsg(e?.response?.data?.detail || e.message); }
  };
  const dropAlert = async () => {
    try { if (dashboardId) await api.delete(`/dashboards/${dashboardId}/panels/${p.id}/alert`, Q); setAlert(null); const o = { ...(p.options || {}) }; delete o.alert; setP({ ...p, options: o }); setAlertMsg("alert removed"); } catch (e) { setAlertMsg(e?.response?.data?.detail || e.message); }
  };
  return (
    <Drawer label="Edit panel" onClose={onClose} width="xl" footer={false} className="db-editor">
      <div className="db-editor-head"><strong>Edit panel</strong><button type="button" className="wb-icon-btn cs-btn" aria-label="Close" onClick={onClose}><LuX aria-hidden="true" /></button></div>
      <div className="cm-form">
        <Field label="Title"><input value={p.title} onChange={(e) => setP({ ...p, title: e.target.value })} /></Field>
        <Field label="Visualisation"><select value={p.type} onChange={(e) => setP({ ...p, type: e.target.value })}>{PANEL_TYPES.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select></Field>
        {p.type === "text" ? (
          <Field label="Text (markdown-lite: #, **bold**, `code`, - lists)"><textarea rows={8} value={p.options?.text || ""} onChange={(e) => setO({ text: e.target.value })} /></Field>
        ) : (
          <>
            <h3 className="db-h3">Query</h3>
            <Field label="Data source"><select value={q.source || ""} onChange={(e) => {
              const s = e.target.value; const first = sources?.sources?.[s]?.metrics?.[0]?.id;
              setP({ ...p, query: { source: s, metric: s === "cloud_inventory" ? (p.type === "status" ? "state" : "count") : s === "alerts" || s === "cloud_events" ? "count" : s === "alerts_list" || s === "waf_mix" ? undefined : first, agg: sources?.sources?.[s]?.default_agg, filters: {}, group_by: [], limit: 8, sql: q.sql } });
            }}>
              {Object.entries(sources?.sources || {}).filter(([k, v]) => k !== "sql" || v.allowed).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}</select></Field>
            {q.source === "sql" ? (
              <Field label="SQL (read-only; :from, :to, :step_seconds are bound; columns ts, value [, series])" hint={`Whitelisted tables: ${(src.tables || []).join(", ")}`}>
                <textarea rows={6} value={q.sql || ""} onChange={(e) => setQ({ sql: e.target.value })} spellCheck={false} placeholder="select date_trunc('hour', ts) as ts, avg(value) as value, resource_name as series from cloud_metrics where metric = 'cpu_percent' and ts >= :from and ts < :to group by 1, 3 order by 1" /></Field>
            ) : (
              <>
                {(src.filters || []).includes("engine") && <Field label="Engine"><select value={q.filters?.engine || ""} onChange={(e) => { setP({ ...p, query: { ...q, filters: { ...q.filters, engine: e.target.value }, metric: sources?.sources?.db?.metrics_by_engine?.[e.target.value]?.[0]?.id } }); }}><option value="">— pick —</option>{Object.keys(sources?.sources?.db?.metrics_by_engine || {}).map((k) => <option key={k} value={k}>{k}</option>)}</select></Field>}
                <div className="cm-grid-2">
                  {(src.filters || []).includes("account") && <Field label="Account"><select value={q.filters?.account ?? ""} onChange={(e) => setF("account", e.target.value)}><option value="">all</option>{varOpts("account")}{(values.account || []).map((a) => <option key={a.id} value={a.id}>{a.label}</option>)}</select></Field>}
                  {(src.filters || []).includes("provider") && <Field label="Provider"><select value={q.filters?.provider ?? ""} onChange={(e) => setF("provider", e.target.value)}><option value="">all</option>{varOpts("provider")}{(values.provider || []).map((a) => <option key={a.id} value={a.id}>{a.label}</option>)}</select></Field>}
                  {(src.filters || []).includes("resource_type") && <Field label="Resource type"><select value={q.filters?.resource_type ?? ""} onChange={(e) => setF("resource_type", e.target.value)}><option value="">any</option>{varOpts("resource_type")}{(src.resource_types || (values.resource_type || []).map((t) => ({ id: t, label: t }))).map((t) => <option key={t.id} value={t.id}>{t.label}</option>)}</select></Field>}
                  {(src.filters || []).includes("region") && <Field label="Region"><select value={q.filters?.region ?? ""} onChange={(e) => setF("region", e.target.value)}><option value="">all</option>{varOpts("region")}{(values.region || []).map((r) => <option key={r} value={r}>{r}</option>)}</select></Field>}
                  {(src.filters || []).includes("agent") && <Field label="Agent"><select value={q.filters?.agent ?? ""} onChange={(e) => setF("agent", e.target.value)}><option value="">all</option>{varOpts("agent")}{(values.agent || []).map((a) => <option key={a} value={a}>{a}</option>)}</select></Field>}
                  {(src.filters || []).includes("group") && <Field label="Group"><select value={q.filters?.group ?? ""} onChange={(e) => setF("group", e.target.value)}><option value="">all</option>{varOpts("group")}{(values.group || []).map((g) => <option key={g.id} value={g.id}>{g.label}</option>)}</select></Field>}
                  {(src.filters || []).includes("site") && <Field label="Site"><select value={q.filters?.site ?? ""} onChange={(e) => setF("site", e.target.value)}><option value="">all</option>{varOpts("site")}{(values.site || []).map((s) => <option key={s.id} value={s.label}>{s.label}</option>)}</select></Field>}
                  {(src.filters || []).includes("state") && <Field label="State"><input value={q.filters?.state || ""} onChange={(e) => setF("state", e.target.value)} placeholder="running" /></Field>}
                  {(src.filters || []).includes("rule") && <Field label="Rule (glob)"><input value={q.filters?.rule || ""} onChange={(e) => setF("rule", e.target.value)} placeholder="CLOUD-*" /></Field>}
                  {(src.filters || []).includes("min_severity") && <Field label="Min severity"><select value={q.filters?.min_severity ?? ""} onChange={(e) => setF("min_severity", e.target.value)}><option value="">any</option>{[1, 2, 3, 4, 5].map((s) => <option key={s} value={s}>{s}</option>)}</select></Field>}
                  {(src.filters || []).includes("category") && <Field label="Category"><input value={q.filters?.category || ""} onChange={(e) => setF("category", e.target.value)} /></Field>}
                  {(src.filters || []).includes("service") && q.source !== "db" && <Field label="Service"><input value={q.filters?.service || ""} onChange={(e) => setF("service", e.target.value)} /></Field>}
                  {(src.filters || []).includes("service") && q.source === "db" && <Field label="Service / instance"><input value={q.filters?.service || ""} onChange={(e) => setF("service", e.target.value)} /></Field>}
                  {(src.filters || []).includes("route") && <Field label="Route"><input value={q.filters?.route || ""} onChange={(e) => setF("route", e.target.value)} /></Field>}
                  {(src.filters || []).includes("actor") && <Field label="Actor"><input value={q.filters?.actor || ""} onChange={(e) => setF("actor", e.target.value)} /></Field>}
                </div>
                {(src.filters || []).includes("resource") && <Field label={FILTER_LABEL.resource} hint={`${(values.resource || []).filter((r) => !q.filters?.resource_type || r.type === q.filters.resource_type).length} resources in the inventory`}><input value={Array.isArray(q.filters?.resource) ? q.filters.resource.join(", ") : (q.filters?.resource || "")} onChange={(e) => setF("resource", e.target.value.includes(",") ? e.target.value.split(",").map((x) => x.trim()).filter(Boolean) : e.target.value)} placeholder="erp-app-01, /erp-.*/, tag:env=prod" /></Field>}
                {metrics.length > 0 && (
                  <div className="cm-grid-2">
                    <Field label="Metric"><select value={q.metric || ""} onChange={(e) => { const m = metrics.find((x) => x.id === e.target.value); setP({ ...p, query: { ...q, metric: e.target.value }, options: { ...(p.options || {}), unit: m?.unit ?? p.options?.unit } }); }}>{metrics.map((m) => <option key={m.id} value={m.id}>{m.label}{m.present === false ? " (no data yet)" : ""}</option>)}</select></Field>
                    <Field label="Aggregation"><select value={q.agg || src.default_agg || "avg"} onChange={(e) => setQ({ agg: e.target.value })}>{(sources?.aggs || ["avg", "max", "min", "sum", "count", "p95", "last"]).map((a) => <option key={a} value={a}>{a}</option>)}</select></Field>
                  </div>)}
                {(src.group_by || []).length > 0 && (
                  <div className="cm-grid-2">
                    <Field label="Group by"><select value={q.group_by?.[0] || ""} onChange={(e) => setQ({ group_by: e.target.value ? [e.target.value] : [] })}><option value="">none</option>{src.group_by.map((g) => <option key={g} value={g}>{g}</option>)}</select></Field>
                    <Field label="Limit (top N)"><select value={q.limit || 8} onChange={(e) => setQ({ limit: Number(e.target.value) })}>{[5, 8, 10, 20, 50].map((n) => <option key={n} value={n}>top {n}</option>)}</select></Field>
                  </div>)}
                <Field label="Legend format" hint="{{resource}}, {{agent}}, {{account}} … are replaced per series"><input value={q.legend || ""} onChange={(e) => setQ({ legend: e.target.value })} placeholder="{{resource}}" /></Field>
              </>
            )}
            <h3 className="db-h3">Display</h3>
            <div className="cm-grid-2">
              <Field label="Unit"><select value={p.options?.unit ?? ""} onChange={(e) => setO({ unit: e.target.value })}>{UNITS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select></Field>
              <Field label="Decimals"><input type="number" min="0" max="4" value={p.options?.decimals ?? 1} onChange={(e) => setO({ decimals: Number(e.target.value) })} /></Field>
              <Field label="Min"><input type="number" value={p.options?.min ?? ""} onChange={(e) => setO({ min: e.target.value === "" ? undefined : Number(e.target.value) })} /></Field>
              <Field label="Max"><input type="number" value={p.options?.max ?? ""} onChange={(e) => setO({ max: e.target.value === "" ? undefined : Number(e.target.value) })} /></Field>
              <Field label="Thresholds (value=color, e.g. 60=warning, 80=danger)"><input value={(p.options?.thresholds || []).map((t) => `${t.value}=${t.color}`).join(", ")} onChange={(e) => setO({ thresholds: e.target.value.split(",").map((x) => x.trim()).filter(Boolean).map((x) => { const [v, c] = x.split("="); return { value: Number(v), color: (c || "danger").trim() }; }).filter((t) => !Number.isNaN(t.value)) })} /></Field>
              <Field label="Reduce (stat / gauge / bar / pie)"><select value={p.options?.reduce || "last"} onChange={(e) => setO({ reduce: e.target.value })}>{["last", "avg", "max", "min", "sum"].map((r) => <option key={r} value={r}>{r}</option>)}</select></Field>
            </div>
            <div className="db-checks">
              <label><input type="checkbox" checked={p.options?.legend !== false} onChange={(e) => setO({ legend: e.target.checked })} /> legend</label>
              <label><input type="checkbox" checked={!!p.options?.fill} onChange={(e) => setO({ fill: e.target.checked })} /> fill</label>
              <label><input type="checkbox" checked={!!p.options?.stack} onChange={(e) => setO({ stack: e.target.checked })} /> stack</label>
              <label><input type="checkbox" checked={p.options?.nulls === "connect"} onChange={(e) => setO({ nulls: e.target.checked ? "connect" : "gap" })} /> connect nulls</label>
              <label><input type="checkbox" checked={p.options?.sparkline !== false} onChange={(e) => setO({ sparkline: e.target.checked })} /> sparkline (stat)</label>
            </div>
            {["timeseries", "area", "bars", "stat", "gauge"].includes(p.type) && q.source !== "sql" && (
              <>
                <h3 className="db-h3">Alert from this panel</h3>
                {alert ? (
                  <div className="cm-grid-4">
                    <select value={alert.op} onChange={(e) => setAlert({ ...alert, op: e.target.value })} aria-label="Operator">{[">", ">=", "<", "<="].map((o) => <option key={o} value={o}>{o}</option>)}</select>
                    <input type="number" value={alert.value} onChange={(e) => setAlert({ ...alert, value: Number(e.target.value) })} aria-label="Threshold" />
                    <select value={alert.for_minutes} onChange={(e) => setAlert({ ...alert, for_minutes: Number(e.target.value) })} aria-label="For minutes">{[5, 10, 15, 30, 60].map((m) => <option key={m} value={m}>for {m} min</option>)}</select>
                    <select value={alert.severity} onChange={(e) => setAlert({ ...alert, severity: Number(e.target.value) })} aria-label="Severity">{[[2, "low"], [3, "medium"], [4, "high"], [5, "critical"]].map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>
                    <div className="cm-actions"><button type="button" className="cs-btn cs-btn-primary" onClick={saveAlert}>Save alert rule</button><button type="button" className="cs-btn" onClick={dropAlert}>Remove</button></div>
                  </div>
                ) : <div><button type="button" className="cs-btn" onClick={() => setAlert({ op: ">", value: p.options?.thresholds?.[0]?.value ?? 80, for_minutes: 10, severity: 3 })}>when any series crosses a threshold → rule DASHBOARD-THRESHOLD</button></div>}
                {alertMsg && <div className="cm-note">{alertMsg}</div>}
              </>
            )}
            <div className="cs-card db-preview"><div className="cm-muted">Preview (runs the query live){previewErr ? ` — ${previewErr}` : preview?.cached ? " · cached" : ""}</div>
              <div className="db-preview-body"><Panel panel={p} result={preview} /></div></div>
          </>
        )}
        <div className="cm-actions">
          <button type="button" className="cs-btn cs-btn-primary" onClick={() => onSave(p)}>Save</button>
          <button type="button" className="cs-btn" onClick={onClose}>Cancel</button>
          <span style={{ marginLeft: "auto" }} className="cm-actions">
            {onDuplicate && <button type="button" className="cs-btn" onClick={() => onDuplicate(p.id)}>Duplicate</button>}
            {onRemove && <button type="button" className="cs-btn cs-btn-danger" onClick={() => onRemove(p.id)}>Remove</button>}
          </span>
        </div>
      </div>
    </Drawer>
  );
}
