/* WAF → Admin → HA group → Scaling (v9.4): automatic scale-out / scale-in of a WAF HA group.
     * the decision now (what RADIS would do and why it does not act: cooldown, paused, max,
       an action in flight, OCI not ready), next evaluation, scheduled minimum in force
     * live metrics of the last hour against the scale-out / scale-in thresholds (small charts)
     * the group's nodes with their origin: manual, auto-created in the console, auto-created by
       the autoscaler (only RADIS-created Oracle Cloud nodes are ever removed)
     * Scale out now / Scale in now / Pause - Resume, confirmed in the page; the running action's
       steps; the policy editor (Drawer, explicit Save / Cancel)
     * History tab: every action / recommendation with its full step log (Drawer)
   The group, the tab and the open action are kept in the URL (scalegroup, stab, saction). */
import React, { useCallback, useEffect, useState } from "react";
import { LineChart, Line, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid, ReferenceLine } from "recharts";
import { LuRefreshCw, LuPencil, LuPause, LuPlay, LuPlus, LuMinus, LuTrash2, LuScale, LuHistory, LuServer, LuCloud } from "react-icons/lu";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import BackButton from "../components/PageHeader/BackButton";
import useUrlFilters from "../hooks/useUrlFilters";
import { formatChartTime, formatDateTime, formatAgo } from "../utils/timezone";
import { copyText } from "../utils/clipboard";
import "../Cloud/Cloud.css";
import "./WafOps.css";
import "./WafOpsViews.css";
import "./WafAutoscale.css";
import WafFrontDoor from "./WafFrontDoor";            // v9.5 group → Front door
import "./WafFrontDoor.css";

const Q = { skipGlobalLoader: true };
const REFRESH_MS = 10000;
const errText = (e) => {
  const d = e?.response?.data?.detail;
  if (Array.isArray(d)) return d.map((x) => `${(x.loc || []).slice(-1)[0] || ""}: ${x.msg}`).join("; ");
  return d || e?.message || String(e);
};
export const MODE_LABEL = { off: "Off", recommend: "Recommend only", automatic: "Automatic" };
const MODE_TONE = { off: "", recommend: "wo-info", automatic: "wo-ok" };
const STATE_TONE = { running: "wo-info", succeeded: "wo-ok", failed: "wo-bad", recommended: "wo-warn" };
const ORIGIN_TONE = { manual: "", guardlynx: "wo-info", autoscaler: "wo-ok" };
const DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const TIP = { fontSize: 12, background: "var(--surface)", border: "1px solid var(--border-strong)", borderRadius: 8, color: "var(--text)" };
const AX = { fontSize: 10, fill: "var(--muted)" };
export const fmtv = (v, unit = "") => {
  if (v == null) return "-";
  const n = Number(v);
  const s = n >= 100 || Number.isInteger(n) ? String(Math.round(n)) : n.toFixed(1);
  return unit === "%" ? `${s}%` : unit ? `${s} ${unit}` : s;
};
export const niceCeil = (v) => {
  if (!(v > 0)) return 1;
  const p = 10 ** Math.floor(Math.log10(v));
  const m = [1, 2, 2.5, 5, 10].find((x) => x * p >= v);
  return m * p;
};
const dur = (s) => (s == null ? "" : s < 90 ? `${s}s` : s < 5400 ? `${Math.round(s / 60)} min` : `${(s / 3600).toFixed(1)} h`);

/** The group shown on the Scaling page, kept in the URL. */
export function useScalingRoute() {
  const [v, setV] = useUrlFilters({ scalegroup: 0, stab: "scaling", saction: 0 });
  return { groupId: v.scalegroup, open: (id) => setV({ scalegroup: id, stab: "scaling", saction: 0 }),
    close: () => setV({ scalegroup: 0, stab: "scaling", saction: 0 }), tab: v.stab, setTab: (t) => setV({ stab: t, saction: 0 }),
    actionId: v.saction, setAction: (id) => setV({ saction: id || 0 }) };
}

function Confirm({ text, action, onYes, onNo, danger = true, busy }) {
  return (
    <div className="wv-confirm" role="alertdialog" aria-label="Confirm">
      <span>{text}</span>
      <button type="button" className={`cs-btn ${danger ? "cs-btn-danger" : "cs-btn-primary"}`} disabled={busy} onClick={onYes}>{action}</button>
      <button type="button" className="cs-btn" onClick={onNo}>Cancel</button>
    </div>
  );
}

/* ── decision now ───────────────────────────────────────────────────────────── */
function decisionText(d, mode) {
  if (!d) return "";
  if (!d.action) return d.note || "Within thresholds - nothing to do.";
  const verb = d.action === "out" ? `scale out by ${d.count}` : `scale in by ${d.count}`;
  if (d.blocked) return `Would ${verb}, but not now: ${d.blocked}.`;
  return mode === "automatic" ? `Scaling ${d.action} by ${d.count} at the next evaluation.` : `Recommends to ${verb}.`;
}

function NowCard({ data, onScale, onPause, busy }) {
  const d = data.decision || {};
  const [nextIn, setNextIn] = useState(null);
  useEffect(() => {
    const tick = () => setNextIn(data.next_eval_at ? Math.max(0, Math.round((new Date(data.next_eval_at) - Date.now()) / 1000)) : null);
    tick();
    const t = setInterval(tick, 1000);
    return () => clearInterval(t);
  }, [data.next_eval_at]);
  const run = data.running;
  return (
    <div className="cs-card wsc-now">
      <div className="cs-row">
        <div><h3><LuScale aria-hidden="true" /> Now</h3>
          <span className="cs-sub">{data.policy.enabled && data.policy.mode !== "off"
            ? `Evaluated every ${data.eval_every_s} s on completed minutes${nextIn != null ? ` - next in ${nextIn} s` : ""}${data.last_eval_at ? ` - last ${formatAgo(data.last_eval_at)}` : ""}`
            : "The policy is off - nothing is evaluated automatically."}</span></div>
        <div className="wo-actions">
          <button type="button" className="cs-btn" disabled={busy || !data.oci.is_oci} onClick={() => onScale("out")}
            title={data.oci.is_oci ? "" : "manual group - see the install command below"}><LuPlus aria-hidden="true" /> Scale out now</button>
          <button type="button" className="cs-btn cs-btn-danger" disabled={busy || !data.oci.is_oci || data.removable.length === 0} onClick={() => onScale("in")}
            title={data.removable.length ? "" : "no RADIS-created node can be removed"}><LuMinus aria-hidden="true" /> Scale in now</button>
          {data.saved && (data.paused
            ? <button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={() => onPause(false)}><LuPlay aria-hidden="true" /> Resume automatic scaling</button>
            : <button type="button" className="cs-btn" disabled={busy} onClick={() => onPause(true)}><LuPause aria-hidden="true" /> Pause automatic scaling</button>)}
        </div>
      </div>
      <p className={`wsc-decision ${d.action && !d.blocked ? "go" : d.action ? "held" : ""}`} role="status">{decisionText(d, data.effective_mode)}</p>
      {d.reasons?.length > 0 && <ul className="wsc-reasons">{d.reasons.map((r) => <li key={r}>{r}</li>)}</ul>}
      <div className="wsc-facts">
        <span><b>{data.counts.nodes}</b> node(s) ({data.counts.manual} manual, {data.counts.guardlynx} RADIS-created) · {data.counts.online} serving</span>
        <span>min <b>{data.policy.min_nodes}</b> / max <b>{data.policy.max_nodes}</b>{d.scheduled_min != null ? <> · scheduled minimum <b>{d.scheduled_min}</b> ({d.schedule})</> : ""}</span>
        <span>{data.changes_last_hour} node change(s) in the last hour (limit {data.policy.max_changes_per_hour})</span>
      </div>
      {data.paused && <div className="cs-msg wv-warn">Automatic scaling is paused{data.paused_reason ? `: ${data.paused_reason}` : ""}{data.paused_by ? ` (${data.paused_by}, ${formatAgo(data.paused_at)})` : ""}.</div>}
      {data.oci.is_oci && !data.oci.ready && <div className="cs-msg wv-warn">Oracle Cloud: {data.oci.reason}</div>}
      {data.oci.is_oci && data.oci.ready && <p className="wo-hint">New nodes: {data.oci.shape} from template {data.oci.template || "account launch defaults"}, account {data.oci.account}; load balancer {data.oci.lb_state}.</p>}
      {!data.oci.is_oci && <ManualCommand text={data.manual_command} />}
      {run && <RunningAction a={run} />}
    </div>
  );
}

function ManualCommand({ text }) {
  const [ok, setOk] = useState(false);
  if (!text) return null;
  return (
    <div className="wsc-manual">
      <p className="wo-hint">This group has no OCI Network Load Balancer, so RADIS only recommends: it never adds or removes these nodes itself.</p>
      <div className="cs-row"><b className="wsc-small">How to add a node</b>
        <button type="button" className="wo-copy" onClick={async () => { if (await copyText(text)) { setOk(true); setTimeout(() => setOk(false), 1200); } }}>{ok ? "copied" : "copy"}</button></div>
      <pre className="wo-pre">{text}</pre>
    </div>
  );
}

function Steps({ steps }) {
  return <ol className="cl-steps" aria-label="steps">{steps.map((s) => <li key={s.step} className={s.status}>{s.label}</li>)}</ol>;
}

function RunningAction({ a }) {
  return (
    <div className="cl-job running" role="group" aria-label={`running action ${a.id}`}>
      <div className="cl-job-head"><b>Action #{a.id}: scale-{a.direction} by {a.count}</b>
        <span className="wo-pill wo-info">{a.kind}</span><span className="cs-sub">{dur(a.elapsed_s)}</span></div>
      <Steps steps={a.steps} />
      {a.last_message && <div className="cs-sub wo-wrap">{a.last_message}</div>}
    </div>
  );
}

/* ── metrics vs thresholds ──────────────────────────────────────────────────── */
function MetricChart({ meta, series, pm, policy }) {
  const th = policy.metrics?.[meta.key] || {};
  const data = series.map((p) => ({ label: formatChartTime(p.t), v: p[meta.key] }));
  const have = data.some((p) => p.v != null);
  const top = Math.max(0, ...data.map((p) => Number(p.v) || 0), Number(th.out) || 0);
  const ymax = meta.unit === "%" ? Math.min(100, Math.ceil((top * 1.1) / 10) * 10 || 10) : niceCeil(top * 1.1);
  const tone = pm?.out_breached ? "out" : pm?.in_satisfied ? "in" : "";
  return (
    <div className={`wsc-metric ${tone}`} role="group" aria-label={meta.label}>
      <div className="wsc-metric-head"><b>{meta.label}</b>
        <span className="wsc-metric-now">{fmtv(pm?.current, meta.unit)}</span></div>
      <div className="cs-sub">{th.out != null ? `out >= ${fmtv(th.out, meta.unit)} (${pm?.out_minutes || 0}/${policy.out_window_min} min)` : "no scale-out threshold"}
        {" · "}{th.in != null ? `in <= ${fmtv(th.in, meta.unit)} (${pm?.in_minutes || 0}/${policy.in_window_min} min)` : "no scale-in threshold"}</div>
      {have ? (
        <ResponsiveContainer width="100%" height={110}>
          <LineChart data={data} margin={{ top: 6, right: 6, bottom: 0, left: -18 }}>
            <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
            <XAxis dataKey="label" tick={AX} interval="preserveStartEnd" minTickGap={24} />
            <YAxis tick={AX} domain={[0, ymax]} allowDecimals={false} tickFormatter={(v) => String(Math.round(v))} />
            <Tooltip contentStyle={TIP} formatter={(v) => fmtv(v, meta.unit)} />
            {th.out != null && <ReferenceLine y={th.out} stroke="var(--danger)" strokeDasharray="4 3" />}
            {th.in != null && <ReferenceLine y={th.in} stroke="var(--success)" strokeDasharray="4 3" />}
            <Line type="monotone" dataKey="v" name={meta.label} stroke="var(--accent)" dot={false} strokeWidth={2} connectNulls={false} isAnimationActive={false} />
          </LineChart>
        </ResponsiveContainer>) : <div className="wsc-nodata">no samples in the last hour</div>}
    </div>
  );
}

function MetricsCard({ data }) {
  const series = data.series || [];
  const any = series.some((p) => data.metrics_meta.some((m) => p[m.key] != null));
  return (
    <div className="cs-card">
      <div className="cs-row"><div><h3>Live metrics vs thresholds</h3>
        <span className="cs-sub">Last hour, per minute, over the nodes that are not draining. Red dashed line: scale out; green: scale in.</span></div></div>
      {!any && <div className="cs-empty">No load samples from this group's nodes in the last hour. Gateways 8.9 or newer report CPU, memory, connections and
        requests/s every ~10 s (update older ones with update-gateway.sh); the upstream p95 comes from the traffic rollups once sites receive requests.</div>}
      {any && <div className="wsc-metrics">{data.metrics_meta.map((m) => (
        <MetricChart key={m.key} meta={m} series={series} pm={data.evaluation.per_metric?.[m.key]} policy={data.policy} />))}</div>}
    </div>
  );
}

/* ── nodes ──────────────────────────────────────────────────────────────────── */
function NodesCard({ data }) {
  return (
    <div className="cs-card">
      <div className="cs-row"><div><h3><LuServer aria-hidden="true" /> Nodes</h3>
        <span className="cs-sub">Only nodes RADIS created in Oracle Cloud are removed{data.policy.scale_in_scope === "autoscaled" ? " automatically - and only the ones the autoscaler created" : ""}.
          {data.policy.protect_manual ? " The group never scales in below its manual nodes." : ""}</span></div></div>
      <div className="cs-table-wrap">
        <table className="cs-table wsc-nodes">
          <thead><tr><th>Node</th><th>Origin</th><th>State</th><th>Load</th><th>Node job</th></tr></thead>
          <tbody>
            {data.nodes.map((n) => (
              <tr key={n.id}>
                <td><b>{n.name}</b>{n.private_ip && <div className="cs-sub wo-mono">{n.private_ip}</div>}</td>
                <td><span className={`wo-pill ${ORIGIN_TONE[n.origin]}`}>{n.role}</span></td>
                <td><span className={`wo-pill ${n.online ? (n.drain ? "wo-warn" : "wo-ok") : "wo-bad"}`}>{n.online ? (n.drain ? "draining" : "online") : n.status === "pending" ? "never connected" : "offline"}</span></td>
                <td className="cs-sub">{n.load?.ts ? <>{fmtv(n.load.cpu_pct, "%")} CPU · {n.load.connections ?? "-"} conn · {fmtv(n.load.rps)} req/s
                  <div>{n.load.fresh ? `reported ${formatAgo(n.load.ts)}` : `stale (${formatAgo(n.load.ts)})`}</div></> : "no load report"}</td>
                <td className="cs-sub">{n.job_id ? `#${n.job_id} ${n.job_state}` : "-"}</td>
              </tr>))}
            {data.nodes.length === 0 && <tr><td colSpan={5}><div className="cs-empty">No node in this group yet - WAF → Admin → Add node.</div></td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  );
}

/* ── policy ─────────────────────────────────────────────────────────────────── */
function PolicySummary({ data, onEdit }) {
  const p = data.policy;
  const th = data.metrics_meta.filter((m) => p.metrics?.[m.key]?.out != null || p.metrics?.[m.key]?.in != null);
  return (
    <div className="cs-card">
      <div className="cs-row"><div><h3>Policy</h3>
        <span className="cs-sub">{data.saved ? `Saved${data.updated_by ? ` by ${data.updated_by}` : ""}${data.updated_at ? ` ${formatAgo(data.updated_at)}` : ""}` : "Not saved yet - these are the defaults."}</span></div>
        <div className="wo-actions"><button type="button" className="cs-btn cs-btn-primary" onClick={onEdit}><LuPencil aria-hidden="true" /> Edit policy</button></div></div>
      <dl className="wsc-dl">
        <dt>Mode</dt><dd>{p.enabled ? MODE_LABEL[p.mode] : "Disabled"}{p.enabled && p.mode === "automatic" && data.effective_mode !== "automatic" ? " (acts as recommend only: no OCI load balancer)" : ""}</dd>
        <dt>Nodes</dt><dd>min {p.min_nodes} · max {p.max_nodes} · step +{p.step_out} / -{p.step_in}</dd>
        <dt>Scale out</dt><dd>when ANY threshold holds for {p.out_window_min} min · cooldown {p.cooldown_out_min} min</dd>
        <dt>Scale in</dt><dd>when ALL scale-in thresholds hold for {p.in_window_min} min · cooldown {p.cooldown_in_min} min</dd>
        <dt>Thresholds</dt><dd>{th.length ? th.map((m) => `${m.label}: ${p.metrics[m.key].out != null ? `out ${fmtv(p.metrics[m.key].out, m.unit)}` : "-"} / ${p.metrics[m.key].in != null ? `in ${fmtv(p.metrics[m.key].in, m.unit)}` : "-"}`).join("; ") : "none"}</dd>
        <dt>Schedules</dt><dd>{p.schedules.length ? p.schedules.map((s, i) => <div key={i}>{s.days.map((x) => DAYS[x]).join(",")} {s.start}-{s.end}: min {s.min_nodes}</div>) : "none"}{p.schedules.length ? <div className="cs-sub">time zone {p.timezone}</div> : null}</dd>
        <dt>Limits</dt><dd>{p.max_changes_per_hour} node change(s) per hour · {p.protect_manual ? "manual nodes protected" : "manual nodes not counted in the floor"}</dd>
        <dt>Scale-in</dt><dd>{p.scale_in_pick === "newest" ? "newest" : "least loaded"} {p.scale_in_scope === "autoscaled" ? "autoscaler-created" : "RADIS-created"} node · drained at {"<="} {p.drain_connections} connection(s) or after {p.drain_timeout_s} s</dd>
        <dt>Warm pool</dt><dd>{p.warm_pool ? <>{p.warm_pool} stopped standby node(s) — a scale-out starts one in about a minute and a half instead of creating a VM (5-7 min)
          {data.pool && <span className="cs-sub"> · now: {data.pool.standby || 0} standby{data.pool.building ? `, ${data.pool.building} being built` : ""}{data.pool.parking ? `, ${data.pool.parking} stopping` : ""}{data.pool.waking ? `, ${data.pool.waking} starting` : ""}</span>}</>
          : "off — every scale-out creates a new VM"}</dd>
      </dl>
    </div>
  );
}

const toForm = (p) => ({ warm_pool: 0, ...p, metrics: Object.fromEntries(Object.entries(p.metrics || {}).map(([k, v]) => [k, { out: v.out ?? "", in: v.in ?? "" }])),
  schedules: (p.schedules || []).map((s) => ({ ...s, days: [...s.days] })), account_id: p.account_id ?? "" });
const num = (v) => (v === "" || v == null ? null : Number(v));
export function policyBody(f) {
  return { enabled: !!f.enabled, mode: f.mode, min_nodes: Number(f.min_nodes), max_nodes: Number(f.max_nodes),
    metrics: Object.fromEntries(Object.entries(f.metrics).map(([k, v]) => [k, { out: num(v.out), in: num(v.in) }])),
    out_window_min: Number(f.out_window_min), in_window_min: Number(f.in_window_min), step_out: Number(f.step_out), step_in: Number(f.step_in),
    cooldown_out_min: Number(f.cooldown_out_min), cooldown_in_min: Number(f.cooldown_in_min),
    schedules: f.schedules.map((s) => ({ days: s.days, start: s.start, end: s.end, min_nodes: Number(s.min_nodes) })),
    timezone: f.timezone.trim() || "UTC", max_changes_per_hour: Number(f.max_changes_per_hour), protect_manual: !!f.protect_manual,
    scale_in_scope: f.scale_in_scope, scale_in_pick: f.scale_in_pick, drain_timeout_s: Number(f.drain_timeout_s),
    drain_connections: Number(f.drain_connections), account_id: num(f.account_id), warm_pool: Number(f.warm_pool || 0) };
}
export function clientCheck(f) {
  if (Number(f.min_nodes) > Number(f.max_nodes)) return "Minimum nodes must not exceed maximum nodes.";
  for (const [k, v] of Object.entries(f.metrics)) {
    if (v.out !== "" && v.in !== "" && Number(v.in) >= Number(v.out)) return `${k}: the scale-in threshold must be below the scale-out threshold.`;
  }
  for (const s of f.schedules) {
    if (!s.days.length) return "Every schedule needs at least one day.";
    if (s.start === s.end) return "A schedule's start and end must differ.";
  }
  return null;
}

function PolicyEditor({ data, groupId, onSaved, onClose }) {
  const [f, setF] = useState(() => toForm(data.policy));
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const set = (patch) => setF((x) => ({ ...x, ...patch }));
  const setM = (k, side, v) => setF((x) => ({ ...x, metrics: { ...x.metrics, [k]: { ...x.metrics[k], [side]: v } } }));
  const setS = (i, patch) => setF((x) => ({ ...x, schedules: x.schedules.map((s, j) => (j === i ? { ...s, ...patch } : s)) }));
  const save = async (e) => {
    e.preventDefault();
    const c = clientCheck(f);
    if (c) { setError(c); return; }
    setBusy(true); setError(null);
    try { const r = await api.put(`/waf/autoscale/groups/${groupId}/policy`, policyBody(f), Q); onSaved(r.data?.message || "scaling policy saved"); }
    catch (er) { setError(errText(er)); } finally { setBusy(false); }
  };
  const nf = (key, label, min, max, hint) => (
    <div className="cs-field"><label htmlFor={`sp-${key}`}>{label}</label>
      <input id={`sp-${key}`} type="number" min={min} max={max} value={f[key]} onChange={(e) => set({ [key]: e.target.value })} />
      {hint && <span className="wo-hint">{hint}</span>}</div>);
  return (
    <Drawer className="wo-drawer" label="Scaling policy" onClose={onClose} closeOnScrim={false} width="xl">
      <form className="wo-form" onSubmit={save} aria-label="Scaling policy">
        <h2>Scaling policy - {data.group.name}</h2>
        {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
        <label className="wo-check"><input type="checkbox" checked={f.enabled} onChange={(e) => set({ enabled: e.target.checked })} /> Enable the policy</label>
        <div className="cs-field"><label>Mode</label>
          <div className="wo-seg" role="radiogroup" aria-label="Mode">
            {["off", "recommend", "automatic"].map((m) => <button key={m} type="button" role="radio" aria-checked={f.mode === m} className={f.mode === m ? "on" : ""}
              onClick={() => set({ mode: m })}>{MODE_LABEL[m]}</button>)}</div>
          <span className="wo-hint">{f.mode === "automatic" ? (data.oci.is_oci
            ? "RADIS creates and terminates Oracle Cloud nodes itself. Every node it creates is billed by Oracle until it is terminated."
            : "This group has no OCI Network Load Balancer: RADIS can only recommend (with the install command).")
            : f.mode === "recommend" ? "Decisions are recorded and raised as WAF-AUTOSCALE-RECOMMEND; nothing changes. The safe way to test thresholds." : "Nothing is evaluated."}</span></div>
        <div className="wo-grid3">{nf("min_nodes", "Minimum nodes", 1, 32)}{nf("max_nodes", "Maximum nodes", 1, 32)}{nf("max_changes_per_hour", "Max node changes per hour", 1, 32)}</div>
        <div className="cs-field"><label>Thresholds</label>
          <div className="cs-table-wrap"><table className="cs-table wsc-th">
            <thead><tr><th>Metric</th><th>Scale out at or above</th><th>Scale in at or below</th></tr></thead>
            <tbody>{data.metrics_meta.map((m) => (
              <tr key={m.key}><td>{m.label}{m.unit ? ` (${m.unit})` : ""}</td>
                <td><input aria-label={`${m.label} scale out`} type="number" min="0" step="any" value={f.metrics[m.key]?.out ?? ""} placeholder="off" onChange={(e) => setM(m.key, "out", e.target.value)} /></td>
                <td><input aria-label={`${m.label} scale in`} type="number" min="0" step="any" value={f.metrics[m.key]?.in ?? ""} placeholder="off" onChange={(e) => setM(m.key, "in", e.target.value)} /></td></tr>))}</tbody>
          </table></div>
          <span className="wo-hint">Scale out when ANY scale-out threshold holds for the whole out window; scale in when ALL set scale-in thresholds hold for the whole in window. Empty = off.</span></div>
        <div className="wo-grid3">
          {nf("out_window_min", "Out window (min)", 1, 60)}{nf("cooldown_out_min", "Out cooldown (min)", 1, 1440)}
          <div className="cs-field"><label htmlFor="sp-step_out">Scale-out step</label>
            <select id="sp-step_out" value={f.step_out} onChange={(e) => set({ step_out: e.target.value })}><option value={1}>+1 node</option><option value={2}>+2 nodes</option></select></div>
          {nf("in_window_min", "In window (min)", 1, 60)}{nf("cooldown_in_min", "In cooldown (min)", 1, 1440)}
          <div className="cs-field"><label htmlFor="sp-step_in">Scale-in step</label>
            <select id="sp-step_in" value={f.step_in} onChange={(e) => set({ step_in: e.target.value })}><option value={1}>-1 node</option></select></div>
        </div>
        <div className="cs-field"><label>Scheduled minimums</label>
          {f.schedules.map((s, i) => (
            <div key={i} className="wsc-sched" role="group" aria-label={`schedule ${i + 1}`}>
              <div className="wsc-days">{DAYS.map((d, k) => (
                <label key={d} className="wo-check"><input type="checkbox" checked={s.days.includes(k)}
                  onChange={() => setS(i, { days: s.days.includes(k) ? s.days.filter((x) => x !== k) : [...s.days, k].sort() })} />{d}</label>))}</div>
              <input aria-label={`schedule ${i + 1} start`} type="time" value={s.start} onChange={(e) => setS(i, { start: e.target.value })} />
              <input aria-label={`schedule ${i + 1} end`} type="time" value={s.end} onChange={(e) => setS(i, { end: e.target.value })} />
              <input aria-label={`schedule ${i + 1} minimum nodes`} type="number" min="1" max="32" value={s.min_nodes} onChange={(e) => setS(i, { min_nodes: e.target.value })} />
              <button type="button" className="cs-btn" aria-label={`remove schedule ${i + 1}`} onClick={() => set({ schedules: f.schedules.filter((_, j) => j !== i) })}><LuTrash2 aria-hidden="true" /></button>
            </div>))}
          <button type="button" className="cs-btn" onClick={() => set({ schedules: [...f.schedules, { days: [0, 1, 2, 3, 4], start: "09:00", end: "19:00", min_nodes: Math.max(Number(f.min_nodes) || 1, 2) }] })}>
            <LuPlus aria-hidden="true" /> Add schedule</button>
          <span className="wo-hint">An end before the start runs past midnight. Times are in the time zone below (daylight saving follows the local clock).</span></div>
        <div className="wo-grid3">
          <div className="cs-field"><label htmlFor="sp-tz">Time zone</label>
            <input id="sp-tz" list="sp-tz-list" value={f.timezone} onChange={(e) => set({ timezone: e.target.value })} />
            <datalist id="sp-tz-list">{(data.timezones_hint || []).map((t) => <option key={t} value={t} />)}</datalist></div>
          <div className="cs-field"><label htmlFor="sp-pick">Scale-in removes</label>
            <select id="sp-pick" value={f.scale_in_pick} onChange={(e) => set({ scale_in_pick: e.target.value })}><option value="newest">the newest node</option><option value="least_loaded">the least loaded node</option></select></div>
          <div className="cs-field"><label htmlFor="sp-scope">Removable nodes</label>
            <select id="sp-scope" value={f.scale_in_scope} onChange={(e) => set({ scale_in_scope: e.target.value })}>
              <option value="autoscaled">created by the autoscaler</option><option value="guardlynx">any RADIS-created Oracle Cloud node</option></select></div>
          {nf("drain_timeout_s", "Drain timeout (s)", 30, 3600)}{nf("drain_connections", "Drained at connections", 0, 1000, "nginx counts its own status probe: 1 means idle")}
          {nf("warm_pool", "Warm pool (standby nodes)", 0, 10, "Stopped, ready nodes: a scale-out starts one in about 1.5 min. Oracle bills only their boot volumes while stopped. 0 = off")}
        </div>
        <label className="wo-check"><input type="checkbox" checked={f.protect_manual} onChange={(e) => set({ protect_manual: e.target.checked })} /> Never scale in below the nodes RADIS did not create</label>
        <div className="wo-actions">
          <button type="submit" className="cs-btn cs-btn-primary" disabled={busy}>Save</button>
          <button type="button" className="cs-btn" onClick={onClose}>Cancel</button>
        </div>
      </form>
    </Drawer>
  );
}

/* ── history ────────────────────────────────────────────────────────────────── */
function ActionRow({ a, onOpen }) {
  return (
    <div className={`cl-job ${a.state === "failed" ? "failed" : ""}`} role="group" aria-label={`action ${a.id}`}>
      <div className="cl-job-head"><b>#{a.id} scale-{a.direction} by {a.count}{a.nodes_before != null ? ` (${a.nodes_before} → ${a.nodes_target})` : ""}</b>
        <span className="wo-pill">{a.kind === "recommend" ? "recommendation" : a.kind}</span>
        <span className={`wo-pill ${STATE_TONE[a.state] || ""}`}>{a.state}</span>
        <span className="cs-sub">{formatDateTime(a.created_at, { mode: "short" })}{a.elapsed_s != null && a.kind !== "recommend" ? ` · ${dur(a.elapsed_s)}` : ""}</span></div>
      {a.kind !== "recommend" && <Steps steps={a.steps} />}
      {a.reasons?.length > 0 && <div className="cs-sub wo-wrap">{a.reasons.join("; ")}</div>}
      {a.gateway_names?.length > 0 && <div className="cs-sub">node(s): {a.gateway_names.join(", ")}</div>}
      {a.error && <div className="cl-error" role="alert">{a.error}</div>}
      <div className="wo-actions"><button type="button" className="cs-btn" onClick={() => onOpen(a.id)}><LuHistory aria-hidden="true" /> Step log</button></div>
    </div>
  );
}

function ActionDrawer({ id, onClose }) {
  const [a, setA] = useState(null);
  const [error, setError] = useState(null);
  useEffect(() => {
    let live = true;
    const load = async () => {
      try { const r = await api.get(`/waf/autoscale/actions/${id}`, Q); if (live) { setA(r.data?.data); setError(null); } } catch (e) { if (live) setError(errText(e)); }
    };
    load();
    const t = setInterval(load, REFRESH_MS);
    return () => { live = false; clearInterval(t); };
  }, [id]);
  return (
    <Drawer className="wo-drawer" title={`Scaling action #${id}`} subtitle={a ? `${a.group_name} · scale-${a.direction} by ${a.count} · ${a.state}` : ""} onClose={onClose} width="xl">
      {error && <div className="cs-msg cs-msg-err">{error}</div>}
      {a && (<>
        {a.kind !== "recommend" && <Steps steps={a.steps} />}
        {a.reasons?.length > 0 && <p className="wo-hint">{a.reasons.join("; ")}</p>}
        {a.metrics && Object.values(a.metrics).some((v) => v != null) && <p className="wo-hint">At the decision: {Object.entries(a.metrics).filter(([, v]) => v != null).map(([k, v]) => `${k} ${fmtv(v)}`).join(" · ")}</p>}
        {a.advice && <pre className="wo-pre">{a.advice}</pre>}
        {a.error && <div className="cl-error" role="alert">{a.error}</div>}
        <ul className="cl-timeline" aria-label={`step log ${a.id}`}>{[...(a.timeline || [])].reverse().map((t, i) => (
          <li key={`${t.ts}-${i}`} className={t.ok === false ? "bad" : ""}><time>{formatDateTime(t.ts, { mode: "short" })}</time>
            <span>{t.message}{t.repeat ? ` (x${t.repeat})` : ""}</span></li>))}</ul>
      </>)}
    </Drawer>
  );
}

function HistoryTab({ groupId, onOpen }) {
  const [f, setF] = useUrlFilters({ skind: "", sstate: "", spage: 1 });
  const [d, setD] = useState(null);
  const [error, setError] = useState(null);
  const load = useCallback(async () => {
    try {
      const r = await api.get(`/waf/autoscale/groups/${groupId}/actions`, { ...Q, params: { kind: f.skind || undefined, state: f.sstate || undefined, limit: 25, offset: (f.spage - 1) * 25 } });
      setD(r.data?.data); setError(null);
    } catch (e) { setError(errText(e)); }
  }, [groupId, f.skind, f.sstate, f.spage]);
  useEffect(() => { load(); const t = setInterval(load, REFRESH_MS); return () => clearInterval(t); }, [load]);
  const pages = d ? Math.max(1, Math.ceil(d.total / 25)) : 1;
  return (
    <div className="cs-card">
      <div className="cs-row"><div><h3><LuHistory aria-hidden="true" /> Scaling history</h3><span className="cs-sub">{d ? `${d.total} action(s) and recommendation(s)` : ""}</span></div>
        <div className="wo-actions">
          <select aria-label="Kind" value={f.skind} onChange={(e) => setF({ skind: e.target.value, spage: 1 })}>
            <option value="">every kind</option><option value="automatic">automatic</option><option value="manual">console</option><option value="recommend">recommendations</option></select>
          <select aria-label="State" value={f.sstate} onChange={(e) => setF({ sstate: e.target.value, spage: 1 })}>
            <option value="">every state</option><option value="running">running</option><option value="succeeded">succeeded</option><option value="failed">failed</option><option value="recommended">recommended</option></select>
        </div></div>
      {error && <div className="cs-msg cs-msg-err">{error}</div>}
      {d && d.items.length === 0 && <div className="cs-empty">No scaling action yet. With the policy in Recommend only, every decision is recorded here (and raised as
        WAF-AUTOSCALE-RECOMMEND); in Automatic mode and with Scale out / in now, every step is logged.</div>}
      <div className="cl-jobs">{(d?.items || []).map((a) => <ActionRow key={a.id} a={a} onOpen={onOpen} />)}</div>
      {pages > 1 && <div className="wo-actions"><button type="button" className="cs-btn" disabled={f.spage <= 1} onClick={() => setF({ spage: f.spage - 1 })}>Previous</button>
        <span className="cs-sub">page {f.spage} of {pages}</span>
        <button type="button" className="cs-btn" disabled={f.spage >= pages} onClick={() => setF({ spage: f.spage + 1 })}>Next</button></div>}
    </div>
  );
}

/* ── the page ───────────────────────────────────────────────────────────────── */
export default function WafAutoscale({ route }) {
  const { groupId, close, tab, setTab, actionId, setAction } = route;
  const [d, setD] = useState(null);
  const [error, setError] = useState(null);
  const [msg, setMsg] = useState(null);
  const [confirm, setConfirm] = useState(null);
  const [edit, setEdit] = useState(false);
  const [busy, setBusy] = useState(false);
  const [outCount, setOutCount] = useState(1);
  const [inNode, setInNode] = useState("");

  const load = useCallback(async () => {
    try { const r = await api.get(`/waf/autoscale/groups/${groupId}`, Q); setD(r.data?.data); setError(null); }
    catch (e) { setError(errText(e)); }
  }, [groupId]);
  useEffect(() => { load(); const t = setInterval(load, REFRESH_MS); return () => clearInterval(t); }, [load]);

  const act = async (fn) => {
    setBusy(true);
    try { const r = await fn(); setMsg(r?.data?.message); setError(null); setConfirm(null); load(); }
    catch (e) { setError(errText(e)); setConfirm(null); } finally { setBusy(false); }
  };
  const onScale = (dir) => {
    if (dir === "out") {
      setConfirm({ kind: "out" });
    } else {
      setInNode(d.removable[0] ? String(d.removable[0].id) : "");
      setConfirm({ kind: "in" });
    }
  };
  const onPause = (paused) => (paused
    ? setConfirm({ kind: "pause" })
    : act(() => api.post(`/waf/autoscale/groups/${groupId}/pause`, { paused: false }, Q)));

  if (!d) {
    return (
      <div className="wt-page wsc-page">
        <BackButton onBack={close} label="HA groups" />
        {error ? <div className="cs-msg cs-msg-err">{error}</div> : <div className="cs-empty">Loading scaling of the group…</div>}
      </div>);
  }
  return (
    <div className="wt-page wsc-page">
      <div className="wsc-head">
        <BackButton onBack={close} label="HA groups" />
        <div className="wsc-title"><h2>{d.group.name}</h2>
          <span className={`wo-pill ${MODE_TONE[d.effective_mode] || ""}`}>{d.policy.enabled ? MODE_LABEL[d.effective_mode] : "Disabled"}</span>
          {d.paused && <span className="wo-pill wo-warn">paused</span>}
          {d.running && <span className="wo-pill wo-info">action #{d.running.id} running</span>}</div>
        <button type="button" className="cs-btn" onClick={load}><LuRefreshCw aria-hidden="true" /> Refresh</button>
      </div>
      <div className="wf-tabs" role="tablist" aria-label="Group">
        <button type="button" role="tab" aria-selected={tab === "scaling"} className={`wf-tab ${tab === "scaling" ? "active" : ""}`} onClick={() => setTab("scaling")}><LuScale aria-hidden="true" /> Scaling</button>
        <button type="button" role="tab" aria-selected={tab === "history"} className={`wf-tab ${tab === "history" ? "active" : ""}`} onClick={() => setTab("history")}><LuHistory aria-hidden="true" /> History</button>
        <button type="button" role="tab" aria-selected={tab === "frontdoor"} className={`wf-tab ${tab === "frontdoor" ? "active" : ""}`} onClick={() => setTab("frontdoor")}><LuCloud aria-hidden="true" /> Front door &amp; clouds</button>
      </div>
      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
      {confirm?.kind === "out" && <div className="wv-confirm" role="alertdialog" aria-label="Confirm">
        <span>Create {outCount} {d.oci.provider_label || "Oracle Cloud"} node(s) in {d.group.name} now ({d.oci.shape || d.oci.template || "template"}, billed by the cloud until removed)? They join the load balancer once their gateway serves the group's sites.</span>
        <select aria-label="Nodes to add" value={outCount} onChange={(e) => setOutCount(Number(e.target.value))}><option value={1}>+1</option><option value={2}>+2</option></select>
        <button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={() => act(() => api.post(`/waf/autoscale/groups/${groupId}/scale-out`, { count: outCount, confirm: true }, Q))}>Scale out</button>
        <button type="button" className="cs-btn" onClick={() => setConfirm(null)}>Cancel</button></div>}
      {confirm?.kind === "in" && <div className="wv-confirm" role="alertdialog" aria-label="Confirm">
        <span>Remove a node from {d.group.name}? It is drained in the load balancer (no new connections), then its VM is terminated with its boot volume and the gateway is unregistered.</span>
        <select aria-label="Node to remove" value={inNode} onChange={(e) => setInNode(e.target.value)}>
          {d.removable.map((n) => <option key={n.id} value={n.id}>{n.name} ({n.origin === "autoscaler" ? "autoscaler" : "console"})</option>)}</select>
        <button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={() => act(() => api.post(`/waf/autoscale/groups/${groupId}/scale-in`, { gateway_id: Number(inNode) || null, confirm: true }, Q))}>Scale in</button>
        <button type="button" className="cs-btn" onClick={() => setConfirm(null)}>Cancel</button></div>}
      {confirm?.kind === "pause" && <Confirm text={`Pause automatic scaling of ${d.group.name}? A running action finishes; nothing new starts automatically until you resume (recommendations continue).`}
        action="Pause" danger={false} busy={busy} onNo={() => setConfirm(null)} onYes={() => act(() => api.post(`/waf/autoscale/groups/${groupId}/pause`, { paused: true }, Q))} />}
      {d.loop?.last_error && <div className="cs-msg wv-warn">The autoscaling loop reported an error: {d.loop.last_error}</div>}

      {tab === "frontdoor" && <WafFrontDoor groupId={groupId} />}
      {tab === "scaling" && (<>
        <NowCard data={d} onScale={onScale} onPause={onPause} busy={busy} />
        <MetricsCard data={d} />
        <NodesCard data={d} />
        <PolicySummary data={d} onEdit={() => setEdit(true)} />
        {d.recent?.length > 0 && <div className="cs-card"><div className="cs-row"><h3>Latest actions</h3>
          <button type="button" className="cs-btn" onClick={() => setTab("history")}>All history</button></div>
          <div className="cl-jobs">{d.recent.slice(0, 3).map((a) => <ActionRow key={a.id} a={a} onOpen={setAction} />)}</div></div>}
      </>)}
      {tab === "history" && <HistoryTab groupId={groupId} onOpen={setAction} />}
      {edit && <PolicyEditor data={d} groupId={groupId} onClose={() => setEdit(false)} onSaved={(m) => { setEdit(false); setMsg(m); load(); }} />}
      {actionId > 0 && <ActionDrawer id={actionId} onClose={() => setAction(0)} />}
    </div>
  );
}
