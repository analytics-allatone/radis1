import React, { useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { LineChart, Line, ResponsiveContainer, Tooltip, XAxis, YAxis, CartesianGrid, Legend } from "recharts";
import { LuArrowLeftRight, LuTrash2, LuPencil } from "react-icons/lu";

import api from "../api/api";
import { errorText } from "./dbHealthFormat";
import "./DbReplication.css";

export const STATE = { ok: ["healthy", "ok"], warn: ["warning", "warn"], crit: ["broken / lagging", "bad"], unknown: ["no data", "unknown"], disabled: ["disabled", "unknown"] };
export const ENGINES = [["oracle", "Oracle Data Guard"], ["postgresql", "PostgreSQL streaming replication"], ["mysql", "MySQL replication"], ["mariadb", "MariaDB replication"]];

export function fmtLag(s) {
  if (s == null || Number.isNaN(Number(s))) return "—";
  const v = Number(s);
  if (v < 1) return `${Math.round(v * 1000)} ms`;
  if (v < 120) return `${v.toFixed(v < 10 ? 1 : 0)} s`;
  if (v < 7200) return `${Math.round(v / 60)} min`;
  return `${(v / 3600).toFixed(1)} h`;
}
export const fmtAt = (iso) => (iso ? new Date(iso).toLocaleString("en-IN") : "—");
export const dbLink = (a, e, s) => `/app/db-health?agent=${encodeURIComponent(a)}&engine=${encodeURIComponent(e || "")}&service=${encodeURIComponent(s)}&view=replication`;

function RoleBadge({ role }) {
  return <span className={`rp-role rp-role-${role || "none"}`}>{role || "no sample"}</span>;
}

/** One side of a pair (or a standalone instance): role, lag, apply state, errors. */
export function SideCard({ side, label, engine }) {
  const d = side.detail || {};
  const mode = d.mode || {};
  return (
    <article className={`rp-side rp-side-${side.health || "unknown"}`} aria-label={`${label} ${side.service_name}`}>
      <header>
        <span className="rp-side-label">{label}</span>
        <RoleBadge role={side.role} />
        <strong>{side.service_name}</strong>
        <span className="rp-sub">on {side.agent_name}</span>
        <Link className="apm-link rp-sub" to={dbLink(side.agent_name, engine || side.engine, side.service_name)}>open</Link>
      </header>
      {side.reason && <div className="rp-reason">{side.reason}</div>}
      {side.role && (
        <dl className="rp-kv">
          <dt>Apply lag</dt><dd>{fmtLag(side.apply_lag_s)}</dd>
          <dt>Transport lag</dt><dd>{fmtLag(side.transport_lag_s)}</dd>
          {side.lag_bytes != null && <><dt>Lag bytes</dt><dd>{Math.round(side.lag_bytes).toLocaleString("en-IN")}</dd></>}
          <dt>Apply</dt><dd>{side.apply_running == null ? "—" : side.apply_running ? "running" : "STOPPED"}</dd>
          <dt>Transport</dt><dd>{side.transport_running == null ? "—" : side.transport_running ? "running" : "DOWN"}</dd>
          <dt>Gap</dt><dd>{side.gap ? `YES — ${d.gap_detail || ""}` : "none"}</dd>
          {side.switchover_status && <><dt>Switchover status</dt><dd>{side.switchover_status}</dd></>}
          {mode.protection_mode && <><dt>Protection</dt><dd>{mode.protection_mode}{mode.protection_level ? ` (${mode.protection_level})` : ""}</dd></>}
          {mode.open_mode && <><dt>Open mode</dt><dd>{mode.open_mode}</dd></>}
          {mode.mrp_status && <><dt>MRP</dt><dd>{mode.mrp_status}</dd></>}
          {mode.wal_receiver_status && <><dt>WAL receiver</dt><dd>{mode.wal_receiver_status}{mode.sender_host ? ` from ${mode.sender_host}` : ""}</dd></>}
          {mode.io_state && <><dt>IO thread</dt><dd>{mode.io_state}</dd></>}
          {mode.sql_state && <><dt>SQL thread</dt><dd>{mode.sql_state}</dd></>}
          {d.last_applied && <><dt>Last applied</dt><dd className="rp-mono">{d.last_applied}</dd></>}
          {d.last_received && <><dt>Last received</dt><dd className="rp-mono">{d.last_received}</dd></>}
          <dt>Sample</dt><dd>{fmtAt(side.last_sample)}{side.stale ? " (stale)" : ""}</dd>
        </dl>
      )}
      {(side.errors || []).length > 0 && <ul className="rp-errors">{side.errors.map((e) => <li key={e}>{e}</li>)}</ul>}
      {(d.peers || []).length > 0 && (
        <div className="rp-peers">{d.peers.map((p, i) => (
          <span key={i} className="rp-peer">{p.name} · {p.state || "?"}{p.lag_s != null ? ` · lag ${fmtLag(p.lag_s)}` : ""}{p.error ? ` · ${p.error}` : ""}</span>))}</div>
      )}
      {mode.note && <p className="rp-sub">{mode.note}</p>}
    </article>
  );
}

export function LagChart({ pairId, hours = 24 }) {
  const [h, setH] = useState(null);
  useEffect(() => {
    api.get(`/db/replication/pairs/${pairId}/history`, { params: { hours }, skipGlobalLoader: true })
      .then((r) => setH(r.data?.data)).catch(() => setH(null));
  }, [pairId, hours]);
  const data = useMemo(() => {
    if (!h) return [];
    const by = {};
    (h.primary || []).forEach((p) => { by[p.t] = { ...(by[p.t] || { t: p.t }), primary: p.apply_lag_s, pGap: p.gap }; });
    (h.standby || []).forEach((p) => { by[p.t] = { ...(by[p.t] || { t: p.t }), standby: p.apply_lag_s, transport: p.transport_lag_s, sGap: p.gap, health: p.health }; });
    return Object.values(by).sort((a, b) => (a.t < b.t ? -1 : 1));
  }, [h]);
  if (!h) return null;
  if (!data.some((d) => d.standby != null || d.primary != null)) return <div className="rp-sub">No lag samples in the last {hours} h.</div>;
  return (
    <div className="rp-chart" role="img" aria-label="Apply lag over time">
      <ResponsiveContainer width="100%" height={200}>
        <LineChart data={data} margin={{ top: 8, right: 12, bottom: 0, left: 0 }}>
          <CartesianGrid stroke="var(--border)" strokeDasharray="3 3" />
          <XAxis dataKey="t" tickFormatter={(t) => new Date(t).toLocaleTimeString("en-IN", { hour: "2-digit", minute: "2-digit" })} tick={{ fontSize: 11 }} stroke="var(--muted)" />
          <YAxis tickFormatter={(v) => fmtLag(v)} tick={{ fontSize: 11 }} stroke="var(--muted)" width={64} />
          <Tooltip contentStyle={{ fontSize: 12, background: "var(--surface)", border: "1px solid var(--border-strong)", borderRadius: 6, color: "var(--text)" }}
            labelFormatter={(l) => fmtAt(l)} formatter={(v, n) => [fmtLag(v), n]} />
          <Legend wrapperStyle={{ fontSize: 12 }} />
          <Line type="monotone" dataKey="standby" name="apply lag (standby)" stroke="var(--accent)" dot={false} strokeWidth={2} connectNulls isAnimationActive={false} />
          <Line type="monotone" dataKey="transport" name="transport lag" stroke="var(--warning)" dot={false} strokeWidth={1.5} connectNulls isAnimationActive={false} />
          <Line type="monotone" dataKey="primary" name="lag seen by primary" stroke="var(--muted)" dot={false} strokeDasharray="4 3" connectNulls isAnimationActive={false} />
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}

export function PairCard({ p, onEdit, onDelete, hours }) {
  const [lbl, tone] = STATE[p.state] || [p.state, "unknown"];
  return (
    <section className={`rp-pair rp-pair-${tone}`} aria-label={`DR pair ${p.name}`}>
      <header className="rp-pair-head">
        <div>
          <h3><LuArrowLeftRight aria-hidden="true" /> {p.name} <span className={`rt-health rt-health-${tone === "unknown" ? "warn" : tone}`}>{lbl}</span></h3>
          <span className="rp-sub">{(ENGINES.find(([k]) => k === p.engine) || [])[1] || p.engine} · warn ≥ {fmtLag(p.lag_warn_s)} · critical ≥ {fmtLag(p.lag_crit_s)}
            {p.current_primary ? ` · primary now: ${p.current_primary.service_name} on ${p.current_primary.agent_name}` : ""}</span>
        </div>
        {(onEdit || onDelete) && <div className="rp-pair-actions">
          {onEdit && <button type="button" className="cs-btn" onClick={() => onEdit(p)}><LuPencil aria-hidden="true" /> Edit</button>}
          {onDelete && <button type="button" className="cs-btn cs-btn-danger" onClick={() => onDelete(p)}><LuTrash2 aria-hidden="true" /> Delete</button>}
        </div>}
      </header>
      {p.reasons?.length > 0 && <ul className="rp-reasons">{p.reasons.map((r) => <li key={r}>{r}</li>)}</ul>}
      <div className="rp-sides">
        <SideCard side={p.primary} label="Primary (configured)" engine={p.engine} />
        <SideCard side={p.standby} label="Standby / DR (configured)" engine={p.engine} />
      </div>
      <div className="rp-meta">
        <span>Last role change: {p.last_role_change ? `${p.last_role_change.from} → ${p.last_role_change.to} at ${fmtAt(p.last_role_change.at)}` : "none seen in the samples"}</span>
        <span>Last switchover status: {p.last_switchover_status || "—"}</span>
      </div>
      <LagChart pairId={p.id} hours={hours} />
    </section>
  );
}

/** Add / edit form for a pair (explicit Save / Cancel). */
export function PairForm({ initial, candidates, onSave, onCancel, busy, error }) {
  const [f, setF] = useState(() => ({ name: "", engine: "postgresql", primary_agent: "", primary_service: "", standby_agent: "",
    standby_service: "", lag_warn_s: 60, lag_crit_s: 300, enabled: true, notes: "", ...(initial || {}) }));
  const set = (k, v) => setF((x) => ({ ...x, [k]: v }));
  const inst = (candidates || []).filter((c) => !f.engine || (c.engine || "").replace("mariadb", "mysql") === f.engine.replace("mariadb", "mysql") || !c.engine);
  const pick = (side, v) => { const [a, s] = v.split("|"); setF((x) => ({ ...x, [`${side}_agent`]: a || "", [`${side}_service`]: s || "" })); };
  const opt = (side) => (
    <select value={`${f[`${side}_agent`]}|${f[`${side}_service`]}`} onChange={(e) => pick(side, e.target.value)} required aria-label={`${side} instance`}>
      <option value="|">— choose a monitored instance —</option>
      {inst.map((c) => <option key={`${c.agent_name}|${c.service_name}`} value={`${c.agent_name}|${c.service_name}`}>
        {c.service_name} on {c.agent_name} ({c.role || "?"}{c.apply_lag_s != null ? `, lag ${fmtLag(c.apply_lag_s)}` : ""})</option>)}
    </select>);
  return (
    <form className="rp-form" onSubmit={(e) => { e.preventDefault(); onSave({ ...f, lag_warn_s: Number(f.lag_warn_s), lag_crit_s: Number(f.lag_crit_s), notes: f.notes || null }); }}>
      <h3>{initial?.id ? `Edit ${initial.name}` : "Add a DR pair"}</h3>
      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      {inst.length === 0 && <p className="rp-sub">No monitored instance has reported a replication role yet. Attach the database credential of the primary
        and of the standby on the Agents page (agent v9.1+); each appears here after its first inspection (about a minute).</p>}
      <label>Name <input value={f.name} onChange={(e) => set("name", e.target.value)} required minLength={2} maxLength={160} placeholder="ERP production ↔ DR" /></label>
      <label>Engine <select value={f.engine} onChange={(e) => set("engine", e.target.value)}>{ENGINES.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select></label>
      <label>Primary {opt("primary")}</label>
      <label>Standby / DR {opt("standby")}</label>
      <label>Warn when apply lag ≥ (s) <input type="number" min={0} value={f.lag_warn_s} onChange={(e) => set("lag_warn_s", e.target.value)} /></label>
      <label>Critical when apply lag ≥ (s) <input type="number" min={0} value={f.lag_crit_s} onChange={(e) => set("lag_crit_s", e.target.value)} /></label>
      <label className="rp-check"><input type="checkbox" checked={!!f.enabled} onChange={(e) => set("enabled", e.target.checked)} /> enabled (rules DB-REPLICATION-LAG / -BROKEN / DB-ROLE-CHANGE evaluate it)</label>
      <label>Notes <input value={f.notes || ""} onChange={(e) => set("notes", e.target.value)} maxLength={2000} /></label>
      <div className="rp-form-actions">
        <button type="submit" className="cs-btn cs-btn-primary" disabled={busy || !f.primary_service || !f.standby_service}>{busy ? "Saving…" : "Save"}</button>
        <button type="button" className="cs-btn" onClick={onCancel} disabled={busy}>Cancel</button>
      </div>
    </form>
  );
}

/** DbHealth → Replication view for one instance: its role / lag and the pairs it belongs to. */
export default function DbReplication({ agent, engine, service }) {
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const load = useCallback(() => api.get("/db/replication/instance", { params: { agent_name: agent, service_name: service, hours: 168 }, skipGlobalLoader: true })
    .then((r) => { setD(r.data?.data); setErr(null); }).catch((e) => setErr(errorText(e))), [agent, service]);
  useEffect(() => { load(); }, [load]);
  if (!service) return <div className="rt-empty">This view needs a service name in the address.</div>;
  return (
    <section className="rp" aria-label="Replication">
      <header className="rt-head">
        <div className="rt-title"><LuArrowLeftRight aria-hidden="true" />
          <div><strong>Primary / DR replication</strong><span className="rt-sub">{service} on {agent} · {engine}</span></div></div>
        <Link className="cs-btn" to="/app/db-replication">All DR pairs</Link>
      </header>
      {err && <div className="rt-err">{err}</div>}
      {d && <SideCard side={d.instance} label="This instance" engine={engine} />}
      {d && !d.instance.role && (
        <p className="rp-sub">Replication state comes from the engine's own views (V$DATAGUARD_STATS / pg_stat_replication / SHOW REPLICA STATUS),
          read by the agent's inspector every minute with the attached credential. Engines other than Oracle, PostgreSQL and MySQL/MariaDB are not covered.</p>
      )}
      {d?.role_changes?.length > 0 && (
        <div className="rp-meta"><span>Role changes (7 days): {d.role_changes.map((c) => `${c.from} → ${c.to} at ${fmtAt(c.at)}`).join("; ")}</span></div>
      )}
      {d && d.pairs.length === 0 && d.instance.role && (
        <div className="rp-empty">This instance is not part of a DR pair yet. <Link className="apm-link" to="/app/db-replication">Add a pair</Link> with its
          {d.instance.role === "primary" ? " standby" : " primary"} to get lag thresholds, the history chart and the DB-REPLICATION-* alerts.</div>
      )}
      {d?.pairs.map((p) => <PairCard key={p.id} p={p} hours={24} />)}
    </section>
  );
}
