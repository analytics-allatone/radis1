import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { LuRefreshCw, LuShieldBan, LuShieldCheck, LuLock, LuLockOpen, LuUndo2, LuSearch, LuServer, LuMonitor, LuMail, LuGlobe } from "react-icons/lu";   // LuShieldCheck also marks the antivirus section (v9.1)
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid } from "recharts";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import useUrlFilters from "../hooks/useUrlFilters";
import { formatDateTime, formatAgo } from "../utils/timezone";
import BlockOptions, { DEFAULT_BLOCK, blockBody, blockValid, directionLabel, resetTargetsCache, EXPIRY_OPTIONS } from "./BlockOptions";
import { EnfChip } from "./Enforcement";
import SoftwareBlockDialog from "./SoftwareBlockDialog";
import BulkSoftwareDialog from "./BulkSoftwareDialog";
import { ListTextArea } from "../Waf/ListEditor";
import "./BlockOptions.css";
import "./IpDrillDown.css";
import ActionHistory from "./ActionHistory";   // v9.1: kill / trace history
import ContainmentPanel from "../Edr/ContainmentPanel";   // v9.19.0: isolated machines + quarantined files
import "./BlockingDashboard.css";

export const TYPE_LABEL = {
  ip: "IP / range", country: "Country", path: "Path", category: "Attack category", software: "Software",
  ai_provider: "AI provider", email: "Email sender",
};
const STATE = {
  enforced: { label: "Blocked", cls: "bd-st-blocked", hint: "blocked and enforced everywhere it should be" },
  partial: { label: "Blocked", cls: "bd-st-blocked", hint: "blocked; some enforcement points are still pending or failing" },
  pending: { label: "Blocked · pending", cls: "bd-st-pending", hint: "blocked; the gateways / agents have not applied it yet" },
  not_enforced: { label: "Not enforced", cls: "bd-st-amber", hint: "blocked in the configuration, but nothing enforces it" },
  unblocked: { label: "Unblocked", cls: "bd-st-green", hint: "released — click Undo to block it again" },
};
const GW_STATE = { applied: "enforced", pending: "pending", offline: "offline", error: "error", no_geoip: "error" };
const REFRESH_MS = 10_000;
const PAGE_SIZE = 50;

export const when = (iso) => (iso ? formatDateTime(iso) : "—");
export const ago = (iso) => (iso ? formatAgo(iso) : "never");

/** Short "where enforced" text for a row: "2 gateways · 3 sites · 4 agents". */
export function whereText(it) {
  const e = it.enforcement || {};
  if (it.state === "unblocked") return "removed everywhere";
  const parts = [...(e.enforcing || [])];
  if (e.pending?.length) parts.push(...e.pending);
  return parts.join(" · ") || "nowhere";
}

function Kpi({ n, label, tone, onClick, active, title }) {
  const Tag = onClick ? "button" : "div";
  return (
    <Tag type={onClick ? "button" : undefined} className={`cs-card xdr-kpi bd-kpi ${tone ? `bd-kpi-${tone}` : ""} ${active ? "bd-kpi-on" : ""}`}
      onClick={onClick} title={title} aria-pressed={onClick ? !!active : undefined}>
      <span className="xdr-kpi-n">{n ?? "—"}</span>
      <span className="cs-sub">{label}</span>
    </Tag>
  );
}

function StateChip({ state, reasons }) {
  const s = STATE[state] || STATE.not_enforced;
  const title = state === "not_enforced" && reasons?.length ? reasons.join("; ") : s.hint;
  return (
    <span className={`bd-state ${s.cls}`} title={title}>
      {state === "unblocked" ? <LuLockOpen aria-hidden="true" /> : <LuLock aria-hidden="true" />} {s.label}
    </span>
  );
}

function Timeline({ data }) {
  if (!data?.length) return <div className="ipd-empty">No attempt recorded since the block.</div>;
  const rows = data.map((t) => ({ ...t, label: formatDateTime(t.t, { mode: "time" }) }));
  return (
    <div className="enf-chart" aria-label="Attempts over time">
      <ResponsiveContainer width="100%" height={150}>
        <BarChart data={rows} margin={{ top: 6, right: 6, bottom: 0, left: -18 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />
          <XAxis dataKey="label" tick={{ fontSize: 10, fill: "var(--muted)" }} />
          <YAxis allowDecimals={false} tick={{ fontSize: 10, fill: "var(--muted)" }} />
          <Tooltip contentStyle={{ fontSize: 12, background: "var(--surface)", border: "1px solid var(--border)" }} />
          <Bar dataKey="waf" stackId="a" name="WAF gateways" fill="#0ea5b7" />
          <Bar dataKey="endpoint" stackId="a" name="endpoints" fill="#8b7cf6" />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

/** The drill-down drawer: full enforcement matrix + attempt timeline for one item. */
function ItemDrawer({ item, onClose, onUnblock, onUndo, busy, onDrill }) {
  const [full, setFull] = useState(null);
  const [err, setErr] = useState(null);
  const [confirm, setConfirm] = useState(false);
  const key = item.key;
  const load = useCallback(async () => {
    try {
      const r = await api.get("/response/blocking/item", { params: { key }, skipGlobalLoader: true });
      setFull(r.data?.data); setErr(null);
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
  }, [key]);
  useEffect(() => { load(); const t = setInterval(load, REFRESH_MS); return () => clearInterval(t); }, [load]);
  const it = full || item;
  const e = it.enforcement || {};
  const gws = it.gateways || [];
  const sites = it.sites || [];
  const agents = it.agents || [];
  return (
    <Drawer onClose={onClose} title={it.label} subtitle={`${TYPE_LABEL[it.type] || it.type}${it.detail ? ` · ${it.detail}` : ""}`}
      width="xl" className="bd-drawer"
      headerActions={<StateChip state={it.state} reasons={e.reasons} />}>
      {err && <div className="ipd-err" role="alert">{String(err)}</div>}
      <section className="ipd-sec">
        <div className="bd-facts">
          <div><span className="cs-sub">Blocked by</span><strong>{it.blocked_by || "—"}</strong></div>
          <div><span className="cs-sub">Since</span><strong>{when(it.blocked_at)}</strong></div>
          <div><span className="cs-sub">Source</span><strong>{it.source || "—"}</strong></div>
          <div><span className="cs-sub">Direction / scope</span><strong>{[it.direction ? directionLabel(it.direction) : null, it.scope_label].filter(Boolean).join(" · ") || "—"}</strong></div>
          <div><span className="cs-sub">Expires</span><strong>{it.expires_at ? when(it.expires_at) : "never"}</strong></div>
          <div><span className="cs-sub">Attempts since blocked</span><strong>{it.attempts?.total ?? 0}{it.attempts?.last ? <span className="cs-sub"> · last {ago(it.attempts.last)}</span> : null}</strong></div>
        </div>
        {it.reason && <p className="bd-reason">Reason: {it.reason}</p>}
        {it.state === "unblocked" && <div className="cs-msg cs-msg-ok">Unblocked by {it.unblocked_by || "—"} {it.unblocked_at ? ago(it.unblocked_at) : ""} — removed everywhere.</div>}
        {it.state === "not_enforced" && (
          <div className="bd-amber-box" role="status">
            <strong>Blocked, but not enforced anywhere.</strong>
            <ul>{(e.reasons || []).map((r) => <li key={r}>{r}</li>)}</ul>
          </div>
        )}
        {it.state !== "unblocked" && it.state !== "not_enforced" && e.reasons?.length > 0 && (
          <ul className="bd-reasons">{e.reasons.map((r) => <li key={r}>{r}</li>)}</ul>
        )}
      </section>

      {(gws.length > 0 || it.type === "ip" || it.type === "country" || it.type === "path" || it.type === "category") && (
        <section className="ipd-sec">
          <h3 className="bd-h3"><LuServer aria-hidden="true" /> WAF gateways <span className="cs-sub">{e.gateways?.applied ?? 0} of {gws.length} applied</span></h3>
          {gws.length === 0 ? <div className="ipd-empty">No WAF gateway is registered — add one on WAF → Gateways.</div> : gws.map((g) => (
            <div key={g.id} className="ipd-row">
              <EnfChip status={GW_STATE[g.state] || g.state} title={g.note} />
              <span className="ipd-row-main">{g.name}{g.group ? <span className="ipd-sub"> · {g.group}</span> : null}
                <span className="ipd-sub"> · served {g.served_version ? g.served_version.slice(0, 10) : "—"} / applied {g.applied_version ? g.applied_version.slice(0, 10) : "—"}</span>
                {g.note ? <span className="ipd-sub enf-note"> — {g.note}</span> : null}</span>
              <span className="ipd-sub">{g.applied_at ? ago(g.applied_at) : g.last_seen ? `seen ${ago(g.last_seen)}` : "never"}</span>
            </div>
          ))}
        </section>
      )}

      {sites.length > 0 && (
        <section className="ipd-sec">
          <h3 className="bd-h3"><LuGlobe aria-hidden="true" /> Sites <span className="cs-sub">{e.sites?.enforced ?? 0} of {sites.length} enforcing</span></h3>
          {sites.map((s) => (
            <div key={s.site_id} className="ipd-row">
              <EnfChip status={s.enforced ? "enforced" : s.note?.includes("waiting") ? "pending" : "error"} title={s.note} />
              <span className="ipd-row-main">{s.hostname}<span className="ipd-sub"> · {s.how} · {s.mode}</span>
                {s.note ? <span className="ipd-sub enf-note"> — {s.note}</span> : null}</span>
              <span className="ipd-sub">{s.gateways?.length ? s.gateways.join(", ") : ""}</span>
            </div>
          ))}
        </section>
      )}

      {(agents.length > 0 || it.type === "software" || it.type === "ai_provider" || (it.type === "ip" && it.scope !== "none")) && (
        <section className="ipd-sec">
          <h3 className="bd-h3"><LuMonitor aria-hidden="true" /> Endpoint agents <span className="cs-sub">{e.agents?.enforced ?? 0} of {agents.length} enforcing</span></h3>
          {agents.length === 0 ? <div className="ipd-empty">No enrolled agent is in this block's scope.</div> : agents.map((a) => (
            <div key={a.agent_name} className="ipd-row">
              <EnfChip status={a.status === "not_enforcing" ? "pending" : a.status} title={a.note} />
              <span className="ipd-row-main">{a.agent_name}
                <span className="ipd-sub"> · {[a.host_name, a.os, a.version ? `v${a.version}` : null, a.backend].filter(Boolean).join(" · ")}</span>
                {a.rules != null ? <span className="ipd-sub"> · {a.rules} rule(s)</span> : null}
                {a.inbound !== undefined && a.status !== "error" ? <span className="ipd-sub"> · in {a.inbound ? "✓" : "—"} / out {a.outbound ? "✓" : "—"}</span> : null}
                {a.note ? <span className="ipd-sub enf-note"> — {a.note}</span> : null}</span>
              <span className="ipd-sub">{a.reported_at ? `report ${ago(a.reported_at)}` : a.applied_at ? ago(a.applied_at) : a.online ? "online" : "offline"}</span>
            </div>
          ))}
        </section>
      )}

      {it.server && (
        <section className="ipd-sec">
          <h3 className="bd-h3"><LuMail aria-hidden="true" /> Email policy server</h3>
          <div className="ipd-row">
            <EnfChip status={it.server.enforced ? "enforced" : "error"} title={it.server.note} />
            <span className="ipd-row-main">{it.server.label}{it.server.note ? <span className="ipd-sub enf-note"> — {it.server.note}</span> : null}</span>
            <span className="ipd-sub">{(it.server.connectors || []).map((c) => `${c.name} (${c.status})`).join(", ")}</span>
          </div>
        </section>
      )}

      {(it.antivirus || []).length > 0 && (
        <section className="ipd-sec">
          <h3 className="bd-h3"><LuShieldCheck aria-hidden="true" /> Antivirus connectors <span className="cs-sub">{it.antivirus.filter((a) => a.ok).length} of {it.antivirus.length} accepted</span></h3>
          {it.antivirus.map((a) => (
            <div key={a.connector_id} className="ipd-row">
              <EnfChip status={!a.active ? "pending" : a.ok ? "enforced" : a.ok === null ? "skipped" : "error"} title={a.error || (a.active ? "indicator accepted by the vendor" : "removed")} />
              <span className="ipd-row-main">{a.name}<span className="ipd-sub"> · {a.label}{a.ref ? ` · ref ${a.ref}` : ""}</span>
                {a.error ? <span className="ipd-sub enf-note"> — {a.error}</span> : null}
                {!a.active && !a.error ? <span className="ipd-sub enf-note"> — removed at the vendor</span> : null}</span>
              <span className="ipd-sub">{a.at ? ago(a.at) : ""}</span>
            </div>
          ))}
        </section>
      )}

      <section className="ipd-sec">
        <h3 className="bd-h3">Attempts since blocked <span className="cs-sub">{it.attempts?.total ?? 0} total{it.attempts?.today != null ? ` · ${it.attempts.today} today` : ""}</span></h3>
        {full ? <Timeline data={full.timeline?.timeline} /> : <div className="ipd-empty">Loading…</div>}
        {full?.timeline?.recent?.length > 0 && (
          <div className="bd-recent">
            {full.timeline.recent.slice(0, 20).map((r, i) => (
              <div key={i} className="ipd-row">
                <span className="ipd-sub bd-ts">{when(r.timestamp)}</span>
                <span className="ipd-row-main">{r.where}{r.what ? ` · ${r.what}` : ""}{r.who ? <span className="ipd-sub"> · {r.who}</span> : null}</span>
                <span className="ipd-sub">{r.detail || ""}</span>
              </div>
            ))}
          </div>
        )}
      </section>

      <div className="bo-actions bd-drawer-actions">
        {it.type === "ip" && onDrill && <button type="button" className="cs-btn" onClick={() => onDrill(it.value.split("/")[0])}>IP drill-down</button>}
        {it.state === "unblocked" ? (
          <button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={() => onUndo(it)}><LuUndo2 aria-hidden="true" /> Undo (re-block)</button>
        ) : confirm ? (
          <>
            <span className="bo-hint">Removes it from every gateway, site, agent and list it is on.</span>
            <button type="button" className="cs-btn" onClick={() => setConfirm(false)}>Cancel</button>
            <button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={async () => { if (await onUnblock([it])) setConfirm(false); }}>Apply unblock</button>
          </>
        ) : (
          <button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={() => setConfirm(true)}><LuLockOpen aria-hidden="true" /> Unblock</button>
        )}
      </div>
    </Drawer>
  );
}

/**
 * The Blocking dashboard (v8.9) — served as WAF → Blocking and XDR → Blocking.
 *
 * One table of EVERYTHING the platform blocks (IPs/CIDRs, countries, paths, attack
 * categories, software, AI providers, email senders) with who / when / why, where it
 * is enforced (gateways, sites, agents, email server), attempts since the block and a
 * drill-down drawer with the full enforcement matrix. Each row has an Unblock control:
 * after unblocking the row turns green "Unblocked" with who / when and an Undo
 * (re-block) action; the enforcement column keeps polling so the removal shows up as
 * the gateways and agents report. Items blocked but enforced nowhere are amber
 * "Not enforced" with the reason.
 */
export default function BlockingDashboard({ onDrill, embedded = false }) {
  const [f, setF] = useUrlFilters({ bk_type: "", bk_q: "", bk_status: "", bk_page: 1, bk_recent: false });
  const [q, setQ] = useState(f.bk_q);
  const [ov, setOv] = useState(null);
  const [data, setData] = useState(null);
  const [err, setErr] = useState(null);
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState(false);
  const [sel, setSel] = useState(() => new Set());
  const [confirmBulk, setConfirmBulk] = useState(false);
  const [open, setOpen] = useState(null);                       // item in the drawer
  const [recent, setRecent] = useState({});                     // key → unblocked row kept for this session
  const [adding, setAdding] = useState(false);
  const [addText, setAddText] = useState("");
  const [addParsed, setAddParsed] = useState(null);             // v9.1: live validation of the pasted list
  const [addOpts, setAddOpts] = useState(DEFAULT_BLOCK);
  const [addReason, setAddReason] = useState("");
  const [addExpires, setAddExpires] = useState("");
  const [dialog, setDialog] = useState(false);
  const [bulkDialog, setBulkDialog] = useState(false);
  const [showAgents, setShowAgents] = useState(false);
  const qTimer = useRef(null);

  const flash = (m) => { setMsg(m); setTimeout(() => setMsg(null), 8000); };

  const load = useCallback(async () => {
    try {
      const params = { page: f.bk_page, page_size: PAGE_SIZE };
      if (f.bk_type) params.type = f.bk_type;
      if (f.bk_q) params.q = f.bk_q;
      if (f.bk_status) params.status = f.bk_status;
      if (f.bk_recent || f.bk_status === "unblocked") params.include_unblocked = true;
      const [a, b] = await Promise.all([
        api.get("/response/blocking/overview", { skipGlobalLoader: true }),
        api.get("/response/blocking/items", { params, skipGlobalLoader: true }),
      ]);
      setOv(a.data?.data); setData(b.data?.data); setErr(null);
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
  }, [f.bk_page, f.bk_type, f.bk_q, f.bk_status, f.bk_recent]);
  useEffect(() => { load(); const t = setInterval(load, REFRESH_MS); return () => clearInterval(t); }, [load]);

  const onSearch = (v) => {
    setQ(v);
    clearTimeout(qTimer.current);
    qTimer.current = setTimeout(() => setF({ bk_q: v, bk_page: 1 }, { replace: true }), 300);
  };

  const run = async (fn) => {
    setBusy(true); setErr(null);
    try { const r = await fn(); if (r?.data?.message) flash(r.data.message); resetTargetsCache(); await load(); return r; }
    catch (e) { setErr(e?.response?.data?.detail || e.message); return null; }
    finally { setBusy(false); }
  };

  /** Unblock items (one or many). The released rows stay in the table, green, with Undo. */
  const unblock = async (items) => {
    const keys = items.map((i) => i.key);
    const r = await run(() => api.post("/response/blocking/unblock", { keys }, { skipGlobalLoader: true }));
    if (!r) return false;
    const results = r.data?.data?.results || [];
    setRecent((prev) => {
      const next = { ...prev };
      results.filter((x) => x.released).forEach((x) => {
        const it = items.find((i) => i.key === x.key) || {};
        const pos = (data?.items || []).findIndex((i) => i.key === x.key);
        next[x.key] = { ...it, _pos: pos < 0 ? undefined : pos, state: "unblocked", active: false, snapshot: x.snapshot, unblocked_by: x.unblocked_by,
          unblocked_at: x.unblocked_at, where: x.where, enforcement: { ...(it.enforcement || {}), state: "unblocked", reasons: [] } };
      });
      return next;
    });
    setSel(new Set()); setConfirmBulk(false);
    if (open && keys.includes(open.key)) setOpen((o) => ({ ...o, state: "unblocked", snapshot: results.find((x) => x.key === o.key)?.snapshot }));
    return true;
  };

  const undo = async (it) => {
    const snap = it.snapshot || recent[it.key]?.snapshot;
    if (!snap) { setErr("nothing to restore for this item"); return; }
    const r = await run(() => api.post("/response/blocking/reblock", { snapshots: [snap] }, { skipGlobalLoader: true }));
    if (r) { setRecent((prev) => { const n = { ...prev }; delete n[it.key]; return n; }); if (open?.key === it.key) setOpen(null); }
  };

  const onAddParsed = useCallback((p) => setAddParsed(p), []);
  const addIps = async () => {
    const ips = addParsed?.values || [];
    if (!ips.length) return;
    const r = await run(() => api.post("/response/block", { ips, reason: addReason || undefined,
      expires_hours: addExpires ? Number(addExpires) : undefined, ...blockBody(addOpts) }, { skipGlobalLoader: true }));
    if (r) { setAdding(false); setAddText(""); setAddReason(""); setAddExpires(""); setAddOpts(DEFAULT_BLOCK); }
  };
  const addCount = addParsed?.values?.length || 0;
  const addInvalid = addParsed?.stats?.invalid || 0;
  const resend = (agent) => run(() => api.post("/response/endpoint/push", agent ? { agent_name: agent } : {}, { skipGlobalLoader: true }));

  // rows: the server's page, with this session's unblocked items shown green in place
  const rows = useMemo(() => {
    const serverRows = data?.items || [];
    const seen = new Set(serverRows.map((r) => r.key));
    const out = serverRows.map((r) => (r.state !== "unblocked" && recent[r.key] && r.active === false ? recent[r.key] : r));
    // this session's unblocked rows stay where they were (green), not at the bottom
    Object.values(recent).forEach((r) => {
      if (seen.has(r.key) || (f.bk_type && r.type !== f.bk_type) || (f.bk_status && f.bk_status !== "unblocked")) return;
      if (r._pos != null && r._pos <= out.length) out.splice(r._pos, 0, r); else out.push(r);
    });
    return out;
  }, [data, recent, f.bk_type, f.bk_status]);
  // the server re-lists an unblocked item as active once it is blocked again
  useEffect(() => {
    const active = new Set((data?.items || []).filter((r) => r.active !== false).map((r) => r.key));
    setRecent((prev) => {
      const gone = Object.keys(prev).filter((k) => active.has(k));
      if (!gone.length) return prev;
      const n = { ...prev }; gone.forEach((k) => delete n[k]); return n;
    });
  }, [data]);

  const selectable = rows.filter((r) => r.state !== "unblocked");
  const allSel = selectable.length > 0 && selectable.every((r) => sel.has(r.key));
  const toggleAll = () => setSel(allSel ? new Set() : new Set(selectable.map((r) => r.key)));
  const toggle = (k) => setSel((s) => { const n = new Set(s); if (n.has(k)) n.delete(k); else n.add(k); return n; });
  const selectedItems = rows.filter((r) => sel.has(r.key));
  const total = data?.total ?? 0;
  const pages = data?.pages ?? 1;
  const nothingBlocked = ov && ov.blocked === 0 && ov.recently_unblocked === 0 && !Object.keys(recent).length;
  const agents = data?.agents || [];

  return (
    <div className="bd-page">
      {err && <div className="cs-msg cs-msg-err" role="alert">{String(err)}</div>}
      {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}

      <div className="xdr-kpis bd-kpis">
        <Kpi n={ov?.blocked} label="blocked items" onClick={() => setF({ bk_status: "", bk_type: "", bk_page: 1 })} active={!f.bk_status && !f.bk_type}
          title="Everything blocked across WAF, endpoints, AI policies and email" />
        <Kpi n={ov?.by_state?.not_enforced} label="not enforced" tone={ov?.by_state?.not_enforced ? "amber" : ""} active={f.bk_status === "not_enforced"}
          onClick={() => setF({ bk_status: f.bk_status === "not_enforced" ? "" : "not_enforced", bk_page: 1 })} title="Blocked in the configuration but enforced nowhere — see the reason on each row" />
        <Kpi n={ov ? `${ov.agents.enforced} / ${ov.agents.pending + ov.agents.offline} / ${ov.agents.error + ov.agents.partial}` : null}
          label="agents enforcing / pending / error" tone={ov?.agents?.error ? "red" : ""} onClick={() => setShowAgents((v) => !v)} active={showAgents}
          title="Endpoint agents and the state of the current block list on each" />
        <Kpi n={ov?.attempts_today} label="attempts blocked today" title="WAF blocks + endpoint drops + software / AI block events since midnight" />
        <Kpi n={ov ? `${ov.gateways.in_sync} / ${ov.gateways.total}` : null} label="gateways in sync"
          tone={ov && ov.gateways.total && ov.gateways.in_sync < ov.gateways.total ? "amber" : ""} title="WAF gateways that applied the bundle they were served" />
        <Kpi n={ov?.recently_unblocked ?? 0} label="unblocked (24 h)" tone="green" active={f.bk_status === "unblocked"}
          onClick={() => setF({ bk_status: f.bk_status === "unblocked" ? "" : "unblocked", bk_page: 1 })} />
      </div>
      {ov && (
        <div className="bd-types" role="group" aria-label="Blocked items by type">
          {Object.entries(TYPE_LABEL).map(([t, label]) => (
            <button key={t} type="button" className={`bd-type ${f.bk_type === t ? "on" : ""}`} aria-pressed={f.bk_type === t}
              onClick={() => setF({ bk_type: f.bk_type === t ? "" : t, bk_page: 1 })}>
              {label} <strong>{ov.by_type?.[t] ?? 0}</strong>
            </button>
          ))}
        </div>
      )}

      {showAgents && (
        <section className="cs-card">
          <div className="cs-row">
            <h2>Endpoint agents</h2>
            <div className="xdr-actions">
              <button type="button" className="cs-btn" disabled={busy || !agents.length} onClick={() => resend(null)}><LuRefreshCw aria-hidden="true" /> Re-send to all agents</button>
              <button type="button" className="cs-btn" onClick={() => setShowAgents(false)}>Close</button>
            </div>
          </div>
          {agents.length === 0 ? <div className="cs-empty">No agents enrolled yet — install one from the Installation page.</div> : (
            <div className="cs-table-wrap">
              <table className="cs-table">
                <thead><tr><th>Agent</th><th>Status</th><th>Firewall</th><th>Last report</th><th aria-label="actions" /></tr></thead>
                <tbody>
                  {agents.map((a) => (
                    <tr key={a.agent_name}>
                      <td><strong>{a.agent_name}</strong><div className="cs-sub">{[a.host_name, a.os, a.group].filter(Boolean).join(" · ")}</div></td>
                      <td><EnfChip status={a.status} title={a.note} />{a.note && <div className="cs-sub xdr-note">{a.note}</div>}</td>
                      <td className="cs-sub">{a.backend || "—"}{a.rules != null ? ` · ${a.rules} rule(s)` : ""}</td>
                      <td className="cs-sub">{a.reported_at ? when(a.reported_at) : "never"}</td>
                      <td><button type="button" className="cs-btn" disabled={busy} onClick={() => resend(a.agent_name)}>Re-send</button></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      <section className="cs-card">
        <div className="cs-row">
          <h2>{embedded ? "Blocking" : "Everything blocked"}</h2>
          <div className="xdr-actions">
            <button type="button" className="cs-btn" onClick={load} disabled={busy}><LuRefreshCw aria-hidden="true" /> Refresh</button>
            <button type="button" className="cs-btn cs-btn-danger" onClick={() => setAdding(true)} disabled={adding}><LuShieldBan aria-hidden="true" /> Block addresses</button>
            <button type="button" className="cs-btn cs-btn-danger" onClick={() => setDialog(true)}><LuShieldBan aria-hidden="true" /> Block software</button>
            <button type="button" className="cs-btn cs-btn-danger" onClick={() => setBulkDialog(true)} title="Many programs at once — names, paths or SHA-256, one per line">
              <LuShieldBan aria-hidden="true" /> Block software list</button>
          </div>
        </div>
        <p className="cs-lede">Every block in the platform in one list — IPs and ranges, countries, paths, attack categories, software, AI providers
          and email senders — with who blocked it, where it is enforced right now and what it stopped. Unblock removes an item everywhere;
          the row turns green and can be undone.</p>

        {adding && (
          <div className="bo-panel">
            <ListTextArea kind="ip" id="bd-ips" label="IPs, CIDR ranges and IP ranges — one per line" text={addText} onText={setAddText}
              onParsed={onAddParsed} rows={6} disabled={busy} exportName="block-addresses.txt"
              hint="Paste from Excel or import a .txt / .csv (first column). 10.0.0.1-10.0.0.50 becomes the matching CIDRs; comments after # are ignored." />
            <BlockOptions value={addOpts} onChange={setAddOpts} idPrefix="bd" />
            <div className="bd-add-grid">
              <div className="cs-field"><label htmlFor="bd-reason">Reason (optional)</label>
                <input id="bd-reason" value={addReason} onChange={(e) => setAddReason(e.target.value)} /></div>
              <div className="cs-field"><label htmlFor="bd-expires">Expires</label>
                <select id="bd-expires" value={addExpires} onChange={(e) => setAddExpires(e.target.value)}>
                  {EXPIRY_OPTIONS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
                </select></div>
            </div>
            <div className="bo-actions">
              <span className="bo-hint">{addInvalid ? "Fix or remove the invalid lines first." : "Also added to every protected WAF site's deny list."}</span>
              <button type="button" className="cs-btn" onClick={() => setAdding(false)} disabled={busy}>Cancel</button>
              <button type="button" className="cs-btn cs-btn-danger" disabled={busy || !addCount || addInvalid > 0 || !blockValid(addOpts)} onClick={addIps}>
                {busy ? "Blocking…" : `Block ${addCount || ""} ${addCount === 1 ? "address" : "addresses"}`}</button>
            </div>
          </div>
        )}

        <div className="cs-filters bd-filters">
          <label className="bd-search"><LuSearch aria-hidden="true" />
            <input type="search" value={q} onChange={(e) => onSearch(e.target.value)} placeholder="Search value, reason, operator, site, agent…" aria-label="Search blocked items" /></label>
          <select aria-label="Type" value={f.bk_type} onChange={(e) => setF({ bk_type: e.target.value, bk_page: 1 })}>
            <option value="">All types</option>
            {Object.entries(TYPE_LABEL).map(([t, l]) => <option key={t} value={t}>{l}</option>)}
          </select>
          <select aria-label="Status" value={f.bk_status} onChange={(e) => setF({ bk_status: e.target.value, bk_page: 1 })}>
            <option value="">Any state</option>
            <option value="enforced">Blocked · enforced</option>
            <option value="partial">Blocked · partly enforced</option>
            <option value="pending">Blocked · pending</option>
            <option value="not_enforced">Not enforced</option>
            <option value="unblocked">Unblocked</option>
          </select>
          <label className="xdr-check"><input type="checkbox" checked={!!f.bk_recent} onChange={(e) => setF({ bk_recent: e.target.checked, bk_page: 1 })} /> show recently unblocked</label>
          <span className="cs-sub bd-count">{data ? `${total} item${total === 1 ? "" : "s"}` : ""}{data?.generated_at ? ` · updated ${ago(data.generated_at)}` : ""}</span>
        </div>

        {sel.size > 0 && (
          <div className="bd-bulk" role="region" aria-label="Selection">
            <strong>{sel.size} selected</strong>
            {confirmBulk ? (
              <>
                <span className="bo-hint">Unblock {sel.size} item{sel.size === 1 ? "" : "s"} everywhere (gateways, sites, agents, lists)?</span>
                <button type="button" className="cs-btn" onClick={() => setConfirmBulk(false)}>Cancel</button>
                <button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={() => unblock(selectedItems)}>Apply unblock</button>
              </>
            ) : (
              <>
                <button type="button" className="cs-btn" onClick={() => setSel(new Set())}>Clear</button>
                <button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={() => setConfirmBulk(true)}><LuLockOpen aria-hidden="true" /> Unblock selected</button>
              </>
            )}
          </div>
        )}

        {nothingBlocked ? (
          <div className="cs-empty">Nothing is blocked. Block from here (addresses, software), from any IP / country / process drill-down,
            from a WAF site policy (countries, paths, categories), from AI flows → Workstations or from Email security → Lists.</div>
        ) : data && rows.length === 0 ? (
          <div className="cs-empty">No blocked item matches these filters.</div>
        ) : (
          <div className="cs-table-wrap">
            <table className="cs-table bd-table">
              <thead>
                <tr>
                  <th className="bd-col-sel"><input type="checkbox" aria-label="Select all" checked={allSel} onChange={toggleAll} disabled={!selectable.length} /></th>
                  <th className="bd-col-what">What</th><th>State</th><th className="bd-col-where">Enforced where</th><th>Blocked by</th><th className="bd-col-reason">Reason</th><th>Scope</th><th>Attempts</th><th aria-label="actions" />
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => {
                  const un = r.state === "unblocked";
                  const e = r.enforcement || {};
                  return (
                    <tr key={r.key} className={`bd-row bd-row-${r.state}`} data-state={r.state} data-testid={`row-${r.key}`}>
                      <td className="bd-col-sel">{un ? null : <input type="checkbox" aria-label={`Select ${r.label}`} checked={sel.has(r.key)} onChange={() => toggle(r.key)} />}</td>
                      <td className="bd-col-what"><button type="button" className="ipd-link bd-what" onClick={() => setOpen(r)} aria-label={`Details of ${r.label}`}>{r.label}</button>
                        <div className="cs-sub bd-detail">{TYPE_LABEL[r.type] || r.type}{r.detail ? ` · ${r.detail}` : ""}</div></td>
                      <td><StateChip state={r.state} reasons={e.reasons} />
                        {un && <div className="cs-sub">by {r.unblocked_by || "—"} · {ago(r.unblocked_at)}</div>}
                        {!un && r.state === "not_enforced" && e.reasons?.[0] && <div className="cs-sub bd-why">{e.reasons[0]}{e.reasons.length > 1 ? ` (+${e.reasons.length - 1})` : ""}</div>}</td>
                      <td className="bd-where">
                        <span>{whereText(r)}</span>
                        {!un && (r.gateways_short?.length > 0 || r.agents_short?.length > 0) && (
                          <div className="bd-chips">
                            {(r.gateways_short || []).map((g) => <EnfChip key={`g-${g.name}`} status={GW_STATE[g.state] || g.state} title={`gateway ${g.name}`} />)}
                            {(r.agents_short || []).map((a) => <EnfChip key={`a-${a.agent_name}`} status={a.status === "not_enforcing" ? "pending" : a.status} title={`agent ${a.agent_name}`} />)}
                            {(r.gateways_count > 6 || r.agents_count > 6) && <span className="cs-sub">…</span>}
                          </div>
                        )}
                        {!un && (r.antivirus || []).some((a) => a.active) && (
                          <div className="bd-chips bd-av" aria-label="Antivirus connectors">
                            {r.antivirus.filter((a) => a.active).map((a) => (
                              <span key={`av-${a.connector_id}`} className={`bd-av-chip ${a.ok ? "ok" : a.ok === null ? "skip" : "fail"}`}
                                title={a.error || `${a.label}: indicator accepted`}>{a.name} {a.ok ? "✓" : a.ok === null ? "—" : "✗"}</span>
                            ))}
                          </div>
                        )}
                      </td>
                      <td className="cs-sub">{r.blocked_by || "—"}<div>{r.blocked_at ? ago(r.blocked_at) : ""}</div></td>
                      <td className="cs-sub bd-reason-cell">{r.reason || "—"}</td>
                      <td className="cs-sub bd-col-scope">{[r.direction ? directionLabel(r.direction) : null, r.scope_label].filter(Boolean).join(" · ") || "—"}
                        {r.expires_at && <div>expires {when(r.expires_at)}</div>}</td>
                      <td className="bd-col-n">{un ? <span className="cs-sub">—</span> : <>{r.attempts?.total ?? 0}{r.attempts?.last && <div className="cs-sub">last {ago(r.attempts.last)}</div>}</>}</td>
                      <td className="xdr-row-actions">
                        {un ? (
                          <button type="button" className="cs-btn bd-btn-undo" disabled={busy} onClick={() => undo(r)} aria-label={`Undo unblock of ${r.label}`}><LuUndo2 aria-hidden="true" /> Undo</button>
                        ) : (
                          <RowUnblock item={r} busy={busy} onUnblock={unblock} />
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        {pages > 1 && (
          <div className="cs-pager">
            <button type="button" className="cs-btn" disabled={f.bk_page <= 1} onClick={() => setF({ bk_page: f.bk_page - 1 })}>Previous</button>
            <span>page {f.bk_page} of {pages}</span>
            <button type="button" className="cs-btn" disabled={f.bk_page >= pages} onClick={() => setF({ bk_page: f.bk_page + 1 })}>Next</button>
          </div>
        )}
      </section>

      <ContainmentPanel />
      <ActionHistory />
      {open && <ItemDrawer item={recent[open.key] || open} onClose={() => setOpen(null)} onUnblock={unblock} onUndo={undo} busy={busy} onDrill={onDrill} />}
      {dialog && <SoftwareBlockDialog onClose={() => setDialog(false)} onDone={(m) => { flash(m); load(); }} />}
      {bulkDialog && <BulkSoftwareDialog onClose={() => setBulkDialog(false)} onDone={(m) => { flash(m); load(); }} />}
    </div>
  );
}

function RowUnblock({ item, busy, onUnblock }) {
  const [confirm, setConfirm] = useState(false);
  if (confirm) {
    return (
      <>
        <button type="button" className="cs-btn" onClick={() => setConfirm(false)}>Cancel</button>
        <button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={async () => { if (await onUnblock([item])) setConfirm(false); }}
          aria-label={`Apply unblock of ${item.label}`}>Apply unblock</button>
      </>
    );
  }
  return (
    <button type="button" className="cs-btn bd-btn-unblock" disabled={busy} onClick={() => setConfirm(true)} aria-label={`Unblock ${item.label}`}>
      <LuShieldCheck aria-hidden="true" /> Unblock</button>
  );
}
