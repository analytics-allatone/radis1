/**
 * Compliance → Patches (v9.1): the patch level of every agent from the
 * patch inventory the agent collector sends every 6 h (and on "Scan now").
 *
 * Fleet tiles → table per agent → drawer with the installed / pending lists,
 * filters, Scan now and CSV export. "Latest builds" is the admin-maintained
 * table of the newest Windows build per version the console compares
 * against — empty means unknown, nothing is invented.
 *
 * v9.3: tick agents and "Install updates..." (wizard with pre-checks, reboot
 * policy, run now / at a time / schedule), "Roll back..." per installed
 * update in the drawer (admin), and the Patch operations section below
 * (Patch jobs | Schedules | OS upgrade) - see ../Patching/.
 */
import React, { useCallback, useEffect, useMemo, useState } from "react";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import StatCard from "../Reports/components/StatCard";
import useUrlFilters from "../hooks/useUrlFilters";
import useMe from "../hooks/useMe";
import { downloadFile } from "../Console/scheduleFormat";
import { relativeTime, fmtDate, fmtDay } from "./complianceFormat";
import {
  SEVERITY_ORDER, SEVERITY_LABEL, severityTone, patchState, filterPatchRows, sortPatchRows, fleetCsv, saveText,
} from "./patchFormat";
import InstallWizard from "../Patching/InstallWizard";
import RollbackPanel from "../Patching/RollbackPanel";
import PatchOps from "../Patching/PatchOps";
import { reveal } from "../Patching/patchJobs";

const errText = (e) => e?.response?.data?.detail || e?.message || "Request failed";

function Badge({ tone = "muted", children, title }) {
  return <span className={`cp-badge cp-badge-${tone}`} title={title}>{children}</span>;
}

function Empty({ children }) {
  return <div className="cp-empty">{children}</div>;
}

function num(v) {
  return v == null ? "—" : new Intl.NumberFormat("en-IN").format(v);
}

/* ── drawer: one agent's lists ─────────────────────────────────────────────── */
export function PatchDrawer({ agentName, onClose, onScan, scanning, overdueDays, canAdmin = false, canInstall = false, onInstall, onJob }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [rb, setRb] = useState(null);           // v9.3: {kb, title} | {pkg} | {} - the rollback being confirmed
  const [f, setF] = useState({ kind: "pending", severity: "", q: "" });

  const load = useCallback(async () => {
    setError(null);
    try {
      const params = {};
      if (f.kind) params.kind = f.kind;
      if (f.severity) params.severity = f.severity;
      if (f.q.trim()) params.q = f.q.trim();
      const r = await api.get(`/compliance/patches/${encodeURIComponent(agentName)}`, { params, skipGlobalLoader: true });
      setData(r.data?.data || null);
    } catch (e) {
      setData(null);
      setError(e?.response?.status === 404 ? "No patch inventory from this agent yet — it needs agent v9.1 (patch collector) and must be online." : errText(e));
    }
  }, [agentName, f.kind, f.severity, f.q]);
  useEffect(() => { load(); }, [load]);

  const exportCsv = async () => {
    try {
      const params = {};
      if (f.kind) params.kind = f.kind;
      if (f.severity) params.severity = f.severity;
      if (f.q.trim()) params.q = f.q.trim();
      await downloadFile(`/compliance/patches/${encodeURIComponent(agentName)}/export.csv`, `guardlynx-patches-${agentName}.csv`, params);
    } catch (e) { setError(errText(e)); }
  };

  const d = data;
  const st = patchState(d, overdueDays);
  // v9.3: the rollback confirm shows where it was asked for (under the row, or under the drawer actions)
  const rollback = rb && d ? (
    <RollbackPanel agentName={agentName} osFamily={d.os_family} kb={rb.kb} title={rb.title} pkg={rb.pkg}
      onCancel={() => setRb(null)} onDone={(batch, msg) => { setRb(null); onJob && onJob(batch, msg); }} />) : null;
  const errs = d ? Object.entries(d.errors || {}) : [];
  return (
    <Drawer onClose={onClose} title="Patch level" width="xl"
      subtitle={`${agentName}${d ? ` · ${d.os_name || d.os_family || ""}${d.os_version && !String(d.os_name || "").includes(d.os_version) ? ` ${d.os_version}` : ""}${d.os_build ? ` · build ${d.os_build}` : ""}` : ""}`}
      headerActions={(
        <>
          <button type="button" className="cp-btn cp-btn-ghost" onClick={exportCsv} disabled={!d}>Export CSV</button>
          <button type="button" className="cp-btn" onClick={() => onScan(agentName)} disabled={scanning === agentName}>
            {scanning === agentName ? "Scanning…" : "Scan now"}
          </button>
        </>
      )}>
      {error && <div className="cp-error" role="alert">{error}</div>}
      {d && (canInstall || canAdmin) && (
        <div className="pj-actions pj-drawer-actions">
          {canInstall && onInstall && <button type="button" className="cp-btn" onClick={() => onInstall([agentName])}>Install updates...</button>}
          {canAdmin && d.os_family === "linux" && <button type="button" className="cp-btn cp-btn-ghost" onClick={() => setRb({ row: null })}>Roll back a transaction / package...</button>}
        </div>)}
      {rb && d && rb.row == null && <div ref={reveal}>{rollback}</div>}
      {d && (
        <>
          <div className="cp-kpis cp-patch-kpis">
            <StatCard label="State" value={<span className={`cp-badge cp-badge-${st.tone} cp-badge-wrap`}>{st.label}</span>} sub={st.detail} subColor={st.tone === "success" ? "success" : st.tone === "muted" ? "muted" : "danger"} />
            <StatCard label="Pending" value={num(d.pending_total)}
              sub={d.pending_total == null ? "unknown" : `${num(d.pending_security)} security · ${num(d.pending_critical)} critical`}
              subColor={d.pending_security ? "danger" : "muted"} />
            <StatCard label="Installed" value={num(d.installed_count)}
              sub={d.last_install_at ? `last ${fmtDay(d.last_install_at)} (${d.last_install_age_days} d ago)` : "no install date reported"} />
            <StatCard label="Reboot" value={d.reboot_pending == null ? "—" : d.reboot_pending ? "pending" : "not needed"}
              sub={d.reboot_pending ? `since ${fmtDate(d.reboot_since)}${d.detail?.reboot_detail ? ` · ${d.detail.reboot_detail}` : ""}` : d.detail?.reboot_detail || ""}
              subColor={d.reboot_pending ? "warning" : "muted"} />
          </div>
          <dl className="cp-patch-facts">
            {d.build && d.os_family === "windows" && (
              <div><dt>Build vs latest</dt>
                <dd>{d.build.status === "unknown" ? <span className="cp-cell-sub">unknown — {d.build.note || "no latest build entered for this version"}</span>
                  : d.build.status === "current" ? <Badge tone="success">current ({d.build.latest})</Badge>
                    : <><Badge tone="warning">behind by {d.build.behind_by}</Badge> latest {d.build.latest}{d.build.latest_kb ? ` (${d.build.latest_kb})` : ""}</>}</dd></div>
            )}
            {d.os_family === "linux" && (
              <div><dt>Kernel</dt><dd>running <code>{d.kernel_running || "—"}</code> · newest installed <code>{d.kernel_installed || "—"}</code>
                {d.detail?.services_need_restart ? <span className="cp-cell-sub"> · {d.detail.services_need_restart} process(es) run outdated libraries</span> : null}</dd></div>
            )}
            {d.detail?.defender && (
              <div><dt>Defender signatures</dt><dd>{d.detail.defender.signature_version || "—"}
                {d.detail.defender.signature_updated ? ` · updated ${fmtDate(d.detail.defender.signature_updated)}` : ""}
                {d.detail.defender.signature_age_days != null ? ` (${d.detail.defender.signature_age_days} d)` : ""}
                {d.detail.defender.engine_version ? ` · engine ${d.detail.defender.engine_version}` : ""}</dd></div>
            )}
            {d.detail?.failed_installs ? <div><dt>Failed installs</dt><dd>{d.detail.failed_installs} in Windows Update history</dd></div> : null}
            <div><dt>Sources</dt><dd className="cp-cell-sub">{Object.entries(d.detail?.sources || {}).map(([k, v]) => `${k}: ${v}`).join(" · ") || "—"}</dd></div>
            <div><dt>Scanned</dt><dd className="cp-cell-sub">{fmtDate(d.scanned_at)} on the machine · received {relativeTime(d.received_at)} · agent {d.agent_version || "?"}
              {d.detail?.items_truncated ? ` · list truncated by ${d.detail.items_truncated} rows` : ""}</dd></div>
            {errs.length > 0 && (
              <div><dt>Could not read</dt><dd className="cp-text-warning">{errs.map(([k, v]) => `${k}: ${v}`).join(" · ")}</dd></div>
            )}
          </dl>

          <div className="cp-filters cp-mt">
            {[["pending", `Pending (${d.counts?.pending ?? 0})`], ["installed", `Installed (${d.counts?.installed ?? 0})`], ["", "All"]].map(([k, label]) => (
              <button type="button" key={k || "all"} className={`cp-chip ${f.kind === k ? "is-active" : ""}`} onClick={() => setF({ ...f, kind: k })}>{label}</button>
            ))}
            <select value={f.severity} onChange={(e) => setF({ ...f, severity: e.target.value })} aria-label="Severity">
              <option value="">All severities</option>
              {SEVERITY_ORDER.map((s) => <option key={s} value={s}>{SEVERITY_LABEL[s]}</option>)}
            </select>
            <input className="cp-input" value={f.q} onChange={(e) => setF({ ...f, q: e.target.value })} placeholder="KB / package / title" aria-label="Search items" />
          </div>
          {rb && rb.row != null && <div className="cp-mt-sm" ref={reveal}>{rollback}</div>}
          {d.items.length ? (
            <div className="cp-table-wrap cp-mt-sm">
              <table className="cp-table cp-table-compact" aria-label="Patch items">
                <thead><tr><th>Kind</th><th>Id</th><th>Title</th><th>Severity</th><th>Date</th><th>Age</th><th>Source</th></tr></thead>
                <tbody>
                  {d.items.map((i) => (
                    <React.Fragment key={i.id}>
                    <tr className={i.kind === "pending" && (i.severity === "critical" || i.severity === "security") && (i.age_days || 0) >= overdueDays ? "cp-row-danger" : ""}>
                      <td><Badge tone={i.kind === "pending" ? "warning" : "muted"}>{i.kind}</Badge></td>
                      <td><code>{i.item_id || "—"}</code></td>
                      <td className="cp-cell-wrap">{i.title}
                        {i.advisory && <div className="cp-cell-sub">{i.advisory}{i.advisory_severity ? ` · ${i.advisory_severity}` : ""}</div>}
                        {i.msrc_severity && <div className="cp-cell-sub">MSRC {i.msrc_severity}{i.downloaded ? " · downloaded" : ""}{i.reboot_required ? " · needs reboot" : ""}</div>}
                        {canAdmin && i.kind === "installed" && (d.os_family !== "windows" || /^KB\d+/i.test(i.item_id || "")) && (
                          <div><button type="button" className="cp-btn cp-btn-ghost pj-row-btn" aria-label={`Roll back ${i.item_id || i.title}`}
                            onClick={() => setRb(d.os_family === "windows" ? { kb: i.item_id, title: i.title, row: i.id } : { pkg: i.item_id, row: i.id })}>Roll back...</button></div>)}
                      </td>
                      <td><Badge tone={severityTone(i.severity)}>{SEVERITY_LABEL[i.severity] || i.severity}</Badge></td>
                      <td className="cp-cell-sub">{i.date ? fmtDay(i.date) : i.first_seen ? <>first seen {fmtDay(i.first_seen)}</> : "—"}</td>
                      <td className="cp-cell-sub">{i.age_days != null ? `${i.age_days} d` : "—"}</td>
                      <td className="cp-cell-sub">{i.source || "—"}</td>
                    </tr>
                    </React.Fragment>
                  ))}
                </tbody>
              </table>
            </div>
          ) : <Empty>No items match this filter.</Empty>}
        </>
      )}
    </Drawer>
  );
}

/* ── latest Windows builds editor ──────────────────────────────────────────── */
export function BuildsEditor({ canEdit, onSaved }) {
  const [rows, setRows] = useState(null);
  const [draft, setDraft] = useState(null);
  const [err, setErr] = useState(null);
  const [saving, setSaving] = useState(false);

  const load = useCallback(async () => {
    try {
      const r = await api.get("/compliance/patches/builds", { skipGlobalLoader: true });
      setRows(r.data?.data || []);
    } catch (e) { setErr(errText(e)); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const start = () => setDraft((rows || []).map((b) => ({ build: b.build, label: b.label || "", latest_ubr: b.latest_ubr ?? "", latest_kb: b.latest_kb || "", released_at: (b.released_at || "").slice(0, 10), note: b.note || "" })));
  const save = async () => {
    setSaving(true); setErr(null);
    try {
      const builds = draft.filter((b) => b.build.trim()).map((b) => ({
        build: b.build.trim(), label: b.label.trim() || null, latest_ubr: b.latest_ubr === "" ? null : Number(b.latest_ubr),
        latest_kb: b.latest_kb.trim() || null, released_at: b.released_at || null, note: b.note.trim() || null,
      }));
      const r = await api.put("/compliance/patches/builds", { builds }, { skipGlobalLoader: true });
      setRows(r.data?.data || []);
      setDraft(null);
      onSaved && onSaved();
    } catch (e) { setErr(errText(e)); }
    finally { setSaving(false); }
  };
  const set = (i, k, v) => setDraft(draft.map((b, j) => (j === i ? { ...b, [k]: v } : b)));

  return (
    <div className="cp-card">
      <div className="cp-section-head">
        <div>
          <h3>Latest known Windows builds</h3>
          <p className="cp-lede">Entered by an administrator from the Microsoft release notes (build number → latest UBR). A Windows agent whose build.UBR is lower is shown as behind; a version with no row is unknown — nothing is guessed.</p>
        </div>
        {canEdit && !draft && <button type="button" className="cp-btn cp-btn-ghost" onClick={start} disabled={rows === null}>Edit</button>}
      </div>
      {err && <div className="cp-error" role="alert">{err}</div>}
      {draft ? (
        <div className="cp-table-wrap cp-mt-sm">
          <table className="cp-table cp-table-compact" aria-label="Edit latest builds">
            <thead><tr><th>Build</th><th>Label</th><th>Latest UBR</th><th>KB</th><th>Released</th><th>Note</th><th aria-label="Remove" /></tr></thead>
            <tbody>
              {draft.map((b, i) => (
                <tr key={i}>
                  <td><input className="cp-input cp-input-sm" value={b.build} onChange={(e) => set(i, "build", e.target.value)} placeholder="26100" aria-label="Build" /></td>
                  <td><input className="cp-input" value={b.label} onChange={(e) => set(i, "label", e.target.value)} placeholder="Windows 11 24H2" aria-label="Label" /></td>
                  <td><input className="cp-input cp-input-sm" type="number" value={b.latest_ubr} onChange={(e) => set(i, "latest_ubr", e.target.value)} placeholder="4770" aria-label="Latest UBR" /></td>
                  <td><input className="cp-input cp-input-sm" value={b.latest_kb} onChange={(e) => set(i, "latest_kb", e.target.value)} placeholder="KB5065426" aria-label="KB" /></td>
                  <td><input className="cp-input cp-input-sm" type="date" value={b.released_at} onChange={(e) => set(i, "released_at", e.target.value)} aria-label="Released" /></td>
                  <td><input className="cp-input" value={b.note} onChange={(e) => set(i, "note", e.target.value)} aria-label="Note" /></td>
                  <td><button type="button" className="cp-btn cp-btn-ghost" onClick={() => setDraft(draft.filter((_, j) => j !== i))} aria-label={`Remove build ${b.build}`}>Remove</button></td>
                </tr>
              ))}
            </tbody>
          </table>
          <div className="cp-attest-actions cp-mt-sm">
            <button type="button" className="cp-btn cp-btn-ghost" onClick={() => setDraft([...draft, { build: "", label: "", latest_ubr: "", latest_kb: "", released_at: "", note: "" }])}>Add row</button>
            <button type="button" className="cp-btn cp-btn-ghost" onClick={() => { setDraft(null); setErr(null); }} disabled={saving}>Cancel</button>
            <button type="button" className="cp-btn" onClick={save} disabled={saving}>{saving ? "Saving…" : "Save"}</button>
          </div>
        </div>
      ) : rows && rows.length ? (
        <div className="cp-table-wrap cp-mt-sm">
          <table className="cp-table cp-table-compact" aria-label="Latest builds">
            <thead><tr><th>Build</th><th>Label</th><th>Latest</th><th>KB</th><th>Released</th><th>Note</th><th>Updated</th></tr></thead>
            <tbody>
              {rows.map((b) => (
                <tr key={b.build}>
                  <td><code>{b.build}</code></td><td>{b.label || "—"}</td><td><code>{b.latest_ubr != null ? `${b.build}.${b.latest_ubr}` : "—"}</code></td>
                  <td>{b.latest_kb || "—"}</td><td className="cp-cell-sub">{b.released_at ? fmtDay(b.released_at) : "—"}</td>
                  <td className="cp-cell-wrap cp-cell-sub">{b.note || "—"}</td>
                  <td className="cp-cell-sub">{b.updated_by || "—"} · {relativeTime(b.updated_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : rows ? <Empty>No latest builds entered yet{canEdit ? " — click Edit and add one row per Windows version you run (e.g. build 26100 = Windows 11 24H2)." : " — an administrator adds them here."} Until then the build column reads “unknown”.</Empty> : null}
    </div>
  );
}

/* ── tab ───────────────────────────────────────────────────────────────────── */
export default function PatchesTab() {
  const me = useMe();
  const canEdit = me?.role === "super_admin" || me?.role === "admin";
  const canInstall = canEdit || me?.role === "analyst";
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [notice, setNotice] = useState(null);
  const [loading, setLoading] = useState(true);
  const [scanning, setScanning] = useState(null);
  const [f, setF] = useUrlFilters({ agent: "", state: "", os: "", q: "", pview: "jobs", pbatch: 0 });
  const [sel, setSel] = useState([]);              // v9.3: ticked agents for Install updates
  const [wizard, setWizard] = useState(null);      // agent names the wizard opened with
  const [opsKey, setOpsKey] = useState(0);

  const load = useCallback(async () => {
    setLoading(true); setError(null);
    try {
      const r = await api.get("/compliance/patches", { skipGlobalLoader: true });
      setData(r.data?.data || null);
    } catch (e) { setError(errText(e)); }
    finally { setLoading(false); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const say = (t) => { setNotice(t); setTimeout(() => setNotice(null), 8000); };
  const scan = async (agent) => {
    setScanning(agent); setError(null);
    try {
      const r = await api.post(`/compliance/patches/${encodeURIComponent(agent)}/scan`, null, { skipGlobalLoader: true, timeout: 920000 });
      const d = r.data?.data || {};
      say(`${agent}: inventory collected — ${d.pending_total ?? "?"} pending (${d.pending_security ?? "?"} security)${d.reboot_pending ? ", reboot pending" : ""}.`);
      await load();
    } catch (e) { setError(`${agent}: ${errText(e)}`); }
    finally { setScanning(null); }
  };

  const s = data?.summary;
  const rows = useMemo(() => sortPatchRows(filterPatchRows(data?.agents, f)), [data, f]);
  const osList = useMemo(() => [...new Set((data?.agents || []).map((r) => (r.inventory ? r.inventory.os_family : "none")))].sort(), [data]);
  const overdueDays = s?.overdue_days ?? 30;
  const toggleSel = (name) => setSel((p) => (p.includes(name) ? p.filter((x) => x !== name) : [...p, name]));
  const allSel = rows.length > 0 && rows.every((r) => sel.includes(r.agent_name));
  const jobStarted = (res, msg) => {
    setWizard(null);
    say(msg || "Patch job started.");
    setOpsKey((k) => k + 1);
    if (res?.batch?.id) setF({ pview: "jobs", pbatch: res.batch.id, agent: "" });
    else if (res?.schedule) setF({ pview: "schedules", agent: "" });
    else if (res?.id) setF({ pview: "jobs", pbatch: res.id, agent: "" });
  };

  return (
    <div className="cp-tab" role="tabpanel" id="compliance-panel-patches" aria-labelledby="compliance-tab-patches">
      {error && <div className="cp-error" role="alert">{String(error)} <button type="button" className="cp-btn cp-btn-ghost" onClick={() => setError(null)}>Dismiss</button></div>}
      {notice && <div className="cp-notice" role="status">{notice}</div>}

      <div className="cp-kpis">
        <StatCard loading={loading} label="Pending security updates" value={s ? num(s.pending_security_agents) : "—"}
          sub={s ? `agent(s) · ${num(s.pending_security_total)} updates in total` : ""} subColor={s && s.pending_security_agents ? "danger" : "success"} />
        <StatCard loading={loading} label={`Overdue (> ${overdueDays} d)`} value={s ? num(s.overdue_agents) : "—"}
          sub={s && s.sla ? `agent(s) past the patch SLA (critical ${s.sla.critical_days} d, important ${s.sla.important_days} d)` : "agent(s) with security updates pending beyond the PATCH-OVERDUE window"} subColor={s && s.overdue_agents ? "danger" : "success"} />
        <StatCard loading={loading} label="Reboot pending" value={s ? num(s.reboot_pending_agents) : "—"}
          sub={s ? `${num(s.reboot_overdue_agents)} waiting longer than ${s.reboot_days} d` : ""} subColor={s && s.reboot_overdue_agents ? "warning" : "success"} />
        <StatCard loading={loading} label="Build behind" value={s ? num(s.behind_build_agents) : "—"}
          sub="Windows agents below the latest known build" subColor={s && s.behind_build_agents ? "warning" : "success"} />
        <StatCard loading={loading} label="Inventory coverage" value={s ? `${num(s.with_inventory)} / ${num(s.agents)}` : "—"}
          sub={s ? (s.without_inventory.length ? `missing: ${s.without_inventory.slice(0, 4).join(", ")}${s.without_inventory.length > 4 ? " …" : ""}` : "every agent reported") : ""}
          subColor={s && s.without_inventory.length ? "warning" : "success"} />
        <StatCard loading={loading} label="Last scan" value={s && s.last_scan_at ? relativeTime(s.last_scan_at) : "—"}
          sub={s && s.oldest_scan_at ? `oldest ${relativeTime(s.oldest_scan_at)}` : "agents scan every 6 h"} />
      </div>

      <div className="cp-section-head cp-mt">
        <div>
          <h2>Patch level per agent</h2>
          <p className="cp-lede">From the patch collector on each agent (installed updates, pending updates with severity, reboot state). Click a row for the lists.</p>
        </div>
        <div className="cp-filters">
          <select value={f.state} onChange={(e) => setF({ state: e.target.value })} aria-label="Filter by state">
            <option value="">All agents</option>
            <option value="security">Pending security</option>
            <option value="overdue">Overdue</option>
            <option value="reboot">Reboot pending</option>
            <option value="unknown">Pending unknown</option>
            <option value="none">No inventory</option>
          </select>
          <select value={f.os} onChange={(e) => setF({ os: e.target.value })} aria-label="Filter by OS">
            <option value="">All OS</option>
            {osList.map((o) => <option key={o} value={o}>{o === "none" ? "no inventory" : o}</option>)}
          </select>
          <input className="cp-input" value={f.q} onChange={(e) => setF({ q: e.target.value }, { replace: true })} placeholder="agent / host" aria-label="Search agents" />
          <button type="button" className="cp-btn cp-btn-ghost" onClick={() => saveText(fleetCsv(rows), "guardlynx-patch-fleet.csv")} disabled={!rows.length}>Export CSV</button>
          <button type="button" className="cp-btn cp-btn-ghost" onClick={load} disabled={loading}>{loading ? "Refreshing…" : "Refresh"}</button>
          {canInstall && <button type="button" className="cp-btn" onClick={() => setWizard(sel)} disabled={!data}>
            {sel.length ? `Install updates on ${sel.length}...` : "Install updates..."}</button>}
        </div>
      </div>

      {data && !data.agents.length ? (
        <Empty>No agents enrolled. Install the RADIS-Agent (Installation page); agent v9.1 sends its patch inventory 90 s after start and every 6 h.</Empty>
      ) : data && !rows.length ? <Empty>No agent matches this filter.</Empty> : data ? (
        <div className="cp-table-wrap">
          <table className="cp-table cp-table-compact" aria-label="Patch level per agent">
            <thead><tr>{canInstall && <th className="pj-select-col"><input type="checkbox" aria-label="Select all agents shown" checked={allSel}
              onChange={() => setSel(allSel ? sel.filter((x) => !rows.some((r) => r.agent_name === x)) : [...new Set([...sel, ...rows.map((r) => r.agent_name)])])} /></th>}
              <th>Agent</th><th>OS</th><th>Build</th><th>Pending sec / crit / total</th><th>Overdue</th><th>Last install</th><th>Reboot</th><th>Scan age</th><th>State</th><th aria-label="Actions" /></tr></thead>
            <tbody>
              {rows.map((r) => {
                const inv = r.inventory;
                const st = patchState(inv, overdueDays, s?.reboot_days);
                return (
                  <tr key={r.agent_name} className={`cp-row-click ${f.agent === r.agent_name ? "is-selected" : ""}`} onClick={() => inv && setF({ agent: r.agent_name })}>
                    {canInstall && <td className="pj-select-col" onClick={(e) => e.stopPropagation()}><input type="checkbox" aria-label={`Select ${r.agent_name}`}
                      checked={sel.includes(r.agent_name)} onChange={() => toggleSel(r.agent_name)} /></td>}
                    <td><div className="cp-cell-title">{r.agent_name}</div><div className="cp-cell-sub">{r.host_name || ""} · {r.status || "—"}</div></td>
                    {inv ? (
                      <>
                        <td className="cp-cell-wrap">{inv.os_name || inv.os_family}{inv.os_version ? <div className="cp-cell-sub">{inv.os_version}</div> : null}</td>
                        <td><code>{inv.os_build || "—"}</code>
                          {inv.build && inv.build.status === "behind" && <div className="cp-cell-sub cp-text-warning">behind by {inv.build.behind_by} (latest {inv.build.latest})</div>}
                          {inv.build && inv.build.status === "current" && <div className="cp-cell-sub">current</div>}
                          {inv.build && inv.build.status === "unknown" && <div className="cp-cell-sub">latest unknown</div>}
                          {inv.os_family === "linux" && inv.kernel_installed && inv.kernel_installed !== inv.kernel_running && <div className="cp-cell-sub cp-text-warning">kernel {inv.kernel_installed} installed</div>}
                        </td>
                        <td>{inv.pending_total == null ? <Badge tone="warning" title={inv.errors?.pending}>unknown</Badge>
                          : <><strong className={inv.pending_security ? "cp-text-danger" : ""}>{num(inv.pending_security)}</strong> / {num(inv.pending_critical)} / {num(inv.pending_total)}</>}</td>
                        <td>{r.overdue_security ? <Badge tone="danger">{r.overdue_security}</Badge> : <span className="cp-cell-sub">—</span>}</td>
                        <td className="cp-cell-sub">{inv.last_install_at ? <>{fmtDay(inv.last_install_at)}<div>{inv.last_install_age_days} d ago</div></> : "—"}</td>
                        <td>{inv.reboot_pending == null ? <span className="cp-cell-sub">—</span> : inv.reboot_pending ? <Badge tone="warning">{inv.reboot_days != null ? `${inv.reboot_days} d` : "pending"}</Badge> : <Badge tone="success">no</Badge>}</td>
                        <td className="cp-cell-sub" title={fmtDate(inv.received_at)}>{inv.scan_age_hours != null ? `${inv.scan_age_hours} h` : "—"}
                          {Object.keys(inv.errors || {}).length ? <div className="cp-text-warning">{Object.keys(inv.errors).length} check(s) failed</div> : null}</td>
                        <td><span className={`cp-badge cp-badge-${st.tone} cp-badge-wrap`}>{st.label}</span></td>
                      </>
                    ) : (
                      <td colSpan={7} className="cp-cell-sub">No patch inventory yet — this agent needs v9.1 (patch collector) and must be online.</td>
                    )}
                    <td className="cp-cell-actions">
                      <button type="button" className="cp-btn cp-btn-ghost" onClick={(e) => { e.stopPropagation(); scan(r.agent_name); }} disabled={scanning === r.agent_name}>
                        {scanning === r.agent_name ? "Scanning…" : "Scan now"}
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : null}

      <PatchOps view={f.pview} batch={Number(f.pbatch) || 0} onView={(v) => setF({ pview: v })} onBatch={(id) => setF({ pbatch: id })}
        canInstall={canInstall} canAdmin={canEdit} refreshKey={opsKey} />

      <div className="cp-mt">
        <BuildsEditor canEdit={canEdit} onSaved={load} />
      </div>

      {f.agent && (
        <PatchDrawer agentName={f.agent} onClose={() => setF({ agent: "" })} onScan={scan} scanning={scanning} overdueDays={overdueDays}
          canAdmin={canEdit} canInstall={canInstall} onInstall={(names) => setWizard(names)} onJob={(batch, msg) => jobStarted({ batch }, msg)} />
      )}
      {wizard && <InstallWizard initialAgents={wizard} canSchedule={canEdit} onClose={() => setWizard(null)} onStarted={jobStarted} />}
    </div>
  );
}
