/* Patch schedules (v9.3): recurring maintenance windows that install updates. List with the next windows,
   Edit in a drawer (Save / Cancel), enable / disable, delete with an in-page confirm. Admin only for changes. */
import React, { useCallback, useEffect, useState } from "react";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import ScheduleEditor from "./ScheduleEditor";
import {
  reveal, Q, SCOPES, SCOPE_LABEL, REBOOT_POLICIES, REBOOT_LABEL, errText, listSchedules, saveSchedule, deleteSchedule, validateSchedule, when, targetBody,
  scheduleBody, RING_LABEL,
} from "./patchJobs";
import "./Patching.css";

function targetText(scope, groups) {
  if (!scope || scope.kind === "all") return `all agents${scope?.os ? ` (${scope.os})` : ""}`;
  if (scope.kind === "groups") return `groups ${(scope.group_ids || []).map((g) => groups.find((x) => String(x.group_id) === String(g))?.group_name || `#${g}`).join(", ")}${scope.os ? ` (${scope.os})` : ""}`;
  return `${(scope.agents || []).length} agent(s): ${(scope.agents || []).slice(0, 4).join(", ")}${(scope.agents || []).length > 4 ? " ..." : ""}`;
}

export function ScheduleDrawer({ schedule, groups, onClose, onSaved }) {
  const sc = schedule.scope || {};
  const pr = schedule.params || {};
  const [s, setS] = useState({ name: schedule.name, frequency: schedule.frequency, weekdays: schedule.weekdays || [], window_start: schedule.window_start,
    window_minutes: schedule.window_minutes, timezone: schedule.timezone, enabled: schedule.enabled, monthly: schedule.monthly || null,
    use_rings: !!schedule.use_rings, ring_gap_days: schedule.ring_gap_days || 0, ha_order: schedule.ha_order !== false });
  const [t, setT] = useState({ kind: sc.kind || "all", agents: sc.agents || [], group_ids: (sc.group_ids || []).map(String), os: sc.os || "" });
  const [p, setP] = useState({ scope: pr.scope || "security", items: pr.items || [], reboot_policy: pr.reboot?.policy || "if_required",
    reboot_delay: pr.reboot?.delay_minutes ?? 15, reboot_message: pr.reboot?.message || "" });
  const [cc, setCc] = useState({ concurrency: schedule.concurrency, stop_after_failures: schedule.stop_after_failures });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const errs = validateSchedule(s);
  const save = async () => {
    if (Object.keys(errs).length) { setError(Object.values(errs)[0]); return; }
    if (t.kind === "groups" && !t.group_ids.length) { setError("Select at least one group."); return; }
    if (t.kind === "agents" && !t.agents.length) { setError("No agent left in the target."); return; }
    setBusy(true); setError(null);
    try {
      const params = { scope: p.scope, reboot: { policy: p.reboot_policy, delay_minutes: Number(p.reboot_delay) || 0, message: p.reboot_message } };
      if (p.scope === "items") params.items = p.items;
      const d = await saveSchedule(schedule.id, { ...targetBody(t), name: s.name.trim(), enabled: !!s.enabled, params, ...scheduleBody(s),
        concurrency: Number(cc.concurrency) || 5, stop_after_failures: Number(cc.stop_after_failures) || 0 });
      onSaved(d?.message);
    } catch (e) { setError(errText(e)); setBusy(false); }
  };
  return (
    <Drawer title={schedule.id ? `Edit schedule - ${schedule.name}` : "New schedule"} onClose={onClose} closeOnScrim={false} width="xl">
      <div className="pj-form" aria-label="Edit schedule">
        {error && <div className="cp-error" role="alert">{error}</div>}
        <label className="pj-check"><input type="checkbox" checked={!!s.enabled} onChange={(e) => setS({ ...s, enabled: e.target.checked })} /> Enabled</label>
        <section className="pj-block"><h3>Window</h3><ScheduleEditor value={s} onChange={setS} idPrefix="pj-se" /></section>
        <section className="pj-block"><h3>Agents</h3>
          <div className="pj-radios" role="radiogroup" aria-label="Target">
            {[["all", "All agents"], ["groups", "Groups"], ["agents", "These agents"]].map(([k, l]) => (
              <label key={k} className={`pj-radio ${t.kind === k ? "is-on" : ""}`}><input type="radio" name="pj-se-t" checked={t.kind === k} onChange={() => setT({ ...t, kind: k })} /> {l}</label>))}
          </div>
          {t.kind === "groups" && (
            <div className="pj-radios cp-mt-sm" role="group" aria-label="Groups">{groups.map((g) => {
              const on = t.group_ids.includes(String(g.group_id));
              return <label key={g.group_id} className={`pj-radio ${on ? "is-on" : ""}`}><input type="checkbox" checked={on}
                onChange={() => setT({ ...t, group_ids: on ? t.group_ids.filter((x) => x !== String(g.group_id)) : [...t.group_ids, String(g.group_id)] })} /> {g.group_name}</label>;
            })}</div>)}
          {t.kind === "agents" && (
            <div className="pj-chips cp-mt-sm">{t.agents.map((a) => (
              <span key={a} className="pj-chip">{a} <button type="button" className="cp-btn cp-btn-ghost" style={{ padding: "0 4px" }} aria-label={`Remove ${a}`}
                onClick={() => setT({ ...t, agents: t.agents.filter((x) => x !== a) })}>x</button></span>))}
              {!t.agents.length && <span className="pj-hint">Pick agents on the Patches table and create a new schedule from Install updates.</span>}</div>)}
          <div className="pj-grid cp-mt-sm"><label className="pj-field" htmlFor="pj-se-os">Only this OS
            <select id="pj-se-os" value={t.os} onChange={(e) => setT({ ...t, os: e.target.value })}><option value="">Windows and Linux</option><option value="windows">Windows</option><option value="linux">Linux</option></select></label></div>
          <p className="pj-hint">macOS is not supported for patch jobs.</p>
        </section>
        <section className="pj-block"><h3>Updates and reboot</h3>
          <div className="pj-radios" role="radiogroup" aria-label="Which updates">
            {SCOPES.filter(([k]) => k !== "items" || p.scope === "items").map(([k, l]) => (
              <label key={k} className={`pj-radio ${p.scope === k ? "is-on" : ""}`}><input type="radio" name="pj-se-s" checked={p.scope === k} onChange={() => setP({ ...p, scope: k })} /> {l}</label>))}
          </div>
          {p.scope === "items" && <p className="pj-hint">{p.items.length} specific update(s): {p.items.slice(0, 6).join(", ")}</p>}
          <div className="pj-radios cp-mt-sm" role="radiogroup" aria-label="Reboot policy">
            {REBOOT_POLICIES.map(([k, l]) => (
              <label key={k} className={`pj-radio ${p.reboot_policy === k ? "is-on" : ""}`}><input type="radio" name="pj-se-r" checked={p.reboot_policy === k} onChange={() => setP({ ...p, reboot_policy: k })} /> {l}</label>))}
          </div>
          <div className="pj-grid cp-mt-sm">
            <label className="pj-field" htmlFor="pj-se-d">Reboot delay (minutes)<input id="pj-se-d" type="number" min="0" max="1440" value={p.reboot_delay} onChange={(e) => setP({ ...p, reboot_delay: e.target.value })} /></label>
            <label className="pj-field" htmlFor="pj-se-m" style={{ gridColumn: "1 / -1" }}>Message to signed-in Windows users<input id="pj-se-m" maxLength={250} value={p.reboot_message} onChange={(e) => setP({ ...p, reboot_message: e.target.value })} /></label>
            <label className="pj-field" htmlFor="pj-se-cc">Agents at a time<input id="pj-se-cc" type="number" min="1" max="100" value={cc.concurrency} onChange={(e) => setCc({ ...cc, concurrency: e.target.value })} /></label>
            <label className="pj-field" htmlFor="pj-se-sf">Stop after failures (0 = never)<input id="pj-se-sf" type="number" min="0" max="1000" value={cc.stop_after_failures} onChange={(e) => setCc({ ...cc, stop_after_failures: e.target.value })} /></label>
          </div>
        </section>
        <div className="pj-actions pj-actions-end">
          <button type="button" className="cp-btn cp-btn-ghost" onClick={onClose} disabled={busy}>Cancel</button>
          <button type="button" className="cp-btn" onClick={save} disabled={busy}>{busy ? "Saving..." : "Save"}</button>
        </div>
      </div>
    </Drawer>
  );
}

export default function SchedulesPanel({ canAdmin, refreshKey, onOpenBatch }) {
  const [rows, setRows] = useState(null);
  const [groups, setGroups] = useState([]);
  const [edit, setEdit] = useState(null);
  const [confirm, setConfirm] = useState(null);
  const [error, setError] = useState(null);
  const [msg, setMsg] = useState(null);
  const load = useCallback(async () => {
    try { setRows(await listSchedules()); } catch (e) { setError(errText(e)); setRows([]); }
  }, []);
  useEffect(() => { load(); }, [load, refreshKey]);
  useEffect(() => { api.get("/existing-groups", Q).then((r) => setGroups(r.data?.data?.groups || [])).catch(() => setGroups([])); }, []);
  const remove = async (s) => {
    try { const d = await deleteSchedule(s.id); setMsg(d?.message); setConfirm(null); load(); } catch (e) { setError(errText(e)); }
  };
  const toggle = async (s) => {
    try {
      const d = await saveSchedule(s.id, { ...targetBody(s.scope || { kind: "all" }), name: s.name, enabled: !s.enabled, params: s.params, ...scheduleBody(s),
        concurrency: s.concurrency, stop_after_failures: s.stop_after_failures });
      setMsg(d?.message); load();
    } catch (e) { setError(errText(e)); }
  };
  return (
    <div aria-label="Patch schedules">
      {error && <div className="cp-error" role="alert">{error}</div>}
      {msg && <div className="cp-notice" role="status">{msg}</div>}
      {rows && rows.length === 0 && (
        <div className="cp-empty">No patch schedule. {canAdmin ? <>Create one from <b>Install updates...</b> with "Recurring schedule": daily, weekly or monthly maintenance windows in your time zone.</> : "An administrator creates them from Install updates."}</div>)}
      {rows && rows.length > 0 && (
        <div className="cp-table-wrap">
          <table className="cp-table cp-table-compact pj-table" aria-label="Schedules">
            <thead><tr><th>Schedule</th><th>Window</th><th>Agents / updates</th><th>Next / last run</th><th aria-label="Actions" /></tr></thead>
            <tbody>{rows.map((s) => (
              <React.Fragment key={s.id}>
                <tr>
                  <td><div className="cp-cell-title">{s.name}</div>
                    <span className={`pj-pill ${s.enabled ? "pj-pill-success" : ""}`}>{s.enabled ? "enabled" : "disabled"}</span></td>
                  <td className="cp-cell-wrap">{s.description}
                    {s.upcoming?.length ? <ul className="pj-windows">{s.upcoming.map((w) => <li key={w.start}>{w.local}{w.blackout && <span className="pj-pill pj-pill-warning"> skipped: blackout {w.blackout}</span>}</li>)}</ul> : null}
                    {s.use_rings && <div className="cp-cell-sub">Rings: Test, Pilot, Production{s.ring_gap_days ? `, ${s.ring_gap_days} day(s) apart` : ", one after the other in the window"}
                      {s.ring_state ? ` - now at ring ${RING_LABEL[s.ring_state.ring] || s.ring_state.ring}` : ""}</div>}</td>
                  <td className="cp-cell-wrap">{targetText(s.scope, groups)}<div className="cp-cell-sub">{SCOPE_LABEL[s.params?.scope] || s.params?.scope} - reboot {REBOOT_LABEL[s.params?.reboot?.policy] || "-"}
                    {s.params?.reboot?.delay_minutes ? ` after ${s.params.reboot.delay_minutes} min` : ""} - {s.concurrency} at a time</div></td>
                  <td className="cp-cell-sub">next {when(s.next_run_at)}<div>last {when(s.last_run_at)}</div>
                    {s.last_result && <div>{s.last_result}{s.last_batch_id ? <> - <button type="button" className="cp-btn cp-btn-ghost" style={{ padding: "0 4px" }} onClick={() => onOpenBatch && onOpenBatch(s.last_batch_id)}>batch #{s.last_batch_id}</button></> : null}</div>}</td>
                  <td className="cp-cell-actions">{canAdmin && (
                    <div className="pj-actions">
                      <button type="button" className="cp-btn cp-btn-ghost" onClick={() => setEdit(s)}>Edit</button>
                      <button type="button" className="cp-btn cp-btn-ghost" onClick={() => toggle(s)}>{s.enabled ? "Disable" : "Enable"}</button>
                      <button type="button" className="cp-btn cp-btn-ghost" onClick={() => setConfirm(s.id)} aria-label={`Delete ${s.name}`}>Delete</button>
                    </div>)}</td>
                </tr>
              </React.Fragment>))}</tbody>
          </table>
        </div>)}
      {confirm && (() => {
        const s = (rows || []).find((x) => x.id === confirm);
        return s ? (
          <div className="pj-confirm" role="alertdialog" aria-label="Confirm delete" ref={reveal}>
            <span>Delete the schedule "{s.name}"? No new window will start; batches it already created stay in Patch jobs.</span>
            <div className="pj-actions">
              <button type="button" className="cp-btn" onClick={() => remove(s)}>Delete schedule</button>
              <button type="button" className="cp-btn cp-btn-ghost" onClick={() => setConfirm(null)}>Keep it</button>
            </div>
          </div>) : null;
      })()}
      {edit && <ScheduleDrawer schedule={edit} groups={groups} onClose={() => setEdit(null)} onSaved={(m) => { setEdit(null); setMsg(m); load(); }} />}
    </div>
  );
}
