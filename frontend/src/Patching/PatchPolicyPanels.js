/* Compliance -> Patches (v9.16): Policy (SLA by severity, deferral), Approvals, Exceptions, Blackout dates, Rings and HA sets.
   Every change is made with Save / Add and can be cancelled; ending or deleting asks in the page first. Changes: admin only. */
import React, { useCallback, useEffect, useMemo, useState } from "react";

import {
  errText, reveal, listTimezones, browserTimezone, getPolicy, savePolicy, getSla, getUpdates, approveUpdate, unapproveUpdate, listBlackouts, saveBlackout,
  deleteBlackout, listExceptions, addException, endException, getRings, setRings, day, RINGS, RING_LABEL, osLabel,
} from "./patchJobs";
import "./Patching.css";

const Msg = ({ error, msg }) => (<>
  {error && <div className="cp-error" role="alert">{error}</div>}
  {msg && <div className="cp-notice" role="status">{msg}</div>}
</>);
const useLoad = (fn, refreshKey) => {
  const [d, setD] = useState(null);
  const [error, setError] = useState(null);
  const load = useCallback(async () => { try { setD(await fn()); setError(null); } catch (e) { setError(errText(e)); } }, [fn]);
  useEffect(() => { load(); }, [load, refreshKey]);
  return [d, load, error, setError];
};

/* ── Policy: SLA and deferral ─────────────────────────────────────────────── */
export function PolicyPanel({ canAdmin, refreshKey }) {
  const [p, loadP, perr] = useLoad(getPolicy, refreshKey);
  const [sla, loadSla, serr] = useLoad(getSla, refreshKey);
  const [f, setF] = useState(null);
  const [zones, setZones] = useState([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [msg, setMsg] = useState(null);
  const [open, setOpen] = useState(null);
  useEffect(() => { listTimezones().then(setZones).catch(() => setZones([])); }, []);
  const stored = p ? { sla_critical_days: p.sla_critical_days, sla_important_days: p.sla_important_days, kev_as_critical: p.kev_as_critical, defer_days: p.defer_days,
    timezone: p.saved ? p.timezone : browserTimezone() } : null;
  const v = f || stored;
  if (!v) return <Msg error={perr} />;
  const dirty = !!f && JSON.stringify(f) !== JSON.stringify({ ...stored, timezone: p.timezone });
  const bad = !(Number(v.sla_critical_days) >= 1 && Number(v.sla_important_days) >= 1) ? "The limits are 1 to 365 days."
    : Number(v.sla_critical_days) > Number(v.sla_important_days) ? "The limit for critical updates cannot be longer than the limit for important ones."
      : !(Number(v.defer_days) >= 0 && Number(v.defer_days) <= 90) ? "The deferral is 0 to 90 days." : null;
  const set = (k, x) => { setF({ ...v, [k]: x }); setMsg(null); };
  const save = async () => {
    setBusy(true); setError(null);
    try {
      const r = await savePolicy({ sla_critical_days: Number(v.sla_critical_days), sla_important_days: Number(v.sla_important_days), kev_as_critical: !!v.kev_as_critical,
        defer_days: Number(v.defer_days), timezone: v.timezone });
      setMsg(r?.message); setF(null); await loadP(); await loadSla();
    } catch (e) { setError(errText(e)); }
    setBusy(false);
  };
  const t = sla?.totals;
  return (
    <div aria-label="Patch policy" className="pj-policy">
      <Msg error={error || perr || serr} msg={msg} />
      <section className="pj-block" aria-labelledby="pp-sla-h">
        <h3 id="pp-sla-h">Patch SLA and deferral</h3>
        {!p.saved && <p className="pj-hint">Nothing is saved yet: the defaults below apply (critical 7 days, important 30 days, no deferral).</p>}
        <div className="pj-grid">
          <div className="pj-field"><label htmlFor="pp-crit">Critical updates: install within (days)</label>
            <input id="pp-crit" type="number" min="1" max="365" disabled={!canAdmin} value={v.sla_critical_days} onChange={(e) => set("sla_critical_days", e.target.value)} /></div>
          <div className="pj-field"><label htmlFor="pp-imp">Important security updates: install within (days)</label>
            <input id="pp-imp" type="number" min="1" max="365" disabled={!canAdmin} value={v.sla_important_days} onChange={(e) => set("sla_important_days", e.target.value)} /></div>
          <div className="pj-field"><label htmlFor="pp-defer">Deferral: install only updates released at least (days) ago</label>
            <input id="pp-defer" type="number" min="0" max="90" disabled={!canAdmin} value={v.defer_days} onChange={(e) => set("defer_days", e.target.value)} /></div>
          <div className="pj-field"><label htmlFor="pp-tz">Time zone for days</label>
            <select id="pp-tz" disabled={!canAdmin} value={v.timezone} onChange={(e) => set("timezone", e.target.value)}>
              {!zones.includes(v.timezone) && <option value={v.timezone}>{v.timezone}</option>}
              {zones.map((z) => <option key={z} value={z}>{z}</option>)}</select></div>
        </div>
        <label className="pj-check"><input type="checkbox" disabled={!canAdmin} checked={!!v.kev_as_critical} onChange={(e) => set("kev_as_critical", e.target.checked)} />
          An update against an actively exploited vulnerability (CISA KEV) gets the critical limit, whatever its vendor severity</label>
        <p className="pj-hint">An update past its limit raises the alert PATCH-OVERDUE for its machine. Deferral 0 = off. A deferred update is installed earlier when an admin
          approves it under Approvals; updates you pick by name in Install updates are not deferred. An update's age counts from its release date; where the package
          manager gives none (most Linux packages), from the day it was first seen pending on any machine.</p>
        {bad && <span className="pj-field-err">{bad}</span>}
        {canAdmin ? (
          <div className="pj-actions">
            <button type="button" className="cp-btn" disabled={busy || !!bad || (!dirty && p.saved)} onClick={save}>{busy ? "Saving..." : "Save"}</button>
            <button type="button" className="cp-btn cp-btn-ghost" disabled={busy || !f} onClick={() => { setF(null); setError(null); }}>Cancel</button>
            {p.updated_by && <span className="cp-cell-sub">last saved by {p.updated_by}, {new Date(p.updated_at).toLocaleString()}</span>}
          </div>) : <p className="pj-hint">Only an administrator can change the policy.</p>}
      </section>
      <section className="pj-block" aria-labelledby="pp-status-h">
        <h3 id="pp-status-h">Machines against the SLA</h3>
        {!sla ? <p className="pj-hint">Loading...</p> : t.machines === 0 ? <div className="cp-empty">No machine has reported its updates yet. Agents scan every 6 hours.</div> : (<>
          <div className="pj-stats" role="group" aria-label="SLA totals">
            <div className="pj-stat"><span>Machines within the SLA</span><b>{t.compliant} of {t.machines}</b><i>{t.percent}%</i></div>
            <div className="pj-stat"><span>Actively exploited, overdue</span><b className={t.kev_overdue ? "pj-num-bad" : ""}>{t.kev_overdue}</b></div>
            <div className="pj-stat"><span>Critical, overdue</span><b className={t.critical_overdue ? "pj-num-bad" : ""}>{t.critical_overdue}</b></div>
            <div className="pj-stat"><span>Important, overdue</span><b className={t.important_overdue ? "pj-num-warn" : ""}>{t.important_overdue}</b></div>
            <div className="pj-stat"><span>Excepted updates</span><b>{t.excepted}</b></div>
          </div>
          <div className="cp-table-wrap">
            <table className="cp-table cp-table-compact pj-table" aria-label="Machines against the SLA">
              <thead><tr><th scope="col">Machine</th><th scope="col">State</th><th scope="col">Overdue</th><th scope="col">Within limit</th><th scope="col">Excepted</th><th aria-label="Details" /></tr></thead>
              <tbody>{sla.agents.map((a) => (
                <React.Fragment key={a.agent_name}>
                  <tr>
                    <th scope="row"><div className="cp-cell-title">{a.agent_name}</div><div className="cp-cell-sub">{osLabel(a.os)}</div></th>
                    <td><span className={`pj-pill ${a.compliant ? "pj-pill-success" : a.kev_overdue || a.critical_overdue ? "pj-pill-danger" : "pj-pill-warning"}`}>
                      {a.compliant ? "within the SLA" : `overdue by up to ${a.worst_overdue_days} d`}</span></td>
                    <td className="cp-cell-wrap">{a.compliant ? "-" : [a.kev_overdue ? `${a.kev_overdue} actively exploited` : null, `${a.critical_overdue} critical`, `${a.important_overdue} important`].filter(Boolean).join(", ")}</td>
                    <td>{a.within}</td><td>{a.excepted}</td>
                    <td className="cp-cell-actions">{a.overdue.length > 0 && (
                      <button type="button" className="cp-btn cp-btn-ghost" aria-expanded={open === a.agent_name} aria-label={`Overdue updates of ${a.agent_name}`}
                        onClick={() => setOpen(open === a.agent_name ? null : a.agent_name)}>{open === a.agent_name ? "Hide" : "Show"}</button>)}</td>
                  </tr>
                  {open === a.agent_name && (
                    <tr><td colSpan={6}>
                      <ul className="pj-overdue" aria-label={`Overdue on ${a.agent_name}`}>{a.overdue.map((o) => (
                        <li key={o.item}><b>{o.item}</b> {o.title && o.title !== o.item ? <span className="cp-cell-sub">{o.title}</span> : null}
                          {o.kev && <span className="pj-pill pj-pill-danger">actively exploited</span>}
                          <span className="cp-cell-sub"> {o.severity}, pending {o.age} days, limit {o.days} days: {o.overdue_by} day(s) over</span></li>))}</ul>
                    </td></tr>)}
                </React.Fragment>))}</tbody>
            </table>
          </div>
        </>)}
      </section>
    </div>
  );
}

/* ── Approvals: what the deferral holds back ─────────────────────────────── */
const SEV_TONE = { critical: "pj-pill-danger", security: "pj-pill-warning" };

export function ApprovalsPanel({ canAdmin, refreshKey }) {
  const [d, load, lerr] = useLoad(getUpdates, refreshKey);
  const [show, setShow] = useState("deferred");
  const [q, setQ] = useState("");
  const [pick, setPick] = useState(null);                 // {item_id, note} being approved
  const [confirm, setConfirm] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [msg, setMsg] = useState(null);
  const rows = useMemo(() => {
    const t = q.trim().toLowerCase();
    return (d?.updates || []).filter((u) => (show === "all" || u.state === show) && (!t || `${u.item_id} ${u.title || ""}`.toLowerCase().includes(t)));
  }, [d, show, q]);
  if (!d) return <Msg error={lerr} />;
  const act = async (fn) => { setBusy(true); setError(null); try { const r = await fn(); setMsg(r?.message); setPick(null); setConfirm(null); await load(); } catch (e) { setError(errText(e)); } setBusy(false); };
  return (
    <div aria-label="Update approvals">
      <Msg error={error || lerr} msg={msg} />
      <p className="pj-hint">{d.defer_days
        ? `Updates released less than ${d.defer_days} days ago are held back: ${d.deferred} held now, ${d.approved} approved. Approving an update releases it on every machine and in every schedule from the next run.`
        : "No deferral is set (Policy): every update is installed as soon as a schedule or a batch runs. This list shows what is pending."}</p>
      <div className="pj-grid">
        <div className="pj-field"><label htmlFor="pa-show">Show</label>
          <select id="pa-show" value={show} onChange={(e) => setShow(e.target.value)}>
            <option value="deferred">Held back by the deferral</option><option value="approved">Approved</option><option value="due">Old enough</option><option value="all">All pending updates</option></select></div>
        <div className="pj-field"><label htmlFor="pa-q">Find a KB or package</label><input id="pa-q" value={q} onChange={(e) => setQ(e.target.value)} placeholder="KB5070000" /></div>
      </div>
      {rows.length === 0 ? <div className="cp-empty">{show === "deferred" ? (d.defer_days ? "No update is held back right now." : "Nothing is held back: no deferral is set.") : "No update matches."}</div> : (
        <div className="cp-table-wrap">
          <table className="cp-table cp-table-compact pj-table" aria-label="Pending updates">
            <thead><tr><th scope="col">Update</th><th scope="col">Severity</th><th scope="col">Machines</th><th scope="col">Age</th><th scope="col">State</th><th aria-label="Actions" /></tr></thead>
            <tbody>{rows.slice(0, 300).map((u) => (
              <tr key={u.item_id}>
                <th scope="row"><div className="cp-cell-title">{u.item_id}</div>{u.title && u.title !== u.item_id && <div className="cp-cell-sub cp-cell-wrap">{u.title}</div>}</th>
                <td><span className={`pj-pill ${SEV_TONE[u.severity] || ""}`}>{u.severity || "other"}</span></td>
                <td>{u.machines}</td>
                <td className="cp-cell-sub">{u.age == null ? "not known" : `${u.age} d`}{!u.has_release_date && u.age != null ? " (since first seen)" : ""}</td>
                <td className="cp-cell-wrap">{u.state === "deferred" ? <>held {u.days_left} more day(s), until {day(u.release_on)}</>
                  : u.state === "approved" ? <>approved by {u.approved_by}{u.note ? <div className="cp-cell-sub">{u.note}</div> : null}</>
                    : u.state === "due" ? "old enough - installed at the next run" : "no deferral"}</td>
                <td className="cp-cell-actions">{canAdmin && u.state === "deferred" && <button type="button" className="cp-btn cp-btn-ghost" aria-label={`Approve ${u.item_id}`} onClick={() => { setPick({ item_id: u.item_id, note: "" }); setConfirm(null); }}>Approve</button>}
                  {canAdmin && u.state === "approved" && <button type="button" className="cp-btn cp-btn-ghost" aria-label={`Take back the approval of ${u.item_id}`} onClick={() => { setConfirm(u.item_id); setPick(null); }}>Take back</button>}</td>
              </tr>))}</tbody>
          </table>
          {rows.length > 300 && <p className="pj-hint">Showing the first 300 of {rows.length}. Narrow the list with the search box.</p>}
        </div>)}
      {pick && (
        <div className="pj-confirm pj-confirm-calm" role="group" aria-label="Approve update" ref={reveal}>
          <span>Approve <b>{pick.item_id}</b>? It is then installed at the next run although it is younger than {d.defer_days} days - on every machine it is pending on.</span>
          <div className="pj-field"><label htmlFor="pa-note">Why (kept with the approval)</label>
            <input id="pa-note" maxLength={300} value={pick.note} onChange={(e) => setPick({ ...pick, note: e.target.value })} placeholder="fixes an actively exploited vulnerability" /></div>
          <div className="pj-actions">
            <button type="button" className="cp-btn" disabled={busy} onClick={() => act(() => approveUpdate(pick.item_id, pick.note.trim()))}>Approve</button>
            <button type="button" className="cp-btn cp-btn-ghost" disabled={busy} onClick={() => setPick(null)}>Cancel</button>
          </div>
        </div>)}
      {confirm && (
        <div className="pj-confirm" role="alertdialog" aria-label="Take back approval" ref={reveal}>
          <span>Take back the approval of <b>{confirm}</b>? It is held again until it is old enough.</span>
          <div className="pj-actions">
            <button type="button" className="cp-btn" disabled={busy} onClick={() => act(() => unapproveUpdate(confirm))}>Take back</button>
            <button type="button" className="cp-btn cp-btn-ghost" disabled={busy} onClick={() => setConfirm(null)}>Keep it</button>
          </div>
        </div>)}
    </div>
  );
}

/* ── Exceptions ───────────────────────────────────────────────────────────── */
const plusDays = (n) => { const d = new Date(Date.now() + n * 86400000); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`; };
const EMPTY_EX = () => ({ what: "machine", agent_name: "", item_id: "", reason: "", approver: "", expires_on: plusDays(30) });

export function ExceptionsPanel({ canAdmin, refreshKey }) {
  const [all, setAll] = useState(false);
  const fetcher = useCallback(() => listExceptions(all), [all]);
  const [rows, load, lerr] = useLoad(fetcher, refreshKey);
  const [agents, setAgents] = useState([]);
  const [f, setF] = useState(null);
  const [confirm, setConfirm] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [msg, setMsg] = useState(null);
  useEffect(() => { getRings().then((d) => setAgents((d?.agents || []).map((a) => a.agent_name))).catch(() => setAgents([])); }, []);
  const errs = f ? [
    f.what !== "update" && !f.agent_name ? "Choose the machine." : null, f.what !== "machine" && !f.item_id.trim() ? "Enter the KB or package." : null,
    f.reason.trim().length < 5 ? "Give the reason (at least 5 characters)." : null, f.approver.trim().length < 2 ? "Name who approved it." : null,
    !f.expires_on || f.expires_on < plusDays(0) ? "The last day cannot be in the past." : f.expires_on > plusDays(366) ? "At most one year - renew it when it ends." : null].filter(Boolean) : [];
  const add = async () => {
    setBusy(true); setError(null);
    try {
      const r = await addException({ agent_name: f.what !== "update" ? f.agent_name : null, item_id: f.what !== "machine" ? f.item_id.trim() : null,
        reason: f.reason.trim(), approver: f.approver.trim(), expires_on: f.expires_on });
      setMsg(r?.message); setF(null); await load();
    } catch (e) { setError(errText(e)); }
    setBusy(false);
  };
  const end = async (e) => { setBusy(true); try { const r = await endException(e.id); setMsg(r?.message); setConfirm(null); await load(); } catch (x) { setError(errText(x)); } setBusy(false); };
  return (
    <div aria-label="Patch exceptions">
      <Msg error={error || lerr} msg={msg} />
      <p className="pj-hint">An exception leaves a machine, an update, or one update on one machine out of patching until a day you set. It is not installed, not counted
        as overdue, and every job says so in its log. When the day has passed the exception ends by itself and patching resumes; both are in the audit log.</p>
      <div className="pj-actions">
        {canAdmin && !f && <button type="button" className="cp-btn" onClick={() => { setF(EMPTY_EX()); setMsg(null); }}>Add exception</button>}
        <label className="pj-check"><input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} /> Also show ended and expired ones</label>
      </div>
      {f && (
        <section className="pj-block" aria-label="New exception" ref={reveal}>
          <h3>New exception</h3>
          <div className="pj-radios" role="radiogroup" aria-label="What is excepted">
            {[["machine", "A whole machine"], ["update", "One update on every machine"], ["both", "One update on one machine"]].map(([k, l]) => (
              <label key={k} className={`pj-radio ${f.what === k ? "is-on" : ""}`}><input type="radio" name="pe-what" checked={f.what === k} onChange={() => setF({ ...f, what: k })} /> {l}</label>))}
          </div>
          <div className="pj-grid">
            {f.what !== "update" && (
              <div className="pj-field"><label htmlFor="pe-agent">Machine</label>
                <select id="pe-agent" value={f.agent_name} onChange={(e) => setF({ ...f, agent_name: e.target.value })}>
                  <option value="">Choose...</option>{agents.map((a) => <option key={a} value={a}>{a}</option>)}</select></div>)}
            {f.what !== "machine" && (
              <div className="pj-field"><label htmlFor="pe-item">Update (KB number or package name)</label>
                <input id="pe-item" maxLength={128} value={f.item_id} onChange={(e) => setF({ ...f, item_id: e.target.value })} placeholder="KB5070000 or openssl-libs" /></div>)}
            <div className="pj-field"><label htmlFor="pe-until">Last day of the exception</label>
              <input id="pe-until" type="date" min={plusDays(0)} max={plusDays(366)} value={f.expires_on} onChange={(e) => setF({ ...f, expires_on: e.target.value })} /></div>
            <div className="pj-field"><label htmlFor="pe-approver">Approved by</label>
              <input id="pe-approver" maxLength={255} value={f.approver} onChange={(e) => setF({ ...f, approver: e.target.value })} placeholder="name or e-mail" /></div>
            <div className="pj-field" style={{ gridColumn: "1 / -1" }}><label htmlFor="pe-reason">Reason</label>
              <input id="pe-reason" maxLength={1000} value={f.reason} onChange={(e) => setF({ ...f, reason: e.target.value })} placeholder="the ERP vendor has not certified this update yet" /></div>
          </div>
          {errs.length > 0 && <span className="pj-field-err">{errs[0]}</span>}
          <div className="pj-actions">
            <button type="button" className="cp-btn" disabled={busy || errs.length > 0} onClick={add}>{busy ? "Saving..." : "Save exception"}</button>
            <button type="button" className="cp-btn cp-btn-ghost" disabled={busy} onClick={() => setF(null)}>Cancel</button>
          </div>
        </section>)}
      {rows && rows.length === 0 && <div className="cp-empty">{all ? "No exception was ever recorded." : "No active exception: every machine and every update is patched."}</div>}
      {rows && rows.length > 0 && (
        <div className="cp-table-wrap">
          <table className="cp-table cp-table-compact pj-table" aria-label="Exceptions">
            <thead><tr><th scope="col">Excepted</th><th scope="col">Reason</th><th scope="col">Approved by</th><th scope="col">Until</th><th scope="col">State</th><th aria-label="Actions" /></tr></thead>
            <tbody>{rows.map((e) => (
              <tr key={e.id}>
                <th scope="row" className="cp-cell-wrap">{e.item_id ? <b>{e.item_id}</b> : "every update"} <span className="cp-cell-sub">on</span> {e.agent_name || "every machine"}</th>
                <td className="cp-cell-wrap">{e.reason}<div className="cp-cell-sub">recorded by {e.created_by}</div></td>
                <td>{e.approver}</td>
                <td>{day(e.expires_on)}</td>
                <td><span className={`pj-pill ${e.state === "active" ? (e.days_left <= 7 ? "pj-pill-warning" : "pj-pill-success") : ""}`}>
                  {e.state === "active" ? `active, ${e.days_left} day(s) left` : e.state === "ended" ? `ended by ${e.ended_by}` : "expired"}</span></td>
                <td className="cp-cell-actions">{canAdmin && e.state === "active" && <button type="button" className="cp-btn cp-btn-ghost" aria-label={`End the exception for ${e.item_id || "every update"} on ${e.agent_name || "every machine"}`} onClick={() => setConfirm(e)}>End now</button>}</td>
              </tr>))}</tbody>
          </table>
        </div>)}
      {confirm && (
        <div className="pj-confirm" role="alertdialog" aria-label="End exception" ref={reveal}>
          <span>End the exception for {confirm.item_id || "every update"} on {confirm.agent_name || "every machine"} today? From the next run it is patched again.</span>
          <div className="pj-actions">
            <button type="button" className="cp-btn" disabled={busy} onClick={() => end(confirm)}>End exception</button>
            <button type="button" className="cp-btn cp-btn-ghost" disabled={busy} onClick={() => setConfirm(null)}>Keep it</button>
          </div>
        </div>)}
    </div>
  );
}

/* ── Blackout dates ───────────────────────────────────────────────────────── */
const EMPTY_BO = () => ({ id: null, name: "", start_date: plusDays(1), end_date: plusDays(1), yearly: false, note: "" });
const BO_STATE = { now: ["today", "pj-pill-danger"], coming: ["coming", "pj-pill-success"], past: ["past", ""] };

export function BlackoutsPanel({ canAdmin, refreshKey }) {
  const [rows, load, lerr] = useLoad(listBlackouts, refreshKey);
  const [f, setF] = useState(null);
  const [confirm, setConfirm] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [msg, setMsg] = useState(null);
  const bad = f ? (!f.name.trim() ? "Name the blackout." : !f.start_date || !f.end_date ? "Give the first and the last day." : f.end_date < f.start_date ? "The last day is before the first day."
    : (new Date(f.end_date) - new Date(f.start_date)) / 86400000 > 92 ? "At most 92 days." : null) : null;
  const save = async () => {
    setBusy(true); setError(null);
    try {
      const r = await saveBlackout(f.id, { name: f.name.trim(), start_date: f.start_date, end_date: f.end_date, yearly: !!f.yearly, note: f.note.trim() || null });
      setMsg(r?.message); setF(null); await load();
    } catch (e) { setError(errText(e)); }
    setBusy(false);
  };
  const remove = async (b) => { setBusy(true); try { const r = await deleteBlackout(b.id); setMsg(r?.message); setConfirm(null); await load(); } catch (e) { setError(errText(e)); } setBusy(false); };
  return (
    <div aria-label="Blackout dates">
      <Msg error={error || lerr} msg={msg} />
      <p className="pj-hint">On a blackout day no schedule installs or restarts anything: a window that starts or ends on such a day (in the schedule's own time zone) is skipped,
        and the schedule says so. A manual Install updates on such a day asks for a confirmation first. Use it for month-end closing, stock-taking, festivals.</p>
      {canAdmin && !f && <div className="pj-actions"><button type="button" className="cp-btn" onClick={() => { setF(EMPTY_BO()); setMsg(null); }}>Add blackout dates</button></div>}
      {f && (
        <section className="pj-block" aria-label={f.id ? "Edit blackout" : "New blackout"} ref={reveal}>
          <h3>{f.id ? "Edit blackout dates" : "New blackout dates"}</h3>
          <div className="pj-grid">
            <div className="pj-field"><label htmlFor="pb-name">Name</label><input id="pb-name" maxLength={120} value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="Month-end closing" /></div>
            <div className="pj-field"><label htmlFor="pb-from">First day</label><input id="pb-from" type="date" value={f.start_date}
              onChange={(e) => setF({ ...f, start_date: e.target.value, end_date: f.end_date < e.target.value ? e.target.value : f.end_date })} /></div>
            <div className="pj-field"><label htmlFor="pb-to">Last day (included)</label><input id="pb-to" type="date" min={f.start_date} value={f.end_date} onChange={(e) => setF({ ...f, end_date: e.target.value })} /></div>
            <div className="pj-field" style={{ gridColumn: "1 / -1" }}><label htmlFor="pb-note">Note</label><input id="pb-note" maxLength={300} value={f.note} onChange={(e) => setF({ ...f, note: e.target.value })} /></div>
          </div>
          <label className="pj-check"><input type="checkbox" checked={!!f.yearly} onChange={(e) => setF({ ...f, yearly: e.target.checked })} /> The same days every year</label>
          {bad && <span className="pj-field-err">{bad}</span>}
          <div className="pj-actions">
            <button type="button" className="cp-btn" disabled={busy || !!bad} onClick={save}>{busy ? "Saving..." : "Save"}</button>
            <button type="button" className="cp-btn cp-btn-ghost" disabled={busy} onClick={() => setF(null)}>Cancel</button>
          </div>
        </section>)}
      {rows && rows.length === 0 && <div className="cp-empty">No blackout dates: schedules run in every window.</div>}
      {rows && rows.length > 0 && (
        <div className="cp-table-wrap">
          <table className="cp-table cp-table-compact pj-table" aria-label="Blackout dates">
            <thead><tr><th scope="col">Blackout</th><th scope="col">Days</th><th scope="col">State</th><th scope="col">Added by</th><th aria-label="Actions" /></tr></thead>
            <tbody>{rows.map((b) => (
              <tr key={b.id}>
                <th scope="row"><div className="cp-cell-title">{b.name}</div>{b.note && <div className="cp-cell-sub cp-cell-wrap">{b.note}</div>}</th>
                <td>{b.start_date === b.end_date ? day(b.start_date) : `${day(b.start_date)} to ${day(b.end_date)}`}{b.yearly && <div className="cp-cell-sub">every year</div>}</td>
                <td><span className={`pj-pill ${(BO_STATE[b.state] || [])[1] || ""}`}>{(BO_STATE[b.state] || [b.state])[0]}</span></td>
                <td className="cp-cell-sub">{b.created_by || "-"}</td>
                <td className="cp-cell-actions">{canAdmin && (
                  <div className="pj-actions">
                    <button type="button" className="cp-btn cp-btn-ghost" aria-label={`Edit ${b.name}`} onClick={() => { setF({ id: b.id, name: b.name, start_date: b.start_date, end_date: b.end_date, yearly: b.yearly, note: b.note || "" }); setConfirm(null); }}>Edit</button>
                    <button type="button" className="cp-btn cp-btn-ghost" aria-label={`Delete ${b.name}`} onClick={() => setConfirm(b)}>Delete</button>
                  </div>)}</td>
              </tr>))}</tbody>
          </table>
        </div>)}
      {confirm && (
        <div className="pj-confirm" role="alertdialog" aria-label="Delete blackout" ref={reveal}>
          <span>Delete the blackout "{confirm.name}"? Schedules then run on those days again.</span>
          <div className="pj-actions">
            <button type="button" className="cp-btn" disabled={busy} onClick={() => remove(confirm)}>Delete</button>
            <button type="button" className="cp-btn cp-btn-ghost" disabled={busy} onClick={() => setConfirm(null)}>Keep it</button>
          </div>
        </div>)}
    </div>
  );
}

/* ── Rings and HA sets ────────────────────────────────────────────────────── */
export function RingsPanel({ canAdmin, refreshKey }) {
  const [d, load, lerr] = useLoad(getRings, refreshKey);
  const [sel, setSel] = useState([]);
  const [q, setQ] = useState("");
  const [ring, setRing] = useState("");
  const [ha, setHa] = useState("");
  const [haMode, setHaMode] = useState("keep");           // keep | set | clear
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [msg, setMsg] = useState(null);
  const rows = useMemo(() => {
    const t = q.trim().toLowerCase();
    return (d?.agents || []).filter((a) => !t || `${a.agent_name} ${a.host_name || ""} ${a.group || ""} ${a.ring} ${a.ha_set || ""}`.toLowerCase().includes(t));
  }, [d, q]);
  if (!d) return <Msg error={lerr} />;
  const toggle = (n) => { setSel((x) => (x.includes(n) ? x.filter((y) => y !== n) : [...x, n])); setMsg(null); };
  const haBad = haMode === "set" && !/^[A-Za-z0-9 ._-]{1,64}$/.test(ha.trim()) ? "Letters, digits, space, dot, dash and underscore; up to 64 characters." : null;
  const nothing = !ring && haMode === "keep";
  const apply = async () => {
    setBusy(true); setError(null);
    try {
      const body = { agents: sel };
      if (ring) body.ring = ring;
      if (haMode === "set") body.ha_set = ha.trim();
      if (haMode === "clear") body.ha_set = "";
      const r = await setRings(body);
      setMsg(r?.message); setSel([]); setRing(""); setHa(""); setHaMode("keep"); await load();
    } catch (e) { setError(errText(e)); }
    setBusy(false);
  };
  return (
    <div aria-label="Patch rings">
      <Msg error={error || lerr} msg={msg} />
      <p className="pj-hint">A schedule with "Patch in rings" patches ring Test first, then Pilot, then Production - each only after the ring before succeeded. A machine
        without a ring is Production. Machines with the same <b>HA set</b> name (the two nodes of a cluster, the gateways of one group) are never patched at the same
        time: the next starts only after the one before is patched and connected again, and when one fails the others are left alone.</p>
      <div className="pj-stats" role="group" aria-label="Machines per ring">
        {RINGS.map(([k, l]) => <div key={k} className="pj-stat"><span>Ring {l}</span><b>{d.counts[k] || 0}</b></div>)}
        <div className="pj-stat"><span>HA sets</span><b>{d.ha_sets.length}</b></div>
      </div>
      {d.ha_sets.length > 0 && (
        <ul className="pj-overdue" aria-label="HA sets">{d.ha_sets.map((s) => (
          <li key={s.name}><b>{s.name}</b>: {s.agents.join(", ")}{s.note && <span className="pj-pill pj-pill-warning"> {s.note}</span>}</li>))}</ul>)}
      <div className="pj-field"><label htmlFor="pr-q">Find a machine</label><input id="pr-q" value={q} onChange={(e) => setQ(e.target.value)} placeholder="name, group, ring or HA set" /></div>
      <div className="cp-table-wrap">
        <table className="cp-table cp-table-compact pj-table" aria-label="Machines and their rings">
          <thead><tr>{canAdmin && <th aria-label="Select" />}<th scope="col">Machine</th><th scope="col">Group</th><th scope="col">Ring</th><th scope="col">HA set</th></tr></thead>
          <tbody>{rows.map((a) => (
            <tr key={a.agent_name}>
              {canAdmin && <td><input type="checkbox" aria-label={`Select ${a.agent_name}`} checked={sel.includes(a.agent_name)} onChange={() => toggle(a.agent_name)} /></td>}
              <th scope="row"><div className="cp-cell-title">{a.agent_name}</div><div className="cp-cell-sub">{osLabel(a.os)}{a.online ? "" : " - offline"}</div></th>
              <td className="cp-cell-sub">{a.group || "-"}</td>
              <td><span className={`pj-pill ${a.ring === "test" ? "pj-pill-warning" : a.ring === "pilot" ? "pj-pill-accent" : ""}`}>{RING_LABEL[a.ring]}</span></td>
              <td>{a.ha_set || <span className="cp-cell-sub">-</span>}</td>
            </tr>))}</tbody>
        </table>
      </div>
      {rows.length === 0 && <div className="cp-empty">No machine matches.</div>}
      {canAdmin && sel.length > 0 && (
        <section className="pj-block" aria-label="Change the selected machines" ref={reveal}>
          <h3>Change {sel.length} selected machine(s)</h3>
          <div className="pj-grid">
            <div className="pj-field"><label htmlFor="pr-ring">Ring</label>
              <select id="pr-ring" value={ring} onChange={(e) => setRing(e.target.value)}><option value="">Leave as it is</option>{RINGS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select></div>
            <div className="pj-field"><label htmlFor="pr-hamode">HA set</label>
              <select id="pr-hamode" value={haMode} onChange={(e) => setHaMode(e.target.value)}><option value="keep">Leave as it is</option><option value="set">Put into this set</option><option value="clear">Remove from its set</option></select></div>
            {haMode === "set" && (
              <div className="pj-field"><label htmlFor="pr-ha">HA set name</label>
                <input id="pr-ha" list="pr-ha-list" maxLength={64} value={ha} onChange={(e) => setHa(e.target.value)} placeholder="erp-app-cluster" />
                <datalist id="pr-ha-list">{d.ha_sets.map((s) => <option key={s.name} value={s.name} />)}</datalist></div>)}
          </div>
          {haBad && <span className="pj-field-err">{haBad}</span>}
          <div className="pj-actions">
            <button type="button" className="cp-btn" disabled={busy || nothing || !!haBad} onClick={apply}>{busy ? "Saving..." : "Save"}</button>
            <button type="button" className="cp-btn cp-btn-ghost" disabled={busy} onClick={() => { setSel([]); setRing(""); setHaMode("keep"); setHa(""); }}>Cancel</button>
          </div>
        </section>)}
    </div>
  );
}
