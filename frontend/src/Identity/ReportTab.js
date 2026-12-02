/* Report tab: the identity report (domain hygiene + findings) as a preview, Download PDF, and the schedule link
   (Administration → Policies → Scheduled reports, type "identity"). */
import React, { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { LuFileDown, LuCalendarClock, LuRefreshCw } from "react-icons/lu";

import api from "../api/api";
import { downloadFile } from "../Console/scheduleFormat";
import { Q, err, when, n, Pill, RULE_PILL } from "./common";

export default function ReportTab({ domain }) {
  const [rep, setRep] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const [days, setDays] = useState(30);
  const load = useCallback(async () => {
    try { const r = await api.get(`/identity/report?days=${days}${domain ? `&domain=${encodeURIComponent(domain)}` : ""}`, Q); setRep(r.data?.data); setError(null); } catch (e) { setError(err(e)); }
  }, [domain, days]);
  useEffect(() => { load(); }, [load]);
  const pdf = async () => {
    setBusy(true);
    try { await downloadFile("/identity/report.pdf", `guardlynx-identity-${domain || "all"}.pdf`, { days, ...(domain ? { domain } : {}) }); } catch (e) { setError(err(e)); } finally { setBusy(false); }
  };
  if (error && !rep) return <div className="cs-msg cs-msg-err" role="alert">{error}</div>;
  if (!rep) return <p className="cs-sub">Loading…</p>;
  const ov = rep.overview || {};
  const k = ov.kpis || {};
  const pol = rep.policy || {};
  return (
    <>
      <section className="cs-card" aria-labelledby="id-rep">
        <div className="cs-row"><h2 id="id-rep">{rep.title}</h2>
          <div className="wo-actions">
            <select aria-label="Alert window" value={days} onChange={(e) => setDays(Number(e.target.value))}>{[7, 30, 90].map((d) => <option key={d} value={d}>last {d} days</option>)}</select>
            <button type="button" className="cs-btn cs-btn-primary" onClick={pdf} disabled={busy}><LuFileDown aria-hidden="true" /> {busy ? "Preparing…" : "Download PDF"}</button>
            <Link className="cs-btn" to="/app/policies?tab=reports&type=identity"><LuCalendarClock aria-hidden="true" /> Schedule</Link>
            <button type="button" className="cs-btn" onClick={load}><LuRefreshCw aria-hidden="true" /></button>
          </div></div>
        <p className="cs-sub">Generated {when(rep.generated_at)}. Schedule it daily / weekly / monthly to email, Slack, Teams, Discord or Telegram under Administration → Policies → Scheduled reports with report type <b>Identity</b>.</p>
        {(rep.notes || []).map((x) => <div key={x} className="wo-note">{x}</div>)}
        {ov.inventory && (
          <div className="id-rep-grid">
            <div><b>Domain</b> {ov.domain} · {n(k.users_total)} users · {n(k.computers_total)} computers · {n(k.groups_total)} groups</div>
            <div><b>Domain controllers</b> {n(k.dcs)} ({k.dcs_healthy} healthy, {k.dcs_failing} failing / lagging, {k.dcs_without_agent} without agent)</div>
            <div><b>Privileged accounts</b> {n(k.privileged)}{k.privileged_added ? <span className="id-bad"> (+{k.privileged_added} since previous snapshot)</span> : null}</div>
            <div><b>Lockouts</b> {n(k.lockouts)} in {rep.window_days} d{k.lockouts_top_user ? ` · top ${k.lockouts_top_user} ×${k.lockouts_top_count}` : ""}</div>
            <div><b>Policy</b> min length {pol.min_length}, max age {pol.max_age_days} d, history {pol.history}, lockout threshold {pol.lockout_threshold}
              {(pol.findings || []).length ? <span className="id-bad"> · weak: {pol.findings.join(", ")}</span> : <span className="id-ok"> · no weak setting</span>}</div>
            <div><b>krbtgt</b> password {ov.inventory.summary?.krbtgt?.age_days} d · <b>replication</b> {ov.inventory.summary?.replication?.failing || 0} failing · <b>dcdiag</b> {ov.inventory.summary?.dcdiag?.ok ? "ok" : (ov.inventory.summary?.dcdiag?.failed_tests || []).join(", ") || "not run"}</div>
          </div>)}
      </section>
      <div className="id-grid2">
        <section className="cs-card" aria-labelledby="id-rr"><h2 id="id-rr">Risky accounts ({rep.risky_accounts.length})</h2>
          {rep.risky_accounts.length ? <div className="cs-table-wrap"><table className="cs-table"><thead><tr><th>Account</th><th>Findings</th><th>Password age</th></tr></thead>
            <tbody>{rep.risky_accounts.slice(0, 60).map((a) => <tr key={a.name}><td>{a.name}{a.privileged ? <Pill cls="wo-bad">privileged</Pill> : null}</td><td className="wo-wrap">{a.findings.join(", ")}</td><td>{a.pwd_age_days != null ? `${a.pwd_age_days} d` : "—"}</td></tr>)}</tbody></table></div>
            : <p className="cs-sub">No account with a finding{ov.inventory ? "" : " (no snapshot yet)"}.</p>}
        </section>
        <section className="cs-card" aria-labelledby="id-ra"><h2 id="id-ra">Identity alerts, last {rep.window_days} days</h2>
          {rep.alerts_by_rule.length ? <div className="cs-table-wrap"><table className="cs-table"><thead><tr><th>Rule</th><th>Alerts</th><th>Events</th></tr></thead>
            <tbody>{rep.alerts_by_rule.map((a) => <tr key={a.rule_id}><td><Pill cls={RULE_PILL(a.severity)}>{a.rule_id}</Pill></td><td>{a.alerts}</td><td>{n(a.events)}</td></tr>)}</tbody></table></div>
            : <p className="cs-sub">No identity alert in the window.</p>}
          <h3 className="id-h3">Linux PAM posture ({rep.pam.length} hosts)</h3>
          {rep.pam.length ? <ul className="id-objlist">{rep.pam.map((h) => <li key={h.agent_name}><b>{h.host}</b> <span className="cs-sub">{h.findings} finding(s){h.by_severity?.critical ? `, ${h.by_severity.critical} critical` : ""}, {h.nopasswd} NOPASSWD, {h.ssh_keys} SSH keys{h.uid0_extra ? `, ${h.uid0_extra} extra UID-0` : ""}</span></li>)}</ul> : <p className="cs-sub">No PAM snapshot yet.</p>}
          {rep.entra && <><h3 className="id-h3">Entra ID</h3><ul className="id-objlist">{rep.entra.map((e) => <li key={e.name}><b>{e.tenant}</b> <span className="cs-sub">{n(e.global_admins)} global admins{e.mfa_readable ? ` (${n(e.global_admins_without_mfa)} without MFA)` : ""}, {n(e.risky_users)} risky users, {n(e.legacy_signins)} legacy-auth sign-ins, {n(e.ca_policies)} CA policies</span></li>)}</ul></>}
        </section>
      </div>
    </>
  );
}
