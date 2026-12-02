import React, { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";

import api from "../api/api";
import {
  WEEKDAYS, timeZones, emptyDraft, draftFromSchedule, validateDraft, toPayload, describeSchedule,
  statusBadge, fmtWhen, downloadFile, parseRecipients, costFilters, describeCostScope,
} from "./scheduleFormat";
import "./Console.css";
import "./ScheduledReports.css";

const errText = (e) => e?.response?.data?.detail || e?.message || "Request failed";

/**
 * Scheduled reports (Administration → Policies). Uses /compliance/scheduled-reports:
 * create / edit / delete schedules, Run now, run history with the generated PDFs.
 * Delivery goes through the saved channels (Administration → Messages) and the
 * chosen sender account; the server's .env sender is used when none is chosen.
 */
export default function ScheduledReports() {
  const [rows, setRows] = useState([]);
  const [meta, setMeta] = useState(null);
  const [draft, setDraft] = useState(null);
  const [errors, setErrors] = useState({});
  const [msg, setMsg] = useState(null);
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(null);           // "save" | `run-${id}` | `del-${id}`
  const [confirmDel, setConfirmDel] = useState(null);
  const [history, setHistory] = useState(null);     // {schedule, runs}

  const zones = useMemo(() => timeZones(), []);

  const load = useCallback(async () => {
    try {
      const [s, m] = await Promise.all([
        api.get("/compliance/scheduled-reports", { skipGlobalLoader: true }),
        api.get("/compliance/report-types", { skipGlobalLoader: true }),
      ]);
      setRows(s.data?.data || []);
      setMeta(m.data?.data || null);
      setErr(null);
    } catch (e) { setErr(errText(e)); }
  }, []);

  useEffect(() => { load(); }, [load]);

  // v9.6.6 cloud cost reports: the accounts and the services the editor offers
  const [accounts, setAccounts] = useState([]);
  const [services, setServices] = useState([]);
  useEffect(() => {
    api.get("/cloudmon/accounts", { skipGlobalLoader: true }).then((r) => {
      const d = r.data?.data;
      setAccounts(Array.isArray(d) ? d : d?.accounts || []);
    }).catch(() => setAccounts([]));       // no access to Cloud monitoring: the fields stay usable by id
  }, []);
  const cost = draft?.report_type === "cloud_cost" ? costFilters(draft.filters) : null;
  const costAccount = cost?.account ?? null;
  useEffect(() => {
    if (costAccount === null) return;
    api.get("/cloudmon/costs/services", { skipGlobalLoader: true, params: { account: costAccount || undefined } })
      .then((r) => setServices(r.data?.data?.services || [])).catch(() => setServices([]));
  }, [costAccount]);

  // "Schedule report" on Cloud monitoring → Cost opens the editor with that report's filters
  const [sp, setSp] = useSearchParams();
  useEffect(() => {
    if (sp.get("new") !== "cloud_cost") return;
    setErrors({});
    setDraft({ ...emptyDraft(), report_type: "cloud_cost", cadence: sp.get("cadence") || "weekly", name: sp.get("name") || "",
      filters: { account: sp.get("account") || "", services: (sp.get("services") || "").split(",").filter(Boolean), by: sp.get("by") || "service" } });
    const next = new URLSearchParams(sp);
    ["new", "account", "services", "by", "cadence", "name"].forEach((k) => next.delete(k));
    setSp(next, { replace: true });
  }, [sp, setSp]);

  const flash = (t) => { setMsg(t); setTimeout(() => setMsg(null), 6000); };
  const channels = meta?.channels || [];
  const typeLabel = (id) => (meta?.report_types || []).find((t) => t.id === id)?.label || id;
  const set = (patch) => setDraft((d) => ({ ...d, ...patch }));

  const save = async () => {
    const v = validateDraft(draft);
    setErrors(v);
    if (Object.keys(v).length) return;
    setBusy("save");
    try {
      const body = toPayload(draft, channels);
      if (draft.id) await api.put(`/compliance/scheduled-reports/${draft.id}`, body, { skipGlobalLoader: true });
      else await api.post("/compliance/scheduled-reports", body, { skipGlobalLoader: true });
      flash(`Schedule "${body.name}" saved`);
      setDraft(null);
      await load();
    } catch (e) { setErr(errText(e)); }
    finally { setBusy(null); }
  };

  const runNow = async (s) => {
    setBusy(`run-${s.id}`);
    try {
      const r = await api.post(`/compliance/scheduled-reports/${s.id}/run`, null, { skipGlobalLoader: true });
      const run = r.data?.data || {};
      if (run.status === "ok") flash(`"${s.name}" generated and delivered to ${(run.deliveries || []).length} target(s)`);
      else setErr(`"${s.name}" ran with status ${run.status}: ${run.error || "see history"}`);
      await load();
      if (history?.schedule?.id === s.id) openHistory(s);
    } catch (e) { setErr(errText(e)); }
    finally { setBusy(null); }
  };

  const remove = async (s) => {
    setBusy(`del-${s.id}`);
    try {
      await api.delete(`/compliance/scheduled-reports/${s.id}`, { skipGlobalLoader: true });
      flash(`Schedule "${s.name}" deleted`);
      setConfirmDel(null);
      if (history?.schedule?.id === s.id) setHistory(null);
      await load();
    } catch (e) { setErr(errText(e)); }
    finally { setBusy(null); }
  };

  const openHistory = async (s) => {
    try {
      const r = await api.get(`/compliance/scheduled-reports/${s.id}/runs`, { skipGlobalLoader: true });
      setHistory({ schedule: s, runs: r.data?.data || [] });
    } catch (e) { setErr(errText(e)); }
  };

  const toggleChannel = (id) => set({
    channel_ids: draft.channel_ids.includes(id) ? draft.channel_ids.filter((x) => x !== id) : [...draft.channel_ids, id],
  });

  const senders = meta?.sender_accounts || [];
  const needsEmailSender = draft && (parseRecipients(draft.recipientsText).length > 0
    || draft.channel_ids.some((id) => channels.find((c) => c.id === id)?.kind === "email"));

  return (
    <section className="cs-card" aria-labelledby="sched-h">
      <div className="cs-row">
        <div>
          <h2 id="sched-h">Scheduled reports</h2>
          <p className="cs-sub" style={{ margin: 0 }}>
            The report is generated from live evidence at the scheduled time and sent as a PDF by email; Slack and Teams
            receive the summary (their webhooks cannot carry files). Every run is kept with its PDF.
          </p>
        </div>
        {!draft && (
          <button type="button" className="cs-btn cs-btn-primary" onClick={() => { setErrors({}); setDraft(emptyDraft()); }}>
            New schedule
          </button>
        )}
      </div>

      {err && <div className="cs-msg cs-msg-err" role="alert">{err} <button type="button" className="cs-btn" onClick={() => setErr(null)}>Dismiss</button></div>}
      {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}

      {draft && (
        <div className="sr-editor" aria-label={draft.id ? "Edit schedule" : "New schedule"}>
          <h3 className="sr-title">{draft.id ? `Edit "${draft.name}"` : "New schedule"}</h3>
          <div className="sr-grid">
            <div className="cs-field">
              <label htmlFor="sr-name">Name</label>
              <input id="sr-name" value={draft.name} maxLength={128} onChange={(e) => set({ name: e.target.value })}
                placeholder="e.g. Weekly RBI readiness pack" />
              {errors.name && <span className="sr-err">{errors.name}</span>}
            </div>
            <div className="cs-field">
              <label htmlFor="sr-type">Report</label>
              <select id="sr-type" value={draft.report_type} onChange={(e) => set({ report_type: e.target.value })}>
                {(meta?.report_types || [{ id: "rbi", label: "RBI" }]).map((t) => <option key={t.id} value={t.id}>{t.label}</option>)}
              </select>
            </div>
            <div className="cs-field">
              <label htmlFor="sr-cad">Frequency</label>
              <select id="sr-cad" value={draft.cadence} onChange={(e) => set({ cadence: e.target.value })}>
                <option value="daily">Daily</option><option value="weekly">Weekly</option><option value="monthly">Monthly</option>
              </select>
            </div>
            {draft.cadence === "weekly" && (
              <div className="cs-field">
                <label htmlFor="sr-dow">Day</label>
                <select id="sr-dow" value={draft.day_of_week} onChange={(e) => set({ day_of_week: Number(e.target.value) })}>
                  {WEEKDAYS.map((d, i) => <option key={d} value={i}>{d}</option>)}
                </select>
              </div>
            )}
            {draft.cadence === "monthly" && (
              <div className="cs-field">
                <label htmlFor="sr-dom">Day of month</label>
                <select id="sr-dom" value={draft.day_of_month} onChange={(e) => set({ day_of_month: Number(e.target.value) })}>
                  {Array.from({ length: 28 }, (_, i) => i + 1).map((d) => <option key={d} value={d}>{d}</option>)}
                </select>
                {errors.day_of_month && <span className="sr-err">{errors.day_of_month}</span>}
              </div>
            )}
            <div className="cs-field">
              <label htmlFor="sr-time">Time</label>
              <input id="sr-time" type="time" value={draft.run_time} onChange={(e) => set({ run_time: e.target.value })} />
              {errors.run_time && <span className="sr-err">{errors.run_time}</span>}
            </div>
            <div className="cs-field">
              <label htmlFor="sr-tz">Time zone</label>
              <select id="sr-tz" value={draft.timezone} onChange={(e) => set({ timezone: e.target.value })}>
                {(zones.includes(draft.timezone) ? zones : [draft.timezone, ...zones]).map((z) => <option key={z} value={z}>{z}</option>)}
              </select>
            </div>
          </div>

          {cost && (
            <fieldset className="sr-scope">
              <legend>What the cost report covers</legend>
              <div className="sr-grid">
                <div className="cs-field">
                  <label htmlFor="sr-acct">Cloud account</label>
                  <select id="sr-acct" value={cost.account} onChange={(e) => set({ filters: { ...cost, account: e.target.value, services: [] } })}>
                    <option value="">All cloud accounts</option>
                    {accounts.map((a) => <option key={a.id} value={String(a.id)}>{a.name}{a.provider ? ` (${a.provider})` : ""}</option>)}
                    {cost.account && !accounts.some((a) => String(a.id) === cost.account) && <option value={cost.account}>account #{cost.account}</option>}
                  </select>
                </div>
                <div className="cs-field">
                  <label htmlFor="sr-by">Compare by</label>
                  <select id="sr-by" value={cost.by} onChange={(e) => set({ filters: { ...cost, by: e.target.value } })}>
                    <option value="service">service</option><option value="account">account</option><option value="region">region</option><option value="resource">resource</option>
                    {!["service", "account", "region", "resource"].includes(cost.by) && <option value={cost.by}>{cost.by.replace("tag:", "tag ")}</option>}
                  </select>
                </div>
              </div>
              <div className="cs-field">
                <span className="sr-label" id="sr-svc-l">Services {cost.services.length ? `(${cost.services.length} selected)` : "(all)"}</span>
                <div className="sr-svc" role="group" aria-labelledby="sr-svc-l">
                  {[...services.map((x) => x.service), ...cost.services.filter((x) => !services.some((y) => y.service === x))].map((name) => (
                    <label key={name} className="sr-chk">
                      <input type="checkbox" checked={cost.services.includes(name)}
                        onChange={() => set({ filters: { ...cost, services: cost.services.includes(name) ? cost.services.filter((x) => x !== name) : [...cost.services, name] } })} />
                      {name}
                    </label>
                  ))}
                  {!services.length && !cost.services.length && <span className="cs-sub">No cost data for this account yet — the report will cover every service.</span>}
                </div>
                <span className="cs-sub">Tick nothing for every service; tick <em>Database</em> for the database bill only. The period follows the frequency:
                  daily = yesterday vs the day before, weekly = last 7 days vs the 7 before, monthly = this month vs last month.</span>
              </div>
            </fieldset>
          )}

          <div className="cs-field">
            <label htmlFor="sr-to">Email recipients (comma separated)</label>
            <input id="sr-to" value={draft.recipientsText} onChange={(e) => set({ recipientsText: e.target.value })}
              placeholder="ciso@bank.in, compliance@bank.in" />
            {errors.recipients && <span className="sr-err">{errors.recipients}</span>}
          </div>

          <fieldset className="sr-channels">
            <legend>Channels (from Administration → Messages)</legend>
            {channels.length ? channels.map((c) => (
              <label key={c.id} className="xdr-check">
                <input type="checkbox" checked={draft.channel_ids.includes(c.id)} onChange={() => toggleChannel(c.id)} />
                {c.name} <span className="cs-sub">· {c.type}{c.kind && !c.attaches_pdf ? " · summary only" : c.attaches_pdf ? " · PDF attached" : " · not supported"}</span>
              </label>
            )) : (
              <span className="cs-sub">No saved channels. Add Slack / Teams webhooks or email recipients under <Link to="/app/messages">Messages</Link>.</span>
            )}
          </fieldset>

          {needsEmailSender && (
            <div className="cs-field">
              <label htmlFor="sr-sender">Send email from</label>
              <select id="sr-sender" value={draft.sender_account_id} onChange={(e) => set({ sender_account_id: e.target.value })}>
                <option value="">{meta?.env_email_sender ? `Server sender (${meta.env_email_sender}, from .env)` : "Server sender (.env) — not configured"}</option>
                {senders.filter((a) => a.channel_type !== "teams").map((a) => (
                  <option key={a.id} value={a.id}>{a.label} · {a.identifier} ({a.channel_type})</option>
                ))}
              </select>
              {!meta?.env_email_sender && !senders.some((a) => a.channel_type !== "teams") && (
                <span className="sr-err">No email sender is set up: add a Gmail or Outlook 365 account under Messages, or GMAIL_* / OUTLOOK_* in the server .env.</span>
              )}
            </div>
          )}

          <label className="xdr-check">
            <input type="checkbox" checked={draft.enabled} onChange={(e) => set({ enabled: e.target.checked })} />
            Enabled — {describeSchedule(draft)}
          </label>

          <div className="cs-row" style={{ justifyContent: "flex-end" }}>
            <button type="button" className="cs-btn" onClick={() => { setDraft(null); setErrors({}); }} disabled={busy === "save"}>Cancel</button>
            <button type="button" className="cs-btn cs-btn-primary" onClick={save} disabled={busy === "save"}>
              {busy === "save" ? "Saving…" : "Save"}
            </button>
          </div>
        </div>
      )}

      {rows.length ? (
        <div className="cs-table-wrap">
          <table className="cs-table">
            <thead><tr><th>Report</th><th>Schedule</th><th>Delivered to</th><th>Next run</th><th>Last run</th><th aria-label="Actions" /></tr></thead>
            <tbody>
              {rows.map((s) => (
                <tr key={s.id}>
                  <td><strong>{s.name}</strong><div className="cs-sub">{s.report_label || typeLabel(s.report_type)}</div>
                    {s.report_type === "cloud_cost" && <div className="cs-sub sr-scope-line">{describeCostScope(s, accounts)}</div>}</td>
                  <td>{describeSchedule(s)}<div className="cs-sub"><code>{s.cron}</code></div></td>
                  <td className="cs-sub">
                    {(s.recipients || []).join(", ")}
                    {(s.channel_ids || []).length ? <div>{(s.channel_ids || []).map((id) => channels.find((c) => c.id === id)?.name || `#${id}`).join(", ")}</div> : null}
                  </td>
                  <td>{s.enabled ? fmtWhen(s.next_run_at) : <span className="cs-badge">paused</span>}</td>
                  <td>
                    <span className={`cs-badge ${statusBadge(s.last_status)}`}>{s.last_status || "never"}</span>
                    {s.last_run_at && <div className="cs-sub">{fmtWhen(s.last_run_at)}</div>}
                    {s.last_error && <div className="cs-sub sr-clip" title={s.last_error}>{s.last_error}</div>}
                  </td>
                  <td>
                    {confirmDel === s.id ? (
                      <div className="sr-actions" role="group" aria-label={`Confirm delete ${s.name}`}>
                        <span className="cs-sub">Delete this schedule and its history?</span>
                        <button type="button" className="cs-btn cs-btn-danger" onClick={() => remove(s)} disabled={busy === `del-${s.id}`}>Delete</button>
                        <button type="button" className="cs-btn" onClick={() => setConfirmDel(null)}>Cancel</button>
                      </div>
                    ) : (
                      <div className="sr-actions">
                        <button type="button" className="cs-btn" onClick={() => runNow(s)} disabled={busy === `run-${s.id}`}>
                          {busy === `run-${s.id}` ? "Running…" : "Run now"}
                        </button>
                        <button type="button" className="cs-btn" onClick={() => openHistory(s)}>History</button>
                        <button type="button" className="cs-btn" onClick={() => { setErrors({}); setDraft(draftFromSchedule(s)); }}>Edit</button>
                        <button type="button" className="cs-btn cs-btn-danger" onClick={() => setConfirmDel(s.id)}>Delete</button>
                      </div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        !draft && <div className="cs-empty">No scheduled reports. Choose <b>New schedule</b> to send the RBI evidence report, the compliance summary or the SOC 2 fleet report automatically.</div>
      )}

      {history && (
        <div className="sr-history" aria-label={`Run history of ${history.schedule.name}`}>
          <div className="cs-row">
            <h3 className="sr-title">Run history — {history.schedule.name}</h3>
            <button type="button" className="cs-btn" onClick={() => setHistory(null)}>Close</button>
          </div>
          {history.runs.length ? (
            <div className="cs-table-wrap">
              <table className="cs-table">
                <thead><tr><th>Started</th><th>Trigger</th><th>Status</th><th>Deliveries</th><th>PDF</th></tr></thead>
                <tbody>
                  {history.runs.map((r) => (
                    <tr key={r.id}>
                      <td>{fmtWhen(r.started_at)}{r.triggered_by && <div className="cs-sub">{r.triggered_by}</div>}</td>
                      <td>{r.trigger}</td>
                      <td><span className={`cs-badge ${statusBadge(r.status)}`}>{r.status}</span></td>
                      <td className="cs-sub">
                        {(r.deliveries || []).map((d, i) => (
                          <div key={i}>{d.status === "ok" ? "✓" : "✗"} {d.channel} → {d.target}{d.error ? `: ${d.error}` : ""}</div>
                        ))}
                      </td>
                      <td>
                        {r.file_name ? (
                          <button type="button" className="cs-btn" onClick={() => downloadFile(`/compliance/scheduled-report-runs/${r.id}/file`, r.file_name).catch((e) => setErr(errText(e)))}>
                            Download
                          </button>
                        ) : "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : <div className="cs-empty">This schedule has not run yet. Use <b>Run now</b> to test delivery.</div>}
        </div>
      )}
    </section>
  );
}
