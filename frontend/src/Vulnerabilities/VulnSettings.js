/* Vulnerabilities (v9.3) — Sources & settings drawer (admin edits, Save / Cancel, in-page confirm to remove the key)
   and the Schedule drawer (scheduled PDF report of the current scope through /compliance/scheduled-reports). */
import React, { useCallback, useEffect, useState } from "react";
import { LuPlus, LuTrash2 } from "react-icons/lu";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import { Confirm, Q, ago, errText, when } from "./vuln";

export function SourceList({ status }) {
  if (!status) return null;
  return (
    <ul className="vu-sources">
      {status.sources.map((s) => {
        const tone = !s.enabled ? "" : s.unreachable_since || (s.error && !s.last_ok) ? "bad" : s.error ? "warn" : s.last_ok ? "ok" : "";
        return (
          <li key={s.id}><span className={`vu-dot ${tone}`} /><b>{s.label}</b>
            <span className="cs-sub">{!s.enabled ? "disabled" : s.unreachable_since ? `unreachable since ${when(s.unreachable_since)} — ${s.error}`
              : s.error ? `last error ${ago(s.last_error)}: ${s.error}` : s.last_ok ? `last answer ${ago(s.last_ok)}` : "not used yet"}
              {s.detail?.catalog_version ? ` · catalog ${s.detail.catalog_version} (${s.detail.count} CVEs)` : ""}</span></li>);
      })}
    </ul>
  );
}

const EMPTY_MAP = { pattern: "", publisher: "", vendor: "", product: "" };

export function SettingsDrawer({ onClose, canAdmin, canAct, status, onSaved }) {
  const [s, setS] = useState(null);
  const [draft, setDraft] = useState(null);
  const [key, setKey] = useState("");
  const [removeKey, setRemoveKey] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState(null);
  const [rules, setRules] = useState([]);
  const load = useCallback(() => {
    api.get("/vuln/settings", Q).then((r) => { setS(r.data?.data); setDraft(r.data?.data); setKey(""); setRemoveKey(false); }).catch((e) => setMsg({ err: errText(e) }));
    api.get("/vuln/rules", Q).then((r) => setRules(r.data?.data || [])).catch(() => {});
  }, []);
  useEffect(() => { load(); }, [load]);
  const set = (p) => setDraft((d) => ({ ...d, ...p }));
  const setMap = (i, p) => set({ custom_mappings: draft.custom_mappings.map((m, j) => (j === i ? { ...m, ...p } : m)) });
  const save = async () => {
    setBusy(true); setMsg(null);
    try {
      const body = { msrc_months: Number(draft.msrc_months), rematch_hours: Number(draft.rematch_hours), sources: draft.sources,
        custom_mappings: draft.custom_mappings.filter((m) => m.pattern.trim()).map((m) => ({ ...m, publisher: m.publisher || null })) };
      if (key.trim()) body.nvd_api_key = key.trim();
      else if (removeKey) body.nvd_api_key = "";
      const r = await api.put("/vuln/settings", body, Q);
      setMsg({ ok: r.data?.message }); setS(r.data?.data); setDraft(r.data?.data); setKey(""); setRemoveKey(false); onSaved();
    } catch (e) { setMsg({ err: errText(e) }); } finally { setBusy(false); }
  };
  const sync = async () => {
    try { const r = await api.post("/vuln/sources/sync", {}, Q); setMsg({ ok: r.data?.message }); onSaved(); } catch (e) { setMsg({ err: errText(e) }); }
  };
  const dirty = s && draft && (JSON.stringify(s) !== JSON.stringify(draft) || key.trim() || removeKey);
  const ro = !canAdmin;
  return (
    <Drawer onClose={onClose} title="Sources & settings" subtitle="Where vulnerability data comes from" width="xl" closeOnScrim={!dirty}>
      {msg?.ok && <div className="cs-msg cs-msg-ok" role="status">{msg.ok}</div>}
      {msg?.err && <div className="cs-msg cs-msg-err" role="alert">{msg.err}</div>}
      <div className="vu-section">
        <h3>Source status</h3>
        <SourceList status={status} />
        <p className="cs-sub">The server needs outbound HTTPS to api.osv.dev, services.nvd.nist.gov, api.msrc.microsoft.com, www.cisa.gov (or
          raw.githubusercontent.com) and api.first.org. Answers are cached; without internet the last results stay and this list says since when.</p>
        {canAct && <div><button type="button" className="cs-btn" onClick={sync}>Re-match all hosts now</button></div>}
        {!draft ? <div className="cs-empty">Loading…</div> : (
          <form onSubmit={(e) => { e.preventDefault(); if (!ro) save(); }} className="vu-section" aria-label="Vulnerability settings">
            <h3>Sources</h3>
            {[["osv", "OSV.dev — Linux packages (AlmaLinux, Rocky, Red Hat, Debian, Ubuntu)"], ["nvd", "NVD — third-party Windows programs and CVSS scores"],
              ["msrc", "MSRC — Windows OS build and the CVEs each KB fixes"], ["kev", "CISA KEV — known exploited vulnerabilities"], ["epss", "FIRST EPSS — exploit probability"]].map(([k, l]) => (
              <label key={k} className="vu-check"><input type="checkbox" checked={!!draft.sources[k]} disabled={ro}
                onChange={(e) => set({ sources: { ...draft.sources, [k]: e.target.checked } })} /> {l}</label>))}
            <p className="cs-sub">Vendor advisories (dnf / yum updateinfo, read by the agents on RHEL-family hosts incl. Oracle Linux) are always used.</p>
            <h3>NVD API key (optional)</h3>
            <p className="cs-sub">Without a key the NVD allows 5 requests per 30 s, with one 50. Request a free key at nvd.nist.gov/developers/request-an-api-key.
              Stored encrypted; never shown again.</p>
            <div className="vu-row">
              <span>{s.nvd_api_key ? `A key is stored (${s.nvd_api_key_hint || "hidden"})` : "No key stored"}{removeKey ? " — will be removed on Save" : ""}</span>
              {!ro && s.nvd_api_key && !removeKey && <button type="button" className="cs-btn" onClick={() => setConfirm(true)}>Remove key</button>}
            </div>
            {confirm && <Confirm text="Remove the stored NVD API key when you save? Matching continues at the lower rate limit." action="Remove on save"
              onYes={() => { setRemoveKey(true); setConfirm(false); }} onNo={() => setConfirm(false)} />}
            {!ro && <div className="cs-field"><label htmlFor="vu-nvd-key">{s.nvd_api_key ? "Replace with a new key" : "API key"}</label>
              <input id="vu-nvd-key" type="password" autoComplete="off" value={key} onChange={(e) => setKey(e.target.value)} placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" /></div>}
            <div className="vu-row">
              <div className="cs-field"><label htmlFor="vu-msrc">MSRC months cached</label>
                <input id="vu-msrc" type="number" min={1} max={24} value={draft.msrc_months} disabled={ro} onChange={(e) => set({ msrc_months: e.target.value })} /></div>
              <div className="cs-field"><label htmlFor="vu-rematch">Re-match every (hours)</label>
                <input id="vu-rematch" type="number" min={1} max={168} value={draft.rematch_hours} disabled={ro} onChange={(e) => set({ rematch_hours: e.target.value })} /></div>
            </div>
            <h3>Windows program → CPE mappings</h3>
            <p className="cs-sub">Programs are matched against the NVD only through a CPE. Built-in rules cover common software (Chrome, Firefox, Edge, 7-Zip,
              Notepad++, Adobe Reader, VLC, PuTTY, VMware Tools…); add a rule for an in-house or missing program. Name and publisher are regular expressions.</p>
            {draft.custom_mappings.map((m, i) => (
              <div className="vu-maprow" key={i}>
                <div className="cs-field"><label htmlFor={`vu-m-p-${i}`}>Program name</label><input id={`vu-m-p-${i}`} value={m.pattern} disabled={ro} onChange={(e) => setMap(i, { pattern: e.target.value })} placeholder="^Contoso Payroll" /></div>
                <div className="cs-field"><label htmlFor={`vu-m-pub-${i}`}>Publisher</label><input id={`vu-m-pub-${i}`} value={m.publisher || ""} disabled={ro} onChange={(e) => setMap(i, { publisher: e.target.value })} placeholder="optional" /></div>
                <div className="cs-field"><label htmlFor={`vu-m-v-${i}`}>CPE vendor</label><input id={`vu-m-v-${i}`} value={m.vendor} disabled={ro} onChange={(e) => setMap(i, { vendor: e.target.value.toLowerCase() })} /></div>
                <div className="cs-field"><label htmlFor={`vu-m-pr-${i}`}>CPE product</label><input id={`vu-m-pr-${i}`} value={m.product} disabled={ro} onChange={(e) => setMap(i, { product: e.target.value.toLowerCase() })} /></div>
                {!ro && <button type="button" className="cs-btn" aria-label={`Remove mapping ${i + 1}`} onClick={() => set({ custom_mappings: draft.custom_mappings.filter((_, j) => j !== i) })}><LuTrash2 aria-hidden="true" /></button>}
              </div>))}
            {!ro && <div><button type="button" className="cs-btn" onClick={() => set({ custom_mappings: [...draft.custom_mappings, { ...EMPTY_MAP }] })}><LuPlus aria-hidden="true" /> Add mapping</button></div>}
            {!ro ? (
              <div className="vu-form-actions">
                <button type="submit" className="cs-btn cs-btn-primary" disabled={!dirty || busy}>Save</button>
                <button type="button" className="cs-btn" disabled={!dirty || busy} onClick={() => { setDraft(s); setKey(""); setRemoveKey(false); }}>Cancel</button>
              </div>) : <p className="cs-sub">Read-only — an admin changes these settings.</p>}
            {s.updated_by && <p className="cs-sub">Last changed by {s.updated_by}, {when(s.updated_at)}.</p>}
          </form>)}
        <h3>Detection rules</h3>
        <ul className="vu-sources">{rules.map((r) => <li key={r.rule_id}><span className={`vu-dot ${r.enabled ? "ok" : ""}`} /><b className="vu-mono">{r.rule_id}</b><span className="cs-sub">{r.description}</span></li>)}</ul>
        <p className="cs-sub">Enable / disable them under Policies → Detection rules.</p>
      </div>
    </Drawer>
  );
}

export function ScheduleDrawer({ onClose, filters, scopeLabel, canAdmin }) {
  const [meta, setMeta] = useState(null);
  const [list, setList] = useState([]);
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState(false);
  const [del, setDel] = useState(null);
  const [draft, setDraft] = useState({ name: `Vulnerabilities — ${scopeLabel}`, cadence: "weekly", run_time: "07:30", day_of_week: 0, day_of_month: 1,
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC", recipients: "", channel_ids: [] });
  const load = useCallback(() => {
    api.get("/compliance/report-types", Q).then((r) => setMeta(r.data?.data)).catch((e) => setMsg({ err: errText(e) }));
    api.get("/compliance/scheduled-reports", Q).then((r) => setList((r.data?.data || []).filter((x) => x.report_type === "vulnerabilities"))).catch(() => {});
  }, []);
  useEffect(() => { load(); }, [load]);
  const set = (p) => setDraft((d) => ({ ...d, ...p }));
  const save = async () => {
    setBusy(true); setMsg(null);
    try {
      await api.post("/compliance/scheduled-reports", {
        name: draft.name.trim(), report_type: "vulnerabilities", cadence: draft.cadence, run_time: draft.run_time, timezone: draft.timezone,
        day_of_week: draft.cadence === "weekly" ? Number(draft.day_of_week) : null, day_of_month: draft.cadence === "monthly" ? Number(draft.day_of_month) : null,
        recipients: draft.recipients.split(/[,;\s]+/).filter(Boolean), channel_ids: draft.channel_ids, filters, format: "pdf", enabled: true }, Q);
      setMsg({ ok: "Schedule saved" }); load();
    } catch (e) { setMsg({ err: errText(e) }); } finally { setBusy(false); }
  };
  const remove = async (id) => {
    setBusy(true);
    try { await api.delete(`/compliance/scheduled-reports/${id}`, Q); setDel(null); setMsg({ ok: "Schedule deleted" }); load(); } catch (e) { setMsg({ err: errText(e) }); } finally { setBusy(false); }
  };
  const runNow = async (id) => {
    setBusy(true);
    try { const r = await api.post(`/compliance/scheduled-reports/${id}/run`, {}, Q); setMsg({ ok: r.data?.message }); load(); } catch (e) { setMsg({ err: errText(e) }); } finally { setBusy(false); }
  };
  return (
    <Drawer onClose={onClose} title="Schedule the report" subtitle={`PDF of: ${scopeLabel}`} width="wide">
      {msg?.ok && <div className="cs-msg cs-msg-ok" role="status">{msg.ok}</div>}
      {msg?.err && <div className="cs-msg cs-msg-err" role="alert">{msg.err}</div>}
      <div className="vu-section">
        {canAdmin ? (
          <form className="vu-form" aria-label="New schedule" onSubmit={(e) => { e.preventDefault(); save(); }}>
            <div className="cs-field"><label htmlFor="vu-s-name">Name</label><input id="vu-s-name" value={draft.name} maxLength={128} onChange={(e) => set({ name: e.target.value })} /></div>
            <div className="vu-row">
              <div className="cs-field"><label htmlFor="vu-s-cad">Cadence</label>
                <select id="vu-s-cad" value={draft.cadence} onChange={(e) => set({ cadence: e.target.value })}><option value="daily">Daily</option><option value="weekly">Weekly</option><option value="monthly">Monthly</option></select></div>
              {draft.cadence === "weekly" && <div className="cs-field"><label htmlFor="vu-s-dow">Day</label>
                <select id="vu-s-dow" value={draft.day_of_week} onChange={(e) => set({ day_of_week: e.target.value })}>
                  {["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"].map((d, i) => <option key={d} value={i}>{d}</option>)}</select></div>}
              {draft.cadence === "monthly" && <div className="cs-field"><label htmlFor="vu-s-dom">Day of month</label>
                <input id="vu-s-dom" type="number" min={1} max={28} value={draft.day_of_month} onChange={(e) => set({ day_of_month: e.target.value })} /></div>}
              <div className="cs-field"><label htmlFor="vu-s-time">Time</label><input id="vu-s-time" type="time" value={draft.run_time} onChange={(e) => set({ run_time: e.target.value })} /></div>
              <div className="cs-field"><label htmlFor="vu-s-tz">Time zone</label><input id="vu-s-tz" value={draft.timezone} onChange={(e) => set({ timezone: e.target.value })} /></div>
            </div>
            <div className="cs-field"><label htmlFor="vu-s-to">Email recipients</label><input id="vu-s-to" value={draft.recipients} onChange={(e) => set({ recipients: e.target.value })} placeholder="ciso@bank.in, soc@bank.in" /></div>
            {(meta?.channels || []).length > 0 && (
              <fieldset className="vu-section"><legend className="cs-sub">Channels</legend>
                {meta.channels.map((c) => (
                  <label key={c.id} className="vu-check"><input type="checkbox" checked={draft.channel_ids.includes(c.id)}
                    onChange={(e) => set({ channel_ids: e.target.checked ? [...draft.channel_ids, c.id] : draft.channel_ids.filter((x) => x !== c.id) })} />
                    {c.name} ({c.type}{c.attaches_pdf ? ", PDF attached" : ", summary only"})</label>))}
              </fieldset>)}
            {meta && !meta.env_email_sender && <p className="cs-sub">No server email sender is configured — add a channel or a sender account under Messages.</p>}
            <div className="vu-form-actions">
              <button type="submit" className="cs-btn cs-btn-primary" disabled={busy || !draft.name.trim()}>Save</button>
              <button type="button" className="cs-btn" onClick={onClose} disabled={busy}>Cancel</button>
            </div>
          </form>) : <p className="cs-sub">Only an admin can create scheduled reports.</p>}
        <h3>Vulnerability schedules</h3>
        {list.length === 0 ? <p className="cs-sub">None yet.</p> : (
          <ul className="vu-sources">{list.map((x) => (
            <li key={x.id}><b>{x.name}</b><span className="cs-sub">{x.cadence} {x.run_time} {x.timezone} · next {when(x.next_run_at)} · last {x.last_status || "never"}
              {x.filters && Object.keys(x.filters).length ? ` · ${Object.entries(x.filters).map(([k, v]) => `${k}=${v}`).join(", ")}` : " · whole fleet"}</span>
              {canAdmin && <span className="vu-row"><button type="button" className="cs-btn" disabled={busy} onClick={() => runNow(x.id)}>Run now</button>
                <button type="button" className="cs-btn" disabled={busy} onClick={() => setDel(x)}>Delete</button></span>}
            </li>))}</ul>)}
        {del && <Confirm text={`Delete the schedule "${del.name}" and its run history?`} action="Delete schedule" busy={busy} onYes={() => remove(del.id)} onNo={() => setDel(null)} />}
        <p className="cs-sub">All scheduled reports are also listed under Policies → Scheduled reports.</p>
      </div>
    </Drawer>
  );
}
