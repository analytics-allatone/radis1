import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";

import {
  LEVEL, SEV, deleteCustom, deleteGroup, deleteTemplate, deliveries, errText, overview, paramLabel, patchRule, previewTemplate, saveCustom, saveGroup, savePolicy,
  saveTemplate, sendTest, when,
} from "./alertApi";
import "./AlertSettings.css";

/* v9.18.0 - Alert settings. Three levels decide who is told about an alert: All features -> a feature -> one alert.
   A level that leaves a field at "as above" takes it from the level above. Nothing changes without Save. */

const Msg = ({ m }) => (m ? <div className={`cs-msg ${m.ok ? "cs-msg-ok" : "cs-msg-err"}`} role={m.ok ? "status" : "alert"}>{m.text}</div> : null);
const Sev = ({ n }) => <span className={`as-sev s${n}`}>{SEV[n] || n}</span>;

function nameOf(r, ov) {
  if (r.kind === "group") { const g = ov.groups.find((x) => x.id === r.id); return [g ? g.name : "deleted group", "group"]; }
  if (r.kind === "channel") { const c = ov.channels.find((x) => x.id === r.id); return [c ? c.name : "deleted channel", c ? c.type : "channel"]; }
  return [r.value, "email"];
}
const sameRec = (a, b) => a.kind === b.kind && (a.id || a.value) === (b.id || b.value);

/** Receivers as chips, with a list to add a group / channel and a box to add an address. */
export function RecipientsEditor({ value, onChange, ov, groups = true, disabled, label = "Receivers" }) {
  const [mail, setMail] = useState("");
  const [bad, setBad] = useState("");
  const add = (r) => { if (!value.some((x) => sameRec(x, r))) onChange([...value, r]); };
  const addMail = () => {
    const v = mail.trim().toLowerCase();
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]{2,}$/.test(v)) { setBad("That is not an e-mail address."); return; }
    setBad(""); setMail(""); add({ kind: "email", value: v });
  };
  const pick = (e) => {
    const [kind, id] = e.target.value.split(":");
    if (kind) add({ kind, id: Number(id) });
    e.target.value = "";
  };
  return (
    <div className="as-field">
      <span>{label}</span>
      <div className="as-chips" aria-label={`${label}: chosen`}>
        {value.length === 0 && <span className="cs-sub">none chosen</span>}
        {value.map((r) => { const [n, t] = nameOf(r, ov); return (
          <span className="as-chip" key={`${r.kind}:${r.id || r.value}`}><span>{n}</span><i>{t}</i>
            {!disabled && <button type="button" aria-label={`Remove ${n}`} onClick={() => onChange(value.filter((x) => !sameRec(x, r)))}>×</button>}</span>); })}
      </div>
      {!disabled && (
        <div className="as-add">
          <select defaultValue="" onChange={pick} aria-label={`${label}: add a ${groups ? "group or " : ""}channel`}>
            <option value="">Add a {groups ? "group or " : ""}channel…</option>
            {groups && ov.groups.length > 0 && <optgroup label="Recipient groups">{ov.groups.map((g) => <option key={g.id} value={`group:${g.id}`}>{g.name} ({g.members.length})</option>)}</optgroup>}
            <optgroup label="Channels">{ov.channels.filter((c) => c.can_receive).map((c) => <option key={c.id} value={`channel:${c.id}`}>{c.name} ({c.type})</option>)}</optgroup>
          </select>
          <input type="email" value={mail} placeholder="or an e-mail address" aria-label={`${label}: add an e-mail address`} onChange={(e) => setMail(e.target.value)}
            onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); addMail(); } }} />
          <button type="button" className="cs-btn" onClick={addMail} disabled={!mail.trim()}>Add address</button>
        </div>)}
      {bad && <span className="cs-msg cs-msg-err" role="alert">{bad}</span>}
    </div>);
}

function TestResult({ res }) {
  if (!res) return null;
  return (
    <div className="as-preview" role="status" data-testid="test-result">
      <b>{res.message}{res.data?.subject ? ` - ${res.data.subject}` : ""}</b>
      {res.data?.skipped && <div>{res.data.skipped}</div>}
      <ul className="as-res">{(res.data?.results || []).map((r, i) => (
        <li key={i} className={r.ok ? "ok" : "bad"}>{r.ok ? "sent" : "NOT sent"} - {r.to} ({r.type}){r.via ? ` via ${r.via}` : ""}{r.error ? `: ${r.error}` : ""}</li>))}</ul>
    </div>);
}

const blank = (p) => ({ notify: p.notify, min_severity: p.min_severity, recipients: p.recipients || [], sender_account_id: p.sender_account_id, template_id: p.template_id,
  cooldown_minutes: p.cooldown_minutes === null || p.cooldown_minutes === undefined ? "" : String(p.cooldown_minutes) });

/** The delivery settings of one level. */
export function DeliveryCard({ kind, scopeId = "", feature = "all", title, policy, effective, ov, onSaved, canEdit }) {
  const [d, setD] = useState(() => blank(policy));
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState(null);
  const [test, setTest] = useState(null);
  const base = useMemo(() => blank(policy), [policy]);
  useEffect(() => { setD(base); }, [base]);
  const dirty = JSON.stringify(d) !== JSON.stringify(base);
  const above = kind === "global" ? "Default" : "As above";
  const from = (f) => {
    const own = f === "recipients" ? d.recipients.length > 0 : f === "cooldown_minutes" ? d.cooldown_minutes !== "" : d[f] !== null && d[f] !== undefined;
    if (own) return <span className="as-from own">set here</span>;
    const src = effective.from?.[f];
    return <span className="as-from">{src && src !== kind ? `from ${LEVEL[src]}` : "default"}</span>;
  };
  const tpls = ov.templates.filter((t) => t.feature === "all" || t.feature === feature || feature === "all");
  const body = () => ({ notify: d.notify, min_severity: d.min_severity, recipients: d.recipients.length ? d.recipients : null, sender_account_id: d.sender_account_id,
    template_id: d.template_id, cooldown_minutes: d.cooldown_minutes === "" ? null : Number(d.cooldown_minutes) });
  const save = async () => {
    setBusy(true); setMsg(null);
    try { const r = await savePolicy(kind, scopeId, body()); setMsg({ ok: true, text: r.message }); await onSaved(); } catch (e) { setMsg({ ok: false, text: errText(e) }); }
    setBusy(false);
  };
  const tryIt = async () => {
    setBusy(true); setTest(null); setMsg(null);
    try { setTest(await sendTest(kind, scopeId, d.recipients.length ? d.recipients : null)); } catch (e) { setMsg({ ok: false, text: errText(e) }); }
    setBusy(false);
  };
  const effRec = effective.recipients || [];
  const sel = (v) => (v === null || v === undefined ? "" : String(v));
  return (
    <div className="cs-card as-stack" data-testid={`delivery-${kind}-${scopeId || "all"}`}>
      <h2>{title} <small>who is told, from which sender, with which text</small></h2>
      <div className="as-grid">
        <label className="as-field"><span>Send alerts {from("notify")}</span>
          <select value={d.notify === null || d.notify === undefined ? "" : d.notify ? "1" : "0"} disabled={!canEdit || busy} aria-label="Send alerts"
            onChange={(e) => setD({ ...d, notify: e.target.value === "" ? null : e.target.value === "1" })}>
            <option value="">{above}{effective.notify ? " (on)" : " (off)"}</option><option value="1">On</option><option value="0">Off</option></select></label>
        <label className="as-field"><span>Lowest severity that is sent {from("min_severity")}</span>
          <select value={sel(d.min_severity)} disabled={!canEdit || busy} aria-label="Lowest severity that is sent" onChange={(e) => setD({ ...d, min_severity: e.target.value === "" ? null : Number(e.target.value) })}>
            <option value="">{above} ({SEV[effective.min_severity]})</option>{[1, 2, 3, 4, 5].map((n) => <option key={n} value={n}>{SEV[n]} and above</option>)}</select></label>
        <label className="as-field"><span>Not again within (minutes) {from("cooldown_minutes")}</span>
          <input type="number" min={0} max={10080} value={d.cooldown_minutes} placeholder={`${above.toLowerCase()} (${effective.cooldown_minutes})`} disabled={!canEdit || busy}
            aria-label="Not again within (minutes)" onChange={(e) => setD({ ...d, cooldown_minutes: e.target.value })} /></label>
        <label className="as-field"><span>Message template {from("template_id")}</span>
          <select value={sel(d.template_id)} disabled={!canEdit || busy} aria-label="Message template" onChange={(e) => setD({ ...d, template_id: e.target.value === "" ? null : Number(e.target.value) })}>
            <option value="">{above}{kind === "global" ? " (the feature's built-in template)" : ""}</option>
            {tpls.map((t) => <option key={t.id} value={t.id}>{t.name}{t.builtin ? " - built-in" : ""}</option>)}</select></label>
        <label className="as-field"><span>E-mail is sent from {from("sender_account_id")}</span>
          <select value={sel(d.sender_account_id)} disabled={!canEdit || busy} aria-label="E-mail is sent from" onChange={(e) => setD({ ...d, sender_account_id: e.target.value === "" ? null : Number(e.target.value) })}>
            <option value="">{above} (first sender account)</option>
            {ov.senders.filter((s) => ["gmail", "outlook365"].includes(s.type)).map((s) => <option key={s.id} value={s.id}>{s.label} - {s.identifier}{s.verified ? "" : " (not verified)"}</option>)}</select></label>
      </div>
      <RecipientsEditor value={d.recipients} onChange={(v) => setD({ ...d, recipients: v })} ov={ov} disabled={!canEdit || busy}
        label={`Receivers${d.recipients.length ? "" : effRec.length ? ` - none set here, so: ${effRec.map((r) => nameOf(r, ov)[0]).join(", ")} (${effective.from?.recipients ? `from ${LEVEL[effective.from.recipients]}` : ""})` : " - none set at any level"}`} />
      <Msg m={msg} />
      <TestResult res={test} />
      {canEdit && (
        <div className="as-actions">
          <button type="button" className="cs-btn cs-btn-primary" disabled={busy || !dirty} onClick={save}>{busy ? "Working…" : "Save"}</button>
          <button type="button" className="cs-btn" disabled={busy || !dirty} onClick={() => { setD(base); setMsg(null); }}>Cancel</button>
          <button type="button" className="cs-btn" disabled={busy || (!d.recipients.length && !effRec.length)} onClick={tryIt}
            title="Sends one message marked [TEST] to the receivers shown">Send a test</button>
          {dirty && d.recipients.length > 0 && <span className="cs-sub">The test goes to the receivers shown here, saved or not.</span>}
        </div>)}
    </div>);
}

function Modal({ title, onClose, children }) {
  useEffect(() => {
    const k = (e) => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [onClose]);
  return (
    <div className="as-modal-wrap" onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="as-modal" role="dialog" aria-modal="true" aria-label={title}>
        {children}
        <div className="as-actions"><button type="button" className="cs-btn" onClick={onClose}>Close</button></div>
      </div>
    </div>);
}

/** One built-in alert of a feature: on/off, severity and its thresholds - staged, then Save or Cancel. */
function RuleRow({ r, canEdit, onSaved, onDelivery }) {
  const start = useMemo(() => ({ enabled: r.enabled, severity: r.severity, params: Object.fromEntries(Object.entries(r.params || {}).filter(([, v]) => typeof v === "number").map(([k, v]) => [k, String(v)])) }), [r]);
  const [d, setD] = useState(start);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState(null);
  useEffect(() => { setD(start); }, [start]);
  const dirty = JSON.stringify(d) !== JSON.stringify(start);
  const save = async () => {
    const params = {};
    for (const [k, v] of Object.entries(d.params)) {
      if (v === start.params[k]) continue;
      const n = Number(v);
      if (v === "" || !Number.isFinite(n) || n < 0) { setMsg({ ok: false, text: `${paramLabel(k)} must be a number, 0 or more.` }); return; }
      params[k] = Number.isInteger(r.params[k]) && Number.isInteger(n) ? n : n;
    }
    setBusy(true); setMsg(null);
    try {
      await patchRule(r.rule_id, { ...(d.enabled !== start.enabled ? { enabled: d.enabled } : {}), ...(d.severity !== start.severity ? { severity: d.severity } : {}), ...(Object.keys(params).length ? { params } : {}) });
      await onSaved();
    } catch (e) { setMsg({ ok: false, text: errText(e) }); }
    setBusy(false);
  };
  const own = Object.values(r.effective.from || {}).includes("rule");
  return (
    <tr className="as-rule" data-testid={`rule-${r.rule_id}`}>
      <td><div className="as-rule-name">{r.name}</div><code className="cs-sub">{r.rule_id}</code>{r.description && <div className="cs-sub">{r.description}</div>}
        {msg && <Msg m={msg} />}</td>
      <td><label className="as-toggle"><input type="checkbox" checked={d.enabled} disabled={!canEdit || busy} aria-label={`${r.name}: on`} onChange={(e) => setD({ ...d, enabled: e.target.checked })} />{d.enabled ? "On" : "Off"}</label></td>
      <td><select value={d.severity} disabled={!canEdit || busy} aria-label={`${r.name}: severity`} onChange={(e) => setD({ ...d, severity: Number(e.target.value) })}>
        {[5, 4, 3, 2, 1].map((n) => <option key={n} value={n}>{SEV[n]}</option>)}</select></td>
      <td><div className="as-params">
        {Object.keys(d.params).length === 0 && <span className="cs-sub">no number to set</span>}
        {Object.entries(d.params).map(([k, v]) => (
          <label className="as-param" key={k}>{paramLabel(k)}
            <input type="number" min={0} step="any" value={v} disabled={!canEdit || busy} aria-label={`${r.name}: ${paramLabel(k)}`} onChange={(e) => setD({ ...d, params: { ...d.params, [k]: e.target.value } })} /></label>))}
      </div></td>
      <td>
        <div className="cs-sub">{r.effective.notify ? (own ? "own settings" : "as the feature") : "not sent"}{r.fired ? ` · fired ${r.fired}×` : ""}</div>
        <div className="as-actions">
          {canEdit && dirty && <><button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={save}>Save</button>
            <button type="button" className="cs-btn" disabled={busy} onClick={() => { setD(start); setMsg(null); }}>Cancel</button></>}
          <button type="button" className="cs-btn" onClick={() => onDelivery(r)} aria-label={`${r.name}: delivery`}>Delivery…</button>
        </div>
      </td>
    </tr>);
}

const NEW_RULE = (f) => ({ id: null, name: "", feature: f.id, metric: f.metrics[0]?.id || "", op: ">=", threshold: "", for_minutes: "5", severity: 3, scope_kind: "all", names: "", enabled: true });

function CustomRules({ f, ov, canEdit, onSaved, onDelivery }) {
  const [ed, setEd] = useState(null);
  const [del, setDel] = useState(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState(null);
  if (!f.metrics.length) return null;
  const unit = (id) => f.metrics.find((m) => m.id === id)?.unit || "";
  const edit = (c) => setEd({ id: c.id, name: c.name, feature: c.feature, metric: c.metric, op: c.op, threshold: String(c.threshold), for_minutes: String(c.for_minutes), severity: c.severity,
    scope_kind: c.scope?.kind || "all", names: (c.scope?.names || []).join(", "), enabled: c.enabled });
  const save = async () => {
    if (!ed.name.trim()) { setMsg({ ok: false, text: "Give the rule a name." }); return; }
    if (ed.threshold === "" || !Number.isFinite(Number(ed.threshold))) { setMsg({ ok: false, text: "The threshold is a number." }); return; }
    const names = ed.names.split(",").map((x) => x.trim()).filter(Boolean);
    if (ed.scope_kind === "agents" && !names.length) { setMsg({ ok: false, text: "Name at least one machine, or choose all." }); return; }
    setBusy(true); setMsg(null);
    try {
      await saveCustom(ed.id, { name: ed.name.trim(), feature: f.id, metric: ed.metric, op: ed.op, threshold: Number(ed.threshold), for_minutes: Number(ed.for_minutes), severity: Number(ed.severity),
        scope: ed.scope_kind === "agents" ? { kind: "agents", names } : { kind: "all" }, enabled: ed.enabled });
      setEd(null); await onSaved();
    } catch (e) { setMsg({ ok: false, text: errText(e) }); }
    setBusy(false);
  };
  const remove = async () => {
    setBusy(true);
    try { await deleteCustom(del.id); setDel(null); await onSaved(); } catch (e) { setMsg({ ok: false, text: errText(e) }); }
    setBusy(false);
  };
  return (
    <div className="cs-card as-stack" data-testid="custom-rules">
      <h2>Your own threshold rules <small>a metric of {f.label}, a limit, a period - checked every minute</small></h2>
      {f.custom.length === 0 && !ed && <div className="cs-empty">No rule of your own yet.</div>}
      {f.custom.length > 0 && (
        <div className="cs-table-wrap"><table className="cs-table"><thead><tr><th>Rule</th><th>Fires when</th><th>Severity</th><th>For</th><th>Last check</th><th /></tr></thead>
          <tbody>{f.custom.map((c) => (
            <tr key={c.id}>
              <td><div className="as-rule-name">{c.name}</div><code className="cs-sub">{c.rule_id}</code>{!c.enabled && <div className="cs-sub">switched off</div>}</td>
              <td>{c.summary}</td><td><Sev n={c.severity} /></td>
              <td>{c.scope?.kind === "agents" ? (c.scope.names || []).join(", ") : "all"}</td>
              <td className="cs-sub">{c.last_value ? (c.last_value.error ? `could not be read: ${c.last_value.error}`
                : `${when(c.last_value.at)}: ${c.last_value.checked} checked, ${c.last_value.breaching.length ? `over the limit: ${c.last_value.breaching.map((b) => `${b.entity} (${b.value})`).join(", ")}` : "none over the limit"}`) : "not checked yet"}</td>
              <td><div className="as-actions">
                {canEdit && <button type="button" className="cs-btn" onClick={() => { setMsg(null); edit(c); }} aria-label={`Edit ${c.name}`}>Edit</button>}
                <button type="button" className="cs-btn" onClick={() => onDelivery({ ...c, custom: true })} aria-label={`${c.name}: delivery`}>Delivery…</button>
                {canEdit && <button type="button" className="cs-btn cs-btn-danger" onClick={() => setDel(c)} aria-label={`Delete ${c.name}`}>Delete</button>}
              </div></td>
            </tr>))}</tbody></table></div>)}
      {del && (
        <div className="as-inline" role="alertdialog" aria-label="Delete this rule?">
          <span>Delete the rule <b>{del.name}</b>? Alerts it already raised stay in the SOC feed.</span>
          <div className="as-actions"><button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={remove}>Delete the rule</button>
            <button type="button" className="cs-btn" onClick={() => setDel(null)}>Cancel</button></div>
        </div>)}
      {ed && (
        <div className="as-inline" data-testid="custom-form">
          <div className="as-grid">
            <label className="as-field"><span>Name</span><input type="text" value={ed.name} maxLength={160} onChange={(e) => setEd({ ...ed, name: e.target.value })} aria-label="Rule name" /></label>
            <label className="as-field"><span>Metric</span><select value={ed.metric} onChange={(e) => setEd({ ...ed, metric: e.target.value })} aria-label="Metric">
              {f.metrics.map((m) => <option key={m.id} value={m.id}>{m.label}{m.unit ? ` (${m.unit})` : ""} - per {m.entity}</option>)}</select></label>
            <label className="as-field"><span>Fires when the average is</span><select value={ed.op} onChange={(e) => setEd({ ...ed, op: e.target.value })} aria-label="Comparison">
              {ov.ops.map((o) => <option key={o} value={o}>{o}</option>)}</select></label>
            <label className="as-field"><span>Threshold{unit(ed.metric) ? ` (${unit(ed.metric)})` : ""}</span>
              <input type="number" step="any" value={ed.threshold} onChange={(e) => setEd({ ...ed, threshold: e.target.value })} aria-label="Threshold" /></label>
            <label className="as-field"><span>Over the last (minutes)</span><input type="number" min={1} max={1440} value={ed.for_minutes} onChange={(e) => setEd({ ...ed, for_minutes: e.target.value })} aria-label="Over the last (minutes)" /></label>
            <label className="as-field"><span>Severity</span><select value={ed.severity} onChange={(e) => setEd({ ...ed, severity: Number(e.target.value) })} aria-label="Severity">
              {[5, 4, 3, 2, 1].map((n) => <option key={n} value={n}>{SEV[n]}</option>)}</select></label>
            <label className="as-field"><span>For</span><select value={ed.scope_kind} onChange={(e) => setEd({ ...ed, scope_kind: e.target.value })} aria-label="For">
              <option value="all">everything that reports this metric</option><option value="agents">only these (names)</option></select></label>
            {ed.scope_kind === "agents" && <label className="as-field"><span>Names, separated by commas</span>
              <input type="text" value={ed.names} onChange={(e) => setEd({ ...ed, names: e.target.value })} aria-label="Names, separated by commas" /></label>}
          </div>
          <label className="as-toggle"><input type="checkbox" checked={ed.enabled} onChange={(e) => setEd({ ...ed, enabled: e.target.checked })} />Rule is on</label>
          <Msg m={msg} />
          <div className="as-actions"><button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={save}>{busy ? "Saving…" : ed.id ? "Save the rule" : "Create the rule"}</button>
            <button type="button" className="cs-btn" disabled={busy} onClick={() => { setEd(null); setMsg(null); }}>Cancel</button></div>
        </div>)}
      {!ed && <Msg m={msg} />}
      {canEdit && !ed && <div><button type="button" className="cs-btn" onClick={() => { setMsg(null); setEd(NEW_RULE(f)); }}>Add a threshold rule</button></div>}
    </div>);
}

function FeatureTab({ f, ov, reload, canEdit }) {
  const [dlv, setDlv] = useState(null);
  const cur = dlv && (dlv.custom ? f.custom.find((c) => c.rule_id === dlv.rule_id) : f.rules.find((r) => r.rule_id === dlv.rule_id));
  return (
    <div className="as-stack">
      <DeliveryCard kind="feature" scopeId={f.id} feature={f.id} title={`${f.label}: delivery`} policy={f.policy} effective={f.effective} ov={ov} onSaved={reload} canEdit={canEdit} />
      <div className="cs-card as-stack">
        <h2>{f.label}: built-in alerts <small>{f.rules.length} - switch on or off, set the severity and the thresholds</small></h2>
        {f.rules.length === 0 ? <div className="cs-empty">This feature has no built-in alert. Add a threshold rule of your own below.</div> : (
          <div className="cs-table-wrap"><table className="cs-table">
            <thead><tr><th>Alert</th><th>State</th><th>Severity</th><th>Thresholds</th><th>Delivery</th></tr></thead>
            <tbody>{f.rules.map((r) => <RuleRow key={r.rule_id} r={r} canEdit={canEdit} onSaved={reload} onDelivery={setDlv} />)}</tbody></table></div>)}
      </div>
      <CustomRules f={f} ov={ov} canEdit={canEdit} onSaved={reload} onDelivery={setDlv} />
      {cur && (
        <Modal title={`Delivery of ${cur.name}`} onClose={() => setDlv(null)}>
          <DeliveryCard kind="rule" scopeId={cur.rule_id} feature={f.id} title={cur.name} policy={cur.policy} effective={cur.effective} ov={ov} onSaved={reload} canEdit={canEdit} />
        </Modal>)}
    </div>);
}

function GroupsTab({ ov, reload, canEdit }) {
  const [ed, setEd] = useState(null);
  const [del, setDel] = useState(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState(null);
  const save = async () => {
    if (!ed.name.trim()) { setMsg({ ok: false, text: "Give the group a name." }); return; }
    setBusy(true); setMsg(null);
    try { await saveGroup(ed.id, { name: ed.name.trim(), description: ed.description || null, members: ed.members }); setEd(null); await reload(); } catch (e) { setMsg({ ok: false, text: errText(e) }); }
    setBusy(false);
  };
  const remove = async () => {
    setBusy(true); setMsg(null);
    try { await deleteGroup(del.id); setDel(null); await reload(); } catch (e) { setMsg({ ok: false, text: errText(e) }); setDel(null); }
    setBusy(false);
  };
  return (
    <div className="cs-card as-stack" data-testid="groups-tab">
      <h2>Recipient groups <small>a name for a set of receivers - choose the group wherever alerts are sent</small></h2>
      {ov.groups.length === 0 && !ed && <div className="cs-empty">No group yet.</div>}
      {ov.groups.length > 0 && (
        <div className="cs-table-wrap"><table className="cs-table"><thead><tr><th>Group</th><th>Members</th><th /></tr></thead>
          <tbody>{ov.groups.map((g) => (
            <tr key={g.id}><td><div className="as-rule-name">{g.name}</div>{g.description && <div className="cs-sub">{g.description}</div>}</td>
              <td>{g.members.length ? g.members.map((m) => nameOf(m, ov)[0]).join(", ") : <span className="cs-sub">empty</span>}</td>
              <td>{canEdit && <div className="as-actions"><button type="button" className="cs-btn" onClick={() => { setMsg(null); setEd({ ...g, description: g.description || "" }); }} aria-label={`Edit ${g.name}`}>Edit</button>
                <button type="button" className="cs-btn cs-btn-danger" onClick={() => setDel(g)} aria-label={`Delete ${g.name}`}>Delete</button></div>}</td></tr>))}</tbody></table></div>)}
      {del && (<div className="as-inline" role="alertdialog" aria-label="Delete this group?"><span>Delete the group <b>{del.name}</b>? The receivers themselves stay.</span>
        <div className="as-actions"><button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={remove}>Delete the group</button>
          <button type="button" className="cs-btn" onClick={() => setDel(null)}>Cancel</button></div></div>)}
      {ed && (
        <div className="as-inline" data-testid="group-form">
          <div className="as-grid">
            <label className="as-field"><span>Name</span><input type="text" value={ed.name} maxLength={120} onChange={(e) => setEd({ ...ed, name: e.target.value })} aria-label="Group name" /></label>
            <label className="as-field"><span>What it is for</span><input type="text" value={ed.description} maxLength={300} onChange={(e) => setEd({ ...ed, description: e.target.value })} aria-label="What it is for" /></label>
          </div>
          <RecipientsEditor value={ed.members} onChange={(v) => setEd({ ...ed, members: v })} ov={ov} groups={false} label="Members" />
          <Msg m={msg} />
          <div className="as-actions"><button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={save}>{ed.id ? "Save the group" : "Create the group"}</button>
            <button type="button" className="cs-btn" onClick={() => { setEd(null); setMsg(null); }}>Cancel</button></div>
        </div>)}
      {!ed && <Msg m={msg} />}
      {canEdit && !ed && <div><button type="button" className="cs-btn" onClick={() => { setMsg(null); setEd({ id: null, name: "", description: "", members: [] }); }}>Add a group</button></div>}
      {ov.channels.length === 0 && <p className="cs-sub">There is no channel yet: add receivers on the Channels tab, or type e-mail addresses here.</p>}
    </div>);
}

function TemplatesTab({ ov, reload, canEdit }) {
  const [ed, setEd] = useState(null);
  const [del, setDel] = useState(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState(null);
  const [pv, setPv] = useState(null);
  const bodyRef = useRef(null);
  const label = (id) => (id === "all" ? "All features" : ov.features.find((f) => f.id === id)?.label || id);
  const subject = ed?.subject, body = ed?.body, feature = ed?.feature;
  useEffect(() => {
    if (subject === undefined) { setPv(null); return undefined; }
    const id = setTimeout(() => { previewTemplate({ subject: subject || "", body: body || "", feature }).then(setPv).catch(() => setPv(null)); }, 350);
    return () => clearTimeout(id);
  }, [subject, body, feature]);
  const insert = (key) => {
    const el = bodyRef.current;
    const at = el && typeof el.selectionStart === "number" ? el.selectionStart : (ed.body || "").length;
    setEd({ ...ed, body: `${ed.body.slice(0, at)}${key}${ed.body.slice(at)}` });
  };
  const save = async () => {
    if (!ed.name.trim()) { setMsg({ ok: false, text: "Give the template a name." }); return; }
    setBusy(true); setMsg(null);
    try { await saveTemplate(ed.id, { name: ed.name.trim(), feature: ed.feature, subject: ed.subject, body: ed.body }); setEd(null); await reload(); } catch (e) { setMsg({ ok: false, text: errText(e) }); }
    setBusy(false);
  };
  const remove = async () => {
    setBusy(true); setMsg(null);
    try { await deleteTemplate(del.id); setDel(null); await reload(); } catch (e) { setMsg({ ok: false, text: errText(e) }); setDel(null); }
    setBusy(false);
  };
  return (
    <div className="cs-card as-stack" data-testid="templates-tab">
      <h2>Message templates <small>built-in ones per feature, your own for one feature or for all</small></h2>
      <div className="cs-table-wrap"><table className="cs-table"><thead><tr><th>Template</th><th>For</th><th>Subject</th><th /></tr></thead>
        <tbody>{ov.templates.map((t) => (
          <tr key={t.id}><td><div className="as-rule-name">{t.name}</div><div className="cs-sub">{t.builtin ? "built-in (read-only)" : `yours${t.created_by ? ` - ${t.created_by}` : ""}`}</div></td>
            <td>{label(t.feature)}</td><td><code className="cs-sub">{t.subject}</code></td>
            <td><div className="as-actions">
              {canEdit && !t.builtin && <button type="button" className="cs-btn" onClick={() => { setMsg(null); setEd({ ...t }); }} aria-label={`Edit ${t.name}`}>Edit</button>}
              {canEdit && <button type="button" className="cs-btn" onClick={() => { setMsg(null); setEd({ id: null, name: `${t.name} (copy)`, feature: t.feature, subject: t.subject, body: t.body }); }} aria-label={`Copy ${t.name}`}>Copy</button>}
              {!canEdit && <button type="button" className="cs-btn" onClick={() => setEd({ ...t, readOnly: true })} aria-label={`View ${t.name}`}>View</button>}
              {canEdit && !t.builtin && <button type="button" className="cs-btn cs-btn-danger" onClick={() => setDel(t)} aria-label={`Delete ${t.name}`}>Delete</button>}
            </div></td></tr>))}</tbody></table></div>
      {del && (<div className="as-inline" role="alertdialog" aria-label="Delete this template?"><span>Delete the template <b>{del.name}</b>?</span>
        <div className="as-actions"><button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={remove}>Delete the template</button>
          <button type="button" className="cs-btn" onClick={() => setDel(null)}>Cancel</button></div></div>)}
      {ed && (
        <div className="as-inline" data-testid="template-form">
          <div className="as-grid">
            <label className="as-field"><span>Name</span><input type="text" value={ed.name} maxLength={120} readOnly={ed.readOnly} onChange={(e) => setEd({ ...ed, name: e.target.value })} aria-label="Template name" /></label>
            <label className="as-field"><span>For</span><select value={ed.feature} disabled={ed.readOnly} onChange={(e) => setEd({ ...ed, feature: e.target.value })} aria-label="Template is for">
              <option value="all">All features</option>{ov.features.map((f) => <option key={f.id} value={f.id}>{f.label}</option>)}</select></label>
          </div>
          <label className="as-field"><span>Subject</span><input type="text" value={ed.subject} maxLength={300} readOnly={ed.readOnly} onChange={(e) => setEd({ ...ed, subject: e.target.value })} aria-label="Subject" /></label>
          <label className="as-field"><span>Text</span><textarea ref={bodyRef} rows={9} value={ed.body} readOnly={ed.readOnly} onChange={(e) => setEd({ ...ed, body: e.target.value })} aria-label="Text" /></label>
          {!ed.readOnly && <div className="as-field"><span>Insert into the text (they also work in the subject)</span>
            <div className="as-ph">{ov.placeholders.map((p) => <button key={p.key} type="button" title={p.what} onClick={() => insert(p.key)}>{p.key}</button>)}</div></div>}
          {pv && (<div className="as-preview" data-testid="template-preview"><span className="cs-sub">How it reads, with sample values</span><b>{pv.subject}</b><pre>{pv.body}</pre>
            {pv.problem && <div className="cs-msg cs-msg-err" role="alert">{pv.problem}</div>}</div>)}
          <Msg m={msg} />
          <div className="as-actions">
            {!ed.readOnly && <button type="button" className="cs-btn cs-btn-primary" disabled={busy || !!pv?.problem} onClick={save}>{ed.id ? "Save the template" : "Create the template"}</button>}
            <button type="button" className="cs-btn" onClick={() => { setEd(null); setMsg(null); }}>{ed.readOnly ? "Close" : "Cancel"}</button></div>
        </div>)}
      {!ed && <Msg m={msg} />}
      {canEdit && !ed && <div><button type="button" className="cs-btn" onClick={() => { setMsg(null); setEd({ id: null, name: "", feature: "all", subject: "[RADIS {severity}] {rule_name} - {agent}", body: "{detail}\n\nTime: {time}" }); }}>
        Add a template</button></div>}
    </div>);
}

function HistoryTab({ ov }) {
  const [rows, setRows] = useState(null);
  const [feature, setFeature] = useState("");
  const [err, setErr] = useState("");
  const load = useCallback(() => deliveries({ limit: 200, ...(feature ? { feature } : {}) }).then((d) => { setRows(d || []); setErr(""); }).catch((e) => setErr(errText(e))), [feature]);
  useEffect(() => { load(); }, [load]);
  return (
    <div className="cs-card as-stack" data-testid="history-tab">
      <h2>History <small>every alert since 9.18: who got it, and what was not sent and why</small></h2>
      <div className="as-actions">
        <select value={feature} onChange={(e) => setFeature(e.target.value)} aria-label="Feature"><option value="">all features</option>{ov.features.map((f) => <option key={f.id} value={f.id}>{f.label}</option>)}</select>
        <button type="button" className="cs-btn" onClick={load}>Refresh</button>
      </div>
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      {rows && rows.length === 0 && <div className="cs-empty">Nothing yet. An alert appears here when it is raised after alert settings were saved.</div>}
      {rows && rows.length > 0 && (
        <div className="cs-table-wrap"><table className="cs-table"><thead><tr><th>When</th><th>Alert</th><th>About</th><th>Severity</th><th>Result</th></tr></thead>
          <tbody>{rows.map((r) => (
            <tr key={r.id}><td>{when(r.at)}</td><td><div className="as-rule-name">{r.subject || r.rule_id}</div><code className="cs-sub">{r.rule_id}{r.test ? " · test" : ""}</code></td>
              <td>{r.agent}{r.entity && r.entity !== r.agent ? ` · ${r.entity}` : ""}</td><td><Sev n={r.severity} /></td>
              <td>{r.skipped ? <span className="cs-sub">not sent: {r.skipped}</span>
                : <ul className="as-res">{r.results.map((x, i) => <li key={i} className={x.ok ? "ok" : "bad"}>{x.ok ? "sent" : "NOT sent"} - {x.to}{x.error ? `: ${x.error}` : ""}</li>)}</ul>}</td></tr>))}</tbody></table></div>)}
    </div>);
}

export default function AlertSettings() {
  const [ov, setOv] = useState(null);
  const [err, setErr] = useState("");
  const [params, setParams] = useSearchParams();
  const tab = params.get("f") || "all";
  const go = (t) => { const n = new URLSearchParams(params); if (t === "all") n.delete("f"); else n.set("f", t); setParams(n); };
  const reload = useCallback(() => overview().then((d) => { setOv(d); setErr(""); }).catch((e) => setErr(errText(e))), []);
  useEffect(() => { reload(); }, [reload]);
  if (err && !ov) return <div className="cs-msg cs-msg-err" role="alert">{err}</div>;
  if (!ov) return <div className="cs-sub" role="status">Loading…</div>;
  const f = ov.features.find((x) => x.id === tab);
  const canEdit = !!ov.can_edit;
  const T = ({ id, children }) => <button type="button" role="tab" aria-selected={tab === id} className={`as-tab${tab === id ? " on" : ""}`} onClick={() => go(id)}>{children}</button>;
  return (
    <div className="as-stack">
      <div className="as-tabs sub" role="tablist" aria-label="Alert settings">
        <T id="all">All features</T>
        {ov.features.map((x) => <T key={x.id} id={x.id}>{x.label}<span className="n">{x.rules.length + x.custom.length}</span></T>)}
        <T id="groups">Recipient groups<span className="n">{ov.groups.length}</span></T>
        <T id="templates">Templates<span className="n">{ov.templates.length}</span></T>
        <T id="history">History</T>
      </div>
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      {!canEdit && <div className="cs-msg cs-msg-warn" role="status">You can see the alert settings. Changing them needs an administrator.</div>}
      {tab === "all" && (<>
        {ov.legacy.active && (
          <div className="cs-msg cs-msg-warn" role="status" data-testid="legacy-note">Nothing is saved here yet, so alerts are still sent the old way: {ov.legacy.channels.length
            ? `to the ${ov.legacy.channels.join(", ")} set in .env, for severity ${SEV[ov.min_severity_default]} and above` : "to nobody (no ALERT_* channel is set in .env)"}. After the first Save on this
            page the settings here decide.</div>)}
        <DeliveryCard kind="global" title="All features: delivery" policy={ov.global_policy} effective={ov.global_effective} ov={ov} onSaved={reload} canEdit={canEdit} />
        <div className="cs-card"><h2>How the three levels work</h2>
          <p className="cs-sub">An alert takes each setting from the nearest level that sets it: <b>the alert itself</b> (Delivery… in its row), then <b>its feature</b> (the feature's tab), then
            <b> All features</b> (this card). "As above" means: not set at this level. Thresholds, severity and on / off are set per alert on the feature's tab.</p></div>
      </>)}
      {f && <FeatureTab key={f.id} f={f} ov={ov} reload={reload} canEdit={canEdit} />}
      {tab === "groups" && <GroupsTab ov={ov} reload={reload} canEdit={canEdit} />}
      {tab === "templates" && <TemplatesTab ov={ov} reload={reload} canEdit={canEdit} />}
      {tab === "history" && <HistoryTab ov={ov} />}
    </div>);
}
