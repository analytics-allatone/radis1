/* Custom rules / policies: the list, and the editor with Save / Apply / Cancel and "Test against the last 24 h". */
import React, { useCallback, useEffect, useMemo, useState } from "react";
import { LuPlus, LuTrash2, LuFlaskConical, LuPencil } from "react-icons/lu";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import { Q, err, when, Confirm } from "./common";
import { HitsTable } from "./OverviewTab";

const OP_LABEL = { eq: "=", ne: "≠", contains: "contains", not_contains: "does not contain", starts_with: "starts with", ends_with: "ends with",
  regex: "matches regex", in: "in list", not_in: "not in list", cidr: "in CIDR range", gt: ">", lt: "<", gte: "≥", lte: "≤", exists: "is set", not_exists: "is empty" };
const ACTION_LABEL = { block_ip: "Block IP", block_software: "Block software (sha256)", kill_process: "Kill process", geo_block: "Geo-block the country",
  waf_block: "WAF block (site deny lists)", alert: "Alert", tag: "Tag" };
const ET_LABEL = { network: "Network connection", dns: "DNS query", process: "Process", file: "File", auth: "Login / auth", waf: "WAF request", firewall: "Firewall log", email: "Email" };

// the example shown in the empty state: NOT saved — the first rule starts from it
export const EXAMPLE_RULE = {
  name: "Brute force from one IP", description: "More than 20 failed logins in 5 minutes from the same address: block it inbound and alert.",
  event_type: "auth", conditions: { op: "and", items: [{ field: "outcome", op: "contains", value: "fail" }] },
  window: { minutes: 5, count: 20, group_by: "auth_source_ip" },
  actions: [{ type: "block_ip", field: "auth_source_ip", direction: "inbound", scope: "all" }, { type: "alert", severity: 4, notify: true }],
  priority: 100, enabled: true, dry_run: true, scope: { agents: [], groups: [], sites: [] },
};
const BLANK = { name: "", description: "", event_type: "network", conditions: { op: "and", items: [{ field: "", op: "eq", value: "" }] }, window: null,
  actions: [{ type: "alert", severity: 4, notify: true }], priority: 100, enabled: true, dry_run: true, scope: { agents: [], groups: [], sites: [] } };

function isGroup(x) { return x && Array.isArray(x.items); }
const LIST_OPS = ["in", "not_in"];
const NO_VALUE = ["exists", "not_exists"];

function Leaf({ c, fields, ops, onChange, onRemove }) {
  const list = LIST_OPS.includes(c.op);
  return (
    <div className="th-cond" role="group" aria-label="Condition">
      <input list="th-fields" value={c.field} onChange={(e) => onChange({ ...c, field: e.target.value })} placeholder="field" aria-label="Field" className="wo-mono" />
      <select value={c.op} onChange={(e) => onChange({ ...c, op: e.target.value })} aria-label="Operator">{ops.map((o) => <option key={o} value={o}>{OP_LABEL[o] || o}</option>)}</select>
      {!NO_VALUE.includes(c.op) && (
        <input value={list ? (Array.isArray(c.value) ? c.value.join(", ") : c.value || "") : (c.value ?? "")} aria-label="Value"
          onChange={(e) => onChange({ ...c, value: list ? e.target.value.split(",").map((s) => s.trim()).filter(Boolean) : e.target.value })}
          placeholder={list ? "a, b, c" : c.op === "cidr" ? "10.0.0.0/8" : "value"} className="wo-mono" />)}
      <button type="button" className="cs-btn" onClick={onRemove} aria-label="Remove condition"><LuTrash2 aria-hidden="true" /></button>
    </div>
  );
}

function Group({ g, fields, ops, onChange, onRemove, depth = 0 }) {
  const items = g.items || [];
  const setItem = (i, v) => onChange({ ...g, items: items.map((x, j) => (j === i ? v : x)) });
  const rm = (i) => onChange({ ...g, items: items.filter((_, j) => j !== i) });
  return (
    <div className={`th-group th-depth-${depth}`}>
      <div className="cs-row th-wrap">
        <span className="cs-sub">Match</span>
        <select value={g.op || "and"} onChange={(e) => onChange({ ...g, op: e.target.value })} aria-label={depth ? "Group operator" : "Top operator"}>
          <option value="and">ALL of</option><option value="or">ANY of</option></select>
        <button type="button" className="cs-btn" onClick={() => onChange({ ...g, items: [...items, { field: "", op: "eq", value: "" }] })}><LuPlus aria-hidden="true" /> condition</button>
        {depth < 2 && <button type="button" className="cs-btn" onClick={() => onChange({ ...g, items: [...items, { op: "or", items: [{ field: "", op: "eq", value: "" }] }] })}><LuPlus aria-hidden="true" /> group</button>}
        {onRemove && <button type="button" className="cs-btn" onClick={onRemove} aria-label="Remove group"><LuTrash2 aria-hidden="true" /></button>}
      </div>
      {items.map((it, i) => isGroup(it)
        ? <Group key={i} g={it} fields={fields} ops={ops} onChange={(v) => setItem(i, v)} onRemove={() => rm(i)} depth={depth + 1} />
        : <Leaf key={i} c={it} fields={fields} ops={ops} onChange={(v) => setItem(i, v)} onRemove={() => rm(i)} />)}
    </div>
  );
}

function ActionRow({ a, et, schema, groups, agents, onChange, onRemove }) {
  const set = (k, v) => onChange({ ...a, [k]: v });
  return (
    <div className="th-action" role="group" aria-label="Action">
      <select value={a.type} onChange={(e) => onChange({ type: e.target.value, ...(e.target.value === "alert" ? { severity: 4, notify: true } : {}) })} aria-label="Action type">
        {(schema.actions_for[et] || schema.actions).map((t) => <option key={t} value={t}>{ACTION_LABEL[t] || t}</option>)}
      </select>
      {["block_ip", "waf_block", "block_software", "geo_block"].includes(a.type) && (
        <input list="th-fields" value={a.field || ""} onChange={(e) => set("field", e.target.value)} aria-label="Field of the value"
          placeholder={a.type === "block_software" ? schema.hash_field[et] || "sha256 field" : schema.ip_field[et] || "address field"} className="wo-mono" />)}
      {a.type === "block_ip" && (<>
        <select value={a.direction || "both"} onChange={(e) => set("direction", e.target.value)} aria-label="Direction"><option value="both">both</option><option value="inbound">inbound</option><option value="outbound">outbound</option></select>
        <select value={a.scope || "all"} onChange={(e) => set("scope", e.target.value)} aria-label="Scope"><option value="all">all agents</option><option value="groups">groups</option><option value="agents">agents</option><option value="none">perimeter only</option></select>
        {a.scope === "groups" && <select multiple value={a.scope_groups || []} onChange={(e) => set("scope_groups", [...e.target.selectedOptions].map((o) => o.value))} aria-label="Groups">{groups.map((g) => <option key={g} value={g}>{g}</option>)}</select>}
        {a.scope === "agents" && <select multiple value={a.scope_agents || []} onChange={(e) => set("scope_agents", [...e.target.selectedOptions].map((o) => o.value))} aria-label="Agents">{agents.map((g) => <option key={g} value={g}>{g}</option>)}</select>}
        <input type="number" min={1} value={a.hours ?? ""} onChange={(e) => set("hours", e.target.value ? Number(e.target.value) : null)} placeholder="hours (∞)" aria-label="Expiry hours" className="th-narrow" />
      </>)}
      {a.type === "block_software" && (<>
        <label className="wo-check"><input type="checkbox" checked={a.network !== false} onChange={(e) => set("network", e.target.checked)} /> network</label>
        <label className="wo-check"><input type="checkbox" checked={a.run !== false} onChange={(e) => set("run", e.target.checked)} /> run</label>
      </>)}
      {a.type === "alert" && (<>
        <select value={a.severity ?? 4} onChange={(e) => set("severity", Number(e.target.value))} aria-label="Severity">
          {[5, 4, 3, 2, 1].map((s) => <option key={s} value={s}>{["", "info", "low", "medium", "high", "critical"][s]}</option>)}</select>
        <label className="wo-check"><input type="checkbox" checked={a.notify !== false} onChange={(e) => set("notify", e.target.checked)} /> notify</label>
      </>)}
      {a.type === "tag" && <input value={a.tag || ""} onChange={(e) => set("tag", e.target.value)} placeholder="tag" aria-label="Tag" />}
      {a.type === "kill_process" && <span className="cs-sub">via the response area (POST /response/kill)</span>}
      <button type="button" className="cs-btn" onClick={onRemove} aria-label="Remove action"><LuTrash2 aria-hidden="true" /></button>
    </div>
  );
}

export function RuleEditor({ rule, schema, agents, groups, sites, onSaved, onClose }) {
  const edit = !!rule?.id;
  const [f, setF] = useState(() => ({ ...BLANK, ...(rule || {}), scope: { agents: [], groups: [], sites: [], ...(rule?.scope || {}) } }));
  const [windowed, setWindowed] = useState(!!rule?.window);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(null);
  const [test, setTest] = useState(null);
  const set = (k) => (e) => setF({ ...f, [k]: e.target.type === "checkbox" ? e.target.checked : e.target.value });
  const fields = schema.fields[f.event_type] || [];
  const body = () => ({ name: f.name, description: f.description, event_type: f.event_type, conditions: f.conditions,
    window: windowed ? { minutes: Number(f.window?.minutes || 5), count: Number(f.window?.count || 20), group_by: f.window?.group_by || "" } : null,
    actions: f.actions, priority: Number(f.priority), enabled: f.enabled, dry_run: f.dry_run, scope: f.scope });
  const submit = async (apply) => {
    setBusy(apply ? "apply" : "save"); setError(null);
    const b = body();
    if (apply) { b.enabled = true; b.dry_run = false; }
    try {
      const r = edit ? await api.put(`/threat/rules/${rule.id}`, b, Q) : await api.post("/threat/rules", b, Q);
      onSaved(r.data?.message, r.data?.data);
    } catch (x) { setError(err(x)); setBusy(null); }
  };
  const runTest = async () => {
    setBusy("test"); setError(null); setTest(null);
    try { const r = await api.post("/threat/rules/test", { rule: { ...body(), id: rule?.id }, hours: 24 }, Q); setTest(r.data?.data); }
    catch (x) { setError(err(x)); } finally { setBusy(null); }
  };
  const setScope = (k, vals) => setF({ ...f, scope: { ...f.scope, [k]: vals } });
  const multi = (e) => [...e.target.selectedOptions].map((o) => o.value);
  return (
    <Drawer className="wo-drawer th-rule-drawer" label={edit ? `Edit rule ${rule.name}` : "New rule"} onClose={onClose} closeOnScrim={false} width="xl">
      <form className="wo-form" onSubmit={(e) => { e.preventDefault(); submit(false); }} aria-label="Policy rule">
        <h2>{edit ? `Edit: ${rule.name}` : "New policy rule"}</h2>
        <datalist id="th-fields">{fields.map((x) => <option key={x} value={x} />)}</datalist>
        {error && <div className="cs-msg cs-msg-err th-pre" role="alert">{error}</div>}
        <div className="wo-grid2">
          <div className="cs-field"><label htmlFor="th-r-name">Name</label><input id="th-r-name" required maxLength={255} value={f.name} onChange={set("name")} /></div>
          <div className="cs-field"><label htmlFor="th-r-et">Event type</label>
            <select id="th-r-et" value={f.event_type} onChange={(e) => setF({ ...f, event_type: e.target.value, actions: f.actions.filter((a) => (schema.actions_for[e.target.value] || []).includes(a.type)) })}>
              {schema.event_types.map((t) => <option key={t} value={t}>{ET_LABEL[t] || t}</option>)}</select></div>
        </div>
        <div className="cs-field"><label htmlFor="th-r-desc">Description</label><input id="th-r-desc" value={f.description || ""} onChange={set("description")} /></div>

        <h3>When</h3>
        <span className="wo-hint">Fields of a {ET_LABEL[f.event_type]?.toLowerCase()} event: {fields.join(", ")}.</span>
        <Group g={Array.isArray(f.conditions) ? { op: "and", items: f.conditions } : f.conditions} fields={fields} ops={schema.ops} onChange={(v) => setF({ ...f, conditions: v })} />
        <label className="wo-check"><input type="checkbox" checked={windowed} onChange={(e) => setWindowed(e.target.checked)} /> Count over a time window (e.g. “more than 20 in 5 minutes from one source”)</label>
        {windowed && (
          <div className="wo-grid3">
            <div className="cs-field"><label htmlFor="th-w-count">At least (events)</label><input id="th-w-count" type="number" min={2} value={f.window?.count ?? 20} onChange={(e) => setF({ ...f, window: { ...(f.window || {}), count: e.target.value } })} /></div>
            <div className="cs-field"><label htmlFor="th-w-min">Within (minutes)</label><input id="th-w-min" type="number" min={1} max={1440} value={f.window?.minutes ?? 5} onChange={(e) => setF({ ...f, window: { ...(f.window || {}), minutes: e.target.value } })} /></div>
            <div className="cs-field"><label htmlFor="th-w-gb">From one (field)</label><input id="th-w-gb" list="th-fields" value={f.window?.group_by ?? ""} onChange={(e) => setF({ ...f, window: { ...(f.window || {}), group_by: e.target.value } })} placeholder={schema.ip_field[f.event_type] || "field"} className="wo-mono" /></div>
          </div>
        )}

        <h3>Then</h3>
        {f.actions.map((a, i) => (
          <ActionRow key={i} a={a} et={f.event_type} schema={schema} groups={groups} agents={agents}
            onChange={(v) => setF({ ...f, actions: f.actions.map((x, j) => (j === i ? v : x)) })} onRemove={() => setF({ ...f, actions: f.actions.filter((_, j) => j !== i) })} />))}
        <div><button type="button" className="cs-btn" onClick={() => setF({ ...f, actions: [...f.actions, { type: "alert", severity: 4, notify: true }] })}><LuPlus aria-hidden="true" /> action</button></div>

        <h3>Scope and order</h3>
        <div className="wo-grid3">
          <div className="cs-field"><label htmlFor="th-s-agents">Agents (none = every agent)</label>
            <select id="th-s-agents" multiple value={f.scope.agents} onChange={(e) => setScope("agents", multi(e))}>{agents.map((a) => <option key={a} value={a}>{a}</option>)}</select></div>
          <div className="cs-field"><label htmlFor="th-s-groups">Agent groups</label>
            <select id="th-s-groups" multiple value={f.scope.groups} onChange={(e) => setScope("groups", multi(e))}>{groups.map((a) => <option key={a} value={a}>{a}</option>)}</select></div>
          <div className="cs-field"><label htmlFor="th-s-sites">WAF sites / mailboxes</label>
            <select id="th-s-sites" multiple value={f.scope.sites} onChange={(e) => setScope("sites", multi(e))}>{sites.map((a) => <option key={a} value={a}>{a}</option>)}</select></div>
        </div>
        <div className="wo-grid3">
          <div className="cs-field"><label htmlFor="th-r-prio">Priority (1 runs first)</label><input id="th-r-prio" type="number" min={1} max={1000} value={f.priority} onChange={set("priority")} /></div>
          <label className="wo-check"><input type="checkbox" checked={f.enabled} onChange={set("enabled")} /> Enabled</label>
          <label className="wo-check"><input type="checkbox" checked={f.dry_run} onChange={set("dry_run")} /> Dry run (record and alert, act on nothing)</label>
        </div>

        {test && (
          <div className="cs-card th-test" role="status">
            <b>Last 24 h: {test.matched} event{test.matched === 1 ? "" : "s"} matched of {test.scanned.toLocaleString()} scanned{test.truncated ? " (first 50 000)" : ""}
              {test.event_type !== f.event_type ? "" : ""}{f.window || windowed ? ` — ${test.would_fire} source${test.would_fire === 1 ? "" : "s"} over the threshold` : ""}.</b>
            {test.groups?.length > 0 && <ul className="th-list">{test.groups.map((g) => <li key={g.key}><span><code className="th-mono">{g.key}</code> × {g.count} <span className="cs-sub">{g.actions.join("; ")}</span></span><span className="cs-sub">{when(g.last)}</span></li>)}</ul>}
            {test.actions?.length > 0 && <p className="cs-sub">What would happen: {test.actions.join("; ")}</p>}
            {test.sample?.length > 0 && <details><summary className="cs-sub">Sample of matching events ({test.sample.length})</summary>
              <pre className="cs-pre th-pre">{JSON.stringify(test.sample.slice(0, 20), null, 1)}</pre></details>}
            {test.matched === 0 && <p className="cs-sub">Nothing matched — nothing would have happened. Loosen a condition or check the field names.</p>}
          </div>
        )}
        <div className="wo-actions">
          <button type="submit" className="cs-btn cs-btn-primary" disabled={!!busy}>Save</button>
          <button type="button" className="cs-btn cs-btn-danger" onClick={() => submit(true)} disabled={!!busy} title="Save, enable and turn dry run off">Apply</button>
          <button type="button" className="cs-btn" onClick={runTest} disabled={!!busy}><LuFlaskConical aria-hidden="true" /> {busy === "test" ? "Testing…" : "Test against the last 24 h"}</button>
          <button type="button" className="cs-btn" onClick={onClose}>Cancel</button>
        </div>
      </form>
    </Drawer>
  );
}

export default function PoliciesTab({ ruleId, setRuleId, onChange }) {
  const [rules, setRules] = useState(null);
  const [schema, setSchema] = useState(null);
  const [lists, setLists] = useState({ agents: [], groups: [], sites: [] });
  const [error, setError] = useState(null);
  const [editing, setEditing] = useState(null);    // rule object, EXAMPLE_RULE copy, or BLANK copy
  const [confirm, setConfirm] = useState(null);
  const [hits, setHits] = useState(null);

  const load = useCallback(async () => {
    try {
      const [r, s] = await Promise.all([api.get("/threat/rules", Q), api.get("/threat/rules/schema", Q)]);
      setRules(r.data?.data || []); setSchema(s.data?.data); setError(null);
    } catch (e) { setError(err(e)); }
    try {
      const [a, w] = await Promise.all([api.get("/get-agents", Q), api.get("/waf/sites", Q)]);
      const ag = a.data?.data?.agents || [];
      setLists({ agents: ag.map((x) => x.agent_name).filter(Boolean).sort(),
        groups: [...new Set(ag.map((x) => x.group_name || x.group).filter(Boolean))].sort(),
        sites: (w.data?.data || []).map((x) => x.hostname).filter(Boolean).sort() });
    } catch (e) { /* the pickers stay empty; the rule still applies everywhere */ }
  }, []);
  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    if (!ruleId || !rules) { setHits(null); return; }
    api.get(`/threat/rules/${ruleId}/hits`, Q).then((r) => setHits(r.data?.data || [])).catch(() => setHits([]));
  }, [ruleId, rules]);

  const open = useMemo(() => (rules || []).find((r) => r.id === ruleId) || null, [rules, ruleId]);
  if (!rules || !schema) return error ? <div className="cs-msg cs-msg-err" role="alert">{error}</div> : <p className="cs-sub">Loading…</p>;
  const toggle = async (r, k) => {
    try { const x = await api.put(`/threat/rules/${r.id}`, { [k]: !r[k] }, Q); onChange(x.data?.message); load(); } catch (e) { setError(err(e)); }
  };
  const del = async (r) => {
    try { const x = await api.delete(`/threat/rules/${r.id}`, Q); setConfirm(null); onChange(x.data?.message); if (ruleId === r.id) setRuleId(0); load(); } catch (e) { setError(err(e)); }
  };
  const saved = (m, data) => { setEditing(null); onChange(m); load(); if (data?.id) setRuleId(data.id); };
  const editorProps = { schema, agents: lists.agents, groups: lists.groups, sites: lists.sites, onSaved: saved, onClose: () => setEditing(null) };

  if (rules.length === 0) {
    return (
      <div className="th-grid">
        <div className="cs-card cs-empty th-empty">
          <h2>No policy yet</h2>
          <p>A policy is <b>conditions over the fields of one event type</b> (network, DNS, process, file, login, WAF, firewall, email) → <b>actions</b> (block the IP in / out on the agents and the WAF, block the program by sha256, kill the process, geo-block, alert, tag). A rule can count events in a window: “more than 20 failed logins in 5 minutes from one IP”. Every rule starts in dry run and can be tested against the last 24 h of stored events before it acts on anything.</p>
          <p className="cs-sub">The editor opens on an example — it is not saved until you press Save.</p>
          <div className="cs-row th-wrap">
            <button type="button" className="cs-btn cs-btn-primary" onClick={() => setEditing({ ...EXAMPLE_RULE })}><LuPlus aria-hidden="true" /> Start from the example</button>
            <button type="button" className="cs-btn" onClick={() => setEditing({ ...BLANK })}>Start empty</button>
          </div>
        </div>
        {editing && <RuleEditor rule={editing} {...editorProps} />}
      </div>
    );
  }

  return (
    <div className="th-grid">
      <section className="cs-card">
        <div className="cs-row th-between">
          <h2>Policies</h2>
          <button type="button" className="cs-btn cs-btn-primary" onClick={() => setEditing({ ...BLANK })}><LuPlus aria-hidden="true" /> New rule</button>
        </div>
        {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
        <div className="cs-table-wrap"><table className="cs-table">
          <thead><tr><th>#</th><th>Rule</th><th>On</th><th>Then</th><th>State</th><th>Hits</th><th /></tr></thead>
          <tbody>{rules.map((r) => (
            <tr key={r.id} className={ruleId === r.id ? "th-row-active" : ""}>
              <td className="cs-sub">{r.priority}</td>
              <td><button type="button" className="th-link" onClick={() => setRuleId(r.id)}>{r.name}</button>{r.description && <div className="cs-sub">{r.description}</div>}</td>
              <td>{ET_LABEL[r.event_type] || r.event_type}{r.window ? <div className="cs-sub">≥ {r.window.count} in {r.window.minutes} min per {r.window.group_by}</div> : null}</td>
              <td className="cs-sub">{r.actions.map((a) => ACTION_LABEL[a.type] || a.type).join(", ")}</td>
              <td><span className={`cs-badge ${!r.enabled ? "" : r.dry_run ? "cs-badge-warning" : "cs-badge-success"}`}>{!r.enabled ? "off" : r.dry_run ? "dry run" : "active"}</span>
                {r.last_error && <div className="th-err">{r.last_error}</div>}</td>
              <td className="cs-sub">{r.hits}{r.hits_24h ? ` (${r.hits_24h} today)` : ""}{r.last_hit_at ? <div>{when(r.last_hit_at)}</div> : null}</td>
              <td>{confirm === r.id ? <Confirm text={`Delete rule “${r.name}”?`} action="Delete" onYes={() => del(r)} onNo={() => setConfirm(null)} /> : (
                <span className="cs-row th-wrap">
                  <button type="button" className="cs-btn" onClick={() => setEditing(r)} aria-label={`Edit ${r.name}`}><LuPencil aria-hidden="true" /></button>
                  <button type="button" className="cs-btn" onClick={() => toggle(r, "enabled")}>{r.enabled ? "Disable" : "Enable"}</button>
                  {r.enabled && <button type="button" className="cs-btn" onClick={() => toggle(r, "dry_run")}>{r.dry_run ? "Go live" : "Dry run"}</button>}
                  <button type="button" className="cs-btn" onClick={() => setConfirm(r.id)} aria-label={`Delete ${r.name}`}><LuTrash2 aria-hidden="true" /></button>
                </span>)}</td>
            </tr>))}</tbody>
        </table></div>
      </section>
      {open && (
        <section className="cs-card">
          <h2>Hits of “{open.name}” (7 days)</h2>
          {hits && hits.length === 0 && <p className="cs-empty">This rule has not matched anything yet{open.dry_run ? " — it is in dry run; matches are recorded, not acted on" : ""}.</p>}
          {hits && hits.length > 0 && <HitsTable items={hits} />}
        </section>
      )}
      {editing && <RuleEditor rule={editing} {...editorProps} />}
    </div>
  );
}
