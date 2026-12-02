/*
 * The allowlist entry editor (v9.3), in the shared Drawer.
 *
 * Opened four ways: "New entry" and "Edit" on the Allowlist tab, "Allowlist…"
 * on an Events row (pre-filled from the detection: rule + image path + hash +
 * this agent) and "Disable this rule on…" (the rule only). Before Save it shows
 * how many stored events of the last 24 h / 7 d the entry would have matched —
 * the count comes from POST /events/allowlist/preview, nothing is estimated
 * here. Save and Cancel are explicit; nothing is sent until Save.
 */
import React, { useEffect, useMemo, useRef, useState } from "react";
import { LuPlus, LuX, LuRefreshCw, LuShieldCheck, LuInfo } from "react-icons/lu";

import api from "../../api/api";
import Drawer from "../../components/Drawer/Drawer";
import {
  Q, errText, LIST_KEYS, SEVERITY_NAMES, toForm, fromForm, problems, fmt, inDays, shorten,
} from "./allowlistFormat";
import "./Allowlist.css";

const RAW_OPS_FALLBACK = ["eq", "ne", "contains", "not_contains", "starts_with", "ends_with", "regex", "in", "not_in", "cidr", "gt", "lt", "gte", "lte", "exists", "not_exists"];
const PLACEHOLDER = {
  rule: "SIGMA_f208d6d8-…  or  Process Launched Without Image Name",
  category: "process",
  process: "java.exe",
  image: "C:\\Program Files\\Java\\*\\bin\\java.exe",
  sha256: "64 hex characters",
  parent: "services.exe",
  user: "CORP\\svc_oracle",
  dst_ip: "10.0.0.0/8",
  dst_port: "1521\n8000-8100",
  src_ip: "192.168.10.0/24",
  file_path: "D:\\oradata\\**\\*.dbf",
  registry_key: "HKLM\\SOFTWARE\\Oracle\\**",
};

function MultiPick({ id, label, options, value, onChange, disabled, empty }) {
  const [q, setQ] = useState("");
  const shown = options.filter((o) => !q || o.toLowerCase().includes(q.toLowerCase())).slice(0, 200);
  const toggle = (o) => onChange(value.includes(o) ? value.filter((x) => x !== o) : [...value, o]);
  return (
    <div className="alw-pick" role="group" aria-labelledby={`${id}-label`}>
      <div className="alw-pick-head">
        <span id={`${id}-label`} className="alw-label">{label}</span>
        <span className="cs-sub">{value.length} selected</span>
      </div>
      {options.length > 8 && (
        <input className="alw-input" placeholder="Filter…" aria-label={`Filter ${label}`} value={q} onChange={(e) => setQ(e.target.value)} disabled={disabled} />
      )}
      {options.length === 0 ? <p className="cs-sub">{empty}</p> : (
        <ul className="alw-pick-list">
          {shown.map((o) => (
            <li key={o}><label className="alw-check"><input type="checkbox" checked={value.includes(o)} onChange={() => toggle(o)} disabled={disabled} /> {o}</label></li>
          ))}
        </ul>
      )}
    </div>
  );
}

function PreviewBox({ preview, busy, stale, error, onRun, disabled }) {
  return (
    <section className="alw-preview" aria-label="Preview" aria-live="polite">
      <div className="alw-preview-head">
        <h3>Would it have matched?</h3>
        <button type="button" className="cs-btn" onClick={onRun} disabled={busy || disabled}>
          <LuRefreshCw aria-hidden="true" /> {busy ? "Counting…" : preview ? "Update preview" : "Preview"}
        </button>
      </div>
      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      {!preview && !error && <p className="cs-sub">Counts the stored events of the last 24 hours and 7 days this entry would have matched. Nothing is saved.</p>}
      {preview && (
        <div className={stale ? "alw-stale" : ""}>
          {stale && <p className="cs-sub alw-stale-note">The entry changed since this count — update the preview.</p>}
          <div className="alw-figures">
            <div><strong data-testid="alw-p24">{fmt(preview.events["24h"])}</strong><span>{preview.applies_to === "detections" ? "events whose detection it suppresses" : "events"} · last 24 h</span></div>
            <div><strong data-testid="alw-p7">{preview.capped ? "≥ " : ""}{fmt(preview.events["7d"])}</strong><span>· last 7 days</span></div>
            {preview.detections && (
              <div><strong>{fmt(preview.detections["24h"].alerts)}</strong><span>
                {preview.detections.exact ? "detections it would have hidden" : "detections of this rule in scope (the entry covers the matching part)"} · 24 h
                ({fmt(preview.detections["7d"].alerts)} in 7 d)</span></div>
            )}
          </div>
          <p className="cs-sub">
            {fmt(preview.scanned)} stored event{preview.scanned === 1 ? "" : "s"} read
            {preview.capped ? " — the newest 200,000 per table, so the 7-day figure is a lower bound" : ""}
            {preview.agents_in_scope != null ? ` · ${preview.agents_in_scope} agent${preview.agents_in_scope === 1 ? "" : "s"} in scope` : " · every agent"}.
            {preview.rule_found && !preview.rule_found.sigma.length && !preview.rule_found.engine.length && " No Sigma or engine rule has that id or title — check the spelling; it will still match detections stored under that id."}
            {preview.note ? ` ${preview.note}` : ""}
          </p>
          {preview.events["7d"] === 0 && !preview.detections && (
            <p className="cs-sub">Nothing stored in the last 7 days matches — the entry would not change what you see today.</p>
          )}
        </div>
      )}
    </section>
  );
}

export default function AllowlistDrawer({ initial, context, options, mode = "new", onClose, onSaved }) {
  const editing = mode === "edit" && initial && initial.id;
  const canWrite = !!(options && options.role_can_write);
  const [f, setF] = useState(() => toForm(initial || {}));
  const [shown, setShown] = useState(() => {
    const m = (initial && initial.matchers) || {};
    const keys = Object.keys(m).filter((k) => k !== "raw" && k !== "cmdline" && k !== "severity_max");
    if (m.cmdline) keys.push("cmdline");
    if (m.severity_max) keys.push("severity_max");
    if (m.raw && m.raw.length) keys.push("raw");
    return keys.length ? keys : mode === "rule" ? ["rule"] : ["rule", "image", "sha256"];
  });
  const [busy, setBusy] = useState(null);
  const [error, setError] = useState(null);
  const [touched, setTouched] = useState(false);
  const [preview, setPreview] = useState(null);
  const [previewBody, setPreviewBody] = useState(null);
  const [previewError, setPreviewError] = useState(null);
  const firstPreview = useRef(false);

  const catalog = (options && options.catalog) || [];
  const label = (k) => (catalog.find((c) => c.key === k) || {}).label || k;
  const help = (k) => (catalog.find((c) => c.key === k) || {}).help || "";
  const rawOps = (options && options.raw_ops) || RAW_OPS_FALLBACK;
  const agentNames = useMemo(() => ((options && options.agents) || []).map((a) => a.name), [options]);
  const body = useMemo(() => fromForm(f), [f]);
  const probs = useMemo(() => problems(body), [body]);
  const ok = Object.keys(probs).length === 0;
  const stale = !!preview && JSON.stringify(previewBody) !== JSON.stringify({ ...body, name: "", reason: "", owner: null, enabled: true, expires_at: null });

  const set = (k) => (e) => setF((x) => ({ ...x, [k]: e && e.target ? (e.target.type === "checkbox" ? e.target.checked : e.target.value) : e }));
  const setList = (k, v) => setF((x) => ({ ...x, lists: { ...x.lists, [k]: v } }));
  const addLine = (k, v) => {
    setShown((s) => (s.includes(k) ? s : [...s, k]));
    setF((x) => {
      const cur = String(x.lists[k] || "").split("\n").filter(Boolean);
      return cur.includes(v) ? x : { ...x, lists: { ...x.lists, [k]: [...cur, v].join("\n") } };
    });
  };
  const removeKey = (k) => {
    setShown((s) => s.filter((x) => x !== k));
    setF((x) => {
      if (k === "raw") return { ...x, raw: [] };
      if (k === "cmdline") return { ...x, cmdline: "" };
      if (k === "severity_max") return { ...x, severity_max: "" };
      return { ...x, lists: { ...x.lists, [k]: "" } };
    });
  };
  const addKey = (k) => {
    if (!k) return;
    setShown((s) => (s.includes(k) ? s : [...s, k]));
    if (k === "raw") setF((x) => ({ ...x, raw: x.raw.length ? x.raw : [{ field: "", op: "eq", value: "" }] }));
  };

  const runPreview = async () => {
    const pb = { ...body, name: "", reason: "", owner: null, enabled: true, expires_at: null };
    const p = problems(pb, { forPreview: true });
    if (Object.keys(p).length) { setPreviewError(Object.values(p).join(" ")); return; }
    setBusy("preview"); setPreviewError(null);
    try {
      const r = await api.post("/events/allowlist/preview", pb, Q);
      setPreview(r.data && r.data.data);
      setPreviewBody(pb);
    } catch (e) {
      setPreviewError(errText(e));
    } finally {
      setBusy(null);
    }
  };

  // opened from an event / a rule: the count is the point of the dialog, so it runs at once
  useEffect(() => {
    if (firstPreview.current || (mode !== "event" && mode !== "rule")) return;
    firstPreview.current = true;
    runPreview();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const save = async (e) => {
    e.preventDefault();
    setTouched(true);
    if (!ok || !canWrite) return;
    setBusy("save"); setError(null);
    try {
      const r = editing
        ? await api.put(`/events/allowlist/${initial.id}`, body, Q)
        : await api.post("/events/allowlist", body, Q);
      onSaved && onSaved(r.data && r.data.data, r.data && r.data.message);
    } catch (x) {
      setError(errText(x));
    } finally {
      setBusy(null);
    }
  };

  const ctx = context || null;
  const ev = ctx && ctx.event;
  const agent = ctx && ctx.alert && ctx.alert.agent_name;
  const group = ctx && ctx.agent_group;
  const title = editing ? `Edit “${initial.name}”` : mode === "rule" ? "Disable this rule on…" : mode === "event" ? "Allowlist this activity" : "New allowlist entry";
  const sugg = (ctx && ctx.suggestions) || {};
  // which scope radio is on: "only this agent" / "this agent's group" are shortcuts over agents / groups
  const [scopeChoice, setScopeChoice] = useState(() => {
    const a = context && context.alert && context.alert.agent_name;
    const g = context && context.agent_group;
    if (a && f.scope === "agents" && f.scope_agents.length === 1 && f.scope_agents[0] === a) return "this-agent";
    if (a && g && f.scope === "groups" && f.scope_groups.length === 1 && f.scope_groups[0] === g) return "this-group";
    return f.scope;
  });
  const chooseScope = (c) => {
    setScopeChoice(c);
    if (c === "this-agent") setF((x) => ({ ...x, scope: "agents", scope_agents: [agent] }));
    else if (c === "this-group") setF((x) => ({ ...x, scope: "groups", scope_groups: [group] }));
    else setF((x) => ({ ...x, scope: c }));
  };
  const ruleOnly = f.kind === "rule_disable";
  const hidden = LIST_KEYS.concat(["severity_max", "cmdline", "raw"]).filter((k) => !shown.includes(k) && !(ruleOnly && k !== "rule"));
  const show = (k) => touched && probs[k];

  return (
    <Drawer title={title} subtitle={ctx && ctx.alert ? `${ctx.alert.detail || ctx.alert.rule_id} · ${agent || "any agent"}` : undefined}
      onClose={onClose} closeOnScrim={false} width="xl" className="alw-drawer" footer={false}>
      <form className="alw-form" onSubmit={save} aria-label="Allowlist entry" noValidate>
        {!canWrite && (
          <p className="cs-msg alw-readonly" role="note"><LuInfo aria-hidden="true" /> Your role can view the allowlist; an admin or analyst changes it.</p>
        )}
        {error && <div className="cs-msg cs-msg-err alw-pre" role="alert">{error}</div>}

        {ctx && (
          <section className="alw-source" aria-label="The detection">
            <div className="alw-source-rule">
              <b>{(ctx.rule && (ctx.rule.title || ctx.rule.name)) || ctx.alert.detail || ctx.alert.rule_id}</b>
              <span className="cs-sub"> {ctx.alert.rule_id}{ctx.rule && ctx.rule.kind === "engine" ? " · detection engine" : ctx.rule ? " · Sigma" : ""}</span>
            </div>
            {ctx.rule && ctx.rule.falsepositives && (
              <p className="cs-sub">Known false positives: {[].concat(ctx.rule.falsepositives).join("; ")}</p>
            )}
            {ev ? (
              <dl className="alw-kv">
                {ev.process_name && <><dt>Process</dt><dd className="alw-mono">{ev.process_name}</dd></>}
                {ev.process_executable && <><dt>Image</dt><dd className="alw-mono">{ev.process_executable}</dd></>}
                {(ev.process_sha256 || ev.file_sha256) && <><dt>SHA-256</dt><dd className="alw-mono alw-hash">{ev.process_sha256 || ev.file_sha256}</dd></>}
                {(ev.process_user || ev.user_name || ev.username) && <><dt>User</dt><dd className="alw-mono">{ev.process_user || ev.user_name || ev.username}</dd></>}
                {ev.process_command_line && <><dt>Command line</dt><dd className="alw-mono">{shorten(ev.process_command_line, 160)}</dd></>}
                {ev.network_dst_ip && <><dt>Destination</dt><dd className="alw-mono">{ev.network_dst_ip}{ev.network_dst_port ? `:${ev.network_dst_port}` : ""}</dd></>}
                {ev.file_path && <><dt>File</dt><dd className="alw-mono">{ev.file_path}</dd></>}
              </dl>
            ) : (
              <p className="cs-sub">The raw event behind this detection is no longer in the event tables (retention), so the entry is built from the detection itself: rule {ctx.alert.entity ? `+ “${ctx.alert.entity}”` : ""}.</p>
            )}
            {Object.keys(sugg).length > 0 && !ruleOnly && (
              <div className="alw-sugg" role="group" aria-label="Add from this event">
                <span className="cs-sub">Narrow it with:</span>
                {Object.entries(sugg).map(([k, v]) => (k === "cmdline" ? (
                  <button key={k} type="button" className="cs-btn alw-chip-btn" disabled={!canWrite}
                    onClick={() => { setShown((s) => (s.includes("cmdline") ? s : [...s, "cmdline"])); setF((x) => ({ ...x, cmdline_op: "contains", cmdline: v.value })); }}>
                    <LuPlus aria-hidden="true" /> command line</button>
                ) : (
                  <button key={k} type="button" className="cs-btn alw-chip-btn" disabled={!canWrite} onClick={() => addLine(k, v[0])} title={v[0]}>
                    <LuPlus aria-hidden="true" /> {label(k).toLowerCase()} {shorten(v[0], 28)}</button>
                )))}
              </div>
            )}
          </section>
        )}

        <div className="alw-grid2">
          <div className="cs-field">
            <label htmlFor="alw-name">Name</label>
            <input id="alw-name" className="alw-input" maxLength={255} value={f.name} onChange={set("name")} disabled={!canWrite} aria-invalid={show("name") ? true : undefined} />
            {show("name") && <span className="alw-err">{probs.name}</span>}
          </div>
          <div className="cs-field">
            <label htmlFor="alw-owner">Owner</label>
            <input id="alw-owner" className="alw-input" maxLength={255} value={f.owner} onChange={set("owner")} disabled={!canWrite} placeholder="you, when empty" />
          </div>
        </div>
        <div className="cs-field">
          <label htmlFor="alw-reason">Reason — why is this known-good?</label>
          <textarea id="alw-reason" className="alw-input" rows={2} value={f.reason} onChange={set("reason")} disabled={!canWrite}
            placeholder="e.g. WebLogic managed servers on the DB tier start java.exe from the vendor path; checked with the app team (ticket CHG-1234)"
            aria-invalid={show("reason") ? true : undefined} />
          {show("reason") && <span className="alw-err">{probs.reason}</span>}
        </div>

        <fieldset className="alw-fieldset">
          <legend>What happens to what it matches</legend>
          <label className="alw-radio"><input type="radio" name="alw-action" value="mute" checked={f.action === "mute"} onChange={set("action")} disabled={!canWrite} />
            <span><b>Mute</b> — stored, hidden from Events (“Show muted” reveals it), never raises an alert or a notification</span></label>
          <label className="alw-radio"><input type="radio" name="alw-action" value="drop" checked={f.action === "drop"} onChange={set("action")} disabled={!canWrite} />
            <span><b>Drop</b> — not stored at all, only counted here{f.lists.rule.trim() ? " (with a rule: the detection is not stored; the event itself is kept)" : ""}</span></label>
        </fieldset>

        <fieldset className="alw-fieldset">
          <legend>Applies to</legend>
          <div className="alw-scope">
            {agent && (
              <label className="alw-radio"><input type="radio" name="alw-scope" checked={scopeChoice === "this-agent"}
                onChange={() => chooseScope("this-agent")} disabled={!canWrite} /> Only this agent ({agent})</label>
            )}
            {agent && group && (
              <label className="alw-radio"><input type="radio" name="alw-scope" checked={scopeChoice === "this-group"}
                onChange={() => chooseScope("this-group")} disabled={!canWrite} /> This agent's group ({group})</label>
            )}
            <label className="alw-radio"><input type="radio" name="alw-scope" checked={scopeChoice === "all"} onChange={() => chooseScope("all")} disabled={!canWrite} /> All agents</label>
            <label className="alw-radio"><input type="radio" name="alw-scope" checked={scopeChoice === "agents"} onChange={() => chooseScope("agents")} disabled={!canWrite} /> Chosen agents</label>
            <label className="alw-radio"><input type="radio" name="alw-scope" checked={scopeChoice === "groups"} onChange={() => chooseScope("groups")} disabled={!canWrite} /> Agent groups</label>
            <label className="alw-radio"><input type="radio" name="alw-scope" checked={scopeChoice === "sites"} onChange={() => chooseScope("sites")} disabled={!canWrite} /> Sites</label>
          </div>
          {scopeChoice === "agents" && <MultiPick id="alw-agents" label="Agents" options={agentNames} value={f.scope_agents} disabled={!canWrite}
            onChange={(v) => setF((x) => ({ ...x, scope_agents: v }))} empty="No agent is registered yet." />}
          {scopeChoice === "groups" && <MultiPick id="alw-groups" label="Agent groups" options={(options && options.groups) || []} value={f.scope_groups} disabled={!canWrite}
            onChange={(v) => setF((x) => ({ ...x, scope_groups: v }))} empty="No agent group exists — create one on Groups." />}
          {scopeChoice === "sites" && <MultiPick id="alw-sites" label="Sites" options={(options && options.sites) || []} value={f.scope_sites} disabled={!canWrite}
            onChange={(v) => setF((x) => ({ ...x, scope_sites: v }))} empty="No site yet — sites are the Location of the agents' assets (Compliance → Assets)." />}
          {show("scope") && <span className="alw-err">{probs.scope}</span>}
        </fieldset>

        <fieldset className="alw-fieldset">
          <legend>Matches when all of these match</legend>
          {ruleOnly && <p className="cs-sub">Disabling a rule matches the rule only; pick the agents or groups above.</p>}
          {shown.filter((k) => !ruleOnly || k === "rule").map((k) => (
            <div className="alw-matcher" key={k}>
              <div className="alw-matcher-head">
                <label className="alw-label" htmlFor={`alw-m-${k}`}>{label(k)}</label>
                {!(ruleOnly && k === "rule") && (
                  <button type="button" className="alw-x" onClick={() => removeKey(k)} aria-label={`Remove ${label(k)}`} title="Remove" disabled={!canWrite}><LuX aria-hidden="true" /></button>
                )}
              </div>
              {LIST_KEYS.includes(k) && (
                <textarea id={`alw-m-${k}`} className="alw-input alw-mono" rows={Math.min(4, Math.max(1, String(f.lists[k] || "").split("\n").length))}
                  value={f.lists[k]} onChange={(e) => setList(k, e.target.value)} placeholder={PLACEHOLDER[k]} disabled={!canWrite}
                  spellCheck={false} wrap="off" aria-invalid={show(k) ? true : undefined} />
              )}
              {k === "severity_max" && (
                <select id={`alw-m-${k}`} className="alw-input" value={f.severity_max} onChange={set("severity_max")} disabled={!canWrite}>
                  <option value="">—</option>
                  {[1, 2, 3, 4, 5].map((n) => <option key={n} value={String(n)}>{SEVERITY_NAMES[n]} or lower</option>)}
                </select>
              )}
              {k === "cmdline" && (
                <div className="alw-row">
                  <select aria-label="Command line test" className="alw-input alw-op" value={f.cmdline_op} onChange={set("cmdline_op")} disabled={!canWrite}>
                    <option value="contains">contains</option>
                    <option value="regex">matches regex</option>
                  </select>
                  <input id={`alw-m-${k}`} className="alw-input alw-mono" value={f.cmdline} onChange={set("cmdline")} disabled={!canWrite} placeholder="-Dweblogic.Name=" />
                </div>
              )}
              {k === "raw" && (
                <div className="alw-raw">
                  {f.raw.map((c, i) => (
                    <div className="alw-row" key={i}>
                      <input aria-label={`Field ${i + 1}`} id={i === 0 ? `alw-m-${k}` : undefined} className="alw-input alw-mono" placeholder="network_direction" value={c.field} disabled={!canWrite}
                        onChange={(e) => setF((x) => ({ ...x, raw: x.raw.map((y, j) => (j === i ? { ...y, field: e.target.value } : y)) }))} />
                      <select aria-label={`Operator ${i + 1}`} className="alw-input alw-op" value={c.op} disabled={!canWrite}
                        onChange={(e) => setF((x) => ({ ...x, raw: x.raw.map((y, j) => (j === i ? { ...y, op: e.target.value } : y)) }))}>
                        {rawOps.map((o) => <option key={o} value={o}>{o}</option>)}
                      </select>
                      {!["exists", "not_exists"].includes(c.op) && (
                        <input aria-label={`Value ${i + 1}`} className="alw-input alw-mono" placeholder="outbound" value={c.value} disabled={!canWrite}
                          onChange={(e) => setF((x) => ({ ...x, raw: x.raw.map((y, j) => (j === i ? { ...y, value: e.target.value } : y)) }))} />
                      )}
                      <button type="button" className="alw-x" aria-label={`Remove field condition ${i + 1}`} disabled={!canWrite}
                        onClick={() => setF((x) => ({ ...x, raw: x.raw.filter((_, j) => j !== i) }))}><LuX aria-hidden="true" /></button>
                    </div>
                  ))}
                  <button type="button" className="cs-btn" disabled={!canWrite} onClick={() => setF((x) => ({ ...x, raw: [...x.raw, { field: "", op: "eq", value: "" }] }))}>
                    <LuPlus aria-hidden="true" /> field condition</button>
                </div>
              )}
              <span className={show(k) ? "alw-err" : "cs-sub"}>{show(k) ? probs[k] : `${help(k)}${LIST_KEYS.includes(k) ? " · one value per line (any of them)" : ""}`}</span>
            </div>
          ))}
          {!ruleOnly && hidden.length > 0 && (
            <div className="alw-row">
              <select aria-label="Add a matcher" className="alw-input" value="" onChange={(e) => addKey(e.target.value)} disabled={!canWrite}>
                <option value="">＋ Add a matcher…</option>
                {hidden.map((k) => <option key={k} value={k}>{label(k)}</option>)}
              </select>
            </div>
          )}
          {(touched || Object.keys(body.matchers).length > 0) && probs.matchers && <span className="alw-err" role="alert">{probs.matchers}</span>}
        </fieldset>

        <fieldset className="alw-fieldset">
          <legend>Expiry and state</legend>
          <div className="alw-row alw-wrap">
            <input type="date" aria-label="Expires on" className="alw-input" value={f.expires} min={inDays(1)} onChange={(e) => setF((x) => ({ ...x, expires: e.target.value }))} disabled={!canWrite} />
            {[7, 30, 90].map((n) => (
              <button key={n} type="button" className="cs-btn" disabled={!canWrite} onClick={() => setF((x) => ({ ...x, expires: inDays(n) }))}>{n} days</button>
            ))}
            <button type="button" className="cs-btn" disabled={!canWrite || !f.expires} onClick={() => setF((x) => ({ ...x, expires: "" }))}>No expiry</button>
            <label className="alw-check"><input type="checkbox" checked={f.enabled} onChange={set("enabled")} disabled={!canWrite} /> Enabled</label>
          </div>
          <span className={show("expires") ? "alw-err" : "cs-sub"}>{show("expires") ? probs.expires : "Use an expiry for temporary exceptions (a migration, a load test): the entry stops by itself at the end of that day (UTC)."}</span>
        </fieldset>

        <PreviewBox preview={preview} busy={busy === "preview"} stale={stale} error={previewError} onRun={runPreview} />

        <div className="alw-actions">
          {touched && !ok && <span className="alw-err">Fix the fields marked above.</span>}
          <button type="button" className="cs-btn" onClick={onClose}>Cancel</button>
          <button type="submit" className="cs-btn cs-btn-primary" disabled={!canWrite || busy === "save"}>
            <LuShieldCheck aria-hidden="true" /> {busy === "save" ? "Saving…" : editing ? "Save changes" : "Save"}
          </button>
        </div>
      </form>
    </Drawer>
  );
}
