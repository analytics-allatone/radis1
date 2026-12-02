/* Install updates (v9.3) - Compliance -> Patches -> "Install updates...".
   Which agents (selected rows / groups / all, one OS), which updates (security / critical + important / all /
   specific KBs or packages from the inventory), reboot policy, when (now / at a time with an optional window /
   recurring schedule), concurrency and stop-after-N-failures. "Run pre-checks" asks every online agent
   (patch_precheck) and shows the result per agent before anything starts; agents with a failing check are
   left out unless the admin ticks them. Start / Save schedule and Cancel. */
import React, { useCallback, useEffect, useMemo, useState } from "react";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import ScheduleEditor from "./ScheduleEditor";
import {
  Q, SCOPES, REBOOT_POLICIES, errText, planJobs, startInstall, saveSchedule, targetBody, paramsBody, validateInstall, scheduleBody,
  emptySchedule, checkTone, precheckSummary, includeByDefault, osLabel,
} from "./patchJobs";
import "./Patching.css";

export default function InstallWizard({ initialAgents = [], canSchedule = false, onClose, onStarted }) {
  const [f, setF] = useState(() => ({
    target: { kind: initialAgents.length ? "agents" : "all", agents: initialAgents, group_ids: [], os: "" },
    scope: "security", items: [], reboot_policy: "if_required", reboot_delay: 15,
    reboot_message: "RADIS: updates were installed - this computer restarts in a few minutes. Save your work.",
    when: "now", start_at: "", window_minutes: "", concurrency: 5, stop_after_failures: 3, schedule: emptySchedule(),
  }));
  const [groups, setGroups] = useState([]);
  const [plan, setPlan] = useState(null);
  const [checked, setChecked] = useState(false);
  const [include, setInclude] = useState({});
  const [busy, setBusy] = useState(null);
  const [error, setError] = useState(null);
  const [itemQ, setItemQ] = useState("");
  const [touched, setTouched] = useState(false);
  const errs = validateInstall(f);
  const set = (k, v) => setF((p) => ({ ...p, [k]: v }));
  const setT = (k, v) => { setF((p) => ({ ...p, target: { ...p.target, [k]: v } })); setChecked(false); };

  useEffect(() => {
    api.get("/existing-groups", Q).then((r) => setGroups(r.data?.data?.groups || [])).catch(() => setGroups([]));
  }, []);

  const tkey = JSON.stringify(f.target);
  const load = useCallback(async (withChecks) => {
    if (f.target.kind === "agents" && !f.target.agents.length) { setPlan(null); return; }
    if (f.target.kind === "groups" && !f.target.group_ids.length) { setPlan(null); return; }
    setBusy(withChecks ? "checks" : "plan"); setError(null);
    try {
      const d = await planJobs({ ...targetBody(f.target), kind: "install", prechecks: withChecks });
      setPlan(d);
      if (withChecks) {
        setChecked(true);
        const inc = {};
        (d?.agents || []).forEach((a) => { inc[a.agent_name] = includeByDefault(a); });
        setInclude(inc);
      }
    } catch (e) { setError(errText(e)); } finally { setBusy(null); }
  }, [tkey]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { load(false); }, [load]);

  const included = useMemo(() => (plan?.agents || []).filter((a) => include[a.agent_name] && !a.skip).map((a) => a.agent_name), [plan, include]);
  const items = useMemo(() => {
    const q = itemQ.trim().toLowerCase();
    return (plan?.pending_items || []).filter((i) => !q || `${i.id || ""} ${i.title || ""}`.toLowerCase().includes(q));
  }, [plan, itemQ]);
  const toggleItem = (id) => set("items", f.items.includes(id) ? f.items.filter((x) => x !== id) : [...f.items, id]);

  const [blackout, setBlackout] = useState(null);
  const [blackoutOk, setBlackoutOk] = useState(false);
  const submit = async () => {
    setTouched(true);
    if (Object.keys(errs).length) return;
    setError(null);
    if (f.when === "recurring") {
      setBusy("save");
      try {
        const s = f.schedule;
        const d = await saveSchedule(null, { ...targetBody(f.target), name: s.name.trim(), enabled: true, params: paramsBody(f), ...scheduleBody(s),
          concurrency: Number(f.concurrency) || 5, stop_after_failures: Number(f.stop_after_failures) || 0 });
        onStarted && onStarted({ schedule: d?.data }, d?.message);
      } catch (e) { setError(errText(e)); setBusy(null); }
      return;
    }
    if (!included.length) { setError("No agent is included - tick at least one agent in the pre-check table."); return; }
    setBusy("start");
    try {
      const body = { agents: included, params: paramsBody(f), concurrency: Number(f.concurrency) || 5,
        stop_after_failures: Number(f.stop_after_failures) || 0 };
      if (f.when === "at") body.start_at = new Date(f.start_at).toISOString();
      if (f.when === "at" && f.window_minutes) body.window_minutes = Number(f.window_minutes);
      if (blackout && blackoutOk) body.blackout_acknowledged = true;
      const d = await startInstall(body);
      onStarted && onStarted({ batch: d?.data }, d?.message);
    } catch (e) {
      // v9.16: today is a blackout day - nothing was started; it needs its own tick
      if (e?.response?.status === 409 && /blackout/i.test(errText(e))) { setBlackout(errText(e)); setBlackoutOk(false); setBusy(null); return; }
      setError(errText(e)); setBusy(null);
    }
  };

  const err = (k) => touched && errs[k] ? <span className="pj-field-err">{errs[k]}</span> : null;
  const needChecks = f.when !== "recurring" && !checked;
  return (
    <Drawer title="Install updates" subtitle="Patch jobs run on the agents; every step is logged" onClose={onClose} closeOnScrim={false} width="min(900px, 100vw)">
      <div className="pj-form" aria-label="Install updates">
        {error && <div className="cp-error" role="alert">{error}</div>}
        {blackout && (
          <div className="pj-confirm" role="alertdialog" aria-label="Blackout day">
            <span>{blackout}</span>
            <label className="pj-check"><input type="checkbox" checked={blackoutOk} onChange={(e) => setBlackoutOk(e.target.checked)} /> Patch on this blackout day anyway. It is written to the audit log.</label>
            <div className="pj-actions">
              <button type="button" className="cp-btn" disabled={!blackoutOk || !!busy} onClick={submit}>Start anyway</button>
              <button type="button" className="cp-btn cp-btn-ghost" onClick={() => { setBlackout(null); setBlackoutOk(false); }}>Do not start</button>
            </div>
          </div>)}

        <section className="pj-block" aria-labelledby="pj-w-target">
          <h3 id="pj-w-target">1. Agents</h3>
          <div className="pj-radios" role="radiogroup" aria-label="Which agents">
            {[["agents", initialAgents.length ? `Selected agents (${initialAgents.length})` : "Pick agents"], ["groups", "Groups"], ["all", "All agents"]].map(([k, l]) => (
              <label key={k} className={`pj-radio ${f.target.kind === k ? "is-on" : ""}`}>
                <input type="radio" name="pj-target" checked={f.target.kind === k} onChange={() => setT("kind", k)} /> {l}
              </label>))}
          </div>
          {f.target.kind === "agents" && (
            <div className="pj-chips cp-mt-sm" aria-label="Selected agents">
              {f.target.agents.length ? f.target.agents.map((a) => <span key={a} className="pj-chip">{a}</span>)
                : <span className="pj-hint">Tick agents in the Patches table first, or choose Groups / All agents.</span>}
            </div>)}
          {f.target.kind === "groups" && (
            <div className="pj-radios cp-mt-sm" role="group" aria-label="Groups">
              {groups.length === 0 && <span className="pj-hint">No agent groups yet (Agents page).</span>}
              {groups.map((g) => {
                const on = f.target.group_ids.includes(String(g.group_id));
                return (<label key={g.group_id} className={`pj-radio ${on ? "is-on" : ""}`}>
                  <input type="checkbox" checked={on} onChange={() => setT("group_ids", on ? f.target.group_ids.filter((x) => x !== String(g.group_id)) : [...f.target.group_ids, String(g.group_id)])} /> {g.group_name}
                </label>);
              })}
            </div>)}
          <div className="pj-grid cp-mt-sm">
            <div className="pj-field"><label htmlFor="pj-w-os">Only this OS</label>
              <select id="pj-w-os" value={f.target.os} onChange={(e) => setT("os", e.target.value)}>
                <option value="">Windows and Linux</option><option value="windows">Windows</option><option value="linux">Linux</option>
              </select>
            </div>
          </div>
          <p className="pj-hint">macOS is not supported for patch jobs (those agents are skipped).</p>
          {err("target")}
        </section>

        <section className="pj-block" aria-labelledby="pj-w-scope">
          <h3 id="pj-w-scope">2. Updates</h3>
          <div className="pj-radios" role="radiogroup" aria-label="Which updates">
            {SCOPES.map(([k, l]) => (
              <label key={k} className={`pj-radio ${f.scope === k ? "is-on" : ""}`}>
                <input type="radio" name="pj-scope" checked={f.scope === k} onChange={() => set("scope", k)} /> {l}
              </label>))}
          </div>
          <p className="pj-hint">Windows: classification from Windows Update (MSRC severity for critical + important; feature updates are never included - use OS upgrade).
            Oracle Linux / RHEL: <code>dnf upgrade --security</code> / <code>--sec-severity</code>. Debian / Ubuntu: apt has no severity, so critical + important installs the security-pocket updates.</p>
          {f.scope === "items" && (
            <div>
              <input className="cp-input" value={itemQ} onChange={(e) => setItemQ(e.target.value)} placeholder="Filter KB / package / title" aria-label="Filter updates" />
              <div className="pj-items" role="group" aria-label="Pending updates">
                {!plan && <span className="pj-hint">Loading the pending updates of these agents...</span>}
                {plan && !items.length && <span className="pj-hint">No pending update in the latest inventory of these agents (Scan now refreshes it).</span>}
                {items.map((i) => {
                  const id = i.id || i.title;
                  return (<label key={id}><input type="checkbox" checked={f.items.includes(id)} onChange={() => toggleItem(id)} />
                    <span><code>{i.id || "-"}</code> {i.title}</span><span className="cp-cell-sub">{i.severity} - {i.agents} agent{i.agents === 1 ? "" : "s"}</span></label>);
                })}
              </div>
              {err("items")}
            </div>)}
        </section>

        <section className="pj-block" aria-labelledby="pj-w-reboot">
          <h3 id="pj-w-reboot">3. Reboot</h3>
          <div className="pj-radios" role="radiogroup" aria-label="Reboot policy">
            {REBOOT_POLICIES.map(([k, l]) => (
              <label key={k} className={`pj-radio ${f.reboot_policy === k ? "is-on" : ""}`}>
                <input type="radio" name="pj-reboot" checked={f.reboot_policy === k} onChange={() => set("reboot_policy", k)} /> {l}
              </label>))}
          </div>
          {f.reboot_policy !== "never" && (
            <div className="pj-grid cp-mt-sm">
              <div className="pj-field"><label htmlFor="pj-w-delay">Delay before the restart (minutes)</label>
                <input id="pj-w-delay" type="number" min="0" max="1440" value={f.reboot_delay} onChange={(e) => set("reboot_delay", e.target.value)} />
                {err("reboot_delay")}
              </div>
              <div className="pj-field" style={{ gridColumn: "1 / -1" }}><label htmlFor="pj-w-msg">Message to signed-in Windows users</label>
                <input id="pj-w-msg" value={f.reboot_message} maxLength={250} onChange={(e) => set("reboot_message", e.target.value)} />
                {err("reboot_message")}
              </div>
            </div>)}
          <p className="pj-hint">Windows: <code>shutdown /r /t &lt;seconds&gt; /c "&lt;message&gt;"</code>. Linux: <code>shutdown -r +&lt;minutes&gt;</code> (or <code>systemctl reboot</code> without a delay).
            After the restart the agent re-scans and the job verifies the updates are installed.</p>
        </section>

        <section className="pj-block" aria-labelledby="pj-w-when">
          <h3 id="pj-w-when">4. When</h3>
          <div className="pj-radios" role="radiogroup" aria-label="When">
            {[["now", "Now"], ["at", "At a time"], ...(canSchedule ? [["recurring", "Recurring schedule"]] : [])].map(([k, l]) => (
              <label key={k} className={`pj-radio ${f.when === k ? "is-on" : ""}`}>
                <input type="radio" name="pj-when" checked={f.when === k} onChange={() => set("when", k)} /> {l}
              </label>))}
          </div>
          {f.when === "at" && (
            <div className="pj-grid cp-mt-sm">
              <div className="pj-field"><label htmlFor="pj-w-at">Start at (your time)</label>
                <input id="pj-w-at" type="datetime-local" value={f.start_at} onChange={(e) => set("start_at", e.target.value)} />
                {err("start_at")}
              </div>
              <div className="pj-field"><label htmlFor="pj-w-win">Window length, minutes (optional)</label>
                <input id="pj-w-win" type="number" min="15" max="1440" value={f.window_minutes} onChange={(e) => set("window_minutes", e.target.value)} placeholder="no limit" />
              </div>
            </div>)}
          {f.when === "recurring" && <div className="cp-mt-sm"><ScheduleEditor value={f.schedule} onChange={(s) => set("schedule", s)} idPrefix="pj-ws" /></div>}
          {f.when === "recurring" && touched && Object.keys(errs).some((k) => ["name", "weekdays", "window_start", "window_minutes", "timezone"].includes(k)) &&
            <span className="pj-field-err">Complete the schedule.</span>}
          <div className="pj-grid cp-mt-sm">
            <div className="pj-field"><label htmlFor="pj-w-cc">Agents at a time</label>
              <input id="pj-w-cc" type="number" min="1" max="100" value={f.concurrency} onChange={(e) => set("concurrency", e.target.value)} />
            </div>
            <div className="pj-field"><label htmlFor="pj-w-sf">Stop after failures (0 = never)</label>
              <input id="pj-w-sf" type="number" min="0" max="1000" value={f.stop_after_failures} onChange={(e) => set("stop_after_failures", e.target.value)} />
            </div>
          </div>
        </section>

        <section className="pj-block" aria-labelledby="pj-w-checks">
          <div className="pj-actions">
            <h3 id="pj-w-checks" style={{ margin: 0, flex: "1 1 auto" }}>5. Pre-checks</h3>
            <button type="button" className="cp-btn cp-btn-ghost" onClick={() => load(true)} disabled={!!busy || !!errs.target}>
              {busy === "checks" ? "Asking the agents..." : checked ? "Run pre-checks again" : "Run pre-checks"}</button>
          </div>
          <p className="pj-hint">Each online agent checks: runs as SYSTEM / root, free disk, pending reboot, battery / AC power, package manager present and not locked.
            {f.when === "recurring" ? " A schedule runs them again on every agent at each window." : " Agents with a failed check are left out unless you tick them."}</p>
          {plan && checked && (
            <ul className="pj-agents" aria-label="Pre-checks per agent">
              {plan.agents.map((a) => (
                <li key={a.agent_name} className={`pj-agent ${a.skip ? "is-skipped" : ""}`}>
                  <div className="pj-agent-head">
                    <label className="pj-check"><input type="checkbox" aria-label={`Include ${a.agent_name}`} disabled={!!a.skip} checked={!!include[a.agent_name] && !a.skip}
                      onChange={(e) => setInclude({ ...include, [a.agent_name]: e.target.checked })} /> <b>{a.agent_name}</b></label>
                    <span className="cp-cell-sub">{osLabel(a.os)}{a.os_name ? ` - ${a.os_name}` : ""}{a.os_version && !String(a.os_name || "").includes(a.os_version) ? ` ${a.os_version}` : ""}
                      {a.group ? ` - ${a.group}` : ""}{a.online ? "" : " - offline, waits for it"}</span>
                    <span className="cp-cell-sub pj-agent-n">{a.skip ? "" : `${a.matching == null ? "no inventory" : `${a.matching} matching update${a.matching === 1 ? "" : "s"}`} - checks: ${precheckSummary(a.precheck)}`}</span>
                    {a.ring && a.ring !== "production" && <span className="pj-pill">ring {a.ring}</span>}
                    {a.ha_set && <span className="pj-pill">HA set {a.ha_set}</span>}
                    {a.exception && <span className="pj-pill pj-pill-warning">{a.exception} - it will be skipped</span>}
                  </div>
                  {a.skip ? <span className="cp-badge cp-badge-muted">{a.skip}</span> : a.precheck?.error ? <span className="cp-cell-sub">{a.precheck.error}</span> : (
                    <ul className="pj-checks" aria-label={`Checks of ${a.agent_name}`}>{(a.precheck?.checks || []).map((c) => (
                      <li key={c.id}><span className={`cp-badge cp-badge-${checkTone(c.status)}`}>{c.status}</span> <span><b>{c.label}</b> - {c.detail}</span></li>))}</ul>)}
                </li>))}
            </ul>)}
          {plan && !checked && <p className="pj-hint">{plan.to_run} agent(s) in scope{plan.skipped ? `, ${plan.skipped} skipped` : ""}.</p>}
        </section>

        <div className="pj-actions pj-actions-end">
          {needChecks && <span className="pj-hint">Run the pre-checks to see each agent before starting.</span>}
          <button type="button" className="cp-btn cp-btn-ghost" onClick={onClose} disabled={busy === "start" || busy === "save"}>Cancel</button>
          <button type="button" className="cp-btn" onClick={submit} disabled={!!busy || needChecks}>
            {f.when === "recurring" ? (busy === "save" ? "Saving..." : "Save schedule")
              : busy === "start" ? "Starting..." : f.when === "at" ? `Schedule for ${included.length} agent${included.length === 1 ? "" : "s"}` : `Start on ${included.length} agent${included.length === 1 ? "" : "s"}`}
          </button>
        </div>
      </div>
    </Drawer>
  );
}
