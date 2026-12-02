import React, { useEffect, useState } from "react";

import api from "../api/api";
import "./BlockOptions.css";

/** Direction / scope vocabulary shared by every block action (v8.8). */
export const DIRECTIONS = [
  { id: "both", label: "Both", hint: "every packet to and from the address" },
  { id: "inbound", label: "Inbound", hint: "connections it opens to your machines" },
  { id: "outbound", label: "Outbound", hint: "connections your machines open to it" },
];
export const SCOPES = [
  { id: "all", label: "All agents" },
  { id: "groups", label: "Agent groups" },
  { id: "agents", label: "Specific agents" },
  { id: "none", label: "Perimeter only (no endpoint rules)" },
];
export const DEFAULT_BLOCK = { direction: "both", scope: "all", scope_groups: [], scope_agents: [] };
/** v9.1: expiry choices shared by every block dialog — [hours or "", label]. */
export const EXPIRY_OPTIONS = [["", "Never (until unblocked)"], ["1", "in 1 hour"], ["24", "in 24 hours"], ["168", "in 7 days"], ["720", "in 30 days"]];

export function directionLabel(d) {
  return d === "inbound" ? "inbound" : d === "outbound" ? "outbound" : "in + out";
}

/** The body fields every block endpoint accepts. */
export function blockBody(opts) {
  const o = { ...DEFAULT_BLOCK, ...(opts || {}) };
  return {
    direction: o.direction,
    scope: o.scope,
    scope_groups: o.scope === "groups" ? o.scope_groups : [],
    scope_agents: o.scope === "agents" ? o.scope_agents : [],
  };
}

/** Is the choice complete (a group/agent picked when the scope needs one)? */
export function blockValid(opts) {
  const o = { ...DEFAULT_BLOCK, ...(opts || {}) };
  if (o.scope === "groups") return o.scope_groups.length > 0;
  if (o.scope === "agents") return o.scope_agents.length > 0;
  return true;
}

let cache = null;
let cacheAt = 0;
/** Agents + groups for the scope picker (GET /response/endpoint), cached 30 s. */
export async function loadTargets(force = false) {
  if (!force && cache && Date.now() - cacheAt < 30_000) return cache;
  const r = await api.get("/response/endpoint", { skipGlobalLoader: true });
  cache = r.data?.data || { agents: [], groups: [] };
  cacheAt = Date.now();
  return cache;
}
export function resetTargetsCache() { cache = null; }

/**
 * BlockOptions — direction (inbound / outbound / both) and scope (all agents,
 * groups, specific agents, perimeter only) for a block. Controlled component.
 */
export default function BlockOptions({ value, onChange, allowNone = true, showDirection = true,
                                       directionLabelText = "Direction", disabled = false, idPrefix = "blk" }) {
  const v = { ...DEFAULT_BLOCK, ...(value || {}) };
  const [targets, setTargets] = useState(null);
  const [err, setErr] = useState(null);
  const [filter, setFilter] = useState("");

  useEffect(() => {
    let alive = true;
    loadTargets().then((t) => { if (alive) setTargets(t); })
      .catch((e) => { if (alive) setErr(e?.response?.data?.detail || e.message); });
    return () => { alive = false; };
  }, []);

  const set = (patch) => onChange({ ...v, ...patch });
  const toggle = (key, item) => {
    const cur = new Set(v[key] || []);
    if (cur.has(item)) cur.delete(item); else cur.add(item);
    set({ [key]: [...cur].sort() });
  };
  const agents = (targets?.agents || []).filter((a) => !filter || a.agent_name.toLowerCase().includes(filter.toLowerCase())
    || (a.host_name || "").toLowerCase().includes(filter.toLowerCase()));
  const groups = targets?.groups || [];

  return (
    <div className="bo">
      {showDirection && (
        <fieldset className="bo-field" disabled={disabled}>
          <legend>{directionLabelText}</legend>
          <div className="bo-seg" role="radiogroup" aria-label={directionLabelText}>
            {DIRECTIONS.map((d) => (
              <label key={d.id} className={`bo-seg-opt ${v.direction === d.id ? "on" : ""}`} title={d.hint}>
                <input type="radio" name={`${idPrefix}-dir`} value={d.id} checked={v.direction === d.id}
                  onChange={() => set({ direction: d.id })} />
                {d.label}
              </label>
            ))}
          </div>
          <span className="bo-hint">{DIRECTIONS.find((d) => d.id === v.direction)?.hint}</span>
        </fieldset>
      )}
      <fieldset className="bo-field" disabled={disabled}>
        <legend>Enforce on</legend>
        <select aria-label="Scope" value={v.scope} onChange={(e) => set({ scope: e.target.value })}>
          {SCOPES.filter((s) => allowNone || s.id !== "none").map((s) => <option key={s.id} value={s.id}>{s.label}</option>)}
        </select>
        {v.scope === "groups" && (
          <div className="bo-pick" role="group" aria-label="Agent groups">
            {groups.length === 0 && <span className="bo-hint">No agent groups yet — assign groups at install time (Installation page).</span>}
            {groups.map((g) => (
              <label key={g.group} className="bo-pick-opt">
                <input type="checkbox" checked={v.scope_groups.includes(g.group)} onChange={() => toggle("scope_groups", g.group)} />
                {g.group} <span className="bo-hint">{g.agents} agent{g.agents === 1 ? "" : "s"}</span>
              </label>
            ))}
          </div>
        )}
        {v.scope === "agents" && (
          <div className="bo-pick" role="group" aria-label="Agents">
            {(targets?.agents || []).length > 8 && (
              <input type="search" className="bo-filter" placeholder="Filter agents…" value={filter}
                onChange={(e) => setFilter(e.target.value)} aria-label="Filter agents" />
            )}
            {!targets && !err && <span className="bo-hint">Loading agents…</span>}
            {targets && targets.agents.length === 0 && <span className="bo-hint">No agents enrolled yet.</span>}
            {agents.map((a) => (
              <label key={a.agent_name} className="bo-pick-opt">
                <input type="checkbox" checked={v.scope_agents.includes(a.agent_name)} onChange={() => toggle("scope_agents", a.agent_name)} />
                {a.agent_name}
                <span className="bo-hint">{[a.host_name, a.os, a.online ? "online" : "offline"].filter(Boolean).join(" · ")}</span>
              </label>
            ))}
          </div>
        )}
        {v.scope === "none" && <span className="bo-hint">Only the WAF gateways and your perimeter rules enforce it; endpoints keep connecting.</span>}
        {err && <span className="bo-hint bo-err">Could not load agents: {String(err)}</span>}
      </fieldset>
    </div>
  );
}
