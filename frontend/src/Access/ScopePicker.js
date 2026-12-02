/**
 * ScopePicker — which agents a user sees: all of the organization, or only
 * some sites, groups or agents (searchable checklists).
 *
 *   <ScopePicker options={{sites, groups, agents}} value={{kind, ids}} onChange={…} />
 *
 * `options` comes from GET /rbac/scope-options for the user's organization.
 * Changing the kind clears the selection (ids of one kind mean nothing in another).
 */
import React, { useMemo, useState } from "react";

const KINDS = [
  { id: "all", label: "All agents" },
  { id: "sites", label: "Sites" },
  { id: "groups", label: "Groups" },
  { id: "agents", label: "Agents" },
];

function itemsFor(kind, options) {
  if (!options) return [];
  if (kind === "sites") return (options.sites || []).map((s) => ({ id: s.id, label: s.name }));
  if (kind === "groups") return (options.groups || []).map((g) => ({ id: g.id, label: g.name }));
  if (kind === "agents") {
    return (options.agents || []).map((a) => ({
      id: a.id,
      label: a.name,
      sub: [a.host_name, a.main_ip, a.os].filter(Boolean).join(" · "),
    }));
  }
  return [];
}

export default function ScopePicker({ options, value, onChange, idPrefix = "scope" }) {
  const kind = value?.kind || "all";
  const ids = useMemo(() => new Set(value?.ids || []), [value]);
  const [q, setQ] = useState("");
  const items = itemsFor(kind, options);
  const shown = useMemo(() => {
    const t = q.trim().toLowerCase();
    return t ? items.filter((i) => `${i.label} ${i.sub || ""}`.toLowerCase().includes(t)) : items;
  }, [items, q]);
  const toggle = (id) => {
    const next = new Set(ids);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    onChange({ kind, ids: [...next] });
  };
  const allShown = shown.length > 0 && shown.every((i) => ids.has(i.id));
  const toggleShown = () => {
    const next = new Set(ids);
    shown.forEach((i) => (allShown ? next.delete(i.id) : next.add(i.id)));
    onChange({ kind, ids: [...next] });
  };
  return (
    <fieldset className="rbac-scope">
      <legend>Scope — which agents this user sees</legend>
      <div className="rbac-seg" role="radiogroup" aria-label="Scope kind">
        {KINDS.map((k) => (
          <label key={k.id} className={kind === k.id ? "on" : ""}>
            <input type="radio" name={`${idPrefix}-kind`} value={k.id} checked={kind === k.id}
              onChange={() => { setQ(""); onChange({ kind: k.id, ids: [] }); }} />
            {k.label}
          </label>
        ))}
      </div>
      {kind === "all" && <p className="wo-hint">Every agent of the organization, including agents added later.</p>}
      {kind !== "all" && (
        <>
          <div className="rbac-scope-tools">
            <input type="search" placeholder={`Search ${kind}…`} value={q} onChange={(e) => setQ(e.target.value)}
              aria-label={`Search ${kind}`} />
            <button type="button" className="rbac-linkbtn" onClick={toggleShown} disabled={!shown.length}>
              {allShown ? "Clear shown" : "Select shown"}
            </button>
            <span className="cs-sub">{ids.size} selected</span>
          </div>
          {items.length === 0 ? (
            <div className="cs-empty">
              {kind === "sites" && "This organization has no sites yet. Create one on the Sites tab and assign agents or groups to it."}
              {kind === "groups" && "This organization has no agent groups yet. Groups are created when an agent is installed with a group name (Agents → Install)."}
              {kind === "agents" && "This organization has no agents yet. Install one (Agents → Install) while working in this organization, or move agents into it on the Organizations tab."}
            </div>
          ) : (
            <ul className="rbac-checklist" aria-label={`${kind} to include`}>
              {shown.map((i) => (
                <li key={i.id}>
                  <label>
                    <input type="checkbox" checked={ids.has(i.id)} onChange={() => toggle(i.id)} />
                    <span>{i.label}</span>
                    {i.sub && <span className="cs-sub">{i.sub}</span>}
                  </label>
                </li>
              ))}
              {shown.length === 0 && <li className="cs-sub">Nothing matches “{q}”.</li>}
            </ul>
          )}
        </>
      )}
    </fieldset>
  );
}
