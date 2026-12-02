/**
 * RoleMatrix — the permission matrix of one role: a row per console module
 * (grouped by menu section), a column per level (none / read / write).
 *
 *   <RoleMatrix modules={catalog.modules} value={perms} onChange={setPerms} readOnly={false} />
 *
 * `value` is {module: "none"|"read"|"write"}; modules missing from it count as
 * none. Section headers carry "all none / all read / all write" shortcuts.
 * A module marked agent_data is noted: users limited to some sites, groups or
 * agents see only those agents' rows there.
 */
import React from "react";

export const LEVELS = ["none", "read", "write"];
const LEVEL_LABEL = { none: "None", read: "Read", write: "Write" };

export function groupBySection(modules) {
  const out = [];
  (modules || []).forEach((m) => {
    let g = out.find((x) => x.section === m.section);
    if (!g) {
      g = { section: m.section, modules: [] };
      out.push(g);
    }
    g.modules.push(m);
  });
  return out;
}

export function countLevels(value, modules) {
  const c = { none: 0, read: 0, write: 0 };
  (modules || []).forEach((m) => {
    c[(value || {})[m.id] || "none"] += 1;
  });
  return c;
}

export default function RoleMatrix({ modules, value, onChange, readOnly = false }) {
  const v = value || {};
  const set = (id, lvl) => !readOnly && onChange({ ...v, [id]: lvl });
  const setSection = (mods, lvl) => {
    if (readOnly) return;
    const next = { ...v };
    mods.forEach((m) => {
      next[m.id] = lvl;
    });
    onChange(next);
  };
  return (
    <div className="cs-table-wrap rbac-matrix-wrap">
      <table className="cs-table rbac-matrix" aria-label="Permissions by module">
        <thead>
          <tr>
            <th scope="col">Module</th>
            {LEVELS.map((l) => <th key={l} scope="col" className="rbac-matrix-lvl">{LEVEL_LABEL[l]}</th>)}
          </tr>
        </thead>
        {groupBySection(modules).map((g) => (
          <tbody key={g.section}>
            <tr className="rbac-matrix-section">
              <th scope="rowgroup">{g.section}</th>
              {LEVELS.map((l) => (
                <td key={l} className="rbac-matrix-lvl">
                  {!readOnly && (
                    <button type="button" className="rbac-linkbtn" data-rbac="read"
                      onClick={() => setSection(g.modules, l)} aria-label={`${g.section}: all ${LEVEL_LABEL[l]}`}>
                      all
                    </button>
                  )}
                </td>
              ))}
            </tr>
            {g.modules.map((m) => {
              const cur = v[m.id] || "none";
              return (
                <tr key={m.id} data-module={m.id}>
                  <th scope="row" className="rbac-matrix-mod">
                    {m.label}
                    {m.agent_data && <span className="cs-sub"> · per agent</span>}
                  </th>
                  {LEVELS.map((l) => (
                    <td key={l} className="rbac-matrix-lvl">
                      <input type="radio" name={`perm-${m.id}`} value={l} checked={cur === l} disabled={readOnly}
                        onChange={() => set(m.id, l)} aria-label={`${m.label}: ${LEVEL_LABEL[l]}`} />
                    </td>
                  ))}
                </tr>
              );
            })}
          </tbody>
        ))}
      </table>
    </div>
  );
}
