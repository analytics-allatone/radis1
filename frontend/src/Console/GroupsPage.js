import React, { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";

import api from "../api/api";
import { UpgradeGroupButton } from "../AgentUpdates/AgentUpgrade";   // v9.1: Upgrade group
import "./Console.css";

export default function GroupsPage() {
  const [agents, setAgents] = useState([]);
  const [groups, setGroups] = useState([]);
  const [error, setError] = useState(null);

  useEffect(() => {
    Promise.all([
      api.get("/get-agents", { skipGlobalLoader: true }),
      api.get("/existing-groups", { skipGlobalLoader: true }),
    ]).then(([a, g]) => {
      setAgents(a.data?.data?.agents || a.data?.data?.agent_list || []);
      setGroups(g.data?.data?.groups || []);
    }).catch((e) => setError(e?.response?.data?.detail || e.message));
  }, []);

  // Agents carry their group's id (v9.0.1) and name; older servers only send the name.
  const { grouped, ungrouped } = useMemo(() => groupAgents(agents, groups), [agents, groups]);
  const [tag, setTag] = useState("all");          // "all" | group id | "none"
  const shown = tag === "all" ? grouped : tag === "none" ? [] : grouped.filter((g) => String(g.group_id) === String(tag));
  const showUngrouped = tag === "all" || tag === "none";

  return (
    <div className="cs-page">
      <header className="cs-head">
        <div><h1>Groups</h1><p className="cs-lede">Agents grouped the way they were enrolled. Create a group by naming it in the install command.</p></div>
        <Link className="cs-btn cs-btn-primary" to="/app/installation">Install an agent</Link>
      </header>
      {error && <div className="cs-msg cs-msg-err">{error}</div>}
      {(agents.length > 0 || groups.length > 0) && (
        <div className="cs-tags" role="tablist" aria-label="Filter by group">
          <button type="button" role="tab" aria-selected={tag === "all"} className={`cs-tag ${tag === "all" ? "active" : ""}`}
            onClick={() => setTag("all")}>All agents <span className="cs-tag-n">{agents.length}</span></button>
          {grouped.map((g) => (
            <button type="button" role="tab" key={g.group_id} aria-selected={String(tag) === String(g.group_id)}
              className={`cs-tag ${String(tag) === String(g.group_id) ? "active" : ""}`}
              onClick={() => setTag(g.group_id)}>{g.group_name} <span className="cs-tag-n">{g.agents.length}</span></button>
          ))}
          <button type="button" role="tab" aria-selected={tag === "none"} className={`cs-tag cs-tag-muted ${tag === "none" ? "active" : ""}`}
            onClick={() => setTag("none")}>Ungrouped <span className="cs-tag-n">{ungrouped.length}</span></button>
        </div>
      )}
      {shown.length > 0 && (
        <div className="cs-grid">
          {shown.map((g) => <GroupCard key={g.group_id} title={g.group_name} agents={g.agents} empty="No agents in this group yet." groupId={g.group_id} />)}
        </div>
      )}
      {showUngrouped && ungrouped.length > 0 && (
        <section className="cs-ungrouped" aria-label="Ungrouped agents">
          <GroupCard title="Ungrouped agents" agents={ungrouped}
            note="Enrolled without a group. Re-install with a group name in the install command to place them in one." />
        </section>
      )}
      {!error && agents.length === 0 && groups.length === 0 && <div className="cs-empty">No agents enrolled yet.</div>}
      {!error && tag === "none" && ungrouped.length === 0 && <div className="cs-empty">Every agent belongs to a group.</div>}
    </div>
  );
}

/** Splits agents into their groups (every group listed, even empty ones, by name) and
 *  the ungrouped ones. Matches on group_id, else on group_name (older servers). */
export function groupAgents(agents, groups) {
  const byId = new Map();
  const byName = new Map();
  (groups || []).forEach((g) => {
    const entry = { group_id: g.group_id, group_name: g.group_name, agents: [] };
    byId.set(String(g.group_id), entry);
    if (g.group_name) byName.set(g.group_name.toLowerCase(), entry);
  });
  const ungrouped = [];
  (agents || []).forEach((a) => {
    const g = (a.group_id != null && byId.get(String(a.group_id)))
      || (a.group_name && byName.get(String(a.group_name).toLowerCase()));
    if (g) g.agents.push(a);
    else ungrouped.push(a);
  });
  const sortAgents = (list) => list.sort((x, y) => String(x.agent_name).localeCompare(String(y.agent_name)));
  const grouped = [...byId.values()].sort((x, y) => String(x.group_name).localeCompare(String(y.group_name)));
  grouped.forEach((g) => sortAgents(g.agents));
  return { grouped, ungrouped: sortAgents(ungrouped) };
}

function GroupCard({ title, agents, empty, note, groupId }) {
  return (
    <section className="cs-card">
      <div className="cs-row"><h2 style={{ margin: 0 }}>{title}</h2><span className="cs-badge">{agents.length} agent{agents.length === 1 ? "" : "s"}</span>
        {groupId != null && agents.length > 0 && <UpgradeGroupButton groupId={groupId} groupName={title} />}</div>
      {note && <p className="cs-sub" style={{ margin: "4px 0 8px" }}>{note}</p>}
      {agents.length ? (
        <table className="cs-table">
          <tbody>
            {agents.map((a) => (
              <tr key={a.id || a.agent_name}>
                <td><strong>{a.agent_name}</strong><div className="cs-sub">{a.host_name || ""}{a.os ? ` · ${a.os}` : ""}</div></td>
                <td style={{ textAlign: "right" }}>{a.agent_version && <span className="cs-sub" style={{ marginRight: 8 }}>v{a.agent_version}{a.update_available ? " · update available" : ""}</span>}
                  <span className={`cs-badge ${a.is_active ? "cs-badge-success" : "cs-badge-warning"}`}>{a.status || "unknown"}</span></td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : <div className="cs-sub">{empty}</div>}
    </section>
  );
}
