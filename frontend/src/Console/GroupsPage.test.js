import { groupAgents } from "./GroupsPage";

test("agents land in their group by id, by name for older servers, the rest are ungrouped", () => {
  const groups = [{ group_id: 1, group_name: "Finance" }, { group_id: 2, group_name: "IT" }, { group_id: 3, group_name: "Empty" }];
  const agents = [
    { id: 1, agent_name: "fin-02", group_id: 1, group_name: "Finance" },
    { id: 2, agent_name: "fin-01", group_name: "finance" },             // no id (pre-9.0.1 server)
    { id: 3, agent_name: "it-01", group_id: 2, group_name: "IT" },
    { id: 4, agent_name: "lab-01", group_id: null, group_name: null },
    { id: 5, agent_name: "old-01", group_id: 99, group_name: null },    // group deleted
  ];
  const { grouped, ungrouped } = groupAgents(agents, groups);
  expect(grouped.map((g) => [g.group_name, g.agents.map((a) => a.agent_name)])).toEqual([
    ["Empty", []], ["Finance", ["fin-01", "fin-02"]], ["IT", ["it-01"]],
  ]);
  expect(ungrouped.map((a) => a.agent_name)).toEqual(["lab-01", "old-01"]);
  // every agent is listed exactly once
  expect(grouped.reduce((n, g) => n + g.agents.length, 0) + ungrouped.length).toBe(agents.length);
});
