/**
 * APM → Process workflow (v9.4): graph render + accessible list view, node / edge drawers with
 * in-page confirms (Kill process, Kill session / Cancel query, "Kill the sessions behind this
 * connection"), Record workflow Save / Cancel, the partial banner, history mode and the pure helpers.
 *
 *   CI=true npm test -- --watchAll=false src/Apm/ApmWorkflow
 */
import React from "react";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";

import api from "../api/api";
import ApmWorkflow from "./ApmWorkflow";
import { collapseGraph, columnOf, edgePath, edgeText, killGroups, layoutWorkflow, scopeOf, scopeText } from "./workflowFormat";

jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), patch: jest.fn(), delete: jest.fn() },
  logout: jest.fn(),
}));

const ok = (data, message = "ok") => Promise.resolve({ data: { status: "success", message, data } });

const P = (agent, pid, name, role, extra = {}) => ({
  id: `p|${agent}|${pid}`, kind: "process", agent, role, label: extra.label || name, sub: `pid ${pid}`, parent: extra.parent || null,
  data: { pid, ppid: 1, name, user: "oracle", create_time: 1700000000 + pid, started_at: "2026-11-07T08:00:00+00:00", cpu_percent: 2.5,
    memory_rss_mb: 812, threads: 61, connections: 4, listening: extra.listening || [], why: extra.why || "listener", agent_name: agent },
});
const S = (sid, port, attached = true) => ({
  id: `s|wf-db|core|${sid}`, kind: "session", agent: "wf-db", role: "session", label: `erp #${sid}`, sub: "active",
  data: { session_id: sid, server_pid: Number(sid), user_name: "erp", client_addr: "10.20.0.11", client_port: port, program: "JDBC",
    state: "active", engine: "postgresql", service_name: "core", inspector_agent: "wf-db", attached, server_node: null },
});
const GRAPH = {
  agent_name: "wf-app", scope: "ports:7001", scope_label: "listening on port 7001", live: true, ok: true, partial: true,
  taken_at: "2026-11-07T09:00:00+00:00",
  sources: [{ agent: "wf-app", role: "workflow", ok: true, ms: 120, partial: [] }, { agent: "wf-db", role: "peer", ok: true, ms: 90, partial: [] },
    { agent: "wf-ora", role: "peer", ok: false, error: "no answer within 10 s (offline, paused or busy)", ms: 10000, partial: [] }],
  notes: [], services: [{ name: "java", role: "app", label: "WebLogic", ports: [7001], pids: [2000] },
    { name: "nginx", role: "web", label: "nginx", ports: [80, 443], pids: [100] }],
  counts: { processes: 3, hosts: 1, databases: 1, sessions: 2, connections: 4, agents: 2 },
  nodes: [P("wf-app", 2000, "java", "app", { label: "WebLogic", listening: [{ ip: "0.0.0.0", port: 7001 }] }),
    P("wf-db", 3001, "postgres", "db", { why: "match" }), P("wf-app", 2500, "redis-server", "db", { why: "peer" }),
    { id: "d|wf-db|core", kind: "db", agent: "wf-db", role: "db", label: "core", sub: "postgresql 127.0.0.1:5432",
      data: { engine: "postgresql", service_name: "core", host: "127.0.0.1", port: 5432, ok: true, inspector_agent: "wf-db", sessions: 2 } },
    { id: "h|10.20.0.13", kind: "host", agent: "wf-ora", role: "host", label: "10.20.0.13", sub: ":1521",
      data: { ip: "10.20.0.13", agent_name: "wf-ora", ports: [1521], state: "did not answer" } },
    S("3001", 50001), S("3002", 50002)],
  edges: [
    { id: "e1", from: "p|wf-app|2000", to: "d|wf-db|core", kind: "db", count: 2, sessions: ["s|wf-db|core|3001", "s|wf-db|core|3002"],
      protocol: "tcp", port: 5432, port_label: "PostgreSQL", states: { ESTABLISHED: 2 }, client_ports: [50001, 50002], latency_p95_ms: 12,
      latency_source: "database statements mean time p95 (1 h)", via: "p|wf-db|3001", direction: "out" },
    { id: "e2", from: "p|wf-app|2000", to: "p|wf-app|2500", kind: "local", count: 1, sessions: [], protocol: "tcp", port: 6379,
      port_label: "Redis", states: {}, client_ports: [52000], direction: "out" },
    { id: "e3", from: "p|wf-app|2000", to: "h|10.20.0.13", kind: "external", count: 1, sessions: [], protocol: "tcp", port: 1521,
      port_label: "Oracle", states: {}, client_ports: [50020], direction: "out" },
    { id: "e4", from: "d|wf-db|core", to: "s|wf-db|core|3001", kind: "session", count: 1, sessions: ["s|wf-db|core|3001"] },
    { id: "e5", from: "d|wf-db|core", to: "s|wf-db|core|3002", kind: "session", count: 1, sessions: ["s|wf-db|core|3002"] },
  ],
};
const TARGETS = { agents: [{ agent_name: "wf-app", host_name: "app01", os: "linux", status: "active", agent_version: "9.4.0", ip: "10.20.0.11" },
  { agent_name: "wf-db", host_name: "db01", os: "linux", status: "active", agent_version: "9.4.0" }], targets: [] };

function mockApi({ graph = GRAPH, snaps = [], setting = null } = {}) {
  api.get.mockImplementation((url) => {
    if (url === "/apm/workflow/targets") return ok(TARGETS);
    if (url === "/apm/workflow") return ok(graph);
    if (url === "/apm/workflow/snapshots") return ok({ snapshots: snaps, setting });
    if (url === "/apm/workflow/diff") return ok({ from: "2026-11-07T08:00:00+00:00", to: "2026-11-07T09:00:00+00:00",
      processes_added: [{ id: "p|wf-app|2600", pid: 2600, label: "Forms runtime", agent: "wf-app" }], processes_removed: [],
      connections_added: [], connections_removed: [], connections_changed: [] });
    return ok({});
  });
}

beforeEach(() => { jest.clearAllMocks(); });

test("helpers: collapse workers into a group, layout columns, kill groups, scopes", () => {
  const kids = [1, 2, 3, 4, 5].map((i) => P("a", 3000 + i, "postgres", "db", { parent: "p|a|3000", why: "child" }));
  const g = { nodes: [P("a", 3000, "postgres", "db"), P("b", 2000, "java", "app"), ...kids],
    edges: kids.slice(0, 2).map((k, i) => ({ id: `x${i}`, from: "p|b|2000", to: k.id, kind: "remote", count: 3, sessions: [`s${i}`], port: 5432 })) };
  const c = collapseGraph(g);
  const grp = c.nodes.find((n) => n.kind === "group");
  expect(grp.members).toHaveLength(5);
  expect(grp.label).toBe("5 × postgres");
  const e = c.edges.filter((x) => x.kind === "remote");
  expect(e).toHaveLength(1);
  expect(e[0].count).toBe(6);
  expect(e[0].sessions).toEqual(["s0", "s1"]);
  expect(c.edges.some((x) => x.kind === "child" && x.from === "p|a|3000" && x.to === grp.id)).toBe(true);
  // three siblings stay separate, with child edges
  const small = collapseGraph({ nodes: [P("a", 1, "nginx", "web"), ...[2, 3, 4].map((i) => P("a", i, "nginx", "web", { parent: "p|a|1" }))], edges: [] });
  expect(small.nodes.filter((n) => n.kind === "group")).toHaveLength(0);
  expect(small.edges.filter((x) => x.kind === "child")).toHaveLength(3);
  // too many sessions are not drawn
  const many = collapseGraph({ nodes: Array.from({ length: 30 }, (_, i) => S(String(i), i)), edges: [] });
  expect(many.nodes).toHaveLength(0);
  expect(many.hiddenSessions).toBe(30);
  // sessions of other clients are not drawn; the backends serving the drawn ones group per agent + name
  const backends = [1, 2, 3, 4].map((i) => P("wf-db", 3100 + i, "postgres", "db", { why: "peer" }));
  const sess = [1, 2, 3, 4].map((i) => ({ ...S(String(3100 + i), 50100 + i) }));
  const srv = collapseGraph({ nodes: [...backends, ...sess, S("9999", 1, false)],
    edges: sess.map((x, i) => ({ id: `v${i}`, from: x.id, to: backends[i].id, kind: "server", count: 1, sessions: [x.id] })) });
  expect(srv.otherSessions).toBe(1);
  expect(srv.nodes.some((n) => n.id === "s|wf-db|core|9999")).toBe(false);
  const sg = srv.nodes.find((n) => n.kind === "group");
  expect(sg.label).toBe("4 × postgres");
  expect(sg.sub).toBe("serving the DB sessions");
  expect(srv.edges.filter((x) => x.kind === "server" && x.to === sg.id)).toHaveLength(4);
  expect(columnOf(sg, srv.edges)).toBe(6);
  // their sessions hidden -> the backends are not drawn either
  const none = collapseGraph({ nodes: [...backends, ...sess], edges: sess.map((x, i) => ({ id: `v${i}`, from: x.id, to: backends[i].id,
    kind: "server", count: 1, sessions: [x.id] })) }, 4, 2);
  expect(none.nodes).toHaveLength(0);
  expect(none.hiddenSessions).toBe(4);
  const lay = layoutWorkflow(GRAPH.nodes, GRAPH.edges);
  expect(lay.columns.map((x) => x.title)).toEqual(["Application", "Databases / peers", "DB services", "DB sessions"]);
  expect(lay.pos["p|wf-app|2000"].x).toBeLessThan(lay.pos["d|wf-db|core"].x);
  expect(columnOf(GRAPH.nodes[4], GRAPH.edges)).toBe(3);
  // an edge that skips a column bends over it; a neighbour edge is straight
  expect(edgePath({ x: 0, y: 100, slot: 0 }, { x: 400, y: 100, slot: 2 }, 10, 10).d).toMatch(/^M9\.8\d*,98\.3\d*Q200,66 390\.1\d*,98\.3\d*$/);
  expect(edgePath({ x: 0, y: 100, slot: 0 }, { x: 200, y: 100, slot: 1 }, 10, 10).d).toBe("M10,100L190,100");
  const byId = Object.fromEntries(GRAPH.nodes.map((n) => [n.id, n]));
  expect(killGroups(["s|wf-db|core|3001", "s|wf-db|core|3002", "nope"], byId))
    .toEqual([{ agent_name: "wf-db", engine: "postgresql", service_name: "core", session_ids: ["3001", "3002"] }]);
  expect(scopeOf({ name: "java", ports: [7001, 7002] })).toBe("ports:7001,7002");
  expect(scopeOf({ name: "frmweb", ports: [] })).toBe("names:frmweb");
  expect(scopeText("ports:80,443")).toBe("listening on :80 :443");
  expect(edgeText(GRAPH.edges[0])).toBe("tcp/5432 PostgreSQL · 2 conns · 2 sessions · p95 12 ms");
});

test("no agent: the agent picker lists the agents from the API", async () => {
  mockApi();
  const onPatch = jest.fn();
  render(<ApmWorkflow agent="" scope="" at="" view="" tick={0} onPatch={onPatch} />);
  fireEvent.click(await screen.findByRole("button", { name: /wf-db/ }));
  expect(onPatch).toHaveBeenCalledWith({ agent: "wf-db" });
});

test("graph render, partial banner, list view; process Kill confirms in the page and posts the pid + start time", async () => {
  mockApi();
  api.post.mockImplementation((url) => (url === "/apm/workflow/kill-process"
    ? ok({ action: { result: "ok" }, agent_reply: { killed: [{ pid: 2000, name: "java", signal: "SIGTERM" }], refused: [], failed: [] }, block: null },
      "wf-app: killed 1") : ok({})));
  const onPatch = jest.fn();
  const { rerender } = render(<ApmWorkflow agent="wf-app" scope="ports:7001" at="" view="" tick={0} onPatch={onPatch} />);
  const graph = await screen.findByRole("group", { name: "Process workflow graph" });
  expect(api.get).toHaveBeenCalledWith("/apm/workflow", expect.objectContaining({ params: { agent_name: "wf-app", scope: "ports:7001" } }));
  expect(within(graph).getByRole("button", { name: /App server \/ JVM: WebLogic pid 2000 on wf-app/ })).toBeInTheDocument();
  expect(within(graph).getByRole("button", { name: /WebLogic to core: tcp\/5432 PostgreSQL · 2 conns · 2 sessions/ })).toBeInTheDocument();
  expect(screen.getByText(/Partial result: wf-ora: no answer within 10 s/)).toBeInTheDocument();
  // the service picker offers the discovered listeners
  expect(screen.getByRole("option", { name: /nginx :80 :443/ })).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Workflow service"), { target: { value: "ports:80,443" } });
  expect(onPatch).toHaveBeenCalledWith({ wf: "ports:80,443" });

  // open the JVM: Kill → confirm (Cancel first: nothing is sent)
  fireEvent.click(within(graph).getByRole("button", { name: /WebLogic pid 2000/ }));
  const drawer = await screen.findByRole("dialog");
  fireEvent.click(within(drawer).getByRole("button", { name: /^Kill$/ }));
  let box = within(drawer).getByRole("alertdialog", { name: "Confirm kill" });
  expect(box).toHaveTextContent("Kill java (pid 2000) on wf-app?");
  expect(box).toHaveTextContent(/stops every request/);
  fireEvent.click(within(box).getByRole("button", { name: "Cancel" }));
  expect(api.post).not.toHaveBeenCalled();
  fireEvent.click(within(drawer).getByRole("button", { name: /^Kill$/ }));
  box = within(drawer).getByRole("alertdialog", { name: "Confirm kill" });
  fireEvent.click(within(box).getByLabelText(/Also block it/));
  fireEvent.change(within(box).getByLabelText("Reason"), { target: { value: "hung JVM" } });
  fireEvent.click(within(box).getByRole("button", { name: "Yes, kill it" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/apm/workflow/kill-process", expect.objectContaining({
    agent_name: "wf-app", pid: 2000, create_time: 1700002000, process_name: "java", tree: false, block_after: true, reason: "hung JVM",
    scope: "ports:7001" }), expect.anything()));
  expect(await within(drawer).findByText(/killed java pid 2000 · SIGTERM/)).toBeInTheDocument();

  // accessible list view
  rerender(<ApmWorkflow agent="wf-app" scope="ports:7001" at="" view="list" tick={0} onPatch={onPatch} />);
  const tables = await screen.findAllByRole("table");
  expect(tables.length).toBeGreaterThanOrEqual(3);
  expect(screen.getByRole("heading", { name: /DB sessions/ })).toBeInTheDocument();
});

test("connection drawer: Kill the sessions behind this connection, with the GRANT hint when refused", async () => {
  mockApi();
  api.post.mockImplementation((url) => (url === "/apm/workflow/db-kill"
    ? ok({ results: [{ session_id: "3001", success: true, command: "SELECT pg_terminate_backend(%s)" },
      { session_id: "3002", success: false, error: "permission denied" }], done: 1, failed: 1, hint: "GRANT pg_signal_backend TO mon;" })
    : ok({})));
  render(<ApmWorkflow agent="wf-app" scope="ports:7001" at="" view="" tick={0} onPatch={jest.fn()} />);
  const graph = await screen.findByRole("group", { name: "Process workflow graph" });
  fireEvent.click(within(graph).getByRole("button", { name: /WebLogic to core/ }));
  const drawer = await screen.findByRole("dialog");
  expect(drawer).toHaveTextContent("DB sessions behind this connection");
  fireEvent.click(within(drawer).getByRole("button", { name: "Kill the sessions behind this connection (2)" }));
  const box = within(drawer).getByRole("alertdialog", { name: "Confirm kill" });
  expect(box).toHaveTextContent("postgresql core via wf-db: 3001, 3002");
  fireEvent.click(within(box).getByRole("button", { name: "Yes, kill" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/apm/workflow/db-kill", expect.objectContaining({
    agent_name: "wf-db", engine: "postgresql", service_name: "core", session_ids: ["3001", "3002"], mode: "kill" }), expect.anything()));
  expect(await within(drawer).findByText("GRANT pg_signal_backend TO mon;")).toBeInTheDocument();
  expect(within(drawer).getByText("1 done, 1 failed")).toBeInTheDocument();
});

test("session node: Cancel query confirm posts mode cancel for that one session", async () => {
  mockApi();
  api.post.mockImplementation(() => ok({ results: [{ session_id: "3002", success: true }], done: 1, failed: 0 }));
  render(<ApmWorkflow agent="wf-app" scope="" at="" view="" tick={0} onPatch={jest.fn()} />);
  const graph = await screen.findByRole("group", { name: "Process workflow graph" });
  fireEvent.click(within(graph).getByRole("button", { name: /DB session: erp #3002/ }));
  const drawer = await screen.findByRole("dialog");
  fireEvent.click(within(drawer).getByRole("button", { name: /Cancel query/ }));
  const box = within(drawer).getByRole("alertdialog", { name: "Confirm cancel" });
  fireEvent.click(within(box).getByRole("button", { name: "Yes, cancel" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/apm/workflow/db-kill", expect.objectContaining({
    session_ids: ["3002"], mode: "cancel" }), expect.anything()));
});

test("Record workflow: Save is enabled only after a change, Cancel restores, Save sends PUT", async () => {
  mockApi();
  api.put.mockImplementation(() => ok({ agent_name: "wf-app", scope: "ports:7001", record: true }));
  render(<ApmWorkflow agent="wf-app" scope="ports:7001" at="" view="" tick={0} onPatch={jest.fn()} />);
  const box = await screen.findByLabelText(/Record workflow for listening on :7001 on wf-app/);
  const save = screen.getByRole("button", { name: "Save" });
  expect(save).toBeDisabled();
  fireEvent.click(box);
  expect(save).toBeEnabled();
  fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(box).not.toBeChecked();
  expect(save).toBeDisabled();
  fireEvent.click(box);
  fireEvent.click(save);
  await waitFor(() => expect(api.put).toHaveBeenCalledWith("/apm/workflow/settings",
    { agent_name: "wf-app", scope: "ports:7001", record: true, label: null }, expect.anything()));
  expect(await screen.findByText(/Saved: recording every 5 minutes/)).toBeInTheDocument();
});

test("recorded workflow: actions are disabled, the diff lists what changed since a snapshot", async () => {
  const snaps = [{ taken_at: "2026-11-07T08:00:00+00:00", partial: false, summary: { processes: 3 } }];
  mockApi({ graph: { ...GRAPH, live: false, snapshot: { taken_at: "2026-11-07T08:00:00+00:00" } }, snaps,
    setting: { record: true, last_snapshot_at: "2026-11-07T08:00:00+00:00" } });
  render(<ApmWorkflow agent="wf-app" scope="ports:7001" at="2026-11-07T08:00:00+00:00" view="" tick={0} onPatch={jest.fn()} />);
  const graph = await screen.findByRole("group", { name: "Process workflow graph" });
  expect(api.get).toHaveBeenCalledWith("/apm/workflow", expect.objectContaining({
    params: { agent_name: "wf-app", scope: "ports:7001", at: "2026-11-07T08:00:00+00:00" } }));
  fireEvent.click(within(graph).getByRole("button", { name: /WebLogic pid 2000/ }));
  const drawer = await screen.findByRole("dialog");
  expect(within(drawer).getByText(/switch to Live first/)).toBeInTheDocument();
  expect(within(drawer).getByRole("button", { name: /^Kill$/ })).toBeDisabled();
  fireEvent.click(within(drawer).getAllByRole("button", { name: "Close" })[0]);
  fireEvent.change(await screen.findByLabelText("Compare from"), { target: { value: "2026-11-07T08:00:00+00:00" } });
  expect(await screen.findByText(/Forms runtime pid 2600 on wf-app/)).toBeInTheDocument();
  expect(api.get).toHaveBeenCalledWith("/apm/workflow/diff", expect.objectContaining({
    params: { agent_name: "wf-app", scope: "ports:7001", from: "2026-11-07T08:00:00+00:00", to: "now" } }));
});
