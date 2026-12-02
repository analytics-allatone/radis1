import React from "react";
import { render, screen, fireEvent, within, waitFor } from "@testing-library/react";
import "@testing-library/jest-dom";

import api from "../api/api";
import { GatewayUpdates } from "./WafNodeOps";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), patch: jest.fn(), delete: jest.fn() } }));

const ok = (data, message) => Promise.resolve({ data: { data, message } });
const node = (id, name, over = {}) => ({ id, name, status: "online", version: "9.13.0", needs_update: true, can_update: true, why_not: null,
  group: "Cloud", healthy_peers: ["x"], last_healthy: false, ssh_host: "10.0.0." + id, ...over });
const NODES = [node(1, "waf-01"), node(2, "waf-02"), node(3, "waf-03", { can_update: false, why_not: "SSH access to its host is not set up (Host logs > SSH access)" }),
  node(4, "waf-solo", { group: "Solo", healthy_peers: [], last_healthy: true }), node(5, "waf-new", { version: "9.14.0", needs_update: false, can_update: false, why_not: "already on 9.14.0" })];
const IDLE = { latest_version: "9.14.0", nodes: NODES, job: null, running: false };
const JOB = { id: 9, state: "running", actor: "admin@example.com", target_version: "9.14.0", stop_requested: false, done: 1, total: 2, created_at: "2026-11-20T11:00:00Z", ended_at: null,
  nodes: [{ id: 2, name: "waf-02", state: "done", from: "9.13.0", to: "9.14.0", message: "runs 9.14.0 and reports to the console", log: "== 3. switch ==\nRADIS-UPDATE-EXIT=0" },
    { id: 1, name: "waf-01", state: "running", from: "9.13.0", to: null, message: "== 2. build the image ==" }] };

beforeEach(() => { jest.clearAllMocks(); });

test("nodes are ticked in order, the update needs the tick box, and nothing is sent before the button", async () => {
  let d = IDLE;
  api.get.mockImplementation(() => ok(d));
  api.post.mockImplementation(() => { d = { ...IDLE, job: JOB, running: true }; return ok({ job: JOB }, "updating 2 node(s) to 9.14.0, one after the other"); });
  render(<GatewayUpdates />);
  expect(await screen.findByText(/This server offers gateway 9.14.0. 4 node\(s\) run an older version/)).toBeInTheDocument();
  // a node that cannot be updated says why and cannot be ticked
  expect(screen.getByRole("checkbox", { name: "Update waf-03" })).toBeDisabled();
  expect(screen.getByText(/Cannot be updated from here: SSH access to its host is not set up/)).toBeInTheDocument();
  expect(screen.getByText(/Cannot be updated from here: already on 9.14.0/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /Update \d node/ })).toBeNull();
  fireEvent.click(screen.getByRole("checkbox", { name: "Update waf-02" }));
  fireEvent.click(screen.getByRole("checkbox", { name: "Update waf-01" }));
  expect(screen.getByText("Order: waf-02 , then waf-01.")).toBeInTheDocument();
  const go = screen.getByRole("button", { name: "Update 2 node(s) to 9.14.0" });
  expect(go).toBeDisabled();
  fireEvent.click(screen.getByRole("checkbox", { name: /Each node restarts for 10 to 30 seconds/ }));
  expect(api.post).not.toHaveBeenCalled();
  fireEvent.click(go);
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/admin/gateway-updates", { node_ids: [2, 1], acknowledged: true, allow_last: false }, expect.anything()));
  expect(await screen.findByRole("status")).toHaveTextContent("one after the other");
  // while it runs: the progress of each node, no way to start a second one, a stop after the node in progress
  const job = await screen.findByRole("group", { name: "Update job" });
  expect(job).toHaveTextContent("Updating now - running - 1 of 2 updated to 9.14.0");
  expect(within(job).getByTestId("wn-up-node-2")).toHaveTextContent("updated");
  expect(within(job).getByTestId("wn-up-node-1")).toHaveTextContent("updating now");
  expect(screen.queryByRole("checkbox")).toBeNull();
  fireEvent.click(within(job).getByRole("button", { name: "Show the output of the update" }));
  expect(within(job).getByText(/RADIS-UPDATE-EXIT=0/)).toBeInTheDocument();
  fireEvent.click(within(job).getByRole("button", { name: "Stop after the node in progress" }));
  await waitFor(() => expect(api.post).toHaveBeenLastCalledWith("/waf/admin/gateway-updates/9/stop", {}, expect.anything()));
});

test("the only healthy node of a group needs its own tick; Cancel sends nothing", async () => {
  api.get.mockImplementation(() => ok(IDLE));
  api.post.mockImplementation(() => ok({ job: JOB }, "updating"));
  render(<GatewayUpdates />);
  fireEvent.click(await screen.findByRole("checkbox", { name: "Update waf-solo" }));
  const go = screen.getByRole("button", { name: "Update 1 node(s) to 9.14.0" });
  fireEvent.click(screen.getByRole("checkbox", { name: /Each node restarts/ }));
  expect(go).toBeDisabled();                                        // the second tick is missing
  fireEvent.click(screen.getByRole("checkbox", { name: /NOTHING serves that group's sites/ }));
  expect(go).toBeEnabled();
  fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(api.post).not.toHaveBeenCalled();
  expect(screen.queryByRole("button", { name: /Update 1 node/ })).toBeNull();
  // "tick every node" leaves the only healthy node of a group out
  fireEvent.click(screen.getByRole("button", { name: "Tick every node that can be updated" }));
  expect(screen.getByText("Order: waf-01 , then waf-02.")).toBeInTheDocument();
  expect(screen.getByRole("checkbox", { name: "Update waf-solo" })).not.toBeChecked();
});

test("a failed job says which node failed and that the rest was not started; a refusal is shown", async () => {
  const failed = { ...JOB, state: "failed", done: 0, nodes: [
    { id: 2, name: "waf-02", state: "failed", from: "9.13.0", to: null, message: "The new version did not come up healthy: nginx -t failed - rolling back to 9.13.0" },
    { id: 1, name: "waf-01", state: "not_started", from: "9.13.0", to: null, message: "not started: an earlier node failed" }] };
  api.get.mockImplementation(() => ok({ ...IDLE, job: failed }));
  api.post.mockImplementation(() => Promise.reject({ response: { data: { detail: "a gateway update is running: wait until it ends, or stop it" } } }));
  render(<GatewayUpdates />);
  const job = await screen.findByRole("group", { name: "Update job" });
  expect(job).toHaveTextContent("Last update - stopped at a failed node - 0 of 2 updated");
  expect(within(job).getByTestId("wn-up-node-2")).toHaveTextContent("nginx -t failed");
  expect(within(job).getByTestId("wn-up-node-1")).toHaveTextContent("not started: an earlier node failed");
  fireEvent.click(screen.getByRole("checkbox", { name: "Update waf-01" }));
  fireEvent.click(screen.getByRole("checkbox", { name: /Each node restarts/ }));
  fireEvent.click(screen.getByRole("button", { name: "Update 1 node(s) to 9.14.0" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("a gateway update is running");
});
