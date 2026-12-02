/**
 * Agent upgrade pieces (v9.1): the Agents-page banner with Upgrade all outdated (in-page confirm) and
 * Choose…, the per-agent Upgrade button (badge, confirm, skipped reason), the group Upgrade button
 * (confirm shows count / OS / from → to), the full-view panel (history, helper log, Retry) and helpers.
 */
import React from "react";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

import { UpgradeBanner, UpgradeButton, UpgradeGroupButton, AgentUpdatePanel } from "./AgentUpgrade";
import { newer, elapsed, versionSummary, osSummary } from "./upgrade";
import api from "../api/api";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), delete: jest.fn() } }));
const mockRole = { v: "admin" };
jest.mock("../hooks/useMe", () => ({ __esModule: true, default: () => ({ role: mockRole.v }) }));

const ok = (data, message = "ok") => Promise.resolve({ data: { status: "success", data, message } });
const fail = (status, detail) => Promise.reject({ response: { status, data: { detail } } });
const FLEET = { total: 20, outdated: 12, up_to_date: 7, unknown: 1, outdated_agents: ["web-01"], by_os: { linux: [{ version: "9.1.0", count: 7 }, { version: "9.0.0", count: 12 }] },
  current: { linux: { id: 1, version: "9.1.0", size: 1000, file_name: "linux_agent" } } };
const wrap = (ui) => render(<MemoryRouter>{ui}</MemoryRouter>);

beforeEach(() => { jest.clearAllMocks(); mockRole.v = "admin"; });

test("helpers", () => {
  expect(newer("9.1.0", "9.0.9")).toBe(true); expect(newer("9.1.0", "9.1.0")).toBe(false); expect(newer("9.1.0", null)).toBe(true); expect(newer(null, "1")).toBe(false);
  expect(newer("9.10.0", "9.9.0")).toBe(true);
  expect(elapsed(45)).toBe("45s"); expect(elapsed(125)).toBe("2 min 5s"); expect(elapsed(3700)).toBe("1 h 1 min"); expect(elapsed(null)).toBe("—");
  expect(versionSummary([{ from_version: "9.0.0", to_version: "9.1.0" }, { from_version: null, to_version: "9.1.0" }])).toBe("9.0.0, unknown → 9.1.0");
  expect(osSummary([{ os: "linux" }, { os: "linux" }, { os: "windows" }])).toBe("2 Linux · 1 Windows");
});

test("banner: shows the release and count, Upgrade all outdated confirms in page, Choose… links to the page", async () => {
  api.get.mockImplementation(() => ok(FLEET));
  api.post.mockImplementation(() => ok({ id: 7, jobs: [] }, "upgrade batch #7: 12 agent(s) queued, 8 skipped"));
  const onStarted = jest.fn();
  wrap(<UpgradeBanner agents={[]} onStarted={onStarted} />);
  expect(await screen.findByText(/Agent Linux 9\.1\.0 is available/)).toBeInTheDocument();
  expect(screen.getByText(/12 of 20 agents are older/)).toBeInTheDocument();
  expect(screen.getByText(/1 never reported a version/)).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "Choose…" })).toHaveAttribute("href", "/app/agent-updates?new=1");
  fireEvent.click(screen.getByRole("button", { name: "Upgrade all outdated" }));
  expect(api.post).not.toHaveBeenCalled();
  expect(screen.getByRole("alertdialog")).toHaveTextContent(/Upgrade 12 outdated agents to Linux 9\.1\.0\?/);
  fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(screen.queryByRole("alertdialog")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Upgrade all outdated" }));
  fireEvent.click(screen.getByRole("button", { name: "Start upgrade" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/agent-updates/batches", expect.objectContaining({ all: true }), expect.anything()));
  expect(await screen.findByRole("status")).toHaveTextContent(/12 agent\(s\) queued/);
  expect(onStarted).toHaveBeenCalled();
});

test("banner: hidden when nothing is outdated, actions hidden for viewers", async () => {
  api.get.mockImplementation(() => ok({ ...FLEET, outdated: 0 }));
  const { unmount } = wrap(<UpgradeBanner agents={[]} />);
  await waitFor(() => expect(api.get).toHaveBeenCalled());
  expect(screen.queryByRole("region", { name: "Agent update available" })).toBeNull();
  unmount();
  mockRole.v = "viewer";
  api.get.mockImplementation(() => ok(FLEET));
  wrap(<UpgradeBanner agents={[]} />);
  expect(await screen.findByText(/is available/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Upgrade all outdated" })).toBeNull();
});

test("per-agent Upgrade: badge, in-page confirm, starts a one-agent batch; skipped reason shown; running state", async () => {
  api.post.mockImplementation(() => ok({ id: 8, jobs: [{ state: "queued" }] }, "queued"));
  const onStarted = jest.fn();
  wrap(<UpgradeButton agent={{ agent_name: "web-01", agent_version: "9.0.0", update_available: true }} onStarted={onStarted} />);
  expect(screen.getByText("v9.0.0")).toBeInTheDocument();
  expect(screen.getByText("Update available")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Upgrade web-01" }));
  expect(api.post).not.toHaveBeenCalled();
  expect(screen.getByRole("alertdialog")).toHaveTextContent("Upgrade web-01 now?");
  fireEvent.click(screen.getByRole("button", { name: "Upgrade" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/agent-updates/batches", { agents: ["web-01"] }, expect.anything()));
  expect(await screen.findByText("Queued…")).toBeInTheDocument();
  expect(onStarted).toHaveBeenCalled();
  // skipped answer → reason shown
  api.post.mockImplementation(() => ok({ id: 9, jobs: [{ state: "skipped", error: "already on 9.1.0" }] }, "0 queued"));
  wrap(<UpgradeButton agent={{ agent_name: "web-02", agent_version: "9.0.0", update_available: true }} />);
  fireEvent.click(screen.getByRole("button", { name: "Upgrade web-02" }));
  fireEvent.click(screen.getAllByRole("button", { name: "Upgrade" })[0]);
  expect(await screen.findByRole("alert")).toHaveTextContent("already on 9.1.0");
  // an agent mid-upgrade shows its state, no button
  wrap(<UpgradeButton agent={{ agent_name: "web-03", agent_version: "9.0.0", update_available: true, update_state: "installing" }} />);
  expect(screen.getByText("Installing…")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Upgrade web-03" })).toBeNull();
  // up to date: version only
  wrap(<UpgradeButton agent={{ agent_name: "web-04", agent_version: "9.1.0", update_available: false }} />);
  expect(screen.getByText("v9.1.0")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Upgrade web-04" })).toBeNull();
});

test("group upgrade: the confirm shows how many agents, which OS and from → to; skipped agents listed", async () => {
  api.post.mockImplementation((url, body) => body.preview
    ? ok({ to_upgrade: 2, skipped: 1, releases: { linux: { version: "9.1.0" } }, agents: [
      { agent_name: "db-01", os: "linux", from_version: "9.0.0", to_version: "9.1.0", skip: null },
      { agent_name: "db-02", os: "windows", from_version: "9.0.2", to_version: "9.1.0", skip: null },
      { agent_name: "db-03", os: "linux", from_version: "9.1.0", to_version: "9.1.0", skip: "already on 9.1.0" }] })
    : ok({ id: 3 }, "upgrade batch #3: 2 agent(s) queued, 1 skipped"));
  const { unmount: unmountAdmin } = wrap(<UpgradeGroupButton groupId={5} groupName="db" />);
  fireEvent.click(screen.getByRole("button", { name: "Upgrade group db" }));
  const dlg = await screen.findByRole("alertdialog");
  expect(dlg).toHaveTextContent(/Upgrade 2 agents in db \(1 Linux, 1 Windows\)/);
  expect(dlg).toHaveTextContent("9.0.0, 9.0.2 → 9.1.0");
  expect(dlg).toHaveTextContent("db-03: already on 9.1.0");
  fireEvent.click(screen.getByRole("button", { name: "Start upgrade" }));
  await waitFor(() => expect(api.post).toHaveBeenLastCalledWith("/agent-updates/batches", { group_ids: [5], name: "Group db" }, expect.anything()));
  expect(await screen.findByRole("status")).toHaveTextContent("2 agent(s) queued");
  // viewer: no button
  unmountAdmin();
  mockRole.v = "viewer";
  wrap(<UpgradeGroupButton groupId={5} groupName="db" />);
  expect(screen.queryByRole("button", { name: "Upgrade group db" })).toBeNull();
});

test("full-view panel: version, history with steps + helper log, rollback report, Retry", async () => {
  api.get.mockImplementation(() => ok({ agent_name: "web-01", os: "linux", agent_version: "9.0.0", online: true, update_available: true,
    current_release: { version: "9.1.0" }, update_report: { failed: "9.1.0", reason: "new agent did not connect within 90s — rolled back", log: "=== update\nrolling back" },
    jobs: [{ id: 4, batch_id: 2, state: "rolled_back", from_version: "9.0.0", to_version: "9.1.0", elapsed_s: 130, error: "the update helper rolled back",
      created_at: "2026-11-05T10:00:00Z", created_by: "admin@x", steps: [{ t: "2026-11-05T10:00:01Z", step: "sent", detail: "agent_update 9.1.0" }, { t: "2026-11-05T10:00:05Z", step: "installing", detail: "helper started" }],
      helper_log: "2026-11-05 10:00:05 === update to 9.1.0\n2026-11-05 10:01:35 no health marker after 90s — rolling back" }] }));
  api.post.mockImplementation(() => ok({ id: 9 }, "web-01 queued again (batch #5)"));
  wrap(<AgentUpdatePanel agentName="web-01" />);
  expect(await screen.findByText(/installed 9\.0\.0/)).toBeInTheDocument();
  expect(screen.getByText(/current Linux release 9\.1\.0 · update available/)).toBeInTheDocument();
  expect(screen.getByText("Rolled back")).toBeInTheDocument();
  expect(screen.getByText("2 min 10s")).toBeInTheDocument();
  expect(screen.getByRole("alert")).toHaveTextContent(/Last self-update of 9\.1\.0 rolled back:.*did not connect within 90s/);
  fireEvent.click(screen.getByRole("button", { name: "2 steps + helper log" }));
  expect(screen.getByText("helper started")).toBeInTheDocument();
  expect(screen.getByLabelText("Update helper log")).toHaveTextContent("no health marker after 90s");
  fireEvent.click(screen.getByRole("button", { name: /Retry upgrade/ }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/agent-updates/agents/web-01/retry", {}, expect.anything()));
  expect(await screen.findByRole("status")).toHaveTextContent("queued again");
});

test("full-view panel: never upgraded, no release", async () => {
  api.get.mockImplementation(() => ok({ agent_name: "w", os: "windows", agent_version: null, update_available: false, current_release: null, update_report: null, jobs: [] }));
  wrap(<AgentUpdatePanel agentName="w" />);
  expect(await screen.findByText(/version not reported \(agent older than 9\.1\)/)).toBeInTheDocument();
  expect(screen.getByText(/no Windows release on the server/)).toBeInTheDocument();
  expect(screen.getByText(/Never upgraded from the console/)).toBeInTheDocument();
  api.get.mockImplementation(() => fail(500, "boom"));
  wrap(<AgentUpdatePanel agentName="x" />);
  expect(await screen.findByRole("alert")).toHaveTextContent("boom");
});
