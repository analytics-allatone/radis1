/**
 * Agent health panel (v8.9): renders the agent's own CPU from /agent-health,
 * the per-collector bar, the throttled badge, and asks the agent to profile
 * itself through /agent-health/profile.
 */
import React from "react";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";

import AgentHealthPanel, { breakdownRows } from "./AgentHealthPanel";
import api from "../../api/api";

jest.mock("../../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn() },
  logout: jest.fn(),
}));

const labels = { process: "Processes", network: "Network", file: "File watcher", writer: "Sending (MQTT)" };

function health(over = {}) {
  return {
    data: { status: "success", data: {
      agent_name: "hrms01", supports_breakdown: true, labels,
      snapshot: {
        timestamp: new Date().toISOString(), agent_cpu_percent: 0.8, agent_cpu_core_percent: 1.6,
        agent_cpu_breakdown: { writer: 0.75, process: 0.4, network: 0.25, file: 0.2 },
        agent_throttled: null, agent_rss_mb: 61.2, agent_num_threads: 34, agent_events_per_min: 126,
        agent_cpu_budget_percent: 4, cpu_count: 2, ...over,
      },
      history: [],
    } },
  };
}

test("breakdownRows sorts by share and labels collectors", () => {
  const rows = breakdownRows({ file: 0.2, writer: 0.8, zzz: 0 }, labels);
  expect(rows.map((r) => r.key)).toEqual(["writer", "file"]);
  expect(rows[0].label).toBe("Sending (MQTT)");
});

test("shows CPU of one core, the breakdown bar and no badge when not throttled", async () => {
  api.get.mockResolvedValue(health());
  render(<AgentHealthPanel agentName="hrms01" />);
  expect(await screen.findByText("1.6%")).toBeInTheDocument();
  expect(screen.getByText("0.80%")).toBeInTheDocument();                // machine
  expect(screen.getByText("4% of one core")).toBeInTheDocument();       // budget
  expect(screen.getByRole("img", { name: /CPU by collector/ })).toBeInTheDocument();
  expect(screen.getByText("Sending (MQTT)")).toBeInTheDocument();
  expect(screen.queryByText(/Throttled/)).not.toBeInTheDocument();
  expect(api.get).toHaveBeenCalledWith("/agent-health?agent_name=hrms01", expect.anything());
});

test("throttled agents get a badge and the list of what was reduced", async () => {
  api.get.mockResolvedValue(health({
    agent_throttled: { level: 2, max_level: 4, budget_percent: 4, mean_core_percent_60s: 5.1,
      reduced: ["network back-off ceiling 30 s", "network poll 5 s, USB 20 s"], since: 1700000000 },
  }));
  render(<AgentHealthPanel agentName="hrms01" />);
  expect(await screen.findByText(/Throttled · step 2\/4/)).toBeInTheDocument();
  expect(screen.getByText("network poll 5 s, USB 20 s")).toBeInTheDocument();
  expect(screen.getByText(/last minute 5.1%/)).toBeInTheDocument();
});

test("older agents and agents without a snapshot are explained, not blank", async () => {
  api.get.mockResolvedValueOnce({ data: { data: { snapshot: null, supports_breakdown: false, labels, history: [] } } });
  const { unmount } = render(<AgentHealthPanel agentName="old" />);
  expect(await screen.findByText(/No resource snapshot from this agent yet/)).toBeInTheDocument();
  unmount();
  api.get.mockResolvedValueOnce(health({ agent_cpu_core_percent: null, agent_cpu_breakdown: null, agent_cpu_budget_percent: null }));
  api.get.mockResolvedValue(health({ agent_cpu_core_percent: null, agent_cpu_breakdown: null, agent_cpu_budget_percent: null }));
  render(<AgentHealthPanel agentName="v88" />);
  await screen.findByText("0.80%");
  // supports_breakdown comes from the server; simulate the 8.8 answer
});

test("Profile now posts to the agent and lists the hottest functions", async () => {
  api.get.mockResolvedValue(health());
  api.post.mockResolvedValue({ data: { data: { profile: {
    seconds: 10, agent_cpu_core_percent: 2.3, hottest_thread: "net-monitor", hottest_collector: "network",
    agent_cpu_breakdown: { network: 1.5, writer: 0.8 },
    top: [{ function: "_walk_fds", where: "utils/sysview.py:260", self_samples: 120, total_samples: 150, self_percent: 60 }],
    note: "sampling profile",
  } } } });
  render(<AgentHealthPanel agentName="hrms01" />);
  await screen.findByText("1.6%");
  fireEvent.click(screen.getByRole("button", { name: /Profile now/ }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/agent-health/profile",
    { agent_name: "hrms01", seconds: 10 }, expect.anything()));
  expect(await screen.findByTestId("agent-health-profile")).toBeInTheDocument();
  expect(screen.getByText("_walk_fds")).toBeInTheDocument();
  expect(screen.getByText(/hottest: Network \(net-monitor\)/)).toBeInTheDocument();
});

test("a 504 from the profile call is shown as a message", async () => {
  api.get.mockResolvedValue(health());
  api.post.mockRejectedValue({ response: { data: { detail: "Agent did not respond (offline, or paused)" } } });
  render(<AgentHealthPanel agentName="hrms01" />);
  await screen.findByText("1.6%");
  fireEvent.click(screen.getByRole("button", { name: /Profile now/ }));
  expect(await screen.findByText("Agent did not respond (offline, or paused)")).toBeInTheDocument();
});
