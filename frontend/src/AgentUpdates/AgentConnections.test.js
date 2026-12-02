import React from "react";
import { render, screen, waitFor, fireEvent, within } from "@testing-library/react";
import AgentConnections from "./AgentConnections";
import api from "../api/api";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn() } }));

const agents = [
  { agent_name: "web-01", host_name: "web-01", os: "Linux", agent_version: "9.26.0", online: true, transport: "plain", can_switch: true, last_seen_at: "2026-11-28T10:00:00+00:00" },
  { agent_name: "db-01", host_name: "db-01", os: "Linux", agent_version: "9.25.2", online: true, transport: null, can_switch: false, last_seen_at: null },
  { agent_name: "pc-07", host_name: "PC-07", os: "Windows", agent_version: "9.26.0", online: true, transport: "tls", can_switch: true, last_seen_at: null },
];
const on = { enabled: true, port: 8883, plain_port: 1883, ca_present: true, problem: null, min_agent_version: "9.26.0",
  certificate: { found: true, names: ["radis.example.com", "sentinelmqtt", "127.0.0.1"], not_after: "2029-03-02T12:00:00+00:00", error: null },
  agents, counts: { total: 3, encrypted: 1, plain: 1, unknown: 1, online_not_encrypted: 2, need_update: 1 } };
const reply = (data) => Promise.resolve({ data: { data } });

beforeEach(() => { api.get.mockReset(); api.post.mockReset(); });

test("off: says how to switch encryption on and offers no switch", async () => {
  api.get.mockReturnValue(reply({ ...on, enabled: false, certificate: { found: false, names: [], error: "no MQTT TLS listener" } }));
  render(<AgentConnections />);
  expect(await screen.findByText(/Encryption is not switched on/)).toBeInTheDocument();
  expect(screen.getByText("bash agent-tls.sh enable ADDRESS")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: /Switch all to encrypted/ })).toBeDisabled();
});

test("on: counts, certificate names without the internal ones, and why an old agent cannot be switched", async () => {
  api.get.mockReturnValue(reply(on));
  render(<AgentConnections />);
  expect(await screen.findByText(/1 encrypted/)).toBeInTheDocument();
  expect(screen.getByText("radis.example.com")).toBeInTheDocument();
  expect(screen.queryByText(/sentinelmqtt/)).not.toBeInTheDocument();
  const old = screen.getByText("db-01").closest("tr");
  expect(within(old).getByText("Update to 9.26.0 first")).toBeInTheDocument();
  expect(within(old).getByText("Not reported")).toBeInTheDocument();
  expect(within(screen.getByText("pc-07").closest("tr")).getByText(/^Encrypted$/)).toBeInTheDocument();
});

test("switch all asks first, sends only agents that can switch, and shows a refusal in the agent's row", async () => {
  api.get.mockReturnValue(reply(on));
  api.post.mockReturnValue(reply({ sent: 1, ok: 0, failed: 1, results: [{ agent_name: "web-01", ok: false, changed: false, error: "trial connection to 10.0.0.5:8883 failed - nothing was changed." }] }));
  render(<AgentConnections />);
  await screen.findByText(/1 encrypted/);
  fireEvent.click(screen.getByRole("button", { name: /Switch all to encrypted/ }));
  expect(api.post).not.toHaveBeenCalled();
  const dlg = screen.getByRole("alertdialog");
  expect(dlg).toHaveTextContent("Switch 1 online agent");
  fireEvent.click(within(dlg).getByRole("button", { name: "Switch to encrypted" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/agent-updates/transport/switch", { agents: ["web-01"], encrypted: true }, expect.anything()));
  expect(await screen.findByText(/trial connection to 10.0.0.5:8883 failed/)).toBeInTheDocument();
  expect(screen.getByRole("status")).toHaveTextContent("0 of 1 agent switched");
});

test("switching back needs a confirmation that names the risk", async () => {
  api.get.mockReturnValue(reply(on));
  api.post.mockReturnValue(reply({ sent: 1, ok: 1, failed: 0, results: [{ agent_name: "pc-07", ok: true, changed: true, error: null }] }));
  render(<AgentConnections />);
  fireEvent.click(await screen.findByRole("button", { name: "Switch back" }));
  const dlg = screen.getByRole("alertdialog");
  expect(dlg).toHaveTextContent("WITHOUT encryption");
  fireEvent.click(within(dlg).getByRole("button", { name: "Cancel" }));
  expect(api.post).not.toHaveBeenCalled();
});
