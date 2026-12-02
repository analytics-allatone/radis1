import React from "react";
import { render, screen, waitFor, fireEvent } from "@testing-library/react";

import api from "../api/api";
import BlockOptions, { blockBody, blockValid, DEFAULT_BLOCK, resetTargetsCache } from "./BlockOptions";
import IpDrillDown from "./IpDrillDown";
import SoftwareBlockDialog from "./SoftwareBlockDialog";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn() } }));
jest.mock("recharts", () => {
  const R = jest.requireActual("recharts");
  return { ...R, ResponsiveContainer: ({ children }) => <div style={{ width: 500, height: 200 }}>{children}</div> };
});

const TARGETS = { agents: [{ agent_name: "pc-1", host_name: "PC1", os: "windows", online: true },
  { agent_name: "srv-2", host_name: "srv", os: "linux", online: false }], groups: [{ group: "finance", agents: 1 }] };

const IP = {
  ip: "203.0.113.7", window_hours: 720, geo: { city: "Paris", country: "FR" }, blocked: true,
  block: { source: "manual", reason: "lab", created_by: "a", created_at: null }, denied_on_sites: [],
  endpoint: {
    entry: "203.0.113.7", direction: "outbound", scope: "agents", scope_groups: [], scope_agents: ["pc-1"], scope_label: "pc-1",
    blocked_at: "2026-10-30T10:00:00Z",
    enforcement: [{ agent_name: "pc-1", status: "error", note: "Windows Firewall is turned OFF on every profile", backend: "windows-firewall" }],
    summary: { targeted: 1, enforced: 0, error: 1 },
    attempts: { bucket_minutes: 5, total: { inbound: 0, outbound: 4 }, timeline: [{ t: "2026-10-30T10:05:00Z", inbound: 0, outbound: 4 }],
      by_agent: [{ agent_name: "pc-1", inbound: 0, outbound: 4 }],
      by_process: [{ agent_name: "pc-1", process_name: "chrome.exe", process_executable: "C:\\chrome.exe", direction: "outbound",
        attempts: 4, ports: [443], remote_ips: ["203.0.113.7"], user_name: "bob", last: "2026-10-30T10:05:00Z" }], recent: [] },
  },
  processes: [{ agent_name: "pc-1", process_name: "chrome.exe", process_executable: "C:\\Apps\\chrome.exe", direction: "outbound",
    events: 3, first_seen: null, last_seen: null, bytes_out: 1, bytes_in: 2, sha256: "ab".repeat(32), after_block: true, software_blocks: [] }],
  files: [], recent_connections: [], firewall: {}, waf_events: [], ai_flows: [],
};

beforeEach(() => {
  jest.clearAllMocks();
  resetTargetsCache();
  api.get.mockImplementation((url) => {
    if (url === "/response/endpoint") return Promise.resolve({ data: { data: TARGETS } });
    if (url.startsWith("/response/ip/")) return Promise.resolve({ data: { data: IP } });
    if (url === "/me") return Promise.resolve({ data: { data: { role: "admin" } } });
    return Promise.resolve({ data: { data: {} } });
  });
  api.post.mockImplementation((url) => {
    if (url === "/response/software/preview") {
      return Promise.resolve({ data: { data: { name: "lsass.exe", impact: { agents_seen: 1, agents_in_scope: 2, running_in_scope: 1,
        agents: [{ agent_name: "pc-1", paths: ["C:\\Windows\\System32\\lsass.exe"], process_events: 1, connections: 0, in_scope: true }] },
      safety: { agent: false, critical: ["lsass.exe is a system-critical program"] }, existing: [] } } });
    }
    return Promise.resolve({ data: { message: "done", data: {} } });
  });
});

test("blockBody and blockValid", () => {
  expect(blockBody({ ...DEFAULT_BLOCK, scope: "groups", scope_groups: ["finance"], scope_agents: ["x"] }))
    .toEqual({ direction: "both", scope: "groups", scope_groups: ["finance"], scope_agents: [] });
  expect(blockValid({ scope: "agents", scope_agents: [] })).toBe(false);
  expect(blockValid({ scope: "none" })).toBe(true);
});

test("BlockOptions picks direction, scope and specific agents", async () => {
  const onChange = jest.fn();
  const { rerender } = render(<BlockOptions value={DEFAULT_BLOCK} onChange={onChange} />);
  fireEvent.click(screen.getByRole("radio", { name: "Outbound" }));
  expect(onChange).toHaveBeenLastCalledWith(expect.objectContaining({ direction: "outbound" }));
  rerender(<BlockOptions value={{ ...DEFAULT_BLOCK, scope: "agents" }} onChange={onChange} />);
  fireEvent.click(await screen.findByRole("checkbox", { name: /pc-1/ }));
  expect(onChange).toHaveBeenLastCalledWith(expect.objectContaining({ scope: "agents", scope_agents: ["pc-1"] }));
});

test("IP drill-down shows enforcement errors, attempts by process and edits direction", async () => {
  render(<IpDrillDown ip="203.0.113.7" onClose={() => {}} />);
  expect(await screen.findByText(/Windows Firewall is turned OFF/)).toBeInTheDocument();
  expect(screen.getByText(/in 0 · out 4/)).toBeInTheDocument();
  expect(screen.getAllByText("chrome.exe").length).toBeGreaterThan(0);
  expect(screen.getByText("after block")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /Edit/ }));
  fireEvent.click(screen.getByRole("radio", { name: "Both" }));
  fireEvent.click(screen.getByRole("button", { name: "Apply changes" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/response/block",
    expect.objectContaining({ ip: "203.0.113.7", direction: "both", scope: "agents", scope_agents: ["pc-1"] }), expect.anything()));
});

test("IP drill-down unblock asks in the page first", async () => {
  render(<IpDrillDown ip="203.0.113.7" onClose={() => {}} />);
  fireEvent.click(await screen.findByRole("button", { name: /Unblock/ }));
  expect(api.post).not.toHaveBeenCalledWith("/response/unblock", expect.anything(), expect.anything());
  fireEvent.click(screen.getByRole("button", { name: "Apply unblock" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/response/unblock", { ip: "203.0.113.7" }, expect.anything()));
});

test("Block software from a process card prefills identity and blocks only this IP", async () => {
  render(<IpDrillDown ip="203.0.113.7" onClose={() => {}} />);
  fireEvent.click(await screen.findByRole("button", { name: /Block software/ }));
  expect(await screen.findByLabelText("Path")).toHaveValue("C:\\Apps\\chrome.exe");
  fireEvent.click(screen.getByRole("radio", { name: /Only 203.0.113.7/ }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/response/software/preview", expect.anything(), expect.anything()));
});

test("software dialog refuses critical programs until an admin types the name", async () => {
  render(<SoftwareBlockDialog initial={{ name: "lsass.exe", path: "C:\\Windows\\System32\\lsass.exe" }} onClose={() => {}} />);
  expect(await screen.findByText(/Refused by the safety check/)).toBeInTheDocument();
  const apply = screen.getByRole("button", { name: /Apply block/ });
  expect(apply).toBeDisabled();
  fireEvent.click(screen.getByRole("checkbox", { name: /override the safety check/ }));
  fireEvent.change(screen.getByLabelText(/Type/), { target: { value: "lsass.exe" } });
  await waitFor(() => expect(apply).not.toBeDisabled());
  fireEvent.click(apply);
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/response/software/block",
    expect.objectContaining({ allow_critical: true, confirm: "lsass.exe", block_network: true }), expect.anything()));
});

test("software dialog blocks Chrome by file name alone (any folder, any version)", async () => {
  api.post.mockImplementation((url) => {
    if (url === "/response/software/preview") {
      return Promise.resolve({ data: { data: { name: "chrome.exe", impact: { agents_seen: 2, agents_in_scope: 2, running_in_scope: 2,
        agents: [{ agent_name: "pc-1", paths: ["C:\\Users\\a\\AppData\\Local\\Google\\Chrome\\Application\\chrome.exe"],
          process_events: 4, connections: 9, in_scope: true }] }, safety: { agent: false, critical: [] }, existing: [] } } });
    }
    return Promise.resolve({ data: { message: "done", data: {} } });
  });
  render(<SoftwareBlockDialog initial={{}} onClose={() => {}} />);
  fireEvent.change(screen.getByLabelText("Name"), { target: { value: "chrome.exe" } });
  const match = screen.getByRole("checkbox", { name: /Match every program named/ });
  expect(match).toBeChecked();
  expect(match).toBeDisabled();                               // a name alone always matches by name
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/response/software/preview",
    expect.objectContaining({ name: "chrome.exe", match_name: true }), expect.anything()));
  fireEvent.click(screen.getByRole("checkbox", { name: /Running it/ }));
  const apply = screen.getByRole("button", { name: /Apply block/ });
  await waitFor(() => expect(apply).not.toBeDisabled());
  fireEvent.click(apply);
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/response/software/block",
    expect.objectContaining({ name: "chrome.exe", match_name: true, block_run: true, block_by_name: true }), expect.anything()));
});
