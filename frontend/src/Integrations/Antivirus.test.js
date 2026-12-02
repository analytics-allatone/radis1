import React from "react";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

import Antivirus from "./Antivirus";
import AgentAvPanel from "./AgentAvPanel";
import api from "../api/api";

jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), patch: jest.fn(), delete: jest.fn(), put: jest.fn() },
  getCookie: jest.fn(),
}));
jest.mock("../hooks/useMe", () => ({ __esModule: true, default: () => ({ role: "admin" }) }));

const VENDORS = [
  { vendor: "mde", label: "Microsoft Defender for Endpoint", family: "Microsoft", summary: "Cloud API", needs: "an Entra app", docs: "https://learn.microsoft.com/x",
    fields: [{ key: "tenant_id", label: "Entra tenant ID", secret: false }, { key: "client_id", label: "Application (client) ID", secret: false },
             { key: "client_secret", label: "Client secret", secret: true }],
    options: [{ key: "base_url", label: "API base URL", type: "text", default: "https://api.security.microsoft.com" },
              { key: "isolation_type", label: "Isolation type", type: "select", choices: ["Full", "Selective"], default: "Full" }],
    caps: ["detections", "block_hash", "isolate"], unsupported: { exclusions: "exclusions are Intune policy" } },
  { vendor: "kaspersky", label: "Kaspersky Security Center", family: "Kaspersky", summary: "KSC", needs: "a KSC user", docs: "https://support.kaspersky.com/x",
    fields: [{ key: "username", label: "KSC user", secret: false }, { key: "password", label: "Password", secret: true }],
    options: [{ key: "base_url", label: "KSC URL", type: "text", default: "" }], caps: ["detections", "hosts"],
    unsupported: { block_hash: "no block list call in the Open API" } },
];
const CONNECTORS = [
  { id: 1, vendor: "mde", label: "Microsoft Defender for Endpoint", name: "MDE prod", config: { push_blocks: true, sync_minutes: 10 }, credential_hint: "…e123",
    enabled: true, caps: ["detections", "block_hash", "isolate", "hosts"], unsupported: { exclusions: "exclusions are Intune policy" },
    last_test: "2026-11-04T08:00:00Z", last_test_ok: true, last_sync: "2026-11-04T08:05:00Z", last_sync_count: 3, error: null, detections: 12, state: "ok" },
  { id: 2, vendor: "kaspersky", label: "Kaspersky Security Center", name: "KSC HQ", config: { push_blocks: false, sync_minutes: 30 }, credential_hint: "set",
    enabled: true, caps: ["detections", "hosts"], unsupported: { block_hash: "no block list call in the Open API" },
    last_test: "2026-11-04T07:00:00Z", last_test_ok: false, last_sync: null, last_sync_count: 0, error: "KSC login: HTTP 401 — authentication failed", detections: 0, state: "error" },
];
const DETS = { items: [
  { id: 9, connector_id: 1, vendor: "mde", vendor_label: "Microsoft Defender for Endpoint", host: "ws-01.corp.local", agent_name: "ws-01-agent", user: "bob",
    file: "C:\\Users\\bob\\foo.ps1", hash: "a".repeat(64), threat: "Trojan:PowerShell/Foo", severity: 4, action: "Execution", status: "New", ts: "2026-11-04T07:55:00Z" },
], total: 1, page: 1, page_size: 50, pages: 1, by_severity: { 4: 1 } };

function mockGet(overrides = {}) {
  api.get.mockImplementation((url) => {
    if (url === "/av/vendors") return Promise.resolve({ data: { data: VENDORS } });
    if (url === "/av/connectors") return Promise.resolve({ data: { data: overrides.connectors ?? CONNECTORS } });
    if (url === "/av/hosts/map") return Promise.resolve({ data: { data: overrides.maps ?? [] } });
    if (url === "/av/detections") return Promise.resolve({ data: { data: overrides.dets ?? DETS } });
    if (url === "/get-agents") return Promise.resolve({ data: { data: { agents: [{ agent_name: "ws-01-agent", os: "Windows 11" }] } } });
    if (url.startsWith("/av/connectors/1/hosts")) return Promise.resolve({ data: { data: { hosts: [
      { id: "m-1", hostname: "ws-01.corp.local", mac: null, ips: ["10.0.0.5"], os: "Windows11", last_seen: "2026-11-04T08:00:00Z", isolated: false, agent_name: "ws-01-agent", mapped: false },
      { id: "m-2", hostname: "finance-pc", mac: null, ips: [], os: "Windows10", last_seen: null, isolated: false, agent_name: null, mapped: false },
    ], agents: ["ws-01-agent", "fin-agent"] } } });
    return Promise.reject(new Error(`unexpected GET ${url}`));
  });
}

beforeEach(() => { jest.clearAllMocks(); });

test("cards show state, capabilities, unsupported reasons and the error; detections table with filters", async () => {
  mockGet();
  render(<MemoryRouter><Antivirus /></MemoryRouter>);
  const mde = await screen.findByTestId("av-connector-1");
  expect(within(mde).getByText("MDE prod")).toBeInTheDocument();
  expect(within(mde).getByText("Healthy")).toBeInTheDocument();
  expect(within(mde).getByText("block hash")).toBeInTheDocument();
  expect(within(mde).getByText("12")).toBeInTheDocument();
  const ksc = screen.getByTestId("av-connector-2");
  expect(within(ksc).getByRole("alert")).toHaveTextContent("401");
  expect(within(ksc).getByText("Failing")).toBeInTheDocument();
  fireEvent.click(within(ksc).getByRole("button", { name: /what this vendor cannot do/ }));
  expect(within(ksc).getByText(/no block list call/)).toBeInTheDocument();
  // detections
  expect(screen.getByText("Trojan:PowerShell/Foo")).toBeInTheDocument();
  expect(screen.getByText(/agent ws-01-agent/)).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Minimum severity"), { target: { value: "5" } });
  await waitFor(() => expect(api.get).toHaveBeenCalledWith("/av/detections", expect.objectContaining({ params: expect.objectContaining({ severity: "5" }) })));
});

test("empty state tells what to add; the add drawer has vendor fields, secrets as password inputs and explicit Save / Cancel", async () => {
  mockGet({ connectors: [], dets: { items: [], total: 0, page: 1, page_size: 50, pages: 1, by_severity: {} } });
  api.post.mockResolvedValue({ data: { message: "MDE saved — press Test", data: {} } });
  render(<MemoryRouter><Antivirus /></MemoryRouter>);
  expect(await screen.findByText(/No antivirus connected yet/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /Add connector/ }));
  const dlg = await screen.findByRole("dialog");
  expect(within(dlg).getByLabelText("Client secret")).toHaveAttribute("type", "password");
  expect(within(dlg).getByText(/an Entra app/)).toBeInTheDocument();
  fireEvent.change(within(dlg).getByLabelText("Name"), { target: { value: "MDE prod" } });
  fireEvent.change(within(dlg).getByLabelText("Entra tenant ID"), { target: { value: "t" } });
  fireEvent.change(within(dlg).getByLabelText("Application (client) ID"), { target: { value: "app" } });
  fireEvent.change(within(dlg).getByLabelText("Client secret"), { target: { value: "s3cret" } });
  fireEvent.change(within(dlg).getByLabelText("Isolation type"), { target: { value: "Selective" } });
  expect(within(dlg).getByRole("button", { name: "Cancel" })).toBeInTheDocument();
  fireEvent.click(within(dlg).getByRole("button", { name: "Save connector" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/av/connectors", expect.objectContaining({
    vendor: "mde", name: "MDE prod", credentials: { tenant_id: "t", client_id: "app", client_secret: "s3cret" },
    config: expect.objectContaining({ isolation_type: "Selective", push_blocks: true }),
  }), expect.anything()));
  expect(await screen.findByRole("status")).toHaveTextContent("press Test");
});

test("Testing and syncing call the API; Delete needs an in-page confirmation", async () => {
  mockGet();
  api.post.mockResolvedValue({ data: { message: "authenticated; 1 host", data: {} } });
  api.delete.mockResolvedValue({ data: { message: "MDE prod removed", data: {} } });
  render(<MemoryRouter><Antivirus /></MemoryRouter>);
  const mde = await screen.findByTestId("av-connector-1");
  fireEvent.click(within(mde).getByRole("button", { name: "Test MDE prod" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/av/connectors/1/test", {}, expect.anything()));
  expect(await screen.findByRole("status")).toHaveTextContent("authenticated; 1 host");
  await waitFor(() => expect(within(mde).getByRole("button", { name: "Sync MDE prod" })).toBeEnabled());
  fireEvent.click(within(mde).getByRole("button", { name: "Sync MDE prod" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/av/connectors/1/sync", {}, expect.anything()));
  await waitFor(() => expect(within(mde).getByRole("button", { name: "Delete MDE prod" })).toBeEnabled());
  fireEvent.click(within(mde).getByRole("button", { name: "Delete MDE prod" }));
  expect(api.delete).not.toHaveBeenCalled();
  expect(within(mde).getByText(/Indicators already at the vendor stay there/)).toBeInTheDocument();
  fireEvent.click(within(mde).getByRole("button", { name: "Cancel" }));
  expect(within(mde).queryByText(/stay there/)).not.toBeInTheDocument();
  fireEvent.click(within(mde).getByRole("button", { name: "Delete MDE prod" }));
  fireEvent.click(within(mde).getByRole("button", { name: "Confirm delete MDE prod" }));
  await waitFor(() => expect(api.delete).toHaveBeenCalledWith("/av/connectors/1", expect.anything()));
});

test("host mapping lists the vendor hosts with their match and saves a manual map", async () => {
  mockGet();
  api.put.mockResolvedValue({ data: { message: "finance-pc → fin-agent", data: {} } });
  render(<MemoryRouter><Antivirus /></MemoryRouter>);
  await screen.findByTestId("av-connector-1");
  fireEvent.change(screen.getByLabelText("Connector"), { target: { value: "1" } });
  expect(await screen.findByText("finance-pc")).toBeInTheDocument();
  expect(screen.getByText("no match")).toBeInTheDocument();
  expect(screen.getByText(/\(auto\)/)).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Map finance-pc to agent"), { target: { value: "fin-agent" } });
  const row = screen.getByRole("row", { name: /finance-pc/ });
  fireEvent.click(within(row).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.put).toHaveBeenCalledWith("/av/hosts/map", { connector_id: 1, av_host_id: "m-2", av_hostname: "finance-pc", agent_name: "fin-agent" }, expect.anything()));
});

test("agent panel: isolate needs an in-page confirmation, scan is direct; nothing rendered without coverage", async () => {
  api.get.mockResolvedValue({ data: { data: { agent_name: "ws-01-agent", connectors: [
    { id: 1, name: "MDE prod", vendor: "mde", label: "Microsoft Defender for Endpoint", caps: ["detections", "isolate", "scan"], match: "hostname / MAC", mapped: false }],
    detections: [{ id: 9, threat: "Trojan:PowerShell/Foo", severity: 4, file: "C:\\x.ps1", action: "Execution", status: "New", ts: "2026-11-04T07:55:00Z", vendor_label: "MDE" }] } } });
  api.post.mockResolvedValue({ data: { message: "MDE prod: isolation requested", data: {} } });
  render(<AgentAvPanel agentName="ws-01-agent" />);
  expect(await screen.findByText("MDE prod")).toBeInTheDocument();
  expect(screen.getByText("Trojan:PowerShell/Foo")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Isolate host via MDE prod" }));
  expect(api.post).not.toHaveBeenCalled();
  expect(screen.getByText(/loses every network connection/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Confirm isolate via MDE prod" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/av/connectors/1/isolate", { agent_name: "ws-01-agent", confirm: true, release: false }, expect.anything()));
  expect(await screen.findByRole("status")).toHaveTextContent("isolation requested");
  fireEvent.click(screen.getByRole("button", { name: "Scan via MDE prod" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/av/connectors/1/scan", { agent_name: "ws-01-agent" }, expect.anything()));

  api.get.mockResolvedValue({ data: { data: { agent_name: "lx-01", connectors: [], detections: [] } } });
  render(<AgentAvPanel agentName="lx-01" />);
  await waitFor(() => expect(api.get).toHaveBeenCalledWith("/av/agent/lx-01", expect.anything()));
  expect(screen.getAllByTestId("agent-av")).toHaveLength(1);              // only the first panel rendered
});
