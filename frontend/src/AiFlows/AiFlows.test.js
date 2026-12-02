/** AI & Data Flows v8.7: staged catalog policy, Workstations enforcement, Software flow. */
import React from "react";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";

import AiFlowsPage from "./AiFlowsPage";
import Workstations, { syncLabel } from "./Workstations";
import SoftwareFlow, { layout } from "./SoftwareFlow";
import api from "../api/api";

jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), patch: jest.fn(), put: jest.fn(), delete: jest.fn() },
}));

const CATALOG = [
  { id: 1, name: "OpenAI API", vendor: "OpenAI", category: "llm_api", domains: ["openai.com"], sanctioned: false, policy: "monitor" },
  { id: 2, name: "Azure OpenAI", vendor: "Microsoft", category: "llm_api", domains: ["openai.azure.com"], sanctioned: true, policy: "allow" },
];
const WS = { workstations: [
  { agent_name: "pc01", host_name: "FIN-PC-01", os: "windows", is_active: true, mode: "enforce", version: 3, applied_version: 3, in_sync: true,
    applied_detail: { rules: 4, backend: "windows-firewall" }, blocked_providers: ["OpenAI API"], overrides: 1, allowed_processes: [], blocked: 7, observed: 0, ai_routes: 2 },
  { agent_name: "pc02", host_name: "HR-PC-02", os: "windows", is_active: false, mode: "observe", version: 0, applied_version: null, in_sync: null,
    applied_detail: {}, blocked_providers: [], overrides: 0, allowed_processes: [], blocked: 0, observed: 3, ai_routes: 1 },
], enforcing: 1 };
const DETAIL = { agent_name: "pc01", mode: "enforce", version: 3, allowed_processes: [], rules: [], blocked_providers: ["OpenAI API"],
  overrides_map: { "OpenAI API": "block" }, applied_version: 3, applied_detail: { rules: 4, backend: "windows-firewall" }, recent: [
    { id: 1, timestamp: "2026-10-29T06:00:00Z", process_name: "chrome.exe", user_name: "naresh", provider_name: "OpenAI API", remote_ip: "104.18.1.1", action: "blocked" }] };
const FLOW = { workstations: [{ agent_name: "pc01", mode: "enforce",
  nodes: [{ id: "prog:chrome.exe", kind: "program", label: "chrome.exe", edges: 2 }, { id: "prog:excel.exe", kind: "program", label: "excel.exe", edges: 1 },
    { id: "ai:OpenAI API", kind: "ai", label: "OpenAI API", policy: "block", blocked: true, sanctioned: false },
    { id: "store:postgresql:hr-db", kind: "datastore", label: "hr-db", engine: "postgresql", host: "10.0.0.5", port: 5432 },
    { id: "host:8.8.8.8", kind: "external", label: "8.8.8.8", port: 443 }],
  edges: [{ source: "prog:chrome.exe", target: "ai:OpenAI API", hits: 40, bytes_out: 2048, kind: "ai" },
    { source: "prog:chrome.exe", target: "host:8.8.8.8", hits: 5, bytes_out: 100, kind: "external" },
    { source: "prog:excel.exe", target: "store:postgresql:hr-db", hits: 12, bytes_out: 0, kind: "datastore" }],
  counts: { programs: 2, ai: 1, datastores: 1, external: 1 } }] };

beforeEach(() => {
  jest.clearAllMocks();
  api.get.mockImplementation((url) => Promise.resolve({ data: { data:
    url === "/aiflows/overview" ? { kpis: {}, shadow_routes: [], providers: [] } : url === "/aiflows/providers" ? CATALOG
    : url === "/aiflows/data-access" ? { nodes: [], edges: [] } : url === "/aiflows/workstations" ? WS
    : url.startsWith("/aiflows/workstations/") ? DETAIL : url === "/aiflows/blocks" ? { events: [], by_provider: [], by_process: [] }
    : url === "/aiflows/software-flow" ? FLOW : [] } }));
});

test("catalog policy edits are staged and saved together", async () => {
  render(<AiFlowsPage />);
  const sel = await screen.findByRole("combobox", { name: "Policy for OpenAI API" });
  fireEvent.change(sel, { target: { value: "block" } });
  expect(api.patch).not.toHaveBeenCalled();
  expect(screen.getByText("1 unsaved change")).toBeInTheDocument();
  api.patch.mockResolvedValue({ data: {} });
  fireEvent.click(screen.getByRole("button", { name: /Save & apply/ }));
  await waitFor(() => expect(api.patch).toHaveBeenCalledWith("/aiflows/providers/1", { sanctioned: false, policy: "block" }, expect.anything()));
});

test("syncLabel explains the enforcement state", () => {
  expect(syncLabel(WS.workstations[0]).text).toMatch(/enforcing v3 · 4 firewall rules/);
  expect(syncLabel(WS.workstations[1]).text).toBe("observing");
  expect(syncLabel({ ...WS.workstations[0], in_sync: false, applied_version: 2 }).text).toMatch(/pending/);
  expect(syncLabel({ ...WS.workstations[0], is_active: false, in_sync: false }).text).toMatch(/offline/);
  expect(syncLabel({ ...WS.workstations[0], applied_detail: { error: "Windows Firewall is turned OFF" } }).text).toMatch(/Firewall is turned OFF/);
});

test("Workstations: switch a machine to Enforce and edit its policy with Apply", async () => {
  render(<Workstations catalog={CATALOG} hours={24} />);
  expect(await screen.findByText("pc01")).toBeInTheDocument();
  api.put.mockResolvedValue({ data: { message: "policy v1 applied on pc02 (2 firewall rule(s))" } });
  const grp = screen.getByRole("group", { name: "Mode for pc02" });
  fireEvent.click(within(grp).getByRole("button", { name: "Enforce" }));
  await waitFor(() => expect(api.put).toHaveBeenCalledWith("/aiflows/workstations/pc02", { mode: "enforce", push: true }, expect.anything()));

  fireEvent.click(screen.getAllByRole("button", { name: "Policy" })[0]);
  const dlg = await screen.findByRole("dialog", { name: "AI policy for pc01" });
  await within(dlg).findByText("chrome.exe → OpenAI API (104.18.1.1)");
  expect(within(dlg).getByRole("button", { name: "Apply to workstation" })).toBeDisabled();
  fireEvent.change(within(dlg).getByRole("combobox", { name: "Azure OpenAI on pc01" }), { target: { value: "block" } });
  expect(within(dlg).getByText("Unsaved changes")).toBeInTheDocument();
  api.put.mockClear();
  fireEvent.click(within(dlg).getByRole("button", { name: "Apply to workstation" }));
  await waitFor(() => expect(api.put).toHaveBeenCalledWith("/aiflows/workstations/pc01",
    expect.objectContaining({ mode: "enforce", overrides: { "OpenAI API": "block", "Azure OpenAI": "block" }, push: true }), expect.anything()));
});

test("Software flow: layout places programs left and groups targets right; click highlights", async () => {
  const L = layout(FLOW.workstations[0].nodes, FLOW.workstations[0].edges);
  expect(L.programs.map((p) => p.label)).toEqual(["chrome.exe", "excel.exe"]);
  expect(L.pos["prog:chrome.exe"].side).toBe("left");
  expect(L.pos["ai:OpenAI API"].y).toBeLessThan(L.pos["store:postgresql:hr-db"].y);

  render(<SoftwareFlow hours={24} agents={["pc01", "pc02"]} />);
  expect(await screen.findByRole("img", { name: "Software flow for pc01" })).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "chrome.exe" }));
  // eslint-disable-next-line testing-library/no-node-access -- the detail box has no role; its <b> label is the handle
  const detail = screen.getByText("chrome.exe", { selector: "b" }).parentElement;
  expect(within(detail).getByText(/40 connections/)).toBeInTheDocument();
  expect(within(detail).queryByText(/12 connections/)).toBeNull();     // excel's edge is not in chrome's detail
});

test("v8.8: overview explains how routes were matched and observed data-store connections", async () => {
  const OV = { kpis: { providers_seen: 1 }, providers: [],
    sources: { provider_ips: 41, resolved_at: new Date().toISOString(), agents_with_connections: 3, agents_with_dns: 1, unresolved_domains: [] },
    shadow_routes: [{ id: 9, agent_name: "pc01", process_name: "python3", provider_name: "Anthropic API", category: "llm_api",
      remote_host: "api.anthropic.com", remote_port: 443, hits: 4, bytes_out: 0, status: "new", matched_by: "ip",
      match_detail: "160.79.104.10 is an address of api.anthropic.com", first_seen: new Date().toISOString(), last_seen: new Date().toISOString() }] };
  const ACCESS = { nodes: [{ id: "agent:pc01", kind: "workload", label: "pc01" },
    { id: "store:postgresql:10.0.0.9:5432", kind: "datastore", label: "db01.bank.in:5432", engine: "postgresql" }],
    edges: [{ source: "agent:pc01", target: "store:postgresql:10.0.0.9:5432", engine: "postgresql", host: "db01.bank.in",
      port: 5432, active: true, observed: true, hits: 12, processes: ["psql"], last_seen: new Date().toISOString() }] };
  api.get.mockImplementation((url) => Promise.resolve({ data: { data:
    url === "/aiflows/overview" ? OV : url === "/aiflows/providers" ? [{ ...CATALOG[0], resolved_ips: 3 }]
    : url === "/aiflows/data-access" ? ACCESS : url === "/aiflows/workstations" ? WS : [] } }));
  render(<AiFlowsPage />);
  expect(await screen.findByText(/matched by IP the server resolved for the provider/)).toBeInTheDocument();
  expect(screen.getByText("41")).toBeInTheDocument();
  expect(screen.getByText("db01.bank.in:5432")).toBeInTheDocument();
  expect(screen.getByText("3 IPs resolved")).toBeInTheDocument();
  expect(api.get).toHaveBeenCalledWith("/aiflows/data-access", expect.objectContaining({ params: { hours: 24 } }));
});
