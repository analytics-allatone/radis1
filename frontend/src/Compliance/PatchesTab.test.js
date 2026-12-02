/** Compliance → Patches (v9.1): tiles, per-agent table, drawer with the lists, Scan now, builds editor. */
import React from "react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";

import PatchesTab from "./PatchesTab";
import CompliancePage from "./CompliancePage";
import AgentPatchCard from "./AgentPatchCard";
import api from "../api/api";
import { setMe } from "../hooks/useMe";

jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), delete: jest.fn() },
}));
jest.mock("recharts", () => {
  const Stub = ({ children }) => <div>{children}</div>;
  return { BarChart: Stub, Bar: Stub, LineChart: Stub, Line: Stub, XAxis: Stub, YAxis: Stub, Tooltip: Stub, Legend: Stub, ResponsiveContainer: Stub, CartesianGrid: Stub };
});

const INV = {
  agent_name: "fin-pc-01", os_family: "windows", os_name: "Microsoft Windows 11 Pro", os_version: "24H2", os_build: "26100.4652",
  installed_count: 212, pending_total: 3, pending_security: 2, pending_critical: 1, last_install_at: "2026-10-01T00:00:00Z", last_install_age_days: 33,
  reboot_pending: true, reboot_since: "2026-10-25T00:00:00Z", reboot_days: 9, kernel_running: null, kernel_installed: null,
  scanned_at: "2026-11-03T06:00:00Z", received_at: "2026-11-03T06:00:05Z", scan_age_hours: 5.5, agent_version: "9.1.0",
  detail: { defender: { signature_version: "1.431.0.0", signature_age_days: 1 }, sources: { pending: "Microsoft.Update.Searcher" }, reboot_detail: "wu" },
  errors: {}, build: { status: "behind", latest: "26100.4770", behind_by: 118, label: "Windows 11 24H2", latest_kb: "KB5065426" },
};
const FLEET = {
  summary: { agents: 3, with_inventory: 2, without_inventory: ["hr-pc-02"], pending_security_agents: 1, pending_security_total: 2, overdue_agents: 1,
    overdue_days: 30, reboot_pending_agents: 1, reboot_overdue_agents: 1, reboot_days: 7, unknown_pending_agents: 0, behind_build_agents: 1,
    last_scan_at: "2026-11-03T06:00:05Z", oldest_scan_at: "2026-11-02T06:00:05Z", by_os: { windows: { agents: 1 }, linux: { agents: 1 } } },
  agents: [
    { agent_name: "fin-pc-01", host_name: "FIN-PC-01", status: "active", inventory: INV, overdue_security: 1 },
    { agent_name: "hr-pc-02", host_name: "HR-PC-02", status: "disconnected", inventory: null, overdue_security: null },
    { agent_name: "web-01", host_name: "web-01", status: "active", overdue_security: 0,
      inventory: { ...INV, agent_name: "web-01", os_family: "linux", os_name: "Oracle Linux 9.4", os_build: "5.14.0-503.14.1.el9_5.x86_64", pending_total: 4, pending_security: 0, pending_critical: 0,
        reboot_pending: false, reboot_days: null, kernel_running: "5.14.0-503.14.1.el9_5.x86_64", kernel_installed: "5.14.0-503.16.1.el9_5.x86_64", build: { status: "n/a" }, detail: {} } },
  ],
};
const DETAIL = { ...INV, counts: { installed: 212, pending: 3 },
  items: [{ id: 1, kind: "pending", item_id: "KB5070000", title: "2026-11 Cumulative Update (KB5070000)", severity: "critical", date: "2026-09-20T00:00:00Z", age_days: 44, source: "Microsoft.Update.Searcher", msrc_severity: "critical" },
    { id: 2, kind: "pending", item_id: "", title: "Intel display driver", severity: "driver", date: null, first_seen: "2026-11-01T00:00:00Z", age_days: 2, source: "Microsoft.Update.Searcher" }] };

function mockApi() {
  api.get.mockImplementation((url) => {
    if (url === "/compliance/patches") return Promise.resolve({ data: { data: FLEET } });
    if (url === "/compliance/patches/builds") return Promise.resolve({ data: { data: [] } });
    if (url.startsWith("/compliance/patches/fin-pc-01")) return Promise.resolve({ data: { data: DETAIL } });
    if (url.startsWith("/compliance/patches/hr-pc-02")) return Promise.reject({ response: { status: 404, data: { detail: "no patch inventory" } } });
    if (url === "/me") return Promise.resolve({ data: { data: { role: "super_admin" } } });
    return Promise.resolve({ data: { data: null } });
  });
}

beforeEach(() => { jest.clearAllMocks(); mockApi(); setMe({ role: "super_admin", email: "a@b" }); });

const ui = (path = "/app/compliance/patches") => render(
  <MemoryRouter initialEntries={[path]}>
    <Routes><Route path="/app/compliance/:tab" element={<PatchesTab />} /></Routes>
  </MemoryRouter>);

test("tiles and the per-agent table come from /compliance/patches; agents without inventory are explained", async () => {
  ui();
  expect(await screen.findByText("Overdue (> 30 d)")).toBeInTheDocument();
  const table = screen.getByRole("table", { name: "Patch level per agent" });
  const rows = within(table).getAllByRole("row").slice(1);
  expect(rows).toHaveLength(3);
  expect(within(rows[0]).getByText("fin-pc-01")).toBeInTheDocument();          // critical first
  expect(within(rows[0]).getByText(/behind by 118 \(latest 26100.4770\)/)).toBeInTheDocument();
  expect(within(rows[0]).getByText("1 critical · 2 security · reboot pending 9 d · build behind by 118")).toBeInTheDocument();
  expect(within(rows[1]).getByText(/kernel 5.14.0-503.16.1.el9_5.x86_64 installed/)).toBeInTheDocument();
  expect(within(rows[2]).getByText(/No patch inventory yet/)).toBeInTheDocument();
  expect(screen.getByText(/missing: hr-pc-02/)).toBeInTheDocument();
});

test("filters narrow the table and the drawer shows the lists, Scan now and CSV", async () => {
  ui();
  await screen.findByText("Overdue (> 30 d)");
  fireEvent.change(screen.getByLabelText("Filter by state"), { target: { value: "reboot" } });
  await waitFor(() => expect(within(screen.getByRole("table", { name: "Patch level per agent" })).getAllByRole("row")).toHaveLength(2));
  fireEvent.change(screen.getByLabelText("Filter by state"), { target: { value: "" } });
  fireEvent.click(await screen.findByText("fin-pc-01"));
  const drawer = await screen.findByRole("dialog");
  expect(await within(drawer).findByText("2026-11 Cumulative Update (KB5070000)")).toBeInTheDocument();
  expect(within(drawer).getAllByText(/behind by 118/).length).toBeGreaterThan(0);
  expect(within(drawer).getByText(/first seen/)).toBeInTheDocument();          // Linux-style item with no release date
  expect(api.get).toHaveBeenCalledWith("/compliance/patches/fin-pc-01", expect.objectContaining({ params: { kind: "pending" } }));
  fireEvent.click(within(drawer).getByText("Installed (212)"));
  await waitFor(() => expect(api.get).toHaveBeenCalledWith("/compliance/patches/fin-pc-01", expect.objectContaining({ params: { kind: "installed" } })));
  api.post.mockResolvedValue({ data: { data: { pending_total: 3, pending_security: 2, reboot_pending: true } } });
  fireEvent.click(within(drawer).getByText("Scan now"));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/compliance/patches/fin-pc-01/scan", null, expect.anything()));
  expect(await screen.findByRole("status")).toHaveTextContent("fin-pc-01: inventory collected — 3 pending (2 security), reboot pending.");
});

test("a scan that the agent rejects shows the server's reason", async () => {
  ui();
  await screen.findByText("Overdue (> 30 d)");
  api.post.mockRejectedValue({ response: { status: 409, data: { detail: "this agent version has no patch collector — deploy agent v9.1" } } });
  fireEvent.click(screen.getAllByText("Scan now")[2]);                           // hr-pc-02 sorts last
  expect(await screen.findByRole("alert")).toHaveTextContent("hr-pc-02: this agent version has no patch collector — deploy agent v9.1");
});

test("latest builds editor: admin edits with Save / Cancel; analysts only read", async () => {
  ui();
  await screen.findByText("Latest known Windows builds");
  expect(await screen.findByText((_, el) => el.className === "cp-empty" && /No latest builds entered yet — click Edit/.test(el.textContent))).toBeInTheDocument();
  fireEvent.click(screen.getByText("Edit"));
  fireEvent.click(screen.getByText("Add row"));
  fireEvent.change(screen.getByLabelText("Build"), { target: { value: "26100" } });
  fireEvent.change(screen.getByLabelText("Latest UBR"), { target: { value: "4770" } });
  fireEvent.change(screen.getByLabelText("Label"), { target: { value: "Windows 11 24H2" } });
  api.put.mockResolvedValue({ data: { data: [{ build: "26100", label: "Windows 11 24H2", latest_ubr: 4770, updated_by: "a@b", updated_at: "2026-11-03T06:00:00Z" }] } });
  fireEvent.click(screen.getByText("Save"));
  await waitFor(() => expect(api.put).toHaveBeenCalledWith("/compliance/patches/builds",
    { builds: [{ build: "26100", label: "Windows 11 24H2", latest_ubr: 4770, latest_kb: null, released_at: null, note: null }] }, expect.anything()));
  expect(await screen.findByText("26100.4770")).toBeInTheDocument();
  fireEvent.click(screen.getByText("Edit"));
  fireEvent.click(screen.getByText("Cancel"));
  expect(screen.queryByLabelText("Build")).not.toBeInTheDocument();
  setMe({ role: "analyst" });
  const { unmount } = render(<MemoryRouter><PatchesTab /></MemoryRouter>);
  await screen.findAllByText("Latest known Windows builds");
  expect(screen.queryByText("Edit")).not.toBeInTheDocument();                     // both renders share the signed-in user
  unmount();
});

test("the Patches tab is reachable from the Compliance page tabs and keeps the agent in the URL", async () => {
  render(<MemoryRouter initialEntries={["/app/compliance/patches?agent=fin-pc-01"]}>
    <Routes><Route path="/app/compliance/:tab" element={<CompliancePage />} /><Route path="/app/compliance" element={<CompliancePage />} /></Routes>
  </MemoryRouter>);
  expect(await screen.findByRole("tab", { name: "Patches" })).toHaveAttribute("aria-selected", "true");
  expect(await screen.findByRole("dialog")).toBeInTheDocument();                   // opened from ?agent=
});

test("the agent full-view card shows the patch level or why there is none", async () => {
  render(<MemoryRouter><AgentPatchCard agentName="fin-pc-01" /></MemoryRouter>);
  expect(await screen.findByText("2 (1 critical)")).toBeInTheDocument();
  expect(screen.getByText("26100.4652 (behind by 118)")).toBeInTheDocument();
  expect(screen.getByText("1 critical · 2 security · reboot pending 9 d · build behind by 118")).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "Lists →" })).toHaveAttribute("href", "/app/compliance/patches?agent=fin-pc-01");
  render(<MemoryRouter><AgentPatchCard agentName="hr-pc-02" /></MemoryRouter>);
  expect(await screen.findByText(/No patch inventory from this agent yet/)).toBeInTheDocument();
});

/* v9.3 patch jobs on the Patches tab */
test("ticked agents open Install updates with that selection; the operations section is below the table", async () => {
  api.post.mockImplementation((url) => (url === "/patching/plan"
    ? Promise.resolve({ data: { data: { agents: [], pending_items: [], to_run: 1, skipped: 0 } } }) : Promise.resolve({ data: { data: null } })));
  ui();
  await screen.findByText("Overdue (> 30 d)");
  expect(screen.getByRole("tablist", { name: "Patch operations" })).toBeInTheDocument();
  expect(await screen.findByText(/No patch job yet/)).toBeInTheDocument();
  fireEvent.click(screen.getByLabelText("Select fin-pc-01"));
  fireEvent.click(screen.getByLabelText("Select web-01"));
  fireEvent.click(screen.getByRole("button", { name: "Install updates on 2..." }));
  expect(await screen.findByText("Selected agents (2)")).toBeInTheDocument();
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/patching/plan", expect.objectContaining({ agents: ["fin-pc-01", "web-01"], prechecks: false }), expect.anything()));
  fireEvent.click(screen.getByLabelText("Select all agents shown"));
  expect(screen.getByLabelText("Select hr-pc-02")).toBeChecked();
});

test("Roll back is offered per installed KB to admins only; analysts can still install", async () => {
  const withInstalled = { ...DETAIL, items: [...DETAIL.items, { id: 3, kind: "installed", item_id: "KB5062553", title: "2026-10 Cumulative Update (KB5062553)", severity: "security", date: "2026-10-10T00:00:00Z", source: "Windows Update history" }] };
  api.get.mockImplementation((url) => {
    if (url === "/compliance/patches") return Promise.resolve({ data: { data: FLEET } });
    if (url.startsWith("/compliance/patches/fin-pc-01")) return Promise.resolve({ data: { data: withInstalled } });
    if (url.startsWith("/patching/agents/fin-pc-01/rollback-options")) return Promise.resolve({ data: { data: { tool: "wusa", items: [] } } });
    return Promise.resolve({ data: { data: null } });
  });
  ui("/app/compliance/patches?agent=fin-pc-01");
  const drawer = await screen.findByRole("dialog");
  fireEvent.click(await within(drawer).findByRole("button", { name: "Roll back KB5062553" }));
  expect(await within(drawer).findByRole("alertdialog", { name: "Roll back an update" })).toHaveTextContent("wusa.exe /uninstall /kb:5062553 /quiet /norestart");
  fireEvent.click(within(drawer).getByRole("button", { name: "Cancel" }));
  expect(within(drawer).queryByRole("alertdialog")).toBeNull();
  expect(within(drawer).getByRole("button", { name: "Install updates..." })).toBeInTheDocument();
});

test("analysts do not see Roll back", async () => {
  setMe({ role: "analyst" });
  const withInstalled = { ...DETAIL, items: [{ id: 3, kind: "installed", item_id: "KB5062553", title: "x", severity: "security" }] };
  api.get.mockImplementation((url) => {
    if (url === "/compliance/patches") return Promise.resolve({ data: { data: FLEET } });
    if (url.startsWith("/compliance/patches/fin-pc-01")) return Promise.resolve({ data: { data: withInstalled } });
    return Promise.resolve({ data: { data: null } });
  });
  ui("/app/compliance/patches?agent=fin-pc-01");
  const drawer = await screen.findByRole("dialog");
  await within(drawer).findByText("KB5062553");
  expect(within(drawer).queryByRole("button", { name: "Roll back KB5062553" })).toBeNull();
  expect(within(drawer).getByRole("button", { name: "Install updates..." })).toBeInTheDocument();
});
