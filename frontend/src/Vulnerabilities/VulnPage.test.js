/**
 * Vulnerabilities page (v9.3) with mocked API answers shaped like /api/v1/vuln/*: tabs, URL filters reaching the
 * API, the unreachable-source banner, host drill-down with accept risk (Save / Cancel) and the site editor, the CVE
 * drill-down, missing patches, the settings drawer (the NVD key is never shown; read-only for view_only), the
 * schedule drawer, and the Web scans tab still being the VAPT page. Also: the sidebar entry and its /app/vapt alias.
 */
import React from "react";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter, useLocation } from "react-router-dom";

import VulnPage from "./VulnPage";
import api from "../api/api";
import { NAV_ITEMS, activeItemId } from "../Sidebar/navConfig";

jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), patch: jest.fn(), delete: jest.fn() },
  logout: jest.fn(),
}));
let mockRole = "admin";
jest.mock("../hooks/useMe", () => ({ __esModule: true, default: () => ({ role: mockRole, email: "a@example.com" }) }));
jest.mock("../Console/scheduleFormat", () => ({ downloadFile: jest.fn(() => Promise.resolve()) }));

const ok = (data, message = "ok") => Promise.resolve({ data: { status: "success", message, data } });
const SOURCES = { sources: [
  { id: "osv", label: "OSV.dev", enabled: true, last_ok: null, error: "OSV.dev unreachable: ConnectError", unreachable_since: "2026-11-06T08:00:00Z" },
  { id: "kev", label: "CISA KEV", enabled: true, last_ok: "2026-11-06T09:00:00Z", error: null, unreachable_since: null, detail: { catalog_version: "2026.11.04", count: 1768 } }],
  unreachable: [{ id: "osv", label: "OSV.dev", unreachable_since: "2026-11-06T08:00:00Z" }], cache: {}, service: {}, nvd_key: false };
const HOST = { agent_name: "it-vuln-win", host: "WS-FIN-07", site: "Pune branch", group: "branch", group_id: 3, os_name: "Windows 11 Pro",
  critical: 0, high: 2, medium: 1, low: 0, unknown: 0, kev: 2, accepted: 0, open: 3, score: 52 };
const OVERVIEW = {
  filters: {}, totals: { critical: 1, high: 4, medium: 2, low: 0, unknown: 1, open: 8, kev_findings: 3, kev_cves: 2, open_cves: 7, accepted: 1 },
  hosts: { in_scope: 3, with_inventory: 3, affected: 2, matched: 3, without_inventory: [], without_inventory_count: 0 },
  by_site: [{ id: "Pune branch", label: "Pune branch", hosts: 1, affected: 1, critical: 0, high: 2, medium: 1, low: 0, unknown: 0, kev: 2 },
    { id: "none", label: "No site", hosts: 2, affected: 1, critical: 1, high: 2, medium: 1, low: 0, unknown: 1, kev: 1 }],
  by_group: [{ id: "3", label: "branch", hosts: 2, affected: 2, critical: 1, high: 4, medium: 2, low: 0, unknown: 1, kev: 3 }],
  top_hosts: [HOST],
  top_cves: [{ cve: "CVE-2024-7971", severity: "high", cvss: 8.8, epss: 0.92, kev: true, kev_due: "2024-09-16", hosts: 1, products: ["Google Chrome"],
    fixed_versions: ["128.0.6613.84"], fix_refs: [], sources: ["nvd"], confidence: "high", first_seen: "2026-11-06T09:00:00Z" }],
  trend: [{ day: "2026-11-05", critical: 0, high: 3, medium: 2, low: 0, unknown: 0 }, { day: "2026-11-06", critical: 1, high: 4, medium: 2, low: 0, unknown: 1 }],
  sources: SOURCES,
};
const FINDINGS = [
  { id: 11, agent_name: "it-vuln-win", cve: "CVE-2024-7971", product: "Google Chrome", packages: "cpe:2.3:a:google:chrome", installed_version: "127.0.6533.120",
    fixed_version: "128.0.6613.84", fix_ref: null, source: "nvd", sources: ["nvd"], confidence: "high", cvss: 8.8, severity: "high", epss: 0.92,
    kev: true, kev_due: "2024-09-16", state: "open", first_seen: "2026-11-06T09:00:00Z", how: "google:chrome 127.0.6533.120 < 128.0.6613.84" },
  { id: 12, agent_name: "it-vuln-win", cve: "CVE-2026-20001", product: "Windows 11 Version 23H2 for x64-based Systems", installed_version: "10.0.22631.4317",
    fixed_version: "10.0.22631.6200", fix_ref: "KB5070001", source: "msrc", sources: ["msrc"], confidence: "high", cvss: 7.8, severity: "high",
    kev: true, state: "accepted", accepted_by: "a@example.com", accepted_reason: "isolated VLAN", accepted_until: "2026-12-06T23:59:59Z", first_seen: "2026-11-06T09:00:00Z" },
];
const HOST_DETAIL = { host: HOST, counts: HOST, findings: FINDINGS, findings_total: 2,
  inventory: { os_family: "windows", os_name: "Windows 11 Pro", os_build: "22631.4317", pkg_format: "windows", item_count: 3, advisories: 0,
    received_at: "2026-11-06T09:00:00Z", errors: {}, match_summary: { at: "2026-11-06T09:01:00Z", complete: true,
      sources: { msrc: { findings: 1, months: 6 }, nvd: { programs: 3, mapped: 2, unmapped: 1, findings: 1 } } } } };
const CVES = { items: OVERVIEW.top_cves, total: 1, limit: 100, offset: 0, filters: {} };
const CVE_DETAIL = { cve: "CVE-2024-7971", summary: "Type confusion in V8", cvss: 8.8, cvss_version: "3.1", cvss_source: "nvd", epss: 0.92, epss_percentile: 0.99,
  epss_date: "2026-11-05", kev: true, kev_added: "2024-08-26", kev_due: "2024-09-16", open_hosts: 1, cwe: ["CWE-843"],
  nvd_url: "https://nvd.nist.gov/vuln/detail/CVE-2024-7971", affected: [{ ...FINDINGS[0], host: "WS-FIN-07", site: "Pune branch", group: "branch" }] };
const PATCHES = { items: [{ os_family: "windows", id: "KB5070001", title: "2026-11 Cumulative Update (KB5070001)", severity: "high", vendor_severity: "important",
  advisory: null, cves: ["CVE-2026-20001"], kev_cves: ["CVE-2026-20001"], agents: [{ agent_name: "it-vuln-win", host: "WS-FIN-07" }], hosts: 1,
  oldest: "2026-10-28T00:00:00Z", reboot_required: false }], total: 1, hosts_with_patch_inventory: 2, hosts_in_scope: 3, msrc_months_cached: 6 };
const SETTINGS = { nvd_api_key: true, nvd_api_key_hint: "…e1f0", msrc_months: 6, rematch_hours: 24,
  sources: { osv: true, nvd: true, msrc: true, kev: true, epss: true }, custom_mappings: [], updated_by: null, updated_at: null };
const VAPT = { targets: [], running: [], limits: null, branding: {}, you: { role: "admin", can_scan: true, is_admin: true } };

function routes(url) {
  if (url === "/vuln/options") return ok({ sites: ["Pune branch"], groups: [{ id: "3", label: "branch" }], os: ["linux", "windows"], severities: [], agents: 3 });
  if (url === "/vuln/sources") return ok(SOURCES);
  if (url === "/vuln/overview") return ok(OVERVIEW);
  if (url === "/vuln/hosts") return ok({ hosts: [{ ...HOST, inventory: true, item_count: 3, last_scan: "2026-11-06T09:00:00Z" }], total: 1 });
  if (url.startsWith("/vuln/hosts/")) return ok(HOST_DETAIL);
  if (url === "/vuln/cves") return ok(CVES);
  if (url.startsWith("/vuln/cves/")) return ok(CVE_DETAIL);
  if (url === "/vuln/patches") return ok(PATCHES);
  if (url === "/vuln/settings") return ok(SETTINGS);
  if (url === "/vuln/rules") return ok([{ rule_id: "VULN-KEV-PRESENT", enabled: true, description: "KEV present" }]);
  if (url === "/vapt/overview") return ok(VAPT);
  if (url === "/compliance/report-types") return ok({ report_types: [], cadences: [], channels: [], sender_accounts: [], env_email_sender: "gmail" });
  if (url === "/compliance/scheduled-reports") return ok([]);
  return Promise.reject(new Error(`unexpected GET ${url}`));
}

let loc;
function Loc() { loc = useLocation(); return null; }
const renderAt = (url = "/app/vulnerabilities") => render(<MemoryRouter initialEntries={[url]}><VulnPage /><Loc /></MemoryRouter>);
const lastGet = (path) => [...api.get.mock.calls].reverse().find((c) => c[0] === path);

beforeEach(() => {
  mockRole = "admin";
  jest.clearAllMocks();
  api.get.mockImplementation((url) => routes(url));
});

test("overview: KPIs, banner for an unreachable source, by site / group, top CVEs; picking a site filters the API", async () => {
  renderAt();
  expect(await screen.findByText("Most vulnerable hosts")).toBeInTheDocument();
  expect(screen.getByRole("status")).toHaveTextContent("OSV.dev since");
  expect(screen.getByRole("button", { name: /Known exploited\s*2/ })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "CVE-2024-7971" })).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Pune branch" }));
  await waitFor(() => expect(lastGet("/vuln/overview")[1].params).toEqual({ site: "Pune branch" }));
  expect(loc.search).toContain("site=Pune+branch");
  expect(screen.getByLabelText("Active filters")).toHaveTextContent("Site: Pune branch");
  fireEvent.click(screen.getByRole("button", { name: "Remove filter Site: Pune branch" }));
  await waitFor(() => expect(lastGet("/vuln/overview")[1].params).toEqual({}));
});

test("filters in the URL reach every list (group, severity, KEV, OS, product)", async () => {
  renderAt("/app/vulnerabilities?view=cves&group=3&severity=high&kev=1&os=windows&product=chrome");
  expect(await screen.findByRole("button", { name: "CVE-2024-7971" })).toBeInTheDocument();
  expect(lastGet("/vuln/cves")[1].params).toEqual({ group: "3", severity: "high", kev: true, os: "windows", product: "chrome", sort: "risk", limit: 100, offset: 0 });
  fireEvent.change(screen.getByLabelText("Sort"), { target: { value: "epss" } });
  await waitFor(() => expect(lastGet("/vuln/cves")[1].params.sort).toBe("epss"));
  fireEvent.click(screen.getByRole("tab", { name: /Hosts/ }));
  await waitFor(() => expect(lastGet("/vuln/hosts")[1].params).toEqual({ group: "3", severity: "high", kev: true, os: "windows", product: "chrome" }));
});

test("host drill-down: accept risk with reason and date (Save / Cancel), reopen, site editor", async () => {
  api.post.mockImplementation(() => ok({ accepted: 1 }, "risk accepted on 1 finding(s)"));
  api.put.mockImplementation(() => ok({ site: "Pune HQ" }));
  renderAt("/app/vulnerabilities?view=hosts");
  fireEvent.click(await screen.findByRole("button", { name: "WS-FIN-07" }));
  const dlg = await screen.findByRole("dialog");
  expect(await within(dlg).findByText(/2 of 3 programs mapped to a CPE/)).toBeInTheDocument();
  expect(loc.search).toContain("host=it-vuln-win");
  const accept = within(dlg).getByRole("button", { name: "Accept risk (0)" });
  expect(accept).toBeDisabled();
  fireEvent.click(within(dlg).getByLabelText("Select CVE-2024-7971 Google Chrome"));
  fireEvent.click(within(dlg).getByRole("button", { name: "Accept risk (1)" }));
  const form = within(dlg).getByRole("form", { name: "Accept risk" });
  const save = within(form).getByRole("button", { name: "Save" });
  expect(save).toBeDisabled();                                     // a reason is required
  fireEvent.click(within(form).getByRole("button", { name: "Cancel" }));
  expect(within(dlg).queryByRole("form", { name: "Accept risk" })).toBeNull();
  fireEvent.click(within(dlg).getByRole("button", { name: "Accept risk (1)" }));
  fireEvent.change(within(dlg).getByLabelText(/Reason/), { target: { value: "Chrome blocked by proxy policy until rollout" } });
  fireEvent.click(within(dlg).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/vuln/findings/accept",
    expect.objectContaining({ ids: [11], reason: "Chrome blocked by proxy policy until rollout", until: expect.stringMatching(/T23:59:59Z$/) }), expect.anything()));
  expect(await within(dlg).findByText("risk accepted on 1 finding(s)")).toBeInTheDocument();
  // reopen the accepted one
  fireEvent.click(within(dlg).getByLabelText("Select CVE-2026-20001 Windows 11 Version 23H2 for x64-based Systems"));
  fireEvent.click(within(dlg).getByRole("button", { name: "Reopen (1)" }));
  fireEvent.click(within(dlg).getByRole("button", { name: "Reopen" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/vuln/findings/reopen", { ids: [12] }, expect.anything()));
  // site editor
  fireEvent.click(within(dlg).getByRole("button", { name: "Edit" }));
  fireEvent.change(within(dlg).getByLabelText("Site"), { target: { value: "Pune HQ" } });
  fireEvent.click(within(dlg).getAllByRole("button", { name: "Save" })[0]);
  await waitFor(() => expect(api.put).toHaveBeenCalledWith("/vuln/hosts/it-vuln-win/site", { site: "Pune HQ" }, expect.anything()));
});

test("view_only users see findings but no accept / scan / site controls", async () => {
  mockRole = "view_only";
  renderAt("/app/vulnerabilities?host=it-vuln-win");
  const dlg = await screen.findByRole("dialog");
  expect(await within(dlg).findByText("Google Chrome")).toBeInTheDocument();
  expect(within(dlg).queryByRole("button", { name: /Accept risk/ })).toBeNull();
  expect(within(dlg).queryByRole("button", { name: /Scan now/ })).toBeNull();
  expect(within(dlg).queryByRole("button", { name: "Edit" })).toBeNull();
});

test("CVE drill-down lists the affected hosts with versions; host link moves to the host", async () => {
  renderAt("/app/vulnerabilities?view=cves");
  fireEvent.click(await screen.findByRole("button", { name: "CVE-2024-7971" }));
  const dlg = await screen.findByRole("dialog");
  expect(await within(dlg).findByText(/in the CISA KEV catalog since 2024-08-26/)).toBeInTheDocument();
  expect(within(dlg).getByText(/127.0.6533.120 →/)).toBeInTheDocument();
  fireEvent.click(within(dlg).getByRole("button", { name: "WS-FIN-07" }));
  await waitFor(() => expect(loc.search).toContain("host=it-vuln-win"));
  expect(loc.search).not.toContain("cve=");
});

test("missing patches: KB with the CVEs it fixes and the hosts", async () => {
  renderAt("/app/vulnerabilities?view=patches");
  fireEvent.click(await screen.findByRole("button", { name: "KB5070001" }));
  expect(screen.getByRole("button", { name: "CVE-2026-20001" })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "WS-FIN-07" })).toBeInTheDocument();
  expect(screen.getByText(/6 cached month/)).toBeInTheDocument();
});

test("settings: the stored key is never shown, a new key is sent once, Cancel discards; read-only for analysts", async () => {
  api.put.mockImplementation((url, body) => ok({ ...SETTINGS, msrc_months: body.msrc_months }, "settings saved"));
  renderAt();
  fireEvent.click(await screen.findByRole("button", { name: /Sources & settings/ }));
  const dlg = await screen.findByRole("dialog");
  expect(await within(dlg).findByText(/A key is stored \(…e1f0\)/)).toBeInTheDocument();
  expect(within(dlg).getByText(/unreachable since/)).toBeInTheDocument();
  const save = within(dlg).getByRole("button", { name: "Save" });
  expect(save).toBeDisabled();
  fireEvent.change(within(dlg).getByLabelText("MSRC months cached"), { target: { value: "9" } });
  fireEvent.click(within(dlg).getByRole("button", { name: "Cancel" }));
  expect(within(dlg).getByLabelText("MSRC months cached")).toHaveValue(6);
  fireEvent.click(within(dlg).getByRole("button", { name: "Remove key" }));
  fireEvent.click(within(dlg).getByRole("button", { name: "Remove on save" }));
  fireEvent.change(within(dlg).getByLabelText("MSRC months cached"), { target: { value: "9" } });
  fireEvent.click(within(dlg).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.put).toHaveBeenCalledWith("/vuln/settings", expect.objectContaining({ nvd_api_key: "", msrc_months: 9 }), expect.anything()));
});

test("settings are read-only for an analyst", async () => {
  mockRole = "analyst";
  renderAt();
  fireEvent.click(await screen.findByRole("button", { name: /Sources & settings/ }));
  const dlg = await screen.findByRole("dialog");
  expect(await within(dlg).findByText(/Read-only — an admin changes these settings/)).toBeInTheDocument();
  expect(within(dlg).queryByLabelText(/API key/)).toBeNull();
  expect(within(dlg).getByRole("button", { name: "Re-match all hosts now" })).toBeInTheDocument();
});

test("schedule: creates a vulnerabilities report with the current site / group as filters", async () => {
  api.post.mockImplementation(() => ok({ id: 5 }));
  renderAt("/app/vulnerabilities?site=Pune+branch&group=3");
  fireEvent.click(await screen.findByRole("button", { name: /Schedule/ }));
  const dlg = await screen.findByRole("dialog");
  fireEvent.change(within(dlg).getByLabelText("Email recipients"), { target: { value: "ciso@bank.in" } });
  fireEvent.click(within(dlg).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/compliance/scheduled-reports", expect.objectContaining({
    report_type: "vulnerabilities", filters: { site: "Pune branch", group: "3" }, recipients: ["ciso@bank.in"], cadence: "weekly" }), expect.anything()));
});

test("the Web scans tab is the VAPT page, unchanged", async () => {
  renderAt("/app/vulnerabilities?view=web");
  expect(await screen.findByRole("heading", { name: /VAPT · Web application assessment/ })).toBeInTheDocument();
  expect(screen.getByLabelText("URL")).toBeInTheDocument();
  expect(api.get).toHaveBeenCalledWith("/vapt/overview", expect.anything());
  expect(screen.queryByLabelText("Filters")).toBeNull();
});

test("the sidebar shows Vulnerabilities and keeps /app/vapt as its alias", () => {
  expect(NAV_ITEMS.vapt.label).toBe("Vulnerabilities");
  expect(NAV_ITEMS.vapt.path).toBe("/app/vulnerabilities");
  expect(activeItemId("/app/vapt")).toBe("vapt");
  expect(activeItemId("/app/vulnerabilities")).toBe("vapt");
});
