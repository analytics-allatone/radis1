/**
 * VAPT page with mocked API data shaped like the real /vapt/* responses: target list with
 * authorisation state, adding a target, the target panel (verify, written authorisation,
 * start scan), scan results with severity filter and finding drawer, compare, and the
 * branding editor with Save / Cancel and in-page remove confirmation.
 */
import React from "react";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

import VaptPage from "./VaptPage";
import api from "../api/api";

jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), patch: jest.fn(), delete: jest.fn() },
  logout: jest.fn(),
}));

const ok = (data) => Promise.resolve({ data: { status: "success", message: "ok", data } });

const TARGET = {
  id: 7, base_url: "https://shop.allatone.in/", hostname: "shop.allatone.in", label: "Shop", auth_method: "written",
  auth_label: "Written authorisation", authorised: true, auth_reason: "Written authorisation", last_scan_id: 31,
  last_scan: { id: 31, status: "completed", risk_score: 87, risk_rating: "Critical", partial: false,
    finished_at: "2026-10-30T10:00:00+00:00", counts: { critical: 1, high: 2, medium: 3, low: 1, info: 2 } },
};
const NEW_TARGET = { ...TARGET, id: 8, base_url: "https://hr.allatone.in/", hostname: "hr.allatone.in", label: null,
  auth_method: "none", authorised: false, auth_reason: "No authorisation", last_scan: undefined, last_scan_id: null };
const OVERVIEW = {
  targets: [TARGET, NEW_TARGET], running: [],
  limits: { max_rps: 5, max_requests: 400, max_scan_seconds: 600, max_concurrent: 2, cooldown_seconds: 120 },
  branding: { company_name: "allatone", has_logo: false, updated_at: null, updated_by: null },
  you: { role: "admin", can_scan: true, is_admin: true },
};
const TARGET_DETAIL = {
  ...NEW_TARGET,
  instructions: { token: "abc123", http: { url: "https://hr.allatone.in/.well-known/guardlynx-verify-abc123.txt", content: "abc123" },
    dns: { name: "_guardlynx-verify.hr.allatone.in", type: "TXT", value: "guardlynx-verify=abc123", alternative: "or on the host" } },
  verifications: [], scans: [],
};
const FINDINGS = [
  { id: 1, key: "k1", check: "paths.source", title: "Git repository exposed (/.git/)", severity: "critical", owasp: "A05",
    owasp_name: "A05:2021 Security Misconfiguration", confidence: "confirmed", location: "https://shop.allatone.in/.git/HEAD",
    evidence: { request: "GET /.git/HEAD HTTP/1.1", response: "HTTP/1.1 200 OK\n\nref: refs/heads/main", note: "signature matched" },
    impact: "Source can be downloaded.", remediation: "Remove .git.", snippets: { nginx: "location ~ /\\. { deny all; }", apache: "RedirectMatch 404 /\\.git" },
    references: ["https://owasp.org/Top10/A05_2021-Security_Misconfiguration/"], change: "new" },
  { id: 2, key: "k2", check: "headers.nosniff", title: "X-Content-Type-Options: nosniff is missing", severity: "low", owasp: "A05",
    owasp_name: "A05:2021 Security Misconfiguration", confidence: "confirmed", location: "https://shop.allatone.in/",
    evidence: {}, impact: "MIME sniffing.", remediation: "Send nosniff.", snippets: {}, references: [], change: "unchanged" },
];
const SCAN = {
  id: 31, target_id: 7, base_url: "https://shop.allatone.in/", hostname: "shop.allatone.in", status: "completed", partial: false,
  progress: 100, step: "Finished", requested_by: "admin@example.com", previous_scan_id: 30, risk_score: 87, risk_rating: "Critical",
  counts: { critical: 1, high: 0, medium: 0, low: 1, info: 0 }, started_at: "2026-10-30T09:59:00+00:00",
  finished_at: "2026-10-30T10:00:00+00:00", requests: 98, authorisation: { label: "Written authorisation" },
  summary: { checks: { tls: "done", paths: "done" }, vs_previous: { scan_id: 30, new: 1, fixed: 1 } }, findings: FINDINGS,
  checks: [
    { id: 1, check_id: "tls", position: 0, label: "TLS versions, cipher suites and certificate", description: "Offers each TLS version.",
      status: "pass", status_label: "Pass", reason: "Completed; nothing to report against this check.", worst_severity: null,
      finding_count: 0, targets: ["shop.allatone.in:443"], requests: 1, findings: [], screenshots: [],
      probes: [{ request: "TLS ClientHello to shop.allatone.in:443 offering only TLSv1.0", response: "not offered", note: "", url: "shop.allatone.in:443", status: null }] },
    { id: 2, check_id: "paths", position: 1, label: "Sensitive files, admin consoles, API docs, directory listing",
      description: "Requests a fixed list of sensitive paths.", status: "finding", status_label: "Finding", reason: "1 finding(s), worst Critical.",
      worst_severity: "critical", finding_count: 1, targets: ["https://shop.allatone.in/.git/HEAD"], requests: 2,
      findings: [{ id: 1, title: "Git repository exposed (/.git/)", severity: "critical" }],
      screenshots: [{ id: 77, caption: "Directory listing as rendered", url: "https://shop.allatone.in/uploads/", width: 1280, height: 800, note: "" }],
      probes: [{ request: "GET /.git/HEAD HTTP/1.1\nHost: shop.allatone.in", response: "HTTP/1.1 200 OK\n\nref: refs/heads/main", note: "", url: "https://shop.allatone.in/.git/HEAD", status: 200 },
        { request: "GET /.env HTTP/1.1\nHost: shop.allatone.in", response: "HTTP/1.1 404 Not Found", note: "", url: "https://shop.allatone.in/.env", status: 404 }] },
  ],
};

function route(url) {
  if (url === "/vapt/overview") return ok(OVERVIEW);
  if (url === "/vapt/targets/8") return ok(TARGET_DETAIL);
  if (url === "/vapt/scans/31") return ok(SCAN);
  if (url === "/vapt/scans") return ok([{ ...SCAN, id: 30, findings: undefined }, SCAN]);
  if (url === "/vapt/screenshots/77") return Promise.resolve({ data: new Blob([new Uint8Array([137, 80, 78, 71])], { type: "image/png" }) });
  if (url === "/vapt/scans/31/compare") return ok({ scan: SCAN, other: { ...SCAN, id: 30 },
    new: [FINDINGS[0]], fixed: [{ key: "k9", title: "CORS allows any origin with credentials", severity: "high" }], unchanged: [FINDINGS[1]] });
  return Promise.reject(new Error(`unexpected GET ${url}`));
}

const renderAt = (path = "/app/vapt") => render(<MemoryRouter initialEntries={[path]}><VaptPage /></MemoryRouter>);

beforeEach(() => {
  jest.clearAllMocks();
  api.get.mockImplementation((url) => route(url));
});

test("lists targets with authorisation and last result, and the honest disclaimer", async () => {
  renderAt();
  expect(await screen.findByText("Shop")).toBeInTheDocument();
  expect(screen.getByText(/not a full manual penetration test/i)).toBeInTheDocument();
  const rows = screen.getAllByRole("row");
  expect(within(rows[1]).getByText("Written authorisation")).toBeInTheDocument();
  expect(within(rows[1]).getByText("Critical · 87/100")).toBeInTheDocument();
  expect(within(rows[2]).getByText("Not authorised")).toBeInTheDocument();
  expect(within(rows[2]).getByText("Never scanned")).toBeInTheDocument();
});

test("adding a target posts the URL and opens its panel", async () => {
  api.post.mockImplementation((url) => (url === "/vapt/targets" ? ok({ ...NEW_TARGET, instructions: TARGET_DETAIL.instructions }) : ok({})));
  renderAt();
  await screen.findByText("Shop");
  fireEvent.change(screen.getByLabelText("URL"), { target: { value: "hr.allatone.in" } });
  fireEvent.click(screen.getByRole("button", { name: /add target/i }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/vapt/targets", { url: "hr.allatone.in", label: null }, expect.anything()));
  expect(await screen.findByRole("dialog", { name: /target hr.allatone.in/i })).toBeInTheDocument();
  expect(screen.getByText(TARGET_DETAIL.instructions.http.url)).toBeInTheDocument();
  expect(screen.getByText("guardlynx-verify=abc123")).toBeInTheDocument();
});

test("target panel: failed token check is shown, written authorisation validates then saves", async () => {
  api.post.mockImplementation((url) => {
    if (url.endsWith("/verify")) return ok({ verified: false, detail: "https://hr… → 404" });
    if (url.endsWith("/authorisation")) return ok({ target: { ...NEW_TARGET, authorised: true, auth_method: "written" } });
    return ok({});
  });
  renderAt();
  fireEvent.click((await screen.findAllByRole("button", { name: "Authorise" }))[0]);
  const dlg = await screen.findByRole("dialog", { name: /target hr.allatone.in/i });
  fireEvent.click(within(dlg).getByRole("button", { name: "Check token file" }));
  expect(await within(dlg).findByText(/Not verified: https:\/\/hr… → 404/)).toBeInTheDocument();
  // start is disabled while unauthorised
  expect(within(dlg).getByRole("button", { name: /start scan/i })).toBeDisabled();

  fireEvent.click(within(dlg).getByRole("button", { name: /record written authorisation/i }));
  fireEvent.click(within(dlg).getByRole("button", { name: "Save" }));
  expect(await within(dlg).findByText("Enter who gave the authorisation.")).toBeInTheDocument();
  expect(api.post).not.toHaveBeenCalledWith("/vapt/targets/8/authorisation", expect.anything(), expect.anything());
  fireEvent.change(within(dlg).getByLabelText(/authorised by/i), { target: { value: "R. Sharma, CISO" } });
  fireEvent.change(within(dlg).getByLabelText(/reference/i), { target: { value: "AUTH-2026-14" } });
  fireEvent.change(within(dlg).getByLabelText("Date given"), { target: { value: "2026-01-02" } });
  fireEvent.click(within(dlg).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/vapt/targets/8/authorisation",
    expect.objectContaining({ authoriser_name: "R. Sharma, CISO", reference: "AUTH-2026-14", authorised_on: "2026-01-02", valid_until: null }),
    expect.anything()));
});

test("delete target asks in the page before deleting", async () => {
  api.delete.mockImplementation(() => ok({ deleted: 8 }));
  renderAt();
  fireEvent.click((await screen.findAllByRole("button", { name: "Authorise" }))[0]);
  const dlg = await screen.findByRole("dialog", { name: /target hr.allatone.in/i });
  fireEvent.click(await within(dlg).findByRole("button", { name: /delete target/i }));
  expect(api.delete).not.toHaveBeenCalled();
  const confirm = within(dlg).getByRole("alertdialog", { name: /confirm delete/i });
  fireEvent.click(within(confirm).getByRole("button", { name: "Delete" }));
  await waitFor(() => expect(api.delete).toHaveBeenCalledWith("/vapt/targets/8", expect.anything()));
});

test("scan results: severity filter, finding drawer with evidence and snippets, compare", async () => {
  renderAt("/app/vapt?scan=31");
  const view = await screen.findByRole("dialog", { name: "Scan 31" });
  expect(await within(view).findByText("Git repository exposed (/.git/)")).toBeInTheDocument();
  expect(within(view).getByText("X-Content-Type-Options: nosniff is missing")).toBeInTheDocument();
  fireEvent.click(within(view).getByRole("button", { name: /show only critical/i }));
  expect(within(view).queryByText("X-Content-Type-Options: nosniff is missing")).not.toBeInTheDocument();
  expect(within(view).getByText("1 of 2")).toBeInTheDocument();

  fireEvent.click(within(view).getByText("Git repository exposed (/.git/)"));
  const drawer = await screen.findByRole("dialog", { name: /finding: git repository/i });
  expect(within(drawer).getAllByLabelText("Response")[0].textContent).toContain("ref: refs/heads/main");
  expect(within(drawer).getByText("location ~ /\\. { deny all; }")).toBeInTheDocument();
  fireEvent.click(within(drawer).getByRole("tab", { name: "Apache httpd" }));
  expect(within(drawer).getByText("RedirectMatch 404 /\\.git")).toBeInTheDocument();
  fireEvent.click(within(drawer).getByRole("button", { name: "Close finding" }));

  fireEvent.click(within(view).getByRole("tab", { name: /compare runs/i }));
  expect(await within(view).findByText("CORS allows any origin with credentials")).toBeInTheDocument();
  expect(within(view).getByText("Fixed (1)")).toBeInTheDocument();
  expect(api.get).toHaveBeenCalledWith("/vapt/scans/31/compare", expect.objectContaining({ params: { with: "30" } }));
});

test("one section per check with its snapshot and screenshot; drawer shows the check's snapshot", async () => {
  global.URL.createObjectURL = jest.fn(() => "blob:shot");
  global.URL.revokeObjectURL = jest.fn();
  renderAt("/app/vapt?scan=31");
  const view = await screen.findByRole("dialog", { name: "Scan 31" });
  await within(view).findByText("Git repository exposed (/.git/)");
  fireEvent.click(within(view).getByRole("tab", { name: /test pages \(2\)/i }));
  const rows = within(view).getAllByRole("row");
  expect(within(rows[1]).getByText("T01")).toBeInTheDocument();
  expect(within(rows[2]).getByText("Finding · Critical")).toBeInTheDocument();
  fireEvent.click(within(rows[2]).getByText(/Sensitive files/));
  const page = await within(view).findByRole("region", { name: /test page: sensitive files/i });
  expect(within(page).getByText("Requests a fixed list of sensitive paths.")).toBeInTheDocument();
  expect(within(page).getByText(/2 exchange\(s\) captured/)).toBeInTheDocument();
  expect(within(page).getAllByLabelText("Response")[0].textContent).toContain("ref: refs/heads/main");
  expect(await within(page).findByAltText("Directory listing as rendered")).toHaveAttribute("src", "blob:shot");
  expect(api.get).toHaveBeenCalledWith("/vapt/screenshots/77", expect.objectContaining({ responseType: "blob" }));
  // a finding opened from the test page carries the check's snapshot
  fireEvent.click(within(page).getByRole("button", { name: "Git repository exposed (/.git/)" }));
  const drawer = await screen.findByRole("dialog", { name: /finding: git repository/i });
  expect(within(drawer).getByText(/Snapshot of the test · 2 exchange/)).toBeInTheDocument();
});

test("running scan shows live progress and stop needs confirmation", async () => {
  const running = { ...SCAN, status: "running", progress: 46, step: "Security headers", requests: 21, findings: [] };
  api.get.mockImplementation((url) => (url === "/vapt/scans/31" ? ok(running) : route(url)));
  api.post.mockImplementation(() => ok({ id: 31, cancelling: true }));
  renderAt("/app/vapt?scan=31");
  expect(await screen.findByText(/46% · Security headers · 21 requests/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /stop scan/i }));
  expect(api.post).not.toHaveBeenCalled();
  fireEvent.click(within(screen.getByRole("alertdialog", { name: /confirm stop/i })).getByRole("button", { name: "Stop" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/vapt/scans/31/cancel", {}, expect.anything()));
});

test("branding: wordmark until a logo exists, Save sends the name, Cancel restores", async () => {
  api.put.mockImplementation(() => ok({ company_name: "allatone India", has_logo: false }));
  renderAt("/app/vapt?tab=branding");
  const card = await screen.findByRole("region", { name: "Report branding" });
  expect(within(card).getAllByText("allatone").length).toBeGreaterThan(0);
  const save = within(card).getByRole("button", { name: "Save" });
  expect(save).toBeDisabled();
  fireEvent.change(within(card).getByLabelText("Company name"), { target: { value: "allatone India" } });
  expect(within(card).getByText("Unsaved changes")).toBeInTheDocument();
  fireEvent.click(within(card).getByRole("button", { name: "Cancel" }));
  expect(within(card).getByLabelText("Company name").value).toBe("allatone");
  fireEvent.change(within(card).getByLabelText("Company name"), { target: { value: "allatone India" } });
  fireEvent.click(within(card).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.put).toHaveBeenCalledWith("/vapt/branding", { company_name: "allatone India", logo: null },
    expect.anything()));
  expect(await within(card).findByText(/Branding saved/)).toBeInTheDocument();
});

test("viewer sees no add form and no branding editor", async () => {
  api.get.mockImplementation((url) => (url === "/vapt/overview"
    ? ok({ ...OVERVIEW, you: { role: "view_only", can_scan: false, is_admin: false } }) : route(url)));
  renderAt();
  await screen.findByText("Shop");
  expect(screen.queryByLabelText("URL")).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("tab", { name: /report branding/i }));
  expect(await screen.findByText("Only an admin can change the branding.")).toBeInTheDocument();
});
