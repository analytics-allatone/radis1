/* v9.21.0 - Phishing simulation UI. What must hold: it lives in the menu; the credential-safe promise is shown
   where it matters; launching asks in the page (never window.confirm) and sends nothing until confirmed; built-in
   templates are read-only; and a server refusal is shown in the page. */
import React from "react";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import "@testing-library/jest-dom";

import api from "../api/api";
import { NAV_ITEMS, NAV_SECTIONS } from "../Sidebar/navConfig";
import Overview from "./Overview";
import Campaigns from "./Campaigns";
import Templates from "./Templates";
import Landing from "./Landing";
import Settings from "./Settings";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), patch: jest.fn(), delete: jest.fn() } }));
jest.mock("recharts", () => { const P = ({ children }) => <div>{children}</div>; return { ResponsiveContainer: P, BarChart: P, LineChart: P, Line: () => null, Bar: () => null, XAxis: () => null, YAxis: () => null, Tooltip: () => null, CartesianGrid: () => null }; });

const ok = (data, message = "ok") => Promise.resolve({ data: { data, message } });

const OVERVIEW = { click_rate: 14.2, report_rate: 38.6, repeat_clickers: 3, enrolled: 482, departments: 5,
  trend: [{ name: "Q4 Payroll", click_rate: 14.2 }], department_risk: [{ department: "Finance", people: 20, clicked: 6, click_rate: 28 }],
  recent: [{ id: 1, name: "Q4 Payroll", status: "completed", sent: 400, opened: 240, click_rate: 14.2, report_rate: 38.6 }] };
const REFS = {
  "/phish/audiences": { audiences: [{ id: 7, name: "All staff", count: 482, domain: "acme.test" }] },
  "/phish/templates": { templates: [
    { id: 1, name: "Payroll", category: "credential", difficulty: "hard", from_name: "HR", from_subject: "Confirm your payroll", body_html: "<p>{{link}}</p>", builtin: true },
    { id: 2, name: "Custom", category: "link", difficulty: "easy", from_name: "IT", from_subject: "A shared file", body_html: "<p>{{link}}</p>", builtin: false }] },
  "/phish/landing-pages": { landing_pages: [
    { id: 3, name: "Company SSO, then reveal", kind: "login_reveal", brand: "Company SSO", heading: "This was a phishing test", lesson_html: "<p>x</p>", builtin: true }] },
  "/phish/senders": { senders: [{ id: 9, label: "Sim", channel_type: "gmail", identifier: "sim@acme.test", is_verified: true, is_active: true }] },
  "/phish/campaigns": { campaigns: [] },
};
beforeEach(() => { jest.clearAllMocks(); });

test("the menu has Phishing simulation under Monitoring, gated by the awareness module", () => {
  expect(NAV_ITEMS.awareness).toMatchObject({ label: "Phishing simulation", path: "/app/awareness/phishing" });
  const mon = NAV_SECTIONS.find((s) => s.title === "Monitoring");
  expect(mon.items).toContain("awareness");
});

describe("Overview", () => {
  test("shows the headline numbers and the credential-safe promise", async () => {
    // v9.23.0: the dashboard reads the reports summary; the campaign list still comes from the overview
    const REPORT = { summary: { people: 482, campaigns: 1, score: 31, level: "medium", distribution: { high: 40, medium: 142, low: 300 }, click_rate: 14.2,
      submit_rate: 4.1, report_rate: 38.6, repeat_clickers: 3, reporters: 150, click_rate_change: null, report_rate_change: null },
    departments: [], trend: [{ id: 1, name: "Q4 Payroll", click_rate: 14.2, submit_rate: 4.1, report_rate: 38.6 }], top_people: [] };
    api.get.mockImplementation((u) => (u.startsWith("/phish/reports") ? ok(REPORT) : u.startsWith("/phish/programs") ? ok({ programs: [] }) : ok(OVERVIEW)));
    render(<Overview onGo={() => {}} />);
    expect((await screen.findAllByText("14.2%")).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText(/Credential-safe by design/)).toBeInTheDocument();
    expect(screen.getByText(/discarded in the browser and never sent/)).toBeInTheDocument();
  });
});

describe("Campaigns — launch asks in the page and sends nothing until confirmed", () => {
  const route = (over = {}) => api.get.mockImplementation((u) => {
    const key = Object.keys({ ...REFS, ...over }).find((k) => u.startsWith(k));
    return ok(({ ...REFS, ...over })[key] || {});
  });

  test("the wizard reaches a review, and launch opens an in-page confirm before any send", async () => {
    route();
    api.post.mockImplementation((u) => (u.endsWith("/launch") ? ok({ sent: 482, failed: 0, remaining: 0 }, "Launched")
      : u === "/phish/campaigns" ? ok({ id: 55 }) : ok({})));
    api.patch.mockImplementation(() => ok({ id: 55 }));   // step saves after the draft is created
    render(<Campaigns canEdit />);
    fireEvent.click(await screen.findByRole("button", { name: /New campaign/ }));
    // step 1: name + audience
    fireEvent.change(screen.getByPlaceholderText(/Benefits enrolment/), { target: { value: "Q1 Test" } });
    fireEvent.click(await screen.findByText("All staff"));
    fireEvent.click(screen.getByRole("button", { name: /Next/ }));
    // step 2: template
    fireEvent.click(await screen.findByText("Payroll"));
    fireEvent.click(screen.getByRole("button", { name: /Next/ }));
    // step 3: landing
    fireEvent.click(await screen.findByText(/Company SSO/));
    fireEvent.click(screen.getByRole("button", { name: /Next/ }));
    // step 4: sender (first combobox) then Next
    await screen.findByText(/Sending account/);
    fireEvent.change(screen.getAllByRole("combobox")[0], { target: { value: "9" } });
    fireEvent.click(screen.getByRole("button", { name: /Next/ }));
    // step 5: review → launch
    const launch = await screen.findByRole("button", { name: /Review & launch/ });
    fireEvent.click(launch);
    // the confirm dialog is in the page; no launch POST yet
    expect(await screen.findByRole("dialog", { name: /Launch/ })).toBeInTheDocument();
    expect(api.post).not.toHaveBeenCalledWith(expect.stringContaining("/launch"), expect.anything(), expect.anything());
    fireEvent.click(screen.getByRole("button", { name: "Confirm launch" }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith(expect.stringContaining("/launch"), expect.anything(), expect.anything()));
  });
});

describe("Templates", () => {
  test("built-in templates are read-only; a custom one can be edited", async () => {
    api.get.mockImplementation(() => ok(REFS["/phish/templates"]));
    render(<Templates canEdit />);
    await screen.findByText("Payroll");
    // the built-in row shows a Built-in badge and no Edit; the custom row has Edit
    expect(screen.getAllByText("Built-in").length).toBe(1);
    const editButtons = screen.getAllByRole("button", { name: "Edit" });
    expect(editButtons.length).toBe(1);   // only the custom one
  });

  test("a new template without {{link}} is refused in the page", async () => {
    api.get.mockImplementation(() => ok(REFS["/phish/templates"]));
    render(<Templates canEdit />);
    fireEvent.click(await screen.findByRole("button", { name: /New template/ }));
    const area = await screen.findByLabelText("Email body");
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "No link" } });
    fireEvent.change(area, { target: { value: "<p>no placeholder here</p>" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText(/must contain the \{\{link\}\} placeholder/)).toBeInTheDocument();
    expect(api.post).not.toHaveBeenCalled();
  });
});

describe("Landing pages", () => {
  test("the demo discards the typed password, and the no-clone promise is shown", async () => {
    api.get.mockImplementation(() => ok(REFS["/phish/landing-pages"]));
    render(<Landing canEdit />);
    expect(await screen.findByText(/password box is a prop/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByText(/discarded what you typed/)).toBeInTheDocument();
    expect(screen.getByText(/won’t build a landing page that copies a real third party/)).toBeInTheDocument();
  });
});

describe("Settings", () => {
  test("shows the external-recipient lock and saves verified domains", async () => {
    api.get.mockImplementation(() => ok({ verified_domains: ["acme.test"], public_base_url: "http://t/api/v1" }));
    api.put.mockImplementation(() => ok({ verified_domains: ["acme.test"], public_base_url: "http://t/api/v1" }, "Settings saved."));
    render(<Settings canEdit />);
    expect(await screen.findByText(/External recipients are refused/)).toBeInTheDocument();
    await screen.findByText("acme.test");   // wait for settings to load before saving
    fireEvent.click(screen.getByRole("button", { name: /Save settings/ }));
    await waitFor(() => expect(api.put).toHaveBeenCalledWith("/phish/settings", expect.objectContaining({ verified_domains: ["acme.test"] }), expect.anything()));
  });
});
