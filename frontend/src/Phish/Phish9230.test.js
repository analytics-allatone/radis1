/* v9.23.0 - the management dashboard, the Reports tab, recurring programmes and scheduling a campaign. */
import React from "react";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";
import "@testing-library/jest-dom";

import api from "../api/api";
import { downloadFile } from "../Console/scheduleFormat";
import Campaigns, { Results } from "./Campaigns";
import Overview from "./Overview";
import Programs from "./Programs";
import Reports from "./Reports";
import PhishPage from "./PhishPage";
import { fromLocalInput, scheduleText, toLocalInput } from "./phishApi";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), patch: jest.fn(), delete: jest.fn() } }));
jest.mock("../Console/scheduleFormat", () => ({ __esModule: true, downloadFile: jest.fn(() => Promise.resolve()) }));
jest.mock("../hooks/useCan", () => ({ __esModule: true, default: () => ({ read: true, write: true }), useCan: () => ({ read: true, write: true }) }));
jest.mock("react-router-dom", () => ({ __esModule: true, useSearchParams: () => [new URLSearchParams(""), jest.fn()] }));
jest.mock("recharts", () => { const P = ({ children }) => <div>{children}</div>; return { ResponsiveContainer: P, LineChart: P, Line: () => null, XAxis: () => null, YAxis: () => null, Tooltip: () => null, CartesianGrid: () => null }; });

const ok = (data, message = "ok") => Promise.resolve({ data: { data, message } });
const person = (email, over = {}) => ({ email, name: "", department: "Finance", score: 80, level: "high", change: 12, simulations: 4, clicked: 3, submitted: 2, reported: 0,
  repeat_clicker: true, last_outcome: "submitted", last_at: "2026-11-05T09:00:00+00:00", last_campaign: "Q4", trend: [0, 60, 100, 100], ...over });
const REPORT = { summary: { people: 60, campaigns: 4, emails_sent: 240, score: 20, level: "medium", distribution: { high: 6, medium: 18, low: 36 }, click_rate: 27.5, submit_rate: 15,
  report_rate: 32.1, repeat_clickers: 17, reporters: 46, click_rate_change: -10, report_rate_change: 10, method: "Risk score 0-100 per person: weighted average of the last six." },
departments: [{ department: "Finance", people: 10, score: 25, level: "medium", high: 1, medium: 4, low: 5, click_rate: 37.5, submit_rate: 20, report_rate: 35, repeat_clickers: 5 }],
trend: [{ id: 1, name: "Q3", click_rate: 23.3, submit_rate: 13.3, report_rate: 35 }, { id: 2, name: "Q4", click_rate: 13.3, submit_rate: 8.3, report_rate: 45 }],
top_people: [person("priya@acme.test", { name: "Priya Sharma" })] };
const REFS = {
  "/phish/audiences": { audiences: [{ id: 7, name: "All staff", count: 60 }] },
  "/phish/templates": { templates: [{ id: 1, name: "Payroll", difficulty: "hard", from_subject: "Confirm your payroll" }, { id: 2, name: "Parcel", difficulty: "easy", from_subject: "Your parcel" }] },
  "/phish/landing-pages": { landing_pages: [{ id: 3, name: "Company SSO, then reveal", kind: "login_reveal" }] },
  "/phish/senders": { senders: [{ id: 9, label: "Sim", identifier: "sim@acme.test", is_verified: true }] },
};
const route = (extra = {}) => api.get.mockImplementation((u) => {
  const all = { ...REFS, "/phish/reports/people": { total: 1, items: [person("priya@acme.test", { name: "Priya Sharma" })], departments: ["Finance", "Sales"] },
    "/phish/reports": REPORT, "/phish/programs": { programs: [] }, "/phish/overview": { campaigns: [] }, "/phish/campaigns": { campaigns: [] }, ...extra };
  const key = Object.keys(all).sort((a, b) => b.length - a.length).find((k) => u.startsWith(k));
  return ok(key ? all[key] : {});
});
beforeEach(() => { jest.clearAllMocks(); downloadFile.mockImplementation(() => Promise.resolve()); });

test("the dashboard leads with the organisation score, how it moved, and what is coming up", async () => {
  route({ "/phish/programs": { programs: [{ id: 1, name: "Monthly check", enabled: true, every_label: "every month", next_run_at: "2026-12-05T03:30:00+00:00" }] },
    "/phish/overview": { campaigns: [{ id: 9, name: "Q1 Invoice", status: "scheduled", start_at: "2027-01-12T03:30:00+00:00", click_rate: 0, report_rate: 0 }] } });
  render(<Overview onGo={() => {}} canEdit />);
  const score = await screen.findByTestId("phish-org-score");
  expect(score).toHaveTextContent("20");
  expect(score).toHaveTextContent("Medium risk");
  expect(screen.getByText(/▼ 10 pts better/)).toBeInTheDocument();          // a falling click rate is the improvement
  expect(screen.getByText(/▲ 10 pts better/)).toBeInTheDocument();          // a rising report rate too
  expect(screen.getByText("Priya Sharma")).toBeInTheDocument();
  expect(screen.getByText("Monthly check")).toBeInTheDocument();
  expect(screen.getAllByText("Q1 Invoice").length).toBeGreaterThanOrEqual(1);
  fireEvent.click(screen.getByRole("button", { name: "Executive report (PDF)" }));
  await waitFor(() => expect(downloadFile).toHaveBeenCalledWith("/phish/reports/export", expect.any(String), { format: "pdf" }));
});

test("with nothing sent yet the dashboard says so instead of showing zeros", async () => {
  route({ "/phish/reports": { summary: { people: 0, distribution: { high: 0, medium: 0, low: 0 } }, departments: [], trend: [], top_people: [] } });
  render(<Overview onGo={() => {}} />);
  expect(await screen.findByText("No results yet")).toBeInTheDocument();
  expect(screen.queryByTestId("phish-org-score")).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Executive report (PDF)" })).toBeDisabled();
});

test("Reports: filters reach the server, the CSV takes the same filters, and a person opens their history", async () => {
  route({ "/phish/reports/person": { ...person("priya@acme.test", { name: "Priya Sharma" }),
    history: [{ campaign_id: 1, campaign: "Q3", at: "2026-08-05T09:00:00+00:00", outcome: "clicked", points: 20, reported: true }] } });
  render(<Reports />);
  expect(await screen.findByText("Priya Sharma")).toBeInTheDocument();
  expect(screen.getByText("Repeat clicker")).toBeInTheDocument();
  fireEvent.click(screen.getByText("How the risk score is calculated"));
  expect(screen.getByText(/weighted average of the last six\.$/)).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Risk level"), { target: { value: "high" } });
  fireEvent.change(screen.getByLabelText("Department"), { target: { value: "Finance" } });
  await waitFor(() => expect(api.get).toHaveBeenCalledWith("/phish/reports/people", expect.objectContaining({ params: expect.objectContaining({ level: "high", department: "Finance", offset: 0 }) })));
  fireEvent.click(screen.getByRole("button", { name: "CSV of this list" }));
  await waitFor(() => expect(downloadFile).toHaveBeenCalledWith("/phish/reports/export", expect.any(String), { format: "csv", level: "high", department: "Finance" }));
  fireEvent.click(screen.getByText("Priya Sharma"));
  const dlg = await screen.findByRole("dialog");
  expect(within(dlg).getByText("and reported")).toBeInTheDocument();
  expect(within(dlg).getByText("Q3")).toBeInTheDocument();
});

test("Programmes: a programme needs its parts, saves once, and deleting asks in the page", async () => {
  route({ "/phish/programs": { programs: [{ id: 4, name: "Monthly check", enabled: true, every: "monthly", every_label: "every month", next_run_at: "2026-12-05T03:30:00+00:00",
    audience_id: 7, template_ids: [1, 2], landing_page_id: 3, account_id: 9, runs: 2, last_run_at: "2026-11-05T03:30:00+00:00", schedule: "all at once",
    spread_minutes: 0, window_start: null, window_end: null, weekdays_only: false, timezone: "UTC", last_error: "No public base URL is set." }] } });
  api.post.mockImplementation(() => ok({ id: 5 }, "Programme saved. First campaign: 05 Jan 2027 09:00 UTC, then every month."));
  api.delete.mockImplementation(() => ok({}, "Programme deleted. Its past campaigns are kept."));
  render(<Programs canEdit />);
  expect(await screen.findByText("Monthly check")).toBeInTheDocument();
  expect(screen.getByRole("alert")).toHaveTextContent("The last run did not send: No public base URL is set.");
  fireEvent.click(screen.getByRole("button", { name: /New programme/ }));
  const dlg = await screen.findByRole("dialog");
  fireEvent.click(within(dlg).getByRole("button", { name: "Save programme" }));
  expect(within(dlg).getByRole("alert")).toHaveTextContent("Give the programme a name.");
  fireEvent.change(within(dlg).getByLabelText("Name"), { target: { value: "Quarterly" } });
  fireEvent.change(within(dlg).getByLabelText("Audience"), { target: { value: "7" } });
  fireEvent.click(within(dlg).getByLabelText("Payroll"));
  fireEvent.click(within(dlg).getByLabelText("Parcel"));
  fireEvent.change(within(dlg).getByLabelText("Landing page"), { target: { value: "3" } });
  fireEvent.change(within(dlg).getByLabelText("Sending account"), { target: { value: "9" } });
  fireEvent.change(within(dlg).getByLabelText("Repeat"), { target: { value: "quarterly" } });
  fireEvent.click(within(dlg).getByRole("button", { name: "Save programme" }));
  expect(within(dlg).getByRole("alert")).toHaveTextContent("date and time of the first campaign");
  expect(api.post).not.toHaveBeenCalled();
  fireEvent.change(within(dlg).getByLabelText("First campaign starts"), { target: { value: "2027-01-05T09:00" } });
  fireEvent.change(within(dlg).getByLabelText("Sending hours"), { target: { value: "window" } });
  fireEvent.click(within(dlg).getByRole("button", { name: "Save programme" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledTimes(1));
  expect(api.post).toHaveBeenCalledWith("/phish/programs", expect.objectContaining({ name: "Quarterly", audience_id: 7, template_ids: [1, 2], landing_page_id: 3, account_id: 9,
    every: "quarterly", next_run_at: fromLocalInput("2027-01-05T09:00"), window_start: 9, window_end: 17 }), expect.anything());
  expect(await screen.findByText(/then every month\./)).toBeInTheDocument();
  // delete: asked in the page, and nothing is deleted until confirmed
  fireEvent.click(screen.getByRole("button", { name: "Delete" }));
  const ask = await screen.findByRole("dialog");
  expect(ask).toHaveTextContent("The 2 campaigns it already ran and their results are kept.");
  expect(api.delete).not.toHaveBeenCalled();
  fireEvent.click(within(ask).getByRole("button", { name: "Delete programme" }));
  await waitFor(() => expect(api.delete).toHaveBeenCalledWith("/phish/programs/4", expect.anything()));
});

test("a campaign with a start time is scheduled, not launched; a scheduled one can be taken off the schedule", async () => {
  route({ "/phish/campaigns": { campaigns: [{ id: 3, name: "Planned", status: "scheduled", start_at: "2027-01-12T03:30:00+00:00", spread_minutes: 480, window_start: 9, window_end: 17,
    weekdays_only: true, timezone: "Asia/Kolkata", click_rate: 0, report_rate: 0 },
  { id: 4, name: "Fell back", status: "draft", last_error: "The scheduled start on 2026-11-20 03:30 UTC did not happen: No public base URL is set.", click_rate: 0, report_rate: 0 }] } });
  api.post.mockImplementation((u) => (u.endsWith("/schedule") ? ok({ id: 55, status: "scheduled" }, "Scheduled for 12 Jan 2027 03:30 UTC; spread over 4 hour(s).")
    : u === "/phish/campaigns" ? ok({ id: 55 }) : ok({ status: "draft" }, "Back to a draft. It will not start by itself.")));
  api.patch.mockImplementation(() => ok({ id: 55 }));
  render(<Campaigns canEdit onGo={() => {}} />);
  expect(await screen.findByText("Planned")).toBeInTheDocument();
  expect(screen.getByText(/over 8 hours, 09:00–17:00, Monday to Friday, Asia\/Kolkata time/)).toBeInTheDocument();
  expect(screen.getByRole("alert")).toHaveTextContent("did not happen: No public base URL is set.");
  fireEvent.click(screen.getByRole("button", { name: "Take off schedule" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/phish/campaigns/3/unschedule", {}, expect.anything()));

  fireEvent.click(screen.getByRole("button", { name: /New campaign/ }));
  fireEvent.change(screen.getByPlaceholderText(/Benefits enrolment/), { target: { value: "Q1 Test" } });
  fireEvent.click(await screen.findByText("All staff"));
  fireEvent.click(screen.getByRole("button", { name: /Next/ }));
  fireEvent.click(await screen.findByText("Payroll"));
  fireEvent.click(screen.getByRole("button", { name: /Next/ }));
  fireEvent.click(await screen.findByText(/Company SSO/));
  fireEvent.click(screen.getByRole("button", { name: /Next/ }));
  await screen.findByText(/Sending account/);
  fireEvent.change(screen.getAllByRole("combobox")[0], { target: { value: "9" } });
  fireEvent.change(screen.getByLabelText("When to start"), { target: { value: "later" } });
  fireEvent.change(screen.getByLabelText("Start date and time"), { target: { value: "2027-01-12T09:00" } });
  fireEvent.change(screen.getByLabelText("Spread the e-mails"), { target: { value: "240" } });
  fireEvent.click(screen.getByRole("button", { name: /Next/ }));
  expect(await screen.findByText("over 4 hours")).toBeInTheDocument();                       // the review shows the plan
  expect(screen.queryByRole("button", { name: /Review & launch/ })).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Schedule campaign" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/phish/campaigns/55/schedule", { start_at: fromLocalInput("2027-01-12T09:00") }, expect.anything()));
  expect(api.post).not.toHaveBeenCalledWith(expect.stringContaining("/launch"), expect.anything(), expect.anything());
  expect(api.patch).toHaveBeenLastCalledWith("/phish/campaigns/55", expect.objectContaining({ start_at: fromLocalInput("2027-01-12T09:00"), spread_minutes: 240 }), expect.anything());
  expect(await screen.findByText(/Scheduled for 12 Jan 2027/)).toBeInTheDocument();
});

test("results of a planned campaign say what still goes out, and offer the export", async () => {
  api.get.mockImplementation(() => ok({ campaign: { id: 5, name: "Q1", status: "running" },
    funnel: { sent: 1, opened: 1, clicked: 0, submitted: 0, reported: 0, open_rate: 100, click_rate: 0, submit_rate: 0, report_rate: 0, targets: 3, not_sent: 0, waiting: 2 },
    targets: [], send_errors: [], schedule: { waiting: 2, next_at: "2026-11-30T03:30:00+00:00", last_at: "2026-11-30T05:30:00+00:00", description: "spread over 2 hour(s), Monday to Friday (UTC time)" } }));
  render(<Results id={5} canEdit onBack={() => {}} />);
  expect(await screen.findByTestId("phish-planned")).toHaveTextContent("2 e-mails still to go out");
  expect(screen.queryByRole("button", { name: /Send again/ })).not.toBeInTheDocument();        // the scheduler sends them, not a person
  fireEvent.click(screen.getByRole("button", { name: "Excel" }));
  await waitFor(() => expect(downloadFile).toHaveBeenCalledWith("/phish/campaigns/5/export", expect.any(String), { format: "xlsx" }));
});

test("the page has the two new tabs, and the small helpers hold", () => {
  route();
  render(<PhishPage />);
  expect(screen.getByRole("tab", { name: "Programmes" })).toBeInTheDocument();
  expect(screen.getByRole("tab", { name: "Reports" })).toBeInTheDocument();
  expect(scheduleText({ spread_minutes: 0 })).toBe("all at once");
  expect(scheduleText({ spread_minutes: 60, window_start: 9, window_end: 17, weekdays_only: true, timezone: "Asia/Kolkata" })).toBe("over 1 hour, 09:00–17:00, Monday to Friday, Asia/Kolkata time");
  expect(toLocalInput(fromLocalInput("2027-01-12T09:00"))).toBe("2027-01-12T09:00");
  expect(fromLocalInput("")).toBeNull();
});
