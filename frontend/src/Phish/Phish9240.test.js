/* v9.24.0 - training and follow-up, approval before sending, Microsoft 365 directory audiences, the report mailbox. */
import React from "react";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";
import "@testing-library/jest-dom";

import api from "../api/api";
import Audiences from "./Audiences";
import Campaigns from "./Campaigns";
import PhishPage from "./PhishPage";
import Settings from "./Settings";
import Training from "./Training";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), patch: jest.fn(), delete: jest.fn() } }));
jest.mock("../Console/scheduleFormat", () => ({ __esModule: true, downloadFile: jest.fn(() => Promise.resolve()) }));
jest.mock("../hooks/useCan", () => ({ __esModule: true, default: () => ({ read: true, write: true }), useCan: () => ({ read: true, write: true }) }));
jest.mock("react-router-dom", () => ({ __esModule: true, useSearchParams: () => [new URLSearchParams("tab=training"), jest.fn()] }));
jest.mock("recharts", () => { const P = ({ children }) => <div>{children}</div>; return { ResponsiveContainer: P, LineChart: P, Line: () => null, XAxis: () => null, YAxis: () => null, Tooltip: () => null, CartesianGrid: () => null }; });

const ok = (data, message = "ok") => Promise.resolve({ data: { data, message } });
const fail = (detail, status = 400) => Promise.reject({ response: { status, data: { detail } } });
const LESSONS = [{ id: 1, title: "Spot a fake sign-in page", topic: "credential", summary: "Check the address first.", minutes: 3, builtin: true, questions_count: 3, needed: 2 },
  { id: 9, title: "How we pay suppliers", topic: "general", summary: "Our own rule.", minutes: 2, builtin: false, questions_count: 1, needed: 1 }];
const TRAINING = { summary: { assigned: 4, open: 1, overdue: 1, completed: 2, completion_rate: 50, people: 3 }, total: 2, lessons: LESSONS,
  items: [{ id: 11, email: "rahul@acme.test", name: "Rahul Mehta", department: "Sales", lesson: "Spot a fake sign-in page", reason: "clicked", status: "overdue",
    assigned_at: "2026-11-01T09:00:00+00:00", due_at: "2026-11-08T09:00:00+00:00", completed_at: null, score: null, attempts: 0, reminders_sent: 2, last_reminder_error: "The mail server refused the sign-in." },
  { id: 12, email: "priya@acme.test", name: "Priya Sharma", department: "Finance", lesson: "Spot a fake sign-in page", reason: "submitted", status: "completed",
    assigned_at: "2026-11-01T09:00:00+00:00", due_at: "2026-11-08T09:00:00+00:00", completed_at: "2026-11-02T10:00:00+00:00", score: 100, attempts: 2, reminders_sent: 0, last_reminder_error: null }] };
const SETTINGS = { verified_domains: ["acme.test"], public_base_url: "https://radis.acme.test/api/v1", require_approval: true, training_enabled: true, training_due_days: 7,
  reminder_days: 3, reminder_max: 2, notify_managers: false, report_mailbox: "phishing@acme.test", report_account_id: 5, report_last_check: "2026-11-26T08:00:00+00:00",
  report_last_ok: false, report_last_note: "The mailbox could not be read: 403 Access is denied." };
const SENDERS = { senders: [{ id: 9, label: "Sim", identifier: "sim@acme.test", channel_type: "gmail", is_verified: true }, { id: 5, label: "SOC M365", identifier: "soc@acme.test", channel_type: "outlook365", is_verified: true }] };
const camp = (id, name, approval, extra = {}) => ({ id, name, status: "draft", audience_id: 7, template_id: 1, landing_page_id: 3, account_id: 9, auto_train: true, run_days: 5,
  target_count: 0, spread_minutes: 0, window_start: null, window_end: null, weekdays_only: false, timezone: "UTC", program_id: null, last_error: null, approval, ...extra });
const route = (extra = {}) => api.get.mockImplementation((u) => {
  const all = { "/phish/training": TRAINING, "/phish/lessons/9": { ...LESSONS[1], body_html: "<p>Call back.</p>", questions: [{ q: "Bank details changed?", options: ["Pay", "Call back"], answer: 1, why: "Verify." }] },
    "/phish/settings": SETTINGS, "/phish/senders": SENDERS, "/phish/readiness": { ready: true, checks: [] }, "/phish/directories": { directories: [{ id: 3, name: "Acme tenant", tenant_domain: "acme.test" }] },
    "/phish/audiences": { audiences: [{ id: 7, name: "All staff", source: "entra", count: 60, auto_sync: true, directory_filter: null, last_sync_at: "2026-11-26T02:00:00+00:00", last_sync_ok: false,
      last_sync_note: "Microsoft 365 did not return the users: Insufficient privileges." }] },
    "/phish/templates": { templates: [{ id: 1, name: "Payroll", difficulty: "hard", from_subject: "Confirm your payroll" }] },
    "/phish/landing-pages": { landing_pages: [{ id: 3, name: "Company SSO, then reveal", kind: "login_reveal" }] },
    "/phish/campaigns": { campaigns: [], require_approval: false, me: "me@acme.test" }, ...extra };
  const key = Object.keys(all).sort((a, b) => b.length - a.length).find((k) => u.startsWith(k));
  return ok(key ? all[key] : {});
});

beforeEach(() => { route(); ["post", "put", "patch", "delete"].forEach((m) => api[m].mockImplementation(() => ok({}, "Done."))); });

test("the page has a Training tab", async () => {
  render(<PhishPage />);
  expect(screen.getByRole("tab", { name: "Training" })).toHaveAttribute("aria-selected", "true");
  expect(await screen.findByText("Lesson library")).toBeInTheDocument();
});

test("Training shows who is late, why a reminder failed, and sends a reminder", async () => {
  render(<Training canEdit />);
  const row = (await screen.findByText("Rahul Mehta")).closest("tr");
  expect(within(row).getByText("Overdue")).toBeInTheDocument();
  expect(within(row).getByRole("alert")).toHaveTextContent("Last one was not sent: The mail server refused the sign-in.");
  expect(screen.getByText("50%")).toBeInTheDocument();
  expect(screen.getByText("2 of 4")).toBeInTheDocument();
  // a finished lesson cannot be reminded
  expect(within(screen.getByText("Priya Sharma").closest("tr")).queryByRole("button", { name: "Remind" })).toBeNull();
  api.post.mockImplementationOnce(() => fail("No public base URL is set (Phishing simulation > Settings), so the lesson link would not open."));
  fireEvent.click(within(row).getByRole("button", { name: "Remind" }));
  expect(await screen.findByText(/No public base URL is set/)).toBeInTheDocument();
  expect(api.post).toHaveBeenCalledWith("/phish/training/11/remind", {}, expect.anything());
  // the status filter reaches the server
  fireEvent.change(screen.getByLabelText("Status"), { target: { value: "overdue" } });
  await waitFor(() => expect(api.get).toHaveBeenCalledWith("/phish/training", expect.objectContaining({ params: expect.objectContaining({ status: "overdue" }) })));
});

test("a lesson is assigned by hand to one address, and built-in lessons are read-only", async () => {
  render(<Training canEdit />);
  const builtin = (await screen.findByText("Built in")).closest(".ph-lrow");
  expect(within(builtin).queryByRole("button", { name: "Edit" })).toBeNull();
  expect(within(builtin).queryByRole("button", { name: "Delete" })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: /Assign a lesson/ }));
  const dlg = await screen.findByRole("dialog", { name: "Assign a lesson" });
  fireEvent.click(within(dlg).getByRole("button", { name: "Assign lesson" }));
  expect(within(dlg).getByRole("alert")).toHaveTextContent("Enter the person's e-mail address.");
  fireEvent.change(within(dlg).getByLabelText("E-mail address"), { target: { value: " neha@acme.test " } });
  fireEvent.change(within(dlg).getByLabelText("Lesson"), { target: { value: "9" } });
  api.post.mockImplementationOnce(() => fail("Someone@gmail.com is not in your verified domains - a lesson can only be assigned to your own people."));
  fireEvent.click(within(dlg).getByRole("button", { name: "Assign lesson" }));
  expect(await within(dlg).findByText(/not in your verified domains/)).toBeInTheDocument();      // the dialog stays open with the reason
  expect(api.post).toHaveBeenCalledWith("/phish/training/assign", { email: "neha@acme.test", lesson_id: 9, account_id: null }, expect.anything());
});

test("the lesson editor saves questions with the marked right answer; delete asks in the page", async () => {
  render(<Training canEdit />);
  const own = (await screen.findByText("Yours")).closest(".ph-lrow");
  fireEvent.click(within(own).getByRole("button", { name: "Edit" }));
  const dlg = await screen.findByRole("dialog", { name: "Edit lesson" });
  expect(within(dlg).getByLabelText("Option 2 of question 1 is the right answer")).toBeChecked();
  fireEvent.click(within(dlg).getByRole("button", { name: "＋ Option" }));
  fireEvent.change(within(dlg).getByLabelText("Option 3 of question 1"), { target: { value: "Ask finance" } });
  fireEvent.click(within(dlg).getByLabelText("Option 3 of question 1 is the right answer"));
  expect(within(dlg).getByText(/passes with 1 of 1 right/)).toBeInTheDocument();
  fireEvent.click(within(dlg).getByRole("button", { name: "Save lesson" }));
  await waitFor(() => expect(api.put).toHaveBeenCalledWith("/phish/lessons/9", expect.objectContaining({
    title: "How we pay suppliers", topic: "general", questions: [{ q: "Bank details changed?", options: ["Pay", "Call back", "Ask finance"], answer: 2, why: "Verify." }] }), expect.anything()));
  fireEvent.click(within((await screen.findByText("Yours")).closest(".ph-lrow")).getByRole("button", { name: "Delete" }));
  expect(api.delete).not.toHaveBeenCalled();                                                     // not before the in-page confirmation
  fireEvent.click(within(await screen.findByRole("dialog", { name: /Delete “How we pay suppliers”/ })).getByRole("button", { name: "Delete lesson" }));
  await waitFor(() => expect(api.delete).toHaveBeenCalledWith("/phish/lessons/9", expect.anything()));
});

test("Settings: approval, training and the report mailbox are loaded, saved and explained", async () => {
  render(<Settings canEdit onGo={() => {}} />);
  const approval = await screen.findByLabelText(/A second person must approve every campaign/);
  await waitFor(() => expect(approval).toBeChecked());
  expect(screen.getByText(/The last check failed: The mailbox could not be read: 403 Access is denied\./)).toBeInTheDocument();
  expect(screen.getByLabelText("Read it with")).toHaveValue("5");
  expect(within(screen.getByLabelText("Read it with")).queryByText(/sim@acme.test/)).toBeNull();     // Gmail cannot read a mailbox here
  // switching approval off asks first, in the page
  fireEvent.click(approval);
  const dlg = await screen.findByRole("dialog", { name: "Switch approval off?" });
  expect(approval).toBeChecked();
  fireEvent.click(within(dlg).getByRole("button", { name: "Keep approval" }));
  expect(approval).toBeChecked();
  fireEvent.change(screen.getByLabelText("Reminders at most"), { target: { value: "4" } });
  fireEvent.click(screen.getByLabelText(/Tell the manager/));
  api.put.mockImplementationOnce(() => ok({ ...SETTINGS, reminder_max: 4, notify_managers: true }));
  fireEvent.click(screen.getByRole("button", { name: "Save settings" }));
  await waitFor(() => expect(api.put).toHaveBeenCalledWith("/phish/settings", { verified_domains: ["acme.test"], public_base_url: "https://radis.acme.test/api/v1",
    require_approval: true, training_enabled: true, training_due_days: 7, reminder_days: 3, reminder_max: 4, notify_managers: true,
    report_mailbox: "phishing@acme.test", report_account_id: 5 }, expect.anything()));
  api.post.mockImplementationOnce(() => ok({ messages: 3, reported: 1 }, "3 new message(s): 1 simulation(s) marked as reported."));
  fireEvent.click(screen.getByRole("button", { name: "Check now" }));
  expect(await screen.findByText("3 new message(s): 1 simulation(s) marked as reported.")).toBeInTheDocument();
  expect(api.post).toHaveBeenCalledWith("/phish/report-mailbox/check", {}, expect.anything());
});

test("Audiences: a Microsoft 365 audience is created, synced, and says why a sync failed", async () => {
  render(<Audiences canEdit />);
  const row = (await screen.findByText("All staff")).closest(".ph-lrow");
  expect(within(row).getByRole("alert")).toHaveTextContent("The last sync failed");
  expect(within(row).getByRole("alert")).toHaveTextContent("Insufficient privileges");
  api.post.mockImplementationOnce(() => ok({ added: 2, total: 62 }, "62 people from Acme tenant: 2 added, 0 updated, 0 removed."));
  fireEvent.click(within(row).getByRole("button", { name: "Sync now" }));
  expect(await screen.findByText("62 people from Acme tenant: 2 added, 0 updated, 0 removed.")).toBeInTheDocument();
  expect(api.post).toHaveBeenCalledWith("/phish/audiences/7/sync", {}, expect.anything());
  // deleting asks in the page
  fireEvent.click(within(row).getByRole("button", { name: "Delete" }));
  expect(api.delete).not.toHaveBeenCalled();
  fireEvent.click(within(await screen.findByRole("dialog", { name: /Delete “All staff”/ })).getByRole("button", { name: "Cancel" }));
  // a new one that follows the directory
  fireEvent.click(screen.getByRole("button", { name: /New audience/ }));
  const dlg = await screen.findByRole("dialog", { name: "New audience" });
  fireEvent.change(within(dlg).getByPlaceholderText("All staff"), { target: { value: "Finance team" } });
  fireEvent.change(within(dlg).getAllByRole("combobox")[0], { target: { value: "entra" } });
  await waitFor(() => expect(within(dlg).getByLabelText("Directory")).toHaveValue("3"));          // the only directory is chosen
  fireEvent.change(within(dlg).getByLabelText(/Only this department/), { target: { value: "Finance" } });
  api.post.mockImplementation((u) => (u === "/phish/audiences" ? ok({ id: 8, name: "Finance team", source: "entra" }) : ok({ added: 12 }, "12 people from Acme tenant: 12 added, 0 updated, 0 removed.")));
  fireEvent.click(within(dlg).getByRole("button", { name: "Create and sync" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/phish/audiences", { name: "Finance team", source: "entra", domain: null, entra_connector_id: 3, directory_filter: "Finance", auto_sync: true }, expect.anything()));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/phish/audiences/8/sync", {}, expect.anything()));
  expect(await screen.findByText("12 people from Acme tenant: 12 added, 0 updated, 0 removed.")).toBeInTheDocument();
});

test("Campaigns: nobody approves their own campaign; another person approves or rejects with a reason", async () => {
  const mine = camp(1, "My own", { status: "pending", requested_by: "Me@acme.test", requested_at: "2026-11-26T08:00:00+00:00", note: "Q4 baseline" });
  const theirs = camp(2, "Their campaign", { status: "pending", requested_by: "asha@acme.test", requested_at: "2026-11-26T08:00:00+00:00", note: null });
  const prog = camp(3, "Monthly · 26 Nov", { status: "pending", requested_by: "programme: Monthly", requested_at: "2026-11-26T08:00:00+00:00", note: null }, { program_id: 4 });
  const done = camp(4, "Approved one", { status: "approved", decided_by: "asha@acme.test", decided_at: "2026-11-26T09:00:00+00:00" });
  const fresh = camp(5, "Fresh draft", { status: "none" });
  route({ "/phish/campaigns": { campaigns: [mine, theirs, prog, done, fresh], require_approval: true, me: "me@acme.test" } });
  render(<Campaigns canEdit onGo={() => {}} />);
  const rowOf = async (name) => (await screen.findByText(name)).closest(".ph-lrow");
  const own = await rowOf("My own");
  expect(within(own).getByRole("button", { name: "Approve" })).toBeDisabled();
  expect(within(own).getByText(/another person has to approve it/)).toBeInTheDocument();
  expect(within(own).queryByRole("button", { name: "Continue" })).toBeNull();
  expect(within(await rowOf("Fresh draft")).getByText("Needs approval")).toBeInTheDocument();
  expect(within(await rowOf("Approved one")).getByText(/by asha@acme.test/)).toBeInTheDocument();

  // reject needs a reason
  const other = await rowOf("Their campaign");
  fireEvent.click(within(other).getByRole("button", { name: "Reject" }));
  let dlg = await screen.findByRole("dialog", { name: /Reject “Their campaign”/ });
  fireEvent.click(within(dlg).getByRole("button", { name: "Reject campaign" }));
  expect(within(dlg).getByRole("alert")).toHaveTextContent("Say why");
  expect(api.post).not.toHaveBeenCalled();
  fireEvent.change(within(dlg).getByLabelText(/Why/), { target: { value: "Not in December" } });
  fireEvent.click(within(dlg).getByRole("button", { name: "Reject campaign" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/phish/campaigns/2/reject", { note: "Not in December" }, expect.anything()));

  // approving a programme's campaign says that it sends now; a refusal stays in the dialog
  fireEvent.click(within(await rowOf("Monthly · 26 Nov")).getByRole("button", { name: "Approve" }));
  dlg = await screen.findByRole("dialog", { name: /Approve “Monthly · 26 Nov”/ });
  expect(within(dlg).getByText(/Approving it sends it now/)).toBeInTheDocument();
  api.post.mockImplementationOnce(() => fail("You asked for this approval, so you cannot give it. Another person has to approve the campaign.", 403));
  fireEvent.click(within(dlg).getByRole("button", { name: "Approve" }));
  expect(await within(dlg).findByText(/you cannot give it/)).toBeInTheDocument();
  api.post.mockImplementationOnce(() => ok({}, "Approved. 3 e-mail(s) sent."));
  fireEvent.click(within(dlg).getByRole("button", { name: "Approve" }));
  expect(await screen.findByText("Approved. 3 e-mail(s) sent.")).toBeInTheDocument();
  expect(api.post).toHaveBeenLastCalledWith("/phish/campaigns/3/approve", { note: "" }, expect.anything());

  // an approved draft is launched from the list, after the usual confirmation
  fireEvent.click(within(await rowOf("Approved one")).getByRole("button", { name: /Launch/ }));
  dlg = await screen.findByRole("dialog", { name: /Launch “Approved one”/ });
  api.post.mockImplementationOnce(() => ok({ sent: 60, failed: 0 }, "60 e-mail(s) sent."));
  fireEvent.click(within(dlg).getByRole("button", { name: "Confirm launch" }));
  await waitFor(() => expect(api.post).toHaveBeenLastCalledWith("/phish/campaigns/4/launch", {}, expect.anything()));
});

test("Campaign wizard: with approval required the last step asks for approval instead of launching", async () => {
  const fresh = camp(5, "Fresh draft", { status: "none" });
  const done = camp(4, "Approved one", { status: "approved", decided_by: "asha@acme.test", decided_at: "2026-11-26T09:00:00+00:00" });
  route({ "/phish/campaigns": { campaigns: [fresh, done], require_approval: true, me: "me@acme.test" } });
  api.patch.mockImplementation(() => ok({ id: 5 }));
  const { unmount } = render(<Campaigns canEdit onGo={() => {}} />);
  fireEvent.click(within((await screen.findByText("Fresh draft")).closest(".ph-lrow")).getByRole("button", { name: "Continue" }));
  for (let i = 0; i < 4; i += 1) { fireEvent.click(await screen.findByRole("button", { name: "Next ›" })); await waitFor(() => expect(api.patch).toHaveBeenCalledTimes(i + 1)); }
  expect(screen.queryByRole("button", { name: /Review & launch/ })).toBeNull();
  expect(screen.getByText(/Approval is required \(Settings\)/)).toBeInTheDocument();
  fireEvent.click(await screen.findByRole("button", { name: "Save & request approval" }));
  const dlg = await screen.findByRole("dialog", { name: /Ask for approval of “Fresh draft”/ });
  fireEvent.change(within(dlg).getByLabelText(/Note for the approver/), { target: { value: "Q4 baseline" } });
  api.post.mockImplementationOnce(() => ok({}, "Sent for approval. Another person with access to Phishing simulation has to approve it."));
  fireEvent.click(within(dlg).getByRole("button", { name: "Request approval" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/phish/campaigns/5/request-approval", { note: "Q4 baseline" }, expect.anything()));
  expect(await screen.findByText(/Sent for approval/)).toBeInTheDocument();
  unmount();

  // an approved campaign can be launched from the wizard - until who gets what is changed
  api.patch.mockClear();
  render(<Campaigns canEdit onGo={() => {}} />);
  fireEvent.click(within((await screen.findByText("Approved one")).closest(".ph-lrow")).getByRole("button", { name: "Continue" }));
  for (let i = 0; i < 4; i += 1) { fireEvent.click(await screen.findByRole("button", { name: "Next ›" })); await waitFor(() => expect(api.patch).toHaveBeenCalledTimes(i + 1)); }
  expect(await screen.findByRole("button", { name: /Review & launch/ })).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Save & request approval" })).toBeNull();
});
