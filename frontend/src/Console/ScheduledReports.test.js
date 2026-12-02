/** Scheduled reports editor (Administration → Policies, v8.8). */
import React from "react";
import { MemoryRouter } from "react-router-dom";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";

import ScheduledReports from "./ScheduledReports";
import { validateDraft, toPayload, describeSchedule, emptyDraft, parseRecipients } from "./scheduleFormat";
import api from "../api/api";

jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), delete: jest.fn() },
}));

const META = {
  report_types: [{ id: "rbi", label: "RBI evidence report" }, { id: "soc2", label: "SOC 2 fleet" }],
  cadences: ["daily", "weekly", "monthly"],
  channels: [{ id: 4, name: "SOC Slack", type: "slack", kind: "slack", attaches_pdf: false },
             { id: 5, name: "IT Teams", type: "teams", kind: "teams", attaches_pdf: false }],
  sender_accounts: [{ id: 2, label: "Reports mailbox", channel_type: "outlook365", identifier: "reports@bank.in" }],
  env_email_sender: null,
};
const SCHED = { id: 7, name: "Weekly RBI pack", report_type: "rbi", report_label: "RBI evidence report", cadence: "weekly",
  run_time: "08:30", timezone: "Asia/Kolkata", day_of_week: 0, recipients: ["ciso@bank.in"], channel_ids: [4],
  enabled: true, next_run_at: "2026-11-02T03:00:00Z", last_status: "partial", last_run_at: "2026-10-26T03:00:00Z",
  last_error: "slack SOC Slack: 500", cron: "30 8 * * 1", sender_account_id: 2 };

function mockGet(rows = [SCHED]) {
  api.get.mockImplementation((url) => Promise.resolve({ data: { data:
    url === "/compliance/scheduled-reports" ? rows
      : url === "/compliance/report-types" ? META
        : url === "/compliance/scheduled-reports/7/runs" ? [{ id: 31, trigger: "manual", status: "ok", started_at: "2026-10-30T11:00:00Z",
          deliveries: [{ channel: "email", target: "ciso@bank.in", status: "ok" }], file_name: "guardlynx-rbi.pdf" }] : [] } }));
}

const ui = () => render(<MemoryRouter><ScheduledReports /></MemoryRouter>);

beforeEach(() => { jest.clearAllMocks(); });

test("helpers validate, describe and build the API payload", () => {
  const d = { ...emptyDraft(), name: "Daily", cadence: "monthly", day_of_month: 5, recipientsText: "a@b.in; bad", channel_ids: [4] };
  expect(validateDraft(d).recipients).toMatch(/bad/);
  expect(validateDraft({ ...d, recipientsText: "", channel_ids: [] }).recipients).toMatch(/at least one/);
  const ok = { ...d, recipientsText: "a@b.in, c@d.in" };
  expect(validateDraft(ok)).toEqual({});
  expect(toPayload(ok, META.channels)).toMatchObject({ cadence: "monthly", day_of_month: 5, day_of_week: null,
    recipients: ["a@b.in", "c@d.in"], channel_ids: [4], channels: ["email", "slack"], sender_account_id: null });
  expect(describeSchedule(SCHED)).toBe("Weekly on Monday at 08:30 (Asia/Kolkata)");
  expect(parseRecipients(" x@y.in\n z@w.in ,")).toEqual(["x@y.in", "z@w.in"]);
});

test("lists schedules with status and creates a new one with explicit Save", async () => {
  mockGet();
  api.post.mockResolvedValue({ data: { data: { id: 8 } } });
  ui();
  expect(await screen.findByText("Weekly RBI pack")).toBeInTheDocument();
  expect(screen.getByText("Weekly on Monday at 08:30 (Asia/Kolkata)")).toBeInTheDocument();
  expect(screen.getByText("partial")).toBeInTheDocument();

  fireEvent.click(screen.getByRole("button", { name: "New schedule" }));
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  expect(await screen.findByText("Give the schedule a name.")).toBeInTheDocument();
  expect(api.post).not.toHaveBeenCalled();

  fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Monthly SOC2" } });
  fireEvent.change(screen.getByLabelText("Report"), { target: { value: "soc2" } });
  fireEvent.change(screen.getByLabelText("Frequency"), { target: { value: "monthly" } });
  fireEvent.change(screen.getByLabelText("Day of month"), { target: { value: "3" } });
  fireEvent.change(screen.getByLabelText("Time"), { target: { value: "06:15" } });
  fireEvent.change(screen.getByLabelText(/Email recipients/), { target: { value: "audit@bank.in" } });
  fireEvent.click(screen.getByLabelText(/IT Teams/));
  fireEvent.change(screen.getByLabelText("Send email from"), { target: { value: "2" } });
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/compliance/scheduled-reports", expect.objectContaining({
    name: "Monthly SOC2", report_type: "soc2", cadence: "monthly", day_of_month: 3, run_time: "06:15",
    recipients: ["audit@bank.in"], channel_ids: [5], sender_account_id: 2, timezone: "Asia/Kolkata",
  }), expect.anything()));
});

test("Run now, history download list and in-page delete confirmation", async () => {
  mockGet();
  api.post.mockResolvedValue({ data: { data: { status: "ok", deliveries: [{}, {}] } } });
  api.delete.mockResolvedValue({ data: { data: { deleted: 7 } } });
  ui();
  await screen.findByText("Weekly RBI pack");
  fireEvent.click(screen.getByRole("button", { name: "Run now" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/compliance/scheduled-reports/7/run", null, expect.anything()));
  expect(await screen.findByText(/generated and delivered to 2 target/)).toBeInTheDocument();

  fireEvent.click(screen.getByRole("button", { name: "History" }));
  const hist = await screen.findByLabelText("Run history of Weekly RBI pack");
  expect(within(hist).getByRole("button", { name: "Download" })).toBeInTheDocument();

  fireEvent.click(screen.getByRole("button", { name: "Delete" }));
  const confirm = screen.getByRole("group", { name: "Confirm delete Weekly RBI pack" });
  fireEvent.click(within(confirm).getByRole("button", { name: "Cancel" }));
  expect(api.delete).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Delete" }));
  fireEvent.click(within(screen.getByRole("group", { name: "Confirm delete Weekly RBI pack" })).getByRole("button", { name: "Delete" }));
  await waitFor(() => expect(api.delete).toHaveBeenCalledWith("/compliance/scheduled-reports/7", expect.anything()));
});

test("edit pre-fills the form and saves with PUT; Cancel discards", async () => {
  mockGet();
  api.put.mockResolvedValue({ data: { data: SCHED } });
  ui();
  await screen.findByText("Weekly RBI pack");
  fireEvent.click(screen.getByRole("button", { name: "Edit" }));
  expect(screen.getByLabelText("Name")).toHaveValue("Weekly RBI pack");
  expect(screen.getByLabelText("Day")).toHaveValue("0");
  fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(screen.queryByLabelText("Name")).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Edit" }));
  fireEvent.change(screen.getByLabelText("Day"), { target: { value: "4" } });
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.put).toHaveBeenCalledWith("/compliance/scheduled-reports/7",
    expect.objectContaining({ day_of_week: 4, cadence: "weekly", channel_ids: [4], sender_account_id: 2 }), expect.anything()));
});
