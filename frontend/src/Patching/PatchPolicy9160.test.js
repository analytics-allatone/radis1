/* v9.16: monthly schedules, rings and HA order in the schedule editor; Policy (SLA, deferral), Approvals, Exceptions,
   Blackout dates, Rings; the blackout confirmation of Install updates. */
import React, { useState } from "react";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";
import "@testing-library/jest-dom";

import api from "../api/api";
import ScheduleEditor from "./ScheduleEditor";
import PatchOps from "./PatchOps";
import InstallWizard from "./InstallWizard";
import { PolicyPanel, ApprovalsPanel, ExceptionsPanel, BlackoutsPanel, RingsPanel } from "./PatchPolicyPanels";
import { validateSchedule, scheduleBody, monthlyBody, emptySchedule } from "./patchJobs";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), delete: jest.fn() } }));

const ok = (data, message) => Promise.resolve({ data: { data, message } });
const fail = (status, detail) => Promise.reject({ response: { status, data: { detail } } });
beforeEach(() => { jest.clearAllMocks(); api.get.mockImplementation(() => ok([])); });

test("helpers: the monthly rule, and what a save always carries", () => {
  expect(monthlyBody({ type: "nth_weekday", nth: "2", weekday: 1, offset_days: "4", months: [10, 1], day: 9 })).toEqual({ type: "nth_weekday", nth: 2, weekday: 1, offset_days: 4, months: [1, 10] });
  expect(monthlyBody({ type: "last_weekday", weekday: 6, nth: 3, months: [] })).toEqual({ type: "last_weekday", weekday: 6, months: [] });
  expect(monthlyBody({ type: "day", day: "31", months: [] })).toEqual({ type: "day", day: 31, months: [] });
  const s = { ...emptySchedule("Asia/Kolkata"), name: "x", frequency: "monthly", monthly: { type: "day", day: 15, months: [] }, use_rings: true, ring_gap_days: "2" };
  expect(scheduleBody(s)).toEqual({ frequency: "monthly", weekdays: [6], monthly: { type: "day", day: 15, months: [] }, window_start: "02:00", window_minutes: 180,
    timezone: "Asia/Kolkata", use_rings: true, ring_gap_days: 2, ha_order: true });
  // a weekly schedule sends no rule; rings off sends no gap
  expect(scheduleBody({ ...s, frequency: "weekly", use_rings: false })).toMatchObject({ monthly: null, use_rings: false, ring_gap_days: 0 });
  expect(validateSchedule({ ...s, monthly: null }).monthly).toBe("Choose which day of the month.");
  expect(validateSchedule({ ...s, monthly: { type: "day", day: 40 } }).monthly).toBe("Day 1 to 31.");
  expect(validateSchedule({ ...s, monthly: { type: "nth_weekday", nth: 2, weekday: 1, offset_days: 30 } }).monthly).toBe("The offset is 0 to 27 days.");
  expect(validateSchedule({ ...s, ring_gap_days: 45 }).ring_gap_days).toBe("0 to 30 days.");
  expect(validateSchedule(s)).toEqual({});
});

function Editor({ start }) {
  const [v, setV] = useState(start);
  return (<><ScheduleEditor value={v} onChange={setV} /><output data-testid="v">{JSON.stringify(scheduleBody(v))}</output></>);
}

test("schedule editor: 2nd Tuesday plus 4 days, only some months, rings and HA order; a blackout window is marked", async () => {
  api.get.mockImplementation(() => ok(["UTC", "Asia/Kolkata"]));
  api.post.mockImplementation(() => ok({ description: "the 2nd Tue + 4 days of every month at 22:00 (Asia/Kolkata), 3 h window",
    windows: [{ start: "2026-12-12T16:30:00+00:00", end: "x", local: "Sat 2026-12-12 22:00 IST", blackout: null },
      { start: "2027-01-16T16:30:00+00:00", end: "x", local: "Sat 2027-01-16 22:00 IST", blackout: "Year-end closing" }] }));
  render(<Editor start={{ ...emptySchedule("Asia/Kolkata"), name: "Monthly", window_start: "22:00" }} />);
  expect(screen.queryByRole("group", { name: "Day of the month" })).toBeNull();
  fireEvent.click(screen.getByRole("radio", { name: "Monthly" }));
  const box = screen.getByRole("group", { name: "Day of the month" });
  expect(within(box).getByRole("radio", { name: "A weekday of the month (2nd Tuesday)" })).toBeChecked();
  expect(within(box).getByLabelText("Which")).toHaveValue("2");
  expect(within(box).getByLabelText("Weekday")).toHaveValue("1");
  fireEvent.change(within(box).getByLabelText("Plus days after it"), { target: { value: "4" } });
  await waitFor(() => expect(api.post).toHaveBeenLastCalledWith("/patching/schedules/preview", { frequency: "monthly", weekdays: [6],
    monthly: { type: "nth_weekday", nth: 2, weekday: 1, offset_days: 4, months: [] }, window_start: "22:00", window_minutes: 180, timezone: "Asia/Kolkata", count: 4 }, expect.anything()));
  expect(await screen.findByText(/Sat 2026-12-12 22:00 IST/)).toBeInTheDocument();
  expect(screen.getByText(/skipped: blackout Year-end closing/)).toBeInTheDocument();
  // quarterly
  for (const m of ["Jan", "Apr", "Jul", "Oct"]) fireEvent.click(within(box).getByRole("checkbox", { name: m }));
  expect(JSON.parse(screen.getByTestId("v").textContent).monthly.months).toEqual([1, 4, 7, 10]);
  // last Sunday: no "which", no offset
  fireEvent.click(within(box).getByRole("radio", { name: "The last weekday (last Sunday)" }));
  fireEvent.change(within(box).getByLabelText("Weekday"), { target: { value: "6" } });
  expect(within(box).queryByLabelText("Plus days after it")).toBeNull();
  expect(JSON.parse(screen.getByTestId("v").textContent).monthly).toEqual({ type: "last_weekday", weekday: 6, months: [1, 4, 7, 10] });
  // a day of the month
  fireEvent.click(within(box).getByRole("radio", { name: "A day of the month" }));
  fireEvent.change(within(box).getByLabelText(/^Day \(31 = the last day/), { target: { value: "45" } });
  expect(within(box).getByText("Day 1 to 31.")).toBeInTheDocument();
  // rings are off until ticked; HA order is on by default
  const order = screen.getByRole("group", { name: "Order" });
  expect(within(order).getByRole("checkbox", { name: /Machines of the same HA set one at a time/ })).toBeChecked();
  expect(within(order).queryByLabelText("Days between the rings")).toBeNull();
  fireEvent.click(within(order).getByRole("checkbox", { name: /Patch in rings: Test, then Pilot, then Production/ }));
  fireEvent.change(within(order).getByLabelText("Days between the rings"), { target: { value: "2" } });
  expect(within(order).getByText(/A ring starts only when the ring before it has finished with no failed machine/)).toBeInTheDocument();
  expect(JSON.parse(screen.getByTestId("v").textContent)).toMatchObject({ use_rings: true, ring_gap_days: 2, ha_order: true });
});

const POLICY = { sla_critical_days: 7, sla_important_days: 30, kev_as_critical: true, defer_days: 0, timezone: "UTC", saved: false, updated_by: null };
const SLA = { policy: POLICY, totals: { machines: 3, compliant: 1, percent: 33.3, critical_overdue: 2, important_overdue: 1, kev_overdue: 1, excepted: 1 },
  agents: [{ agent_name: "erp-app-01", os: "windows", compliant: false, kev_overdue: 1, critical_overdue: 2, important_overdue: 0, within: 3, excepted: 0, worst_overdue_days: 9,
    overdue: [{ item: "KB5070100", title: ".NET (KB5070100)", severity: "security", sla: "critical", days: 7, age: 16, kev: true, overdue_by: 9 },
      { item: "KB5070000", title: "Cumulative", severity: "critical", sla: "critical", days: 7, age: 9, kev: false, overdue_by: 2 }] },
  { agent_name: "db-01", os: "linux", compliant: false, kev_overdue: 0, critical_overdue: 0, important_overdue: 1, within: 0, excepted: 1, worst_overdue_days: 4,
    overdue: [{ item: "kernel", title: "kernel", severity: "security", sla: "important", days: 30, age: 34, kev: false, overdue_by: 4 }] },
  { agent_name: "web-01", os: "linux", compliant: true, kev_overdue: 0, critical_overdue: 0, important_overdue: 0, within: 2, excepted: 0, worst_overdue_days: 0, overdue: [] }] };

test("Policy: the defaults are said to be defaults, Save sends the numbers, the SLA table puts the exploited update first", async () => {
  let pol = POLICY;
  api.get.mockImplementation((url) => (url === "/patching/policy" ? ok(pol) : url === "/patching/sla" ? ok(SLA) : ok(["UTC", "Asia/Kolkata"])));
  api.put.mockImplementation((url, body) => { pol = { ...body, saved: true, updated_by: "admin@example.com", updated_at: "2026-11-21T06:00:00Z" }; return ok(pol, "patch policy saved"); });
  render(<PolicyPanel canAdmin />);
  expect(await screen.findByText(/Nothing is saved yet: the defaults below apply/)).toBeInTheDocument();
  expect(screen.getByLabelText("Critical updates: install within (days)")).toHaveValue(7);
  expect(screen.getByLabelText("Important security updates: install within (days)")).toHaveValue(30);
  expect(screen.getByRole("checkbox", { name: /actively exploited vulnerability \(CISA KEV\) gets the critical limit/ })).toBeChecked();
  // critical may not be longer than important
  fireEvent.change(screen.getByLabelText("Critical updates: install within (days)"), { target: { value: "45" } });
  expect(screen.getByText("The limit for critical updates cannot be longer than the limit for important ones.")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
  fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(screen.getByLabelText("Critical updates: install within (days)")).toHaveValue(7);
  fireEvent.change(screen.getByLabelText("Critical updates: install within (days)"), { target: { value: "5" } });
  fireEvent.change(screen.getByLabelText("Deferral: install only updates released at least (days) ago"), { target: { value: "14" } });
  expect(api.put).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.put).toHaveBeenCalledWith("/patching/policy", expect.objectContaining({ sla_critical_days: 5, sla_important_days: 30, kev_as_critical: true, defer_days: 14 }), expect.anything()));
  expect(await screen.findByRole("status")).toHaveTextContent("patch policy saved");
  expect(await screen.findByText(/last saved by admin@example.com/)).toBeInTheDocument();
  // the table
  const totals = screen.getByRole("group", { name: "SLA totals" });
  expect(within(totals).getByText("Machines within the SLA").parentElement).toHaveTextContent("1 of 3");
  expect(within(totals).getByText("Actively exploited, overdue").parentElement).toHaveTextContent("1");
  const row = screen.getByRole("row", { name: /erp-app-01/ });
  expect(row).toHaveTextContent("overdue by up to 9 d");
  expect(row).toHaveTextContent("1 actively exploited, 2 critical, 0 important");
  expect(screen.getByRole("row", { name: /web-01/ })).toHaveTextContent("within the SLA");
  fireEvent.click(within(row).getByRole("button", { name: "Overdue updates of erp-app-01" }));
  const items = within(screen.getByRole("list", { name: "Overdue on erp-app-01" })).getAllByRole("listitem");
  expect(items[0]).toHaveTextContent("KB5070100");
  expect(items[0]).toHaveTextContent("actively exploited");
  expect(items[0]).toHaveTextContent("pending 16 days, limit 7 days: 9 day(s) over");
});

test("Policy: someone who is not an admin can read but not change", async () => {
  api.get.mockImplementation((url) => (url === "/patching/policy" ? ok({ ...POLICY, saved: true }) : url === "/patching/sla" ? ok({ ...SLA, agents: [], totals: { machines: 0 } }) : ok([])));
  render(<PolicyPanel canAdmin={false} />);
  expect(await screen.findByLabelText("Critical updates: install within (days)")).toBeDisabled();
  expect(screen.queryByRole("button", { name: "Save" })).toBeNull();
  expect(screen.getByText("No machine has reported its updates yet. Agents scan every 6 hours.")).toBeInTheDocument();
});

const UPDATES = { defer_days: 14, total: 3, deferred: 1, approved: 1, updates: [
  { item_id: "KB5070000", title: "2026-11 Cumulative Update", severity: "critical", machines: 12, age: 3, has_release_date: true, state: "deferred", days_left: 11, release_on: "2026-12-02" },
  { item_id: "openssl-libs", title: "openssl-libs", severity: "security", machines: 4, age: 2, has_release_date: false, state: "approved", approved_by: "ciso@example.com", note: "exploited" },
  { item_id: "curl", title: "curl", severity: "other", machines: 9, age: 40, has_release_date: false, state: "due" }] };

test("Approvals: a held update is approved with a reason, an approval is taken back after a question", async () => {
  api.get.mockImplementation(() => ok(UPDATES));
  api.post.mockImplementation(() => ok({}, "KB5070000 approved - it is installed at the next run"));
  api.delete.mockImplementation(() => ok({}, "approval removed"));
  render(<ApprovalsPanel canAdmin />);
  expect(await screen.findByText(/Updates released less than 14 days ago are held back: 1 held now, 1 approved/)).toBeInTheDocument();
  const row = screen.getByRole("row", { name: /KB5070000/ });
  expect(row).toHaveTextContent("12");
  expect(row).toHaveTextContent("held 11 more day(s), until");
  expect(screen.queryByRole("row", { name: /curl/ })).toBeNull();                     // only the held ones by default
  fireEvent.click(within(row).getByRole("button", { name: "Approve KB5070000" }));
  expect(api.post).not.toHaveBeenCalled();
  const box = screen.getByRole("group", { name: "Approve update" });
  expect(box).toHaveTextContent("although it is younger than 14 days");
  fireEvent.change(within(box).getByLabelText("Why (kept with the approval)"), { target: { value: "fixes the SMB bug" } });
  fireEvent.click(within(box).getByRole("button", { name: "Approve" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/patching/updates/approve", { item_id: "KB5070000", note: "fixes the SMB bug" }, expect.anything()));
  expect(await screen.findByRole("status")).toHaveTextContent("KB5070000 approved");
  fireEvent.change(screen.getByLabelText("Show"), { target: { value: "all" } });
  expect(screen.getByRole("row", { name: /curl/ })).toHaveTextContent("40 d (since first seen)");
  const ap = screen.getByRole("row", { name: /openssl-libs/ });
  expect(ap).toHaveTextContent("approved by ciso@example.com");
  fireEvent.click(within(ap).getByRole("button", { name: "Take back the approval of openssl-libs" }));
  expect(api.delete).not.toHaveBeenCalled();
  fireEvent.click(within(screen.getByRole("alertdialog", { name: "Take back approval" })).getByRole("button", { name: "Take back" }));
  await waitFor(() => expect(api.delete).toHaveBeenCalledWith("/patching/updates/approve", expect.objectContaining({ params: { item_id: "openssl-libs" } })));
});

test("Approvals without a deferral say that nothing is held; a viewer has no buttons", async () => {
  api.get.mockImplementation(() => ok({ ...UPDATES, defer_days: 0, deferred: 0, updates: UPDATES.updates.map((u) => ({ ...u, state: u.state === "deferred" ? "off" : u.state })) }));
  render(<ApprovalsPanel canAdmin={false} />);
  expect(await screen.findByText(/No deferral is set \(Policy\)/)).toBeInTheDocument();
  expect(screen.getByText("Nothing is held back: no deferral is set.")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /Approve/ })).toBeNull();
});

const EXC = [{ id: 4, agent_name: "erp-app-01", item_id: "KB5070100", reason: "ERP vendor has not certified it", approver: "CIO", expires_on: "2026-12-15", created_by: "admin@example.com",
  state: "active", days_left: 5 }, { id: 3, agent_name: "kiosk-07", item_id: null, reason: "replaced next month", approver: "IT head", expires_on: "2026-12-31", created_by: "admin@example.com",
  state: "active", days_left: 40 }];

test("Exceptions: needs machine or update, reason, approver and an end date; ending asks first", async () => {
  api.get.mockImplementation((url) => (url === "/patching/rings" ? ok({ agents: [{ agent_name: "erp-app-01" }, { agent_name: "kiosk-07" }], counts: {}, ha_sets: [] }) : ok(EXC)));
  api.post.mockImplementation((url) => ok({}, url.endsWith("/end") ? "exception ended" : "exception recorded"));
  render(<ExceptionsPanel canAdmin />);
  const r = await screen.findByRole("row", { name: /KB5070100/ });
  expect(r).toHaveTextContent("active, 5 day(s) left");
  expect(r).toHaveTextContent("CIO");
  expect(screen.getByRole("row", { name: /every update on kiosk-07/ })).toHaveTextContent("active, 40 day(s) left");
  fireEvent.click(screen.getByRole("button", { name: "Add exception" }));
  const form = screen.getByRole("region", { name: "New exception" });
  const save = within(form).getByRole("button", { name: "Save exception" });
  expect(save).toBeDisabled();
  expect(within(form).getByText("Choose the machine.")).toBeInTheDocument();
  fireEvent.click(within(form).getByRole("radio", { name: "One update on one machine" }));
  fireEvent.change(within(form).getByLabelText("Machine"), { target: { value: "erp-app-01" } });
  fireEvent.change(within(form).getByLabelText("Update (KB number or package name)"), { target: { value: " KB5070000 " } });
  fireEvent.change(within(form).getByLabelText("Reason"), { target: { value: "breaks the label printer driver" } });
  expect(within(form).getByText("Name who approved it.")).toBeInTheDocument();
  fireEvent.change(within(form).getByLabelText("Approved by"), { target: { value: "Plant manager" } });
  fireEvent.change(within(form).getByLabelText("Last day of the exception"), { target: { value: "2020-01-01" } });
  expect(within(form).getByText("The last day cannot be in the past.")).toBeInTheDocument();
  const until = new Date(Date.now() + 20 * 86400000).toISOString().slice(0, 10);
  fireEvent.change(within(form).getByLabelText("Last day of the exception"), { target: { value: until } });
  expect(save).toBeEnabled();
  fireEvent.click(save);
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/patching/exceptions", { agent_name: "erp-app-01", item_id: "KB5070000", reason: "breaks the label printer driver",
    approver: "Plant manager", expires_on: until }, expect.anything()));
  // a whole machine sends no update
  fireEvent.click(await screen.findByRole("button", { name: "Add exception" }));
  const f2 = screen.getByRole("region", { name: "New exception" });
  fireEvent.change(within(f2).getByLabelText("Machine"), { target: { value: "kiosk-07" } });
  fireEvent.change(within(f2).getByLabelText("Reason"), { target: { value: "to be scrapped" } });
  fireEvent.change(within(f2).getByLabelText("Approved by"), { target: { value: "IT head" } });
  fireEvent.click(within(f2).getByRole("button", { name: "Save exception" }));
  await waitFor(() => expect(api.post).toHaveBeenLastCalledWith("/patching/exceptions", expect.objectContaining({ agent_name: "kiosk-07", item_id: null }), expect.anything()));
  // end: only after the question
  api.post.mockClear();
  fireEvent.click(await screen.findByRole("button", { name: "End the exception for KB5070100 on erp-app-01" }));
  expect(api.post).not.toHaveBeenCalled();
  fireEvent.click(within(screen.getByRole("alertdialog", { name: "End exception" })).getByRole("button", { name: "Keep it" }));
  expect(api.post).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "End the exception for KB5070100 on erp-app-01" }));
  fireEvent.click(within(screen.getByRole("alertdialog", { name: "End exception" })).getByRole("button", { name: "End exception" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/patching/exceptions/4/end", {}, expect.anything()));
  // ended ones on request
  fireEvent.click(screen.getByRole("checkbox", { name: "Also show ended and expired ones" }));
  await waitFor(() => expect(api.get).toHaveBeenLastCalledWith("/patching/exceptions", expect.objectContaining({ params: { all: true } })));
});

const BLACKOUTS = [{ id: 1, name: "Month-end closing", start_date: "2026-11-30", end_date: "2026-12-01", yearly: false, note: "books close", created_by: "admin@example.com", state: "coming" },
  { id: 2, name: "Diwali", start_date: "2026-11-08", end_date: "2026-11-10", yearly: true, note: null, created_by: "admin@example.com", state: "now" }];

test("Blackout dates: add with first and last day, edit, delete after a question", async () => {
  api.get.mockImplementation(() => ok(BLACKOUTS));
  api.post.mockImplementation(() => ok({}, "blackout 'Stock-taking' saved"));
  api.put.mockImplementation(() => ok({}, "blackout 'Diwali' saved"));
  api.delete.mockImplementation(() => ok({}, "blackout 'Diwali' deleted"));
  render(<BlackoutsPanel canAdmin />);
  expect(await screen.findByRole("row", { name: /Month-end closing/ })).toHaveTextContent("coming");
  const dw = screen.getByRole("row", { name: /Diwali/ });
  expect(dw).toHaveTextContent("every year");
  expect(dw).toHaveTextContent("today");
  fireEvent.click(screen.getByRole("button", { name: "Add blackout dates" }));
  const form = screen.getByRole("region", { name: "New blackout" });
  expect(within(form).getByRole("button", { name: "Save" })).toBeDisabled();
  fireEvent.change(within(form).getByLabelText("Name"), { target: { value: "Stock-taking" } });
  fireEvent.change(within(form).getByLabelText("First day"), { target: { value: "2027-03-30" } });
  expect(within(form).getByLabelText("Last day (included)")).toHaveValue("2027-03-30");      // follows the first day
  fireEvent.change(within(form).getByLabelText("Last day (included)"), { target: { value: "2027-03-28" } });
  expect(within(form).getByText("The last day is before the first day.")).toBeInTheDocument();
  fireEvent.change(within(form).getByLabelText("Last day (included)"), { target: { value: "2027-03-31" } });
  fireEvent.click(within(form).getByRole("checkbox", { name: "The same days every year" }));
  fireEvent.click(within(form).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/patching/blackouts", { name: "Stock-taking", start_date: "2027-03-30", end_date: "2027-03-31", yearly: true, note: null }, expect.anything()));
  fireEvent.click(await screen.findByRole("button", { name: "Edit Diwali" }));
  const ef = screen.getByRole("region", { name: "Edit blackout" });
  expect(within(ef).getByLabelText("Name")).toHaveValue("Diwali");
  fireEvent.click(within(ef).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.put).toHaveBeenCalledWith("/patching/blackouts/2", expect.objectContaining({ name: "Diwali", yearly: true }), expect.anything()));
  fireEvent.click(await screen.findByRole("button", { name: "Delete Diwali" }));
  expect(api.delete).not.toHaveBeenCalled();
  fireEvent.click(within(screen.getByRole("alertdialog", { name: "Delete blackout" })).getByRole("button", { name: "Delete" }));
  await waitFor(() => expect(api.delete).toHaveBeenCalledWith("/patching/blackouts/2", expect.anything()));
});

const RINGS_D = { counts: { test: 1, pilot: 0, production: 3 }, ha_sets: [{ name: "erp-app", agents: ["erp-app-01", "erp-app-02"], note: null }, { name: "solo", agents: ["web-01"], note: "only one machine - a set needs at least two" }],
  agents: [{ agent_name: "erp-app-01", os: "linux", group: "ERP", online: true, ring: "production", ha_set: "erp-app" }, { agent_name: "erp-app-02", os: "linux", group: "ERP", online: true, ring: "production", ha_set: "erp-app" },
    { agent_name: "it-pc-01", os: "windows", group: "IT", online: true, ring: "test", ha_set: null }, { agent_name: "web-01", os: "linux", group: null, online: false, ring: "production", ha_set: "solo" }] };

test("Rings: tick machines, choose a ring and an HA set, Save; nothing is sent before", async () => {
  api.get.mockImplementation(() => ok(RINGS_D));
  api.put.mockImplementation(() => ok({ changed: ["it-pc-01", "web-01"] }, "2 machine(s) updated"));
  render(<RingsPanel canAdmin />);
  const counts = await screen.findByRole("group", { name: "Machines per ring" });
  expect(within(counts).getByText("Ring Test").parentElement).toHaveTextContent("1");
  expect(within(screen.getByRole("list", { name: "HA sets" })).getByText(/only one machine - a set needs at least two/)).toBeInTheDocument();
  expect(screen.getByRole("row", { name: /it-pc-01/ })).toHaveTextContent("Test");
  expect(screen.queryByRole("region", { name: "Change the selected machines" })).toBeNull();
  fireEvent.click(screen.getByRole("checkbox", { name: "Select it-pc-01" }));
  fireEvent.click(screen.getByRole("checkbox", { name: "Select web-01" }));
  const box = screen.getByRole("region", { name: "Change the selected machines" });
  expect(box).toHaveTextContent("Change 2 selected machine(s)");
  expect(within(box).getByRole("button", { name: "Save" })).toBeDisabled();           // nothing chosen yet
  fireEvent.change(within(box).getByLabelText("Ring"), { target: { value: "pilot" } });
  fireEvent.change(within(box).getByLabelText("HA set"), { target: { value: "set" } });
  fireEvent.change(within(box).getByLabelText("HA set name"), { target: { value: "bad/name" } });
  expect(within(box).getByText(/Letters, digits, space, dot, dash and underscore/)).toBeInTheDocument();
  fireEvent.change(within(box).getByLabelText("HA set name"), { target: { value: "web-pair" } });
  expect(api.put).not.toHaveBeenCalled();
  fireEvent.click(within(box).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.put).toHaveBeenCalledWith("/patching/rings", { agents: ["it-pc-01", "web-01"], ring: "pilot", ha_set: "web-pair" }, expect.anything()));
  expect(await screen.findByRole("status")).toHaveTextContent("2 machine(s) updated");
  // removing from a set sends an empty name and no ring
  fireEvent.click(screen.getByRole("checkbox", { name: "Select web-01" }));
  const b2 = screen.getByRole("region", { name: "Change the selected machines" });
  fireEvent.change(within(b2).getByLabelText("HA set"), { target: { value: "clear" } });
  fireEvent.click(within(b2).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.put).toHaveBeenLastCalledWith("/patching/rings", { agents: ["web-01"], ha_set: "" }, expect.anything()));
});

test("Patch operations has the new tabs; a viewer cannot select machines", async () => {
  api.get.mockImplementation((url) => (url === "/patching/rings" ? ok(RINGS_D) : url === "/patching/blackouts" ? ok([]) : ok([])));
  const onView = jest.fn();
  const { rerender } = render(<PatchOps view="rings" onView={onView} onBatch={() => {}} canAdmin={false} />);
  expect(screen.getAllByRole("tab").map((t) => t.textContent)).toEqual(["Patch jobs", "Schedules", "Policy", "Approvals", "Exceptions", "Blackout dates", "Rings", "OS upgrade"]);
  expect(screen.getByRole("tab", { name: "Rings" })).toHaveAttribute("aria-selected", "true");
  await screen.findByRole("row", { name: /it-pc-01/ });
  expect(screen.queryByRole("checkbox", { name: "Select it-pc-01" })).toBeNull();
  fireEvent.click(screen.getByRole("tab", { name: "Blackout dates" }));
  expect(onView).toHaveBeenCalledWith("blackouts");
  rerender(<PatchOps view="blackouts" onView={onView} onBatch={() => {}} canAdmin={false} />);
  expect(await screen.findByText("No blackout dates: schedules run in every window.")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Add blackout dates" })).toBeNull();
});

test("Install updates on a blackout day: nothing starts until the extra box is ticked", async () => {
  const PLAN = { kind: "install", to_run: 1, skipped: 0, ready: 1, blocked: 0, pending_items: [],
    agents: [{ agent_name: "fin-pc-01", os: "windows", os_name: "Windows 11 Pro", online: true, matching: 2, skip: null, ring: "test", ha_set: "fin-pair", exception: null,
      precheck: { ok: true, blocking: [], checks: [{ id: "privileges", label: "Agent runs as SYSTEM / root", status: "ok", detail: "SYSTEM" }] } }] };
  let calls = 0;
  api.get.mockImplementation(() => ok({ groups: [] }));
  api.post.mockImplementation((url, body) => {
    if (url === "/patching/plan") return ok(PLAN);
    calls += 1;
    return body.blackout_acknowledged ? ok({ id: 9 }, "patch batch #9: 1 agent(s) queued, 0 skipped")
      : fail(409, "30 Nov 2026 is a blackout day: 'Month-end' (30 Nov 2026 to 01 Dec 2026). Nothing was started. To patch anyway, confirm it (blackout_acknowledged).");
  });
  const started = jest.fn();
  render(<InstallWizard initialAgents={["fin-pc-01"]} canSchedule onClose={() => {}} onStarted={started} />);
  fireEvent.click(await screen.findByRole("button", { name: "Run pre-checks" }));
  expect(await screen.findByText("ring test")).toBeInTheDocument();
  expect(screen.getByText("HA set fin-pair")).toBeInTheDocument();
  fireEvent.click(await screen.findByRole("button", { name: "Start on 1 agent" }));
  const box = await screen.findByRole("alertdialog", { name: "Blackout day" });
  expect(box).toHaveTextContent("is a blackout day: 'Month-end'");
  expect(started).not.toHaveBeenCalled();
  expect(within(box).getByRole("button", { name: "Start anyway" })).toBeDisabled();
  fireEvent.click(within(box).getByRole("checkbox", { name: /Patch on this blackout day anyway/ }));
  fireEvent.click(within(box).getByRole("button", { name: "Start anyway" }));
  await waitFor(() => expect(started).toHaveBeenCalled());
  expect(calls).toBe(2);
  expect(api.post).toHaveBeenLastCalledWith("/patching/batches", expect.objectContaining({ agents: ["fin-pc-01"], blackout_acknowledged: true }), expect.anything());
});
