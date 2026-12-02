/**
 * v9.6.6 — a scheduled cloud cost report can be limited to one cloud account and to chosen
 * services (e.g. Database), and "Schedule report" on Cloud monitoring → Cost opens the editor
 * with the filters of the report on screen.
 */
import React from "react";
import { MemoryRouter } from "react-router-dom";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";

import ScheduledReports from "./ScheduledReports";
import { costFilters, describeCostScope, toPayload, emptyDraft, draftFromSchedule } from "./scheduleFormat";
import api from "../api/api";

jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), delete: jest.fn() },
}));

const META = { report_types: [{ id: "rbi", label: "RBI evidence report" }, { id: "cloud_cost", label: "Cloud cost delta report" }],
  cadences: ["daily", "weekly", "monthly"], channels: [], sender_accounts: [], env_email_sender: "reports@bank.in" };
const ACCOUNTS = [{ id: 3, name: "TCIL_CLOUD", provider: "oci" }, { id: 4, name: "ALLATONE_CLOUD", provider: "oci" }];
const SCHED = { id: 9, name: "DB bill", report_type: "cloud_cost", report_label: "Cloud cost delta report", cadence: "daily", run_time: "08:00",
  timezone: "Asia/Kolkata", recipients: ["fin@bank.in"], channel_ids: [], enabled: true, cron: "0 8 * * *",
  filters: { account: 3, services: ["Database"], by: "service" } };

function mockGet(rows = []) {
  api.get.mockImplementation((url, cfg) => {
    if (url === "/compliance/scheduled-reports") return Promise.resolve({ data: { data: rows } });
    if (url === "/compliance/report-types") return Promise.resolve({ data: { data: META } });
    if (url === "/cloudmon/accounts") return Promise.resolve({ data: { data: ACCOUNTS } });
    if (url === "/cloudmon/costs/services") {
      return Promise.resolve({ data: { data: { services: cfg?.params?.account === "4"
        ? [{ service: "Compute", amount: 9 }] : [{ service: "Database", amount: 897000 }, { service: "Compute", amount: 96216 }, { service: "Block Storage", amount: 25411 }] } } });
    }
    return Promise.resolve({ data: { data: [] } });
  });
}
const ui = (url = "/app/policies") => render(<MemoryRouter initialEntries={[url]}><ScheduledReports /></MemoryRouter>);

beforeEach(() => { jest.clearAllMocks(); });

test("helpers: filters, row text and payload", () => {
  expect(costFilters(null)).toEqual({ account: "", services: [], by: "service" });
  expect(costFilters({ account: 3, services: "Database, Compute", by: "resource" })).toEqual({ account: "3", services: ["Database", "Compute"], by: "resource" });
  expect(describeCostScope(SCHED, ACCOUNTS)).toBe("TCIL_CLOUD · Database");
  expect(describeCostScope({ report_type: "cloud_cost", filters: null }, ACCOUNTS)).toBe("All cloud accounts · all services");
  expect(describeCostScope({ report_type: "cloud_cost", filters: { account: 77, by: "tag:env" } }, ACCOUNTS)).toBe("account #77 · all services · by tag env");
  expect(describeCostScope({ report_type: "rbi" })).toBe("");
  const d = { ...emptyDraft(), name: "x", report_type: "cloud_cost", recipientsText: "a@b.in", filters: { account: "3", services: ["Database"], by: "service" } };
  expect(toPayload(d).filters).toEqual({ account: 3, services: ["Database"], by: "service" });
  expect(toPayload({ ...d, filters: {} }).filters).toEqual({ account: null, services: [], by: "service" });
  // other report types keep the filters they were created with (they used to be dropped on edit)
  const vu = draftFromSchedule({ id: 1, name: "v", report_type: "vulnerabilities", recipients: ["a@b.in"], filters: { site: "HQ", kev: true } });
  expect(toPayload(vu).filters).toEqual({ site: "HQ", kev: true });
  expect(toPayload({ ...emptyDraft(), name: "r", recipientsText: "a@b.in" }).filters).toBeNull();
});

test("the row says which account and services a cost schedule covers", async () => {
  mockGet([SCHED]);
  ui();
  expect(await screen.findByText("DB bill")).toBeInTheDocument();
  expect(await screen.findByText("TCIL_CLOUD · Database")).toBeInTheDocument();
});

test("a cost schedule is limited to an account and its Database service, saved with Save", async () => {
  mockGet();
  api.post.mockResolvedValue({ data: { data: { id: 10 } } });
  ui();
  fireEvent.click(await screen.findByRole("button", { name: "New schedule" }));
  expect(screen.queryByRole("group", { name: "What the cost report covers" })).not.toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Report"), { target: { value: "cloud_cost" } });
  const scope = await screen.findByRole("group", { name: "What the cost report covers" });
  fireEvent.change(within(scope).getByLabelText("Cloud account"), { target: { value: "3" } });
  fireEvent.click(await within(scope).findByRole("checkbox", { name: "Database" }));
  expect(within(scope).getByText("Services (1 selected)")).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Daily database bill" } });
  fireEvent.change(screen.getByLabelText("Frequency"), { target: { value: "daily" } });
  fireEvent.change(screen.getByLabelText(/Email recipients/), { target: { value: "fin@bank.in" } });
  expect(api.post).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: /^Save/ }));
  await waitFor(() => expect(api.post).toHaveBeenCalledTimes(1));
  expect(api.post.mock.calls[0][0]).toBe("/compliance/scheduled-reports");
  expect(api.post.mock.calls[0][1]).toMatchObject({ name: "Daily database bill", report_type: "cloud_cost", cadence: "daily",
    filters: { account: 3, services: ["Database"], by: "service" }, recipients: ["fin@bank.in"] });
});

test("changing the account reloads its services and clears the ticked ones", async () => {
  mockGet([SCHED]);
  ui();
  fireEvent.click(await screen.findByRole("button", { name: /Edit/ }));
  const scope = await screen.findByRole("group", { name: "What the cost report covers" });
  expect(within(scope).getByLabelText("Cloud account")).toHaveValue("3");
  expect(await within(scope).findByRole("checkbox", { name: "Database" })).toBeChecked();
  fireEvent.change(within(scope).getByLabelText("Cloud account"), { target: { value: "4" } });
  await waitFor(() => expect(within(scope).queryByRole("checkbox", { name: "Database" })).not.toBeInTheDocument());
  expect(within(scope).getByRole("checkbox", { name: "Compute" })).not.toBeChecked();
  expect(within(scope).getByText("Services (all)")).toBeInTheDocument();
});

test("\"Schedule report\" from the Cost tab opens the editor with that report's filters", async () => {
  mockGet();
  ui("/app/policies?tab=reports&new=cloud_cost&account=3&services=Database&by=resource&cadence=daily");
  const scope = await screen.findByRole("group", { name: "What the cost report covers" });
  expect(screen.getByLabelText("Report")).toHaveValue("cloud_cost");
  expect(screen.getByLabelText("Frequency")).toHaveValue("daily");
  expect(within(scope).getByLabelText("Cloud account")).toHaveValue("3");
  expect(within(scope).getByLabelText("Compare by")).toHaveValue("resource");
  expect(await within(scope).findByRole("checkbox", { name: "Database" })).toBeChecked();
});
