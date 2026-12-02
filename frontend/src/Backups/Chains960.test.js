/**
 * Backups v9.6.0: the policy form's backup type (incremental and continuous log backup only where the method can, with
 * the reason), history (type, chain, compression, log backups hidden until asked, ransomware mark), the frozen-retention
 * banner with an in-page Release confirm, and the Restore tab: restorable ranges, Check (plan), where, in-page confirm,
 * the request sent, a running restore, the result with next steps, Cancel confirm, Check the bucket now.
 */
import React from "react";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

import BackupsPage from "./BackupsPage";
import { capsOf, modeText, toLocalInput, fromLocalInput, typeLabel } from "./backup";
import api from "../api/api";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), patch: jest.fn(), put: jest.fn(), delete: jest.fn() } }));

const ok = (data, message = "ok") => Promise.resolve({ data: { status: "success", data, message } });
const CAP_DUMP = { incremental: false, pitr: false, restore: false, note: "This method writes a logical dump: every backup is full." };
const CAP_BASE = { incremental: true, pitr: true, restore: true, note: "PostgreSQL 17 and newer take incremental base backups." };
const CATALOG = {
  providers: [{ id: "s3", storage_classes: ["STANDARD"], sse: ["none"] }],
  engines: [{ engine: "postgresql", methods: [{ id: "pg_dump", label: "pg_dump -Fc", ...CAP_DUMP }, { id: "pg_basebackup", label: "pg_basebackup", ...CAP_BASE }] }],
  capabilities: { app: { incremental: true, pitr: false, restore: true, note: "Files: the first backup is full, the next ones contain only new and changed files." },
    guardlynx: { incremental: false, pitr: false, restore: false, note: "always full" } },
  app_presets: [{ id: "custom", label: "Custom paths", linux: [], windows: [], excludes: [] }], guardlynx_items: ["database"],
};
const DEST = { id: 4, name: "prod-s3", provider: "s3", bucket: "glx-backups", enabled: true, used_by: 1 };
const POLICY = { id: 7, name: "ERP db", kind: "database", agent_name: "erp-db-01", destination_id: 4, destination: { id: 4, name: "prod-s3", provider: "s3", bucket: "glx-backups" },
  enabled: true, source: { engine: "postgresql", method: "pg_basebackup", service_name: "erp-pg" }, schedule: { mode: "daily", time: "02:00", timezone: "UTC" },
  schedule_text: "Daily at 02:00 (UTC)", keep_last: 14, keep_days: null,
  options: { mode: "incremental", full_every_days: 7, pitr: true, log_every_minutes: 5 }, capabilities: CAP_BASE, protect: null,
  last_run: { id: 30, state: "done", created_at: "2026-11-13T02:00:00Z", backup_type: "incremental" }, last_success_at: "2026-11-13T02:01:00Z" };
const FILES = { ...POLICY, id: 8, name: "Web files", kind: "app", agent_name: "web-01", source: { paths: ["/var/www/site"] }, options: { mode: "incremental", full_every_days: 7 },
  capabilities: CATALOG.capabilities.app, protect: { frozen: true, run_id: 41, reason: "62.0% of the files changed since the previous backup (62 of 100)" }, last_run: null };
const RUN = (o) => ({ id: 30, policy_id: 7, policy_name: "ERP db", kind: "database", agent_name: "erp-db-01", trigger: "schedule", state: "done", size_bytes: 4403200,
  duration_s: 12, created_at: "2026-11-13T02:00:00Z", started_at: "2026-11-13T02:00:01Z", finished_at: "2026-11-13T02:00:13Z", encrypted: false, objects: [], progress: {},
  backup_type: "full", chain_id: 30, source_bytes: 30944482, saved_pct: 85.8, flags: {}, ...o });
const POINTS = { policy: { id: 7, name: "ERP db", kind: "database", agent_name: "erp-db-01", engine: "postgresql", method: "pg_basebackup", mode: "incremental", pitr: true },
  capabilities: CAP_BASE, default_port: 5433, protect: null, verify: null,
  windows: [{ chain_id: 30, from: "2026-11-13T02:00:13Z", to: "2026-11-13T09:40:00Z", any_second: true, points: ["2026-11-13T02:00:13Z"], backups: 1, logs: 92, size_bytes: 9000000 }] };
const PLAN = { chain_id: 30, restored_to: "2026-11-13T07:15:30Z", exact: true, any_second: true, download_bytes: 4460463, notes: [], kind: "database", engine: "postgresql", default_port: 5433,
  runs: [{ id: 30, backup_type: "full", size_bytes: 4403200, covers_to: "2026-11-13T02:00:13Z" }, { id: 77, backup_type: "log", size_bytes: 57263, covers_to: "2026-11-13T07:20:00Z" }],
  window: { from: "2026-11-13T02:00:13Z", to: "2026-11-13T09:40:00Z", any_second: true } };
const RESTORE = { id: 3, policy_id: 7, policy_name: "ERP db", kind: "database", agent_name: "erp-db-01", target_time: "2026-11-13T07:15:30Z", restored_to: "2026-11-13T07:15:30Z",
  target: { dir: "/var/restore/erp", port: 5433, start: true }, state: "running", progress: { phase: "downloading", bytes_done: 2230231, bytes_total: 4460463 }, created_by: "admin@bank.in",
  created_at: "2026-11-13T09:45:00Z", started_at: "2026-11-13T09:45:02Z", last_step: { t: "2026-11-13T09:45:02Z", step: "sent", detail: "backup_restore sent" }, runs: 2 };

let state;
const page = (url) => render(<MemoryRouter initialEntries={[url]}><BackupsPage /></MemoryRouter>);

beforeEach(() => {
  jest.clearAllMocks();
  state = { policies: [POLICY, FILES], runs: [], restores: [], runParams: [] };
  api.get.mockImplementation((url, cfg) => {
    if (url === "/backups/catalog") return ok(CATALOG);
    if (url === "/backups/overview") return ok({ destinations: 1, policies: 2, enabled_policies: 2, last_24h: {}, active_runs: 0, next_runs: [], stale_policies: [], loop: { max_concurrent: 3 }, self_backup: { pg_dump: "x" } });
    if (url === "/backups/destinations") return ok([DEST]);
    if (url === "/backups/policies") return ok(state.policies);
    if (url === "/backups/runs") { state.runParams.push(cfg?.params || {}); return ok({ items: state.runs.filter((r) => cfg?.params?.logs || r.backup_type !== "log"), total: state.runs.length }); }
    if (url === "/backups/agents") return ok([{ agent_name: "erp-db-01", os: "Linux", os_key: "linux", online: true }, { agent_name: "spare-db", os: "Linux", os_key: "linux", online: false }]);
    if (url === "/backups/sources") return ok({ agent: { agent_name: "erp-db-01", os_key: "linux" }, services: [{ engine: "postgresql", service_name: "erp-pg", host: "127.0.0.1", port: 5432, methods: ["pg_dump", "pg_basebackup"] }] });
    if (url === "/backups/policies/7/restore-points") return ok(POINTS);
    if (url === "/backups/restores") return ok({ items: state.restores });
    if (url === "/backups/restores/3") return ok({ ...state.restores[0], steps: [{ t: "2026-11-13T09:45:02Z", step: "sent", detail: "backup_restore sent" }, { t: "2026-11-13T09:45:09Z", step: "agent: recovered", detail: "PostgreSQL copy is running on port 5433" }], plan: PLAN });
    return Promise.reject({ response: { status: 404, data: { detail: `no mock for ${url}` } } });
  });
  api.post.mockImplementation((url, body) => {
    if (url === "/backups/policies/7/restore-plan") return body.target_time > "2090" ? Promise.reject({ response: { status: 409, data: { detail: "the newest log backup of this chain covers up to 2026-11-13T09:40:00+00:00 - choose that moment or an earlier one" } } }) : ok(PLAN, "restore plan");
    if (url === "/backups/policies/7/restore") { state.restores = [RESTORE]; return ok({ ...RESTORE, state: "queued" }, "restore #3 queued"); }
    if (url === "/backups/restores/3/cancel") { state.restores = [{ ...RESTORE, state: "cancelling" }]; return ok(state.restores[0], "restore #3 cancelling"); }
    if (url === "/backups/policies/7/verify") return ok({ checked: 96, missing: [{ run_id: 30, key: "glx/erp-db/2026/11/13/run30-pg_basebackup.tar" }], changed: [], error: null }, "1 object(s) missing or changed");
    if (url === "/backups/policies/8/release-freeze") { state.policies = [POLICY, { ...FILES, protect: { frozen: false } }]; return ok({}, "retention released"); }
    return Promise.reject({ response: { status: 404, data: { detail: `no mock for ${url}` } } });
  });
});

test("helpers: what a method can do, the mode line, local time to the second and back", () => {
  expect(capsOf(CATALOG, "database", "postgresql", "pg_dump").incremental).toBe(false);
  expect(capsOf(CATALOG, "database", "postgresql", "pg_basebackup").pitr).toBe(true);
  expect(capsOf(CATALOG, "app").incremental).toBe(true);
  expect(capsOf(null, "database", "x", "y")).toEqual({ incremental: false, pitr: false, restore: false, note: "" });
  expect(modeText(POLICY)).toBe("incremental · new full every 7 d · log every 5 min");
  expect(modeText({ options: {} })).toBe("full every time");
  expect(typeLabel(undefined)).toBe("Full");
  const iso = "2026-11-13T07:15:30.000Z";
  expect(toLocalInput(iso)).toMatch(/^2026-11-1[23]T\d\d:\d\d:30$/);
  expect(fromLocalInput(toLocalInput(iso))).toBe(iso);
  expect(fromLocalInput("")).toBeNull();
  expect(fromLocalInput(toLocalInput("2026-11-13T07:52:01.883Z", true))).toBe("2026-11-13T07:52:02.000Z");      // the end of a range rounds up
  expect(fromLocalInput(toLocalInput("2026-11-13T07:52:01.883Z"))).toBe("2026-11-13T07:52:01.000Z");
});

test("policy form: incremental and log backup follow the method; the options are saved", async () => {
  page("/app/backups?tab=policies");
  fireEvent.click(await screen.findByRole("button", { name: "Edit ERP db" }));
  const group = await screen.findByRole("radiogroup", { name: "Backup type" });
  expect(within(group).getByRole("radio", { name: "Full first, then incremental" })).toHaveAttribute("aria-checked", "true");
  expect(screen.getByLabelText("New full backup every (days)")).toHaveValue(7);
  expect(screen.getByLabelText(/Continuous log backup/)).toBeChecked();
  fireEvent.change(screen.getByLabelText("Log backup every (minutes)"), { target: { value: "10" } });
  expect(screen.getByText(/whole chains/)).toBeInTheDocument();
  // a logical dump cannot be incremental: the choice is disabled, the reason shown, and Save sends mode full / pitr false
  fireEvent.change(screen.getByLabelText("Method"), { target: { value: "pg_dump" } });
  expect(within(group).getByRole("radio", { name: "Full first, then incremental" })).toBeDisabled();
  expect(screen.getByText(/logical dump: every backup is full/)).toBeInTheDocument();
  expect(screen.queryByLabelText(/Continuous log backup/)).toBeNull();
  api.patch.mockImplementation(() => ok({ ...POLICY }, "saved"));
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.patch).toHaveBeenCalled());
  expect(api.patch.mock.calls[0][1].options).toMatchObject({ mode: "full", pitr: false, full_every_days: 7, log_every_minutes: 10 });
});

test("policies: mode line, frozen retention with an in-page Release confirm, Restore opens the tab", async () => {
  page("/app/backups?tab=policies");
  expect(await screen.findByText("incremental · new full every 7 d · log every 5 min")).toBeInTheDocument();
  expect(screen.getByRole("alert")).toHaveTextContent("Ransomware suspected on web-01 (Web files, backup #41)");
  fireEvent.click(screen.getByRole("button", { name: "Release retention of Web files" }));
  const dlg = screen.getByRole("alertdialog", { name: "Release the retention freeze" });
  expect(dlg).toHaveTextContent("62.0% of the files changed");
  expect(api.post).not.toHaveBeenCalled();
  fireEvent.click(within(dlg).getByRole("button", { name: "Cancel" }));
  expect(screen.queryByRole("alertdialog", { name: "Release the retention freeze" })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Release retention of Web files" }));
  fireEvent.click(within(screen.getByRole("alertdialog", { name: "Release the retention freeze" })).getByRole("button", { name: "Release" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/backups/policies/8/release-freeze", {}, expect.anything()));
  await waitFor(() => expect(screen.queryByRole("button", { name: "Release retention of Web files" })).toBeNull());
  fireEvent.click(screen.getByRole("button", { name: "Restore ERP db" }));
  expect(await screen.findByRole("heading", { name: /Restore to a point in time/ })).toBeInTheDocument();
  await waitFor(() => expect(api.get).toHaveBeenCalledWith("/backups/policies/7/restore-points", expect.anything()));
});

test("history: type, chain, compression; log backups only when asked; ransomware mark", async () => {
  state.runs = [RUN({}), RUN({ id: 31, backup_type: "incremental", chain_id: 30, size_bytes: 20000, source_bytes: 400000, saved_pct: 95, flags: { ransomware: { suspected: true } } }),
    RUN({ id: 32, backup_type: "log", chain_id: 30, trigger: "log", size_bytes: 20100, source_bytes: 16777216, saved_pct: 99.9 })];
  page("/app/backups");
  expect(await screen.findByText("#30 ERP db")).toBeInTheDocument();
  expect(screen.getByText("85.8% smaller than 30 MB")).toBeInTheDocument();
  expect(screen.getByText("Incremental")).toBeInTheDocument();
  expect(screen.getByText("chain of #30")).toBeInTheDocument();
  expect(screen.getByText(/ransomware suspected/)).toBeInTheDocument();
  expect(screen.queryByText("#32 ERP db")).toBeNull();
  expect(state.runParams.slice(-1)[0].logs).toBeUndefined();
  fireEvent.click(screen.getByLabelText("Show log backups"));
  expect(await screen.findByText("#32 ERP db")).toBeInTheDocument();
  expect(state.runParams.slice(-1)[0].logs).toBe(true);
});

test("restore: ranges, Check, where, in-page confirm, the request, progress, result, cancel, bucket check", async () => {
  page("/app/backups?tab=restore&rp=7");
  const ranges = await screen.findByRole("list", { name: "Restorable ranges" });
  expect(within(ranges).getByText("any second")).toBeInTheDocument();
  expect(within(ranges).getByText(/1 backup, 92 log backups/)).toBeInTheDocument();
  const whenBox = screen.getByLabelText("Restore to (your time zone, to the second)");
  expect(whenBox).toHaveAttribute("step", "1");
  expect(fromLocalInput(whenBox.value)).toBe("2026-11-13T09:40:00.000Z");          // starts at the newest moment
  // a moment that is not covered: the server's sentence, nothing to start
  fireEvent.change(whenBox, { target: { value: "2099-01-01T00:00:00" } });
  fireEvent.click(screen.getByRole("button", { name: "Check" }));
  expect(await screen.findByText(/covers up to 2026-11-13T09:40:00/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /Start restore/ })).toBeNull();
  fireEvent.change(whenBox, { target: { value: toLocalInput("2026-11-13T07:15:30Z") } });
  fireEvent.click(screen.getByRole("button", { name: "Check" }));
  const used = await screen.findByRole("list", { name: "Backups this restore uses" });
  expect(within(used).getAllByRole("listitem")).toHaveLength(2);
  expect(screen.getByText(/2 objects, 4\.3 MB to download/)).toBeInTheDocument();
  expect(api.post.mock.calls.slice(-1)[0][1]).toEqual({ target_time: "2026-11-13T07:15:30.000Z" });
  const startBtn = screen.getByRole("button", { name: /Start restore/ });
  expect(startBtn).toBeDisabled();                                                  // no folder yet
  expect(screen.getByLabelText("Port of the copy")).toHaveValue(5433);
  expect(screen.getByLabelText("On the agent")).toHaveValue("erp-db-01");
  fireEvent.change(screen.getByLabelText("New folder for the copy"), { target: { value: "/var/restore/erp" } });
  fireEvent.click(screen.getByRole("button", { name: /Start restore/ }));
  const dlg = screen.getByRole("alertdialog", { name: "Confirm restore" });
  expect(dlg).toHaveTextContent("/var/restore/erp");
  expect(dlg).toHaveTextContent("The original is not touched");
  expect(api.post).not.toHaveBeenCalledWith("/backups/policies/7/restore", expect.anything(), expect.anything());
  fireEvent.click(within(dlg).getByRole("button", { name: "Start restore" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/backups/policies/7/restore",
    { target_time: "2026-11-13T07:15:30.000Z", dir: "/var/restore/erp", start: true, agent_name: "erp-db-01", port: 5433 }, expect.anything()));
  // the running restore with its progress; the row is open
  expect(await screen.findByText("#3 ERP db")).toBeInTheDocument();
  expect(await screen.findByRole("progressbar", { name: "Download progress of restore 3" })).toHaveAttribute("aria-valuenow", "50");
  expect(await screen.findByText("PostgreSQL copy is running on port 5433")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Cancel restore 3" }));
  const cdlg = screen.getByRole("alertdialog", { name: "Confirm cancel restore" });
  fireEvent.click(within(cdlg).getByRole("button", { name: "Keep it running" }));
  expect(api.post).not.toHaveBeenCalledWith("/backups/restores/3/cancel", expect.anything(), expect.anything());
  fireEvent.click(screen.getByRole("button", { name: "Cancel restore 3" }));
  fireEvent.click(within(screen.getByRole("alertdialog", { name: "Confirm cancel restore" })).getByRole("button", { name: "Cancel the restore" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/backups/restores/3/cancel", {}, expect.anything()));
  // integrity check
  fireEvent.click(screen.getByRole("button", { name: "Check the bucket now" }));
  expect(await screen.findByText(/1 object\(s\) missing or changed/)).toBeInTheDocument();
  expect(screen.getByText(/run30-pg_basebackup\.tar \(missing\)/)).toBeInTheDocument();
});

test("restore: a finished restore shows where the copy is and what to do next", async () => {
  state.restores = [{ ...RESTORE, state: "done", progress: { phase: "done" }, finished_at: "2026-11-13T09:46:00Z",
    result: { started: true, port: 5433, connect: "psql -h /var/restore/erp -p 5433 -U postgres",
      next_steps: ["The restored copy runs on port 5433 of this machine.", "Check the data. The original database was not touched and is still running.", "Delete /var/restore/erp when you are done."] } }];
  page("/app/backups?tab=restore&rp=7&restore=3");
  expect(await screen.findByText("The copy is ready - the original was not touched.")).toBeInTheDocument();
  expect(screen.getByText("Delete /var/restore/erp when you are done.")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Copy the connect command" })).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Cancel restore 3" })).toBeNull();
});

test("restore: nothing restorable from here explains what is", async () => {
  state.policies = [{ ...POLICY, source: { engine: "postgresql", method: "pg_dump", service_name: "erp-pg" }, capabilities: CAP_DUMP, options: {} }];
  page("/app/backups?tab=restore");
  expect(await screen.findByText("No policy can be restored from here yet.")).toBeInTheDocument();
  expect(screen.getByText(/History → the run → Restore steps/)).toBeInTheDocument();
});
