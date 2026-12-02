/* Patch jobs (v9.3): helpers, install wizard (pre-checks before start, request body), schedule editor
   (validation + server preview), rollback confirm (Windows KB, dnf transaction), OS upgrade two-step with
   the typed host name, job panel (progress, cancel confirm in the page, full log). */
import React from "react";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";

import api from "../api/api";
import InstallWizard from "./InstallWizard";
import ScheduleEditor from "./ScheduleEditor";
import RollbackPanel from "./RollbackPanel";
import OsUpgradePanel from "./OsUpgradePanel";
import PatchJobsPanel from "./PatchJobsPanel";
import { batchState, osName, phaseText, progressPct, validateInstall, validateSchedule, hostnameMatches, targetBody, paramsBody, precheckSummary, includeByDefault, emptySchedule } from "./patchJobs";

jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), delete: jest.fn() },
}));

const ok = (data, message) => Promise.resolve({ data: { data, message } });

const PLAN_NO_CHECKS = {
  kind: "install", to_run: 3, skipped: 1, ready: 0, blocked: 0,
  agents: [
    { agent_name: "fin-pc-01", os: "windows", os_name: "Windows 11 Pro", online: true, matching: 2, skip: null, precheck: null },
    { agent_name: "web-01", os: "linux", os_name: "Oracle Linux 9.4", online: true, matching: 1, skip: null, precheck: null },
    { agent_name: "lap-07", os: "windows", online: true, matching: 1, skip: null, precheck: null },
    { agent_name: "mac-01", os: "macos", online: true, skip: "macOS is not supported for patch jobs", precheck: null },
  ],
  pending_items: [{ id: "KB5070000", title: "2026-11 Cumulative Update", severity: "critical", agents: 1 }, { id: "openssl-libs", title: "openssl-libs", severity: "critical", agents: 1 }],
};
const PLAN_CHECKS = {
  ...PLAN_NO_CHECKS, ready: 2, blocked: 1,
  agents: PLAN_NO_CHECKS.agents.map((a) => (a.skip ? a : {
    ...a,
    precheck: a.agent_name === "lap-07"
      ? { ok: false, blocking: ["power"], checks: [{ id: "power", label: "On AC power", status: "fail", detail: "laptop on battery (20%)" }] }
      : { ok: true, blocking: [], checks: [{ id: "privileges", label: "Agent runs as SYSTEM / root", status: "ok", detail: "running as SYSTEM" },
        { id: "reboot", label: "No reboot pending", status: "warn", detail: "a reboot is pending" }] },
  })),
};

beforeEach(() => {
  jest.clearAllMocks();
  api.get.mockImplementation((url) => {
    if (url === "/existing-groups") return ok({ groups: [{ group_id: 4, group_name: "Finance" }] });
    if (url === "/patching/timezones") return ok(["UTC", "Asia/Kolkata", "Europe/Berlin"]);
    return ok(null);
  });
});

/* ── helpers ─────────────────────────────────────────────────────────────── */
test("helpers: phase text, progress, validation, hostname, bodies", () => {
  expect(phaseText({ state: "running", progress: { phase: "installing", n: 3, m: 12, item: "KB5070000" } })).toBe("installing 3/12 - KB5070000");
  expect(phaseText({ state: "rebooting" })).toMatch(/restarting/);
  expect(phaseText({ state: "failed", error: "dnf exit 1" })).toBe("dnf exit 1");
  expect(progressPct({ progress: { n: 3, m: 12 } })).toBe(25);
  expect(progressPct({})).toBeNull();
  const f = { target: { kind: "agents", agents: [] }, scope: "items", items: [], reboot_delay: 5000, reboot_message: "Neustart \u00fc", when: "at", start_at: "" };
  expect(Object.keys(validateInstall(f)).sort()).toEqual(["items", "reboot_delay", "reboot_message", "start_at", "target"]);
  expect(validateSchedule({ ...emptySchedule("UTC"), name: "", weekdays: [] })).toEqual({ name: "Name the schedule.", weekdays: "Pick at least one weekday." });
  expect(hostnameMatches(" OL8-DB1 ", "ol8-db1")).toBe(true);
  expect(hostnameMatches("ol8-db", "ol8-db1")).toBe(false);
  expect(hostnameMatches("", "")).toBe(false);
  expect(targetBody({ kind: "groups", group_ids: ["4"], os: "" })).toEqual({ group_ids: [4], os: null });
  expect(paramsBody({ scope: "items", items: ["KB1"], reboot_policy: "never", reboot_delay: "0", reboot_message: "" }))
    .toEqual({ scope: "items", items: ["KB1"], reboot: { policy: "never", delay_minutes: 0, message: "" } });
  expect(precheckSummary(PLAN_CHECKS.agents[2].precheck)).toBe("1 failed, 0 ok");
  expect(includeByDefault(PLAN_CHECKS.agents[2])).toBe(false);
  expect(includeByDefault(PLAN_CHECKS.agents[0])).toBe(true);
  expect(batchState({ state: "done", counts: { done: 0, failed: 1 } })).toBe("failed");
  expect(batchState({ state: "done", counts: { done: 2, failed: 1 } })).toBe("partial");
  expect(batchState({ state: "running", counts: { failed: 1 } })).toBe("running");
  expect(osName("Oracle Linux Server 9.4", "9.4")).toBe("Oracle Linux Server 9.4");
  expect(osName("Windows 11 Pro", "24H2")).toBe("Windows 11 Pro 24H2");
});

/* ── wizard ──────────────────────────────────────────────────────────────── */
test("install wizard: pre-checks per agent before start, blocked agent left out, request body", async () => {
  api.post.mockImplementation((url, body) => {
    if (url === "/patching/plan") return ok(body.prechecks ? PLAN_CHECKS : PLAN_NO_CHECKS);
    if (url === "/patching/batches") return ok({ id: 9, jobs: [] }, "patch batch #9: 2 agent(s) queued, 0 skipped");
    return ok(null);
  });
  const onStarted = jest.fn();
  render(<InstallWizard initialAgents={["fin-pc-01", "web-01", "lap-07", "mac-01"]} canSchedule onClose={jest.fn()} onStarted={onStarted} />);
  expect(await screen.findByText("Selected agents (4)")).toBeInTheDocument();
  expect(screen.getByText(/macOS is not supported/)).toBeInTheDocument();
  const start = screen.getByRole("button", { name: /Start on/ });
  expect(start).toBeDisabled();                                   // pre-checks first
  expect(screen.getByText("Run the pre-checks to see each agent before starting.")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("radio", { name: "Critical + important" }));
  fireEvent.change(screen.getByLabelText("Delay before the restart (minutes)"), { target: { value: "20" } });
  fireEvent.click(screen.getByRole("button", { name: "Run pre-checks" }));
  const table = await screen.findByRole("list", { name: "Pre-checks per agent" });
  expect(within(table).getByText(/laptop on battery/)).toBeInTheDocument();
  expect(within(table).getByLabelText("Include lap-07")).not.toBeChecked();
  expect(within(table).getByLabelText("Include fin-pc-01")).toBeChecked();
  expect(within(table).getByLabelText("Include mac-01")).toBeDisabled();
  expect(api.post).toHaveBeenCalledWith("/patching/plan", expect.objectContaining({ agents: ["fin-pc-01", "web-01", "lap-07", "mac-01"], prechecks: true }), expect.anything());
  fireEvent.click(screen.getByRole("button", { name: "Start on 2 agents" }));
  await waitFor(() => expect(onStarted).toHaveBeenCalled());
  const call = api.post.mock.calls.find((c) => c[0] === "/patching/batches");
  expect(call[1]).toEqual({ agents: ["fin-pc-01", "web-01"], concurrency: 5, stop_after_failures: 3,
    params: { scope: "critical_important", reboot: { policy: "if_required", delay_minutes: 20, message: expect.stringMatching(/restarts in a few minutes/) } } });
  expect(onStarted.mock.calls[0][1]).toMatch(/patch batch #9/);
});

test("install wizard: specific updates from the inventory and a recurring schedule", async () => {
  api.post.mockImplementation((url, body) => {
    if (url === "/patching/plan") return ok(PLAN_NO_CHECKS);
    if (url === "/patching/schedules/preview") return ok({ description: "Sun at 02:00 (Asia/Kolkata), 3 h window", windows: [{ start: "2026-11-07T20:30:00+00:00", end: "x", local: "Sun 2026-11-08 02:00 IST" }] });
    if (url === "/patching/schedules") return ok({ id: 3, name: body.name }, "schedule 'Finance nightly' saved");
    return ok(null);
  });
  const onStarted = jest.fn();
  render(<InstallWizard initialAgents={["fin-pc-01"]} canSchedule onClose={jest.fn()} onStarted={onStarted} />);
  fireEvent.click(await screen.findByRole("radio", { name: "Specific updates (KBs / packages)" }));
  fireEvent.click(await screen.findByRole("checkbox", { name: /KB5070000/ }));
  fireEvent.click(screen.getByRole("radio", { name: "Recurring schedule" }));
  fireEvent.change(screen.getByLabelText("Schedule name"), { target: { value: "Finance nightly" } });
  fireEvent.change(screen.getByLabelText("Time zone"), { target: { value: "Asia/Kolkata" } });
  expect(await screen.findByText(/Sun 2026-11-08 02:00 IST/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Save schedule" }));       // schedules do not need the pre-checks now
  await waitFor(() => expect(onStarted).toHaveBeenCalled());
  const body = api.post.mock.calls.find((c) => c[0] === "/patching/schedules")[1];
  expect(body).toMatchObject({ agents: ["fin-pc-01"], name: "Finance nightly", frequency: "weekly", weekdays: [6], window_start: "02:00", window_minutes: 180,
    timezone: "Asia/Kolkata", params: { scope: "items", items: ["KB5070000"] } });
});

/* ── schedule editor ─────────────────────────────────────────────────────── */
test("schedule editor: weekday validation and server preview in the zone", async () => {
  api.post.mockImplementation(() => ok({ description: "Mon at 03:30 (Europe/Berlin), 1 h window", windows: [{ start: "2026-11-09T02:30:00+00:00", end: "e", local: "Mon 2026-11-09 03:30 CET" }] }));
  function Host() {
    const [v, setV] = React.useState({ ...emptySchedule("Europe/Berlin"), name: "x", weekdays: [] });
    return <ScheduleEditor value={v} onChange={setV} />;
  }
  render(<Host />);
  expect(await screen.findByText("Pick at least one weekday.")).toBeInTheDocument();
  expect(api.post).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("checkbox", { name: "Mon" }));
  fireEvent.change(screen.getByLabelText("Window starts (local time)"), { target: { value: "03:30" } });
  fireEvent.change(screen.getByLabelText("Window length (minutes)"), { target: { value: "60" } });
  expect(await screen.findByText(/Mon 2026-11-09 03:30 CET/)).toBeInTheDocument();
  expect(api.post).toHaveBeenLastCalledWith("/patching/schedules/preview", { frequency: "weekly", weekdays: [0], monthly: null, window_start: "03:30", window_minutes: 60, timezone: "Europe/Berlin", count: 4 }, expect.anything());
});

/* ── rollback ────────────────────────────────────────────────────────────── */
test("rollback (Windows): confirm in the page with the wusa command, refused for servicing stack", async () => {
  api.get.mockImplementation(() => ok({ tool: "wusa", items: [
    { kb: "KB5062553", title: "2026-10 Cumulative Update", removable: true, note: "cumulative updates that include the servicing stack can often only be removed with DISM" },
    { kb: "KB5005112", title: "Servicing Stack Update", removable: false, note: "servicing stack updates cannot be removed" }] }));
  api.post.mockImplementation(() => ok({ id: 12, jobs: [] }, "rollback of KB5062553 queued (batch #12)"));
  const onDone = jest.fn();
  const { unmount } = render(<RollbackPanel agentName="fin-pc-01" osFamily="windows" kb="KB5062553" title="2026-10 Cumulative Update" onDone={onDone} onCancel={jest.fn()} />);
  expect(screen.getByRole("alertdialog", { name: "Roll back an update" })).toBeInTheDocument();
  expect(screen.getByText("wusa.exe /uninstall /kb:5062553 /quiet /norestart")).toBeInTheDocument();
  expect(await screen.findByText(/only be removed with DISM/)).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Reboot"), { target: { value: "never" } });
  fireEvent.click(screen.getByRole("button", { name: "Roll back KB5062553" }));
  await waitFor(() => expect(onDone).toHaveBeenCalled());
  expect(api.post).toHaveBeenCalledWith("/patching/rollback", { agent_name: "fin-pc-01", kb: "KB5062553", title: "2026-10 Cumulative Update",
    reboot: { policy: "never", delay_minutes: 10, message: "" } }, expect.anything());
  unmount();
  render(<RollbackPanel agentName="fin-pc-01" osFamily="windows" kb="KB5005112" title="Servicing Stack Update" onDone={onDone} onCancel={jest.fn()} />);
  expect(await screen.findByText("This update cannot be rolled back.")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Roll back KB5005112" })).toBeDisabled();
});

test("rollback (dnf): transaction list, packages, undo", async () => {
  api.get.mockImplementation((url, cfg) => {
    if (cfg?.params?.transaction_id) return ok({ tool: "dnf", transaction: { id: 13, begin: "2026-11-06 10:00", command: "-y upgrade --security",
      packages: [{ action: "Upgrade", package: "openssl-libs-1:3.0.7-27.el9.x86_64", repo: "@ol9_baseos_latest" }, { action: "Upgraded", package: "openssl-libs-1:3.0.7-25.el9.x86_64", repo: "@@System" }] } });
    return ok({ tool: "dnf", transactions: [{ id: 13, command: "-y upgrade --security", date: "2026-11-06 10:00", actions: "Upgrade", altered: 2 }, { id: 12, command: "install leapp-upgrade", date: "2026-10-01", actions: "Install", altered: 12 }] });
  });
  api.post.mockImplementation(() => ok({ id: 14 }, "rollback of transaction 13 queued"));
  const onDone = jest.fn();
  render(<RollbackPanel agentName="web-01" osFamily="linux" onDone={onDone} onCancel={jest.fn()} />);
  const undo = screen.getByRole("button", { name: "Roll back" });
  expect(undo).toBeDisabled();
  fireEvent.click(await screen.findByRole("radio", { name: "Transaction 13" }));
  expect(await screen.findByText(/openssl-libs-1:3.0.7-25.el9.x86_64/)).toBeInTheDocument();
  expect(screen.getByText("dnf -y history undo 13")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Undo transaction 13" }));
  await waitFor(() => expect(onDone).toHaveBeenCalled());
  expect(api.post.mock.calls[0][1]).toMatchObject({ agent_name: "web-01", transaction_id: 13 });
});

/* ── OS upgrade ──────────────────────────────────────────────────────────── */
const OS = {
  precheck_valid_hours: 24,
  agents: [
    { agent_name: "ol8-db1", host_name: "ol8-db1.example.com", os: "linux", online: true, os_name: "Oracle Linux Server 8.10", os_version: "8.10",
      check: { job_id: 31, state: "done", passed: true, finished_at: "2026-11-06T09:00:00Z", valid_until: "2026-11-07T09:00:00Z", target: "ol 9", blockers: [], report: { inhibitors: [] } },
      upgrade: null, can_upgrade: true, why: "pre-check job #31 passed" },
    { agent_name: "ol7-app", host_name: "ol7-app", os: "linux", online: true, os_name: "Oracle Linux Server 7.9", os_version: "7.9",
      check: { job_id: 30, state: "failed", passed: false, finished_at: "2026-11-06T08:00:00Z", blockers: ["Missing required answers in the answer file"],
        report: { inhibitors: [{ title: "Missing required answers in the answer file", summary: "remove_pam_pkcs11_module_check.confirm", hints: ["Register the answer"], commands: ["leapp answer --section remove_pam_pkcs11_module_check.confirm=True"] }] } },
      upgrade: null, can_upgrade: false, why: "the latest pre-check (job #30) did not pass" },
    { agent_name: "WIN-APP01", host_name: "WIN-APP01", os: "windows", online: true, os_name: "Windows 10 Pro", os_version: "22H2", check: null, upgrade: null, can_upgrade: false, why: "no OS upgrade pre-check for this agent yet - run the pre-check first" },
  ],
};

test("OS upgrade: two steps - pre-check, then upgrade only with the typed host name and backup acknowledgement", async () => {
  api.get.mockImplementation(() => ok(OS));
  api.post.mockImplementation((url) => ok({ id: 40 }, url.endsWith("/check") ? "pre-check queued (batch #40)" : "OS upgrade of ol8-db1 queued (batch #41)"));
  render(<OsUpgradePanel canAdmin refreshKey={0} />);
  const table = await screen.findByRole("table", { name: "OS upgrade per agent" });
  const rows = within(table).getAllByRole("row");
  const db1 = rows.find((r) => within(r).queryByText("ol8-db1", { selector: ".cp-cell-title" }));
  const app = rows.find((r) => within(r).queryByText("ol7-app", { selector: ".cp-cell-title" }));
  expect(within(app).getByRole("button", { name: "Upgrade..." })).toBeDisabled();
  expect(within(app).getByText(/did not pass/)).toBeInTheDocument();
  // inhibitors with the command and its shell
  fireEvent.click(within(app).getByRole("button", { name: "Details" }));
  expect(await screen.findByText("leapp answer --section remove_pam_pkcs11_module_check.confirm=True")).toBeInTheDocument();
  expect(screen.getByText("Linux - bash as root:")).toBeInTheDocument();
  // Windows pre-check with an ISO path
  const win = rows.find((r) => within(r).queryByText("WIN-APP01", { selector: ".cp-cell-title" }));
  fireEvent.click(within(win).getByRole("button", { name: "Pre-check" }));
  fireEvent.click(screen.getByRole("radio", { name: /setup.exe from an ISO/ }));
  const run = screen.getByRole("button", { name: "Run pre-check" });
  expect(run).toBeDisabled();
  fireEvent.change(screen.getByLabelText(/Path on the Windows machine/), { target: { value: "D:\\ISO\\Win11.iso" } });
  fireEvent.click(run);
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/patching/os-upgrade/check", { agents: ["WIN-APP01"], method: "iso", iso_path: "D:\\ISO\\Win11.iso" }, expect.anything()));
  // step 2 for the agent whose pre-check passed
  fireEvent.click(within(db1).getByRole("button", { name: "Upgrade..." }));
  const dlg = await screen.findByRole("alertdialog", { name: "Confirm OS upgrade of ol8-db1" });
  expect(within(dlg).getByText(/offline for the whole upgrade/)).toBeInTheDocument();
  expect(within(dlg).getByText(/Backup feature/)).toBeInTheDocument();
  const go = within(dlg).getByRole("button", { name: "Upgrade ol8-db1" });
  expect(go).toBeDisabled();
  fireEvent.change(within(dlg).getByLabelText(/Type the host name/), { target: { value: "ol8-db1" } });
  fireEvent.click(within(dlg).getByRole("checkbox"));
  expect(go).toBeDisabled();                                       // wrong host name
  fireEvent.change(within(dlg).getByLabelText(/Type the host name/), { target: { value: "ol8-db1.example.com" } });
  expect(go).toBeEnabled();
  fireEvent.click(go);
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/patching/os-upgrade/upgrade", { agent_name: "ol8-db1", confirm_hostname: "ol8-db1.example.com",
    acknowledge_backup: true, reboot: { policy: "always", delay_minutes: 5 } }, expect.anything()));
  expect(await screen.findByText(/OS upgrade of ol8-db1 queued/)).toBeInTheDocument();
});

test("OS upgrade: read-only users see no actions", async () => {
  api.get.mockImplementation(() => ok(OS));
  render(<OsUpgradePanel canAdmin={false} refreshKey={0} />);
  await screen.findByRole("table", { name: "OS upgrade per agent" });
  expect(screen.queryByRole("button", { name: "Upgrade..." })).toBeNull();
  expect(screen.queryByRole("button", { name: "Pre-check" })).toBeNull();
});

/* ── job panel ───────────────────────────────────────────────────────────── */
const BATCH = {
  id: 9, name: "Install security updates - 3 agents", kind: "install", state: "running", concurrency: 2, stop_after_failures: 3, finished_at: null,
  params: { scope: "security", reboot: { policy: "if_required", delay_minutes: 15 } }, counts: { total: 3, done: 1, active: 2, rebooting: 1, failed: 0, queued: 0 },
  created_at: "2026-11-06T10:00:00Z", created_by: "admin@example.com",
  jobs: [
    { id: 1, agent_name: "fin-pc-01", os: "windows", kind: "install", state: "running", progress: { phase: "installing", n: 2, m: 4, item: "KB5070100" }, elapsed_s: 300,
      steps: [{ t: "2026-11-06T10:00:01Z", step: "sent", detail: "patch_install sent", src: "server" }, { t: "2026-11-06T10:01:00Z", step: "installing", detail: "(2/4) .NET", src: "agent" }], summary: {} },
    { id: 2, agent_name: "web-01", os: "linux", kind: "install", state: "rebooting", steps: [], summary: {} },
    { id: 3, agent_name: "db-01", os: "linux", kind: "install", state: "failed", error: "the package manager is locked by another process (pid 4242)", steps: [], summary: { installed: 0, failed: 1 } },
  ],
};

test("job panel: progress per agent, steps, cancel confirmed in the page, full log", async () => {
  api.get.mockImplementation((url) => {
    if (url === "/patching/batches") return ok([BATCH]);
    if (url === "/patching/batches/9") return ok(BATCH);
    if (url === "/patching/jobs/1/log") return Promise.resolve({ data: "RADIS patch job log - job #1\nsteps:\n  installing (2/4)\n" });
    return ok(null);
  });
  api.post.mockImplementation((url) => ok({ ...BATCH, state: "cancelled" }, url.endsWith("cancel") ? "batch #9 cancelled" : "ok"));
  render(<PatchJobsPanel selected={9} onSelect={jest.fn()} canControl canAdmin refreshKey={0} />);
  const jobs = await screen.findByRole("table", { name: "Jobs" });
  expect(within(jobs).getByText("installing 2/4 - KB5070100")).toBeInTheDocument();
  expect(within(jobs).getByRole("progressbar", { name: "Progress fin-pc-01" })).toHaveAttribute("aria-valuenow", "50");
  expect(within(jobs).getByText(/waiting for the agent to come back/)).toBeInTheDocument();
  expect(within(jobs).getByText(/locked by another process/)).toBeInTheDocument();
  expect(within(jobs).getByRole("button", { name: "Retry db-01" })).toBeInTheDocument();
  fireEvent.click(within(jobs).getByRole("button", { name: "2 steps" }));
  expect(screen.getByRole("list", { name: "Steps of fin-pc-01" })).toHaveTextContent("patch_install sent");
  // cancel asks in the page first
  fireEvent.click(screen.getByRole("button", { name: "Cancel batch" }));
  const confirm = screen.getByRole("alertdialog", { name: "Confirm cancel" });
  expect(api.post).not.toHaveBeenCalled();
  fireEvent.click(within(confirm).getByRole("button", { name: "Cancel the batch" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/patching/batches/9/cancel", {}, expect.anything()));
  // full log drawer
  fireEvent.click(within(jobs).getByRole("button", { name: "Full log of fin-pc-01" }));
  expect(await screen.findByLabelText("Full patch job log")).toHaveTextContent("RADIS patch job log - job #1");
  expect(screen.getByRole("button", { name: "Download .log" })).toBeEnabled();
});

test("job panel: empty state says what to do", async () => {
  api.get.mockImplementation(() => ok([]));
  render(<PatchJobsPanel selected={0} onSelect={jest.fn()} canControl canAdmin refreshKey={0} />);
  expect(await screen.findByText(/No patch job yet/)).toHaveTextContent("Agents need v9.3 for patch jobs");
});

/* ── schedules ───────────────────────────────────────────────────────────── */
test("schedules: next windows listed, edit with Save / Cancel, delete confirmed in the page", async () => {
  const SCHED = { id: 7, name: "Database servers - Sunday night", enabled: true, scope: { kind: "groups", group_ids: [4], os: null },
    params: { scope: "critical_important", reboot: { policy: "if_required", delay_minutes: 15, message: "m" } }, frequency: "weekly", weekdays: [6],
    window_start: "02:00", window_minutes: 180, timezone: "Asia/Kolkata", concurrency: 2, stop_after_failures: 1, next_run_at: "2026-11-07T20:30:00+00:00",
    description: "Sun at 02:00 (Asia/Kolkata), 3 h window", upcoming: [{ start: "2026-11-07T20:30:00+00:00", end: "e", local: "Sun 2026-11-08 02:00 IST" }] };
  api.get.mockImplementation((url) => {
    if (url === "/patching/schedules") return ok([SCHED]);
    if (url === "/existing-groups") return ok({ groups: [{ group_id: 4, group_name: "Database servers" }] });
    if (url === "/patching/timezones") return ok(["UTC", "Asia/Kolkata"]);
    return ok(null);
  });
  api.post.mockImplementation(() => ok({ description: "Sun at 02:00 (Asia/Kolkata), 3 h window", windows: [] }));
  api.put.mockImplementation(() => ok({ ...SCHED, window_minutes: 120 }, "schedule 'Database servers - Sunday night' saved"));
  api.delete.mockImplementation(() => ok({ id: 7 }, "schedule 'Database servers - Sunday night' deleted"));
  const { default: SchedulesPanel } = await import("./SchedulesPanel");
  render(<SchedulesPanel canAdmin refreshKey={0} />);
  const table = await screen.findByRole("table", { name: "Schedules" });
  expect(within(table).getByText("Sun 2026-11-08 02:00 IST")).toBeInTheDocument();
  expect(await within(table).findByText(/groups Database servers/)).toBeInTheDocument();
  // edit: Cancel changes nothing, Save sends the whole definition
  fireEvent.click(within(table).getByRole("button", { name: "Edit" }));
  fireEvent.change(await screen.findByLabelText("Window length (minutes)"), { target: { value: "120" } });
  fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(api.put).not.toHaveBeenCalled();
  fireEvent.click(within(table).getByRole("button", { name: "Edit" }));
  fireEvent.change(await screen.findByLabelText("Window length (minutes)"), { target: { value: "120" } });
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.put).toHaveBeenCalledWith("/patching/schedules/7", expect.objectContaining({ group_ids: [4], window_minutes: 120, timezone: "Asia/Kolkata",
    weekdays: [6], params: { scope: "critical_important", reboot: { policy: "if_required", delay_minutes: 15, message: "m" } } }), expect.anything()));
  // delete asks first
  fireEvent.click(within(table).getByRole("button", { name: "Delete Database servers - Sunday night" }));
  const dlg = screen.getByRole("alertdialog", { name: "Confirm delete" });
  expect(api.delete).not.toHaveBeenCalled();
  fireEvent.click(within(dlg).getByRole("button", { name: "Delete schedule" }));
  await waitFor(() => expect(api.delete).toHaveBeenCalledWith("/patching/schedules/7", expect.anything()));
});
