/**
 * Administration → Agent updates (v9.1): releases list with set current / delete (in-page confirm), the
 * upload form (drop zone, version.txt read, Save / Cancel, server error shown), fleet versions, the batch
 * list with the selection in the URL, batch detail with live progress (5 s poll), pause / cancel confirm,
 * Retry, the new-batch form with preview, empty states, admin-only error.
 */
import React from "react";
import { render, screen, fireEvent, waitFor, within, act } from "@testing-library/react";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";

import AgentUpdatesPage from "./AgentUpdatesPage";
import api from "../api/api";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), delete: jest.fn() } }));
jest.mock("../hooks/useMe", () => ({ __esModule: true, default: () => ({ role: "admin" }) }));

const ok = (data, message = "ok") => Promise.resolve({ data: { status: "success", data, message } });
const fail = (status, detail) => Promise.reject({ response: { status, data: { detail } } });
const LIN = { id: 1, os: "linux", version: "9.1.0", file_name: "linux_agent", sha256: "b9afd3d1151cb55a22faa9a26a2d33a6", size: 62946104, source: "bundled", uploaded_by: "server",
  uploaded_at: "2026-11-05T10:00:00Z", is_current: true, present: true, notes: "shipped with the server" };
const WIN = { id: 2, os: "windows", version: "9.1.0", file_name: "window_agent.exe", sha256: "e630b876ab2a262d96dd18dcbbd6810a", size: 10273932, source: "upload", uploaded_by: "admin@x",
  uploaded_at: "2026-11-05T11:00:00Z", is_current: true, present: true, notes: null };
const WIN_OLD = { ...WIN, id: 3, version: "9.0.5", is_current: false };
const FLEET = { total: 4, outdated: 2, up_to_date: 1, unknown: 1, outdated_agents: ["web-01", "web-02"], by_os: { linux: [{ version: "9.1.0", count: 1 }, { version: "9.0.0", count: 2 }], windows: [{ version: "unknown", count: 1 }] },
  current: { linux: { version: "9.1.0" }, windows: { version: "9.1.0" } } };
const BATCH = { id: 7, name: "web group", scope: { kind: "groups", group_ids: [1] }, releases: { linux: 1 }, concurrency: 1, stop_after_failures: 3, state: "running",
  counts: { total: 3, queued: 1, active: 1, done: 1, failed: 0, rolled_back: 0, offline: 0, skipped: 0, cancelled: 0 }, error: null, created_by: "admin@x", created_at: "2026-11-05T12:00:00Z", started_at: "2026-11-05T12:00:05Z", finished_at: null };
const JOBS = [
  { id: 1, batch_id: 7, agent_name: "web-01", os: "linux", from_version: "9.0.0", to_version: "9.1.0", state: "done", elapsed_s: 95, error: null, steps: [{ t: "2026-11-05T12:00:05Z", step: "sent", detail: "agent_update 9.1.0" }, { t: "2026-11-05T12:01:40Z", step: "done", detail: "agent reports 9.1.0" }], helper_log: null },
  { id: 2, batch_id: 7, agent_name: "web-02", os: "linux", from_version: "9.0.0", to_version: "9.1.0", state: "downloading", elapsed_s: 12, error: null, steps: [{ t: "2026-11-05T12:01:41Z", step: "downloading", detail: "http://srv/api/v1/agent-releases/1/download" }], helper_log: null },
  { id: 3, batch_id: 7, agent_name: "web-03", os: "linux", from_version: "9.0.0", to_version: "9.1.0", state: "queued", elapsed_s: null, error: null, steps: [], helper_log: null },
];

function Probe() { const l = useLocation(); return <div data-testid="url">{l.pathname + l.search}</div>; }
const page = (url = "/app/agent-updates") => render(<MemoryRouter initialEntries={[url]}><Routes><Route path="/app/agent-updates" element={<><AgentUpdatesPage /><Probe /></>} /></Routes></MemoryRouter>);
let state;
beforeEach(() => {
  jest.clearAllMocks(); jest.useRealTimers();
  state = { releases: [LIN, WIN, WIN_OLD], fleet: FLEET, batches: [BATCH], detail: { ...BATCH, jobs: JOBS } };
  api.get.mockImplementation((url) => {
    if (url === "/agent-releases") return ok({ releases: state.releases, bundled: { version: "9.1.0" }, bundled_error: null, max_upload_mb: 200 });
    if (url === "/agent-releases/fleet") return ok(state.fleet);
    if (url === "/agent-updates/batches") return ok(state.batches);
    if (/\/agent-updates\/batches\/\d+$/.test(url)) return ok(state.detail);
    if (url === "/get-agents") return ok({ agents: [{ agent_name: "web-01", os: "linux", agent_version: "9.0.0", is_active: true }, { agent_name: "win-01", os: "windows", agent_version: null, is_active: false }] });
    if (url === "/existing-groups") return ok({ groups: [{ group_id: 1, group_name: "web" }] });
    return ok([]);
  });
});

test("releases, fleet, set current and delete with in-page confirm", async () => {
  api.post.mockImplementation(() => ok(WIN_OLD, "windows agent 9.0.5 is now the current release"));
  api.delete.mockImplementation(() => ok({ id: 3 }, "windows agent 9.0.5 deleted"));
  page();
  expect(await screen.findByText("linux_agent · 60.0 MB")).toBeInTheDocument();
  expect(screen.getAllByText("current")).toHaveLength(2);
  expect(screen.getByText(/4 agents · 1 up to date/)).toBeInTheDocument();
  expect(screen.getByText("Outdated: web-01, web-02")).toBeInTheDocument();
  // bundled: no delete; non-current upload: set current + delete
  expect(screen.queryByRole("button", { name: "Delete linux 9.1.0" })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Set windows 9.0.5 current" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/agent-releases/3/current", {}, expect.anything()));
  expect(await screen.findByRole("status")).toHaveTextContent("now the current release");
  fireEvent.click(screen.getByRole("button", { name: "Delete windows 9.0.5" }));
  expect(api.delete).not.toHaveBeenCalled();
  expect(screen.getByRole("alertdialog", { name: "Confirm" })).toHaveTextContent("Delete Windows agent 9.0.5");
  fireEvent.click(within(screen.getByRole("alertdialog", { name: "Confirm" })).getByRole("button", { name: "Cancel" }));
  expect(screen.queryByRole("alertdialog", { name: "Confirm" })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Delete windows 9.0.5" }));
  fireEvent.click(screen.getByRole("button", { name: "Delete" }));
  await waitFor(() => expect(api.delete).toHaveBeenCalledWith("/agent-releases/3", expect.anything()));
});

test("upload form: drop exe + version.txt, Save posts multipart, Cancel closes, server error shown", async () => {
  page();
  await screen.findByText("linux_agent · 60.0 MB");
  fireEvent.click(screen.getByRole("button", { name: "Upload Windows build" }));
  const form = await screen.findByRole("form", { name: "Upload agent build" });
  // Save without a file → form error, no request
  fireEvent.click(within(form).getByRole("button", { name: "Save" }));
  expect(await within(form).findByRole("alert")).toHaveTextContent("choose the agent executable");
  expect(api.post).not.toHaveBeenCalled();
  const exe = new File([new Uint8Array([0x4d, 0x5a, 1, 2, 3])], "window_agent.exe", { type: "application/octet-stream" });
  const vt = new File(["9.1.1\n"], "version.txt", { type: "text/plain" });
  fireEvent.drop(screen.getByTestId("au-drop"), { dataTransfer: { files: [exe, vt] } });
  await waitFor(() => expect(within(form).getByLabelText("Version")).toHaveValue("9.1.1"));
  expect(screen.getByTestId("au-drop")).toHaveTextContent("window_agent.exe");
  fireEvent.change(within(form).getByLabelText("Notes (optional)"), { target: { value: "built on PC-01" } });
  api.post.mockImplementationOnce(() => fail(409, "a windows release 9.1.1 already exists (delete it first to replace it)"));
  fireEvent.click(within(form).getByRole("button", { name: "Save" }));
  expect(await within(form).findByRole("alert")).toHaveTextContent("already exists");
  expect(api.post).toHaveBeenCalledTimes(1);
  const [url, fd, opts] = api.post.mock.calls[0];
  expect(url).toBe("/agent-releases/upload");
  expect(fd).toBeInstanceOf(FormData);
  expect(fd.get("version")).toBe("9.1.1"); expect(fd.get("os")).toBe("windows"); expect(fd.get("notes")).toBe("built on PC-01"); expect(fd.get("set_current")).toBe("true");
  expect(fd.get("file").name).toBe("window_agent.exe"); expect(fd.get("version_file").name).toBe("version.txt");
  expect(opts.headers["Content-Type"]).toBe("multipart/form-data");
  // the form stays open with its values; Cancel closes it
  expect(within(form).getByLabelText("Version")).toHaveValue("9.1.1");
  fireEvent.click(within(form).getByRole("button", { name: "Cancel" }));
  await waitFor(() => expect(screen.queryByRole("form", { name: "Upload agent build" })).toBeNull());
  // a successful save closes and reports
  fireEvent.click(screen.getByRole("button", { name: "Upload Windows build" }));
  const form2 = await screen.findByRole("form", { name: "Upload agent build" });
  fireEvent.change(within(form2).getByLabelText("Agent executable"), { target: { files: [exe] } });
  fireEvent.change(within(form2).getByLabelText("Version"), { target: { value: "9.1.2" } });
  api.post.mockImplementationOnce(() => ok({ ...WIN, version: "9.1.2" }, "windows agent 9.1.2 uploaded (9 MB) and set as current"));
  fireEvent.click(within(form2).getByRole("button", { name: "Save" }));
  expect(await screen.findByRole("status")).toHaveTextContent("9.1.2 uploaded");
  expect(screen.queryByRole("form", { name: "Upload agent build" })).toBeNull();
});

test("batch list, selection in URL, live detail with steps / elapsed / Retry, pause and cancel confirm", async () => {
  jest.useFakeTimers();
  api.post.mockImplementation((url) => url.endsWith("/pause") ? ok({ ...BATCH, state: "paused" }, "batch #7 paused")
    : url.endsWith("/cancel") ? ok({ ...BATCH, state: "cancelled" }, "batch #7 cancelled")
      : url.endsWith("/retry") ? ok({ id: 9 }, "web-03 queued again (batch #7)") : ok({}));
  page("/app/agent-updates?batch=7");
  expect(await screen.findByText("#7 web group", { selector: "b" })).toBeInTheDocument();
  expect(await screen.findByText("1 done · 0 failed · 1 running · 1 queued / 3")).toBeInTheDocument();
  const detail = await screen.findByRole("region", { name: /#7 web group/ });
  expect(within(detail).getByText("Downloading")).toBeInTheDocument();
  expect(within(detail).getByText("1 min 35s")).toBeInTheDocument();
  expect(detail).toHaveTextContent("1 / 3 (33%)");
  expect(within(detail).getByRole("progressbar", { name: "Batch progress" })).toHaveAttribute("aria-valuenow", "33");
  fireEvent.click(within(detail).getByRole("button", { name: "2 steps" }));
  expect(within(detail).getAllByText("agent reports 9.1.0").length).toBeGreaterThan(1);   // detail cell + expanded step
  expect(screen.getByText(/live · refreshes every 5 s/)).toBeInTheDocument();
  // the poll picks up progress
  state.detail = { ...BATCH, counts: { ...BATCH.counts, done: 2, active: 1, queued: 0 }, jobs: [JOBS[0], { ...JOBS[1], state: "done", elapsed_s: 90 }, { ...JOBS[2], state: "failed", error: "sha256 mismatch", elapsed_s: 5 }] };
  const calls = api.get.mock.calls.length;
  await act(async () => { jest.advanceTimersByTime(5100); });
  await waitFor(() => expect(api.get.mock.calls.length).toBeGreaterThan(calls));
  expect(await within(detail).findByText("sha256 mismatch")).toBeInTheDocument();
  fireEvent.click(within(detail).getByRole("button", { name: "Retry web-03" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/agent-updates/agents/web-03/retry", {}, expect.anything()));
  expect(await screen.findByRole("status")).toHaveTextContent("queued again");
  // pause
  fireEvent.click(within(detail).getByRole("button", { name: /Pause/ }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/agent-updates/batches/7/pause", {}, expect.anything()));
  await waitFor(() => expect(within(detail).getByRole("button", { name: /Cancel batch/ })).toBeEnabled());
  // cancel needs an in-page confirm
  fireEvent.click(within(detail).getByRole("button", { name: /Cancel batch/ }));
  expect(api.post).not.toHaveBeenCalledWith("/agent-updates/batches/7/cancel", expect.anything(), expect.anything());
  const dlg = within(detail).getByRole("alertdialog", { name: "Confirm cancel" });
  expect(dlg).toHaveTextContent("Queued agents are not upgraded");
  fireEvent.click(within(dlg).getByRole("button", { name: "Keep running" }));
  expect(within(detail).queryByRole("alertdialog")).toBeNull();
  fireEvent.click(within(detail).getByRole("button", { name: /Cancel batch/ }));
  fireEvent.click(within(detail).getByRole("button", { name: "Cancel the batch" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/agent-updates/batches/7/cancel", {}, expect.anything()));
  jest.useRealTimers();
});

test("new upgrade form (?new=1): groups scope, preview shows the plan, Start posts; Cancel closes", async () => {
  api.post.mockImplementation((url, body) => body.preview
    ? ok({ to_upgrade: 1, skipped: 1, releases: { linux: { version: "9.1.0" } }, agents: [{ agent_name: "web-01", os: "linux", from_version: "9.0.0", to_version: "9.1.0", online: true, skip: null, group: "web" },
      { agent_name: "web-09", os: "linux", from_version: "9.1.0", to_version: "9.1.0", online: false, skip: "already on 9.1.0" }] })
    : ok({ id: 8, jobs: [{}] }, "upgrade batch #8: 1 agent(s) queued, 1 skipped"));
  page("/app/agent-updates?new=1");
  const form = await screen.findByRole("form", { name: "New upgrade batch" });
  fireEvent.click(within(form).getByRole("radio", { name: "Groups" }));
  fireEvent.click(within(form).getByLabelText(/web/));
  fireEvent.change(within(form).getByLabelText("Agents at a time"), { target: { value: "2" } });
  fireEvent.click(within(form).getByRole("button", { name: "Preview" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/agent-updates/batches", expect.objectContaining({ group_ids: [1], concurrency: 2, preview: true }), expect.anything()));
  await waitFor(() => expect(form).toHaveTextContent("1 agent will be upgraded, 1 skipped"));
  expect(within(form).getByText("already on 9.1.0")).toBeInTheDocument();
  fireEvent.click(within(form).getByRole("button", { name: "Start upgrade" }));
  await waitFor(() => expect(api.post).toHaveBeenLastCalledWith("/agent-updates/batches", expect.objectContaining({ group_ids: [1], concurrency: 2, stop_after_failures: 3 }), expect.anything()));
  expect(await screen.findByRole("status")).toHaveTextContent("batch #8");
  expect(screen.getByTestId("url")).toHaveTextContent("batch=8");
  expect(screen.queryByRole("form", { name: "New upgrade batch" })).toBeNull();
});

test("empty states and admin-only", async () => {
  state = { releases: [], fleet: { ...FLEET, total: 0, outdated: 0, by_os: {} }, batches: [], detail: null };
  page();
  expect(await screen.findByText(/No agent release\./)).toBeInTheDocument();
  expect(screen.getByText(/No agents enrolled yet/)).toBeInTheDocument();
  expect(screen.getByText(/No upgrade yet/)).toBeInTheDocument();
  api.get.mockImplementation(() => fail(403, "only an admin can manage agent releases and upgrades"));
  page();
  expect(await screen.findByRole("alert")).toHaveTextContent("Only an admin can manage agent releases and upgrades.");
});

test("Full log opens the drawer with the text log, copy/download, fetch from agent", async () => {
  const React = require("react");
  const { render, screen, fireEvent, waitFor } = require("@testing-library/react");
  const JobLogDrawer = require("./JobLogDrawer").default;
  api.get.mockImplementation((url) => url.endsWith("/log") ? Promise.resolve({ data: "RADIS-Agent upgrade log - job #7 - hrms\nsteps:\n  sent" }) : ok({}));
  api.post.mockResolvedValue({ data: { status: "success", data: { job_id: 7, has_log: true }, message: "agent status fetched" } });
  const onChanged = jest.fn();
  render(<JobLogDrawer job={{ id: 7, agent_name: "hrms", from_version: "9.1.1", to_version: "9.2.1" }} onClose={() => {}} onChanged={onChanged} />);
  await waitFor(() => expect(screen.getByLabelText("Full upgrade log")).toHaveTextContent("job #7 - hrms"));
  expect(api.get.mock.calls[0][0]).toBe("/agent-updates/jobs/7/log");
  fireEvent.click(screen.getByRole("button", { name: /fetch from agent/i }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/agent-updates/jobs/7/fetch-log", {}, expect.anything()));
  await waitFor(() => expect(onChanged).toHaveBeenCalled());
  expect(screen.getByRole("status")).toHaveTextContent("agent status fetched");
});
