/**
 * APM → Code profiling (v9.6.2): the application table with the profiler state and install hint,
 * Profile now and Always on (explicit Start / Save / Turn off / Cancel), the running session,
 * and the profile view: flame graph zoom + search, heaviest functions, in-page delete confirm.
 */
import React from "react";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";

import ApmProfiling, { ProfileView } from "./ApmProfiling";
import FlameGraph, { colorClass, fmtDur, matchedTime } from "./ApmFlame";
import api from "../api/api";

jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), patch: jest.fn(), delete: jest.fn() },
}));
jest.mock("recharts", () => {
  const Box = ({ children }) => <div>{children}</div>;
  const Nil = () => null;
  return { ResponsiveContainer: Box, BarChart: Box, Bar: Nil, XAxis: Nil, YAxis: Nil, Tooltip: Nil, CartesianGrid: Nil };
});

const ok = (data) => Promise.resolve({ data: { status: "success", message: "ok", data } });
const AGENTS = { agents: [{ agent_name: "app1", host_name: "app1", os: "Linux", online: true, agent_version: "9.6.2", too_old: false, always_on: 1 },
  { agent_name: "old1", host_name: "legacy", os: "Linux", online: true, agent_version: "9.5.3", too_old: true, always_on: 0 }],
languages: [], limits: { min_duration_s: 10, max_duration_s: 3600, max_always: 12, keep_always_days: 14, keep_session_days: 90 } };
const TARGETS = { agent_name: "app1", os: "linux", targets: [
  { key: "java:orders.jar", language: "java", language_name: "Java", label: "orders.jar", pids: [10, 11], processes: 2, user: "app", cpu_percent: 55.5,
    rss_mb: 900.4, running: true, container: false, tool: { name: "JDK Flight Recorder", ready: true, hint: "", mode: "JFR execution samples (10 - 20 ms)" },
    always: { id: 7, enabled: true, status: "ok", every_s: 60, slice_s: 10, error: null }, session: null },
  { key: "python:worker.py", language: "python", language_name: "Python", label: "worker.py", pids: [20], processes: 1, user: "app", cpu_percent: 5,
    rss_mb: 80, running: true, container: false, tool: { name: "py-spy", ready: false, hint: "py-spy is not installed on this machine. Install it once (bash, as root): pip install py-spy", mode: "" },
    always: null, session: null }] };
const SESSION = { id: "s-1", agent_name: "app1", key: "java:orders.jar", language: "java", label: "orders.jar", duration_s: 300, hz: null, state: "running",
  progress: 40, samples: 1200, slices: 2, tool: "JDK Flight Recorder", pids: [10], notes: [], error: null, hint: null, requested_by: "admin@bank.in",
  created_at: "2026-11-13T10:00:00+00:00", started_at: "2026-11-13T10:00:01+00:00", finished_at: null, active: true };
const TREE = { name: "all", value: 1000, self: 0, children: [{ name: "Main.run", value: 1000, self: 0, children: [
  { name: "Orders.checkout", value: 900, self: 50, children: [
    { name: "Price.rules", value: 600, self: 600, children: [] },
    { name: "Db.query", value: 250, self: 250, children: [] }] },
  { name: "Gc.collect", value: 100, self: 100, children: [] }] }] };
const FLAME = { session: { ...SESSION, state: "done", active: false, progress: 100 }, agent_name: "app1", key: "java:orders.jar", language: "java", label: "orders.jar",
  range: { from: "2026-11-13T10:00:00+00:00", to: "2026-11-13T10:05:00+00:00" }, samples: 100, thread_ms: 1000, profiled_seconds: 10, slices: 2,
  tools: { "JDK Flight Recorder": 2 }, truncated: false, busy: 0.1, stacks: 4, notes: ["2 processes profiled"], tree: TREE,
  top: [{ name: "Price.rules", self_ms: 600, total_ms: 600, self_pct: 60, total_pct: 60 }, { name: "Db.query", self_ms: 250, total_ms: 250, self_pct: 25, total_pct: 25 },
    { name: "Orders.checkout", self_ms: 50, total_ms: 900, self_pct: 5, total_pct: 90 }],
  timeline: [{ t: "2026-11-13T10:00:00+00:00", end: "2026-11-13T10:00:30+00:00", ms: 500, seconds: 5, samples: 50, busy: 0.1 },
    { t: "2026-11-13T10:00:30+00:00", end: "2026-11-13T10:01:00+00:00", ms: 500, seconds: 5, samples: 50, busy: 0.1 }] };

function route(over = {}) {
  api.get.mockImplementation((url, cfg) => {
    if (over[url]) return over[url](cfg);
    if (url === "/apm/profiling/agents") return ok(AGENTS);
    if (url === "/apm/profiling/targets") return ok(TARGETS);
    if (url === "/apm/profiling/sessions") return ok({ sessions: [] });
    if (url === "/apm/profiling/applications") return ok({ applications: [{ agent_name: "app1", key: "java:orders.jar", language: "java", language_name: "Java",
      label: "orders.jar", slices: 30, from: "2026-11-13T09:00:00+00:00", to: "2026-11-13T10:00:00+00:00", samples: 3000 }] });
    if (url === "/apm/profiling/flame") return ok(FLAME);
    return ok({});
  });
}

beforeEach(() => { jest.clearAllMocks(); });

describe("flame graph", () => {
  test("helpers", () => {
    expect(fmtDur(0.5)).toBe("0.50 ms");
    expect(fmtDur(850)).toBe("850 ms");
    expect(fmtDur(2500)).toBe("2.50 s");
    expect(fmtDur(125000)).toBe("2 min 5 s");
    expect(fmtDur(3 * 3600e3 + 120e3)).toBe("3 h 2 min");
    expect(colorClass("com.shop.Cart.add")).toBe(colorClass("com.shop.Cart.remove"));       // same class, same colour
    expect(colorClass("price (shop/rules.py)")).toBe(colorClass("tax (shop/rules.py)"));     // same file, same colour
    expect(matchedTime(TREE, "orders")).toBe(900);
    expect(matchedTime(TREE, "price")).toBe(600);
    expect(matchedTime(TREE, "nothing")).toBe(0);
  });

  test("draws frames by share, zooms on click, reset, search highlight", () => {
    const onPick = jest.fn();
    const { rerender } = render(<FlameGraph tree={TREE} onPick={onPick} />);
    const g = screen.getByRole("group", { name: "Flame graph" });
    const price = within(g).getByRole("button", { name: /^Price\.rules — 600 ms \(60\.0%\)/ });
    expect(price.style.width).toBe("60%");
    expect(within(g).getByRole("button", { name: /^Gc\.collect/ }).style.left).toBe("90%");
    fireEvent.click(within(g).getByRole("button", { name: /^Orders\.checkout/ }));
    expect(onPick).toHaveBeenCalledWith("Orders.checkout");
    expect(screen.getByText(/Zoomed into/)).toHaveTextContent("Orders.checkout — 900 ms, 90.0% of the profile");
    expect(within(g).queryByRole("button", { name: /^Gc\.collect/ })).not.toBeInTheDocument();      // a sibling of the zoomed frame
    expect(within(g).getByRole("button", { name: /^Orders\.checkout/ }).style.width).toBe("100%");
    expect(within(g).getByRole("button", { name: /^Main\.run/ }).className).toMatch(/pf-anc/);
    fireEvent.click(screen.getByRole("button", { name: /Reset zoom/ }));
    expect(within(g).getByRole("button", { name: /^Gc\.collect/ })).toBeInTheDocument();
    rerender(<FlameGraph tree={TREE} search="db." />);
    expect(screen.getByRole("status")).toHaveTextContent("“db.”: 25.0% of the profile (250 ms)");
    expect(within(g).getByRole("button", { name: /^Db\.query/ }).className).toMatch(/pf-hit/);
    expect(within(g).getByRole("button", { name: /^Price\.rules/ }).className).toMatch(/pf-dim/);
    rerender(<FlameGraph tree={{ name: "all", value: 0, self: 0, children: [] }} />);
    expect(screen.getByText("No samples in this profile.")).toBeInTheDocument();
  });
});

describe("profiling tab", () => {
  test("applications of an agent: profiler state, install hint, admin-only actions", async () => {
    route();
    const onPatch = jest.fn();
    const { rerender } = render(<ApmProfiling agent="app1" isAdmin={false} onPatch={onPatch} />);
    expect(await screen.findByText("2 processes · app")).toBeInTheDocument();
    expect(api.get).toHaveBeenCalledWith("/apm/profiling/targets", expect.objectContaining({ params: { agent: "app1" } }));
    expect(screen.getByText("2 processes · app")).toBeInTheDocument();
    expect(screen.getByText("on — sampling")).toBeInTheDocument();
    expect(screen.getByText("py-spy missing")).toBeInTheDocument();
    expect(screen.getByText(/pip install py-spy/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Profile now/ })).not.toBeInTheDocument();           // not an admin
    expect(screen.getByText(/needs an administrator/)).toBeInTheDocument();
    rerender(<ApmProfiling agent="app1" isAdmin onPatch={onPatch} />);
    const btns = await screen.findAllByRole("button", { name: /Profile now/ });
    expect(btns).toHaveLength(2);
    expect(btns[1]).toBeDisabled();                                                                 // the profiler is missing there
    // the agent picker writes the address; an old agent is marked
    expect(screen.getByRole("option", { name: /old1 \(legacy\) — agent 9\.5\.3/ })).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Agent"), { target: { value: "old1" } });
    expect(onPatch).toHaveBeenCalledWith({ agent: "old1" });
    // stored profiles open without an agent call
    fireEvent.click(within(screen.getByTestId("pf-apps")).getByRole("button", { name: /Open/ }));
    expect(onPatch).toHaveBeenCalledWith({ agent: "app1", papp: "java:orders.jar", psid: null });
  });

  test("Profile now: choose a time, Start posts, the session opens; a refusal shows the reason; Cancel closes the form", async () => {
    route();
    api.post.mockReturnValueOnce(ok({ ...SESSION, state: "failed", active: false, error: "no running process matches this application", hint: "start it" }))
      .mockReturnValueOnce(ok(SESSION));
    const onPatch = jest.fn();
    render(<ApmProfiling agent="app1" isAdmin onPatch={onPatch} />);
    fireEvent.click((await screen.findAllByRole("button", { name: /Profile now/ }))[0]);
    const form = screen.getByRole("form", { name: "Profile orders.jar now" });
    fireEvent.change(within(form).getByLabelText("Profile for"), { target: { value: "300" } });
    fireEvent.change(within(form).getByLabelText("Samples per second"), { target: { value: "100" } });
    fireEvent.click(within(form).getByRole("button", { name: /Start/ }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/apm/profiling/sessions",
      { agent_name: "app1", key: "java:orders.jar", duration_s: 300, hz: 100 }, expect.anything()));
    expect(await screen.findByRole("alert")).toHaveTextContent("no running process matches this application — start it");
    expect(onPatch).not.toHaveBeenCalled();
    fireEvent.click(within(form).getByRole("button", { name: /Start/ }));
    await waitFor(() => expect(onPatch).toHaveBeenCalledWith({ psid: "s-1", papp: null }));
    expect(screen.getByRole("status")).toHaveTextContent("Profiling orders.jar for 5 minutes.");
    fireEvent.click((await screen.findAllByRole("button", { name: /Profile now/ }))[0]);
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("form")).not.toBeInTheDocument();
  });

  test("Always on: Save / Turn off / Turn on send the setting", async () => {
    route();
    api.put.mockReturnValue(ok({}));
    render(<ApmProfiling agent="app1" isAdmin onPatch={jest.fn()} />);
    const rows = await screen.findAllByRole("button", { name: "Always on…" });
    expect(rows[1]).toBeDisabled();                                                                 // no profiler, not on: nothing to switch
    fireEvent.click(rows[0]);
    const form = screen.getByRole("form", { name: "Always-on profiling of orders.jar" });
    fireEvent.change(within(form).getByLabelText("Sample for (seconds)"), { target: { value: "5" } });
    fireEvent.change(within(form).getByLabelText("every (seconds)"), { target: { value: "120" } });
    fireEvent.click(within(form).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(api.put).toHaveBeenCalledWith("/apm/profiling/always",
      { agent_name: "app1", key: "java:orders.jar", enabled: true, every_s: 120, slice_s: 5 }, expect.anything()));
    expect(await screen.findByText(/Always-on profiling of orders\.jar is on: 5 s every 120 s\./)).toBeInTheDocument();
    fireEvent.click((await screen.findAllByRole("button", { name: "Always on…" }))[0]);
    fireEvent.click(screen.getByRole("button", { name: "Turn off" }));
    await waitFor(() => expect(api.put).toHaveBeenLastCalledWith("/apm/profiling/always",
      expect.objectContaining({ key: "java:orders.jar", enabled: false }), expect.anything()));
  });

  test("an agent that is too old or does not answer says so", async () => {
    route({ "/apm/profiling/targets": () => Promise.reject({ response: { data: { detail: "agent old1 runs 9.5.3; code-level profiling needs agent 9.6.2" } } }) });
    render(<ApmProfiling agent="old1" isAdmin onPatch={jest.fn()} />);
    expect(await screen.findByRole("alert")).toHaveTextContent("needs agent 9.6.2");
    expect(await screen.findByText(/update it under Administration → Agent updates/)).toBeInTheDocument();
  });

  test("a running session refreshes; sessions list opens a profile", async () => {
    jest.useFakeTimers();
    let n = 0;
    route({ "/apm/profiling/sessions": () => { n += 1; return ok({ sessions: [{ ...SESSION, progress: n > 1 ? 80 : 40 }] }); } });
    const onPatch = jest.fn();
    render(<ApmProfiling agent="app1" isAdmin onPatch={onPatch} />);
    expect(await screen.findByText("running 40%")).toBeInTheDocument();
    await act(async () => { jest.advanceTimersByTime(4100); });
    expect(await screen.findByText("running 80%")).toBeInTheDocument();
    fireEvent.click(within(screen.getByTestId("pf-sessions")).getByRole("button", { name: /Open/ }));
    expect(onPatch).toHaveBeenCalledWith({ psid: "s-1", papp: null });
    jest.useRealTimers();
  });
});

describe("profile view", () => {
  test("totals, flame graph, heaviest functions with search, in-page delete", async () => {
    route();
    api.delete.mockReturnValue(ok({}));
    const onClose = jest.fn();
    render(<ProfileView sid="s-1" isAdmin onClose={onClose} onRange={jest.fn()} onChanged={jest.fn()} />);
    expect(await screen.findByText("Thread time sampled")).toBeInTheDocument();
    expect(api.get).toHaveBeenCalledWith("/apm/profiling/flame", expect.objectContaining({ params: { session_id: "s-1" } }));
    expect(screen.getByText("1.00 s")).toBeInTheDocument();
    expect(screen.getByText("100 samples in 2 slices")).toBeInTheDocument();
    expect(screen.getByText("0.10")).toBeInTheDocument();
    expect(screen.getByText(/2 processes profiled\./)).toBeInTheDocument();
    const table = screen.getByTestId("pf-top");
    expect(within(table).getAllByRole("row")).toHaveLength(4);
    fireEvent.click(within(table).getByRole("button", { name: "Db.query" }));                       // a function → the search
    expect(screen.getByLabelText("Search functions")).toHaveValue("Db.query");
    expect(within(table).getAllByRole("row")).toHaveLength(2);
    expect(screen.getByRole("status")).toHaveTextContent("25.0% of the profile");
    fireEvent.change(screen.getByLabelText("Search functions"), { target: { value: "zzz" } });
    expect(within(table).getByText(/No function matches/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Delete/ }));
    expect(screen.getByRole("group", { name: "Confirm delete" })).toBeInTheDocument();
    fireEvent.click(within(screen.getByRole("group", { name: "Confirm delete" })).getByRole("button", { name: "Cancel" }));
    expect(api.delete).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: /Delete/ }));
    fireEvent.click(within(screen.getByRole("group", { name: "Confirm delete" })).getByRole("button", { name: "Delete" }));
    await waitFor(() => expect(api.delete).toHaveBeenCalledWith("/apm/profiling/sessions/s-1", expect.anything()));
    await waitFor(() => expect(onClose).toHaveBeenCalled());
  });

  test("a running session shows progress, polls, and can be stopped; a stored range has a range picker", async () => {
    jest.useFakeTimers();
    route({ "/apm/profiling/flame": (cfg) => ok(cfg.params.session_id ? { ...FLAME, session: SESSION } : { ...FLAME, session: null, slices: 0, samples: 0 }) });
    api.post.mockReturnValue(ok({ ...SESSION, state: "cancelled", active: false }));
    const { unmount } = render(<ProfileView sid="s-1" isAdmin onClose={jest.fn()} onRange={jest.fn()} onChanged={jest.fn()} />);
    expect(await screen.findByText(/Profiling… 40% of 5 min 0 s — 1,200 samples so far/)).toBeInTheDocument();
    const calls = api.get.mock.calls.length;
    await act(async () => { jest.advanceTimersByTime(4100); });
    expect(api.get.mock.calls.length).toBeGreaterThan(calls);
    fireEvent.click(screen.getByRole("button", { name: /Stop now/ }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/apm/profiling/sessions/s-1/cancel", {}, expect.anything()));
    unmount();
    jest.useRealTimers();
    const onRange = jest.fn();
    render(<ProfileView agent="app1" appKey="java:orders.jar" hours={1} isAdmin onClose={jest.fn()} onRange={onRange} />);
    expect(await screen.findByText(/No stored profile in this range/)).toBeInTheDocument();
    expect(api.get).toHaveBeenLastCalledWith("/apm/profiling/flame", expect.objectContaining({ params: { agent: "app1", key: "java:orders.jar", hours: 1 } }));
    fireEvent.change(screen.getByLabelText("Time range"), { target: { value: "24" } });
    expect(onRange).toHaveBeenCalledWith(24);
    expect(screen.queryByRole("button", { name: /Delete/ })).not.toBeInTheDocument();
  });
});
