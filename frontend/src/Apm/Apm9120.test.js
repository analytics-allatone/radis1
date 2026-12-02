/**
 * v9.12.0 - why no Oracle HTTP Server is listed; threads grouped by request with a dump, a file and "End" per
 * group and per thread; the files; the operations report.
 */
import React from "react";
import { render, screen, fireEvent, within, waitFor } from "@testing-library/react";

import WlsServers from "./ApmWlsControl";
import { ThreadDump, EndRequests, dur } from "./ApmWlsThreads";
import WlsReport from "./ApmWlsReport";
import api from "../api/api";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), patch: jest.fn() } }));

const T = (n, over = {}) => ({ name: `[STUCK] ExecuteThread: '${n}'`, pool: "STUCK", state: "RUNNABLE", waits_on: "database", stuck: true, hogging: false,
  what: "oracle.net.ns.Packet.receive(Packet.java:311)", app_frame: "com.aryan.orders.OrderDao.findOpen(OrderDao.java:88)", running_s: 700,
  request: "POST /orders/open/*", request_text: "POST /orders/open/4411 HTTP/1.1", user: "kiran", frames: ["java.net.SocketInputStream.socketRead0(Native Method)"], more_frames: 0, ...over });
const END_DB = { can: "db_session", note: "WebLogic and Java have no supported way to end one thread.", do: ["End the database session the thread waits for."] };
const DUMP = { success: true, server: "WLS_FORMS", taken_at: 1795080000, heap_free_pct: 23, truncated: false, text: "ANALYSIS TEXT", requests_known: true, scope: null,
  analysis: { threads: 67, parsed: true, deadlock: false, stuck: [], hogging: [], blocked: [], findings: [], locks: [], hot_spots: [] },
  groups: [
    { key: "r:POST /orders/open/*", label: "POST /orders/open/*", by: "request", count: 2, stuck: 2, hogging: 0, waits_on: "database", longest_s: 700,
      app_frame: "com.aryan.orders.OrderDao.findOpen(OrderDao.java:88)", application: "orders", end: END_DB, threads: [T(12), T(14, { running_s: 400 })] },
    { key: "r:GET /forms/frmservlet", label: "GET /forms/frmservlet", by: "request", count: 3, stuck: 0, hogging: 1, waits_on: "network", longest_s: 40,
      app_frame: null, end: { can: "restart", note: "No supported way.", do: ["Restart the server when the thread must be freed now."] },
      threads: [T(3, { stuck: false, hogging: true, waits_on: "network", name: "[HOGGING] ExecuteThread: '3'" }), T(4, { stuck: false, name: "[ACTIVE] ExecuteThread: '4'" }),
        T(5, { stuck: false, name: "[ACTIVE] ExecuteThread: '5'", state: "BLOCKED", waits_on: "lock" })] }] };

let saved;
beforeEach(() => {
  jest.clearAllMocks();
  saved = [];
  global.URL.createObjectURL = jest.fn((b) => { saved.push(b); return "blob:x"; });
  global.URL.revokeObjectURL = jest.fn();
});

test("when no Oracle HTTP Server is listed the page says why, in the agent's words", async () => {
  api.get.mockResolvedValue({ data: { data: { success: true, domain: "allatone", jobs: [], servers: [], components: [],
    components_note: "The agent on this machine is older than 9.11.0 and cannot list or control Oracle HTTP Server. Update it." } } });
  render(<WlsServers agent="ARYANFOOD" isAdmin />);
  const note = await screen.findByTestId("wls-ohs-note");
  expect(within(note).getByText("Oracle HTTP Server is not listed.")).toBeInTheDocument();
  expect(note).toHaveTextContent("older than 9.11.0");
  fireEvent.click(within(note).getByRole("button", { name: "Refresh" }));
  await waitFor(() => expect(api.get).toHaveBeenCalledTimes(2));
});

test("an Oracle HTTP Server read from config.xml says where it came from", async () => {
  api.get.mockResolvedValue({ data: { data: { success: true, domain: "allatone", jobs: [], servers: [],
    components: [{ name: "ohs1", type: "OHS", state: "RUNNING", kind: "component", can: ["stop", "restart"] }], components_note: "these were read from the domain's config.xml" } } });
  render(<WlsServers agent="ARYANFOOD" isAdmin />);
  expect(await screen.findByTestId("wls-component-ohs1")).toBeInTheDocument();
  expect(screen.getByTestId("wls-ohs-note")).toHaveTextContent("Oracle HTTP Server: these were read from the domain's config.xml");
});

test("stuck / hogging / all: the threads come grouped by request, a group opens to its threads", async () => {
  api.post.mockResolvedValue({ data: { data: DUMP } });
  render(<ThreadDump agent="A" service="wl" server="WLS_FORMS" onClose={() => {}} />);
  const chips = await screen.findByRole("group", { name: "Which threads" });
  expect(within(chips).getByRole("button", { name: "2 Stuck" })).toHaveAttribute("aria-pressed", "true");       // stuck threads first
  expect(within(chips).getByRole("button", { name: "1 Hogging" })).toBeInTheDocument();
  expect(within(chips).getByRole("button", { name: "1 Blocked" })).toBeInTheDocument();
  expect(within(chips).getByRole("button", { name: "5 All working" })).toBeInTheDocument();
  expect(screen.getAllByTestId("apm-td-group")).toHaveLength(1);
  const g = screen.getByTestId("apm-td-group");
  expect(g).toHaveTextContent("2 threads");
  expect(g).toHaveTextContent("POST /orders/open/*");
  expect(g).toHaveTextContent("longest 11 min 40 s");
  expect(within(g).queryAllByTestId("apm-td-thread")).toHaveLength(0);
  fireEvent.click(within(g).getByRole("button", { expanded: false }));
  expect(within(g).getAllByTestId("apm-td-thread")).toHaveLength(2);
  expect(g).toHaveTextContent("running 11 min 40 s");
  expect(g).toHaveTextContent("user kiran");
  fireEvent.click(within(chips).getByRole("button", { name: "5 All working" }));
  expect(screen.getAllByTestId("apm-td-group")).toHaveLength(2);
  fireEvent.click(within(chips).getByRole("button", { name: "1 Hogging" }));
  expect(screen.getByTestId("apm-td-group")).toHaveTextContent("GET /forms/frmservlet");
  expect(screen.getByTestId("apm-td-group")).toHaveTextContent("1 thread");
});

test("a group and a thread each get a new dump, their dump and their log records as files", async () => {
  api.post.mockResolvedValue({ data: { data: DUMP } });
  render(<ThreadDump agent="A" service="wl" server="WLS_FORMS" onClose={() => {}} />);
  const g = await screen.findByTestId("apm-td-group");
  fireEvent.click(within(g).getByRole("button", { expanded: false }));
  const names = ["[STUCK] ExecuteThread: '12'", "[STUCK] ExecuteThread: '14'"];
  // the group's dump as a file
  api.post.mockResolvedValueOnce({ data: { data: { ...DUMP, dump: "GROUP DUMP", scope: { asked: 2, found: 2, of: 67 } } } });
  fireEvent.click(within(g).getAllByRole("button", { name: "Download its dump" })[0]);
  expect(await screen.findByText("Saved a new dump of 2 thread(s) as a file.")).toBeInTheDocument();
  expect(api.post).toHaveBeenLastCalledWith("/apm/weblogic/thread-dump", { agent_name: "A", service_name: "wl", server: "WLS_FORMS", raw: true, threads: names }, expect.anything());
  expect(saved).toHaveLength(1);
  // one thread's log records
  api.post.mockResolvedValueOnce({ data: { data: { success: true, count: 3, found: 3, truncated: false, text: "LOG" } } });
  fireEvent.click(within(g).getAllByRole("button", { name: "Download its log records" })[1]);
  expect(await screen.findByText("Saved 3 log record(s) as a file.")).toBeInTheDocument();
  expect(api.post).toHaveBeenLastCalledWith("/apm/weblogic/thread-logs", { agent_name: "A", service_name: "wl", server: "WLS_FORMS", threads: [names[0]] }, expect.anything());
  // no record: said, nothing saved
  api.post.mockResolvedValueOnce({ data: { data: { success: true, count: 0, note: null } } });
  fireEvent.click(within(g).getAllByRole("button", { name: "Download its log records" })[0]);
  expect(await screen.findByText(/has no record that names these threads/)).toBeInTheDocument();
  expect(saved).toHaveLength(2);
  // a new dump of the group narrows the page
  api.post.mockResolvedValueOnce({ data: { data: { ...DUMP, groups: [DUMP.groups[0]], scope: { asked: 2, found: 2, of: 67 } } } });
  fireEvent.click(within(g).getByRole("button", { name: "New dump of this group" }));
  expect(await screen.findByText("A new dump, narrowed to 2 of 67 threads.")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Show the whole dump" })).toBeInTheDocument();
});

test("the complete dump, the analysis and the stuck-thread log are files", async () => {
  api.post.mockResolvedValue({ data: { data: DUMP } });
  render(<ThreadDump agent="A" server="WLS_FORMS" onClose={() => {}} />);
  await screen.findByTestId("apm-td-group");
  fireEvent.click(screen.getByRole("button", { name: "Download the analysis" }));
  expect(saved).toHaveLength(1);
  api.post.mockResolvedValueOnce({ data: { data: { ...DUMP, dump: "WHOLE" } } });
  fireEvent.click(screen.getByRole("button", { name: "Download the complete thread dump" }));
  expect(await screen.findByText("Saved a new dump of all 67 threads as a file.")).toBeInTheDocument();
  expect(api.post).toHaveBeenLastCalledWith("/apm/weblogic/thread-dump", { agent_name: "A", service_name: null, server: "WLS_FORMS", raw: true }, expect.anything());
  api.post.mockResolvedValueOnce({ data: { data: { success: false, error: "unknown action thread_logs", hint: "This agent is older than 9.12.0." } } });
  fireEvent.click(screen.getByRole("button", { name: "Download the stuck-thread log records" }));
  expect(await screen.findByText(/unknown action thread_logs This agent is older than 9.12.0\./)).toBeInTheDocument();
  expect(saved).toHaveLength(2);
});

test("End these requests: says what is possible, lists the database sessions, kills only after a confirm", async () => {
  api.post.mockResolvedValue({ data: { data: DUMP } });
  api.get.mockImplementation((url) => Promise.resolve(url === "/apm/weblogic/databases"
    ? { data: { data: { databases: [{ agent_name: "db-host", service_name: "ALLATONE", engine: "oracle" }] } } }
    : { data: { data: { rows: [{ session_id: "9,1", user_name: "APP", elapsed_ms: 2000, statement: "select 1 from dual" },
      { session_id: "131,4471", user_name: "ORDERS", program: "JDBC Thin Client", elapsed_ms: 705000, wait_event: "db file scattered read", statement: "select * from orders where status = ?" }] } } }));
  render(<ThreadDump agent="A" server="WLS_FORMS" onClose={() => {}} />);
  const g = await screen.findByTestId("apm-td-group");
  fireEvent.click(within(g).getByRole("button", { expanded: false }));
  fireEvent.click(within(g).getAllByRole("button", { name: "End these requests..." })[0]);
  const end = await screen.findByTestId("apm-td-end");
  expect(end).toHaveTextContent("no supported way to end one thread");
  fireEvent.click(await within(end).findByRole("button", { name: "Show the sessions running now" }));
  const rows = await within(end).findAllByRole("row");
  expect(rows[1]).toHaveTextContent("131,4471");                                         // longest running first
  expect(rows[1]).toHaveTextContent("11 min 45 s");
  expect(api.get).toHaveBeenLastCalledWith("/apm/db/sessions", { params: { agent_name: "db-host", service_name: "ALLATONE", fresh: true }, skipGlobalLoader: true });
  fireEvent.click(within(rows[1]).getByRole("button", { name: /Kill session/ }));
  expect(api.post).toHaveBeenCalledTimes(1);                                              // only the dump so far
  api.post.mockResolvedValueOnce({ data: { data: { success: true, command: "ALTER SYSTEM KILL SESSION" } } });
  fireEvent.click(within(rows[1]).getByRole("button", { name: "Yes, kill the session" }));
  await waitFor(() => expect(api.post).toHaveBeenLastCalledWith("/apm/db/kill-session",
    expect.objectContaining({ agent_name: "db-host", engine: "oracle", service_name: "ALLATONE", session_id: "131,4471", mode: "kill" }), expect.anything()));
});

test("a thread that does not wait for the database is pointed to Restart; no database, no list", async () => {
  render(<EndRequests end={{ can: "restart", note: "No supported way.", do: ["Restart the server when the thread must be freed now."] }} label="this thread" onClose={() => {}} />);
  expect(screen.getByTestId("apm-td-end")).toHaveTextContent("Restart on the server's line in the table above");
  expect(api.get).not.toHaveBeenCalled();
  expect(dur(45)).toBe("45 s");
  expect(dur(3725)).toBe("1 h 2 min");
});

const REPORT = { period: "Weekly (last 7 days)", since: "2026-11-12T12:00:00+00:00", generated_at: "2026-11-19T12:00:00+00:00", target_pct: 99.9, hours: 168,
  summary: { status: "Needs attention", score: 65, availability_pct: 99.42, requests: 184200, error_pct: 0.4, avg_ms: 420, p95_ms: 3900, stuck_max: 3, heap_max: 96, log_errors: 41, alerts: 5, recommendations: 3 },
  agents: [{ agent: "ARYANFOOD", status: "Needs attention", score: 65, score_why: [{ points: 20, text: "availability 99.42 % is under the target of 99.9 %" }, { points: 15, text: "up to 3 stuck thread(s)" }],
    attention: ["stuck threads: up to 3 in this period"], stuck_max: 3,
    recommendations: [{ title: "Find what the stuck threads wait for", why: "Up to 3 thread(s) were stuck in this period.", do: "Take a thread dump while it happens." }],
    availability: { pct: 99.42, target_pct: 99.9, met: false, readings: 2016, restarts: 1, services: [{ service_name: "aryanweblogic", pct: 99.42, outages: 2, restarts: 1, readings: 2016 }] },
    capacity: { heap_avg: 71.2, heap_max: 96, threads_max: 82, ds_waiting_max: 4 }, trend_step: "day",
    trend: [{ t: "2026-11-18T00:00:00+00:00", requests: 26100, errors_5xx: 90, avg_ms: 410, max_ms: 61000 }],
    operations: [{ at: "2026-11-18T09:12:00+00:00", by: "kiran@example.com", action: "thread_dump", server: "WLS_FORMS", outcome: "success" }] }] };

test("the operations report shows status, score, availability against the target, recommendations and the operations log", async () => {
  api.get.mockResolvedValue({ data: { data: REPORT } });
  render(<WlsReport agent="ARYANFOOD" />);
  expect(screen.queryByText(/Health score/)).toBeNull();                                  // nothing before the press
  fireEvent.change(screen.getByLabelText("Period"), { target: { value: "168" } });
  fireEvent.click(screen.getByRole("button", { name: "Show the report" }));
  expect(await screen.findByText("Health score 65")).toBeInTheDocument();
  expect(api.get).toHaveBeenCalledWith("/apm/weblogic/report", { params: { hours: 168, agent: "ARYANFOOD" }, skipGlobalLoader: true });
  const a = screen.getByTestId("apm-rep-ARYANFOOD");
  expect(a).toHaveTextContent("-20 availability 99.42 % is under the target of 99.9 %");
  expect(within(a).getByRole("rowheader", { name: "Find what the stuck threads wait for" })).toBeInTheDocument();
  expect(within(a).getByText("not met")).toBeInTheDocument();
  expect(within(a).getByText("kiran@example.com")).toBeInTheDocument();
  expect(within(a).getByText("thread dump")).toBeInTheDocument();
  api.get.mockResolvedValueOnce({ data: new Blob(["%PDF"]) });
  fireEvent.click(screen.getByRole("button", { name: "Download as PDF" }));
  await waitFor(() => expect(api.get).toHaveBeenLastCalledWith("/apm/weblogic/report", { params: { hours: 168, agent: "ARYANFOOD", format: "pdf" }, responseType: "blob", skipGlobalLoader: true }));
  await waitFor(() => expect(saved).toHaveLength(1));
});

test("a period without readings says so", async () => {
  api.get.mockResolvedValue({ data: { data: { ...REPORT, agents: [], summary: { status: "No data", score: null } } } });
  render(<WlsReport agent="X" />);
  fireEvent.click(screen.getByRole("button", { name: "Show the report" }));
  expect(await screen.findByText("No WebLogic reading was received in this period.")).toBeInTheDocument();
});
