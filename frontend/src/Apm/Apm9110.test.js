/**
 * v9.11.0 - Oracle HTTP Server buttons and the acknowledgement, the thread dump, sending an error, the WebLogic
 * alert rules and report, the statement drill-down and the module breakdown of a trace.
 */
import React from "react";
import { render, screen, fireEvent, within, waitFor } from "@testing-library/react";

import WlsServers, { Diagnosis, diagnosisText } from "./ApmWlsControl";
import { SendTo, ThreadDump, WlsAlerts } from "./ApmWlsOps";
import { Modules, Waterfall } from "./ApmTrace";
import SqlDetail from "./ApmSqlDetail";
import api from "../api/api";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), patch: jest.fn() } }));
jest.mock("../components/Drawer/Drawer", () => ({ __esModule: true, default: ({ title, subtitle, children }) => (
  <div role="dialog" aria-label={title}><p>{subtitle}</p>{children}</div>) }));

const SERVERS = { success: true, domain: "allatone", user: "mon", jobs: [],
  servers: [{ name: "WLS_FORMS", state: "RUNNING", health: "ok", admin: false, port: 9001, machine: "m", can: ["stop", "restart", "force_stop"], job: null }],
  components: [{ name: "ohs1", type: "OHS", state: "RUNNING", machine: "m", kind: "component", can: ["stop", "restart"], job: null },
    { name: "ohs2", type: "OHS", state: "SHUTDOWN", machine: "m", kind: "component", can: ["start"], job: null }] };
const ACCOUNTS = { accounts: [{ id: 3, label: "Ops mail", channel_type: "outlook365", identifier: "ops@example.com", is_active: true },
  { id: 4, label: "old", channel_type: "gmail", identifier: "x@example.com", is_active: false }] };
const DUMP = { success: true, server: "WLS_FORMS", taken_at: 1795080000, heap_free_pct: 23, truncated: false, text: "WebLogic thread dump - WLS_FORMS\n1 stuck",
  analysis: { threads: 67, parsed: true, deadlock: false, hogging: [], blocked: [{}, {}, {}],
    stuck: [{ name: "[STUCK] ExecuteThread: '12'", pool: "STUCK", state: "RUNNABLE", waits_on: "database", what: "oracle.net.ns.Packet.receive(Packet.java:311)",
      app_frame: "com.aryan.orders.OrderDao.findOpen(OrderDao.java:88)", frames: ["java.net.SocketInputStream.socketRead0(Native Method)", "com.aryan.orders.OrderDao.findOpen(OrderDao.java:88)"], more_frames: 0, locks_held: ["0xe0"] }],
    findings: [{ title: "1 stuck thread(s): waits for the database", why: "The thread sent a statement and waits for the answer.", do: ["Open DB health -> Sessions."] }],
    locks: [{ lock: "0xe0", waiting: 3, held_by: "[STUCK] ExecuteThread: '12'", holder_waits_on: "database", holder_app_frame: "com.aryan.orders.OrderDao.findOpen(OrderDao.java:88)" }],
    hot_spots: [{ count: 3, stuck: 0, waits_on: "lock", frames: ["com.aryan.orders.OrderCache.get(OrderCache.java:52)"], app_frame: "com.aryan.orders.OrderCache.get(OrderCache.java:52)", threads: [] }] } };

beforeEach(() => { jest.clearAllMocks(); });

test("Oracle HTTP Server has Start / Stop / Restart; a stop is only sent after the acknowledgement", async () => {
  api.get.mockResolvedValue({ data: { data: SERVERS } });
  api.post.mockResolvedValue({ data: { data: { success: true, job: { id: "j" } } } });
  render(<WlsServers agent="ARYANFOOD" isAdmin />);
  const ohs = await screen.findByTestId("wls-component-ohs1");
  expect(within(ohs).getByText("Oracle HTTP Server - machine m")).toBeInTheDocument();
  expect(within(screen.getByTestId("wls-component-ohs2")).getByRole("button", { name: "Start" })).toBeInTheDocument();
  expect(within(ohs).queryByRole("button", { name: "Force stop" })).toBeNull();
  fireEvent.click(within(ohs).getByRole("button", { name: "Stop" }));
  const box = screen.getByRole("group", { name: "Stop ohs1?" });
  expect(within(box).getByText(/every site and application reached through it is unreachable/)).toBeInTheDocument();
  const go = within(box).getByRole("button", { name: "Stop ohs1 now" });
  expect(go).toBeDisabled();
  fireEvent.click(within(box).getByLabelText(/I understand that every website and application served through ohs1/));
  expect(go).toBeEnabled();
  fireEvent.click(go);
  await waitFor(() => expect(api.post).toHaveBeenCalledTimes(1));
  expect(api.post.mock.calls[0][1]).toEqual({ agent_name: "ARYANFOOD", service_name: null, server: "ohs1", action: "stop", kind: "component", acknowledged: true });
  await screen.findByText(/Stop of ohs1 was started/);
  // a start asks to confirm, but has no tick box
  fireEvent.click(within(screen.getByTestId("wls-component-ohs2")).getByRole("button", { name: "Start" }));
  const st = screen.getByRole("group", { name: "Start ohs2?" });
  expect(within(st).queryByRole("checkbox")).toBeNull();
  expect(within(st).getByRole("button", { name: "Start ohs2 now" })).toBeEnabled();
});

test("a thread dump shows the findings, the lock and the send button", async () => {
  api.get.mockResolvedValue({ data: { data: SERVERS } });
  api.post.mockResolvedValue({ data: { data: { ...DUMP, groups: [] } } });
  render(<WlsServers agent="ARYANFOOD" service="weblogic" isAdmin />);
  fireEvent.click(within(await screen.findByTestId("wls-server-WLS_FORMS")).getByRole("button", { name: "Thread dump" }));
  const td = await screen.findByTestId("apm-thread-dump");
  await within(td).findByText("1 stuck thread(s): waits for the database");
  expect(api.post).toHaveBeenCalledWith("/apm/weblogic/thread-dump", { agent_name: "ARYANFOOD", service_name: "weblogic", server: "WLS_FORMS" }, expect.anything());
  expect(within(td).getByText(/67 threads - heap 77 % used/)).toBeInTheDocument();
  expect(within(td).getByRole("columnheader", { name: "Held by" })).toBeInTheDocument();
  expect(within(td).getByRole("button", { name: "Send this summary to someone" })).toBeInTheDocument();
  api.post.mockResolvedValue({ data: { data: { ...DUMP, dump: "RAW DUMP TEXT" } } });
  fireEvent.click(within(td).getByRole("button", { name: "Show the raw dump" }));
  expect(await within(td).findByText("RAW DUMP TEXT")).toBeInTheDocument();
  fireEvent.click(within(td).getByRole("button", { name: "Close" }));
  expect(screen.queryByTestId("apm-thread-dump")).toBeNull();
});

test("a server that gives no dump says why", async () => {
  api.post.mockResolvedValue({ data: { data: { success: false, error: "HTTP 404 from WebLogic", hint: "Is the server running?" } } });
  render(<ThreadDump agent="A" server="WLS_REPORTS" onClose={() => {}} />);
  expect(await screen.findByText(/HTTP 404 from WebLogic Is the server running\?/)).toBeInTheDocument();
});

test("an error can be sent to someone: the text is editable, only active accounts are offered, nothing goes before Send", async () => {
  api.get.mockResolvedValue({ data: ACCOUNTS });
  api.post.mockResolvedValue({ data: { sent_from: "ops@example.com", sent_to: "dba@example.com", status: "ok" } });
  const d = { exact: "ORA-28000: the account is locked", explanations: [{ code: "ORA-28000", title: "The database account is locked", cause: "Too many wrong passwords.", fix: ["ALTER USER x ACCOUNT UNLOCK;"] }] };
  expect(diagnosisText({ d, line: "####<x> <Error>", what: "WebLogic WLS_FORMS" })).toMatch(/WebLogic WLS_FORMS[\s\S]*Log line:[\s\S]*Exact error: ORA-28000[\s\S]*1\. ALTER USER/);
  render(<Diagnosis d={d} line="####<x> <Error>" what="WebLogic WLS_FORMS" />);
  fireEvent.click(screen.getByRole("button", { name: "Send this error to someone" }));
  const box = await screen.findByRole("group", { name: "Send this" });
  await within(box).findByLabelText("Send from");
  expect(within(box).getAllByRole("option").map((o) => o.textContent)).toEqual(["Ops mail (outlook365)"]);
  expect(within(box).getByLabelText("Subject")).toHaveValue("WebLogic error - ORA-28000: The database account is locked");
  expect(within(box).getByLabelText("Text").value).toMatch(/ALTER USER x ACCOUNT UNLOCK/);
  const send = within(box).getByRole("button", { name: "Send" });
  expect(send).toBeDisabled();
  expect(api.post).not.toHaveBeenCalled();
  fireEvent.change(within(box).getByLabelText("To"), { target: { value: "dba@example.com" } });
  fireEvent.click(send);
  expect(await within(box).findByText("Sent to dba@example.com from ops@example.com.")).toBeInTheDocument();
  expect(api.post.mock.calls[0][0]).toBe("/channel-accounts/3/send");
  expect(api.post.mock.calls[0][1]).toMatchObject({ recipient: "dba@example.com" });
});

test("no sender account: the page says where to add one", async () => {
  api.get.mockResolvedValue({ data: { accounts: [] } });
  render(<SendTo subject="s" body="b" onClose={() => {}} />);
  expect(await screen.findByText(/No sender account is set up/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Send" })).toBeNull();
});

const RULES = [{ rule_id: "WLS-STUCK-THREADS", name: "WebLogic stuck threads", category: "weblogic", enabled: true, description: "d", params: { threads: 1, window_minutes: 30 }, fired: 2 },
  { rule_id: "WLS-HEAP-HIGH", name: "WebLogic JVM heap nearly full", category: "weblogic", enabled: true, description: "d", params: { percent: 90, minutes: 10, window_minutes: 60 }, fired: 0 },
  { rule_id: "APM-ERROR-RATE", name: "other", category: "apm", enabled: true, params: {} }];

test("alert rules are changed in a form and stored with Save; a report is scheduled with Save", async () => {
  api.get.mockImplementation((url) => Promise.resolve({ data: { data: url === "/detections/rules" ? RULES : [] } }));
  api.patch.mockResolvedValue({ data: { data: {} } });
  api.post.mockResolvedValue({ data: { data: { id: 5 } } });
  render(<WlsAlerts agent="ARYANFOOD" isAdmin />);
  const row = await screen.findByTestId("wls-rule-WLS-STUCK-THREADS");
  expect(screen.queryByTestId("wls-rule-APM-ERROR-RATE")).toBeNull();
  expect(within(row).getByText("on")).toBeInTheDocument();
  expect(within(row).queryByRole("spinbutton")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Change the alerts" }));
  fireEvent.change(screen.getByLabelText("WebLogic stuck threads: stuck threads"), { target: { value: "3" } });
  fireEvent.click(screen.getByLabelText("WebLogic JVM heap nearly full on"));
  expect(api.patch).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  await screen.findByText("The alert rules were saved.");
  expect(api.patch).toHaveBeenCalledTimes(2);
  expect(api.patch.mock.calls[0]).toEqual(["/detections/rules/WLS-STUCK-THREADS", { enabled: true, params: { threads: 3, window_minutes: 30 } }, expect.anything()]);
  expect(api.patch.mock.calls[1][1]).toMatchObject({ enabled: false });
  // Cancel stores nothing
  fireEvent.click(screen.getByRole("button", { name: "Change the alerts" }));
  fireEvent.change(screen.getByLabelText("WebLogic stuck threads: stuck threads"), { target: { value: "9" } });
  fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(api.patch).toHaveBeenCalledTimes(2);

  expect(screen.getByText(/No WebLogic report is scheduled/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Schedule a report" }));
  const form = screen.getByRole("group", { name: "Schedule a WebLogic report" });
  expect(within(form).getByRole("button", { name: "Save" })).toBeDisabled();
  fireEvent.change(within(form).getByLabelText(/Send to/), { target: { value: "it@example.com, dba@example.com" } });
  fireEvent.click(within(form).getByRole("button", { name: "Save" }));
  await screen.findByText(/The report is scheduled/);
  expect(api.post).toHaveBeenCalledWith("/compliance/scheduled-reports", expect.objectContaining({ report_type: "weblogic", cadence: "daily", run_time: "08:00",
    recipients: ["it@example.com", "dba@example.com"], filters: null }), expect.anything());
});

test("without the admin role the rules are shown but cannot be changed", async () => {
  api.get.mockImplementation((url) => Promise.resolve({ data: { data: url === "/detections/rules" ? RULES : [{ id: 1, name: "WL daily", report_type: "weblogic", cadence: "daily", run_time: "08:00", timezone: "Asia/Kolkata", recipients: ["a@b.co"], enabled: true }] } }));
  render(<WlsAlerts agent="A" isAdmin={false} />);
  await screen.findByTestId("wls-rule-WLS-HEAP-HIGH");
  expect(screen.queryByRole("button", { name: "Change the alerts" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Schedule a report" })).toBeNull();
  expect(screen.getByText("WL daily")).toBeInTheDocument();
});

const TRACE = { total_ms: 0, sql_match: "time", note: "n", spans: [{ key: "db", label: "Database", tier: "db", start_ms: 0, ms: null }],
  sql: [{ offset_ms: 0, at: "2026-11-19T10:57:49Z", digest: "g7x", statement: "SELECT SYSDATE FROM SYS.DUAL", mean_ms: 0.1, session_id: "396,40652", module: "STOCK_PRINT" }],
  modules: [{ module: "STOCK_PRINT", program: "frmweb.exe", sessions: 1, statements: 2, distinct: 2, mean_ms: 900.1, user_name: "ARYAN", client_addr: "ARYANFOOD",
    slowest: { digest: "b", statement: "SELECT s FROM stock", mean_ms: 900 } },
    { module: "MARKTING_MAST", program: "frmweb.exe", sessions: 1, statements: 1, distinct: 1, mean_ms: 0.7, slowest: { digest: "c", statement: "SELECT VENDOR_NAME FROM v", mean_ms: 0.7 } }] };
const SQL = { found: true, engine: "oracle", statement: "SELECT SYSDATE FROM SYS.DUAL", internal: false, findings: ["full table scan"], note: "counters note",
  totals: { executions: 4200, elapsed_ms: 420, mean_ms: 0.1, max_mean_ms: 0.4, rows: 4200, buffer_gets: 0, disk_reads: 0 }, series: [],
  running: [{ session_id: "396,40652", user_name: "ARYAN", program: "frmweb.exe", client_addr: "ARYANFOOD", state: "ACTIVE", wait_event: "SQL*Net message", elapsed_ms: 1200, blocked_by: null }],
  modules: [{ module: "STOCK_PRINT", program: "frmweb.exe", sessions: 2, executions_seen: 31, last: "2026-11-19T10:57:49Z" }],
  sessions: [{ session_id: "396,40652", user_name: "ARYAN", program: "frmweb.exe", module: "STOCK_PRINT", client_addr: "ARYANFOOD", client_pid: "7412:1", executions_seen: 20, first: "2026-11-19T09:00:00Z", last: "2026-11-19T10:57:49Z" }] };

test("the trace names the modules, and a statement opens with executions, time per execution, sessions, plan and kill", async () => {
  api.get.mockResolvedValue({ data: { data: SQL } });
  render(<Waterfall trace={TRACE} sessions={[{ session_id: "396,40652", agent_name: "ARYANFOOD", service_name: "ALLATONE", engine: "oracle" }]} />);
  const mods = screen.getByRole("table", { name: /Where the database time comes from/ });
  const rows = within(mods).getAllByRole("row").slice(1);
  expect(within(rows[0]).getByText("STOCK_PRINT")).toBeInTheDocument();
  expect(within(rows[0]).getByText("SELECT s FROM stock")).toBeInTheDocument();
  expect(within(rows[1]).getByText("MARKTING_MAST")).toBeInTheDocument();
  expect(screen.getByText(/not the trigger or PL\/SQL line inside the form/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Open the statement SELECT SYSDATE FROM SYS.DUAL" }));
  const dlg = await screen.findByRole("dialog", { name: "Statement" });
  await within(dlg).findByText("4,200", { selector: "b" }).catch(() => within(dlg).findAllByText(/4,?200/));
  expect(api.get).toHaveBeenCalledWith("/apm/sql", expect.objectContaining({ params: { agent: "ARYANFOOD", service: "ALLATONE", digest: "g7x", hours: 24 } }));
  expect(within(dlg).getByText("Per execution")).toBeInTheDocument();
  expect(within(dlg).getByText("Total elapsed")).toBeInTheDocument();
  expect(within(dlg).getByRole("button", { name: /Show execution plan/ })).toBeInTheDocument();
  expect(within(dlg).getByRole("button", { name: /Kill the sessions running this statement now/ })).toBeInTheDocument();
  expect(within(dlg).getByRole("table", { name: "Which program and module run it" })).toBeInTheDocument();
  expect(within(dlg).getByText("process 7412:1")).toBeInTheDocument();
  expect(within(dlg).getByText("SQL*Net message")).toBeInTheDocument();
  expect(within(dlg).getByText(/full table scan/)).toBeInTheDocument();
  fireEvent.change(within(dlg).getByLabelText("Period"), { target: { value: "168" } });
  await waitFor(() => expect(api.get.mock.calls[api.get.mock.calls.length - 1][1].params.hours).toBe(168));
});

test("a statement with nothing stored says so; no modules renders nothing", async () => {
  api.get.mockResolvedValue({ data: { data: { found: false, totals: {} } } });
  render(<SqlDetail agent="A" service="S" digest="x" statement="SELECT 1" onClose={() => {}} />);
  expect(await screen.findByText(/Nothing is stored for this statement in the last 24 h/)).toBeInTheDocument();
  const { container } = render(<Modules rows={[]} />);
  expect(container).toBeEmptyDOMElement();
});
