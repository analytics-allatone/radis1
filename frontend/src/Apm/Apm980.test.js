/**
 * v9.8.0 - WebLogic servers with Start / Stop / Restart and the drill-down of a failure; the queries of a
 * request on its Database page; a click on a chart filters Request flow; top 10 slowest requests.
 */
import React from "react";
import { render, screen, fireEvent, within, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

import WlsServers, { Diagnosis } from "./ApmWlsControl";
import ApmWebLogic, { totalsByTime } from "./ApmWebLogic";
import ApmRequests from "./ApmRequests";
import { ApmHopPage } from "./ApmRequestPage";
import { bucketRange, rangeLabel } from "./apmFormat";
import api from "../api/api";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn() } }));

const SERVERS = {
  success: true, domain: "allatone", admin_server: "AdminServer", user: "guardlynx_mon", agent_name: "ARYANFOOD",
  servers: [
    { name: "AdminServer", state: "RUNNING", health: "ok", admin: true, port: 7001, machine: null, can: [], job: null },
    { name: "WLS_FORMS", state: "RUNNING", health: "ok", admin: false, port: 9001, machine: "AdminServerMachine", restart_required: true,
      can: ["stop", "restart", "force_stop"], job: null },
    { name: "WLS_REPORTS", state: "SHUTDOWN", health: null, admin: false, port: 9002, machine: "AdminServerMachine", can: ["start"], job: null }],
  jobs: [],
};
const FAILED = {
  id: "j9", server: "WLS_REPORTS", action: "start", state: "failed", started: 1795000000, ended: 1795000060, by: "admin@x",
  steps: [{ at: 1795000001, text: "asked WebLogic to start WLS_REPORTS (through Node Manager on its machine)" }, { at: 1795000050, text: "WLS_REPORTS: FAILED_NOT_RESTARTABLE" }],
  error: "WLS_REPORTS did not reach RUNNING (it is FAILED_NOT_RESTARTABLE)", task_error: "java.io.IOException: Server failed to start up.",
  lines: [{ file: "C:\\dom\\servers\\WLS_REPORTS\\logs\\WLS_REPORTS.out", line: "<Critical> <Security> <BEA-090402> <Authentication denied: Boot identity not valid>" }],
  diagnosis: { exact: "Authentication denied: Boot identity not valid", read_files: [],
    explanations: [{ code: "BEA-090402", area: "security", title: "Boot identity not valid", cause: "The user name or password the server starts with is not accepted.",
      fix: ["Open boot.properties and write username and password in plain text.", "Start the server again."] }] },
};

beforeEach(() => { jest.clearAllMocks(); });

test("servers are listed with their state; restart is confirmed in the page and sent once", async () => {
  api.get.mockResolvedValue({ data: { data: SERVERS } });
  api.post.mockResolvedValue({ data: { data: { success: true, job: { id: "j1", server: "WLS_FORMS", action: "restart", state: "running", steps: [] } } } });
  render(<WlsServers agent="ARYANFOOD" service="weblogic" isAdmin />);
  const forms = await screen.findByTestId("wls-server-WLS_FORMS");
  expect(api.get).toHaveBeenCalledWith("/apm/weblogic/servers", expect.objectContaining({ params: { agent: "ARYANFOOD", service_name: "weblogic" } }));
  expect(within(forms).getByText("RUNNING")).toBeInTheDocument();
  expect(within(forms).getByText(/restart needed for a changed setting/)).toBeInTheDocument();
  const admin = screen.getByTestId("wls-server-AdminServer");
  expect(within(admin).queryByRole("button")).toBeNull();
  expect(within(admin).getByText(/on its machine/)).toBeInTheDocument();
  expect(within(screen.getByTestId("wls-server-WLS_REPORTS")).getByRole("button", { name: "Start" })).toBeInTheDocument();

  fireEvent.click(within(forms).getByRole("button", { name: "Restart" }));
  expect(api.post).not.toHaveBeenCalled();                                  // nothing happens before the confirmation
  const box = screen.getByRole("group", { name: "Restart WLS_FORMS?" });
  expect(within(box).getByText(/every open Forms session/)).toBeInTheDocument();
  fireEvent.click(within(box).getByRole("button", { name: "Cancel" }));
  expect(screen.queryByRole("group", { name: "Restart WLS_FORMS?" })).toBeNull();
  expect(api.post).not.toHaveBeenCalled();

  fireEvent.click(within(forms).getByRole("button", { name: "Restart" }));
  expect(screen.getByRole("button", { name: "Restart WLS_FORMS now" })).toBeDisabled();      // v9.11.0: not before the acknowledgement
  fireEvent.click(screen.getByLabelText(/I understand that the users of WLS_FORMS are disconnected/));
  fireEvent.click(screen.getByRole("button", { name: "Restart WLS_FORMS now" }));
  await screen.findByText(/Restart of WLS_FORMS was started/);
  expect(api.post).toHaveBeenCalledTimes(1);
  expect(api.post.mock.calls[0][1]).toEqual({ agent_name: "ARYANFOOD", service_name: "weblogic", server: "WLS_FORMS", action: "restart", kind: "server", acknowledged: true });
});

test("a failed start shows the exact error, what it means, the steps to solve it and the lines read", async () => {
  api.get.mockResolvedValue({ data: { data: { ...SERVERS, jobs: [FAILED] } } });
  render(<WlsServers agent="ARYANFOOD" isAdmin />);
  const job = await screen.findByTestId("wls-job-WLS_REPORTS");
  expect(within(job).getByText("failed")).toBeInTheDocument();
  expect(within(job).getByText(/did not reach RUNNING/)).toBeInTheDocument();
  expect(within(job).getByText("WLS_REPORTS: FAILED_NOT_RESTARTABLE")).toBeInTheDocument();
  const diag = within(job).getByTestId("apm-diagnosis");
  expect(within(diag).getByText("Authentication denied: Boot identity not valid")).toBeInTheDocument();
  expect(within(diag).getByText("BEA-090402")).toBeInTheDocument();
  expect(within(diag).getByText(/Open boot.properties/)).toBeInTheDocument();
  expect(within(diag).getByText(/The error lines the agent read \(1\)/)).toBeInTheDocument();
  expect(within(diag).getByText(/WLS_REPORTS\.out/)).toBeInTheDocument();
});

test("a user that may not control servers is asked for a WebLogic user once; it goes with the action only", async () => {
  api.get.mockResolvedValue({ data: { data: { ...SERVERS, jobs: [{ ...FAILED, needs_admin: true, diagnosis: null, lines: [] }] } } });
  api.post.mockResolvedValue({ data: { data: { success: true, job: { id: "j2" } } } });
  render(<WlsServers agent="ARYANFOOD" isAdmin />);
  fireEvent.click(within(await screen.findByTestId("wls-server-WLS_REPORTS")).getByRole("button", { name: "Start" }));
  const box = screen.getByRole("group", { name: "Start WLS_REPORTS?" });
  fireEvent.change(within(box).getByLabelText("User name"), { target: { value: "weblogic" } });
  expect(within(box).getByRole("button", { name: "Start WLS_REPORTS now" })).toBeDisabled();       // a user without a password
  fireEvent.change(within(box).getByLabelText("Password"), { target: { value: "s3cret" } });
  fireEvent.click(within(box).getByRole("button", { name: "Start WLS_REPORTS now" }));
  await waitFor(() => expect(api.post).toHaveBeenCalled());
  expect(api.post.mock.calls[0][1]).toMatchObject({ server: "WLS_REPORTS", action: "start", admin_user: "weblogic", admin_password: "s3cret" });
});

test("without the admin role there is no button; an unreachable Administration Server says why", async () => {
  api.get.mockResolvedValue({ data: { data: SERVERS } });
  const { unmount } = render(<WlsServers agent="ARYANFOOD" isAdmin={false} />);
  const forms = await screen.findByTestId("wls-server-WLS_FORMS");
  expect(within(forms).queryByRole("button")).toBeNull();
  unmount();
  api.get.mockResolvedValue({ data: { data: { success: false, error: "HTTPConnectionPool: Connection refused", hint: "Is the Administration Server running?",
    diagnosis: { exact: null, explanations: [{ code: "ConnRefused", title: "The other side refused the connection", cause: "Nothing listens there.", fix: ["Start the service."] }] } } } });
  render(<WlsServers agent="ARYANFOOD" isAdmin />);
  expect(await screen.findByText(/Connection refused/)).toBeInTheDocument();
  expect(screen.getByText("The other side refused the connection")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Ask again" })).toBeInTheDocument();
});

test("an error that is not in the catalogue still shows its exact text", () => {
  render(<Diagnosis d={{ exact: "com.acme.Odd: something new", explanations: [] }} />);
  expect(screen.getByText("com.acme.Odd: something new")).toBeInTheDocument();
  expect(screen.getByText(/not in RADIS's catalogue/)).toBeInTheDocument();
});

const DASH = {
  window_hours: 1, step_seconds: 300, agents: ["ARYANFOOD"], agent: "ARYANFOOD", hint: null, health: [], health_series: [],
  requests: { total: { requests: 40 }, servers: [], routes: [],
    series: [{ t: "2026-11-19T07:00:00Z", server: "wls_forms", requests: 10 }, { t: "2026-11-19T07:05:00Z", server: "wls_forms", requests: 25, errors_5xx: 1 },
      { t: "2026-11-19T07:05:00Z", server: "wls_reports", requests: 5 }],
    samples: [],
    slowest: [{ at: "2026-11-19T07:06:10Z", server: "wls_reports", method: "GET", path: "/reports/rwservlet", status: 200, ms: 90000, client_ip: "10.0.0.9", key: "web:77" },
      { at: "2026-11-19T07:01:00Z", server: "wls_forms", method: "POST", path: "/forms/lservlet", status: 200, ms: 2000, client_ip: "10.0.0.5", key: "rid:abc" }] },
  logs: { access: [], error_total: 1, by_code: [],
    errors: [{ at: "2026-11-19T07:02:00Z", server: "WLS_FORMS", severity: "error", code: "BEA-001129", subsystem: "JDBC",
      line: "####<x> <Error> <JDBC> <BEA-001129> <Received exception while creating connection for pool \"formsDS\": ORA-28000: the account is locked>",
      diagnosis: { exact: null, explanations: [{ code: "ORA-28000", title: "The database account is locked", cause: "Too many wrong passwords.", fix: ["ALTER USER ... ACCOUNT UNLOCK"] }] } }] },
};

test("WebLogic dashboard: a bar of the chart opens the requests of that time; top 10 slowest open the request; an error line explains itself", async () => {
  api.get.mockImplementation((url) => Promise.resolve({ data: { data: url === "/apm/weblogic" ? DASH : SERVERS } }));
  const onRange = jest.fn(), onOpenRequest = jest.fn();
  render(<MemoryRouter><ApmWebLogic hours={1} agent="ARYANFOOD" tick={0} isAdmin onRange={onRange} onOpenRequest={onOpenRequest} /></MemoryRouter>);
  const reqs = await screen.findByRole("region", { name: "Requests" });
  // v9.14: a line with one point per step; the list under it picks a point with the keyboard
  const pickTime = within(reqs).getByRole("combobox", { name: "Requests over time, all servers: time" });
  expect(within(pickTime).getAllByRole("option")[2]).toHaveTextContent(/- 30$/);
  fireEvent.change(pickTime, { target: { value: "1" } });
  expect(onRange).toHaveBeenCalledWith({ from: "2026-11-19T07:05:00.000Z", to: "2026-11-19T07:10:00.000Z" }, "ARYANFOOD");
  const top = within(reqs).getByRole("table", { name: "Top 10 slowest requests" });
  const rows = within(top).getAllByRole("row").slice(1);
  expect(rows).toHaveLength(2);
  expect(within(rows[0]).getByText("1")).toBeInTheDocument();
  expect(within(rows[0]).getByText(/rwservlet/)).toBeInTheDocument();
  fireEvent.click(rows[1]);
  expect(onOpenRequest).toHaveBeenCalledWith("rid:abc");
  expect(await screen.findByRole("region", { name: "Servers" })).toBeInTheDocument();
  const logs = screen.getByRole("region", { name: "Logs and errors" });
  fireEvent.click(within(logs).getByRole("button", { expanded: false }));
  expect(within(logs).getByText("The database account is locked")).toBeInTheDocument();
  expect(within(logs).getByText(/ACCOUNT UNLOCK/)).toBeInTheDocument();
});

test("chart helpers: one point's time range, and the servers added up per time", () => {
  const b = ["2026-11-19T07:00:00Z", "2026-11-19T07:15:00Z", "2026-11-19T07:30:00Z"];
  expect(bucketRange(b, 1, 0)).toEqual({ from: "2026-11-19T07:15:00.000Z", to: "2026-11-19T07:30:00.000Z" });      // width from the gaps
  expect(bucketRange(b, 2, 900)).toEqual({ from: "2026-11-19T07:30:00.000Z", to: "2026-11-19T07:45:00.000Z" });
  expect(bucketRange(b, 5, 900)).toBeNull();
  expect(bucketRange(["2026-11-19T07:00:00Z"], 0)).toEqual({ from: "2026-11-19T07:00:00.000Z", to: "2026-11-19T07:05:00.000Z" });
  expect(rangeLabel("2026-11-19T07:00:00Z", "2026-11-19T07:05:00Z")).toMatch(/ - /);
  expect(rangeLabel("x", "y")).toBe("");
  expect(totalsByTime(DASH.requests.series)).toEqual([{ t: "2026-11-19T07:00:00Z", requests: 10, errors_5xx: 0 }, { t: "2026-11-19T07:05:00Z", requests: 30, errors_5xx: 1 }]);
});

const LIST = { requests: [], clients: [], total: 0, distinct_ips: 0 };

test("Request flow: a time range from a chart is sent, shown and can be cleared; top 10 slowest asks for ten", async () => {
  api.get.mockResolvedValue({ data: { data: LIST } });
  const onClear = jest.fn();
  render(<ApmRequests hours={24} agent="ARYANFOOD" tick={0} onOpen={() => {}} from="2026-11-19T07:05:00.000Z" to="2026-11-19T07:10:00.000Z" onClearRange={onClear} />);
  const chip = await screen.findByTestId("apm-range");
  expect(within(chip).getByText(/the point you clicked on the chart/)).toBeInTheDocument();
  expect(api.get.mock.calls[0][1].params).toMatchObject({ from: "2026-11-19T07:05:00.000Z", to: "2026-11-19T07:10:00.000Z", mode: "completed", agent: "ARYANFOOD" });
  expect(screen.getByRole("button", { name: "Live only" })).toBeDisabled();
  fireEvent.click(within(chip).getByRole("button", { name: "Show the whole period" }));
  expect(onClear).toHaveBeenCalled();
  expect(await screen.findByText(/No sampled request finished in this time range/)).toBeInTheDocument();

  fireEvent.change(screen.getByLabelText("Order"), { target: { value: "top10" } });
  await screen.findByRole("heading", { name: /Top 10 slowest requests/ });
  const last = api.get.mock.calls[api.get.mock.calls.length - 1][1].params;
  expect(last).toMatchObject({ order: "slowest", limit: 10, mode: "completed" });
});

const REQ = {
  key: "rid:abc", request_id: "abc", ts: "2026-11-19T07:21:00Z", client_ip: "10.0.0.5", method: "POST", path: "/forms/lservlet", site: "aryanfood",
  status: 200, live: false, stage: "done", gateway: null, waf_event: null, sources: [],
  web: { id: 1, agent_name: "ARYANFOOD", server: "apache", rt_ms: 2, urt_ms: null, status: 200 },
  app: { agent_name: "ARYANFOOD" },
  db: { est_ms: 2, method: "window", services: [{ agent_name: "ARYANFOOD", service_name: "ALLATONE", engine: "oracle", health_record: true }], live: [],
    statements_match: "covering", statements_at: "2026-11-19T07:21:30Z",
    statements_note: "Every statement the database executed in the collection interval that contains this request (60 s, ending 07:21:30 UTC).",
    statements: [{ engine: "oracle", service_name: "ALLATONE", agent_name: "ARYANFOOD", digest: "7h3k2", statement: "SELECT * FROM orders WHERE id = :1",
      calls: 12, mean_ms: 4, total_ms: 48, findings: [], extra: {}, collected_at: "2026-11-19T07:21:30Z" }] },
  hops: [],
};

test("the Database page of a request lists the queries that ran with it, and says so when none is stored", async () => {
  api.get.mockImplementation((url) => Promise.resolve({ data: { data: url === "/apm/request" ? REQ : { lines: [], sources: [] } } }));
  const { unmount } = render(<MemoryRouter><ApmHopPage reqKey="rid:abc" hop="db" onHop={() => {}} onBack={() => {}} onCloseAll={() => {}} onOpenComponent={() => {}} /></MemoryRouter>);
  const table = await screen.findByRole("table", { name: /All application queries of that minute/ });
  expect(within(table).getByText("SELECT * FROM orders WHERE id = :1")).toBeInTheDocument();
  expect(within(table).getByText(/oracle ALLATONE · 7h3k2/)).toBeInTheDocument();
  expect(screen.getByText(/collection interval that contains this request/)).toBeInTheDocument();
  expect(screen.getByText(/No session was caught in the middle of a statement/)).toBeInTheDocument();
  unmount();
  api.get.mockImplementation((url) => Promise.resolve({ data: { data: url === "/apm/request"
    ? { ...REQ, db: { ...REQ.db, statements: [], statements_match: "none", statements_note: "No statement statistics were stored within 15 minutes of this request." } } : { lines: [], sources: [] } } }));
  render(<MemoryRouter><ApmHopPage reqKey="rid:abc" hop="db" onHop={() => {}} onBack={() => {}} onCloseAll={() => {}} onOpenComponent={() => {}} /></MemoryRouter>);
  expect(await screen.findByText(/No statement statistics were stored within 15 minutes/)).toBeInTheDocument();
  expect(screen.getByText("No query is stored for the time of this request.")).toBeInTheDocument();
});
