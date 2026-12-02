/** v9.10.0 - the trace of a request: advice, the waterfall with the session's SQL, and the SQL on the hop pages. */
import React from "react";
import { render, screen, fireEvent, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

import { Advice, SessionSql, Waterfall } from "./ApmTrace";
import ApmRequestPage, { ApmHopPage } from "./ApmRequestPage";
import api from "../api/api";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn() } }));

const SS = { match: "client", total: 2, note: "These statements were executed by the Forms session of the client 10.20.4.17 (its frmweb process -> its database session) in the seconds this request ran.",
  sessions: [{ session_id: "131,4471", user_name: "ARYAN", program: "frmweb.exe", module: "SALES_ORDER", client_addr: "ARYANFOOD", client_pid: "7412:8120",
    agent_name: "ARYANFOOD", engine: "oracle", service_name: "ALLATONE",
    statements: [{ at: "2026-11-19T07:51:31Z", offset_ms: 300, digest: "7h3k2p9a", statement: "SELECT order_no FROM sales_orders WHERE party_code = ?", mean_ms: 640, module: "SALES_ORDER" },
      { at: "2026-11-19T07:51:32Z", offset_ms: 900, digest: "b81xq02m", statement: "UPDATE stock_ledger SET qty = qty - ?", mean_ms: 4 }] }] };
const TRACE = { total_ms: 1016, sql_match: "client", note: "Hop times are the measured ones.",
  spans: [{ key: "net", label: "Network", tier: "net", start_ms: 0, ms: null }, { key: "waf", label: "WAF gateway", tier: "waf", start_ms: 0, ms: null },
    { key: "web", label: "Web server", tier: "web", start_ms: 0, ms: null, state: "absent" }, { key: "app", label: "App server", tier: "app", start_ms: 0, ms: 989 },
    { key: "db", label: "Database", tier: "db", start_ms: 989, ms: 27 }],
  sql: [{ offset_ms: 300, at: "2026-11-19T07:51:31Z", digest: "7h3k2p9a", statement: "SELECT order_no FROM sales_orders WHERE party_code = ?", mean_ms: 640, session_id: "131,4471", module: "SALES_ORDER" }] };
const ADVICE = [{ area: "forms", title: "The time is inside the Forms runtime, not in WebLogic itself", why: "97 % of the time is on the application-server hop and only 3 % is attributed to the database.",
  do: ["Look at the statements of the Forms session on the Database page of this request: the slowest one has a mean of 640 ms.", "A form that runs a query per record is slow with many rows."] }];
const REQ = {
  key: "rid:abc", request_id: "abc", ts: "2026-11-19T07:51:32Z", client_ip: "10.20.4.17", method: "POST", path: "/forms/lservlet", site: "wls_forms",
  status: 200, live: false, stage: "done", gateway: null, waf_event: null, sources: [], hops: {},
  web: { id: 1, agent_name: "ARYANFOOD", server: "weblogic", site: "wls_forms", rt_ms: 1016, urt_ms: null, status: 200 },
  app: { agent_name: "ARYANFOOD" }, trace: TRACE, advice: ADVICE,
  db: { est_ms: 27, method: "window", services: [{ agent_name: "ARYANFOOD", service_name: "ALLATONE", engine: "oracle", health_record: true }], live: [],
    statements: [], statements_match: "covering", statements_note: "Every statement ... 3 statement(s) of the database itself and of monitoring sessions (RADIS's own included) are left out.",
    statements_internal: 3, session_sql: SS },
};

beforeEach(() => { jest.clearAllMocks(); api.get.mockImplementation((url) => Promise.resolve({ data: { data: url === "/apm/request" ? REQ : { lines: [], sources: [] } } })); });

test("the request page says what made it slow and shows the trace with the session's SQL", async () => {
  const onHop = jest.fn();
  render(<MemoryRouter><ApmRequestPage reqKey="rid:abc" onHop={onHop} onClose={() => {}} /></MemoryRouter>);
  const adv = await screen.findByRole("region", { name: /What made it slow, and what to do/ });
  expect(within(adv).getByText("The time is inside the Forms runtime, not in WebLogic itself")).toBeInTheDocument();
  expect(within(adv).getByText("Oracle Forms")).toBeInTheDocument();
  expect(within(adv).getByText(/slowest one has a mean of 640 ms/)).toBeInTheDocument();
  const tr = screen.getByRole("region", { name: /^Trace/ });
  expect(within(tr).getByText(/SELECT order_no FROM sales_orders/)).toBeInTheDocument();
  expect(within(tr).getByText(/session 131,4471 · SALES_ORDER/)).toBeInTheDocument();
  expect(within(tr).getByText(/SQL: the Forms session of this client/)).toBeInTheDocument();
  expect(within(tr).getAllByText("not timed").length).toBe(2);
  expect(within(tr).getByText("not on the path")).toBeInTheDocument();
  fireEvent.click(within(tr).getByRole("button", { name: "Database" }));
  expect(onHop).toHaveBeenCalledWith("db");
});

test("the Database page lists the session's statements first; the App server page shows them too", async () => {
  const onHop = jest.fn();
  const { unmount } = render(<MemoryRouter><ApmHopPage reqKey="rid:abc" hop="db" onHop={onHop} onBack={() => {}} onCloseAll={() => {}} onOpenComponent={() => {}} /></MemoryRouter>);
  const box = await screen.findByTestId("apm-session-sql");
  expect(within(box).getByText("the Forms session of this client")).toBeInTheDocument();
  expect(within(box).getByText("Session 131,4471")).toBeInTheDocument();
  expect(within(box).getByText(/frmweb.exe · module SALES_ORDER · from ARYANFOOD · client process 7412:8120/)).toBeInTheDocument();
  expect(within(box).getByText("UPDATE stock_ledger SET qty = qty - ?")).toBeInTheDocument();
  expect(within(box).getAllByRole("button", { name: /Show execution plan/ }).length).toBe(2);
  expect(screen.getByText(/3 statement\(s\) of the database itself and of monitoring sessions/)).toBeInTheDocument();
  unmount();
  render(<MemoryRouter><ApmHopPage reqKey="rid:abc" hop="app" onHop={onHop} onBack={() => {}} onCloseAll={() => {}} onOpenComponent={() => {}} /></MemoryRouter>);
  const app = await screen.findByTestId("apm-session-sql");
  expect(within(app).getByText(/SQL this request ran in the database/)).toBeInTheDocument();
  expect(within(app).queryByRole("button", { name: /Show execution plan/ })).toBeNull();
  fireEvent.click(within(app).getByRole("button", { name: /Open the Database page of this request/ }));
  expect(onHop).toHaveBeenCalledWith("db");
});

test("a match by time only is said plainly, nothing recorded gives the reason, and empty parts render nothing", () => {
  const { rerender, container } = render(<SessionSql ss={{ ...SS, match: "time", note: "The request could not be tied to one session." }} />);
  expect(screen.getByText("matched by time only")).toBeInTheDocument();
  expect(screen.getByText("The request could not be tied to one session.")).toHaveClass("apm-warn");
  rerender(<SessionSql ss={{ match: "none", sessions: [], note: "GRANT SELECT ON V_$OPEN_CURSOR TO guardlynx_mon;" }} />);
  expect(screen.getByText("nothing recorded")).toBeInTheDocument();
  expect(screen.getByText(/V_\$OPEN_CURSOR/)).toBeInTheDocument();
  rerender(<><Advice rows={[]} /><Waterfall trace={null} /><SessionSql ss={null} /></>);
  expect(container).toBeEmptyDOMElement();
  rerender(<Waterfall trace={{ total_ms: null, spans: TRACE.spans, sql: [] }} />);
  expect(screen.getByText(/this request has no measured time/)).toBeInTheDocument();
  expect(screen.getByText(/No SQL of a database session is recorded/)).toBeInTheDocument();
});
