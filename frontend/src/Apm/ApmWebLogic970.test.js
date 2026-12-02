/**
 * v9.7.0 - the WebLogic dashboard: health, requests per server from WebLogic's own access logs, JDBC data
 * sources, deployments, access-log state and server-log errors. Empty parts say why.
 */
import React from "react";
import { render, screen, fireEvent, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

import ApmWebLogic from "./ApmWebLogic";
import api from "../api/api";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn() } }));

const LINE = "####<Nov 18, 2026 1:40:01,123 PM IST> <Error> <HTTP> <h> <WLS_FORMS> <t> <> <> <> <1794990001123> <BEA-101017> <Root cause of ServletException.>";
const DATA = {
  window_hours: 1, agents: ["ARYANFOOD", "OTHER"], agent: "ARYANFOOD", hint: null,
  health: [{ service_name: "weblogic", at: "2026-11-18T08:10:00Z", status: "warning", state: "RUNNING", version: "12.2.1.4.0", server_name: "AdminServer",
    heap_pct: 71.5, threads: { thread_count: 42, hogging: 2, stuck: 1, queue_length: 0 }, deployments_ok: 7, deployments_total: 8,
    datasources: [{ name: "formsDS", state: "Running", active: 12, available: 8, capacity: 20, waiting: 3, wait_high: 9, leaked: 1, failed_reserve: 0 }],
    deployments: [{ name: "formsapp", type: "ear", status: "OK", state: "ACTIVE", sessions: 14 }],
    findings: [{ severity: "high", code: "WLS-STUCK-THREADS", message: "1 stuck thread(s)" }] }],
  health_series: [{ t: "2026-11-18T08:00:00Z", heap_pct: 60, threads: 40, ds_waiting: 0 }, { t: "2026-11-18T08:05:00Z", heap_pct: 71.5, threads: 42, ds_waiting: 3 }],
  requests: {
    total: { requests: 55, timed: 50, avg_ms: 1040, p95_ms: 4800, max_ms: 8200, errors_5xx: 2, error_pct: 3.64 },
    servers: [{ server: "wls_forms", requests: 40, timed: 40, avg_ms: 300, p95_ms: 450, max_ms: 600, errors_5xx: 2 },
      { server: "adminserver", requests: 5, timed: 0, avg_ms: null, p95_ms: null, max_ms: null, errors_5xx: 0 }],
    series: [{ t: "2026-11-18T08:00:00Z", server: "wls_forms", requests: 10 }, { t: "2026-11-18T08:05:00Z", server: "wls_forms", requests: 30 }],
    routes: [{ server: "wls_reports", method: "GET", route: "/reports/rwservlet", requests: 10, avg_ms: 4000, p95_ms: 4800, errors_5xx: 0 }],
    samples: [{ at: "2026-11-18T08:06:00Z", server: "wls_forms", method: "POST", path: "/forms/lservlet", status: 500, ms: 120, client_ip: "10.0.0.7", reason: "error" }],
  },
  logs: { access: [{ name: "C:\\dom\\servers\\AdminServer\\logs\\access.log", site: "AdminServer", status: "no_timing", detail: { format: "extended", lines: 5, config: { elf_fields: "date time cs-method cs-uri sc-status" } },
    hint: "This WebLogic server writes its access log without the request time. Restart this server." }],
  errors: [{ at: "2026-11-18T08:10:01Z", server: "WLS_FORMS", severity: "error", code: "BEA-101017", subsystem: "HTTP", line: LINE }],
  error_total: 1, by_code: [{ code: "BEA-101017", subsystem: "HTTP", count: 1 }] },
};
const show = (props = {}) => render(<MemoryRouter><ApmWebLogic hours={1} agent="ARYANFOOD" tick={0} {...props} /></MemoryRouter>);

beforeEach(() => { jest.clearAllMocks(); api.get.mockResolvedValue({ data: { data: DATA } }); });

test("health, requests per server, data sources, deployments, logs and errors are shown from what the agent sent", async () => {
  const onAgent = jest.fn();
  show({ onAgent });
  const health = await screen.findByRole("region", { name: "Server health" });
  expect(api.get).toHaveBeenCalledWith("/apm/weblogic", expect.objectContaining({ params: { hours: 1, agent: "ARYANFOOD" } }));
  expect(within(health).getByText("AdminServer")).toBeInTheDocument();
  expect(within(health).getByText(/RUNNING - WebLogic 12.2.1.4.0/)).toBeInTheDocument();
  expect(within(health).getByText("7 of 8")).toBeInTheDocument();
  expect(within(health).getByText(/WLS-STUCK-THREADS/)).toBeInTheDocument();
  const reqs = screen.getByRole("region", { name: "Requests" });
  expect(within(reqs).getByRole("rowheader", { name: /wls_forms/ })).toBeInTheDocument();
  expect(within(reqs).getByRole("rowheader", { name: /adminserver.*no request time yet/ })).toBeInTheDocument();
  expect(within(reqs).getByRole("rowheader", { name: "GET /reports/rwservlet" })).toBeInTheDocument();
  expect(within(reqs).getByText("POST /forms/lservlet")).toBeInTheDocument();
  expect(within(reqs).getByRole("link", { name: /Request flow/ })).toHaveAttribute("href", "/app/apm?tab=requests&agent=ARYANFOOD");
  const ds = screen.getByRole("region", { name: "JDBC data sources" });
  expect(within(ds).getByRole("rowheader", { name: "formsDS" })).toBeInTheDocument();
  expect(within(screen.getByRole("region", { name: "Deployments" })).getByRole("rowheader", { name: "formsapp" })).toBeInTheDocument();
  const logs = screen.getByRole("region", { name: "Logs and errors" });
  expect(within(logs).getByText("no request time")).toBeInTheDocument();
  expect(within(logs).getByText("date time cs-method cs-uri sc-status")).toBeInTheDocument();      // v9.7.3: what the log really holds
  expect(within(logs).getByText(/Restart this server/)).toBeInTheDocument();
  expect(within(logs).getByText(/BEA-101017 - HTTP/)).toBeInTheDocument();
  const row = within(logs).getByRole("button", { name: /Root cause of ServletException/ });
  expect(row).toHaveAttribute("aria-expanded", "false");
  fireEvent.click(row);
  expect(row).toHaveAttribute("aria-expanded", "true");
  expect(within(logs).getByText(LINE)).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("WebLogic on"), { target: { value: "OTHER" } });
  expect(onAgent).toHaveBeenCalledWith("OTHER");
  expect(screen.getByRole("button", { name: /Set up APM for this domain/ })).toBeInTheDocument();
});

test("no WebLogic anywhere, an empty window and a failed load are each said in words", async () => {
  api.get.mockResolvedValueOnce({ data: { data: { agents: [], agent: null, hint: "No agent reports a WebLogic server. On the agent's component page press Connect WebLogic." } } });
  const a = show();
  expect(await screen.findByText(/No agent reports a WebLogic server/)).toBeInTheDocument();
  a.unmount();
  api.get.mockResolvedValueOnce({ data: { data: { ...DATA, hint: "No request was logged by WebLogic in this window.", health: [], health_series: [],
    requests: { total: { requests: 0, timed: 0 }, servers: [], series: [], routes: [], samples: [] }, logs: { access: [], errors: [], error_total: 0, by_code: [] } } } });
  const b = show();
  expect(await screen.findByText("No request was logged by WebLogic in this window.")).toBeInTheDocument();
  expect(screen.getByText(/No reading in this window/)).toBeInTheDocument();
  expect(screen.getByText(/No slow \(over 1 s\) or failed/)).toBeInTheDocument();
  expect(screen.getByText(/has not reported a WebLogic access log/)).toBeInTheDocument();
  expect(screen.queryByRole("region", { name: "Deployments" })).not.toBeInTheDocument();
  b.unmount();
  api.get.mockRejectedValueOnce({ response: { data: { detail: "boom" } } });
  show();
  expect(await screen.findByRole("alert")).toHaveTextContent("boom");
});
