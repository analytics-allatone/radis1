/**
 * v9.6.7 — a component that is detected but not read yet (no credential): the page offers to connect it
 * right there (the monitoring-credential form for that technology), then waits for the first reading.
 * WebLogic is an application server: no Sessions / Replication views.
 */
import React from "react";
import { render, screen, fireEvent, waitFor, within, act } from "@testing-library/react";
import { MemoryRouter, Routes, Route } from "react-router-dom";

import DbHealthPage from "./DbHealthPage";
import { _resetCatalog } from "../MonitorCredentials/MonitorCredentialDrawer";
import api from "../api/api";

jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), delete: jest.fn() },
  logout: jest.fn(),
}));
jest.mock("./DbRealtime", () => () => <div>realtime view</div>);
jest.mock("./DbTrends", () => () => <div>trends view</div>);

const TECH = [{ key: "weblogic", label: "Oracle WebLogic Server", group: "Application servers", engines: ["weblogic"], category: "app_servers", inspector: true,
  help: "Server state, JVM heap, threads, JDBC data sources and deployments through the REST management API (12.2.1+).",
  fields: [{ key: "admin_url", label: "Admin server URL", type: "text", required: true, default: "http://127.0.0.1:7001" },
    { key: "user_name", label: "User", type: "text", required: true }, { key: "password", label: "Password", type: "password", required: true, secret: true },
    { key: "name", label: "Monitor name", type: "text", required: false, default: "weblogic" }],
  grants: { title: "Monitor role", where: "WebLogic console", lang: "text", text: "{user} -> Groups -> add: Monitors" } }];
const ROW = { id: 5, agent_name: "ARYANFOOD", service_name: "weblogic-prod", server: "weblogic", engine: "appserver", health_status: "ok", app_version: "14.1.1.0.0",
  server_state: "RUNNING", heap_pct: 41.5, thread_count: 38, timestamp: "2026-11-17T15:20:00+00:00", health_summary: { reachable: true, heap_pct: 41.5 } };

let stored = [];
let creds = [];
beforeEach(() => {
  jest.clearAllMocks(); _resetCatalog(); stored = []; creds = [];
  api.get.mockImplementation((url, cfg) => {
    if (url === "/api/db/data") {
      if (!cfg.params.service_name && !stored.length) {
        return Promise.reject({ response: { status: 404, data: { detail: "no stored weblogic data for agent 'ARYANFOOD' — the weblogic inspector has not run on it yet" } } });
      }
      return Promise.resolve({ data: { data: { engine: "weblogic", service_name: cfg.params.service_name || "weblogic-prod", count: stored.length, rows: stored } } });
    }
    if (url === "/monitor-credentials/technologies") return Promise.resolve({ data: { data: { technologies: TECH } } });
    if (url === "/monitor-credentials") return Promise.resolve({ data: { data: { items: creds } } });
    return Promise.resolve({ data: { data: {} } });
  });
});
afterEach(() => { jest.useRealTimers(); });

const ui = (qs) => render(
  <MemoryRouter initialEntries={[`/app/db-health?${qs}`]}>
    <Routes><Route path="/app/db-health" element={<DbHealthPage />} /></Routes>
  </MemoryRouter>);

test("WebLogic without a reading: no 'unknown engine', a Connect card, and only the views an app server has", async () => {
  ui("agent=ARYANFOOD&engine=weblogic&service=weblogic&view=health");
  const card = await screen.findByRole("region", { name: "WebLogic on ARYANFOOD is not being read yet" });
  expect(within(card).getByText(/Admin Server URL \(http:\/\/host:7001\) and a user in the Monitors group/)).toBeInTheDocument();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  const views = within(screen.getByRole("navigation", { name: "Component views" })).getAllByRole("button").map((b) => b.textContent);
  expect(views).toEqual(["Health", "Real-time statistics", "Trends & growth"]);
  expect(api.get).toHaveBeenCalledWith("/api/db/data", expect.objectContaining({ params: expect.objectContaining({ engine: "weblogic", agent_name: "ARYANFOOD" }) }));
});

test("Connect opens the WebLogic form; after Save the page waits and then shows the first reading", async () => {
  jest.useFakeTimers();
  ui("agent=ARYANFOOD&engine=weblogic&service=weblogic");
  fireEvent.click(await screen.findByRole("button", { name: "Connect WebLogic" }));
  const dlg = await screen.findByRole("dialog");
  // the technology is preselected from the engine: its own fields, nothing to pick
  fireEvent.change(await within(dlg).findByLabelText(/Admin server URL/), { target: { value: "http://10.0.1.237:7001" } });
  fireEvent.change(within(dlg).getByLabelText(/^User/), { target: { value: "guardlynx_mon" } });
  fireEvent.change(within(dlg).getByLabelText(/^Password/), { target: { value: "s3cret-pass" } });
  api.post.mockResolvedValue({ data: { message: "Credential saved", data: { credential: { id: 9, service_name: "weblogic-prod" }, monitor: { started: true } } } });
  fireEvent.click(within(dlg).getByRole("button", { name: /^Save/ }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/monitor-credentials", expect.objectContaining({
    agent_name: "ARYANFOOD", technology: "weblogic", values: expect.objectContaining({ admin_url: "http://10.0.1.237:7001", user_name: "guardlynx_mon", password: "s3cret-pass" }) }), expect.anything()));
  expect(await screen.findByText(/added - monitor started on the agent\. Waiting for the first reading from the agent/)).toBeInTheDocument();
  // "Change credentials" edits the one just saved instead of adding a second
  creds = [{ id: 9, name: "weblogic-prod", technology: "weblogic", engine: "weblogic", is_active: true, values: { admin_url: "http://10.0.1.237:7001", user_name: "guardlynx_mon" }, secrets_set: ["password"] }];
  fireEvent.click(screen.getByRole("button", { name: "Change credentials" }));
  const edit = await screen.findByRole("dialog");
  await waitFor(() => expect(within(edit).getByLabelText(/Admin server URL/)).toHaveValue("http://10.0.1.237:7001"));
  fireEvent.click(within(edit).getByRole("button", { name: "Cancel" }));
  // the first reading arrives under the monitor's own name; the page finds it on its next look
  stored = [ROW];
  await act(async () => { jest.advanceTimersByTime(10500); });
  await waitFor(() => expect(screen.queryByRole("region", { name: /is not being read yet/ })).not.toBeInTheDocument());
  // it asked for "this agent's newest WebLogic reading" (no service name), then follows the name it got
  const asked = api.get.mock.calls.filter((c) => c[0] === "/api/db/data").map((c) => c[1].params.service_name);
  expect(asked).toContain(undefined);
  expect(asked[asked.length - 1]).toBe("weblogic-prod");
});

test("a database keeps Sessions and Replication, and an empty database also gets the Connect card", async () => {
  ui("agent=db-01&engine=postgresql&service=prod-core");
  expect(await screen.findByRole("region", { name: "PostgreSQL on db-01 is not being read yet" })).toBeInTheDocument();
  const views = within(screen.getByRole("navigation", { name: "Component views" })).getAllByRole("button").map((b) => b.textContent);
  expect(views).toEqual(["Health", "Real-time statistics", "Sessions", "Replication", "Trends & growth"]);
});
