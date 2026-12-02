/**
 * Dashboards (v9.2): the board renders the saved panels from the query engine, variables and the time picker
 * drive the query body, Edit → Add panel → panel editor → Save / Cancel keep the server untouched until Save,
 * and the empty state explains what creates the starters.
 */
import React from "react";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";
import { MemoryRouter, Routes, Route } from "react-router-dom";

import DashboardsPage from "./DashboardsPage";
import api from "../api/api";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), patch: jest.fn(), put: jest.fn(), delete: jest.fn() } }));
jest.mock("../hooks/useMe", () => ({ __esModule: true, default: () => ({ role: "admin", email: "admin@example.com" }) }));
jest.mock("recharts", () => {
  const R = jest.requireActual("recharts");
  return { ...R, ResponsiveContainer: ({ children }) => <div style={{ width: 800, height: 300 }}>{children}</div> };
});

const ok = (data, message = "ok") => Promise.resolve({ data: { status: "success", data, message } });
const DOC = { id: 5, name: "Cloud overview", owner: "system", shared: true, starter: "cloud", can_edit: true, refresh: "off", time_range: { last: "6h" }, tags: [], version: 2,
  variables: [{ name: "account", type: "account", current: "" }], layout: [{ i: "p1", x: 0, y: 0, w: 3, h: 3 }, { i: "p2", x: 3, y: 0, w: 9, h: 6 }],
  panels: [{ id: "p1", type: "stat", title: "Avg CPU (fleet)", query: { source: "cloud", metric: "cpu_percent", agg: "avg", filters: { account: "$account" } }, options: { unit: "%", thresholds: [{ value: 80, color: "danger" }] } },
    { id: "p2", type: "timeseries", title: "CPU by instance", query: { source: "cloud", metric: "cpu_percent", group_by: ["resource"], limit: 8 }, options: { unit: "%" } }] };
const SOURCES = { sources: { cloud: { label: "Cloud metrics", metrics: [{ id: "cpu_percent", label: "CPU", unit: "%" }, { id: "mem_percent", label: "Memory", unit: "%" }], filters: ["account", "resource", "resource_type"], group_by: ["resource", "region"], default_agg: "avg", resource_types: [{ id: "instance", label: "Instances", metrics: ["cpu_percent", "mem_percent"] }] },
  agents: { label: "Agent metrics", metrics: [{ id: "cpu_percent", label: "CPU", unit: "%" }], filters: ["agent"], group_by: ["agent"], default_agg: "avg" }, sql: { label: "Advanced SQL", allowed: true, tables: ["cloud_metrics"], metrics: [], filters: [], group_by: [] } },
  values: { account: [{ id: 1, label: "oci-prod" }], region: ["ap-mumbai-1"], agent: ["web-01"], resource: [] }, aggs: ["avg", "max", "p95"], panel_types: [], refresh: [] };

const page = (url = "/app/dashboards?d=5") => render(<MemoryRouter initialEntries={[url]}><Routes><Route path="/app/dashboards" element={<DashboardsPage />} /><Route path="/app/dashboards/explore" element={<DashboardsPage explore />} /></Routes></MemoryRouter>);
let list;
beforeEach(() => {
  jest.clearAllMocks();
  list = [{ id: 5, name: "Cloud overview", starter: "cloud", shared: true, can_edit: true, is_home: true }];
  api.get.mockImplementation((url) => {
    if (url === "/dashboards") return ok({ dashboards: list, home: 5, created_starters: [], sources_with_data: { cloud: true, agents: false, waf: false, db: false } });
    if (url === "/dashboards/5") return ok(DOC);
    if (url === "/dashboards/5/versions") return ok([{ version: 2, message: "saved", saved_by: "x", saved_at: "2026-11-05T10:00:00Z" }]);
    if (url === "/dashboards/sources") return ok(SOURCES);
    return ok({});
  });
  api.post.mockImplementation((url, body) => {
    if (url === "/dashboards/query") return ok({ step: "5m", errors: {}, results: Object.fromEntries(body.queries.map((q) => [q.ref, { series: [{ name: "erp-app-01", labels: { resource: "erp-app-01" }, points: [["2026-11-05T10:00:00Z", 88], ["2026-11-05T10:05:00Z", 91]] }], unit: "%", step: "5m" }])) });
    return ok({});
  });
  api.put.mockImplementation((url, body) => ok({ ...DOC, ...body, version: 3 }, "saved as version 3"));
});

test("renders the saved panels with values from the query engine; variables and time go into the query", async () => {
  page();
  expect(await screen.findByText("Avg CPU (fleet)")).toBeInTheDocument();
  expect(await screen.findByText("91%")).toBeInTheDocument();
  expect(screen.getByText("shared")).toBeInTheDocument();
  expect(screen.getByText("starter")).toBeInTheDocument();
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/dashboards/query", expect.objectContaining({ last: "6h", variables: { account: "" } }), expect.anything()));
  fireEvent.change(screen.getByLabelText("Time range"), { target: { value: "24h" } });
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/dashboards/query", expect.objectContaining({ last: "24h" }), expect.anything()));
  fireEvent.change(screen.getByRole("combobox", { name: "$account" }), { target: { value: "1" } });
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/dashboards/query", expect.objectContaining({ variables: { account: "1" } }), expect.anything()));
});

test("Edit → Add panel → editor → Cancel leaves the server untouched; Save sends the document", async () => {
  page();
  await screen.findByText("Avg CPU (fleet)");
  fireEvent.click(screen.getByRole("button", { name: /Edit/ }));
  expect(screen.getByText(/editing — unsaved/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /Add panel/ }));
  const drawer = await screen.findByRole("dialog", { name: /Edit panel/ });
  fireEvent.change(within(drawer).getByLabelText("Title"), { target: { value: "Memory by instance" } });
  fireEvent.change(within(drawer).getByLabelText("Metric"), { target: { value: "mem_percent" } });
  fireEvent.click(within(drawer).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(screen.queryByRole("dialog", { name: /Edit panel/ })).not.toBeInTheDocument());
  expect(screen.getByText("Memory by instance")).toBeInTheDocument();
  expect(api.put).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: /Cancel/ }));
  await waitFor(() => expect(screen.queryByText("Memory by instance")).not.toBeInTheDocument());
  expect(api.put).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: /Edit/ }));
  fireEvent.click(screen.getByRole("button", { name: /Add panel/ }));
  const d2 = await screen.findByRole("dialog", { name: /Edit panel/ });
  fireEvent.click(within(d2).getByRole("button", { name: "Save" }));
  fireEvent.click(screen.getByRole("button", { name: /^Save$/ }));
  await waitFor(() => expect(api.put).toHaveBeenCalledWith("/dashboards/5", expect.objectContaining({ name: "Cloud overview", panels: expect.arrayContaining([expect.objectContaining({ id: "p1" })]) }), expect.anything()));
  expect(api.put.mock.calls[0][1].panels).toHaveLength(3);
  expect(await screen.findByText(/saved as version 3/)).toBeInTheDocument();
});

test("empty state when nothing has data", async () => {
  list = [];
  api.get.mockImplementation((url) => (url === "/dashboards" ? ok({ dashboards: [], home: null, created_starters: [], sources_with_data: {} }) : ok({})));
  page("/app/dashboards");
  expect(await screen.findByText(/No dashboard yet/)).toBeInTheDocument();
  expect(screen.getByText(/connect a cloud account/)).toBeInTheDocument();
});
