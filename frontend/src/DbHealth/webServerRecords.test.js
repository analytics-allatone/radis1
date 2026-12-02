/**
 * The engine page with REAL web-server records: __fixtures__/webServerRecords.json was produced by
 * src/scripts/apm_webrecord_check.py — nginx and Apache httpd running here, inspected by the agent's
 * own web inspector (agent/collectors/webprobe), stored through the ingest path and read back as
 * /api/db/data returns them. Plus the shapes production produces: probe unavailable (sections null),
 * numbers as strings, an app server, and a link without a service (APM's web-server links), which
 * answered 422 with a list `detail` and took the whole page down.
 */
import React from "react";
import { act, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";

import DbHealthPage from "./DbHealthPage";
import { errorText, normSeries } from "./dbHealthFormat";
import api from "../api/api";
import rows from "./__fixtures__/webServerRecords.json";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn() }, logout: jest.fn() }));
jest.mock("recharts", () => {
  const B = ({ children }) => <div>{children}</div>;
  const N = () => null;
  return { ResponsiveContainer: B, AreaChart: B, LineChart: B, BarChart: B, ComposedChart: B, PieChart: B, Area: N, Line: N,
    Bar: N, Pie: N, Cell: N, XAxis: N, YAxis: N, Tooltip: N, CartesianGrid: N, Legend: N, ReferenceLine: N };
});

const nginx = rows.find((r) => r.server === "nginx");
const apache = rows.find((r) => r.server === "apache");
const LIVE = { vitals: [{ key: "conns", label: "Active connections", unit: "", value: 1, delta: null },
  { key: "errors", label: "Error rate", unit: "%", value: 25, delta: null }], health_status: "degraded" };
const SERIES = { buckets: ["2026-10-30T11:35:00+00:00"], samples: [1], series: { conns: [1], errors: [25] },
  meta: { conns: { label: "Active connections", unit: "", agg: "avg" }, errors: { label: "Error rate", unit: "%", agg: "avg" } },
  forecast: null };
const SHAPES = {
  "nginx (real)": nginx,
  "Apache httpd (real)": apache,
  "probe unavailable": { ...nginx, inspected: false, running: false, inspect_error: "probe unavailable: urllib", connectivity_version: null,
    live_status: null, access_log: null, error_log: null, health_summary: null, vhosts_tls: null, issues: null, tags: null },
  "numbers as strings, unreachable status page": { ...nginx, requests_total: "8", error_rate_pct: "28.5", active_connections: "1",
    live_status: { reachable: false, http_status: 404, url: "http://127.0.0.1/nginx_status" }, access_log: { error: "permission denied" },
    health_summary: { requests_total: "8", error_rate_pct: "n/a" } },
  "WildFly app server": { id: 9, agent_name: "hrms01", engine: "wildfly", server: "wildfly", service_name: "erp-portal",
    health_status: "healthy", heap_pct: "71.2", thread_count: null, deployments_ok: 3, deployments_total: 3,
    issues: [{ level: "warn", msg: "datasource pool 90 % used" }], timestamp: "2026-10-30T10:00:00Z",
    datasources: [{ name: "ds", active: null }], jvm: { heap_used: "1g" } },
};

let where = null;
function Where() { where = useLocation(); return null; }
const page = (url) => render(<MemoryRouter initialEntries={[url]}><Routes>
  <Route path="/app/db-health" element={<><DbHealthPage /><Where /></>} /></Routes></MemoryRouter>);

function mock(record, { liveBody = LIVE, seriesBody = SERIES } = {}) {
  api.get.mockImplementation((url) => {
    if (url === "/api/db/data") return Promise.resolve({ data: { data: [record] } });
    if (url === "/api/db/live") return Promise.resolve({ data: { data: liveBody } });
    if (url === "/api/db/series") return Promise.resolve({ data: { data: seriesBody } });
    return Promise.resolve({ data: { data: {} } });
  });
}

beforeEach(() => jest.clearAllMocks());

describe.each(Object.entries(SHAPES))("%s", (name, record) => {
  test.each(["health", "realtime", "trends"])("renders the %s view without crashing", async (view) => {
    mock(record);
    page(`/app/db-health?agent=${record.agent_name}&engine=${record.server}&service=${record.service_name}&view=${view}`);
    await act(async () => { await new Promise((r) => setTimeout(r, 50)); });
    expect(screen.queryByText(/Something went wrong/i)).not.toBeInTheDocument();
    screen.queryAllByRole("tab").forEach((t) => fireEvent.click(t));
    await act(async () => { await new Promise((r) => setTimeout(r, 20)); });
    expect(document.body.textContent.length).toBeGreaterThan(20);
  });
});

test("the real nginx record shows its figures", async () => {
  mock(nginx);
  page(`/app/db-health?agent=${nginx.agent_name}&engine=nginx&service=${nginx.service_name}`);
  expect(await screen.findAllByText(/nginx/i)).not.toHaveLength(0);
  expect((await screen.findAllByText(/degraded/i)).length).toBeGreaterThan(0);
});

test("Realtime / Trends survive answers without vitals or buckets", async () => {
  mock(nginx, { liveBody: {}, seriesBody: {} });
  page(`/app/db-health?agent=a&engine=nginx&service=s&view=realtime`);
  await act(async () => { await new Promise((r) => setTimeout(r, 50)); });
  screen.queryAllByRole("tab").forEach((t) => fireEvent.click(t));
  await act(async () => { await new Promise((r) => setTimeout(r, 50)); });
  expect(screen.queryByText(/Something went wrong/i)).not.toBeInTheDocument();
});

test("a link without a service (APM web-server link) adopts the service the API answered with", async () => {
  mock(nginx);
  page("/app/db-health?agent=hrms01&engine=nginx");
  await act(async () => { await new Promise((r) => setTimeout(r, 50)); });
  expect(api.get).toHaveBeenCalledWith("/api/db/data", expect.objectContaining({
    params: expect.objectContaining({ agent_name: "hrms01", engine: "nginx", service_name: undefined }) }));
  expect(new URLSearchParams(where.search).get("service")).toBe(nginx.service_name);
});

test("a validation error (detail is a list of objects) is shown as text, not a crash", async () => {
  api.get.mockRejectedValue({ response: { status: 422, data: { detail: [
    { type: "missing", loc: ["query", "service_name"], msg: "Field required", input: null }] } } });
  page("/app/db-health?agent=hrms01&engine=nginx");
  expect(await screen.findByText(/service_name: Field required/)).toBeInTheDocument();
});

test("errorText and normSeries", () => {
  expect(errorText({ response: { data: { detail: "nope" } } })).toBe("nope");
  expect(errorText({ message: "Network Error" })).toBe("Network Error");
  expect(errorText({ response: { data: { detail: { message: "m" } } } })).toBe("m");
  const s = normSeries({ buckets: ["a", "b"], series: { x: ["1", null, "n/a"] } });
  expect(s.series.x).toEqual([1, null, null]);
  expect(s.samples).toEqual([0, 0]);
  expect(normSeries(undefined)).toEqual({ buckets: [], series: {}, samples: [], meta: {}, forecast: null });
});
