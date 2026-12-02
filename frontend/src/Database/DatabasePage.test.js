/**
 * v9.5.3 Administration -> Database: indexes that need attention with the query they serve, a build in
 * progress with its phase, Build missing indexes behind an in-page confirm, the largest tables, the
 * slowest statements, and the pg_stat_statements steps that keep the libraries already loaded.
 *
 *   CI=true npm test -- --watchAll=false src/Database
 */
import React from "react";
import { MemoryRouter } from "react-router-dom";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";

import api from "../api/api";
import DatabasePage, { bytes, count } from "./DatabasePage";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn() }, logout: jest.fn() }));

const ok = (data, message = "ok") => Promise.resolve({ data: { status: "success", message, data } });
const IX = (over) => ({ name: "ix_network_events_ts", table: "network_events", columns: "timestamp DESC", unique: false, performance: true,
  why: "Connections in a time range across agents", state: "missing", covered_by: null, progress: null, table_rows: 48000000,
  table_bytes: 21474836480, hypertable: false, last_build: null, ...over });
const DATA = (over = {}) => ({
  facts: { postgres_version: "16.4 (Debian)", timescaledb: null, pg_stat_statements: null, pg_stat_statements_loaded: false,
    shared_preload_libraries: "", database_bytes: 64424509440 },
  summary: { total: 4, ready: 1, covered: 1, building: 0, missing: 1, invalid: 0, failed: 1, to_build: 2 },
  indexes: [
    IX(),
    IX({ name: "ix_oracle_db_ev_agent_svc_ts", table: "oracle_db_events", columns: "agent_name, service_name, timestamp DESC", state: "failed",
      why: "Oracle: latest status of one service", last_build: { state: "failed", method: "concurrently", seconds: 3.2, error: "could not extend file: No space left on device",
        started_at: "2026-11-10T10:00:00Z", finished_at: "2026-11-10T10:00:03Z" } }),
    IX({ name: "ix_k8s_events_ts", table: "k8s_events", state: "covered", covered_by: "k8s_events_ts_idx", hypertable: true }),
    IX({ name: "ix_auth_events_agent_ts", table: "auth_events", performance: false, state: "ready", why: null }),
  ],
  tables: [{ table: "network_events", rows: 48000000, bytes: 21474836480, seq_scan: 15400, idx_scan: 120, dead_rows: 1200,
    last_vacuum: "2026-11-10T08:00:00Z", last_analyze: null, hypertable: false }],
  slow_queries: { available: false, reason: "extension", rows: [] },
  builder: { running: false, auto: true, building_elsewhere: false, current: null, done: 0, failed: 0 },
  can_build: true, ...over,
});

beforeEach(() => jest.resetAllMocks());
const page = (path = "/app/database") => render(<MemoryRouter initialEntries={[path]}><DatabasePage /></MemoryRouter>);

test("formats sizes and counts", () => {
  expect(bytes(21474836480)).toBe("20 GB");
  expect(count(48000000)).toBe("48.0 M");
  expect(count(15400)).toBe("15 k");
});

test("lists what needs attention, builds after an in-page confirm", async () => {
  api.get.mockImplementation(() => ok(DATA()));
  api.post.mockImplementation(() => ok({ started: true, count: 2, reason: null }, "Building 2 index(es)"));
  page();
  const card = await screen.findByRole("region", { name: "Indexes" });
  expect(within(card).getByText("ix_network_events_ts")).toBeInTheDocument();
  expect(within(card).getByText("Connections in a time range across agents")).toBeInTheDocument();
  expect(within(card).getByText("could not extend file: No space left on device")).toBeInTheDocument();
  expect(within(card).queryByText("ix_auth_events_agent_ts")).not.toBeInTheDocument();       // ready: not under Needs attention
  expect(screen.getByText(/TimescaleDB is not installed/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /Build missing indexes \(2\)/ }));
  const dlg = screen.getByRole("dialog", { name: "Build missing indexes" });
  expect(api.post).not.toHaveBeenCalled();
  fireEvent.click(within(dlg).getByRole("button", { name: "Build now" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/admin/database/indexes/build", {}, expect.anything()));
  expect(await screen.findByRole("status")).toHaveTextContent("Building 2 index(es) in the background");
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();

  fireEvent.click(within(card).getByRole("button", { name: /^All \(4\)/ }));
  expect(screen.getByText("ix_auth_events_agent_ts")).toBeInTheDocument();
  expect(screen.getByText("as k8s_events_ts_idx")).toBeInTheDocument();
});

test("a build in progress: phase and percent, no second build, faster refresh", async () => {
  api.get.mockImplementation(() => ok(DATA({
    summary: { total: 2, ready: 1, covered: 0, building: 1, missing: 0, invalid: 0, failed: 0, to_build: 0 },
    indexes: [IX({ state: "building", progress: { phase: "building index: scanning table", percent: 42.5 } })],
    builder: { running: true, auto: true, current: { name: "ix_network_events_ts", table: "network_events" }, done: 3, failed: 0, started_at: "2026-11-10T10:00:00Z" },
  })));
  page();
  expect(await screen.findByText("building index: scanning table · 42.5%")).toBeInTheDocument();
  expect(screen.getByRole("progressbar", { name: "ix_network_events_ts 42.5%" })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: /Build missing indexes/ })).toBeDisabled();
  expect(screen.getAllByRole("status")[0]).toHaveTextContent("Building ix_network_events_ts on network_events - 3 done");
});

test("when the build ends the page says how it went", async () => {
  const running = DATA({ summary: { total: 2, ready: 1, covered: 0, building: 1, missing: 0, invalid: 0, failed: 0, to_build: 0 },
    builder: { running: true, auto: true, current: { name: "ix_network_events_ts", table: "network_events" }, done: 0, failed: 0 } });
  const done = DATA({ summary: { total: 2, ready: 2, covered: 0, building: 0, missing: 0, invalid: 0, failed: 0, to_build: 0 }, indexes: [],
    builder: { running: false, auto: true, current: null, done: 4, failed: 0 } });
  api.get.mockImplementationOnce(() => ok(running)).mockImplementation(() => ok(done));
  page();
  await screen.findByText(/Building/, { selector: ".db-msg-busy" });
  fireEvent.click(screen.getByRole("button", { name: /Check again/ }));
  expect(await screen.findByText("Finished: 4 index(es) built.")).toBeInTheDocument();
});

test("read-only role: no Build button; tables and the pg_stat_statements steps keep loaded libraries", async () => {
  api.get.mockImplementation(() => ok(DATA({ can_build: false, facts: { ...DATA().facts, timescaledb: "2.17.0", shared_preload_libraries: "timescaledb" },
    slow_queries: { available: false, reason: "extension", rows: [] } })));
  page("/app/database?tab=tables");
  expect(await screen.findByText("network_events")).toBeInTheDocument();
  expect(screen.getByText("15 k")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /Build missing indexes/ })).not.toBeInTheDocument();
  expect(screen.queryByText(/TimescaleDB is not installed/)).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("tab", { name: "Slow queries" }));
  expect(screen.getByText("ALTER SYSTEM SET shared_preload_libraries = 'timescaledb,pg_stat_statements';")).toBeInTheDocument();
  expect(screen.getByText("CREATE EXTENSION IF NOT EXISTS pg_stat_statements;")).toBeInTheDocument();
  expect(screen.getAllByText(/SQL \(psql, as a superuser\)/).length).toBe(2);
});

test("slow queries when pg_stat_statements is on", async () => {
  api.get.mockImplementation(() => ok(DATA({ slow_queries: { available: true, rows: [
    { query: "SELECT * FROM network_events WHERE timestamp >= $1 ORDER BY timestamp DESC LIMIT $2", calls: 5400, mean_ms: 812.4, total_ms: 4386960, rows: 540000 }] } })));
  page("/app/database?tab=queries");
  expect(await screen.findByText(/SELECT \* FROM network_events WHERE timestamp >= \$1/)).toBeInTheDocument();
  expect(screen.getByText("812.4 ms")).toBeInTheDocument();
});

test("403 says the role cannot open the page", async () => {
  api.get.mockImplementation(() => Promise.reject({ response: { status: 403, data: { detail: "Forbidden" } } }));
  page();
  expect(await screen.findByRole("alert")).toHaveTextContent("Your role cannot open the Database page.");
});
