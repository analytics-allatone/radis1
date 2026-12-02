/**
 * APM page with mocked API data shaped like the real /apm/* responses:
 * overview KPIs and tiles, the plan button, the request flow list, the
 * full-screen request page (circles), a hop page, and Esc closing one level.
 */
import React from "react";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

import ApmPage from "./ApmPage";
import api from "../api/api";

jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), patch: jest.fn(), delete: jest.fn() },
  logout: jest.fn(),
}));
jest.mock("recharts", () => {
  const Box = ({ children }) => <div>{children}</div>;
  const Nil = () => null;
  return { ResponsiveContainer: Box, AreaChart: Box, LineChart: Box, Area: Nil, Line: Nil, XAxis: Nil, YAxis: Nil,
    Tooltip: Nil, CartesianGrid: Nil, Legend: Nil };
});

const ok = (data) => Promise.resolve({ data: { status: "success", message: "ok", data } });

const OVERVIEW = {
  window_hours: 24, step_seconds: 900, has_data: true, coverage: { web: true, gateway: true, db: true },
  kpis: { requests: 110, apdex: 0.909, avg_ms: 454.5, p95_ms: 3350, rps: 1.83, error_pct: 4.55, db_share_pct: 56, source: "web" },
  previous: { requests: 60, apdex: 1, avg_ms: 100, p95_ms: 97.5, rps: 1, error_pct: 0, db_share_pct: 10 },
  tiers: [
    { key: "net", label: "Network / TLS (edge)", ms: 11, sub: "WAF gateway", pct: 2.4 },
    { key: "web", label: "Web server", ms: 54.5, sub: "request_time − upstream_response_time", pct: 11.7 },
    { key: "app", label: "App server", ms: 145.5, sub: "upstream_response_time − DB time", pct: 31.2 },
    { key: "db", label: "Database", ms: 254.5, sub: "pg_stat_statements", pct: 54.6 },
  ],
  total_ms: 465.5,
  tier_series: { buckets: ["2026-10-29T06:00:00+00:00"], web: [100], app: [2500], db: [254], total: [3350], requests: [110] },
  gateway: { requests: 30, blocked: 1 }, sources: [], hints: [],
};
const COMPONENTS = { window_hours: 24, sources: [], hints: [], tiles: [
  { id: "web|erp-web-01|nginx", tier: "web", name: "nginx · erp-web-01", engine: "nginx", agent_name: "erp-web-01",
    detail: "erp.example.in", avg_ms: 54.5, share_pct: 12, p95_ms: 3350, throughput: 1.83, throughput_unit: "rps",
    error_pct: 4.55, health: "warn", series: [{ t: "a", v: 50 }, { t: "b", v: 60 }] },
  { id: "db|erp-db-01|postgresql|prod-core", tier: "db", name: "PostgreSQL · prod-core", engine: "postgresql",
    agent_name: "erp-db-01", detail: "1 blocked session(s) now", avg_ms: 90.32, share_pct: 56, p95_ms: 2500,
    throughput: 0.1, throughput_unit: "q/s", error_pct: null, health: "warn", blocked_now: 1, series: [] },
] };
const SLOW = { window_hours: 24, sources: [], engines: [{ key: "erp-db-01|postgresql|prod-core", agent_name: "erp-db-01",
  engine: "postgresql", service_name: "prod-core", label: "PostgreSQL · prod-core", total_ms: 28000, rows: [
    { agent_name: "erp-db-01", engine: "postgresql", service_name: "prod-core", digest: "2222",
      statement: "UPDATE gl_balances SET amount = amount + $1 WHERE ledger_id = $2", db_name: "core", calls: 10,
      total_ms: 25000, mean_ms: 2500, max_ms: 2950, p95_ms: 2500, rows: 10, share_pct: 89.3,
      findings: ["reads many blocks from disk per call"], extra: {} },
  ] }] };
const LEDGER = {
  key: "rid:abc123", request_id: "abc123", ts: "2026-10-29T06:10:04+00:00", client_ip: "203.0.113.9", country: "SG",
  ua: "Mozilla/5.0", method: "POST", path: "/api/ledger/post", site: "erp.example.in", status: 500, live: false, stage: "done",
  gateway: { id: 1, gateway: "edge-gw", host: "erp.example.in", rt_ms: 3012, uct_ms: 1, urt_ms: 3002, verdict: "pass",
    rules: [], tls: "TLSv1.3", upstream_addr: "10.0.0.11:443", status: 500 },
  web: { id: 7, agent_name: "erp-web-01", server: "nginx", site: "erp.example.in", rt_ms: 3000, urt_ms: 2900,
    upstream_addr: "127.0.0.1:8080", status: 500, sample_reason: "error", weight: 1, log_path: "/var/log/nginx/erp.log" },
  db: { est_ms: 254.5, method: "window" },
};
const BLOCKED = {
  key: "rid:blk", request_id: "blk", ts: "2026-10-29T06:10:30+00:00", client_ip: "185.220.101.44", country: "DE",
  ua: "curl/8.4", method: "GET", path: "/wp-login.php?user", site: "erp.example.in", status: 403, live: false, stage: "blocked",
  gateway: { id: 2, gateway: "edge-gw", rt_ms: 6, urt_ms: null, uct_ms: null, verdict: "block",
    rules: [{ id: "942100", msg: "SQL Injection Attack Detected via libinjection" }] },
  web: null, db: null,
};
const LIVE = {
  key: "live:9", request_id: null, ts: "2026-10-29T06:12:00+00:00", client_ip: "10.0.0.11", method: "DB",
  path: "UPDATE gl_balances SET amount = amount + $1", site: "postgresql · prod-core", status: null, live: true, stage: "db",
  gateway: null, web: null, db: { est_ms: 1500, method: "live", engine: "postgresql", service_name: "prod-core",
    agent_name: "erp-db-01", wait_class: "Lock", blocked_by: "4242" },
};
const DETAIL = {
  ...LEDGER,
  waf_event: null,
  app: { agent_name: "erp-web-01", upstream_addr: "127.0.0.1:8080",
    appserver: { server: "wildfly", service_name: "erp-portal", heap_pct: 71, threads: 112, gc_time_ms: 180 } },
  db: { est_ms: 254.5, method: "window",
    services: [{ agent_name: "erp-db-01", service_name: "prod-core", engine: "postgresql" }],
    statements: [{ engine: "postgresql", service_name: "prod-core", agent_name: "erp-db-01", digest: "2222",
      statement: "UPDATE gl_balances SET amount = amount + $1 WHERE ledger_id = $2", calls: 10, mean_ms: 2500,
      total_ms: 25000, db_name: "core", findings: [], extra: {} }],
    live: [{ id: 3, session_id: "4243", user_name: "app", client_addr: "10.0.0.11", wait_class: "Lock",
      wait_event: "transactionid", elapsed_ms: 2500, statement: "UPDATE gl_balances …", blocked_by: "4242" }] },
  sources: [],
};
const PLAN = { ok: true, cached: false, engine: "postgresql", command: "EXPLAIN (FORMAT JSON) …", notes: [], raw: "[]",
  tree: { op: "Update on gl_balances", object: "gl_balances", rows: 1, cost: 8.3, details: [], children: [
    { op: "Seq Scan", object: "gl_balances", rows: 50000, cost: 8.0, details: ["Filter: (ledger_id = $2)"], children: [] }] } };

function mockApi({ empty = false } = {}) {
  api.get.mockImplementation((url, cfg) => {
    const p = cfg?.params || {};
    if (url === "/apm/filters") return ok({ agents: ["erp-web-01"], sites: ["erp.example.in"],
      web_servers: [{ id: "erp-web-01|nginx", agent_name: "erp-web-01", server: "nginx" }] });
    if (url === "/apm/overview") return ok(empty ? { ...OVERVIEW, has_data: false, kpis: { requests: 0 }, tiers: [],
      tier_series: { buckets: [] }, hints: [{ kind: "web", title: "No web request timing received yet",
        text: "Run the RADIS-Agent on the web servers.", code: ["log_format apm '… $request_time $upstream_response_time';"] }] } : OVERVIEW);
    if (url === "/apm/components") return ok(empty ? { tiles: [], sources: [], hints: [] } : COMPONENTS);
    if (url === "/apm/slow-queries") return ok(empty ? { engines: [], sources: [] } : SLOW);
    if (url === "/apm/alerts") return ok(empty ? [] : [{ id: 1, rule_id: "APM-SLOW-QUERY", severity: 3, agent_name: "erp-db-01",
      entity: "postgresql:prod-core:2222", detail: "mean 2500 ms over 10 calls", count: 10, last_seen: "2026-10-29T06:12:00Z" }]);
    if (url === "/apm/requests") {
      if (p.order === "slowest") return ok({ requests: empty ? [] : [LEDGER], total: 1, clients: [] });
      return ok({ requests: [LIVE, LEDGER, BLOCKED], total: 3, distinct_ips: 3, mode: p.mode,
        clients: [{ ip: "203.0.113.9", country: "SG", requests: 10, total_ms: 30120, blocked: 0, live: 0, source: "gateway" },
          { ip: "185.220.101.44", country: "DE", requests: 1, total_ms: 6, blocked: 1, live: 0, source: "gateway" }] });
    }
    if (url === "/apm/request") return ok(p.key === "rid:blk" ? { ...BLOCKED, waf_event: null, app: null, sources: [] } : DETAIL);
    if (/^\/apm\/requests\/.+\/evidence$/.test(url)) {
      return ok({ request_id: "abc123", components: { [p.component]: { component: p.component, lines: [
        { id: 5, ts: "2026-10-29T06:10:07Z", source: "/var/log/mysql/mysql-slow.log", rule_id: null, severity: null,
          line: "# Query_time: 3.900000  Lock_time: 0.500000 Rows_examined: 1200000", extra: {} }], missing: [], note: null, waf: null,
        reason: p.component === "db" ? "query took 3.90 s, 1.2M rows scanned, waited 500 ms on lock" : "app time 400 ms" } } });
    }
    if (url === "/apm/component" && String(p.id).startsWith("web|")) return ok({ id: p.id, tier: "web", agent_name: "erp-web-01", server: "nginx",
      title: "nginx · erp-web-01", stats: { requests: 3 }, series: { buckets: ["2026-10-29T06:10:00+00:00"], step_seconds: 60, rps: [0.05], avg: [3000], p95: [3000], cpu: [20], mem: [50] },
      host: { cpu_avg: 20, cpu_max: 20, mem_avg: 50, mem_max: 50 }, range: { selected: false }, routes: [], upstreams: [], appservers: [], sources: [] });
    if (url === "/apm/component") return ok({ id: p.id, tier: "db", agent_name: "erp-db-01", engine: "postgresql",
      service_name: "prod-core", title: "PostgreSQL · prod-core", stats: { calls: 310, qps: 0.1, avg_ms: 90.3 },
      series: { buckets: [], avg: [] }, statements: SLOW.engines[0].rows, live: [], sources: [] });
    return ok({});
  });
  api.post.mockImplementation((url) => (url === "/apm/plan" ? ok(PLAN) : ok({})));
}

const renderPage = (path = "/app/apm") => render(<MemoryRouter initialEntries={[path]}><ApmPage /></MemoryRouter>);

beforeEach(() => { jest.clearAllMocks(); });

test("overview: KPIs, waterfall, tiles, slow queries with an execution plan, alerts", async () => {
  mockApi();
  renderPage();
  expect(await screen.findByText("0.909")).toBeInTheDocument();                  // Apdex
  expect(screen.getByText("3.35 s")).toBeInTheDocument();                         // p95
  expect(screen.getByText("Where the time goes")).toBeInTheDocument();
  expect(screen.getByText("Total per request (avg)")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: /nginx · erp-web-01: degraded/ })).toBeInTheDocument();
  expect(screen.getByText(/UPDATE gl_balances SET amount/, { selector: "code" })).toBeInTheDocument();
  expect(screen.getByText("APM-SLOW-QUERY")).toBeInTheDocument();
  expect(api.get).toHaveBeenCalledWith("/apm/overview", expect.objectContaining({ params: expect.objectContaining({ hours: 24 }) }));

  fireEvent.click(screen.getAllByRole("button", { name: /^Plan$/ })[0]);
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/apm/plan", expect.objectContaining({
    agent_name: "erp-db-01", engine: "postgresql", service_name: "prod-core", digest: "2222" }), expect.anything()));
  const hot = await screen.findByRole("row", { name: "costliest step" });
  expect(within(hot).getByText("Seq Scan")).toBeInTheDocument();
});

test("a component tile opens its full view and Esc closes it", async () => {
  mockApi();
  renderPage();
  fireEvent.click(await screen.findByRole("button", { name: /PostgreSQL · prod-core: degraded/ }));
  expect(await screen.findByRole("dialog", { name: "PostgreSQL · prod-core" })).toBeInTheDocument();
  expect(api.get).toHaveBeenCalledWith("/apm/component", expect.objectContaining({
    params: expect.objectContaining({ id: "db|erp-db-01|postgresql|prod-core" }) }));
  fireEvent.keyDown(window, { key: "Escape" });
  await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
});

test("request flow: list, clients, request page with circles, hop page, Esc closes one level", async () => {
  mockApi();
  renderPage("/app/apm?tab=requests");
  const row = (await screen.findAllByRole("row", { name: /\/api\/ledger\/post/ }))[0];
  const table = within(screen.getByRole("table"));
  expect(table.getByText("blocked by WAF")).toBeInTheDocument();
  expect(table.getByText(/in database/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: /185\.220\.101\.44.*blocked/ })).toHaveTextContent("1 blocked");

  // clients panel filters by IP
  fireEvent.click(screen.getByRole("button", { name: /203\.0\.113\.9.* req/ }));
  await waitFor(() => expect(api.get).toHaveBeenCalledWith("/apm/requests",
    expect.objectContaining({ params: expect.objectContaining({ ip: "203.0.113.9" }) })));

  fireEvent.click(row);
  const page = await screen.findByRole("dialog", { name: "POST /api/ledger/post" });
  const circles = within(page).getAllByRole("button", { name: /Open .* page/ });
  expect(circles).toHaveLength(6);
  expect(within(page).getByRole("button", { name: /^Database: 255 ms, done/ })).toBeInTheDocument();
  expect(within(page).getByRole("button", { name: /^App server: 2.65 s, done/ })).toBeInTheDocument();

  fireEvent.click(within(page).getByRole("button", { name: /^Database: / }));
  const hop = await screen.findByRole("dialog", { name: /^Database · prod-core/ });
  expect(within(hop).getByRole("heading", { name: /Why this component took 255 ms/ })).toBeInTheDocument();
  expect(await within(hop).findByText("query took 3.90 s, 1.2M rows scanned, waited 500 ms on lock")).toBeInTheDocument();
  expect(within(hop).getByText(/Rows_examined: 1200000/)).toBeInTheDocument();
  expect(api.get).toHaveBeenCalledWith("/apm/requests/abc123/evidence", expect.objectContaining({ params: { component: "db" } }));
  expect(within(hop).getByText(/Caught while running/)).toBeInTheDocument();
  expect(within(hop).getByText("blocked by 4242")).toBeInTheDocument();
  expect(within(hop).getByRole("link", { name: /engine page/ })).toHaveAttribute("href",
    "/app/db-health?agent=erp-db-01&engine=postgresql&service=prod-core");

  // hop navigator
  fireEvent.click(within(hop).getByRole("button", { name: /→ App server/ }));
  expect(await screen.findByRole("dialog", { name: /^App server · wildfly erp-portal/ })).toBeInTheDocument();

  fireEvent.keyDown(window, { key: "Escape" });                       // closes the hop page only
  await waitFor(() => expect(screen.getAllByRole("dialog")).toHaveLength(1));
  expect(screen.getByRole("dialog", { name: "POST /api/ledger/post" })).toBeInTheDocument();
  fireEvent.keyDown(window, { key: "Escape" });                       // then the request page
  await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
});

test("a WAF block shows the blocked hop and later hops as not reached", async () => {
  mockApi();
  renderPage("/app/apm?tab=requests");
  fireEvent.click((await screen.findAllByRole("row", { name: /wp-login/ }))[0]);
  const page = await screen.findByRole("dialog", { name: /GET \/wp-login/ });
  expect(within(page).getByRole("button", { name: /^WAF gateway: 6 ms, blocked/ })).toBeInTheDocument();
  expect(within(page).getByRole("button", { name: /^Web server: —, pending/ })).toBeInTheDocument();
  expect(within(page).getByText("DENIED 403")).toBeInTheDocument();
});

test("live mode refreshes every few seconds and pauses while the tab is hidden", async () => {
  jest.useFakeTimers();
  try {
    mockApi();
    renderPage("/app/apm?tab=requests");
    await act(async () => { await Promise.resolve(); });
    const calls = () => api.get.mock.calls.filter(([u]) => u === "/apm/requests").length;
    const before = calls();
    await act(async () => { jest.advanceTimersByTime(3100); });
    expect(calls()).toBeGreaterThan(before);
    Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "hidden" });
    const hidden = calls();
    await act(async () => { jest.advanceTimersByTime(9500); });
    expect(calls()).toBe(hidden);
  } finally {
    Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "visible" });
    jest.useRealTimers();
  }
});

test("empty database: helpful empty states instead of numbers", async () => {
  mockApi({ empty: true });
  renderPage();
  expect(await screen.findByText("No web request timing received yet")).toBeInTheDocument();
  expect(screen.getByText(/\$request_time \$upstream_response_time/)).toBeInTheDocument();
  expect(screen.getByText("No statement statistics yet.")).toBeInTheDocument();
  expect(screen.getByText("No components observed in this window.")).toBeInTheDocument();
});

// v9.16.1
test("a request opened from a component page lies above it; Esc closes the request first, then the component", async () => {
  mockApi();
  renderPage("/app/apm?comp=web%7Cerp-web-01%7Cnginx");
  const comp = await screen.findByRole("dialog", { name: "nginx · erp-web-01" });
  const list = await within(comp).findByTestId("comp-requests");
  await waitFor(() => expect(api.get).toHaveBeenCalledWith("/apm/requests",
    expect.objectContaining({ params: expect.objectContaining({ agent: "erp-web-01", web: "erp-web-01|nginx", mode: "completed" }) })));
  fireEvent.click((await within(list).findAllByText(/POST \/api\/ledger/))[0].closest("tr"));
  const req = await screen.findByRole("dialog", { name: /POST \/api\/ledger/ });
  expect(req.className).toMatch(/layer4/);
  expect(screen.getByRole("dialog", { name: "nginx · erp-web-01" })).toBeInTheDocument();
  fireEvent.keyDown(window, { key: "Escape" });
  await waitFor(() => expect(screen.queryByRole("dialog", { name: /POST \/api\/ledger/ })).toBeNull());
  expect(screen.getByRole("dialog", { name: "nginx · erp-web-01" })).toBeInTheDocument();
  fireEvent.keyDown(window, { key: "Escape" });
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
});
