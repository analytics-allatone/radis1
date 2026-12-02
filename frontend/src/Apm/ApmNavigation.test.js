/**
 * APM drill paths, with API answers shaped like the real ones (src/scripts/apm_ingest_check.py data):
 * the customer's untimed nginx request (every tier shown, "timing not logged", fix → setup guide),
 * URL-backed overlays (deep links, Back/Esc), component pages and their engine links, the service
 * map, SLO rows → requests, the region filter, and the setup guide's copy buttons.
 *
 * Node access is used on purpose for <details> (its `open` state and anchor id are what a deep
 * link to a setup card must get right; Testing Library has no query for them).
 */
/* eslint-disable testing-library/no-node-access */
import React from "react";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";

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
const WEB_FIX = "setup-web-hrms01-var-log-nginx-access-log";

// GET /api/notifications/unread-count, 304, hrms01, log_format main without $request_time
const HRMS = {
  key: "web:41", request_id: null, ts: "2026-10-30T06:10:03+00:00", client_ip: "152.59.40.77", country: "IN", region: "india",
  ua: "Mozilla/5.0", method: "GET", path: "/api/notifications/unread-count", site: "default", status: 304, live: false,
  stage: "done", gateway: null,
  web: { id: 41, agent_name: "hrms01", server: "nginx", site: "default", rt_ms: null, urt_ms: null, upstream_addr: null,
    status: 304, sample_reason: "sampled", weight: 20, log_path: "/var/log/nginx/access.log", engine_service: null },
  db: { est_ms: 40, method: "window" },
  hops: {
    net: { state: "untimed", reason: "no RADIS WAF gateway in front of this request, so client ↔ server network time is not recorded",
      fix: "setup-ref-waf", fix_label: "Put the site behind a WAF gateway", by: null },
    waf: { state: "absent", reason: "no WAF gateway on this path", fix: "setup-ref-waf", fix_label: "Add a WAF gateway", by: null },
    web: { state: "untimed", reason: "reached nginx — the request is in its access log — but log_format main of /var/log/nginx/access.log (/etc/nginx/nginx.conf) has no $request_time, so its time was not recorded",
      fix: WEB_FIX, fix_label: "Add $request_time to the log format", by: null },
    app: { state: "untimed", reason: "no upstream recorded — log_format main of /var/log/nginx/access.log logs neither $upstream_addr nor $upstream_response_time (a 304 Not Modified is usually answered by nginx itself)",
      fix: WEB_FIX, fix_label: "Add $upstream_response_time $upstream_addr", by: null },
    db: { state: "measured", reason: null, fix: null, fix_label: null, by: "statement time of the same minute ÷ requests of that minute" },
  },
};
const HRMS_DETAIL = { ...HRMS, app: { agent_name: "hrms01", upstream_addr: null, appserver: null }, waf_event: null,
  db: { ...HRMS.db, services: [{ agent_name: "hrms-db", service_name: "hrms", engine: "postgresql" }], statements: [], live: [] },
  sources: [{ agent_name: "hrms01", kind: "web", engine: "nginx", name: "/var/log/nginx/access.log", status: "no_timing", hint: "This log has no request time" }] };
const SETUP = {
  summary: { red: 1, amber: 0, grey: 0, green: 0 }, families: {},
  components: [{ id: "web|hrms01|/var/log/nginx/access.log", anchor: WEB_FIX, kind: "web", engine: "nginx", agent_name: "hrms01",
    title: "nginx · hrms01", subtitle: "/var/log/nginx/access.log", status: "no_timing", state: "red", hint: "This log has no request time",
    current: { log_path: "/var/log/nginx/access.log", format: "main", config_file: "/etc/nginx/nginx.conf", context: "http",
      directive: "access_log /var/log/nginx/access.log main;", os_name: "Oracle Linux Server 8.9", fields: [
        { var: "$request_time", purpose: "total time at the web server", required: true, present: false },
        { var: "$request_id / X-Request-ID", purpose: "joins", required: true, present: false }] },
    guide: { engine: "nginx", title: "nginx", os: "rhel", purpose: "Request time …", confirm: "this log turns green", steps: [
      { title: "1 · Define the RADIS log format", where: "/etc/nginx/nginx.conf → http { }", text: "inside http", lang: "nginx",
        code: "log_format guardlynx '$remote_addr … $request_time';" },
      { title: "4 · Validate and reload", where: null, text: "", lang: "shell", code: "sudo nginx -t && sudo systemctl reload nginx" }] } }],
  reference: [{ group: "Edge", engine: "waf", title: "RADIS WAF gateway", variants: {
    rhel: { purpose: "p", confirm: "c", steps: [{ title: "1 · Install", text: "t", code: null }] },
    debian: { purpose: "p", confirm: "c", steps: [{ title: "1 · Install", text: "t", code: null }] },
    windows: { purpose: "p", confirm: "c", steps: [{ title: "1 · Install (Windows)", text: "t", code: null }] } } }],
};
const REGIONS = { source: "samples", note: "Estimated from the request samples.", unresolved_ips: 2, geo: { database: false, online: true },
  groups: [{ key: "g:india", label: "India", kind: "group", requests: 7, share_pct: 63.6, p50_ms: 120, p95_ms: 900, avg_ms: 210,
    error_pct: 0, apdex: 0.95, ips: 2 },
  { key: "g:europe", label: "Europe", kind: "group", requests: 4, share_pct: 36.4, p50_ms: 300, p95_ms: 2400, avg_ms: 700,
    error_pct: 25, apdex: 0.6, ips: 1 }],
  countries: [{ key: "c:IN", label: "IN", group: "India", requests: 7, share_pct: 63.6, p50_ms: 120, p95_ms: 900, avg_ms: 210,
    error_pct: 0, apdex: 0.95 }] };
const OVERVIEW = { window_hours: 24, has_data: true, coverage: {}, kpis: { requests: 11, apdex: 0.8, avg_ms: 400, p95_ms: 2000,
  rps: 0.1, error_pct: 9, db_share_pct: 10 }, previous: {}, tiers: [], total_ms: 0, tier_series: { buckets: [] }, sources: [],
  hints: [{ kind: "web", title: "nginx log /var/log/nginx/access.log on hrms01: no_timing", text: "no request time", anchor: WEB_FIX }],
  region: null };
const COMPONENTS = { tiles: [
  { id: "web|hrms01|nginx", tier: "web", name: "nginx · hrms01", engine: "nginx", agent_name: "hrms01", detail: "default",
    avg_ms: null, p95_ms: null, throughput: 1, throughput_unit: "rps", error_pct: 0, health: "ok", series: [] }] };
const MAP = { nodes: [{ id: "clients", kind: "clients", label: "Clients", sub: "" },
  { id: "web|hrms01|nginx", kind: "web", label: "nginx", sub: "hrms01", health: "ok", component: "web|hrms01|nginx" }],
edges: [{ from: "clients", to: "web|hrms01|nginx", rps: 1, p95_ms: 20 }] };
const SLOS = [{ id: 1, name: "HRMS availability", kind: "availability", site: "default", path_pattern: "/api/notifications/*",
  target_pct: 99.9, window_days: 30, current_pct: 99.5, budget_left_pct: 10, burn_1h: 2, burn_6h: 1.2, state: "ticket",
  events: 1000, bad_events: 5 }];

function mockApi({ engineService = null } = {}) {
  api.get.mockImplementation((url, cfg) => {
    const p = cfg?.params || {};
    switch (url) {
      case "/apm/filters": return ok({ agents: ["hrms01"], sites: ["default"], web_servers: [] });
      case "/apm/regions": return ok(REGIONS);
      case "/apm/overview": return ok(p.region ? { ...OVERVIEW, region: { key: p.region, label: "India", has_data: true,
        note: "Region figures are weighted estimates from the request samples." } } : OVERVIEW);
      case "/apm/components": return ok(COMPONENTS);
      case "/apm/slow-queries": return ok({ engines: [], sources: [] });
      case "/apm/alerts": return ok([]);
      case "/apm/requests": return ok({ requests: [HRMS], total: 1, distinct_ips: 1, clients: [] });
      case "/apm/request": return ok(HRMS_DETAIL);
      case "/apm/setup": return ok(SETUP);
      case "/apm/service-map": return ok(MAP);
      case "/apm/slos": return ok(SLOS);
      case "/apm/transactions": return ok({ transactions: [], discovered: [] });
      case "/apm/capacity": return ok({ rows: [] });
      case "/apm/anomalies": return ok({ rows: [] });
      case "/apm/component": return ok({ id: p.id, tier: "web", agent_name: "hrms01", server: "nginx", title: "nginx · hrms01",
        engine_service: engineService, stats: {}, series: { buckets: [] }, routes: [], upstreams: [], appservers: [],
        sources: [{ agent_name: "hrms01", kind: "web", engine: "nginx", name: "/var/log/nginx/access.log", status: "no_timing", hint: "h" }] });
      default:
        if (/\/evidence$/.test(url)) return ok({ components: { [p.component]: { lines: [], missing: [], note: "No log lines.", reason: null } } });
        return ok({});
    }
  });
}

let loc = null;
function Loc() { loc = useLocation(); return null; }
const q = () => new URLSearchParams(loc.search);
const renderAt = (path) => render(<MemoryRouter initialEntries={[path]}>
  <Routes><Route path="/app/apm" element={<><ApmPage /><Loc /></>} /><Route path="*" element={<Loc />} /></Routes>
</MemoryRouter>);

beforeEach(() => { jest.clearAllMocks(); });

test("customer's untimed request: every tier drawn, 'timing not logged' (never 0 ms), fix links to the setup guide", async () => {
  mockApi();
  renderAt("/app/apm?tab=requests");
  const row = (await screen.findAllByRole("row", { name: /unread-count/ }))[0];
  expect(within(row).getByText("not timed")).toBeInTheDocument();
  fireEvent.click(row);
  expect(q().get("req")).toBe("web:41");
  const page = await screen.findByRole("dialog", { name: "GET /api/notifications/unread-count" });
  expect(within(page).getAllByRole("button", { name: /Open .* page/ })).toHaveLength(6);
  expect(within(page).getByRole("button", { name: /^Web server: not timed, reached, not timed/ })).toBeInTheDocument();
  expect(within(page).getByRole("button", { name: /^Database: 40 ms, done/ })).toBeInTheDocument();
  expect(within(page).getByRole("button", { name: /^WAF gateway: n\/a, skipped/ })).toBeInTheDocument();
  expect(within(page).getByTestId("apm-total")).toHaveTextContent("timing not logged (≥ 40 ms measured)");
  expect(within(page).getByTestId("apm-flow-total")).toHaveTextContent("response 304 · timing not logged");
  expect(page.textContent).not.toMatch(/0 ms total/);
  expect(within(page).getAllByText(/no upstream recorded/).length).toBeGreaterThan(0);
  expect(within(page).getByRole("link", { name: "Add the timing fields to its log format →" }))
    .toHaveAttribute("href", `/app/apm?tab=setup&setup=${WEB_FIX}`);

  // hop page: reached-not-timed callout with its fix
  fireEvent.click(within(page).getByRole("button", { name: /^Web server: / }));
  expect(q().get("hop")).toBe("web");
  const hop = await screen.findByRole("dialog", { name: /^Web server · nginx · hrms01/ });
  expect(within(hop).getByText("Reached, not timed")).toBeInTheDocument();
  expect(within(hop).getByText(/no nginx health record yet/)).toBeInTheDocument();    // no dead engine link
  const fix = within(hop).getByRole("link", { name: "Add $request_time to the log format →" });
  expect(fix).toHaveAttribute("href", `/app/apm?tab=setup&setup=${WEB_FIX}`);

  // → the setup guide, opened at that log's card, with copy buttons
  fireEvent.click(fix);
  await waitFor(() => expect(q().get("tab")).toBe("setup"));
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  const card = await screen.findByText("nginx · hrms01", { selector: ".t" });
  const details = card.closest("details");
  expect(details).toHaveAttribute("id", WEB_FIX);
  expect(details.open).toBe(true);
  expect(within(details).getByText("Where: /etc/nginx/nginx.conf → http { }")).toBeInTheDocument();
  expect(within(details).getAllByLabelText("missing")).toHaveLength(2);
  document.execCommand = jest.fn(() => true);                    // plain-HTTP console: no navigator.clipboard
  fireEvent.click(within(details).getByRole("button", { name: "Copy 4 · Validate and reload" }));
  expect(await within(details).findByText("Copied")).toBeInTheDocument();
  expect(document.execCommand).toHaveBeenCalledWith("copy");
});

test("deep link to a hop opens it; Esc closes one level and updates the address", async () => {
  mockApi();
  renderAt("/app/apm?tab=requests&req=web%3A41&hop=db");
  expect(await screen.findByRole("dialog", { name: /^Database · hrms/ })).toBeInTheDocument();
  expect(screen.getAllByRole("dialog")).toHaveLength(2);
  fireEvent.keyDown(window, { key: "Escape" });
  await waitFor(() => expect(q().get("hop")).toBeNull());
  expect(q().get("req")).toBe("web:41");
  await waitFor(() => expect(screen.getAllByRole("dialog")).toHaveLength(1));
  fireEvent.keyDown(window, { key: "Escape" });
  await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  expect(q().get("req")).toBeNull();
});

test("component tile → full view in the address; engine link only with a health record, else an explanation", async () => {
  mockApi({ engineService: "nginx-hrms" });
  renderAt("/app/apm");
  fireEvent.click(await screen.findByRole("button", { name: /nginx · hrms01:/ }));
  expect(q().get("comp")).toBe("web|hrms01|nginx");
  const view = await screen.findByRole("dialog", { name: "nginx · hrms01" });
  expect(within(view).getByRole("link", { name: /nginx health page/ }))
    .toHaveAttribute("href", "/app/db-health?agent=hrms01&engine=nginx&service=nginx-hrms");
  expect(within(view).getByRole("link", { name: /Setup guide for this log/ }))
    .toHaveAttribute("href", `/app/apm?tab=setup&setup=${WEB_FIX}`);
});

test("component without a web-server health record says what to start instead of a dead link", async () => {
  mockApi({ engineService: null });
  renderAt("/app/apm?comp=web%7Chrms01%7Cnginx");
  const view = await screen.findByRole("dialog", { name: "nginx · hrms01" });
  expect(within(view).queryByRole("link", { name: /health page/ })).not.toBeInTheDocument();
  expect(within(view).getByText(/no nginx health record for hrms01 yet/)).toBeInTheDocument();
});

test("service map node → its component page", async () => {
  mockApi();
  renderAt("/app/apm?tab=map");
  fireEvent.click(await screen.findByRole("button", { name: /^nginx hrms01/ }));
  fireEvent.click(screen.getByRole("button", { name: /component →/ }));
  expect(q().get("comp")).toBe("web|hrms01|nginx");
  expect(await screen.findByRole("dialog", { name: "nginx · hrms01" })).toBeInTheDocument();
});

test("SLO row → the failed requests behind it", async () => {
  mockApi();
  renderAt("/app/apm?tab=slo");
  fireEvent.click(await screen.findByRole("button", { name: "Failed requests →" }));
  await waitFor(() => expect(q().get("tab")).toBe("requests"));
  expect(q().get("site")).toBe("default");
  await waitFor(() => expect(api.get).toHaveBeenCalledWith("/apm/requests", expect.objectContaining({
    params: expect.objectContaining({ q: "/api/notifications", status: "5xx", site: "default", mode: "completed" }) })));
});

test("region filter: header select and the comparison table drive overview and requests", async () => {
  mockApi();
  renderAt("/app/apm");
  const table = (await screen.findByText("Response time by client region")).closest(".cs-card");
  expect(await within(table).findByRole("row", { name: /^India 7/ })).toBeInTheDocument();
  expect(within(table).getByText("2.40 s")).toBeInTheDocument();              // Europe p95
  fireEvent.click(within(table).getByRole("row", { name: /Europe/ }));
  expect(q().get("region")).toBe("g:europe");
  await waitFor(() => expect(api.get).toHaveBeenCalledWith("/apm/overview", expect.objectContaining({
    params: expect.objectContaining({ region: "g:europe" }) })));
  expect(await screen.findByTestId("apm-region-banner")).toHaveTextContent("Region: Europe");
  fireEvent.change(screen.getByLabelText("Client region"), { target: { value: "c:IN" } });
  expect(q().get("region")).toBe("c:IN");
  fireEvent.click(screen.getByRole("tab", { name: /Request flow/ }));
  await waitFor(() => expect(api.get).toHaveBeenCalledWith("/apm/requests", expect.objectContaining({
    params: expect.objectContaining({ region: "c:IN" }) })));
  expect(q().get("region")).toBe("c:IN");
});

test("overview hint links to the exact setup card", async () => {
  mockApi();
  renderAt("/app/apm");
  const link = await screen.findByRole("link", { name: /Step-by-step setup guide/ });
  expect(link).toHaveAttribute("href", `/app/apm?tab=setup&setup=${WEB_FIX}`);
  fireEvent.click(link);
  await waitFor(() => expect(q().get("setup")).toBe(WEB_FIX));
});

test("setup reference: OS family switch", async () => {
  mockApi();
  renderAt("/app/apm?tab=setup&setup=setup-ref-waf");
  const ref = await screen.findByText("All components");
  const card = ref.closest(".cs-card");
  expect(within(card).getByText("1 · Install")).toBeInTheDocument();
  fireEvent.click(within(card).getByRole("button", { name: "Windows" }));
  expect(within(card).getByText("1 · Install (Windows)")).toBeInTheDocument();
  expect(document.getElementById("setup-ref-waf").open).toBe(true);
});
