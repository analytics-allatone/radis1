import React from "react";
import { render, screen, fireEvent, within, waitFor } from "@testing-library/react";
import "@testing-library/jest-dom";
import { MemoryRouter } from "react-router-dom";

import api from "../api/api";
import ApmComponentView from "./ApmComponentView";
import ClientIp from "./ClientIp";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), patch: jest.fn(), delete: jest.fn() } }));

const ok = (data, message) => Promise.resolve({ data: { data, message } });
const B = ["2026-11-24T06:00:00+00:00", "2026-11-24T06:01:00+00:00", "2026-11-24T06:02:00+00:00"];
const comp = (over = {}) => ({
  id: "web|aryanfood|apache", tier: "web", agent_name: "aryanfood", server: "apache", title: "Apache httpd · aryanfood", window_hours: 24,
  stats: { requests: 1160, rps: 0.59, avg_total_ms: 119, avg_own_ms: 119, p95_ms: 1500, apdex: 0.92, error_pct: 0.5, client_error_pct: 2, errors_5xx: 6, errors_4xx: 23 },
  series: { buckets: B, step_seconds: 60, rps: [0.5, 2, 0], count: [30, 120, 0], avg: [100, 300, null], p95: [200, 900, null], cpu: [12, 71.5, null], mem: [40, 41, null] },
  host: { cpu_avg: 41.8, cpu_max: 71.5, mem_avg: 40.5, mem_max: 41, cpu_count: 4, memory_total_mb: 16384, memory_used_mb: 6700, samples: 2, note: null },
  range: { selected: false }, routes: [{ site: "erp.example.com", method: "GET", route: "/forms/lservlet", count: 900, avg_ms: 55, upstream_avg_ms: null, p95_ms: 100, error_pct: 0 },
    { site: "erp.example.com", method: "GET", route: "/orders/{n}/lines", count: 40, avg_ms: 400, upstream_avg_ms: null, p95_ms: 900, error_pct: 1 }],
  upstreams: [], appservers: [], sources: [], ...over,
});
const reqs = { total: 1, distinct_ips: 1, clients: [], requests: [{ key: "web:77", client_ip: "203.0.113.9", method: "GET", path: "/forms/lservlet", site: "erp.example.com",
  status: 200, ts: "2026-11-24T06:01:10+00:00", web: { server: "apache", agent_name: "aryanfood", rt_ms: 120 } }] };

let calls;
function wire({ component = comp(), block = null } = {}) {
  calls = [];
  api.get.mockImplementation((url, cfg) => {
    calls.push([url, cfg?.params || {}]);
    if (url === "/apm/component") return ok(typeof component === "function" ? component(cfg.params) : component);
    if (url === "/apm/requests") return ok(reqs);
    if (url === "/apm/setup") return ok({ components: [] });
    if (url === "/apm/client-block") return ok(block);
    return ok({});
  });
}
const last = (url) => calls.filter(([u]) => u === url).pop()[1];
const view = (props = {}) => render(<MemoryRouter><ApmComponentView id="web|aryanfood|apache" hours={24} onClose={() => {}} {...props} /></MemoryRouter>);
beforeEach(() => jest.clearAllMocks());

test("a component page has the four charts: requests per second, response time, the machine's CPU and its memory", async () => {
  wire();
  view();
  const card = await screen.findByTestId("comp-charts");
  expect(within(card).getByText(/^Requests per second - one point per minute/)).toBeInTheDocument();
  expect(within(card).getByText(/^Response time/)).toBeInTheDocument();
  expect(within(card).getByText(/^CPU of the machine aryanfood \(4 CPUs\)/)).toBeInTheDocument();
  expect(within(card).getByText(/^Memory of the machine aryanfood \(16\.0 GB\)/)).toBeInTheDocument();
  expect(within(card).getByText(/whole machine/)).toBeInTheDocument();
  // the keyboard list of the first chart carries the values per minute
  const pickRps = screen.getByRole("combobox", { name: "Requests per second: time" });
  expect(within(pickRps).getAllByRole("option")[2]).toHaveTextContent("2.0/s");
  const tiles = screen.getByTestId("comp-tiles");
  expect(within(tiles).getByText("Machine CPU avg / max").nextSibling).toHaveTextContent("42 % / 72 %");
  expect(within(tiles).getByText("Memory used now").nextSibling).toHaveTextContent("6.5 GB of 16.0 GB");
});

test("a machine without samples says so instead of drawing a flat line", async () => {
  wire({ component: comp({ series: { ...comp().series, cpu: [null, null, null], mem: [null, null, null] },
    host: { cpu_avg: null, mem_avg: null, samples: 0, note: "The agent on aryanfood sent no CPU / memory samples in this time." } }) });
  view();
  const tiles = await screen.findByTestId("comp-tiles");
  expect(within(tiles).getByText("Machine CPU avg / max").nextSibling).toHaveTextContent("no samples");
  expect(screen.getByText(/sent no CPU \/ memory samples in this time/)).toBeInTheDocument();
});

test("a click on a point of ANY chart selects that time for the whole page, and Back returns to the period", async () => {
  wire({ component: (p) => comp(p.from ? { stats: { ...comp().stats, requests: 120 }, range: { selected: true, from: p.from, to: p.to } } : {}) });
  view();
  await screen.findByTestId("comp-charts");
  // the CPU chart is used here: every chart selects the same way
  fireEvent.change(screen.getByRole("combobox", { name: /^CPU of the machine aryanfood.*: time$/ }), { target: { value: "1" } });
  await waitFor(() => expect(last("/apm/component")).toMatchObject({ id: "web|aryanfood|apache", from: "2026-11-24T06:01:00.000Z", to: "2026-11-24T06:02:00.000Z" }));
  expect(await screen.findByTestId("comp-sel")).toHaveTextContent(/Everything on this page is of/);
  // the request list under the charts is asked for the same minute
  await waitFor(() => expect(last("/apm/requests")).toMatchObject({ from: "2026-11-24T06:01:00.000Z", to: "2026-11-24T06:02:00.000Z", agent: "aryanfood", web: "aryanfood|apache" }));
  await waitFor(() => expect(within(screen.getByTestId("comp-tiles")).getByText("Requests").nextSibling).toHaveTextContent("120"));
  fireEvent.click(within(screen.getByTestId("comp-sel")).getByRole("button", { name: "Back to the last 24 h" }));
  await waitFor(() => expect(last("/apm/component").from).toBeUndefined());
  await waitFor(() => expect(last("/apm/requests").from).toBeUndefined());
  expect(screen.queryByTestId("comp-sel")).toBeNull();
});

test("the tiles filter the request list: 5xx, 4xx, slowest, all - and a route shows its requests", async () => {
  wire();
  view();
  const tiles = await screen.findByTestId("comp-tiles");
  await waitFor(() => expect(last("/apm/requests")).toMatchObject({ agent: "aryanfood", web: "aryanfood|apache", mode: "completed" }));
  expect(last("/apm/requests").status).toBeUndefined();
  fireEvent.click(within(tiles).getByRole("button", { name: /^5xx/ }));
  await waitFor(() => expect(last("/apm/requests").status).toBe("5xx"));
  expect(within(tiles).getByRole("button", { name: /^5xx/ })).toHaveAttribute("aria-pressed", "true");
  expect(screen.getByRole("heading", { name: /Requests of this web server/ })).toHaveTextContent("requests that ended with a 5xx error");
  fireEvent.click(within(tiles).getByRole("button", { name: /^4xx/ }));
  await waitFor(() => expect(last("/apm/requests").status).toBe("4xx"));
  fireEvent.click(within(tiles).getByRole("button", { name: /^Avg total/ }));
  await waitFor(() => expect(last("/apm/requests")).toMatchObject({ order: "slowest" }));
  expect(last("/apm/requests").status).toBeUndefined();
  // a route with a number in it is searched by the part before the number
  fireEvent.click(screen.getByText("GET /orders/{n}/lines"));
  await waitFor(() => expect(last("/apm/requests").q).toBe("/orders/"));
  fireEvent.click(screen.getByRole("button", { name: "Show all requests" }));
  await waitFor(() => expect(last("/apm/requests").q).toBeUndefined());
  expect(within(tiles).getByRole("button", { name: /^Requests/ })).toHaveAttribute("aria-pressed", "true");
});

test("a request of the list opens its page above the component page", async () => {
  wire();
  const open = jest.fn();
  view({ onOpenRequest: open });
  const row = (await screen.findByText("GET /forms/lservlet", { selector: "code.apm-ellipsis" })).closest("tr");
  fireEvent.click(row);
  expect(open).toHaveBeenCalledWith("web:77");
});

// ── block a client address ───────────────────────────────────────────────────
const state = (over = {}) => ({ ip: "203.0.113.9", private: false, window_hours: 24, blocked: false, block: null, denied_on_sites: [], own_machines: [],
  seen_by: { web: [{ agent_name: "aryanfood", server: "apache", requests: 14, last_at: B[1] }], gateway_requests: 0 }, waf_sites: 2, ...over });

test("a click on the client IP opens the block box; the row under it is not opened; Block sends what was chosen", async () => {
  wire({ block: state() });
  const rowClick = jest.fn();
  api.post.mockImplementation(() => ok({ blocked: true }, "203.0.113.9 blocked on the blocklist and 2 site(s)"));
  render(<table><tbody><tr onClick={rowClick}><td><ClientIp r={{ client_ip: "203.0.113.9", method: "GET", path: "/forms/lservlet" }} /></td></tr></tbody></table>);
  fireEvent.click(screen.getByRole("button", { name: "203.0.113.9: block this address" }));
  const box = await screen.findByRole("dialog", { name: /Block the address/ });
  expect(rowClick).not.toHaveBeenCalled();
  expect(api.post).not.toHaveBeenCalled();                       // opening the box blocks nothing
  expect(await within(box).findByTestId("block-seen")).toHaveTextContent("14 sampled request(s) in the apache log of aryanfood");
  expect(within(box).getByText(/WebLogic itself is not changed/)).toBeInTheDocument();
  expect(within(box).getByRole("radio", { name: /web server machine\(s\) that saw it: aryanfood/ })).toBeChecked();
  fireEvent.change(within(box).getByRole("combobox", { name: "For how long" }), { target: { value: "168" } });
  fireEvent.click(within(box).getByRole("button", { name: "Block this address" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/response/block", { ip: "203.0.113.9", reason: "APM: GET /forms/lservlet", deny_on_sites: true,
    direction: "inbound", scope: "agents", scope_agents: ["aryanfood"], expires_hours: 168 }, expect.anything()));
  expect(await within(box).findByText(/blocked on the blocklist and 2 site/)).toBeInTheDocument();
  expect(rowClick).not.toHaveBeenCalled();
  fireEvent.click(within(box).getByRole("button", { name: "Close" }));
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(rowClick).not.toHaveBeenCalled();
});

test("an address of our own machine needs a tick before it can be blocked; with no place chosen Block is off", async () => {
  wire({ block: state({ ip: "10.0.0.5", private: true, own_machines: [{ agent_name: "wls01", host_name: "wls01.local" }], seen_by: { web: [], gateway_requests: 0 }, waf_sites: 0 }) });
  render(<ClientIp r={{ client_ip: "10.0.0.5" }} />);
  fireEvent.click(screen.getByRole("button", { name: "10.0.0.5: block this address" }));
  const box = await screen.findByRole("dialog");
  expect(await within(box).findByTestId("block-own")).toHaveTextContent("wls01.local");
  const go = within(box).getByRole("button", { name: "Block this address" });
  expect(go).toBeDisabled();                                      // no site, nobody saw it -> no place chosen
  expect(within(box).getByText("Choose at least one place.")).toBeInTheDocument();
  fireEvent.click(within(box).getByRole("radio", { name: "Firewall of every machine with an agent" }));
  expect(go).toBeDisabled();                                      // still needs the tick
  fireEvent.click(within(box).getByRole("checkbox", { name: /I have read the warning/ }));
  expect(go).toBeEnabled();
});

test("a blocked address shows who blocked it and can be released; the web server's own address has no block option", async () => {
  wire({ block: state({ blocked: true, block: { ip: "203.0.113.9", reason: "scan", created_by: "soc@example.com", scope: "all", scope_agents: [], expires_at: null },
    denied_on_sites: [{ site_id: 1, hostname: "erp.example.com" }] }) });
  api.post.mockImplementation(() => ok({ blocked: false }, "203.0.113.9 released"));
  const { unmount } = render(<ClientIp r={{ client_ip: "203.0.113.9" }} />);
  fireEvent.click(screen.getByRole("button", { name: "203.0.113.9: block this address" }));
  const st = await screen.findByTestId("block-state");
  expect(st).toHaveTextContent("By soc@example.com - scan; firewall rule on every machine with an agent; until released");
  expect(st).toHaveTextContent("Denied on the site(s) erp.example.com");
  fireEvent.click(within(st).getByRole("button", { name: "Release the block" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/response/unblock", { ip: "203.0.113.9" }, expect.anything()));
  unmount();
  render(<ClientIp r={{ client_ip: "127.0.0.1", client_note: "Tick WebLogic Plug-In Enabled" }} />);
  expect(screen.queryByRole("button")).toBeNull();
});
