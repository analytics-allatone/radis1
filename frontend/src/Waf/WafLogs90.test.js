/**
 * WAF v9.0: WAF → Logs container output view, Live tail, filters kept in the address;
 * WAF → Gateways "Logs" button and the last outage line.
 */
import React from "react";
import { act, render, screen, fireEvent, waitFor, within } from "@testing-library/react";
import { MemoryRouter, useLocation } from "react-router-dom";

import WafLogsTab, { timeSpan, LIVE_MS } from "./WafLogs";
import WafGatewaysTab, { fmtDuration } from "./WafGateways";
import api from "../api/api";

jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), patch: jest.fn(), put: jest.fn(), delete: jest.fn() },
}));
jest.mock("../utils/clipboard", () => ({ copyText: jest.fn(() => Promise.resolve(true)) }));

const ok = (data) => Promise.resolve({ data: { status: "success", data, message: "ok" } });
let where = "";
function Where() { const l = useLocation(); where = l.search; return null; }
const inRouter = (ui, url = "/waf?tab=logs") => render(<MemoryRouter initialEntries={[url]}>{ui}<Where /></MemoryRouter>);

const PAUSED = { id: 41, ts: "2026-11-01T00:00:05Z", gateway_id: 1, gateway: "gw-a", kind: "container", level: "warn", count: 13680,
  message: "upload paused 5 s: /logs: HTTP 0 timed out; buffered events=0 rollups=0 logs=0",
  detail: { first_ts: "2026-11-01T00:00:05Z", last_ts: "2026-11-01T19:00:00Z", source: "agent", last: "upload paused 5 s … logs=221" } };
const FAILED = { id: 40, ts: "2026-11-01T00:00:00Z", gateway_id: 1, gateway: "gw-a", kind: "container", level: "error", count: 1,
  message: "bundle request failed: RADIS unreachable: timed out", detail: { first_ts: "2026-11-01T00:00:00Z", last_ts: "2026-11-01T00:00:00Z" } };
const OUTAGE = { id: 42, ts: "2026-11-01T19:00:01Z", gateway_id: 1, gateway: "gw-a", kind: "connectivity", level: "error", count: 1,
  message: "RADIS was unreachable from 2026-11-01T00:00:00Z to 2026-11-01T19:00:00Z (19 h 0 min; 6840 attempt(s): 4560 timeout, 2280 no route to host)",
  detail: { cause: "timeout", errors: { timeout: 4560, no_route: 2280 }, diagnosis: "the gateway host's firewall drops the container's outbound traffic",
    fix: "on the gateway host run `sudo bash waf-firewall.sh apply`" } };
const page = (items) => ({ total: items.length, page: 1, page_size: 50, by_level: { warn: 13680, error: 2 }, by_kind: { container: 13681 },
  gateways: [{ id: 1, name: "gw-a" }, { id: 2, name: "gw-b" }], items });

beforeEach(() => { jest.clearAllMocks(); where = ""; });
afterEach(() => { jest.useRealTimers(); });

describe("WAF → Logs v9.0", () => {
  test("container output: monospace lines oldest first, ×count, first – last time, filters in the address", async () => {
    api.get.mockImplementation(() => ok(page([PAUSED, FAILED])));            // newest first from the API
    inRouter(<WafLogsTab />, "/waf?tab=logs&lview=container&lgw=1");
    const box = await screen.findByRole("log", { name: "Container output" });
    expect(api.get).toHaveBeenCalledWith("/waf/gateway-logs", { params: expect.objectContaining(
      { kind: "container", level: "info", gateway_id: "1", hours: 24, page: 1 }), skipGlobalLoader: true });
    const lines = within(box).getAllByTestId("wlc-line");
    expect(lines).toHaveLength(2);
    expect(lines[0]).toHaveTextContent("bundle request failed");               // chronological like podman logs
    expect(lines[0]).toHaveClass("wlc-error");
    expect(within(lines[1]).getByText("×13,680")).toBeInTheDocument();
    expect(lines[1]).toHaveTextContent(`${timeSpan(PAUSED)}`);
    expect(timeSpan(PAUSED)).toContain("–");
    expect(lines[1]).toHaveTextContent("(latest: upload paused 5 s … logs=221)");
    expect(screen.queryByLabelText("Kind")).toBeNull();                       // the view fixes the kind
    fireEvent.change(screen.getByLabelText("Level"), { target: { value: "error" } });
    await waitFor(() => expect(where).toContain("lclevel=error"));
    expect(api.get).toHaveBeenLastCalledWith("/waf/gateway-logs", { params: expect.objectContaining({ kind: "container", level: "error" }),
      skipGlobalLoader: true });
    fireEvent.click(screen.getByRole("tab", { name: /All entries/ }));
    await waitFor(() => expect(where).not.toContain("lview=container"));
    expect(await screen.findByLabelText("Kind")).toBeInTheDocument();
  });

  test("connectivity entries show diagnosis and fix; the table filters stay in the address", async () => {
    api.get.mockImplementation(() => ok(page([OUTAGE])));
    inRouter(<WafLogsTab />);
    fireEvent.click(await screen.findByText(/RADIS was unreachable from/));
    expect(screen.getByText(/firewall drops the container's outbound traffic/)).toBeInTheDocument();
    expect(screen.getByText("sudo bash waf-firewall.sh apply", { selector: "code" })).toBeInTheDocument();
    expect(screen.getByText(/4,560 timeout · 2,280 no route/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Kind"), { target: { value: "connectivity" } });
    fireEvent.change(screen.getByLabelText("Gateway"), { target: { value: "2" } });
    fireEvent.change(screen.getByLabelText("Search logs"), { target: { value: "firewall" } });
    fireEvent.click(screen.getByRole("button", { name: "Search" }));
    await waitFor(() => expect(where).toContain("lq=firewall"));
    expect(where).toContain("lkind=connectivity");
    expect(where).toContain("lgw=2");
    await waitFor(() => expect(api.get).toHaveBeenLastCalledWith("/waf/gateway-logs", { params: expect.objectContaining(
      { kind: "connectivity", gateway_id: "2", q: "firewall", level: "warn" }), skipGlobalLoader: true }));
  });

  test("Live with a gateway tails by id every 5 s (late uploads included); without one it refreshes the newest page", async () => {
    jest.useFakeTimers();
    const tails = [{ gateway: { id: 1, name: "gw-a" }, last_id: 40, more: false, items: [FAILED] },
      { gateway: { id: 1, name: "gw-a" }, last_id: 42, more: false, items: [PAUSED, OUTAGE] },
      { gateway: { id: 1, name: "gw-a" }, last_id: 42, more: false, items: [] }];
    let n = 0;
    api.get.mockImplementation((url) => (url.includes("/logs/tail") ? ok(tails[Math.min(n++, 2)]) : ok(page([]))));
    inRouter(<WafLogsTab />, "/waf?tab=logs&lgw=1&lview=container");
    const live = await screen.findByRole("button", { name: /Live/ });
    expect(live).toHaveAttribute("aria-pressed", "false");
    fireEvent.click(live);
    await waitFor(() => expect(where).toContain("llive=1"));
    await screen.findByText(/bundle request failed/);
    expect(api.get).toHaveBeenCalledWith("/waf/gateways/1/logs/tail", { params: { limit: 200, kind: "container", level: "info" }, skipGlobalLoader: true });
    expect(screen.getByRole("status")).toHaveTextContent(/Following gw-a — new entries every 5 s/);
    await act(async () => { jest.advanceTimersByTime(LIVE_MS); });
    await screen.findAllByText(/upload paused 5 s/);
    expect(api.get).toHaveBeenCalledWith("/waf/gateways/1/logs/tail", { params: { limit: 200, after_id: 40, kind: "container", level: "info" },
      skipGlobalLoader: true });
    const lines = within(screen.getByRole("log")).getAllByTestId("wlc-line");
    expect([...lines].map((l) => l.textContent.includes("bundle request failed"))).toEqual([true, false, false]);    // appended, oldest first
    await act(async () => { jest.advanceTimersByTime(LIVE_MS); });
    expect(api.get).toHaveBeenLastCalledWith("/waf/gateways/1/logs/tail", expect.objectContaining({ params: expect.objectContaining({ after_id: 42 }) }));

    // all gateways: the page is refreshed instead
    fireEvent.change(screen.getByLabelText("Gateway"), { target: { value: "" } });
    await waitFor(() => expect(where).not.toContain("lgw="));
    const before = api.get.mock.calls.filter(([u]) => u === "/waf/gateway-logs").length;
    await act(async () => { jest.advanceTimersByTime(LIVE_MS * 2); });
    expect(api.get.mock.calls.filter(([u]) => u === "/waf/gateway-logs").length).toBeGreaterThanOrEqual(before + 2);
    expect(api.get.mock.calls.filter(([u]) => u.includes("/logs/tail")).length).toBe(3);                           // tail stopped
    expect(screen.getByRole("status")).toHaveTextContent(/Pick a gateway to follow its log entry by entry/);
  });

  test("empty container view says what to enable", async () => {
    api.get.mockImplementation(() => ok(page([])));
    inRouter(<WafLogsTab />, "/waf?tab=logs&lview=container");
    expect(await screen.findByText(/Gateways on version 9.0 or later ship everything/)).toBeInTheDocument();
    expect(screen.getByText(/sudo bash update-gateway.sh/)).toBeInTheDocument();
  });
});

describe("WAF → Gateways v9.0", () => {
  const NODE = { id: 1, name: "dmz-waf-01", status: "online", applied_version: "aaa", served_version: "aaa", last_seen: new Date().toISOString(),
    sync_state: "in_sync", last_sync_result: "unchanged", sync_failures: 0, agent_version: "9.0.0", latest_version: "9.0.0", update_available: false,
    events_received: 1, logs_received: 3, stats: {}, token_hint: "abc123", geoip: true, geo: { loaded: true }, nginx_version: "1.24.0", node: {},
    group_id: null,
    connectivity: { outages_24h: 2, current_failure_s: 0, last_outage: { from: "2026-11-01T00:00:00Z", to: new Date(Date.now() - 3600e3).toISOString(),
      duration_s: 68400, attempts: 6840, errors: { timeout: 4560, no_route: 2280 }, cause: "timeout",
      diagnosis: "connections to RADIS time out — the gateway host's firewall drops the container's outbound traffic",
      fix: "on the gateway host run `sudo bash waf-firewall.sh apply` (then `sudo bash waf-firewall.sh status` tests 10.0.0.20:8000)" } } };
  const OFF = { ...NODE, id: 2, name: "dmz-waf-02", status: "offline", connectivity: null, last_seen: "2026-11-01T00:00:00Z" };
  const route = (url) => {
    if (url === "/waf/gateways") return ok([NODE, OFF]);
    if (url === "/waf/gateway-groups") return ok({ groups: [], ungrouped: [] });
    if (url === "/waf/sites") return ok([]);
    if (url === "/waf/config-warnings") return ok({ sites: [], gateways: [], general: [], render_errors: [] });
    return ok({});
  };

  test("last outage line with fix, hint for a node that stopped reporting, Logs opens WAF → Logs filtered", async () => {
    api.get.mockImplementation(route);
    inRouter(<WafGatewaysTab />, "/waf?tab=gateways");
    expect(await screen.findByText("Last outage: 19 h (timeouts) — firewall on gateway host")).toBeInTheDocument();
    expect(screen.getByText(/ended 1 h ago · 6,840 failed attempts · 2 outages in 24 h/)).toBeInTheDocument();
    const fix = screen.getByText(/^fix:/).closest("details");                  // eslint-disable-line testing-library/no-node-access
    expect(within(fix).getAllByText("sudo bash waf-firewall.sh apply", { selector: "code" })).toHaveLength(2);   // summary + full text
    expect(within(fix).getByText("sudo bash waf-firewall.sh status", { selector: "code" })).toBeInTheDocument();
    expect(screen.getByText(/not reporting — if the gateway host is up/)).toBeInTheDocument();
    expect(screen.getAllByText(/Last outage/)).toHaveLength(1);                     // only the node that had one
    fireEvent.click(screen.getByRole("button", { name: "Logs of gateway dmz-waf-01" }));
    await waitFor(() => expect(where).toContain("tab=logs"));
    expect(where).toContain("lgw=1");
  });

  test("durations", () => {
    expect(fmtDuration(45)).toBe("45 s");
    expect(fmtDuration(600)).toBe("10 min");
    expect(fmtDuration(68400)).toBe("19 h");
  });
});
