/**
 * Backends panel of a hostname (v8.9): origin health per gateway, share and 5xx, shared
 * backend group link, the pool editor posting health + per-origin limits, and the
 * gateway Test button (queue → poll → result).
 */
import React from "react";
import { act, render, screen, fireEvent, waitFor, within } from "@testing-library/react";

import WafBackends, { describeServer } from "./WafBackends";
import api from "../api/api";

jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), patch: jest.fn(), put: jest.fn(), delete: jest.fn() },
}));
jest.mock("../utils/clipboard", () => ({ copyText: jest.fn(() => Promise.resolve(true)) }));

const ok = (data, message = "ok") => Promise.resolve({ data: { status: "success", data, message } });
const SITE = { id: 1, name: "Net Banking", hostname: "netbanking.bank.in" };
const SRV = (url, over) => ({ url, scheme: "http", host: url.split("//")[1].split(":")[0], port: 8080, is_ip: true, weight: 1, backup: false, enabled: true,
  state: "up", probes: [], down_on: [], up_on: ["gw-a"], probe_latency_ms: 4, requests_5m: 0, errors_5xx_5m: 0, error_rate_pct: null, share_pct: null, ...over });
const DATA = {
  site: SITE, hostnames: ["netbanking.bank.in", "www.netbanking.bank.in"], default_pool_id: 1,
  pools: [
    { id: 1, name: "default", is_default: true, scheme: "http", lb_method: "round_robin", lb_label: "round robin (weighted)", host_header: "client",
      servers: [SRV("http://10.0.0.5:8080", { weight: 3, requests_5m: 90, share_pct: 90, error_rate_pct: 2.2, avg_upstream_ms: 15 }),
        SRV("http://10.0.0.6:8080", { state: "partial", down_on: ["gw-a"], up_on: ["gw-b"], requests_5m: 10, share_pct: 10, backup: true,
          probes: [{ gateway: "gw-a", up: false, error: "HTTP 503 (expected 200-399)" }, { gateway: "gw-b", up: true, status: 200 }] })],
      own: { servers: [], lb_method: "round_robin", health: { enabled: false } }, backend_group_id: null, backend_group: null, upstream: "s1_p1",
      health: { enabled: true, path: "/health", interval_s: 10, timeout_s: 3, expected: "200-399", rise: 2, fall: 3, host: null },
      failover_order: ["http://10.0.0.5:8080 (weight 3)", "then, when every primary is down: http://10.0.0.6:8080"], used_by_routes: [],
      max_fails: 3, fail_timeout_s: 30, connect_timeout_s: 5, read_timeout_s: 60 },
    { id: 2, name: "api", is_default: false, scheme: "http", lb_method: "sticky_cookie", lb_label: "sticky by cookie", host_header: "client",
      servers: [SRV("http://10.0.0.7:9000", { state: "unknown", up_on: [] })], own: { servers: [], lb_method: "sticky_cookie", health: { enabled: false } },
      backend_group_id: 4, backend_group: "core-api", upstream: "bg4", health: { enabled: false }, failover_order: [], used_by_routes: [{ id: 10, name: "API", canary: false }],
      max_fails: 3, fail_timeout_s: 30, connect_timeout_s: 5, read_timeout_s: 60 }],
  routes: [{ id: 10, name: "API", enabled: true, position: 10, match: { path_prefix: "/api/" }, action: "forward", pool_id: 2, options: {} }],
  backend_groups: [{ id: 4, name: "core-api", lb_method: "sticky_cookie", servers: 1, used_by: [] }],
  gateways: [{ id: 1, name: "gw-a", status: "online", supports: { commands: true } }], probing_gateways: ["gw-a"],
  lb_methods: [{ id: "round_robin", label: "round robin (weighted)" }, { id: "least_conn", label: "least connections" }, { id: "ip_hash", label: "sticky by client IP" },
    { id: "sticky_cookie", label: "sticky by cookie" }, { id: "random", label: "random" }],
  hints: [],
};
const GROUPS = [{ id: 4, name: "core-api", lb_label: "sticky by cookie", health: { enabled: false }, used_by: [{ hostname: "netbanking.bank.in", pool: "api" }],
  servers: [SRV("http://10.0.0.7:9000", { state: "unknown", up_on: [] })], description: "" }];

beforeEach(() => {
  jest.clearAllMocks();
  api.get.mockImplementation((url) => (url === "/waf/backend-groups" ? ok(GROUPS) : ok(DATA)));
});

test("describeServer", () => {
  expect(describeServer({ weight: 2, backup: true, enabled: false, max_fails: 5, fail_timeout_s: 10, is_ip: false })).toBe("weight 2 · backup · down (disabled) · 5 fails / 10 s · DNS name");
});

test("shows origins with live health per gateway, share, 5xx, failover order and the shared group link", async () => {
  render(<WafBackends site={SITE} onClose={() => {}} />);
  expect(await screen.findByText("http://10.0.0.5:8080")).toBeInTheDocument();
  const rowOf = (text) => screen.getAllByRole("row").find((r) => within(r).queryByText(text));
  const row = rowOf("http://10.0.0.5:8080");
  expect(within(row).getByText("up")).toBeInTheDocument();
  expect(within(row).getByText("90%")).toBeInTheDocument();
  expect(within(row).getByText("2.2%")).toBeInTheDocument();
  const row2 = rowOf("http://10.0.0.6:8080");
  expect(within(row2).getByText("partly down")).toBeInTheDocument();
  expect(within(row2).getByText("down on gw-a")).toBeInTheDocument();
  expect(within(row2).getByText(/gw-a: HTTP 503/)).toBeInTheDocument();
  expect(screen.getByText(/Failover order:.*then, when every primary is down/)).toBeInTheDocument();
  expect(screen.getAllByText(/shared: core-api/).length).toBeGreaterThan(0);
  expect(screen.getByText(/health \/health/)).toBeInTheDocument();
  expect(screen.getByText("Backends of this domain")).toBeInTheDocument();
  expect(screen.getByText(/also serves www.netbanking.bank.in/)).toBeInTheDocument();
  expect(screen.getByText("1. API")).toBeInTheDocument();
});

test("editing the domain's backends posts origins with per-origin limits, method and the health check", async () => {
  api.patch.mockReturnValue(ok({}));
  render(<WafBackends site={SITE} onClose={() => {}} />);
  await screen.findByText("http://10.0.0.5:8080");
  fireEvent.click(screen.getAllByRole("button", { name: /Edit/ })[0]);
  const form = screen.getByRole("form", { name: "Edit pool default" });
  fireEvent.change(within(form).getByLabelText("Backend 1"), { target: { value: "http://10.0.0.5:8080" } });
  fireEvent.click(within(form).getByRole("button", { name: /Add origin/ }));
  fireEvent.change(within(form).getByLabelText("Backend 2"), { target: { value: "https://app02.bank.local:8443" } });
  fireEvent.change(within(form).getByLabelText("Weight 2"), { target: { value: "2" } });
  fireEvent.change(within(form).getByLabelText("Max fails 2"), { target: { value: "5" } });
  fireEvent.change(within(form).getByLabelText("Fail timeout 2"), { target: { value: "10" } });
  fireEvent.change(within(form).getByLabelText("Load balancing"), { target: { value: "least_conn" } });
  expect(within(form).getByLabelText("enabled")).toBeChecked();                   // health check already on
  fireEvent.change(within(form).getByLabelText("Path"), { target: { value: "/ping" } });
  fireEvent.change(within(form).getByLabelText("Expected status"), { target: { value: "200" } });
  fireEvent.click(within(form).getByRole("button", { name: "Save pool" }));
  await waitFor(() => expect(api.patch).toHaveBeenCalledWith("/waf/pools/1", expect.objectContaining({
    lb_method: "least_conn", backend_group_id: 0,
    servers: [expect.objectContaining({ url: "http://10.0.0.5:8080", weight: 3, enabled: true }),
      expect.objectContaining({ url: "https://app02.bank.local:8443", weight: 2, backup: true, max_fails: 5, fail_timeout_s: 10 })],
    health: expect.objectContaining({ enabled: true, path: "/ping", expected: "200", interval_s: 10, host: null }) }), expect.anything()));
});

test("linking a pool to a shared group hides the origin fields and posts backend_group_id", async () => {
  api.patch.mockReturnValue(ok({}));
  render(<WafBackends site={SITE} onClose={() => {}} />);
  await screen.findByText("http://10.0.0.5:8080");
  fireEvent.click(screen.getAllByRole("button", { name: /Edit/ })[0]);
  const form = screen.getByRole("form", { name: "Edit pool default" });
  fireEvent.change(within(form).getByLabelText("Use a shared backend group"), { target: { value: "4" } });
  expect(within(form).queryByLabelText("Backend 1")).toBeNull();
  fireEvent.click(within(form).getByRole("button", { name: "Save pool" }));
  await waitFor(() => expect(api.patch).toHaveBeenCalledWith("/waf/pools/1", expect.objectContaining({ backend_group_id: 4 }), expect.anything()));
});

test("gateway fetch: queues the request and shows the origin that answered", async () => {
  jest.useFakeTimers();
  api.post.mockReturnValue(ok({ command: { id: "c7" }, gateway: { id: 1, name: "gw-a" }, host: "netbanking.bank.in" }, "gw-a fetches it"));
  let polls = 0;
  api.get.mockImplementation((url) => {
    if (url === "/waf/backend-groups") return ok(GROUPS);
    if (url.startsWith("/waf/admin/nodes/1/commands")) {
      polls += 1;
      return ok({ pending: polls < 2 ? [{ id: "c7" }] : [], results: polls < 2 ? [] : [{ id: "c7", cmd: "fetch", ok: true, output: "HTTP 200 in 12 ms via 10.0.0.5:8080",
        result: { status: 200, upstream: "10.0.0.5:8080", upstream_status: "200", urt: "0.011", route: "default", ms: 12, body_head: "<html>" } }] });
    }
    return ok(DATA);
  });
  render(<WafBackends site={SITE} onClose={() => {}} />);
  await screen.findByText("http://10.0.0.5:8080");
  const form = screen.getByRole("form", { name: "Test through a gateway" });
  fireEvent.change(within(form).getByLabelText("Path"), { target: { value: "/login" } });
  fireEvent.click(within(form).getByRole("button", { name: "Fetch through gateway" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/sites/1/backends/test", { path: "/login", host: "netbanking.bank.in", gateway_id: null }, expect.anything()));
  expect(await screen.findByText(/Waiting for gw-a/)).toBeInTheDocument();
  await act(async () => { jest.advanceTimersByTime(3100); });
  await act(async () => { jest.advanceTimersByTime(3100); });
  expect(await screen.findByText("10.0.0.5:8080 (HTTP 200, 0.011 s)")).toBeInTheDocument();
  expect(screen.getByText("reached")).toBeInTheDocument();
  jest.useRealTimers();
});
