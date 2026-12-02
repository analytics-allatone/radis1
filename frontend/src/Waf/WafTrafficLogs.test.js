/**
 * WAF v8.8: traffic dashboard, WAF → Logs (gateway logs + admin audit), configuration banners.
 */
import React from "react";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";

import WafTrafficTab, { fmtBytes, fmtMs, trend } from "./WafTraffic";
import WafLogsTab from "./WafLogs";
import WafConfigWarnings from "./WafConfigWarnings";
import api from "../api/api";

jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), patch: jest.fn(), put: jest.fn(), delete: jest.fn() },
}));
// recharts needs a measured container; render its children plainly in jsdom
jest.mock("recharts", () => {
  const Orig = jest.requireActual("recharts");
  return { ...Orig, ResponsiveContainer: ({ children }) => <div style={{ width: 600, height: 200 }}>{children}</div> };
});

const ok = (data) => Promise.resolve({ data: { status: "success", data, message: "ok" } });
const K = { requests: 1000, blocked: 50, monitored: 5, rate_limited: 10, bots_good: 20, bots_automation: 80, bots: 100, humans: 900,
  s2xx: 900, s3xx: 10, s4xx: 80, s5xx: 10, errors: 90, bytes_in: 2048, bytes_out: 5 * 1024 * 1024, rt_n: 1000, up_n: 900,
  rt_avg: 40, rt_p50: 20, rt_p95: 300, rt_p99: 1200, rt_max: 2000, up_avg: 30, up_p95: 250 };
const TRAFFIC = {
  range: { from: "2026-10-30T10:00:00Z", to: "2026-10-30T11:00:00Z", step_seconds: 60, live: false },
  kpis: K, previous: { ...K, requests: 500, blocked: 50 },
  series: [{ t: "2026-10-30T10:00:00+00:00", ...K, rps: 16.6 }],
  top: { paths: [{ key: "/login", count: 400 }], countries: [{ key: "IN", count: 700 }, { key: "??", count: 300 }],
    status: [{ key: "200", count: 900 }], sites: [{ site_id: 3, hostname: "shop.bank.in", requests: 1000, blocked: 50, bytes_out: 5242880 }] },
  gateways: [{ id: 1, name: "gw-a", online: true, active_connections: 7, ships_traffic: true }],
  sites: [{ id: 3, hostname: "shop.bank.in" }], has_data: true, hint: null,
};

beforeEach(() => { jest.clearAllMocks(); jest.useRealTimers(); });

describe("formatting", () => {
  test("bytes, milliseconds and trends", () => {
    expect(fmtBytes(512)).toBe("512 B");
    expect(fmtBytes(5 * 1024 * 1024)).toBe("5.0 MB");
    expect(fmtMs(1200)).toBe("1.20 s");
    expect(fmtMs(35.4)).toBe("35 ms");
    expect(trend(1000, 500)).toBe("+100%");
    expect(trend(50, 100)).toBe("−50%");
    expect(trend(5, 0)).toBe("new");
    expect(trend(0, 0)).toBeNull();
  });
});

describe("traffic dashboard", () => {
  test("KPIs, trends, tops; site and range filters go to the API", async () => {
    api.get.mockReturnValue(ok(TRAFFIC));
    render(<WafTrafficTab />);
    expect(await screen.findByText("1,000", { selector: ".wt-kpi-n" })).toBeInTheDocument();
    expect(screen.getByText("+100%")).toBeInTheDocument();
    expect(screen.getByText("5.0 MB", { selector: ".wt-kpi-n" })).toBeInTheDocument();
    expect(screen.getByText("300 ms", { selector: ".wt-kpi-n" })).toBeInTheDocument();
    expect(screen.getByText("/login")).toBeInTheDocument();
    expect(screen.getByText("unknown (no GeoIP)")).toBeInTheDocument();
    expect(api.get).toHaveBeenLastCalledWith("/waf/traffic", { params: { hours: 24 }, skipGlobalLoader: true });
    fireEvent.change(screen.getByLabelText("Site"), { target: { value: "3" } });
    await waitFor(() => expect(api.get).toHaveBeenLastCalledWith("/waf/traffic", { params: { hours: 24, site_id: "3" }, skipGlobalLoader: true }));
    fireEvent.click(screen.getByRole("radio", { name: /7 d/ }));
    await waitFor(() => expect(api.get).toHaveBeenLastCalledWith("/waf/traffic", { params: { hours: 168, site_id: "3" }, skipGlobalLoader: true }));
    fireEvent.click(screen.getByRole("button", { name: "Show" }));
    expect(screen.getAllByRole("table").length).toBeGreaterThan(4);
  });

  test("live mode asks for the last minutes and refreshes on its own", async () => {
    jest.useFakeTimers();
    api.get.mockReturnValue(ok({ ...TRAFFIC, range: { ...TRAFFIC.range, live: true } }));
    render(<WafTrafficTab />);
    fireEvent.click(screen.getByRole("radio", { name: /Live 15 min/ }));
    await waitFor(() => expect(api.get).toHaveBeenLastCalledWith("/waf/traffic", { params: { minutes: 15 }, skipGlobalLoader: true }));
    const n = api.get.mock.calls.length;
    jest.advanceTimersByTime(10_500);
    await waitFor(() => expect(api.get.mock.calls.length).toBeGreaterThan(n));
    expect(screen.getByText(/live · every 10 s/)).toBeInTheDocument();
  });

  test("custom range is applied with explicit Apply; empty state tells what to do", async () => {
    api.get.mockReturnValue(ok({ ...TRAFFIC, has_data: false, series: [], hint: "Your gateways run a version older than 8.8 and only send attacks." }));
    render(<WafTrafficTab />);
    expect(await screen.findByText(/older than 8.8/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("radio", { name: "Custom" }));
    expect(screen.getByText(/press Apply/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("From"), { target: { value: "2026-10-01T00:00" } });
    fireEvent.change(screen.getByLabelText("To"), { target: { value: "2026-10-02T00:00" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply" }));
    await waitFor(() => expect(api.get).toHaveBeenLastCalledWith("/waf/traffic",
      { params: { since: new Date("2026-10-01T00:00").toISOString(), until: new Date("2026-10-02T00:00").toISOString() }, skipGlobalLoader: true }));
  });
});

describe("logs", () => {
  const LOGS = { total: 1, page: 1, page_size: 50, by_level: { error: 4 }, by_kind: { sync: 4 }, gateways: [{ id: 1, name: "gw-a" }],
    items: [{ id: 9, ts: "2026-10-30T10:00:00Z", gateway: "gw-a", kind: "sync", level: "error", count: 4,
      message: "configuration rejected by nginx -t — the previous configuration keeps running",
      detail: { nginx_test: "[emerg] host not found in upstream \"x.invalid\"\n→ belongs to site shop.bank.in",
        warnings: ["shop.bank.in: TLS is on but no active certificate", "info: built by RADIS API api-1"] } }] };
  const AUDIT = { total: 1, page: 1, page_size: 50, items: [{ id: 3, ts: "2026-10-30T10:00:00Z", actor: "admin@bank.in", role: "admin",
    action: "waf.sites.pools.create", target_type: "sites", target: "13", outcome: "failure", source_ip: "10.1.1.1",
    detail: { status: 400, request: { name: "bad" } } }] };

  test("gateway logs: filters, nginx -t output, info lines are not warnings; audit tab", async () => {
    api.get.mockImplementation((url) => ok(url === "/waf/audit" ? AUDIT : LOGS));
    render(<WafLogsTab />);
    expect(await screen.findByText(/configuration rejected by nginx -t/)).toBeInTheDocument();
    expect(screen.getByText("error: 4")).toBeInTheDocument();
    fireEvent.click(screen.getByText(/configuration rejected by nginx -t/));
    expect(screen.getByText(/host not found in upstream/)).toBeInTheDocument();
    expect(screen.getByText("shop.bank.in: TLS is on but no active certificate")).toBeInTheDocument();
    expect(screen.getByText("built by RADIS API api-1")).toHaveClass("wo-hint");
    fireEvent.change(screen.getByLabelText("Kind"), { target: { value: "cert" } });
    fireEvent.change(screen.getByLabelText("Level"), { target: { value: "error" } });
    fireEvent.change(screen.getByLabelText("Search logs"), { target: { value: "upstream" } });
    fireEvent.click(screen.getByRole("button", { name: "Search" }));
    await waitFor(() => expect(api.get).toHaveBeenLastCalledWith("/waf/gateway-logs", { params: expect.objectContaining(
      { kind: "cert", level: "error", q: "upstream", hours: 24, page: 1 }), skipGlobalLoader: true }));
    fireEvent.click(screen.getByRole("tab", { name: /Admin audit/ }));
    expect(await screen.findByText("waf.sites.pools.create")).toBeInTheDocument();
    expect(screen.getByText("failure")).toHaveClass("wo-bad");
    fireEvent.click(screen.getByText("waf.sites.pools.create"));
    expect(screen.getByText(/"status": 400/)).toBeInTheDocument();
  });
});

describe("configuration banners", () => {
  const W = { sites: [{ site_id: 5, hostname: "netbanking.bank.in", warnings: [
    "netbanking.bank.in: TLS is on but no active certificate — serving HTTP only",
    "geo block for KP, RU is not enforced on gateway gw-b — it has no GeoIP database loaded"] }],
  gateways: [], general: [], render_errors: [] };

  test("per site in the policy editor, all sites in the overview", async () => {
    api.get.mockReturnValue(ok(W));
    const { unmount } = render(<WafConfigWarnings siteId={5} />);
    expect(await screen.findByText(/geo block for KP, RU is not enforced/)).toBeInTheDocument();
    unmount();
    render(<WafConfigWarnings siteId={6} />);
    await waitFor(() => expect(api.get).toHaveBeenCalledTimes(2));
    expect(screen.queryByText(/geo block/)).toBeNull();
  });

  test("overview banner lists affected sites", async () => {
    api.get.mockReturnValue(ok(W));
    render(<WafConfigWarnings scope="overview" />);
    const b = await screen.findByRole("status", { name: "Gateway configuration problems" });
    expect(within(b).getByText("netbanking.bank.in")).toBeInTheDocument();
    expect(within(b).getByText(/1 configuration problem on the gateways/)).toBeInTheDocument();
  });
});
