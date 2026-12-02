/**
 * WAF → Analytics (v8.9): dashboards, filters, clickable rows → filter / block, cache settings.
 */
import React from "react";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";

import WafAnalyticsTab from "./WafAnalytics";
import { change, fmtNum, fmtBytes, fmtMs, keyLabel } from "./WafAnalyticsParts";
import { shade } from "./WafGeoMap";
import api from "../api/api";

jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), patch: jest.fn(), put: jest.fn(), delete: jest.fn() },
}));
jest.mock("recharts", () => {
  const Orig = jest.requireActual("recharts");
  return { ...Orig, ResponsiveContainer: ({ children }) => <div style={{ width: 600, height: 200 }}>{children}</div> };
});

const ok = (data) => Promise.resolve({ data: { status: "success", data, message: "ok" } });
const K = { requests: 2000, rps: 0.556, rps_peak: 3.2, blocked: 120, monitored: 10, rate_limited: 5, bots_good: 100, bots_automation: 300, bots: 400, humans: 1600,
  s2xx: 1700, s3xx: 50, s4xx: 200, s5xx: 50, bytes_in: 10000, bytes_out: 5 * 1024 * 1024, rt_p50: 20, rt_p95: 300, rt_p99: 900,
  up_p50: 15, up_p95: 250, up_p99: 800, served_waf: 130, served_edge: 10, served_origin: 1500, served_cache: 370, cache_hit: 350,
  cache_miss: 20, cache_expired: 0, cache_revalidated: 0, cache_bypass: 0, cache_stale: 0, cache_dynamic: 1500, cache_none: 130,
  bytes_cached: 1024 * 1024, bytes_uncached: 4 * 1024 * 1024, cache_hit_rate: 19.79, bandwidth_saved_pct: 20, visits: 40, pageviews: 500,
  mitigated: 120, mitigation_rate: 6, s5xx_rate: 2.5, origin_requests: 1500, origin_failed: 15, origin_reached: 1485,
  origin_reachability: 99, origin_connection_success: 99, origin_bytes: 3000000, origin_error_rate: 1.2, origin_connect_ms: 2, origin_wait_ms: 10,
  origin_transfer_ms: 3, custom_rule_requests: 30, rate_limit_requests: 5, managed_rule_requests: 60 };
const base = (extra) => ({
  range: { from: "2026-10-30T10:00:00Z", to: "2026-10-30T11:00:00Z", step_seconds: 60, live: false },
  kpis: K, previous: { ...K, requests: 1000, mitigated: 240, rt_p95: 600 },
  series: [{ t: "2026-10-30T10:00:00+00:00", ...K, devices: { Desktop: 10, Mobile: 5 }, http_versions: { "HTTP/1.1": 15 },
    actions: { block: 3 }, products: { managed: 2 }, origin_classes: { "2xx": 10, "5xx": 1 } }],
  top: {}, filter: null,
  sites: [{ id: 1, hostname: "shop.test", cache_enabled: true }], gateways: [{ id: 1, name: "gw-a", online: true, ships_analytics: true }],
  has_data: true, has_dims: true, hint: null, capabilities: { city: true, asn: true, geoip: true, cache: true, gateways_v89: 1, gateways_total: 1 },
  ...extra,
});
const REQUESTS = base({ top: { path: [{ key: "/login", count: 400 }], country: [{ key: "IN", count: 900 }, { key: "??", count: 100 }],
  ip: [{ key: "1.2.3.4", count: 50 }], asn: [{ key: "Google LLC (15169)", count: 30 }], referer: [{ key: "None", count: 20 }], host: [], browser: [],
  os: [], device: [], http_version: [], user_agent: [], status: [{ key: "200", count: 1700 }], cache: [], content_type: [], gateway: [{ key: "gw-a", count: 2000 }] } });

beforeEach(() => { jest.clearAllMocks(); });

describe("helpers", () => {
  test("formatting, change arrows, labels, map shades", () => {
    expect(fmtNum(370470)).toBe("370.5k");
    expect(fmtNum(950)).toBe("950");
    expect(fmtBytes(9.37 * 1024 ** 3)).toBe("9.37 GB");
    expect(fmtMs(1400)).toBe("1.40 s");
    expect(change(370, 336)).toMatchObject({ dir: "up", text: "10.1%" });
    expect(change(5, 0)).toMatchObject({ text: "new" });
    expect(change(0, 0)).toBeNull();
    expect(keyLabel("country", "??")).toMatch(/Unknown/);
    expect(keyLabel("country", "IN")).toMatch(/India/);
    expect(shade(0, 100)).toBe(0);
    expect(shade(100, 100)).toBe(5);
    expect(shade(1, 100)).toBe(1);
  });
});

describe("analytics dashboards", () => {
  test("requests: KPIs with change, top lists, filter icon filters, block confirms in page", async () => {
    api.get.mockImplementation((url, { params }) => ok(params.filter === "country"
      ? { ...REQUESTS, kpis: { ...K, requests: 900, requests_all: 2000 }, filter: { dim: "country", value: "IN", requests: 900, note: "Showing requests where country = IN" } }
      : REQUESTS));
    api.post.mockReturnValue(ok({ blocking: true }));
    render(<WafAnalyticsTab />);
    const tile = await screen.findByTestId("kpi-requests");
    expect(within(tile).getByText("2,000")).toBeInTheDocument();
    expect(within(tile).getByText("100.0%")).toBeInTheDocument();          // vs 1000 before
    expect(api.get).toHaveBeenCalledWith("/waf/analytics/requests", expect.objectContaining({ params: expect.objectContaining({ hours: 24 }) }));
    expect(screen.getByText("Top paths")).toBeInTheDocument();
    expect(screen.getByText("Unknown (no GeoIP match)")).toBeInTheDocument();
    expect(screen.getByText("Google LLC (15169)")).toBeInTheDocument();
    // the filter icon of a country row → filter chip + API called with filter (v9.6.1: the row itself opens details)
    fireEvent.click(within(screen.getByTestId("list-country")).getByRole("button", { name: "Filter by 🇮🇳 India" }));
    await waitFor(() => expect(api.get).toHaveBeenCalledWith("/waf/analytics/requests",
      expect.objectContaining({ params: expect.objectContaining({ filter: "country", value: "IN" }) })));
    expect(await screen.findByText(/Showing requests where country = IN/)).toBeInTheDocument();
    expect(screen.getByText("Country:")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Remove filter" }));
    await waitFor(() => expect(screen.queryByText("Country:")).not.toBeInTheDocument());
    // block an IP: confirmation lives in the page, no window.confirm
    fireEvent.click(within(screen.getByTestId("list-ip")).getByRole("button", { name: "Block 1.2.3.4" }));
    expect(screen.getByText(/Block 1.2.3.4 on every protected site/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /^Block$/ }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/block", { target: "ip", value: "1.2.3.4" }, expect.anything()));
  });

  test("tabs load their own endpoint; add filter; live range polls", async () => {
    jest.useFakeTimers();
    api.get.mockImplementation((url) => ok(url.endsWith("/dns")
      ? { range: REQUESTS.range, note: "RADIS is a reverse proxy", kpis: { records: 2, proxied: 2, ok: 1, failing: 1, checks: 3, unchecked: 0 },
        records: [{ id: 1, name: "shop.test", record_type: "A", content: "1.1.1.1", ttl: "auto", proxied: true, dns_status: "ok", dns_answer: ["1.1.1.1"], dns_checked_at: "2026-10-30T10:00:00Z" }],
        by_type: [{ key: "A", count: 2 }], by_ttl: [], ip_versions: [{ key: "IPv4", count: 1 }, { key: "IPv6", count: 0 }], by_proxied: [],
        checks_series: [{ t: "2026-10-30T10:00:00+00:00", ok: 1, unresolved: 1 }], check_statuses: ["ok", "unresolved"], checks_total: 3,
        failing: [], failing_names: [{ key: "api.test", count: 2 }], hosts_seen: [], provider_changes: [], sites: [], gateways: [], has_data: true, hint: null, capabilities: {} }
      : REQUESTS));
    render(<WafAnalyticsTab />);
    await screen.findByTestId("kpi-requests");
    fireEvent.click(screen.getByRole("tab", { name: "Security" }));
    await waitFor(() => expect(api.get).toHaveBeenCalledWith("/waf/analytics/security", expect.anything()));
    expect(await screen.findByText("Request outcomes over time")).toBeInTheDocument();
    expect(screen.getByText("Top mitigated client IPs")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "DNS" }));
    expect(await screen.findByText(/RADIS is a reverse proxy/)).toBeInTheDocument();
    expect(screen.getByText("DNS check results over time")).toBeInTheDocument();
    expect(screen.getByText("api.test")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Requests" }));
    await screen.findByTestId("kpi-requests");
    fireEvent.click(screen.getByRole("button", { name: /Add filter/ }));
    fireEvent.change(screen.getByLabelText("Filter dimension"), { target: { value: "asn" } });
    fireEvent.change(screen.getByLabelText("Filter value"), { target: { value: "Google LLC (15169)" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply" }));
    await waitFor(() => expect(api.get).toHaveBeenCalledWith("/waf/analytics/requests",
      expect.objectContaining({ params: expect.objectContaining({ filter: "asn", value: "Google LLC (15169)" }) })));
    fireEvent.change(screen.getByLabelText("Time range"), { target: { value: "30m" } });
    await waitFor(() => expect(api.get).toHaveBeenCalledWith("/waf/analytics/requests",
      expect.objectContaining({ params: expect.objectContaining({ minutes: 30 }) })));
    const n = api.get.mock.calls.length;
    jest.advanceTimersByTime(10_500);
    await waitFor(() => expect(api.get.mock.calls.length).toBeGreaterThan(n));
    expect(screen.getByRole("status")).toHaveTextContent(/live/);
    jest.useRealTimers();
  });

  test("cache: KPIs, per-site settings with Save/Cancel and in-page purge confirm", async () => {
    const CACHE = base({ top: { cache: [{ key: "Hit", count: 350 }], cached_path: [{ key: "/a.css", count: 100 }], uncached_path: [], cached_content_type: [], uncached_content_type: [] },
      cache_settings: [{ id: 1, hostname: "shop.test", enabled: true, ttl_s: 120, extensions: ["css", "js"], generation: 0, purged_at: null }],
      site_cache: { id: 1, hostname: "shop.test", enabled: true, ttl_s: 120, extensions: ["css", "js"], generation: 0, purged_at: null } });
    api.get.mockImplementation((url) => ok(url.endsWith("/cache") ? CACHE : REQUESTS));
    api.patch.mockReturnValue(ok({}));
    api.post.mockReturnValue(ok({}));
    render(<WafAnalyticsTab />);
    await screen.findByTestId("kpi-requests");
    fireEvent.click(screen.getByRole("tab", { name: "Cache" }));
    const form = await screen.findByTestId("cache-settings");
    expect(screen.getByTestId("kpi-hitrate")).toHaveTextContent("19.79%");
    expect(screen.getByText("Cached vs uncached requests")).toBeInTheDocument();
    expect(within(form).getByRole("button", { name: "Save" })).toBeDisabled();
    fireEvent.change(within(form).getByLabelText("TTL (seconds)"), { target: { value: "600" } });
    expect(within(form).getByRole("button", { name: "Save" })).toBeEnabled();
    fireEvent.click(within(form).getByRole("button", { name: "Cancel" }));
    expect(within(form).getByLabelText("TTL (seconds)")).toHaveValue(120);
    fireEvent.change(within(form).getByLabelText("TTL (seconds)"), { target: { value: "600" } });
    fireEvent.click(within(form).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(api.patch).toHaveBeenCalledWith("/waf/sites/1", { cache: { enabled: true, ttl_s: 600, extensions: ["css", "js"] } }, expect.anything()));
    fireEvent.click(within(form).getByRole("button", { name: /Purge cache/ }));
    expect(within(form).getByText(/Purge every cached object/)).toBeInTheDocument();
    fireEvent.click(within(form).getByRole("button", { name: "Purge" }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/sites/1/cache/purge", {}, expect.anything()));
  });

  test("empty state says what to enable; visitors map renders", async () => {
    api.get.mockImplementation((url) => ok(url.endsWith("/visitors")
      ? base({ top: { country: [{ key: "IN", count: 10 }], path: [], host: [], device: [], os: [], browser: [], user_agent: [], referer: [], asn: [], city: [], gateway: [] },
        has_dims: false, hint: "The gateways send request counts but none runs v8.9 yet" })
      : { ...REQUESTS, has_data: false, hint: "No gateway is registered — register one under WAF → Gateways" }));
    render(<WafAnalyticsTab />);
    expect(await screen.findByText(/No gateway is registered/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Visitors" }));
    expect(await screen.findByText(/none runs v8.9 yet/)).toBeInTheDocument();
    expect(screen.getByRole("img", { name: /World map/ })).toBeInTheDocument();
    expect(screen.getByText("Device types over time")).toBeInTheDocument();
  });
});

describe("click-through (v9.6.1)", () => {
  const DETAIL = { dim: "ip", key: "1.2.3.4", range: REQUESTS.range,
    kpis: { requests: 50, requests_all: 2000, share_pct: 2.5, previous: 20, rps: 0.014, peak: 9, peak_at: "2026-10-30T10:30:00+00:00",
      first_seen: "2026-10-30T10:01:00+00:00", last_seen: "2026-10-30T10:58:00+00:00" },
    series: [{ t: "2026-10-30T10:00:00+00:00", requests: 9, rps: 0.15 }, { t: "2026-10-30T10:01:00+00:00", requests: 41, rps: 0.68 }],
    by_site: [{ key: "shop.test", count: 50 }], by_gateway: [{ key: "gw-a", count: 50 }],
    events: { total: 7, blocked: 6, kinds: [{ key: "sqli", count: 5 }, { key: "rce", count: 2 }], paths: [{ key: "/login", count: 7 }],
      last: { id: 9, ts: "2026-10-30T10:40:00+00:00", kind: "sqli", action: "block", path: "/login", src_ip: "1.2.3.4", status: 403 } },
    blocked_now: false, sites: REQUESTS.sites };
  const METRIC = { metric: "blocked", label: "Mitigated requests", unit: "count", range: REQUESTS.range,
    kpis: { total: 120, previous: 240, change_pct: -50, peak: 30, peak_at: "2026-10-30T10:20:00+00:00", requests_all: 2000 },
    series: [{ t: "2026-10-30T10:00:00+00:00", value: 30, previous: 60 }], hour_profile: Array(24).fill(5),
    by_site: [{ key: "shop.test", count: 120 }], by_gateway: [{ key: "gw-a", count: 120 }],
    top: { mitigated_path: [{ key: "/login", count: 100 }], mitigated_ip: [{ key: "9.9.9.9", count: 80 }], mitigated_country: [{ key: "RU", count: 70 }] },
    lists: ["mitigated_path", "mitigated_ip", "mitigated_country"] };

  test("requests per second tile; an IP row opens its details with attacks, filter and block", async () => {
    api.get.mockImplementation((url, { params }) => ok(url.endsWith("/detail") ? { ...DETAIL, dim: params.dim, key: params.key } : REQUESTS));
    api.post.mockReturnValue(ok({ blocking: true }));
    const onDrill = jest.fn();
    render(<WafAnalyticsTab onDrill={onDrill} />);
    await screen.findByTestId("kpi-requests");
    expect(screen.getByTestId("kpi-rps")).toHaveTextContent("0.556/s");            // 2000 requests / 3600 s (kpis.rps from the API)
    fireEvent.click(within(screen.getByTestId("list-ip")).getByRole("button", { name: "Details of 1.2.3.4" }));
    await waitFor(() => expect(api.get).toHaveBeenCalledWith("/waf/analytics/detail",
      expect.objectContaining({ params: expect.objectContaining({ dim: "ip", key: "1.2.3.4", hours: 24 }) })));
    const dlg = await screen.findByRole("dialog", { name: /Client IP: 1.2.3.4/ });
    expect(within(dlg).getByTestId("kpi-d-requests")).toHaveTextContent("50");
    expect(within(dlg).getByTestId("kpi-d-requests")).toHaveTextContent("2.5% of 2,000 requests");
    expect(within(dlg).getByTestId("kpi-d-attacks")).toHaveTextContent("7");
    expect(within(dlg).getByText(/Attacks carrying this value/)).toBeInTheDocument();
    expect(within(dlg).getByText("SQL injection")).toBeInTheDocument();
    expect(within(dlg).getByText("By protected site")).toBeInTheDocument();
    // attack drill-down hands over to WafPage's drill
    fireEvent.click(within(dlg).getByRole("button", { name: /Attack drill-down/ }));
    expect(onDrill).toHaveBeenCalledWith("ip", "1.2.3.4");
    // reopen: block with an in-page confirm
    fireEvent.click(within(screen.getByTestId("list-ip")).getByRole("button", { name: "Details of 1.2.3.4" }));
    const dlg2 = await screen.findByRole("dialog", { name: /Client IP: 1.2.3.4/ });
    await within(dlg2).findByTestId("kpi-d-requests");
    fireEvent.click(within(dlg2).getByRole("button", { name: /^Block$/ }));
    expect(within(dlg2).getByText(/Block 1.2.3.4 on every protected site\?/)).toBeInTheDocument();
    fireEvent.click(within(within(dlg2).getByRole("group", { name: /Confirm block/ })).getByRole("button", { name: "Block" }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/block", { target: "ip", value: "1.2.3.4" }, expect.anything()));
    // filter the dashboard from the drawer
    fireEvent.click(within(dlg2).getByRole("button", { name: /Filter dashboard/ }));
    await waitFor(() => expect(api.get).toHaveBeenCalledWith("/waf/analytics/requests",
      expect.objectContaining({ params: expect.objectContaining({ filter: "ip", value: "1.2.3.4" }) })));
    expect(screen.queryByRole("dialog", { name: /Client IP/ })).not.toBeInTheDocument();
  });

  test("a KPI tile opens the metric with the previous period and its lists; a list row goes deeper; Back returns", async () => {
    api.get.mockImplementation((url, { params }) => ok(url.endsWith("/metric") ? METRIC
      : url.endsWith("/detail") ? { ...DETAIL, dim: params.dim, key: params.key } : REQUESTS));
    render(<WafAnalyticsTab />);
    await screen.findByTestId("kpi-requests");
    fireEvent.click(screen.getByRole("tab", { name: "Security" }));
    const tile = await screen.findByTestId("kpi-mitigated");
    expect(tile.tagName).toBe("BUTTON");
    fireEvent.click(tile);
    await waitFor(() => expect(api.get).toHaveBeenCalledWith("/waf/analytics/metric",
      expect.objectContaining({ params: expect.objectContaining({ metric: "blocked" }) })));
    const dlg = await screen.findByRole("dialog", { name: /Metric: Mitigated requests/ });
    expect(within(dlg).getByTestId("kpi-m-total")).toHaveTextContent("120");
    expect(within(dlg).getByTestId("kpi-m-total")).toHaveTextContent("50.0%");        // vs 240
    expect(within(dlg).getByText("By hour of day")).toBeInTheDocument();
    expect(within(dlg).getByText("Top mitigated paths")).toBeInTheDocument();
    fireEvent.click(within(dlg).getByRole("button", { name: "Details of 9.9.9.9" }));
    await waitFor(() => expect(api.get).toHaveBeenCalledWith("/waf/analytics/detail",
      expect.objectContaining({ params: expect.objectContaining({ dim: "mitigated_ip", key: "9.9.9.9" }) })));
    const dlg2 = await screen.findByRole("dialog", { name: /Mitigated client IP: 9.9.9.9/ });
    fireEvent.click(within(dlg2).getByRole("button", { name: /Back/ }));
    expect(await screen.findByRole("dialog", { name: /Metric: Mitigated requests/ })).toBeInTheDocument();
    // tiles without a metric stay plain
    fireEvent.click(screen.getByRole("button", { name: "Close" }));
    fireEvent.click(screen.getByRole("tab", { name: "Requests" }));
    expect((await screen.findByTestId("kpi-ttfb")).tagName).toBe("DIV");
  });
});
