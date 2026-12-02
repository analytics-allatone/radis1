/**
 * WAF click-through: a bar on the overview opens the full-screen drill-down,
 * the drill-down offers containment scoped to one site or all, and an attack
 * log row opens the event panel with its block options.
 */
import React from "react";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";

import WafDrill, { WafEventPanel, contain } from "./WafDrill";
import api from "../api/api";

jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), patch: jest.fn(), put: jest.fn(), delete: jest.fn() },
}));
jest.mock("recharts", () => {
  const Box = ({ children }) => <div>{children}</div>;
  return { ResponsiveContainer: Box, AreaChart: Box, Area: () => null, XAxis: () => null,
    YAxis: () => null, Tooltip: () => null, CartesianGrid: () => null, Legend: () => null };
});

const DRILL = {
  dim: "kind", value: "bot", window_hours: 168,
  kpis: { events: 225, blocked: 0, block_rate_pct: 0, unique_ips: 186,
    first_seen: "2026-10-25T04:09:20Z", last_seen: "2026-10-26T03:08:36Z" },
  top_ips: [{ ip: "198.51.100.77", count: 40, blocked: 0, is_blocked: true },
    { ip: "193.35.46.141", count: 1, blocked: 0, is_blocked: false }],
  top_paths: [{ path: "/branch-locator", count: 62, blocked: 0 }],
  top_countries: [{ country: "VN", count: 50, blocked: 0 }],
  top_kinds: [], top_sites: [{ hostname: "netbanking.guardlynx.in", count: 200, blocked: 0 }],
  top_agents: [{ user_agent: "python-requests/2.31", count: 90, blocked: 0 }],
  timeline: [{ hour: "2026-10-26T01:00:00Z", count: 5, blocked: 0 }],
  events: [{ id: 9, site_id: 1, hostname: "netbanking.guardlynx.in", rule_kind: "bot", action: "challenge",
    src_ip: "198.51.100.77", src_country: "VN", method: "GET", path: "/branch-locator",
    timestamp: "2026-10-26T03:08:36Z" }],
  policy: [
    { site_id: 1, name: "Net banking", hostname: "netbanking.guardlynx.in", mode: "enforce",
      rule: { id: 6, enabled: true, action: "challenge" }, blocking: false },
    { site_id: 2, name: "OTP", hostname: "otp.guardlynx.in", mode: "monitor",
      rule: { id: 16, enabled: true, action: "block" }, blocking: true },
  ],
  ip_blocked: null,
  endpoint: {
    agents: ["app-server-01"], ips_on_endpoints: 2,
    processes: [{ agent_name: "app-server-01", process_name: "node", process_executable: "/usr/bin/node",
      direction: "inbound", port: 8080, connections: 7, attacker_ips: 9, bytes_out: 20480, bytes_in: 4000,
      sample_ips: ["148.242.186.184", "36.127.197.198"], last_seen: "2026-10-26T03:00:00Z",
      command_line: "node /srv/partner-portal/server.js --port 8080", sha256: "c7e2a9f4d1b8063e5a2c9f7d4b1e8a6c", user: "partner", pid: 3920 }],
    files: [{ agent_name: "app-server-01", action: "created", path: "/srv/partner-portal/public/uploads/upd_9466.js",
      user: "partner", severity: "high", timestamp: "2026-10-26T03:00:20Z", near_ip: "148.242.186.184", near_process: "node" }],
  },
};

const ok = (data) => Promise.resolve({ data: { status: "success", data, message: "ok" } });

beforeEach(() => {
  jest.clearAllMocks();
  api.get.mockImplementation((url) => {
    if (url === "/waf/drilldown") return ok({ ...DRILL, endpoint: null });     // v9.5.5: the endpoint pivot is its own call
    if (url === "/waf/drilldown/endpoint") return ok(DRILL.endpoint);
    if (url.startsWith("/waf/events/")) {
      return ok({ event: DRILL.events[0], ip_blocked: false, ip_events_30d: 41,
        ip_history: [{ ...DRILL.events[0], id: 8, action: "block", rule_kind: "sqli", path: "/login" }],
        site_rule: { id: 6, enabled: true, action: "challenge" } });
    }
    return ok({});
  });
  api.post.mockImplementation((url, body) => ok({ ...body, blocking: url.endsWith("/block") }));
});

test("drill-down shows who/where/what behind a category and per-site containment", async () => {
  render(<WafDrill dim="kind" value="bot" onClose={() => {}} onPivot={() => {}} />);
  expect(await screen.findByText("Bad bots")).toBeInTheDocument();
  expect(api.get).toHaveBeenCalledWith("/waf/drilldown",
    expect.objectContaining({ params: expect.objectContaining({ dim: "kind", value: "bot" }) }));
  expect(await screen.findByText("225")).toBeInTheDocument();
  expect(screen.getByText("1/2")).toBeInTheDocument();            // sites blocking
  expect(screen.getAllByText("198.51.100.77").length).toBeGreaterThan(0);
  expect(screen.getByText("blocked")).toBeInTheDocument();         // pill on the already-blocked IP
  expect(screen.getByText("python-requests/2.31")).toBeInTheDocument();
  // per-site buttons reflect the state
  expect(screen.getByRole("button", { name: "Block here" })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Release" })).toBeInTheDocument();
});

test("'Set to block' posts to /waf/block for all sites, scoped select narrows it", async () => {
  const onChanged = jest.fn();
  render(<WafDrill dim="kind" value="bot" onClose={() => {}} onPivot={() => {}} onChanged={onChanged} />);
  fireEvent.click(await screen.findByRole("button", { name: /Set to block/ }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/block",
    expect.objectContaining({ target: "kind", value: "bot", site_id: null }), expect.anything()));
  expect(onChanged).toHaveBeenCalled();

  fireEvent.change(screen.getByLabelText("Apply to"), { target: { value: "1" } });
  fireEvent.click(screen.getByRole("button", { name: /Set to block/ }));
  await waitFor(() => expect(api.post).toHaveBeenLastCalledWith("/waf/block",
    expect.objectContaining({ target: "kind", value: "bot", site_id: 1 }), expect.anything()));
});

test("clicking an IP bar pivots, the mini shield blocks that IP, Esc closes", async () => {
  const onPivot = jest.fn(); const onClose = jest.fn();
  render(<WafDrill dim="kind" value="bot" onClose={onClose} onPivot={onPivot} />);
  fireEvent.click(await screen.findByRole("button", { name: "193.35.46.141" }));
  expect(onPivot).toHaveBeenCalledWith("ip", "193.35.46.141");
  fireEvent.click(screen.getByTitle("Block 193.35.46.141"));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/block",
    expect.objectContaining({ target: "ip", value: "193.35.46.141" }), expect.anything()));
  fireEvent.keyDown(window, { key: "Escape" });
  expect(onClose).toHaveBeenCalled();
});

test("country drill offers geo-block; blocked IP drill offers unblock", async () => {
  const { unmount } = render(<WafDrill dim="country" value="VN" onClose={() => {}} onPivot={() => {}} />);
  expect(await screen.findByRole("button", { name: /Geo-block country/ })).toBeInTheDocument();
  unmount();
  api.get.mockImplementation(() => ok({ ...DRILL, dim: "ip", value: "198.51.100.77", ip_blocked: true,
    policy: DRILL.policy.map((p) => ({ ...p, blocking: true })) }));
  render(<WafDrill dim="ip" value="198.51.100.77" onClose={() => {}} onPivot={() => {}} onDrillIp={() => {}} />);
  fireEvent.click(await screen.findByRole("button", { name: /Unblock IP/ }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/unblock",
    expect.objectContaining({ target: "ip", value: "198.51.100.77" }), expect.anything()));
});

test("event panel shows the full request and its block options", async () => {
  const onDrill = jest.fn();
  render(<WafEventPanel event={DRILL.events[0]} onClose={() => {}} onDrill={onDrill} />);
  expect(await screen.findByText("41 event(s) in 30 days")).toBeInTheDocument();
  expect(screen.getByText("GET /branch-locator")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /Block IP/ }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/block",
    expect.objectContaining({ target: "ip", value: "198.51.100.77", site_id: null }), expect.anything()));
  await waitFor(() => expect(screen.getByRole("button", { name: "Block path" })).not.toBeDisabled());
  fireEvent.click(screen.getByRole("button", { name: "Block path" }));
  await waitFor(() => expect(api.post).toHaveBeenLastCalledWith("/waf/block",
    expect.objectContaining({ target: "path", value: "/branch-locator", site_id: 1 }), expect.anything()));
  fireEvent.click(screen.getByRole("button", { name: "All events on this path" }));
  expect(onDrill).toHaveBeenCalledWith("path", "/branch-locator");
  expect(screen.getByText(/SQL injection · netbanking.guardlynx.in · \/login/)).toBeInTheDocument();
});

test("contain() helper targets the right endpoint", async () => {
  await contain(false, "country", "VN", 2, "why");
  expect(api.post).toHaveBeenCalledWith("/waf/unblock",
    { target: "country", value: "VN", site_id: 2, reason: "why" }, expect.anything());
});


test("endpoint activity shows the processes and files behind a slice, pivots and blocks", async () => {
  const onPivot = jest.fn();
  render(<WafDrill dim="kind" value="rce" onClose={() => {}} onPivot={onPivot} />);
  expect(await screen.findByText("node /srv/partner-portal/server.js --port 8080")).toBeInTheDocument();
  expect(screen.getByText("app-server-01", { selector: "b" })).toBeInTheDocument();
  expect(screen.getByText("pid 3920")).toBeInTheDocument();
  expect(screen.getByText("+7 more")).toBeInTheDocument();
  expect(screen.getByText("/srv/partner-portal/public/uploads/upd_9466.js")).toBeInTheDocument();
  fireEvent.click(screen.getAllByRole("button", { name: "36.127.197.198" })[0]);
  expect(onPivot).toHaveBeenCalledWith("ip", "36.127.197.198");
  fireEvent.click(screen.getByTitle("Block 36.127.197.198"));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/block",
    expect.objectContaining({ target: "ip", value: "36.127.197.198", site_id: null }), expect.anything()));
});

test("endpoint activity explains an empty result instead of hiding it", async () => {
  api.get.mockImplementation(() => ok({ ...DRILL, endpoint: { processes: [], files: [], agents: [] } }));
  render(<WafDrill dim="site" value="1" onClose={() => {}} onPivot={() => {}} />);
  expect(await screen.findByText(/No monitored endpoint exchanged traffic/)).toBeInTheDocument();
});


test("v9.5.5: the WAF figures show at once, the endpoint section loads after them and says when it timed out", async () => {
  let release;
  api.get.mockImplementation((url) => {
    if (url === "/waf/drilldown") return ok({ ...DRILL, endpoint: null });
    if (url === "/waf/drilldown/endpoint") return new Promise((res) => { release = res; });
    return ok({});
  });
  render(<WafDrill dim="ip" value="198.51.100.77" onClose={() => {}} onPivot={() => {}} />);
  expect(await screen.findByText("225")).toBeInTheDocument();
  expect(screen.getByText("Looking for this traffic on your endpoints…")).toBeInTheDocument();
  expect(api.get).toHaveBeenCalledWith("/waf/drilldown/endpoint",
    expect.objectContaining({ params: expect.objectContaining({ dim: "ip", value: "198.51.100.77" }) }));
  release({ data: { status: "success", message: "ok", data: { processes: [], files: [], agents: [], timed_out: true } } });
  expect(await screen.findByText(/took longer than 20 seconds/)).toBeInTheDocument();
});
