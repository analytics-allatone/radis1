import React from "react";
import { render, screen, waitFor, fireEvent, within } from "@testing-library/react";
import { MemoryRouter, Routes, Route } from "react-router-dom";

import api from "../api/api";
import XdrPage, { blockedText } from "./XdrPage";
import { layerFailing, PROVIDERS } from "./GeoMap";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn() } }));
// Leaflet needs a real layout engine; the map itself is covered by the Playwright run
jest.mock("./GeoMap", () => {
  const actual = jest.requireActual("./GeoMap");
  return { __esModule: true, ...actual, default: () => <div data-testid="geomap" /> };
});
jest.mock("../Email/EmailPage", () => ({ __esModule: true, default: ({ embedded }) => <div>email-page {embedded ? "embedded" : ""}</div> }));
jest.mock("recharts", () => {
  const R = jest.requireActual("recharts");
  return { ...R, ResponsiveContainer: ({ children }) => <div style={{ width: 600, height: 300 }}>{children}</div> };
});

const ARC = {
  remote_ip: "89.160.20.112", direction: "outbound", local_name: "lab-02", source: "agent", count: 6, denied: 0,
  bytes: 4000, ports: [443], detail: "python3", lat: 58.4, lng: 15.6, city: "Linköping", country: "SE",
  local_lat: 28.6, local_lng: 77.2,
  blocked: { entry: "89.160.20.112", direction: "outbound", applies: true, scope: "agents", scope_label: "lab-02",
    attempts_after_block: 2, dropped: 10, enforcement: { status: "enforced", backend: "nftables" } },
};
const CONN = {
  arcs: [ARC, { ...ARC, remote_ip: "81.2.69.142", country: "GB", blocked: null, detail: "chrome.exe" }],
  countries: [{ country: "SE", inbound: 0, outbound: 6, denied: 0, blocked_ips: 1, total: 6 },
    { country: "GB", inbound: 0, outbound: 6, denied: 0, blocked_ips: 0, total: 6 }],
  totals: { inbound: 0, outbound: 12, denied: 0, remote_ips: 2, blocked_arcs: 1, blocked_dropped: 10 },
  hq: { lat: 28.6, lng: 77.2, label: "HQ" }, blocked_unlocated: [], generated_at: new Date().toISOString(),
};
const COUNTRY = {
  country: "SE", minutes: 60, bucket_minutes: 1,
  totals: { inbound: 0, outbound: 6, denied: 0, bytes: 4000, events: 6, remote_ips: 1 },
  timeline: [], agents: [{ name: "lab-02", source: "agent", inbound: 0, outbound: 6, bytes: 4000, remote_ips: 1, last_seen: null }],
  processes: [{ agent_name: "lab-02", process_name: "python3", direction: "outbound", count: 6, bytes: 4000, remote_ips: ["89.160.20.112"], ports: [443] }],
  remote_ips: [{ ip: "89.160.20.112", city: "Linköping", inbound: 0, outbound: 6, denied: 0, bytes: 4000, ports: [443], agents: ["lab-02"],
    blocked: { entry: "89.160.20.112", direction: "outbound", scope_label: "lab-02", dropped: 10 } }],
  ports: [{ port: 443, proto: "tcp", count: 6 }],
  blocked: { entries: [], blocked_ips: 1, country_block: { active: false, ips: 0 }, waf_geo_block_sites: [] },
};

let blockingItems = [];
const BLOCKED_ROW = { key: "ip:89.160.20.112", type: "ip", value: "89.160.20.112", label: "89.160.20.112", reason: "lab", blocked_by: "a", source: "manual",
  direction: "outbound", scope: "agents", scope_label: "lab-02", active: true, state: "partial", attempts: { total: 10 },
  enforcement: { state: "partial", enforcing: ["1 agent"], pending: [], reasons: [] }, gateways_short: [], agents_short: [] };

function routeGet(url) {
  if (url === "/xdr/connections") return Promise.resolve({ data: { data: CONN } });
  if (url === "/xdr/flows") return Promise.resolve({ data: { data: { nodes: [], links: [], table: [] } } });
  if (url.startsWith("/xdr/country/")) return Promise.resolve({ data: { data: COUNTRY } });
  if (url === "/response/endpoint") return Promise.resolve({ data: { data: { agents: [
    { agent_name: "lab-02", host_name: "rhel", os: "linux", group: null, online: true, status: "enforced", entries: 3, inbound: 2,
      outbound: 3, software: 0, backend: "nftables", rules: 5, attempts_24h: 10, warnings: [], skipped: [] }],
    groups: [{ group: "finance", agents: 0 }], summary: { targeted: 1, enforced: 1 } } } });
  if (url === "/response/blocklist") return Promise.resolve({ data: { data: [
    { ip: "89.160.20.112", source: "manual", reason: "lab", direction: "outbound", scope: "agents", scope_groups: [],
      scope_agents: ["lab-02"], scope_label: "lab-02", endpoint: { targeted: 1, enforced: 1 }, attempts_24h: 10, sites: [],
      blocked_at: new Date().toISOString() }] } });
  if (url === "/response/software") return Promise.resolve({ data: { data: [] } });
  if (url === "/response/blocking/overview") return Promise.resolve({ data: { data: { blocked: 1, by_type: { ip: 1 }, by_state: { partial: 1 },
    attempts_today: 10, recently_unblocked: 0, agents: { enforced: 1, pending: 0, offline: 0, error: 0, partial: 0 },
    gateways: { total: 0, in_sync: 0 }, sites: {} } } });
  if (url === "/response/blocking/items") return Promise.resolve({ data: { data: { total: blockingItems.length, page: 1, pages: 1, agents: [], gateways: [],
    items: blockingItems } } });
  if (url === "/me") return Promise.resolve({ data: { data: { role: "admin" } } });
  return Promise.resolve({ data: { data: {} } });
}

function renderAt(path) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="/app/xdr" element={<XdrPage />} />
        <Route path="/app/xdr/:tab" element={<XdrPage />} />
      </Routes>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  jest.clearAllMocks();
  api.get.mockImplementation(routeGet);
  api.post.mockResolvedValue({ data: { message: "ok", data: {} } });
});

test("tabs: map, connections, blocking and the embedded email security page", async () => {
  renderAt("/app/xdr");
  expect(await screen.findByRole("tab", { name: /Map/ })).toHaveAttribute("aria-selected", "true");
  expect(screen.getByRole("tab", { name: /Email security/ })).toBeInTheDocument();
  fireEvent.click(screen.getByRole("tab", { name: /Email security/ }));
  expect(await screen.findByText("email-page embedded")).toBeInTheDocument();
});

test("/app/xdr/email opens Email security directly", async () => {
  renderAt("/app/xdr/email");
  expect(await screen.findByText("email-page embedded")).toBeInTheDocument();
  expect(screen.getByRole("tab", { name: /Email security/ })).toHaveAttribute("aria-selected", "true");
});

test("connections tab marks blocked connections with direction, attempts and enforcement", async () => {
  renderAt("/app/xdr/connections");
  expect(await screen.findByText("blocked outbound · 2 after block · 10 dropped")).toBeInTheDocument();
  expect(screen.getByText("enforced")).toBeInTheDocument();
  expect(blockedText({ direction: "both", applies: false })).toBe("blocked in + out · other direction");
});

test("clicking a country opens the country drill-down with block options", async () => {
  renderAt("/app/xdr");
  const btn = await screen.findByRole("button", { name: "SE" });
  fireEvent.click(btn);
  await waitFor(() => expect(api.get).toHaveBeenCalledWith("/xdr/country/SE", expect.anything()));
  expect(await screen.findByText(/Sweden \(SE\)/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /Block country/ }));
  fireEvent.click(screen.getByRole("radio", { name: "Inbound" }));
  fireEvent.click(screen.getByRole("button", { name: "Apply block" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/xdr/country/SE/block",
    expect.objectContaining({ direction: "inbound", scope: "all", waf_geo_block: false }), expect.anything()));
});

test("blocking tab is the platform-wide Blocking dashboard: unblock turns the row green", async () => {
  blockingItems = [BLOCKED_ROW];
  api.post.mockImplementation(() => {
    blockingItems = [];                                   // the server no longer lists it as blocked
    return Promise.resolve({ data: { message: "1 item unblocked", data: { released: 1, results: [
      { key: "ip:89.160.20.112", released: true, where: ["global blocklist"], snapshot: { key: "ip:89.160.20.112", type: "ip", value: "89.160.20.112" },
        unblocked_by: "admin@example.com", unblocked_at: new Date().toISOString() }] } } });
  });
  renderAt("/app/xdr/blocking");
  expect(await screen.findByText("blocked items")).toBeInTheDocument();
  const row = await screen.findByTestId("row-ip:89.160.20.112");
  expect(within(row).getByText("Blocked")).toBeInTheDocument();
  fireEvent.click(within(row).getByRole("button", { name: "Unblock 89.160.20.112" }));
  fireEvent.click(within(row).getByRole("button", { name: "Apply unblock of 89.160.20.112" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/response/blocking/unblock", { keys: ["ip:89.160.20.112"] }, expect.anything()));
  await waitFor(() => expect(screen.getByTestId("row-ip:89.160.20.112")).toHaveAttribute("data-state", "unblocked"));
});

test("tile layers fall back when a provider fails, and no layer needs a key", () => {
  expect(layerFailing(0, 4)).toBe(true);
  expect(layerFailing(10, 3)).toBe(false);
  expect(layerFailing(2, 12)).toBe(true);
  for (const chain of Object.values(PROVIDERS)) {
    for (const p of chain) {
      expect(p.url.startsWith("https://")).toBe(true);
      expect(p.url).not.toMatch(/cartocdn|api_key|apikey|access_token|\{key\}/i);
      expect(p.options.attribution).toBeTruthy();
    }
  }
  expect(PROVIDERS.Streets[0].url).toBe("https://tile.openstreetmap.org/{z}/{x}/{y}.png");
  expect(PROVIDERS.Dark.length).toBeGreaterThan(1);
});
