import React from "react";
import { render, screen, fireEvent, within, waitFor } from "@testing-library/react";
import "@testing-library/jest-dom";

import api from "../api/api";
import ApmBrowser, { BrowserSetup, PhaseBar } from "./ApmBrowser";
import ApmGeo, { breakBand } from "./ApmGeo";
import ClientIp from "./ClientIp";
import MinuteLine from "./MinuteLine";
import WlsCustomAlerts, { RequestLogDownload } from "./ApmWlsCustom";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), patch: jest.fn(), delete: jest.fn() } }));
jest.mock("./ApmWlsThreads", () => ({ __esModule: true, saveText: jest.fn() }));

const ok = (data, message) => Promise.resolve({ data: { data, message } });
beforeEach(() => jest.clearAllMocks());

// ── the visitor's address ────────────────────────────────────────────────────
test("a WebLogic request behind a web server shows the visitor, and says where the address is from", () => {
  const { rerender } = render(<ClientIp r={{ client_ip: "203.0.113.50", client_via: "0:0:0:0:0:0:0:1", client_matched: "time" }} />);
  expect(screen.getByText("via web server")).toBeInTheDocument();
  expect(screen.getByTitle(/WebLogic logged 0:0:0:0:0:0:0:1/)).toHaveTextContent("203.0.113.50");
  rerender(<ClientIp r={{ client_ip: "127.0.0.1", client_note: "Tick WebLogic Plug-In Enabled" }} />);
  expect(screen.getByText("web server's address")).toBeInTheDocument();
  expect(screen.getByTitle("Tick WebLogic Plug-In Enabled")).toBeInTheDocument();
  rerender(<ClientIp r={{ client_ip: "198.51.100.7" }} />);
  expect(screen.queryByText(/web server/)).toBeNull();
});

// ── one point per minute ─────────────────────────────────────────────────────
test("the line chart says one point per minute and a chosen minute is handed on", () => {
  const pick = jest.fn();
  const pts = [{ t: "2026-11-20T10:00:00Z", requests: 4 }, { t: "2026-11-20T10:01:00Z", requests: 9 }, { t: "2026-11-20T10:02:00Z", requests: 2 }];
  render(<MinuteLine title="Requests over time" points={pts} lines={[{ key: "requests", name: "Requests", color: "red" }]} onPick={pick} format={(v) => `${v} req`} />);
  expect(screen.getByText(/one point per minute; click a point to see the requests of that minute/)).toBeInTheDocument();
  const sel = screen.getByRole("combobox", { name: "Requests over time: time" });
  expect(within(sel).getAllByRole("option")).toHaveLength(4);
  expect(within(sel).getAllByRole("option")[2]).toHaveTextContent("9 req");
  fireEvent.change(sel, { target: { value: "1" } });
  expect(pick).toHaveBeenCalledWith(1);
});

test("a window over a day says how wide a point is; an empty one says so", () => {
  render(<MinuteLine title="Heap" points={[]} step={900} lines={[{ key: "v", name: "v", color: "red" }]} empty="No heap reading in this window." />);
  expect(screen.getByText(/one point per 15 minutes/)).toBeInTheDocument();
  expect(screen.getByText("No heap reading in this window.")).toBeInTheDocument();
});

// ── your own WebLogic alerts ─────────────────────────────────────────────────
const KINDS = { log_text: { label: "Text in the server log", unit: "lines", match: "Text or BEA code (required)", default: 1 },
  slow_request: { label: "Slow requests", unit: "ms", match: "Part of the path (optional)", default: 5000 },
  http_errors: { label: "HTTP 5xx answers", unit: "answers", match: "Part of the path (optional)", default: 5 }, heap: { label: "JVM heap", unit: "percent", match: null, default: 85 } };
const ALERT = { id: 4, name: "Pool exhausted", kind: "log_text", enabled: true, agent_name: null, match: "BEA-001129", threshold: 3, min_count: 1, window_minutes: 5,
  severity: 4, note: "Start the listener", rule_id: "WLS-CUSTOM-4", sentence: "3 or more server-log line(s) containing 'BEA-001129' in 5 min", last_raised: null };

test("an alert is defined in a form and stored only with Save; delete asks first; check now reports", async () => {
  api.get.mockImplementation(() => ok({ alerts: [ALERT], kinds: KINDS, immediate: { gap_s: 5 } }));
  api.post.mockImplementation((url) => (url.endsWith("check-now") ? ok({ raised: 2, error: null }) : ok({ id: 9 })));
  api.delete.mockImplementation(() => ok({ id: 4 }));
  render(<WlsCustomAlerts agent="ARYANFOOD" isAdmin />);
  const row = await screen.findByTestId("wls-custom-4");
  expect(row).toHaveTextContent("Raised at 3 or more server-log line(s) containing 'BEA-001129' in 5 min. Not raised yet.");
  expect(row).toHaveTextContent("What to do: Start the listener");
  expect(screen.getByText(/checked the moment the agent's WebLogic data arrives/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Add an alert" }));
  const save = screen.getByRole("button", { name: "Save" });
  expect(save).toBeDisabled();
  fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Slow forms" } });
  fireEvent.change(screen.getByLabelText("Raised by"), { target: { value: "slow_request" } });
  expect(screen.getByLabelText("Took this long, ms (or longer)")).toHaveValue(5000);
  fireEvent.change(screen.getByLabelText("Part of the path (optional)"), { target: { value: "/forms/" } });
  fireEvent.change(screen.getByLabelText("Such requests (or more)"), { target: { value: "3" } });
  fireEvent.click(screen.getByRole("checkbox", { name: /only for ARYANFOOD/ }));
  expect(api.post).not.toHaveBeenCalled();
  fireEvent.click(save);
  await screen.findByText("The alert was saved.");
  expect(api.post).toHaveBeenCalledWith("/apm/weblogic/custom-alerts", { name: "Slow forms", kind: "slow_request", enabled: true, agent_name: "ARYANFOOD", match: "/forms/",
    threshold: 5000, min_count: 3, window_minutes: 5, severity: 3, note: null }, expect.anything());
  fireEvent.click(screen.getByRole("button", { name: "Delete Pool exhausted" }));
  expect(api.delete).not.toHaveBeenCalled();
  fireEvent.click(within(screen.getByRole("group", { name: "Delete Pool exhausted" })).getByRole("button", { name: "Delete" }));
  await screen.findByText("The alert was deleted.");
  fireEvent.click(screen.getByRole("button", { name: "Check all alerts now" }));
  expect(await screen.findByText(/Checked now: 2 new alert\(s\)/)).toBeInTheDocument();
});

test("a text alert needs its text; someone who is not an admin sees the alerts without buttons", async () => {
  api.get.mockImplementation(() => ok({ alerts: [ALERT], kinds: KINDS, immediate: { gap_s: 5 } }));
  const { unmount } = render(<WlsCustomAlerts agent="A" isAdmin />);
  fireEvent.click(await screen.findByRole("button", { name: "Add an alert" }));
  fireEvent.change(screen.getByLabelText("Name"), { target: { value: "x" } });
  fireEvent.change(screen.getByLabelText("Text or BEA code (required)"), { target: { value: "ab" } });
  expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
  fireEvent.change(screen.getByLabelText("Text or BEA code (required)"), { target: { value: "ORA-12541" } });
  expect(screen.getByRole("button", { name: "Save" })).toBeEnabled();
  unmount();
  render(<WlsCustomAlerts agent="A" isAdmin={false} />);
  await screen.findByTestId("wls-custom-4");
  expect(screen.queryByRole("button", { name: "Add an alert" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Delete Pool exhausted" })).toBeNull();
});

test("the request log of the period is fetched and saved as a file", async () => {
  const { saveText } = require("./ApmWlsThreads");
  api.get.mockResolvedValue({ data: "time_utc,server\n2026-11-20 10:00:00,WLS_FORMS\n" });
  render(<RequestLogDownload agent="ARYAN FOOD" hours={6} />);
  fireEvent.click(screen.getByRole("button", { name: /Download the request log of this period/ }));
  await waitFor(() => expect(saveText).toHaveBeenCalledWith("weblogic-requests-ARYAN_FOOD.csv", "time_utc,server\n2026-11-20 10:00:00,WLS_FORMS\n"));
  expect(api.get).toHaveBeenCalledWith("/apm/weblogic/requests-export", expect.objectContaining({ params: { agent: "ARYAN FOOD", hours: 6 }, responseType: "text" }));
});

// ── Browser ──────────────────────────────────────────────────────────────────
const PH = [["redirect_ms", "Redirects", 0], ["dns_ms", "DNS lookup", 12], ["connect_ms", "Connection", 60], ["wait_ms", "Waiting for the server", 1400],
  ["download_ms", "Download", 30], ["dom_ms", "Building the page", 300], ["load_ms", "Images and late scripts", 198]].map(([key, label, avg_ms]) => ({ key, label, avg_ms, pct: Math.round(avg_ms / 20), what: `what ${label}` }));
const row = (o) => ({ loads: 10, avg_ms: 2000, p75_ms: 2400, server_ms: 1400, browser_ms: 498, network_ms: 72, ...o });
const SUMMARY = { loads: 40, avg_ms: 2000, p75_ms: 2400, p95_ms: 5200, ttfb_ms: 1500, fcp_ms: 1700, lcp_p75_ms: null, phases: PH, step_seconds: 60,
  finding: "Of 2000 ms an average page load takes, 1400 ms (70 %) is the server side (WAF, web server, application, database).",
  by_browser: [row({ browser: "Chrome" }), row({ browser: "Edge", loads: 4 })], by_device: [], by_path: [row({ path: "/shop/cart" })], by_country: [row({ country: "AE" })],
  by_site: [row({ site: "shop.example.in" })], series: [{ t: "2026-11-20T10:00:00Z", loads: 4, avg_ms: 2000, server_ms: 1400, browser_ms: 498 }],
  slowest: [{ at: "2026-11-20T10:00:00Z", site: "shop.example.in", path: "/shop/cart", browser: "Edge", device: "desktop", country: "AE", total_ms: 9100,
    phases: { redirect_ms: 0, dns_ms: 10, connect_ms: 90, wait_ms: 8000, download_ms: 100, dom_ms: 600, load_ms: 300 } }] };
const SETUP = { waf_sites: [{ id: 5, name: "shop", hostname: "shop.example.in", enabled: false, loads_24h: 0 }], sites: [{ id: 2, name: "erp.example.in", enabled: true, loads_24h: 7,
  snippet: '<script async src="https://radis.example.in/api/v1/apm-rum/rum.js?k=rk_abc"></script>' }], console_url: "http://80.225.239.163:8000", console_https: false,
  what_is_sent: "One request per page load with times in milliseconds and the page path. No cookies, no page content, no query values.", snippet_note: "The snippet loads from this console." };

test("the Browser page names where the time goes and drills down by page, browser and country", async () => {
  const asked = [];
  api.get.mockImplementation((url, cfg) => { if (url === "/apm/browser") { asked.push(cfg.params); return ok(SUMMARY); } return ok(SETUP); });
  render(<ApmBrowser hours={6} isAdmin />);
  expect(await screen.findByText(/1400 ms \(70 %\) is the server side/)).toBeInTheDocument();
  expect(screen.getByRole("img", { name: /Average page load by phase: DNS 12 ms, Connection 60 ms, Server 1.40 s/ })).toBeInTheDocument();
  expect(screen.getByRole("row", { name: /Waiting for the server/ })).toHaveTextContent("70 %");
  expect(screen.getByText("Main content shown (3 of 4)").parentElement).toHaveTextContent("-");
  fireEvent.click(screen.getByRole("button", { name: "Only page /shop/cart" }));
  fireEvent.click(await screen.findByRole("button", { name: "Only browser Edge" }));
  fireEvent.click(await screen.findByRole("button", { name: /Only country United Arab Emirates/ }));
  await waitFor(() => expect(asked[asked.length - 1]).toEqual({ hours: 6, path: "/shop/cart", browser: "Edge", country: "AE" }));
  expect(screen.getByRole("group", { name: "Filters" })).toHaveTextContent("Page: /shop/cart");
  fireEvent.click(screen.getByRole("button", { name: "Remove the filter Browser Edge" }));
  await waitFor(() => expect(asked[asked.length - 1]).toEqual({ hours: 6, path: "/shop/cart", country: "AE" }));
  expect(screen.getByRole("img", { name: /Load of \/shop\/cart: .*Server 8.00 s/ })).toBeInTheDocument();
});

test("no browser times yet: the page says how to get them; the script is switched per site with a button", async () => {
  let setup = SETUP;
  api.get.mockImplementation((url) => (url === "/apm/browser" ? ok({ ...SUMMARY, loads: 0, finding: null, slowest: [], phases: [] }) : ok(setup)));
  api.put.mockImplementation(() => { setup = { ...SETUP, waf_sites: [{ ...SETUP.waf_sites[0], enabled: true }] }; return ok({}, "browser timing on for shop.example.in - the gateways follow with their next sync (about 10 s)"); });
  api.post.mockImplementation(() => ok({}, "application registered"));
  render(<ApmBrowser hours={6} isAdmin />);
  expect(await screen.findByText(/No page sent its browser times in this window/)).toBeInTheDocument();
  const sw = await screen.findByRole("button", { name: "Switch on the browser script for shop.example.in" });
  expect(screen.getByText(/No cookies, no page content/)).toBeInTheDocument();
  expect(screen.getByText(/which is not https/)).toBeInTheDocument();
  expect(screen.getByText(/rum\.js\?k=rk_abc/)).toBeInTheDocument();
  fireEvent.click(sw);
  expect(await screen.findByRole("status")).toHaveTextContent("browser timing on for shop.example.in");
  expect(api.put).toHaveBeenCalledWith("/apm/browser/waf-sites/5", { enabled: true }, expect.anything());
  expect(await screen.findByRole("button", { name: "Switch off the browser script for shop.example.in" })).toBeInTheDocument();
  const add = screen.getByRole("button", { name: "Make its script line" });
  expect(add).toBeDisabled();
  fireEvent.change(screen.getByLabelText("Host name of the application"), { target: { value: " crm.example.in " } });
  fireEvent.click(add);
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/apm/browser/sites", { name: "crm.example.in" }, expect.anything()));
  // removing an application asks first
  fireEvent.click(screen.getByRole("button", { name: "Remove erp.example.in" }));
  expect(api.delete).not.toHaveBeenCalled();
  fireEvent.click(within(screen.getByRole("group", { name: "Remove erp.example.in" })).getByRole("button", { name: "Cancel" }));
  expect(api.delete).not.toHaveBeenCalled();
});

test("someone who is not an admin sees where the script runs but cannot change it", async () => {
  api.get.mockImplementation(() => ok(SETUP));
  render(<BrowserSetup isAdmin={false} />);
  await screen.findByText("shop.example.in");
  expect(screen.queryByRole("button", { name: /Switch on/ })).toBeNull();
  expect(screen.queryByLabelText("Host name of the application")).toBeNull();
});

test("a phase bar reads its phases out", () => {
  render(<PhaseBar phases={{ dns_ms: 5, wait_ms: 500, dom_ms: 0 }} total={505} label="Load of /x" />);
  expect(screen.getByRole("img")).toHaveAccessibleName("Load of /x: DNS 5 ms, Server 500 ms; whole load 505 ms");
});

// ── Geography ────────────────────────────────────────────────────────────────
const c = (o) => ({ requests: 100, visitors: 20, avg_ms: 200, p95_ms: 600, band: "fast", breaks: 0, break_pct: 0, break_high: false, errors_5xx: 0, page_loads: 0, page_avg_ms: null, browser_network_ms: null, ...o });
const GEO = { window_hours: 6, requests: 300, breaks: 31, break_pct: 10.33, source: "WAF gateway request timings", empty_why: null, unknown: null,
  legend: { fast_below_ms: 1000, very_slow_from_ms: 3000, break_high_pct: 5, break_statuses: [499, 408] },
  countries: [c({ country: "IN" }), c({ country: "AE", avg_ms: 1500, band: "slow", breaks: 30, break_pct: 30, break_high: true, browser_network_ms: 720 }), c({ country: "US", avg_ms: 4200, band: "very_slow", breaks: 1, break_pct: 1 })],
  findings: [{ country: "AE", kind: "network", text: "30.0 % of the requests from AE broke on the network (30 of 100; all countries: 10.33 %)." }] };

test("the map colours countries by time or by network breaks, and the table says the same in numbers", async () => {
  api.get.mockImplementation(() => ok(GEO));
  const go = jest.fn();
  const { container } = render(<ApmGeo hours={6} onCountry={go} />);
  await screen.findByRole("img", { name: "World map: average request time by country" });
  const cls = (name) => [...container.querySelectorAll("path")].find((p) => p.querySelector("title")?.textContent.startsWith(name)).getAttribute("class");   // eslint-disable-line testing-library/no-node-access, testing-library/no-container
  expect(cls("India")).toContain("apm-geo-fast");
  expect(cls("United Arab Emirates")).toContain("apm-geo-slow");
  expect(cls("United States")).toContain("apm-geo-very_slow");
  expect(cls("Brazil")).toContain("apm-geo-none");
  expect(screen.getByText(/31 \(10.33 %\) broke on the network/)).toBeInTheDocument();
  expect(screen.getByText(/of the requests from United Arab Emirates broke on the network/)).toBeInTheDocument();
  const ae = screen.getByRole("row", { name: /United Arab Emirates/ });
  expect(ae).toHaveTextContent("30 % (30)high");
  expect(within(ae).getByText("slow")).toBeInTheDocument();
  expect(ae).toHaveTextContent("720 ms");
  expect(screen.getByRole("row", { name: /India/ })).toHaveTextContent("no browser times");
  fireEvent.click(screen.getByRole("button", { name: "Network breaks" }));
  await screen.findByRole("img", { name: /share of requests that broke on the network/ });
  expect(cls("United Arab Emirates")).toContain("apm-geo-very_slow");
  expect(cls("United States")).toContain("apm-geo-fast");
  expect(screen.getByText(/high: 5 % or more and far above the others/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Requests from India" }));
  expect(go).toHaveBeenCalledWith("IN");
});

test("no gateway traffic: the page says why there is no country", async () => {
  api.get.mockImplementation(() => ok({ ...GEO, requests: 0, breaks: 0, countries: [], findings: [], empty_why: "No request passed a WAF gateway in this window." }));
  render(<ApmGeo hours={6} />);
  expect(await screen.findByText("No request passed a WAF gateway in this window.")).toBeInTheDocument();
  expect(screen.queryByRole("img")).toBeNull();
});

test("the colour of network breaks follows the share", () => {
  expect([breakBand(null), breakBand({ requests: 10, break_pct: 0 }, { break_high_pct: 5 }), breakBand({ requests: 10, break_pct: 3 }, { break_high_pct: 5 }),
    breakBand({ requests: 10, break_pct: 30, break_high: true }, { break_high_pct: 5 })]).toEqual(["none", "fast", "slow", "very_slow"]);
});
