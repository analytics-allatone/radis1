/**
 * v8.7 WAF fixes:
 *  - IP/CIDR and country lists accept many entries (pasted or added one by one)
 *  - the policy editor stages edits and only writes them on "Apply changes",
 *    with Discard / Close and a guard against closing with unsaved changes
 *  - a protected site can be deleted (typed confirmation)
 *  - the blocklist can block many addresses at once and unblock a selection
 *  - URL-check history entries can be deleted
 */
import React from "react";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";

import WafPage, { policyDiff, policySnapshot } from "./WafPage";
import ListEditor, { normAddr, normCountry, parseEntries } from "./ListEditor";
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

const SITE = { id: 1, name: "Net banking", hostname: "netbanking.example.in", upstream: "10.0.0.5:8080",
  mode: "enforce", tls: true, owner: "IT", events: 12, blocked: 4 };
const RULES = {
  site: SITE,
  rules: {
    managed: [{ id: 11, site_id: 1, kind: "sqli", name: "SQL injection", action: "block", enabled: true, config: {} }],
    traffic: [
      { id: 21, site_id: 1, kind: "ip_acl", name: "IP allow / deny", action: "block", enabled: true,
        config: { allow: [], deny: ["203.0.113.7"] } },
      { id: 22, site_id: 1, kind: "geo_block", name: "Geo block list", action: "block", enabled: false,
        config: { countries: [] } },
    ],
    custom: [{ id: 31, site_id: 1, kind: "custom", name: "Block admin", action: "block", enabled: true,
      config: { match: "path", pattern: "/admin/*" } }],
  },
};

function mockGets(extra = {}) {
  api.get.mockImplementation((url) => {
    const table = {
      "/waf/overview": { kpis: { sites: 1, enforcing: 1, events: 12, blocked: 4, block_rate_pct: 33 },
        sites: [SITE], timeline: [], by_kind: [], by_country: [], top_ips: [] },
      "/waf/certificates": [],
      "/waf/events": { total: 0, events: [] },
      "/waf/sites/1/rules": RULES,
      "/waf/gateways": [],
      "/waf/url-checks": [{ id: 5, url: "http://x.test/?id=1'", verdict: "malicious", score: 80, categories: ["sqli"] }],
      "/response/policy": { auto_block_bots: false, bot_threshold: 20, window_minutes: 10, raise_alert: true },
      "/response/blocklist": [
        { ip: "198.51.100.9", source: "manual", reason: "ticket 7", active: true, sites: ["netbanking.example.in"] },
        { ip: "10.9.0.0/16", source: "site policy", reason: "on the site IP deny list", active: true, sites: ["netbanking.example.in"] },
      ],
      ...extra,
    };
    return Promise.resolve({ data: { data: table[url] ?? [] } });
  });
}

beforeEach(() => {
  jest.clearAllMocks();
  mockGets();
});

describe("address and country parsing", () => {
  test("IPs and CIDRs are validated and normalised", () => {
    expect(normAddr("203.0.113.7")).toBe("203.0.113.7");
    expect(normAddr("203.0.113.7/32")).toBe("203.0.113.7");
    expect(normAddr("10.0.0.0/8")).toBe("10.0.0.0/8");
    expect(normAddr("2001:DB8::/32")).toBe("2001:db8::/32");
    expect(normAddr("::1")).toBe("::1");
    expect(normAddr("300.1.1.1")).toBeNull();
    expect(normAddr("10.0.0.0/33")).toBeNull();
    expect(normAddr("hello")).toBeNull();
  });
  test("a pasted list splits on commas, spaces and new lines, drops duplicates and reports bad entries", () => {
    const r = parseEntries("10.0.0.1, 10.0.0.0/8\n2001:db8::1 nope 10.0.0.1", "ip", ["10.0.0.0/8"]);
    expect(r.valid).toEqual(["10.0.0.1", "2001:db8::1"]);
    expect(r.invalid).toEqual(["nope"]);
  });
  test("countries accept codes and names", () => {
    expect(normCountry("in")).toBe("IN");
    expect(normCountry("India")).toBe("IN");
    expect(normCountry("Atlantis")).toBeNull();
    expect(parseEntries("RU, United States; kp", "country").valid).toEqual(["RU", "US", "KP"]);
  });
});

describe("ListEditor", () => {
  function Harness({ kind, start = [] }) {
    const [v, setV] = React.useState(start);
    return <><ListEditor kind={kind} label="Entries" values={v} onChange={setV} /><output data-testid="out">{v.join("|")}</output></>;
  }
  test("adds several entries at once, keeps adding, and removes one", () => {
    render(<Harness kind="ip" />);
    const box = screen.getByRole("textbox", { name: /Entries/ });
    fireEvent.change(box, { target: { value: "203.0.113.7 10.0.0.0/8 bogus" } });
    fireEvent.click(screen.getByRole("button", { name: "Add" }));
    expect(screen.getByTestId("out").textContent).toBe("203.0.113.7|10.0.0.0/8");
    expect(screen.getByRole("alert").textContent).toMatch(/bogus/);
    fireEvent.change(box, { target: { value: "2001:db8::/32" } });
    fireEvent.keyDown(box, { key: "Enter" });
    expect(screen.getByTestId("out").textContent).toBe("203.0.113.7|10.0.0.0/8|2001:db8::/32");
    fireEvent.click(screen.getByRole("button", { name: "Remove 10.0.0.0/8" }));
    expect(screen.getByTestId("out").textContent).toBe("203.0.113.7|2001:db8::/32");
  });
  test("countries show their names", () => {
    render(<Harness kind="country" start={["IN"]} />);
    expect(within(screen.getByRole("list", { name: /Entries/ })).getByText("India")).toBeInTheDocument();
  });
});

describe("policy draft", () => {
  test("diff lists only what changed", () => {
    const orig = policySnapshot(RULES);
    const d = JSON.parse(JSON.stringify(orig));
    d.rules[21].config.deny = ["203.0.113.7", "10.0.0.0/8"];
    d.site.mode = "monitor";
    d.deleted = [31];
    const diff = policyDiff(orig, d, { 21: "IP allow / deny", 31: "Block admin" });
    expect(diff.count).toBe(3);
    expect(diff.body.site).toEqual({ mode: "monitor" });
    expect(diff.body.rules).toEqual([{ id: 21, config: { allow: [], deny: ["203.0.113.7", "10.0.0.0/8"] } }]);
    expect(diff.body.delete_rules).toEqual([31]);
  });
});

describe("WAF page", () => {
  async function openPolicy() {
    render(<WafPage />);
    fireEvent.click(await screen.findByRole("button", { name: "Policy" }));
    return screen.findByRole("dialog", { name: /Policy for/ });
  }

  test("edits are staged until Apply, then sent as one request", async () => {
    const dlg = await openPolicy();
    await within(dlg).findByText("SQL injection");
    expect(within(dlg).getByText("No unsaved changes")).toBeInTheDocument();
    expect(within(dlg).getByRole("button", { name: "Apply changes" })).toBeDisabled();

    fireEvent.click(within(dlg).getByRole("switch", { name: /Disable SQL injection/ }));
    fireEvent.click(within(dlg).getByRole("button", { name: "Monitor only" }));
    expect(api.patch).not.toHaveBeenCalled();            // nothing written yet
    expect(within(dlg).getByText("2 unsaved changes")).toBeInTheDocument();

    api.put.mockResolvedValue({ data: { data: RULES, message: "2 change(s) applied" } });
    fireEvent.click(within(dlg).getByRole("button", { name: "Apply changes" }));
    await waitFor(() => expect(api.put).toHaveBeenCalledTimes(1));
    const [url, body] = api.put.mock.calls[0];
    expect(url).toBe("/waf/sites/1/policy");
    expect(body.site).toEqual({ mode: "monitor" });
    expect(body.rules).toEqual([{ id: 11, enabled: false }]);
  });

  test("Discard throws the draft away; closing with changes asks first", async () => {
    const dlg = await openPolicy();
    await within(dlg).findByText("SQL injection");
    fireEvent.click(within(dlg).getByRole("switch", { name: /Disable SQL injection/ }));
    fireEvent.click(within(dlg).getByRole("button", { name: "Discard" }));
    expect(within(dlg).getByText("No unsaved changes")).toBeInTheDocument();

    fireEvent.click(within(dlg).getByRole("switch", { name: /Disable SQL injection/ }));
    fireEvent.click(within(dlg).getByRole("button", { name: "Close" }));
    expect(within(dlg).getByText(/apply before closing/)).toBeInTheDocument();
    fireEvent.click(within(dlg).getByRole("button", { name: /Discard & close/ }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: /Policy for/ })).toBeNull());
    expect(api.put).not.toHaveBeenCalled();
  });

  test("deny list takes several addresses and an unblock is just removing a chip", async () => {
    const dlg = await openPolicy();
    await within(dlg).findByText("IP allow / deny");
    fireEvent.click(within(dlg).getAllByRole("button", { name: "configure" })[0]);
    const deny = within(dlg).getByRole("textbox", { name: /Deny list/ });
    fireEvent.change(deny, { target: { value: "198.51.100.0/24, 2001:db8::5" } });
    fireEvent.keyDown(deny, { key: "Enter" });
    fireEvent.click(within(dlg).getByRole("button", { name: "Remove 203.0.113.7" }));
    api.put.mockResolvedValue({ data: { data: RULES, message: "ok" } });
    fireEvent.click(within(dlg).getByRole("button", { name: "Apply changes" }));
    await waitFor(() => expect(api.put).toHaveBeenCalled());
    expect(api.put.mock.calls[0][1].rules).toEqual([
      { id: 21, config: { allow: [], deny: ["198.51.100.0/24", "2001:db8::5"] } }]);
  });

  test("a protected site can be deleted after typing its hostname", async () => {
    render(<WafPage />);
    fireEvent.click(await screen.findByRole("button", { name: "Delete" }));
    const dlg = await screen.findByRole("dialog", { name: /Stop protecting netbanking/ });
    const go = within(dlg).getByRole("button", { name: "Stop protecting" });
    expect(go).toBeDisabled();
    fireEvent.change(within(dlg).getByLabelText("Confirm hostname"), { target: { value: "netbanking.example.in" } });
    api.delete.mockResolvedValue({ data: { message: "netbanking.example.in is no longer protected" } });
    fireEvent.click(go);
    await waitFor(() => expect(api.delete).toHaveBeenCalledWith("/waf/sites/1",
      expect.objectContaining({ params: { keep_events: false } })));
    expect(await screen.findByText(/no longer protected/)).toBeInTheDocument();
  });

  test("blocklist: block many at once, unblock a selection", async () => {
    render(<WafPage />);
    fireEvent.click(await screen.findByRole("tab", { name: /Response/ }));
    const box = await screen.findByRole("textbox", { name: /Addresses to block/ });
    // a multi-line list pasted from a ticket or spreadsheet
    fireEvent.paste(box, { clipboardData: { getData: () => "203.0.113.50\n198.51.100.0/24" } });
    api.post.mockResolvedValue({ data: { message: "2 addresses blocked" } });
    fireEvent.click(screen.getByRole("button", { name: /Block 2 addresses/ }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/response/block",
      expect.objectContaining({ ips: ["203.0.113.50", "198.51.100.0/24"], deny_on_sites: true }), expect.anything()));

    api.post.mockClear();
    fireEvent.click(await screen.findByLabelText("Select 198.51.100.9"));
    fireEvent.click(screen.getByLabelText("Select 10.9.0.0/16"));
    fireEvent.click(screen.getByRole("button", { name: /Unblock selected \(2\)/ }));
    api.post.mockResolvedValue({ data: { message: "2 addresses released" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply unblock" }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/response/unblock",
      { ips: ["198.51.100.9", "10.9.0.0/16"] }, expect.anything()));
  });

  test("URL-check history entries can be deleted", async () => {
    render(<WafPage />);
    fireEvent.click(await screen.findByRole("tab", { name: /URL detection/ }));
    api.delete.mockResolvedValue({ data: {} });
    fireEvent.click(await screen.findByRole("button", { name: /Delete http:\/\/x.test/ }));
    await waitFor(() => expect(api.delete).toHaveBeenCalledWith("/waf/url-checks/5", expect.anything()));
  });
});
