import React from "react";
import { render, screen, waitFor, fireEvent, within } from "@testing-library/react";

import api from "../api/api";
import BlockingDashboard, { whereText } from "./BlockingDashboard";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn() } }));
jest.mock("recharts", () => {
  const R = jest.requireActual("recharts");
  return { ...R, ResponsiveContainer: ({ children }) => <div style={{ width: 500, height: 200 }}>{children}</div> };
});

const NOW = new Date().toISOString();
const ENF = (state, extra = {}) => ({ state, enforcing: [], pending: [], reasons: [], gateways: { total: 0, applied: 0, pending: 0, error: 0 },
  sites: { total: 0, enforced: 0 }, agents: { targeted: 0, enforced: 0, pending: 0, offline: 0, error: 0, partial: 0, skipped: 0 }, ...extra });

const IP = {
  key: "ip:203.0.113.7", type: "ip", value: "203.0.113.7", label: "203.0.113.7", detail: null, reason: "lab attacker", blocked_by: "soc@bank.in",
  blocked_at: NOW, source: "manual", direction: "both", scope: "all", scope_groups: [], scope_agents: [], scope_label: "all agents", expires_at: null,
  active: true, state: "partial", attempts: { total: 4, today: 4, last: NOW, sources: { waf: 1, endpoint: 3 } },
  enforcement: ENF("partial", { enforcing: ["1 gateway · 1 site", "1 agent"], pending: ["1 agent pending"], reasons: ["pc-2 runs an agent older than v8.8"],
    gateways: { total: 2, applied: 1, pending: 1, error: 0 }, sites: { total: 1, enforced: 1 },
    agents: { targeted: 2, enforced: 1, pending: 1, offline: 0, error: 0, partial: 0, skipped: 0 } }),
  sites_count: 1, gateways_count: 2, agents_count: 2,
  gateways_short: [{ name: "gw-a", state: "applied" }, { name: "gw-b", state: "offline" }],
  agents_short: [{ agent_name: "pc-1", status: "enforced" }, { agent_name: "pc-2", status: "pending" }],
};
const KP = {
  key: "country:KP", type: "country", value: "KP", label: "KP", detail: null, reason: null, blocked_by: "soc@bank.in", blocked_at: NOW,
  source: "WAF site policy", direction: "inbound", scope: "none", scope_label: "WAF sites", expires_at: null, active: true, state: "not_enforced",
  attempts: { total: 0, today: 0, last: null, sources: { waf: 0, endpoint: 0 } },
  enforcement: ENF("not_enforced", { reasons: ["no gateway has a GeoIP database — countries cannot be matched", "app.bank.in is in monitor mode"] }),
  sites_count: 1, gateways_count: 1, agents_count: 0, gateways_short: [{ name: "gw-a", state: "no_geoip" }], agents_short: [],
};
const SW = {
  key: "software:12", type: "software", value: "12", label: "tool.exe", detail: "cannot run · C:\\Tools\\tool.exe", reason: "unsanctioned",
  blocked_by: "soc@bank.in", blocked_at: NOW, source: "software block", direction: null, scope: "all", scope_label: "all agents", expires_at: null,
  active: true, state: "enforced", attempts: { total: 1, today: 1, last: NOW, sources: { waf: 0, endpoint: 1 } },
  enforcement: ENF("enforced", { enforcing: ["1 agent"], agents: { targeted: 1, enforced: 1, pending: 0, offline: 0, error: 0, partial: 0, skipped: 0 } }),
  sites_count: 0, gateways_count: 0, agents_count: 1, gateways_short: [], agents_short: [{ agent_name: "pc-1", status: "enforced" }],
};
const OVERVIEW = {
  blocked: 3, by_type: { ip: 1, country: 1, path: 0, category: 0, software: 1, ai_provider: 0, email: 0 },
  by_state: { enforced: 1, partial: 1, pending: 0, not_enforced: 1 }, attempts_today: 5, recently_unblocked: 0,
  agents: { targeted: 2, enforced: 1, pending: 1, offline: 0, error: 0, partial: 0, skipped: 0 },
  gateways: { total: 2, in_sync: 1, offline: 1, error: 0 }, sites: { total: 1, served: 1, enforce: 1 }, generated_at: NOW,
};
const FULL = {
  ...IP,
  gateways: [{ id: 1, name: "gw-a", state: "applied", served_version: "abc123", applied_version: "abc123", applied_at: NOW, note: null },
    { id: 2, name: "gw-b", state: "offline", served_version: "abc000", applied_version: "abc000", last_seen: NOW, note: "gateway offline — applies the change when it reconnects" }],
  sites: [{ site_id: 1, hostname: "app.bank.in", mode: "enforce", how: "blocklist + ip_acl", enforced: true, note: null, gateways: ["gw-a"] }],
  agents: [{ agent_name: "pc-1", status: "enforced", backend: "windows-firewall", rules: 4, inbound: true, outbound: true, reported_at: NOW, version: "8.9.0" },
    { agent_name: "pc-2", status: "pending", note: "no enforcement report yet — the agent needs v8.8 (rebuild and redeploy)", online: true, version: "8.7.0" }],
  timeline: { hours: 168, bucket_minutes: 60, timeline: [{ t: NOW, waf: 1, endpoint: 3 }],
    recent: [{ timestamp: NOW, where: "pc-1", what: "outbound 203.0.113.7:443", who: "chrome.exe", detail: "3 dropped" }] },
};

let items;
beforeEach(() => {
  jest.clearAllMocks();
  items = [KP, IP, SW];
  api.get.mockImplementation((url, cfg) => {
    if (url === "/response/blocking/overview") return Promise.resolve({ data: { data: OVERVIEW } });
    if (url === "/response/blocking/items") {
      const p = cfg?.params || {};
      let rows = items;
      if (p.type) rows = rows.filter((r) => r.type === p.type);
      if (p.status) rows = rows.filter((r) => r.state === p.status);
      return Promise.resolve({ data: { data: { items: rows, total: rows.length, page: 1, page_size: 50, pages: 1, agents: [], gateways: [], generated_at: NOW } } });
    }
    if (url === "/response/blocking/item") return Promise.resolve({ data: { data: FULL } });
    if (url === "/response/endpoint") return Promise.resolve({ data: { data: { agents: [], groups: [] } } });
    if (url === "/me") return Promise.resolve({ data: { data: { role: "admin" } } });
    return Promise.resolve({ data: { data: {} } });
  });
  api.post.mockImplementation((url, body) => {
    if (url === "/response/blocking/unblock") {
      items = items.filter((r) => !body.keys.includes(r.key));      // the server no longer lists them as active
      return Promise.resolve({ data: { message: `${body.keys.length} item(s) unblocked`, data: { released: body.keys.length,
        results: body.keys.map((k) => ({ key: k, released: true, where: ["global blocklist"], snapshot: { key: k, type: k.split(":")[0], value: k.split(":")[1] },
          unblocked_by: "admin@example.com", unblocked_at: NOW })) } } });
    }
    if (url === "/response/blocking/reblock") {
      items = [...items, IP];
      return Promise.resolve({ data: { message: "1 item blocked again", data: { restored: 1, results: [] } } });
    }
    return Promise.resolve({ data: { message: "done", data: {} } });
  });
});

test("whereText", () => {
  expect(whereText(IP)).toBe("1 gateway · 1 site · 1 agent · 1 agent pending");
  expect(whereText(KP)).toBe("nowhere");
  expect(whereText({ state: "unblocked" })).toBe("removed everywhere");
});

test("lists every blocked item with KPIs, states, where enforced and the not-enforced reason", async () => {
  render(<BlockingDashboard />);
  await screen.findByTestId("row-ip:203.0.113.7");
  expect(screen.getByText("3")).toBeInTheDocument();                              // blocked items KPI
  expect(screen.getByText("1 / 1 / 0")).toBeInTheDocument();                      // agents enforcing / pending / error
  expect(screen.getByText("1 / 2")).toBeInTheDocument();                          // gateways in sync
  const ipRow = screen.getByTestId("row-ip:203.0.113.7");
  expect(ipRow).toHaveAttribute("data-state", "partial");
  expect(within(ipRow).getByText("Blocked")).toBeInTheDocument();
  expect(within(ipRow).getByText("1 gateway · 1 site · 1 agent · 1 agent pending")).toBeInTheDocument();
  expect(within(ipRow).getByText("soc@bank.in")).toBeInTheDocument();
  expect(within(ipRow).getByText("lab attacker")).toBeInTheDocument();
  expect(within(ipRow).getByText("4")).toBeInTheDocument();                        // attempts
  // amber "not enforced" with the reason, sorted first
  const kpRow = screen.getByTestId("row-country:KP");
  expect(kpRow).toHaveAttribute("data-state", "not_enforced");
  expect(within(kpRow).getByText("Not enforced")).toBeInTheDocument();
  expect(within(kpRow).getByText(/no gateway has a GeoIP database/)).toBeInTheDocument();
  expect(within(kpRow).getByText(/\(\+1\)/)).toBeInTheDocument();
  const rows = screen.getAllByRole("row").slice(1);
  expect(rows[0]).toBe(kpRow);
  // software row shows its detail
  expect(screen.getByText(/cannot run/)).toBeInTheDocument();
});

test("unlock turns the row green 'Unblocked' with who/when and Undo re-blocks it", async () => {
  render(<BlockingDashboard />);
  const ipRow = await screen.findByTestId("row-ip:203.0.113.7");
  fireEvent.click(within(ipRow).getByRole("button", { name: "Unblock 203.0.113.7" }));
  expect(api.post).not.toHaveBeenCalled();                                          // confirms in the page first
  fireEvent.click(within(ipRow).getByRole("button", { name: "Apply unblock of 203.0.113.7" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/response/blocking/unblock", { keys: ["ip:203.0.113.7"] }, expect.anything()));
  const green = await screen.findByTestId("row-ip:203.0.113.7");
  await waitFor(() => expect(green).toHaveAttribute("data-state", "unblocked"));
  expect(green.className).toContain("bd-row-unblocked");
  expect(within(green).getByText("Unblocked")).toBeInTheDocument();
  expect(within(green).getByText(/by admin@example.com/)).toBeInTheDocument();
  expect(within(green).getByText("removed everywhere")).toBeInTheDocument();
  expect(within(green).queryByRole("button", { name: /^Unblock/ })).toBeNull();
  // the row stays while the server's list no longer has it, with an Undo
  fireEvent.click(within(green).getByRole("button", { name: "Undo unblock of 203.0.113.7" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/response/blocking/reblock",
    { snapshots: [{ key: "ip:203.0.113.7", type: "ip", value: "203.0.113.7" }] }, expect.anything()));
  await waitFor(() => expect(screen.getByTestId("row-ip:203.0.113.7")).toHaveAttribute("data-state", "partial"));
});

test("bulk select + Unblock selected asks in the page, then unblocks every selected key", async () => {
  render(<BlockingDashboard />);
  await screen.findByTestId("row-ip:203.0.113.7");
  fireEvent.click(screen.getByRole("checkbox", { name: "Select all" }));
  expect(screen.getByText("3 selected")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /Unblock selected/ }));
  expect(api.post).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Apply unblock" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/response/blocking/unblock",
    { keys: ["country:KP", "ip:203.0.113.7", "software:12"] }, expect.anything()));
  await waitFor(() => expect(screen.getAllByText("Unblocked", { selector: ".bd-state" })).toHaveLength(3));
});

test("filters by type and state and the drawer shows the full enforcement matrix", async () => {
  render(<BlockingDashboard />);
  await screen.findByTestId("row-ip:203.0.113.7");
  fireEvent.change(screen.getByLabelText("Type"), { target: { value: "software" } });
  await waitFor(() => expect(api.get).toHaveBeenCalledWith("/response/blocking/items", expect.objectContaining({ params: expect.objectContaining({ type: "software" }) })));
  await waitFor(() => expect(screen.queryByTestId("row-ip:203.0.113.7")).toBeNull());
  expect(screen.getByTestId("row-software:12")).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Type"), { target: { value: "" } });
  fireEvent.click(await screen.findByRole("button", { name: "Details of 203.0.113.7" }));
  await waitFor(() => expect(api.get).toHaveBeenCalledWith("/response/blocking/item", expect.objectContaining({ params: { key: "ip:203.0.113.7" } })));
  expect(await screen.findByText("WAF gateways")).toBeInTheDocument();
  expect(screen.getAllByText("gw-a", { selector: ".ipd-row-main" }).length).toBeGreaterThan(0);
  expect(screen.getByText(/gateway offline — applies the change/)).toBeInTheDocument();
  expect(screen.getByText("app.bank.in")).toBeInTheDocument();
  expect(screen.getByText(/needs v8.8/)).toBeInTheDocument();
  expect(screen.getByText(/outbound 203.0.113.7:443/)).toBeInTheDocument();
  expect(screen.getByRole("heading", { name: /Attempts since blocked/ })).toBeInTheDocument();
});

test("empty state tells where blocks come from", async () => {
  api.get.mockImplementation((url) => {
    if (url === "/response/blocking/overview") return Promise.resolve({ data: { data: { ...OVERVIEW, blocked: 0, recently_unblocked: 0, by_type: {}, by_state: {} } } });
    if (url === "/response/blocking/items") return Promise.resolve({ data: { data: { items: [], total: 0, page: 1, pages: 1, agents: [], gateways: [] } } });
    return Promise.resolve({ data: { data: {} } });
  });
  render(<BlockingDashboard />);
  expect(await screen.findByText(/Nothing is blocked/)).toBeInTheDocument();
});

// ── v9.1: multi-line bulk block + bulk software dialog ─────────────────────
test("Block addresses: pasted lines are validated live, ranges expand, Apply sends the clean list with the expiry", async () => {
  render(<BlockingDashboard />);
  await screen.findByTestId("row-ip:203.0.113.7");
  fireEvent.click(screen.getByRole("button", { name: /Block addresses/ }));
  const ta = screen.getByRole("textbox", { name: /IPs, CIDR ranges and IP ranges/ });
  fireEvent.change(ta, { target: { value: "198.51.100.7\nbogus\n10.0.0.1-10.0.0.2 # lab" } });
  expect(screen.getByTestId("lt-count").textContent).toBe("3 entries, 1 invalid");
  expect(screen.getByRole("button", { name: /^Block 3 addresses/ })).toBeDisabled();
  fireEvent.click(screen.getByRole("button", { name: "Remove invalid lines" }));
  fireEvent.change(screen.getByLabelText("Expires"), { target: { value: "24" } });
  fireEvent.change(screen.getByLabelText("Reason (optional)"), { target: { value: "campaign" } });
  fireEvent.click(screen.getByRole("button", { name: /^Block 3 addresses/ }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/response/block",
    expect.objectContaining({ ips: ["198.51.100.7", "10.0.0.1", "10.0.0.2"], reason: "campaign", expires_hours: 24, direction: "both", scope: "all" }),
    expect.anything()));
  await waitFor(() => expect(screen.queryByRole("textbox", { name: /IPs, CIDR ranges/ })).not.toBeInTheDocument());
});

test("Block software list: one request creates N rules and shows a per-entry result", async () => {
  api.post.mockImplementation((url, body) => {
    if (url === "/response/software-blocks/bulk") {
      return Promise.resolve({ data: { message: "2 programs blocked (1 entry skipped) — sent to 3 agent(s)", data: { created: 2, ids: [41, 42], endpoint_agents: 3,
        results: [{ entry: body.entries[0], ok: true, id: 41, summary: "cannot run" }, { entry: body.entries[1], ok: true, id: 42, summary: "cannot run" },
                  { entry: body.entries[2], ok: false, error: "refused: svchost.exe is a system-critical program" }] } } });
    }
    return Promise.resolve({ data: { message: "done", data: {} } });
  });
  render(<BlockingDashboard />);
  await screen.findByTestId("row-ip:203.0.113.7");
  fireEvent.click(screen.getByRole("button", { name: /Block software list/ }));
  const dlg = await screen.findByRole("dialog", { name: "Block software in bulk" });
  fireEvent.change(within(dlg).getByRole("textbox", { name: "One program per line" }), { target: { value: "anydesk.exe\nC:\\Tools\\x.exe\nsvchost.exe" } });
  fireEvent.click(within(dlg).getByLabelText(/Running them/));
  fireEvent.change(within(dlg).getByLabelText("Expires"), { target: { value: "168" } });
  const go = await within(dlg).findByRole("button", { name: /^Block 3 programs/ });
  await waitFor(() => expect(go).toBeEnabled());
  fireEvent.click(go);
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/response/software-blocks/bulk",
    expect.objectContaining({ entries: ["anydesk.exe", "C:\\Tools\\x.exe", "svchost.exe"], block_network: true, block_run: true, net_direction: "outbound",
      expires_hours: 168, skip_invalid: true, match_name: true }), expect.anything()));
  expect(await within(dlg).findByText(/rules created/)).toBeInTheDocument();
  expect(within(dlg).getByText(/blocked — rule #41/)).toBeInTheDocument();
  expect(within(dlg).getByText(/system-critical/)).toBeInTheDocument();
  fireEvent.click(within(dlg).getAllByRole("button", { name: "Close" }).at(-1));
  await waitFor(() => expect(screen.queryByRole("dialog", { name: "Block software in bulk" })).not.toBeInTheDocument());
});
