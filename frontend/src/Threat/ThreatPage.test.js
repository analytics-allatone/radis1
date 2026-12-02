/**
 * Threat intelligence (v9.1): empty states that say what to enable, the sources page (add a GTI key
 * with Save / Cancel, Test, add all feeds), indicator search → drawer with every source's view and
 * Block / Allow (in-page confirm), the policy editor (example not saved, Save / Apply / Cancel,
 * server-side validation shown verbatim, Test against the last 24 h with no write).
 */
import React from "react";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

import ThreatPage from "./ThreatPage";
import api from "../api/api";

jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), patch: jest.fn(), put: jest.fn(), delete: jest.fn() },
}));

const ok = (data, message = "ok") => Promise.resolve({ data: { status: "success", data, message } });
const fail = (status, detail) => Promise.reject({ response: { status, data: { detail } } });

const EMPTY_STATS = { total: 0, by_type: {}, by_verdict: {}, by_source: {}, expiring_24h: 0, lookup_cache: { entries: 0, bad: 0 }, hits_24h: {}, allowlist: 0, index: {} };
const CATALOG = [{ source_id: "feodo", name: "abuse.ch Feodo Tracker (botnet C2 IPs)", url: "https://feodotracker.abuse.ch/downloads/ipblocklist.csv", types: ["ip"], ttl_hours: 48, needs_auth_key: true, configured: false },
  { source_id: "tor", name: "Tor exit nodes", url: "https://check.torproject.org/torbulkexitlist", types: ["ip"], ttl_hours: 6, needs_auth_key: false, configured: false }];
const GTI = { id: 3, kind: "gti", source_id: "gti", name: "Google Threat Intelligence", config: { rate_per_minute: 4, rate_per_day: 500, ioc_stream: false }, credential_hint: "…9f2a",
  has_credentials: true, enabled: true, schedule_minutes: 60, last_run: null, last_ok: null, last_error: null, last_test_at: null, last_test_ok: null, indicators_count: 0,
  quota: { per_minute: 4, per_day: 500, used_minute: 0, used_day: 0, backoff_seconds: 0 } };
const SCHEMA = { event_types: ["network", "process", "file", "auth", "waf", "firewall", "email", "dns"],
  fields: { auth: ["agent_name", "outcome", "username", "auth_source_ip"], network: ["agent_name", "network_dst_ip", "process_name"], process: ["process_name", "process_sha256", "process_pid"] },
  ops: ["eq", "ne", "contains", "not_contains", "starts_with", "ends_with", "regex", "in", "not_in", "cidr", "gt", "lt", "gte", "lte", "exists", "not_exists"],
  actions: ["block_ip", "block_software", "kill_process", "geo_block", "waf_block", "alert", "tag"],
  actions_for: { auth: ["block_ip", "waf_block", "geo_block", "alert", "tag"], network: ["block_ip", "kill_process", "waf_block", "geo_block", "alert", "tag"], process: ["block_software", "kill_process", "alert", "tag"] },
  ip_field: { auth: "auth_source_ip", network: "network_dst_ip" }, hash_field: { process: "process_sha256" } };

let state;
function mockApi() {
  api.get.mockImplementation((url) => {
    if (url === "/threat/stats") return ok(state.stats);
    if (url === "/threat/sources") return ok({ sources: state.sources, catalog: CATALOG.map((c) => ({ ...c, configured: state.sources.some((s) => s.source_id === c.source_id) })), engine: {} });
    if (url.startsWith("/threat/hits")) return ok({ items: [], total: 0, page: 1, page_size: 50, by_action: {} });
    if (url.startsWith("/threat/search")) return ok(state.search);
    if (url.startsWith("/threat/verdict")) return ok(state.verdict);
    if (url === "/threat/rules") return ok(state.rules);
    if (url === "/threat/rules/schema") return ok(SCHEMA);
    if (url === "/get-agents") return ok({ agents: [{ agent_name: "pc-01", group_name: "Finance" }] });
    if (url === "/waf/sites") return ok([{ hostname: "hrms.example.in" }]);
    if (url === "/threat/policy") return ok({ enabled: false, dry_run: true, block_malicious: true, block_suspicious: false, min_score: 70, types: ["ip"], scope_waf: true, scope_endpoints: true, endpoint_direction: "both", scope_email: true, sources: [], exceptions: [], unblock_on_clean: true, raise_alerts: true });
    if (url.startsWith("/threat/blocks")) return ok([]);
    if (url === "/threat/allowlist") return ok([]);
    return ok([]);
  });
}
const page = (path = "/app/threat") => render(<MemoryRouter initialEntries={[path]}><ThreatPage /></MemoryRouter>);

beforeEach(() => {
  jest.clearAllMocks();
  state = { stats: EMPTY_STATS, sources: [], search: null, verdict: null, rules: [] };
  mockApi();
});

test("empty database: the overview says exactly which sources to add — no sample numbers", async () => {
  page();
  expect(await screen.findByText("No threat source yet")).toBeInTheDocument();
  expect(screen.getByText(/Google Threat Intelligence → API key/)).toBeInTheDocument();
  expect(screen.getByText(/Safe Browsing API enabled/)).toBeInTheDocument();
  expect(screen.getByText(/URLhaus, Feodo Tracker, ThreatFox/)).toBeInTheDocument();
  expect(screen.queryByRole("table")).not.toBeInTheDocument();
});

test("sources: add a GTI key (Save posts the key, Cancel closes), Test, add all feeds", async () => {
  api.post.mockImplementation((url) => {
    if (url === "/threat/sources") { state.sources = [GTI]; return ok(GTI, "Google Threat Intelligence added — run Test to check it"); }
    if (url === "/threat/sources/3/test") return ok({ ok: true, gti_assessment: true, source: GTI }, "GTI assessment available");
    if (url === "/threat/sources/feeds") { state.sources = [GTI, { ...GTI, id: 4, kind: "feed", source_id: "feodo", name: "abuse.ch Feodo Tracker (botnet C2 IPs)", catalog: {} }]; return ok({ added: ["feodo", "tor"] }, "2 feed(s) added — they download within a minute"); }
    return ok({});
  });
  page("/app/threat?tab=sources");
  expect(await screen.findByText(/No Google key yet/)).toBeInTheDocument();
  expect(screen.getByText(/No feed yet/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /Add Google Threat Intelligence key/ }));
  let form = screen.getByRole("form", { name: "Google Threat Intelligence key" });
  expect(within(form).getByRole("button", { name: "Save" })).toBeDisabled();           // no key typed
  fireEvent.click(within(form).getByRole("button", { name: "Cancel" }));
  expect(screen.queryByRole("form", { name: "Google Threat Intelligence key" })).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /Add Google Threat Intelligence key/ }));
  form = screen.getByRole("form", { name: "Google Threat Intelligence key" });
  fireEvent.change(within(form).getByLabelText("API key"), { target: { value: "vt-api-key-0000000000009f2a" } });
  fireEvent.change(within(form).getByLabelText("Lookups per day"), { target: { value: "1000" } });
  fireEvent.click(within(form).getByLabelText(/Also poll the IoC Stream/));
  fireEvent.click(within(form).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/threat/sources", expect.objectContaining({ kind: "gti", api_key: "vt-api-key-0000000000009f2a", rate_per_day: 1000, ioc_stream: true }), expect.anything()));
  expect(await screen.findByText("Google Threat Intelligence added — run Test to check it")).toBeInTheDocument();
  const row = (await screen.findByText("Google Threat Intelligence", { selector: "strong" })).closest("li");
  expect(within(row).getByText(/key …9f2a/)).toBeInTheDocument();
  expect(row.textContent).not.toContain("vt-api-key");                                   // never shown
  fireEvent.click(within(row).getByRole("button", { name: "Test" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/threat/sources/3/test", {}, expect.anything()));
  expect(await within(row).findByRole("status")).toHaveTextContent("GTI assessment available");
  fireEvent.click(screen.getByRole("button", { name: /Add all 2 feeds/ }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/threat/sources/feeds", {}, expect.anything()));
  expect(await screen.findByText(/2 feed\(s\) added/)).toBeInTheDocument();
});

test("search an indicator: every source's view in the drawer, Block confirms in the page", async () => {
  state.search = { q: "203.0.113.7", results: [{ id: 1, type: "ip", value: "203.0.113.7", source: "feodo", verdict: "malicious", score: 95, categories: ["c2"], malware_family: "QakBot", last_seen: "2026-11-04T10:00:00Z" }],
    exact: { type: "ip", value: "203.0.113.7", verdict: "malicious", score: 95, source: "feodo", sources: ["feodo", "gti"], allow_listed: false, hits: [] } };
  state.verdict = { type: "ip", value: "203.0.113.7", verdict: "malicious", score: 95, source: "gti", categories: ["c2"], malware_family: "Cobalt Strike", allow_listed: false, sources: ["feodo", "gti"],
    views: [{ id: 1, source: "feodo", verdict: "malicious", score: 95, categories: ["c2"], malware_family: "QakBot", matched: "203.0.113.7", matched_type: "ip", raw: {} },
      { id: 2, source: "gti", verdict: "malicious", score: 92, categories: [], malware_family: "Cobalt Strike", cached: true, raw: { gti_assessment: { verdict: "VERDICT_MALICIOUS", severity: "SEVERITY_HIGH", description: "C2 seen by Mandiant" }, last_analysis_stats: { malicious: 12, suspicious: 1, harmless: 60 }, as_owner: "EXAMPLE-AS", country: "NL" } }],
    allow: null, hits: [{ id: 9, timestamp: "2026-11-04T10:00:00Z", kind: "indicator", indicator_value: "203.0.113.7", source: "feodo", verdict: "malicious", score: 95, event_type: "network", agent_name: "pc-01", entity: "network_dst_ip=203.0.113.7", action: "dry_run", action_detail: "would block" }], blocks: [] };
  api.post.mockImplementation((url) => (url === "/threat/block" ? ok({ blocked: ["blocklist", "email"] }, "203.0.113.7 blocked on blocklist, email") : ok({})));
  page("/app/threat?tab=search&q=203.0.113.7");
  const exact = await screen.findByRole("button", { name: /known to feodo, gti/ });
  fireEvent.click(exact);
  const drawer = await screen.findByRole("dialog", { name: "203.0.113.7" });
  expect(await within(drawer).findByText("Google Threat Intelligence (cached lookup)")).toBeInTheDocument();
  expect(within(drawer).getByText(/VERDICT_MALICIOUS \/ SEVERITY_HIGH — C2 seen by Mandiant/)).toBeInTheDocument();
  expect(within(drawer).getByText(/engines: 12 malicious, 1 suspicious, 60 harmless/)).toBeInTheDocument();
  expect(within(drawer).getByText(/QakBot · c2/)).toBeInTheDocument();                   // the feed's own view
  expect(within(drawer).getByRole("link", { name: "pc-01" })).toBeInTheDocument();         // related event
  fireEvent.click(within(drawer).getByRole("button", { name: "Block" }));
  expect(api.post).not.toHaveBeenCalled();
  const confirm = within(drawer).getByRole("alertdialog");
  expect(confirm).toHaveTextContent("Block 203.0.113.7 on every scope");
  fireEvent.click(within(confirm).getByRole("button", { name: "Block" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/threat/block", { type: "ip", value: "203.0.113.7", note: undefined }, expect.anything()));
  expect(await screen.findByText("203.0.113.7 blocked on blocklist, email")).toBeInTheDocument();
});

test("policies: the example opens unsaved; Cancel saves nothing; Test runs with no write; Save posts; errors are shown verbatim", async () => {
  api.post.mockImplementation((url, body) => {
    if (url === "/threat/rules/test") return ok({ event_type: "auth", hours: 24, scanned: 1200, truncated: false, matched: 30, would_fire: 1,
      groups: [{ key: "203.0.113.200", count: 25, first: null, last: "2026-11-04T10:00:00Z", actions: ["would block IP 203.0.113.200 (inbound, scope all)", "would alert severity 4"] }], sample: [], actions: [] }, "30 event(s) matched");
    if (url === "/threat/rules") {
      if (!body.name) return fail(400, "name: give the rule a name\nactions: at least one action is required (alert is the minimum)");
      const saved = { id: 7, ...body, hits: 0, hits_24h: 0, last_hit_at: null, last_error: null };
      state.rules = [saved];
      return ok(saved, `rule '${body.name}' saved (dry run)`);
    }
    return ok({});
  });
  page("/app/threat?tab=policies");
  expect(await screen.findByText("No policy yet")).toBeInTheDocument();
  expect(screen.getByText(/not saved until you press Save/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /Start from the example/ }));
  let form = screen.getByRole("form", { name: "Policy rule" });
  expect(within(form).getByLabelText("Name")).toHaveValue("Brute force from one IP");
  expect(within(form).getByLabelText("At least (events)")).toHaveValue(20);
  expect(within(form).getByLabelText("Within (minutes)")).toHaveValue(5);
  expect(within(form).getByLabelText("From one (field)")).toHaveValue("auth_source_ip");
  expect(api.post).not.toHaveBeenCalled();
  fireEvent.click(within(form).getByRole("button", { name: "Cancel" }));
  expect(screen.queryByRole("form", { name: "Policy rule" })).not.toBeInTheDocument();
  expect(api.post).not.toHaveBeenCalled();                                                 // nothing saved
  expect(screen.getByText("No policy yet")).toBeInTheDocument();

  fireEvent.click(screen.getByRole("button", { name: /Start from the example/ }));
  form = screen.getByRole("form", { name: "Policy rule" });
  fireEvent.click(within(form).getByRole("button", { name: /Test against the last 24 h/ }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/threat/rules/test", expect.objectContaining({ hours: 24, rule: expect.objectContaining({ event_type: "auth", window: { minutes: 5, count: 20, group_by: "auth_source_ip" } }) }), expect.anything()));
  expect(await within(form).findByRole("status")).toHaveTextContent("30 events matched of 1,200 scanned — 1 source over the threshold");
  expect(within(form).getByText(/would block IP 203.0.113.200/)).toBeInTheDocument();
  expect(api.post).toHaveBeenCalledTimes(1);                                               // test only — no save, no block

  fireEvent.change(within(form).getByLabelText("Name"), { target: { value: "" } });
  fireEvent.submit(form);
  expect(await within(form).findByRole("alert")).toHaveTextContent("name: give the rule a name");
  expect(within(form).getByRole("alert")).toHaveTextContent("actions: at least one action is required");
  fireEvent.change(within(form).getByLabelText("Name"), { target: { value: "Brute force from one IP" } });
  fireEvent.click(within(form).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/threat/rules", expect.objectContaining({ name: "Brute force from one IP", dry_run: true, enabled: true,
    actions: [expect.objectContaining({ type: "block_ip", direction: "inbound" }), expect.objectContaining({ type: "alert" })] }), expect.anything()));
  expect(await screen.findByText("rule 'Brute force from one IP' saved (dry run)")).toBeInTheDocument();
  expect(await screen.findByRole("button", { name: "Brute force from one IP" })).toBeInTheDocument();
  expect(screen.getByText("dry run")).toBeInTheDocument();
});

test("policies: Apply saves enabled and live (dry run off)", async () => {
  state.rules = [{ id: 7, name: "Office spawns shell", description: "", event_type: "process", conditions: { op: "and", items: [{ field: "process_name", op: "eq", value: "powershell.exe" }] },
    window: null, actions: [{ type: "alert", severity: 4, notify: true }], priority: 100, enabled: true, dry_run: true, scope: { agents: [], groups: [], sites: [] }, hits: 0, hits_24h: 0 }];
  api.put.mockImplementation((url, body) => ok({ ...state.rules[0], ...body }, "rule 'Office spawns shell' updated"));
  page("/app/threat?tab=policies");
  fireEvent.click(await screen.findByRole("button", { name: "Edit Office spawns shell" }));
  const form = screen.getByRole("form", { name: "Policy rule" });
  fireEvent.click(within(form).getByRole("button", { name: "Apply" }));
  await waitFor(() => expect(api.put).toHaveBeenCalledWith("/threat/rules/7", expect.objectContaining({ enabled: true, dry_run: false, event_type: "process" }), expect.anything()));
  expect(await screen.findByText("rule 'Office spawns shell' updated")).toBeInTheDocument();
});
