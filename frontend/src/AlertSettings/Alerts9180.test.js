import React from "react";
import { render, screen, fireEvent, within, waitFor } from "@testing-library/react";
import "@testing-library/jest-dom";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";

import api from "../api/api";
import { NAV_ITEMS, NAV_SECTIONS } from "../Sidebar/navConfig";
import DesignSystemPage from "../DesignSystem/DesignSystemPage";
import AlertSettings from "./AlertSettings";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), patch: jest.fn(), delete: jest.fn() } }));

const ok = (data, message = "Saved") => Promise.resolve({ data: { data, message } });
const fail = (status, detail) => Promise.reject({ response: { status, data: { detail } } });
const NONE = { notify: null, min_severity: null, recipients: null, sender_account_id: null, template_id: null, cooldown_minutes: null };
const EFF = (over = {}) => ({ notify: true, min_severity: 4, recipients: [], sender_account_id: null, template_id: null, cooldown_minutes: 0, from: {}, ...over });
const RULE = (id, name, params, over = {}) => ({ rule_id: id, name, description: `${name} description`, severity: 4, enabled: true, params, policy: NONE, effective: EFF(), fired: 0, ...over });
const OV = (over = {}) => ({
  can_edit: true, min_severity_default: 4, ops: [">=", ">", "<=", "<"], legacy: { active: true, channels: ["slack"] },
  global_policy: NONE, global_effective: EFF(),
  features: [
    { id: "xdr", label: "XDR", policy: NONE, effective: EFF(), metrics: [{ id: "failed_logins", label: "Failed sign-ins in the period", unit: "", entity: "machine" }],
      rules: [RULE("AUTH-BRUTE-FORCE", "Brute force", { failures: 8, window_minutes: 10 })], custom: [] },
    { id: "waf", label: "WAF", policy: NONE, effective: EFF(), metrics: [{ id: "site_rpm", label: "Requests per minute", unit: "/min", entity: "site" }], rules: [RULE("WAF-GATEWAY-DOWN", "Gateway down", { minutes: 3 })], custom: [] },
    { id: "capacity", label: "Capacity monitoring", policy: NONE, effective: EFF({ recipients: [{ kind: "group", id: 1 }], from: { recipients: "global" } }),
      metrics: [{ id: "cpu_percent", label: "CPU", unit: "%", entity: "machine" }, { id: "memory_percent", label: "Memory", unit: "%", entity: "machine" }],
      rules: [RULE("RESOURCE-DISK-FULL", "Disk nearly full", { percent: 90, labels: ["x"] }, { fired: 3 }), RULE("RESOURCE-CPU-SPIKE", "CPU spike", { z: 3.0, min_delta: 25 })],
      custom: [{ id: 7, rule_id: "CUSTOM-7", name: "CPU over 90", feature: "capacity", metric: "cpu_percent", op: ">=", threshold: 90, for_minutes: 5, severity: 4, scope: { kind: "all" }, enabled: true,
        summary: "CPU >= 90 % over 5 min", last_value: { at: "2026-11-24T10:00:00+00:00", checked: 4, breaching: [{ entity: "web-01", value: 93 }] }, policy: NONE, effective: EFF() }] },
  ],
  groups: [{ id: 1, name: "SOC team", description: "on call", members: [{ kind: "channel", id: 3 }, { kind: "email", value: "lead@example.test" }] }],
  templates: [{ id: 1, name: "Standard (all features)", feature: "all", subject: "[RADIS {severity}] {rule_name} - {agent}", body: "{detail}", builtin: true },
    { id: 2, name: "Capacity - CPU, memory, disk", feature: "capacity", subject: "Capacity {rule_name}", body: "{detail}", builtin: true },
    { id: 9, name: "Ours", feature: "all", subject: "ACME {severity}", body: "{detail}", builtin: false, created_by: "a@b.test" }],
  channels: [{ id: 3, name: "soc-mail", type: "email", can_receive: true }, { id: 4, name: "ops-slack", type: "slack", can_receive: true }],
  senders: [{ id: 5, label: "Alerts mailbox", type: "gmail", identifier: "alerts@example.test", verified: true }, { id: 6, label: "Bot", type: "telegram", identifier: "bot", verified: true }],
  placeholders: [{ key: "{severity}", what: "CRITICAL..." }, { key: "{detail}", what: "what was measured" }], ...over,
});
let ov;
function wire(start = OV()) {
  ov = start;
  api.get.mockImplementation((url) => (url === "/alerting/overview" ? ok(ov) : url === "/alerting/deliveries" ? ok([
    { id: 2, at: "2026-11-24T10:05:00+00:00", rule_id: "CUSTOM-7", feature: "capacity", agent: "web-01", entity: "web-01", severity: 4, subject: "CPU over 90", test: false, skipped: null,
      results: [{ to: "soc-mail", ok: true }, { to: "ops-tg", ok: false, error: "no sender account for telegram" }] },
    { id: 1, at: "2026-11-24T10:00:00+00:00", rule_id: "RESOURCE-DISK-FULL", feature: "capacity", agent: "db-01", entity: "/data", severity: 2, subject: null, test: false,
      skipped: "severity LOW is below the lowest severity that is sent (HIGH)", results: [] }]) : fail(404, "x")));
}
const Where = () => <span data-testid="where">{useLocation().search}</span>;
const page = (path = "/app/messages") => render(<MemoryRouter initialEntries={[path]}><Routes><Route path="/app/messages" element={<><AlertSettings /><Where /></>} /></Routes></MemoryRouter>);
beforeEach(() => jest.clearAllMocks());

test("the menu says Alerts, and the design system is no longer a menu entry", () => {
  expect(NAV_ITEMS.messages).toMatchObject({ label: "Alerts", path: "/app/messages" });
  expect(NAV_ITEMS["design-system"]).toBeUndefined();
  expect(NAV_SECTIONS.flatMap((s) => s.items)).not.toContain("design-system");
});

test("one tab per feature with its number of alerts, plus groups, templates and history; the tab is kept in the address", async () => {
  wire();
  page();
  const tabs = await screen.findByRole("tablist", { name: "Alert settings" });
  expect(within(tabs).getAllByRole("tab").map((t) => t.textContent)).toEqual(["All features", "XDR1", "WAF1", "Capacity monitoring3", "Recipient groups1", "Templates3", "History"]);
  expect(screen.getByTestId("legacy-note")).toHaveTextContent("alerts are still sent the old way: to the slack set in .env, for severity High and above");
  fireEvent.click(within(tabs).getByRole("tab", { name: /^Capacity monitoring/ }));
  expect(screen.getByTestId("where")).toHaveTextContent("?f=capacity");
  expect(await screen.findByRole("heading", { name: /Capacity monitoring: built-in alerts/ })).toBeInTheDocument();
});

test("All features: receivers (a group, a channel, an address), severity, cool-down, sender and template are saved together; Cancel puts them back", async () => {
  wire();
  api.put.mockImplementation(() => { ov = OV({ legacy: { active: false, channels: [] } }); return ok({}, "Saved"); });
  page();
  const card = await screen.findByTestId("delivery-global-all");
  const save = within(card).getByRole("button", { name: "Save" });
  expect(save).toBeDisabled();
  fireEvent.change(within(card).getByLabelText(/add a group or channel/), { target: { value: "group:1" } });
  fireEvent.change(within(card).getByLabelText(/add a group or channel/), { target: { value: "channel:4" } });
  fireEvent.change(within(card).getByLabelText(/add an e-mail address/), { target: { value: "not-an-address" } });
  fireEvent.click(within(card).getByRole("button", { name: "Add address" }));
  expect(within(card).getByRole("alert")).toHaveTextContent("That is not an e-mail address.");
  fireEvent.change(within(card).getByLabelText(/add an e-mail address/), { target: { value: " Ops@Example.test " } });
  fireEvent.click(within(card).getByRole("button", { name: "Add address" }));
  expect(within(card).getByLabelText(/chosen/)).toHaveTextContent("SOC teamgroup×ops-slackslack×ops@example.testemail×");
  fireEvent.click(within(card).getByRole("button", { name: "Remove ops-slack" }));
  fireEvent.change(within(card).getByLabelText("Lowest severity that is sent"), { target: { value: "3" } });
  fireEvent.change(within(card).getByLabelText("Not again within (minutes)"), { target: { value: "30" } });
  fireEvent.change(within(card).getByLabelText("Message template"), { target: { value: "9" } });
  // only e-mail sender accounts are offered as the sender
  expect(within(within(card).getByLabelText("E-mail is sent from")).getAllByRole("option").map((o) => o.textContent)).toEqual(["Default (first sender account)", "Alerts mailbox - alerts@example.test"]);
  fireEvent.change(within(card).getByLabelText("E-mail is sent from"), { target: { value: "5" } });
  fireEvent.click(save);
  await waitFor(() => expect(api.put).toHaveBeenCalledWith("/alerting/policy/global", { notify: null, min_severity: 3,
    recipients: [{ kind: "group", id: 1 }, { kind: "email", value: "ops@example.test" }], sender_account_id: 5, template_id: 9, cooldown_minutes: 30 }, expect.anything()));
  await waitFor(() => expect(screen.queryByTestId("legacy-note")).toBeNull());
  // Cancel
  fireEvent.change(within(screen.getByTestId("delivery-global-all")).getByLabelText("Not again within (minutes)"), { target: { value: "99" } });
  fireEvent.click(within(screen.getByTestId("delivery-global-all")).getByRole("button", { name: "Cancel" }));
  expect(within(screen.getByTestId("delivery-global-all")).getByLabelText("Not again within (minutes)")).toHaveValue(null);
});

test("Send a test tries the receivers shown, saved or not, and lists who did not get it and why", async () => {
  wire();
  api.post.mockImplementation(() => ok({ subject: "[TEST] [RADIS HIGH] Test alert", skipped: null, results: [{ to: "try@example.test", type: "email", via: "Alerts mailbox (alerts@example.test)", ok: true },
    { to: "ops-tg", type: "telegram", via: null, ok: false, error: "no sender account for telegram" }] }, "Test sent"));
  page();
  const card = await screen.findByTestId("delivery-global-all");
  expect(within(card).getByRole("button", { name: "Send a test" })).toBeDisabled();           // nobody to send to
  fireEvent.change(within(card).getByLabelText(/add an e-mail address/), { target: { value: "try@example.test" } });
  fireEvent.click(within(card).getByRole("button", { name: "Add address" }));
  fireEvent.click(within(card).getByRole("button", { name: "Send a test" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/alerting/test", { kind: "global", scope_id: "", recipients: [{ kind: "email", value: "try@example.test" }] }, expect.anything()));
  const res = await screen.findByTestId("test-result");
  expect(res).toHaveTextContent("sent - try@example.test (email) via Alerts mailbox (alerts@example.test)");
  expect(res).toHaveTextContent("NOT sent - ops-tg (telegram): no sender account for telegram");
  expect(api.put).not.toHaveBeenCalled();                                                    // a test saves nothing
});

test("a feature tab: each alert's thresholds, severity and on/off are staged and saved with Save; a threshold must be a number", async () => {
  wire();
  api.patch.mockImplementation(() => ok({}));
  page("/app/messages?f=capacity");
  const row = await screen.findByTestId("rule-RESOURCE-DISK-FULL");
  expect(row).toHaveTextContent("fired 3×");
  expect(within(row).queryByRole("button", { name: "Save" })).toBeNull();
  expect(within(row).queryByLabelText("Disk nearly full: labels")).toBeNull();               // only numbers are thresholds
  fireEvent.change(within(row).getByLabelText("Disk nearly full: percent"), { target: { value: "" } });
  fireEvent.click(within(row).getByRole("button", { name: "Save" }));
  expect(within(row).getByRole("alert")).toHaveTextContent("percent must be a number, 0 or more.");
  expect(api.patch).not.toHaveBeenCalled();
  fireEvent.change(within(row).getByLabelText("Disk nearly full: percent"), { target: { value: "85" } });
  fireEvent.change(within(row).getByLabelText("Disk nearly full: severity"), { target: { value: "5" } });
  fireEvent.click(within(row).getByLabelText("Disk nearly full: on"));
  fireEvent.click(within(row).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.patch).toHaveBeenCalledWith("/detections/rules/RESOURCE-DISK-FULL", { enabled: false, severity: 5, params: { percent: 85 } }, expect.anything()));
  // the other row is untouched, and its float threshold is kept as typed
  const cpu = screen.getByTestId("rule-RESOURCE-CPU-SPIKE");
  fireEvent.change(within(cpu).getByLabelText("CPU spike: z"), { target: { value: "2.5" } });
  fireEvent.click(within(cpu).getByRole("button", { name: "Cancel" }));
  expect(within(cpu).getByLabelText("CPU spike: z")).toHaveValue(3);
});

test("a feature's own delivery says where each setting comes from; one alert can have its own (Delivery…)", async () => {
  wire();
  api.put.mockImplementation(() => ok({}));
  page("/app/messages?f=capacity");
  const card = await screen.findByTestId("delivery-feature-capacity");
  expect(card).toHaveTextContent("none set here, so: SOC team (from All features)");
  expect(within(within(card).getByLabelText("Message template")).getAllByRole("option").map((o) => o.textContent))
    .toEqual(["As above", "Standard (all features) - built-in", "Capacity - CPU, memory, disk - built-in", "Ours"]);
  fireEvent.click(within(screen.getByTestId("rule-RESOURCE-DISK-FULL")).getByRole("button", { name: "Disk nearly full: delivery" }));
  const box = screen.getByRole("dialog", { name: "Delivery of Disk nearly full" });
  fireEvent.change(within(box).getByLabelText("Send alerts"), { target: { value: "0" } });
  fireEvent.click(within(box).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.put).toHaveBeenCalledWith("/alerting/policy/rule/RESOURCE-DISK-FULL", expect.objectContaining({ notify: false, recipients: null }), expect.anything()));
  fireEvent.click(within(box).getByRole("button", { name: "Close" }));
  expect(screen.queryByRole("dialog")).toBeNull();
});

test("your own threshold rules: the list with the last check, a new rule is validated, delete asks first", async () => {
  wire();
  api.post.mockImplementation(() => ok({}));
  api.delete.mockImplementation(() => ok({}));
  page("/app/messages?f=capacity");
  const card = await screen.findByTestId("custom-rules");
  expect(within(card).getByRole("row", { name: /CPU over 90/ })).toHaveTextContent("CPU >= 90 % over 5 min");
  expect(within(card).getByRole("row", { name: /CPU over 90/ })).toHaveTextContent("4 checked, over the limit: web-01 (93)");
  fireEvent.click(within(card).getByRole("button", { name: "Add a threshold rule" }));
  const form = within(card).getByTestId("custom-form");
  expect(within(within(form).getByLabelText("Metric")).getAllByRole("option").map((o) => o.textContent)).toEqual(["CPU (%) - per machine", "Memory (%) - per machine"]);
  fireEvent.click(within(form).getByRole("button", { name: "Create the rule" }));
  expect(within(form).getByRole("alert")).toHaveTextContent("Give the rule a name.");
  fireEvent.change(within(form).getByLabelText("Rule name"), { target: { value: "Memory high" } });
  fireEvent.click(within(form).getByRole("button", { name: "Create the rule" }));
  expect(within(form).getByRole("alert")).toHaveTextContent("The threshold is a number.");
  fireEvent.change(within(form).getByLabelText("Metric"), { target: { value: "memory_percent" } });
  fireEvent.change(within(form).getByLabelText("Threshold"), { target: { value: "92.5" } });
  fireEvent.change(within(form).getByLabelText("For"), { target: { value: "agents" } });
  fireEvent.click(within(form).getByRole("button", { name: "Create the rule" }));
  expect(within(form).getByRole("alert")).toHaveTextContent("Name at least one machine, or choose all.");
  fireEvent.change(within(form).getByLabelText("Names, separated by commas"), { target: { value: "db-01, db-02 ," } });
  fireEvent.click(within(form).getByRole("button", { name: "Create the rule" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/alerting/custom-rules", { name: "Memory high", feature: "capacity", metric: "memory_percent", op: ">=", threshold: 92.5,
    for_minutes: 5, severity: 3, scope: { kind: "agents", names: ["db-01", "db-02"] }, enabled: true }, expect.anything()));
  fireEvent.click(within(screen.getByTestId("custom-rules")).getByRole("button", { name: "Delete CPU over 90" }));
  expect(api.delete).not.toHaveBeenCalled();
  const ask = screen.getByRole("alertdialog", { name: "Delete this rule?" });
  fireEvent.click(within(ask).getByRole("button", { name: "Delete the rule" }));
  await waitFor(() => expect(api.delete).toHaveBeenCalledWith("/alerting/custom-rules/7", expect.anything()));
});

test("recipient groups: members are channels and addresses; a group in use says where when it cannot be deleted", async () => {
  wire();
  api.post.mockImplementation(() => ok({}));
  api.delete.mockImplementation(() => fail(409, "Still used by: All features. Remove it there first."));
  page("/app/messages?f=groups");
  const tab = await screen.findByTestId("groups-tab");
  expect(within(tab).getByRole("row", { name: /SOC team/ })).toHaveTextContent("soc-mail, lead@example.test");
  fireEvent.click(within(tab).getByRole("button", { name: "Add a group" }));
  const form = within(tab).getByTestId("group-form");
  expect(within(form).queryByRole("option", { name: /SOC team/ })).toBeNull();               // no group inside a group
  fireEvent.change(within(form).getByLabelText("Group name"), { target: { value: "DBA" } });
  fireEvent.change(within(form).getByLabelText(/add a channel/), { target: { value: "channel:3" } });
  fireEvent.click(within(form).getByRole("button", { name: "Create the group" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/alerting/groups", { name: "DBA", description: null, members: [{ kind: "channel", id: 3 }] }, expect.anything()));
  fireEvent.click(within(screen.getByTestId("groups-tab")).getByRole("button", { name: "Delete SOC team" }));
  fireEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Delete the group" }));
  expect(await within(screen.getByTestId("groups-tab")).findByRole("alert")).toHaveTextContent("Still used by: All features. Remove it there first.");
});

test("templates: built-in ones can be copied, not edited; a placeholder is inserted; the preview names an unknown placeholder and blocks Save", async () => {
  wire();
  api.post.mockImplementation((url, body) => (url === "/alerting/templates/preview"
    ? ok({ subject: body.subject.replace("{severity}", "HIGH"), body: body.body.replace("{detail}", "CPU is 93 %"), problem: body.body.includes("{nope}") ? "Unknown placeholder: {nope}. Use the ones listed." : null })
    : ok({})));
  page("/app/messages?f=templates");
  const tab = await screen.findByTestId("templates-tab");
  const builtin = within(tab).getByRole("row", { name: /Standard \(all features\)/ });
  expect(builtin).toHaveTextContent("built-in (read-only)");
  expect(within(builtin).queryByRole("button", { name: /^Edit/ })).toBeNull();
  expect(within(builtin).queryByRole("button", { name: /^Delete/ })).toBeNull();
  expect(within(within(tab).getByRole("row", { name: /Ours/ })).getByRole("button", { name: "Delete Ours" })).toBeInTheDocument();
  fireEvent.click(within(builtin).getByRole("button", { name: "Copy Standard (all features)" }));
  const form = within(tab).getByTestId("template-form");
  expect(within(form).getByLabelText("Template name")).toHaveValue("Standard (all features) (copy)");
  fireEvent.change(within(form).getByLabelText("Template is for"), { target: { value: "waf" } });
  fireEvent.change(within(form).getByLabelText("Text"), { target: { value: "Seen: " } });
  fireEvent.click(within(form).getByRole("button", { name: "{detail}" }));
  expect(within(form).getByLabelText("Text")).toHaveValue("Seen: {detail}");
  expect(await within(form).findByTestId("template-preview")).toHaveTextContent("Seen: CPU is 93 %");
  fireEvent.change(within(form).getByLabelText("Text"), { target: { value: "Seen: {detail} {nope}" } });
  await waitFor(() => expect(within(form).getByTestId("template-preview")).toHaveTextContent("Unknown placeholder: {nope}"));
  expect(within(form).getByRole("button", { name: "Create the template" })).toBeDisabled();
  fireEvent.change(within(form).getByLabelText("Text"), { target: { value: "Seen: {detail}" } });
  await waitFor(() => expect(within(form).getByRole("button", { name: "Create the template" })).toBeEnabled());
  fireEvent.click(within(form).getByRole("button", { name: "Create the template" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/alerting/templates", { name: "Standard (all features) (copy)", feature: "waf", subject: "[RADIS {severity}] {rule_name} - {agent}", body: "Seen: {detail}" },
    expect.anything()));
});

test("history lists who got each alert, who did not and why, and alerts that were not sent at all", async () => {
  wire();
  page("/app/messages?f=history");
  const tab = await screen.findByTestId("history-tab");
  const sent = await within(tab).findByRole("row", { name: /CPU over 90/ });
  expect(sent).toHaveTextContent("sent - soc-mail");
  expect(sent).toHaveTextContent("NOT sent - ops-tg: no sender account for telegram");
  expect(within(tab).getByRole("row", { name: /RESOURCE-DISK-FULL/ })).toHaveTextContent("not sent: severity LOW is below the lowest severity that is sent (HIGH)");
});

test("someone who is not an administrator sees everything and can change nothing", async () => {
  wire(OV({ can_edit: false }));
  page("/app/messages?f=capacity");
  expect(await screen.findByText("You can see the alert settings. Changing them needs an administrator.")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Save" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Add a threshold rule" })).toBeNull();
  expect(screen.queryByRole("button", { name: /^Delete/ })).toBeNull();
  expect(within(screen.getByTestId("rule-RESOURCE-DISK-FULL")).getByLabelText("Disk nearly full: percent")).toBeDisabled();
});

// ── the design system inside Settings ────────────────────────────────────────
test("design system: a swatch copies its token, the search narrows the tokens, the playground shows the classes of what is chosen", async () => {
  const writeText = jest.fn(() => Promise.resolve());
  Object.assign(navigator, { clipboard: { writeText } });
  render(<DesignSystemPage embedded />);
  expect(screen.queryByRole("link", { name: "Skip to content" })).toBeNull();                // inside Settings: no page chrome of its own
  fireEvent.click(screen.getByRole("button", { name: "Copy var(--accent)" }));
  expect(writeText).toHaveBeenCalledWith("var(--accent)");
  expect(await screen.findByText("Copied")).toBeInTheDocument();
  const all = screen.getAllByRole("button", { name: /^Copy var\(--/ }).length;
  fireEvent.change(screen.getByLabelText("Find a colour token"), { target: { value: "danger" } });
  const some = screen.getAllByRole("button", { name: /^Copy var\(--/ });
  expect(some.length).toBeGreaterThan(0);
  expect(some.length).toBeLessThan(all);
  some.forEach((b) => expect(b.getAttribute("aria-label")).toMatch(/danger/));
  fireEvent.change(screen.getByLabelText("Find a colour token"), { target: { value: "zzzz" } });
  expect(screen.getByText('No colour token matches "zzzz".')).toBeInTheDocument();
  // playground
  expect(screen.getByTestId("ds-play-class")).toHaveTextContent("phi-btn");
  fireEvent.change(screen.getByLabelText("Variant"), { target: { value: "phi-btn--danger" } });
  fireEvent.change(screen.getByLabelText("Size"), { target: { value: "phi-btn--lg" } });
  fireEvent.change(screen.getByLabelText("State"), { target: { value: "busy" } });
  expect(screen.getByTestId("ds-play-class")).toHaveTextContent("phi-btn phi-btn--danger phi-btn--lg");
  const live = within(screen.getByTestId("ds-play-stage")).getByRole("button");
  expect(live).toHaveClass("phi-btn--danger", "phi-btn--lg");
  expect(live).toBeDisabled();
  expect(live).toHaveAttribute("aria-busy", "true");
  fireEvent.click(screen.getByRole("button", { name: "Badge" }));
  expect(screen.getByTestId("ds-play-class")).toHaveTextContent(/^phi-badge$/);
  expect(screen.queryByLabelText("State")).toBeNull();
});
