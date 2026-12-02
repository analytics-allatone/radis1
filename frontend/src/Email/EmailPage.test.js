/**
 * Email security console against mocked API data: overview KPIs, the message
 * drawer (reasons, auth, plain-text body, actions), quarantine bulk release,
 * the policy editor's Save/Cancel + unsaved indicator, multi-entry list add,
 * and the connector editor.
 */
import React from "react";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";

import EmailPage from "./EmailPage";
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

const ok = (data, message = "ok") => Promise.resolve({ data: { status: "success", data, message } });

const ROW = {
  id: 41, received_at: "2026-10-29T09:12:00Z", connector_id: 1, connector_kind: "m365", source: "graph",
  mailbox: "rahul@guardlynx.in", direction: "inbound", sender: "no-reply@m365-securemail.top", sender_name: "Microsoft 365",
  sender_domain: "m365-securemail.top", recipients: ["rahul@guardlynx.in"], recipient_count: 1,
  subject: "Unusual sign-in activity", verdict: "phish", score: 92, action: "quarantine", action_status: "applied",
  quarantine_state: "quarantined", status: "received", folder: "RADIS Quarantine", client_ip: null,
  attachments: 0, urls: 2, flags: { spoof: false, bec: false }, top_reason: "Credential-phishing wording", queue_id: null,
};
const DETAIL = {
  ...ROW, reasons: [{ code: "cred_phish_keywords", label: "Credential-phishing wording", weight: 30, category: "phish", detail: "unusual sign-in" },
    { code: "url_ip_literal", label: "Link points to a bare IP address", weight: 20, category: "url" }],
  auth: { spf: "softfail", dkim: "none", dmarc: "none", raw: "spf=softfail smtp.mailfrom=m365-securemail.top" },
  urls: [{ url: "http://185.234.219.12/o365/login.php", host: "185.234.219.12", text: "https://login.microsoftonline.com", flags: ["IP-literal host", "anchor shows login.microsoftonline.com"] }],
  attachments: [], headers: [["Authentication-Results", "spf=softfail"]],
  body_text: "We detected unusual sign-in activity. <script>alert(1)</script>", alerts: ["EMAIL-PHISH"],
  connector: { id: 1, name: "Exchange Online", kind: "m365" },
};
const OVERVIEW = {
  window_hours: 24, bucket: "hour",
  kpis: { total: 1284, clean: 1100, bulk: 90, spam: 60, suspicious: 20, phish: 12, malware: 2, threats: 14,
    quarantined_now: 9, released: 1, rejected: 33, junked: 60, deleted: 0, inbound: 1200, outbound: 84, internal: 0 },
  trend: [{ t: "2026-10-29T09:00:00Z", clean: 50, bulk: 4, spam: 3, suspicious: 1, phish: 1, malware: 0 }],
  top_targeted: [{ recipient: "finance@guardlynx.in", count: 7, phish: 5, malware: 2 }],
  top_bad_senders: [{ sender: "billing@quick-invoices.biz", domain: "quick-invoices.biz", count: 4, max_score: 100, verdicts: ["malware"] }],
  connectors: [{ id: 1, name: "Exchange Online", kind: "m365", enabled: true, status: "ok", last_poll_at: "2026-10-29T09:59:00Z", messages_seen: 1284 }],
  setup: { connectors: 1, org_domains: ["guardlynx.in"], policy_server: true },
};
const POLICY = {
  rules: { malware: { min_score: 0, action: "quarantine" }, phish: { min_score: 50, action: "quarantine" },
    spam: { min_score: 40, action: "junk" }, suspicious: { min_score: 30, action: "tag" }, bulk: { min_score: 0, action: "deliver" },
    clean: { min_score: 0, action: "deliver" } },
  org_domains: ["guardlynx.in"], options: { block_action: "quarantine", alert_min_score: 50, policy_reject_score: 90 },
  updated_by: "admin@guardlynx.in", updated_at: "2026-10-28T10:00:00Z",
};
const CONNECTORS = [
  { id: 1, name: "Exchange Online", kind: "m365", enabled: true, status: "ok", poll_seconds: 120,
    config: { tenant_id: "t-1", client_id: "c-1", mailboxes: ["rahul@guardlynx.in"] }, secrets: { client_secret: true },
    last_poll_at: "2026-10-29T09:59:00Z", last_success_at: "2026-10-29T09:59:00Z", messages_seen: 1284, mailboxes: 1 },
  { id: 2, name: "mx1", kind: "mailserver", enabled: true, status: "error", poll_seconds: 120,
    config: { flavor: "postfix", server_ips: ["10.20.0.25"] }, secrets: {}, last_error: "SSH to mx1 failed", messages_seen: 50 },
];
const SETUP = {
  host: "guardlynx.example", policy_port: 10040, policy_running: true, syslog_udp_port: 5514, syslog_tcp_port: 5514, syslog_enabled: true,
  m365: { steps: ["Register an app"], permissions: ["Mail.ReadWrite (Application)", "User.Read.All (Application)"] },
  gmail: { steps: ["Create a service account"], scopes: ["https://www.googleapis.com/auth/gmail.modify"] },
  mailserver: { postfix_main_cf: "check_policy_service { inet:guardlynx.example:10040, timeout=10s, default_action=DUNNO }",
    zimbra: "zmprov mcf", rsyslog: "mail.* @@guardlynx.example:5514", exchange: "<Input msgtrk>", notes: ["note"] },
};

let role = "analyst";
beforeEach(() => {
  jest.clearAllMocks();
  role = "analyst";
  window.confirm = jest.fn(() => true);
  api.get.mockImplementation((url) => {
    if (url === "/me") return ok({ email: "a@guardlynx.in", role });
    if (url === "/email/overview") return ok(OVERVIEW);
    if (url === "/email/messages") return ok({ total: 1, page: 1, page_size: 25, items: [ROW] });
    if (url === "/email/messages/41") return ok(DETAIL);
    if (url === "/email/quarantine") return ok({ total: 1, page: 1, page_size: 50, items: [ROW] });
    if (url === "/email/policy") return ok(POLICY);
    if (url === "/email/lists") return ok([{ id: 7, list_type: "block", kind: "domain", value: "promo-deals.top", note: "spam run", expires_at: null, expired: false, hits: 3, created_by: "a@guardlynx.in" }]);
    if (url === "/email/connectors") return ok(CONNECTORS);
    if (url === "/email/setup") return ok(SETUP);
    return ok({});
  });
  api.post.mockImplementation((url, body) => {
    if (url === "/email/quarantine/bulk") return ok({ requested: body.ids.length, found: 1, ok: 1, failed: 0, results: [{ id: 41, ok: true, status: "applied" }] }, "1 of 1 message(s): release");
    if (url === "/email/messages/41/action") return ok({ id: 41, ok: true, status: "applied", detail: "release → Inbox" });
    if (url === "/email/lists") return ok({ added: body.entries.map((v, i) => ({ id: 100 + i, value: v })), duplicates: [], invalid: [], on_other_list: [] }, `${body.entries.length} entries added`);
    if (url === "/email/connectors/test") return ok({ ok: true, detail: "token OK; 1 mailbox(es) in scope" });
    return ok({});
  });
  api.put.mockImplementation((url, body) => ok({ ...POLICY, ...body, rules: { ...POLICY.rules, ...body.rules } }));
});

test("overview shows real KPIs, targeted users and connector health", async () => {
  render(<EmailPage />);
  expect(await screen.findByText("1,284")).toBeInTheDocument();
  expect(screen.getByText("Phishing + malware")).toBeInTheDocument();
  expect(screen.getByText("finance@guardlynx.in")).toBeInTheDocument();
  expect(screen.getByText("billing@quick-invoices.biz")).toBeInTheDocument();
  expect(screen.getByText("Healthy")).toBeInTheDocument();
  expect(api.get).toHaveBeenCalledWith("/email/overview", expect.objectContaining({ params: { hours: 24 } }));
});

test("empty overview says what to connect", async () => {
  api.get.mockImplementation((url) => {
    if (url === "/me") return ok({ role: "admin" });
    if (url === "/email/overview") return ok({ ...OVERVIEW, kpis: { ...OVERVIEW.kpis, total: 0, threats: 0 }, trend: [], top_targeted: [], top_bad_senders: [], connectors: [], setup: { connectors: 0, org_domains: [] } });
    return ok({});
  });
  render(<EmailPage />);
  expect(await screen.findByText(/No mail source connected yet/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Connect a mail source" })).toBeInTheDocument();
});

test("message drawer shows reasons, auth and plain text, and releases", async () => {
  render(<EmailPage initialTab="messages" />);
  fireEvent.click(await screen.findByRole("button", { name: "Unusual sign-in activity" }));
  const dialog = await screen.findByRole("dialog", { name: "Message details" });
  expect(await within(dialog).findByText("Credential-phishing wording")).toBeInTheDocument();
  expect(within(dialog).getByText("+30")).toBeInTheDocument();
  expect(within(dialog).getByText("softfail")).toBeInTheDocument();
  expect(within(dialog).getByText("http://185.234.219.12/o365/login.php")).toBeInTheDocument();
  expect(within(dialog).getByText("IP-literal host")).toBeInTheDocument();
  // the body is shown as text — the script tag is not executed or parsed
  expect(within(dialog).getByText(/<script>alert\(1\)<\/script>/)).toBeInTheDocument();
  // eslint-disable-next-line testing-library/no-node-access -- asserting the raw DOM holds no <script>
  expect(document.querySelector(".em-drawer script")).toBeNull();
  fireEvent.click(within(dialog).getByRole("button", { name: "Release" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/email/messages/41/action", { action: "release" }, expect.anything()));
  expect(await within(dialog).findByText("release → Inbox")).toBeInTheDocument();
  fireEvent.keyDown(window, { key: "Escape" });
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
});

test("viewers can read but get no action buttons", async () => {
  role = "view_only";
  render(<EmailPage initialTab="messages" />);
  expect(await screen.findByText("Read-only access")).toBeInTheDocument();
  fireEvent.click(await screen.findByRole("button", { name: "Unusual sign-in activity" }));
  const dialog = await screen.findByRole("dialog", { name: "Message details" });
  await within(dialog).findByText("Credential-phishing wording");
  expect(within(dialog).queryByRole("button", { name: "Release" })).toBeNull();
});

test("quarantine bulk release posts the selected ids", async () => {
  render(<EmailPage initialTab="quarantine" />);
  const box = await screen.findByLabelText("Select message from no-reply@m365-securemail.top");
  fireEvent.click(box);
  expect(screen.getByText("1 selected")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Release" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/email/quarantine/bulk", { ids: [41], action: "release" }, expect.anything()));
  expect(await screen.findByText(/1 of 1 message\(s\): release/)).toBeInTheDocument();
});

test("policy editor has Save / Cancel and an unsaved-changes indicator", async () => {
  render(<EmailPage initialTab="policy" />);
  const select = await screen.findByLabelText("Action for Spam");
  const save = screen.getByRole("button", { name: "Save policy" });
  expect(save).toBeDisabled();
  fireEvent.change(select, { target: { value: "quarantine" } });
  expect(screen.getAllByText("● Unsaved changes").length).toBeGreaterThan(0);
  const form = screen.getByRole("form", { name: "Email policy" });
  fireEvent.click(within(form).getByRole("button", { name: "Cancel" }));
  expect(screen.getByLabelText("Action for Spam")).toHaveValue("junk");
  expect(within(form).queryByText("● Unsaved changes")).toBeNull();
  fireEvent.change(screen.getByLabelText("Action for Spam"), { target: { value: "quarantine" } });
  fireEvent.click(screen.getByRole("button", { name: "Save policy" }));
  await waitFor(() => expect(api.put).toHaveBeenCalledWith("/email/policy",
    expect.objectContaining({ rules: expect.objectContaining({ spam: { min_score: 40, action: "quarantine" } }), org_domains: ["guardlynx.in"] }),
    expect.anything()));
  expect(await screen.findByText(/Policy saved/)).toBeInTheDocument();
});

test("lists: paste many entries, remove one chip, save the rest", async () => {
  render(<EmailPage initialTab="policy" />);
  expect(await screen.findByText("promo-deals.top")).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText(/Paste addresses, domains or IPs/), {
    target: { value: "billing@fake-vendor.com, fake-vendor.com\n185.234.219.0/24 bad@@ promo-deals.top" } });
  expect(screen.getByText(/bad@@ — invalid, skipped/)).toBeInTheDocument();
  expect(screen.getByText(/\(already listed\)/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Remove fake-vendor.com from the entries to add" }));
  fireEvent.click(screen.getByRole("button", { name: "Save 2 to block list" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/email/lists",
    { list_type: "block", entries: ["billing@fake-vendor.com", "185.234.219.0/24"], note: null }, expect.anything()));
  expect(await screen.findByText("2 entries added")).toBeInTheDocument();
});

test("connectors list health, editor tests unsaved settings and guards Cancel", async () => {
  role = "admin";
  render(<EmailPage initialTab="connectors" />);
  expect(await screen.findByText("SSH to mx1 failed")).toBeInTheDocument();
  expect(screen.getByText(/check_policy_service \{ inet:guardlynx.example:10040/)).toBeInTheDocument();
  fireEvent.click(screen.getAllByRole("button", { name: "Edit" })[0]);
  const dialog = await screen.findByRole("dialog", { name: "Edit Exchange Online" });
  expect(within(dialog).getByLabelText(/Client secret/)).toHaveAttribute("placeholder", "stored — leave blank to keep");
  expect(within(dialog).getByRole("button", { name: "Save" })).toBeDisabled();
  fireEvent.change(within(dialog).getByLabelText(/Mailboxes to monitor/), { target: { value: "rahul@guardlynx.in\nfinance@guardlynx.in" } });
  expect(within(dialog).getByText("● Unsaved changes")).toBeInTheDocument();
  fireEvent.click(within(dialog).getByRole("button", { name: /Test connection/ }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/email/connectors/test", expect.objectContaining({
    kind: "m365", connector_id: 1, secrets: {}, config: expect.objectContaining({ mailboxes: ["rahul@guardlynx.in", "finance@guardlynx.in"] }) }), expect.anything()));
  expect(await within(dialog).findByText("token OK; 1 mailbox(es) in scope")).toBeInTheDocument();
  window.confirm = jest.fn(() => false);
  fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
  expect(window.confirm).toHaveBeenCalled();
  expect(screen.getByRole("dialog", { name: "Edit Exchange Online" })).toBeInTheDocument();
  fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.put).toHaveBeenCalledWith("/email/connectors/1", expect.objectContaining({ secrets: {} }), expect.anything()));
});
