/** v9.25.0 - E-mail authentication (SPF / DKIM / DMARC) against mocked API data: the domain list, adding a
 *  domain, the next steps with the record to publish, senders, the sending report, the placement test, the
 *  reports mailbox with its in-page confirm, and what a read-only role can do. */
import React from "react";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";

import EmailAuth from "./EmailAuth";
import api from "../api/api";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), delete: jest.fn() } }));

const ok = (data, message = "ok") => Promise.resolve({ data: { status: "success", data, message } });
const fail = (detail) => Promise.reject({ response: { data: { detail } } });
const ADMIN = { canAct: true, canAdmin: true }, VIEWER = { canAct: false, canAdmin: false };

const BRIEF = { id: 7, domain: "acme.in", dkim_selectors: [], score: 45, grade: "D", stage: 1, stage_label: "Monitoring", protected: false, resolvable: true,
  spf: "ok", dkim: "unknown", dmarc: "monitor", policy: "none", issues: 2, next_step: "Switch on DKIM signing", checked_at: "2026-11-26T10:00:00Z", changed_at: null,
  traffic: { messages: 1120, pass_pct: 92.9, failing_sources: 1 } };
const DETAIL = { ...BRIEF, days: 30,
  check: { mx: ["mx1.acme.in"],
    spf: { status: "ok", record: "v=spf1 include:_spf.google.com -all", lookups: 4, limit: 10, issues: [],
      tree: { domain: "acme.in", record: "v=spf1 include:_spf.google.com -all", lookups: 4, error: null, children: [{ domain: "_spf.google.com", record: "v=spf1 ip4:192.0.2.0/24 ~all", lookups: 0, error: null, children: [] }] } },
    dkim: { status: "unknown", tried: 31, selectors: [] },
    dmarc: { status: "monitor", record: "v=DMARC1; p=none; rua=mailto:d@acme.in", host: "_dmarc.acme.in", policy: "none", pct: 100, rua: ["d@acme.in"], aspf: "r", adkim: "r" },
    issues: [{ level: "warn", area: "dmarc", title: "DMARC is monitoring only (p=none)", detail: "Receivers report forged mail but still deliver it." }],
    steps: [{ title: "Switch on DKIM signing", why: "DKIM proves a mail really came from you.", note: "Generate a 2048-bit key." },
      { title: "Move DMARC to quarantine", why: "99% pass.", record: { host: "_dmarc.acme.in", type: "TXT", value: "v=DMARC1; p=quarantine; rua=mailto:d@acme.in" } }] },
  summary: { messages: 1120, passed: 1040, failed: 80, pass_pct: 92.9, spf_pct: 92.9, dkim_pct: 89.3, delivered: 1040, quarantined: 60, rejected: 20, sources: 2, failing_sources: 1, reports: 2, reporters: 2 },
  trend: [{ day: "2026-11-24", passed: 940, failed: 60 }, { day: "2026-11-25", passed: 100, failed: 20 }],
  sources: [{ ip: "203.0.113.5", host: "mail.acme.in", kind: "authorised", messages: 1040, passed: 1040, failed: 0, pass_pct: 100, spf_aligned: 1040, dkim_aligned: 1000, delivered: 1040, quarantined: 0, rejected: 0, spf_domains: ["acme.in"], dkim_domains: ["acme.in"] },
    { ip: "198.51.100.7", host: null, kind: "unknown", messages: 80, passed: 0, failed: 80, pass_pct: 0, spf_aligned: 0, dkim_aligned: 0, delivered: 0, quarantined: 60, rejected: 20, spf_domains: ["evil.example"], dkim_domains: [] }],
  total: 2, truncated: false,
  delivery: { receivers: [{ receiver: "google.com", messages: 1000, delivered: 940, quarantined: 60, rejected: 0, pass_pct: 94, delivered_pct: 94 }],
    mail_server: { messages: 4, accepted: 2, bounced: 1, rejected: 0, deferred: 1, accepted_pct: 50, problems: [{ at: "2026-11-26T09:00:00Z", to: "x@example.org", status: "bounced", detail: "550 5.7.1 rejected as spam" }] } } };
const SETTINGS = { connector_id: null, mailbox: "", last_check_at: null, last_note: null, last_error: null,
  connectors: [{ id: 3, name: "Exchange Online", kind: "m365", mailboxes: ["it@acme.in"] }, { id: 4, name: "Workspace", kind: "gmail", mailboxes: [] }] };

let settings;
beforeEach(() => {
  settings = { ...SETTINGS };
  api.get.mockImplementation((url) => {
    if (url === "/email/auth/domains") return ok({ domains: [BRIEF] });
    if (url === "/email/auth/domains/7") return ok(DETAIL);
    if (url === "/email/auth/domains/7/tests") return ok({ tests: [] });
    if (url === "/email/auth/settings") return ok(settings);
    if (url === "/email/auth/reports") return ok({ reports: [{ id: 1, domain: "acme.in", receiver: "google.com", begin_at: "2026-11-24T00:00:00Z", messages: 1000, passed: 940, policy: { p: "none" }, source: "mailbox" }] });
    return ok({});
  });
});

const openDomain = async () => {
  render(<EmailAuth perms={ADMIN} />);
  fireEvent.click(await screen.findByRole("button", { name: "Open acme.in" }));
  await screen.findByRole("heading", { name: "acme.in", level: 2 });
};

test("the list shows each domain's grade, the three checks, the traffic and the next step", async () => {
  render(<EmailAuth perms={ADMIN} />);
  const card = await screen.findByRole("button", { name: "Open acme.in" });
  expect(within(card).getByTitle("Grade D")).toBeInTheDocument();
  expect(within(card).getByText("SPF · Valid")).toBeInTheDocument();
  expect(within(card).getByText("DKIM · Not found")).toBeInTheDocument();
  expect(within(card).getByText("DMARC · Monitoring")).toBeInTheDocument();
  expect(within(card).getByText("Can be spoofed")).toBeInTheDocument();
  expect(within(card).getByText("1 failing sender")).toBeInTheDocument();
  expect(within(card).getByText("Switch on DKIM signing")).toBeInTheDocument();
});

test("adding a domain needs a value, shows the server's reason, and opens the domain when it worked", async () => {
  api.post.mockImplementationOnce(() => fail("typo.in was not found in public DNS."));
  render(<EmailAuth perms={ADMIN} />);
  fireEvent.click(await screen.findByRole("button", { name: /Add domain/ }));
  const dlg = screen.getByRole("dialog", { name: "Add a sending domain" });
  fireEvent.click(within(dlg).getByRole("button", { name: "Add and check" }));
  expect(within(dlg).getByRole("alert")).toHaveTextContent("Enter your domain");
  expect(api.post).not.toHaveBeenCalled();
  fireEvent.change(within(dlg).getByLabelText("Domain"), { target: { value: "typo.in" } });
  fireEvent.click(within(dlg).getByRole("button", { name: "Add and check" }));
  await waitFor(() => expect(within(dlg).getByRole("alert")).toHaveTextContent("not found in public DNS"));
  api.post.mockImplementationOnce(() => ok(BRIEF, "acme.in added and checked."));
  fireEvent.change(within(dlg).getByLabelText("Domain"), { target: { value: "acme.in" } });
  fireEvent.change(within(dlg).getByLabelText(/DKIM selectors/), { target: { value: "s1, s2" } });
  fireEvent.click(within(dlg).getByRole("button", { name: "Add and check" }));
  await screen.findByRole("heading", { name: "acme.in", level: 2 });
  expect(api.post).toHaveBeenLastCalledWith("/email/auth/domains", { domain: "acme.in", dkim_selectors: ["s1", "s2"] }, undefined);
});

test("a domain shows the next steps with the exact record, the findings and the three records", async () => {
  await openDomain();
  expect(screen.getByText("Move DMARC to quarantine")).toBeInTheDocument();
  expect(screen.getByText("v=DMARC1; p=quarantine; rua=mailto:d@acme.in")).toBeInTheDocument();
  expect(screen.getByText("DMARC is monitoring only (p=none)")).toBeInTheDocument();
  expect(screen.getByRole("img", { name: "4 of 10 DNS lookups used" })).toBeInTheDocument();
  expect(screen.getByText("include _spf.google.com")).toBeInTheDocument();
  expect(screen.getByText(/No key found on the 31 selector names tried/)).toBeInTheDocument();
  expect(screen.getByText(/RADIS never changes DNS/)).toBeInTheDocument();
});

test("senders are named for what they are and can be narrowed to the failing ones", async () => {
  await openDomain();
  fireEvent.click(screen.getByRole("tab", { name: "Who sends as you" }));
  expect(screen.getAllByText("92.9%")).toHaveLength(2);                                  // pass DMARC and SPF aligned
  expect(screen.getByText("89.3%")).toBeInTheDocument();
  expect(screen.getByText("mail.acme.in")).toBeInTheDocument();
  expect(screen.getByText("Unknown sender")).toBeInTheDocument();
  expect(screen.getByText("60 to spam · 20 refused")).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Which senders"), { target: { value: "failing" } });
  expect(screen.queryByText("mail.acme.in")).not.toBeInTheDocument();
  expect(screen.getByText("198.51.100.7")).toBeInTheDocument();
});

test("the sending report shows delivered, spam and refused, the mail server's bounces, and runs a placement test", async () => {
  await openDomain();
  fireEvent.click(screen.getByRole("tab", { name: "Sending report" }));
  expect(screen.getByText("google.com")).toBeInTheDocument();
  expect(screen.getByText("550 5.7.1 rejected as spam")).toBeInTheDocument();
  expect(screen.getByText(/no provider reports/)).toBeInTheDocument();                  // the limit is said on the page

  fireEvent.click(await screen.findByRole("button", { name: "Start a test" }));
  expect(screen.getByRole("alert")).toHaveTextContent("Choose a mail connector");
  await waitFor(() => expect(screen.getByRole("option", { name: "Workspace (Google Workspace)" })).toBeInTheDocument());
  fireEvent.change(screen.getByLabelText("Mail connector that reads the mailbox"), { target: { value: "4" } });
  fireEvent.change(screen.getByLabelText("Mailbox to send the test to"), { target: { value: "me@gmail-domain.com" } });
  api.post.mockImplementationOnce(() => ok({ id: 9, code: "RADIS-AB12CD34", mailbox: "me@gmail-domain.com", result: null }));
  fireEvent.click(screen.getByRole("button", { name: "Start a test" }));
  expect(await screen.findByText("RADIS-AB12CD34")).toBeInTheDocument();
  expect(api.post).toHaveBeenLastCalledWith("/email/auth/domains/7/tests", { connector_id: 4, mailbox: "me@gmail-domain.com" }, undefined);

  api.get.mockImplementationOnce(() => ok({ id: 9, code: "RADIS-AB12CD34", mailbox: "me@gmail-domain.com", result: null }));
  fireEvent.click(screen.getByRole("button", { name: "Check" }));
  expect(await screen.findByText(/Not there yet/)).toBeInTheDocument();
  api.get.mockImplementationOnce(() => ok({ id: 9, code: "RADIS-AB12CD34", mailbox: "me@gmail-domain.com",
    result: { placement: "junk", provider: "Google Workspace", from: "sales@acme.in", from_matches: true, spf: "pass", dkim: "fail", dmarc: "pass", received_at: "2026-11-26T09:00:00Z", raw: "spf=pass" } }));
  fireEvent.click(screen.getByRole("button", { name: "Check" }));
  expect(await screen.findByText("Landed in junk / spam")).toBeInTheDocument();
  expect(screen.getByText(/content or reputation filter/)).toBeInTheDocument();
});

test("the reports mailbox saves with Save and is switched off only after an in-page confirm", async () => {
  render(<EmailAuth perms={ADMIN} />);
  const conn = await screen.findByLabelText("Mail connector");
  expect(within(conn).queryByText("Workspace")).not.toBeInTheDocument();                 // only Microsoft 365 can be read
  const save = screen.getByRole("button", { name: "Save" });
  expect(save).toBeDisabled();
  fireEvent.change(conn, { target: { value: "3" } });
  fireEvent.change(screen.getByLabelText("Mailbox address"), { target: { value: "dmarc@acme.in" } });
  api.put.mockImplementationOnce(() => { settings = { ...SETTINGS, connector_id: 3, mailbox: "dmarc@acme.in" }; return ok(settings, "Reports mailbox saved."); });
  fireEvent.click(save);
  expect(await screen.findByText("Reports mailbox saved.")).toBeInTheDocument();
  expect(api.put).toHaveBeenLastCalledWith("/email/auth/settings", { connector_id: 3, mailbox: "dmarc@acme.in" }, undefined);

  api.post.mockImplementationOnce(() => fail("Graph GET /users/dmarc@acme.in: Access is denied."));
  fireEvent.click(screen.getByRole("button", { name: "Check now" }));
  expect(await screen.findByText(/Access is denied/)).toBeInTheDocument();

  fireEvent.click(screen.getByRole("button", { name: "Switch off" }));
  const dlg = screen.getByRole("dialog", { name: "Stop reading the reports mailbox?" });
  expect(api.put).toHaveBeenCalledTimes(1);
  fireEvent.click(within(dlg).getByRole("button", { name: "Cancel" }));
  expect(api.put).toHaveBeenCalledTimes(1);
  fireEvent.click(screen.getByRole("button", { name: "Switch off" }));
  api.put.mockImplementationOnce(() => ok(SETTINGS, "Reports mailbox switched off."));
  fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Switch off" }));
  await waitFor(() => expect(api.put).toHaveBeenLastCalledWith("/email/auth/settings", { connector_id: null, mailbox: "" }, undefined));
});

test("deleting a domain asks first in the page; a read-only role gets no write buttons", async () => {
  await openDomain();
  fireEvent.click(screen.getByRole("button", { name: "Delete" }));
  const dlg = screen.getByRole("dialog", { name: "Stop monitoring acme.in?" });
  expect(api.delete).not.toHaveBeenCalled();
  api.delete.mockImplementationOnce(() => ok({ id: 7 }, "acme.in removed with its reports."));
  fireEvent.click(within(dlg).getByRole("button", { name: "Delete domain and reports" }));
  expect(await screen.findByText("acme.in removed with its reports.")).toBeInTheDocument();
});

test("a read-only role sees everything but cannot add, upload, check, delete or change the mailbox", async () => {
  render(<EmailAuth perms={VIEWER} />);
  const card = await screen.findByRole("button", { name: "Open acme.in" });
  expect(screen.queryByRole("button", { name: /Add domain/ })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /Upload DMARC reports/ })).not.toBeInTheDocument();
  expect(await screen.findByText("Only an administrator can change the reports mailbox.")).toBeInTheDocument();
  fireEvent.click(card);
  await screen.findByRole("heading", { name: "acme.in", level: 2 });
  for (const name of [/Check DNS now/, "Delete", "DKIM selectors"]) expect(screen.queryByRole("button", { name })).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("tab", { name: "Reports" }));
  expect(await screen.findByText("Reports mailbox")).toBeInTheDocument();
});
