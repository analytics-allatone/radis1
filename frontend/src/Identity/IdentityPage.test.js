/**
 * Identity (v9.1.1): empty states with the exact setup steps, the Active Directory tab (KPIs, alerts with
 * Trace / Block IP, privileged-group diff, DCs, events with filters in the URL), tab + domain + window in the
 * URL and the shared clock (?at=), the user drill-down with the in-page confirmation of Disable, the Linux
 * (PAM) tab with the inventory diff, the Entra tab (connector editor with the permissions, Test / Sync,
 * secrets never shown) and the clock hook.
 */
import React from "react";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";

import IdentityPage from "./IdentityPage";
import { parseAt } from "../hooks/useClock";
import api from "../api/api";

jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), patch: jest.fn(), put: jest.fn(), delete: jest.fn() },
}));
jest.mock("../hooks/useMe", () => ({ __esModule: true, default: () => ({ role: "admin", email: "a@example.com" }) }));
jest.mock("../Console/scheduleFormat", () => ({ downloadFile: jest.fn(() => Promise.resolve()) }));

const ok = (data, message = "ok") => Promise.resolve({ data: { status: "success", data, message } });
const fail = (status, detail) => Promise.reject({ response: { status, data: { detail } } });

const SUMMARY_EMPTY = { domains: [], pam_hosts: 0, pam_hosts_events_24h: 0, entra: [], windows_agents: 3, linux_agents: 2 };
const SUMMARY = { domains: [{ domain: "allatone.local", agents: [{ agent_name: "dc-01", role: "dc" }], last_inventory: "2026-11-05T10:00:00Z" }], pam_hosts: 1, pam_hosts_events_24h: 1,
  entra: [], windows_agents: 3, linux_agents: 2 };
const EMPTY_AD = { domain: null, window: {}, inventory: null, kpis: { lockouts: 0 }, dcs: [], privileged_groups: [], alerts: [], logons: [], risky: {}, events_by_category: [] };
const AD = {
  domain: "allatone.local", window: {}, inventory: { id: 9, agent_name: "dc-01", role: "dc", taken_at: "2026-11-05T10:00:00Z", source: "ActiveDirectory", errors: {}, diff: {},
    summary: { users: { total: 412 }, computers: { total: 230 }, groups_total: 44, krbtgt: { age_days: 665 }, password_policy: { min_length: 8, lockout_threshold: 0, findings: ["min_length_below_14", "no_lockout"] } } },
  kpis: { dcs: 3, dcs_healthy: 2, dcs_failing: 1, dcs_without_agent: 0, oldest_replication_hours: 0.7, privileged: 11, privileged_added: 1, privileged_removed: 1, domain_admins: 6, enterprise_admins: 2,
    lockouts: 17, lockouts_users: 9, lockouts_top_user: "r.sharma", lockouts_top_count: 9, users_total: 412, computers_total: 230, groups_total: 44 },
  risky: { total: 23, stale: 14, pwd_never_expires: 6, admins_old_password: 3 },
  dcs: [{ name: "DC-01.allatone.local", site: "HQ", os: "Windows Server 2022", fsmo: ["PDC", "RID", "Infra"], agent: { agent_name: "dc-01", status: "active" }, replication: { state: "ok", partners: 2, failing: 0 }, logons: 412 },
    { name: "DC-03.allatone.local", site: "DR", fsmo: [], agent: { agent_name: "dc-03", status: "active" }, replication: { state: "lag", behind_min: 42, partners: 1, failing: 0 }, logons: 96 }],
  privileged_groups: [{ name: "Domain Admins", members: 6, member_names: ["Administrator"], added: ["svc-backup"], removed: [] }, { name: "Account Operators", members: 3, member_names: [], added: [], removed: ["temp.helpdesk"] }],
  alerts: [{ id: 1, rule_id: "AD-PRIV-GROUP-CHANGE", severity: 5, agent_name: "dc-02", entity: "Domain Admins:svc-backup", event_count: 1, last_seen: "2026-11-05T17:12:00Z", detail: "svc-backup added to Domain Admins by it.admin on DC-02 (event 4728)" },
    { id: 2, rule_id: "AD-PASSWORD-SPRAY", severity: 4, agent_name: "dc-01", entity: "10.20.5.44", event_count: 38, last_seen: "2026-11-05T16:40:00Z", detail: "10.20.5.44: 38 failures across 38 accounts in 15 min (1.0 per account) — password spray" }],
  logons: [{ t: "2026-11-05T00:00:00Z", success: 10, failure: 1 }, { t: "2026-11-05T01:00:00Z", success: 30, failure: 40 }], events_by_category: [{ category: "group", outcome: "success", count: 1 }],
};
const AD_EVENTS = { total: 2, page: 1, page_size: 50, items: [
  { id: 11, timestamp: "2026-11-05T17:12:00Z", agent_name: "dc-02", event_id: 4728, category: "group", action: "member_added", outcome: "success", severity: "critical", description: "A member was added to a security-enabled global group",
    computer: "DC-02.allatone.local", subject_user: "it.admin", target_user: "svc-backup", target_group: "Domain Admins", privileged: true, source_ip: null, detail: {} },
  { id: 12, timestamp: "2026-11-05T16:40:00Z", agent_name: "dc-01", event_id: 4771, category: "kerberos", action: "preauth_failed", outcome: "failure", severity: "medium", description: "Kerberos pre-authentication failed",
    computer: "DC-01.allatone.local", subject_user: null, target_user: "r.sharma", source_ip: "10.20.5.44", detail: { status_text: "bad password" } }] };
const ENTITY = { name: "r.sharma", sam: "r.sharma", domain: "allatone.local", inventory_at: "2026-11-05T10:00:00Z",
  object: { id: 1, kind: "user", name: "r.sharma", attributes: { enabled: true, pwd_age_days: 211, last_logon_days: 0, locked: true }, findings: ["asrep_roastable", "locked"] },
  groups: ["Finance-Reports-Admins"], workstations: [{ source: "10.1.1.7", terminal: "FIN-PC-07", count: 3 }], linux: [{ agent_name: "lx1", host: "erp-app-01", account: true, sudo: true, ssh_keys: 0 }],
  entra: { roles: [], risky: { riskLevel: "medium", riskState: "atRisk" }, mfa_registered: true, signins: 2, risk_detections: [] }, alerts: [],
  timeline: [{ ts: "2026-11-05T17:31:00Z", source: "entra", severity: "high", outcome: "success", where: "Exchange ActiveSync", text: "Exchange ActiveSync from Lagos, NG — impossibleTravel", detail: { ip: "197.1.1.1" } },
    { ts: "2026-11-05T16:40:00Z", source: "ad", severity: "high", outcome: "success", where: "DC-01", text: "locked out (from FIN-PC-07)", role: "target", event_id: 4740, detail: {} },
    { ts: "2026-11-05T13:58:00Z", source: "pam", severity: "medium", outcome: "success", where: "erp-app-01", text: "sudo /bin/su - oracle as root", role: "subject", detail: {} }] };
const PAM_EMPTY = { window: {}, kpis: {}, facilities: [], hosts: [], alerts: [], users: [], sources: [], timeline: [] };
const PAM = { window: {}, kpis: { hosts: 14, hosts_reporting: 14, hosts_inventory: 14, root_logins: 7, root_new_source: 2, sudo_rule_changes: 1, sudo_change_detail: "db-02 /etc/sudoers.d/app: app-user ALL=(ALL) NOPASSWD:ALL added", new_ssh_keys: 3, new_ssh_keys_detail: "erp-app-01: deploy; db-02: oracle", failures: 238, config_changes: 1, locked_out: 0, nopasswd: 1 },
  facilities: [{ facility: "sshd", opened: 1204, failed: 233, hosts: 14 }, { facility: "sudo", opened: 318, failed: 4, hosts: 12 }, { facility: "cron", opened: 4880, failed: 0, hosts: 14 }],
  hosts: [{ agent_name: "lx-db02", host: "db-02", os: "Linux", status: "active", events: 500, inventory_at: "2026-11-05T10:00:00Z", findings: 2, by_severity: { high: 2 }, nopasswd: 1, uid0_extra: 0, changed: true }],
  alerts: [{ id: 5, rule_id: "PAM-SUDOERS-CHANGE", severity: 4, agent_name: "lx-db02", entity: "app-user@/etc/sudoers.d/app", event_count: 1, last_seen: "2026-11-05T17:50:00Z", detail: "db-02 /etc/sudoers.d/app: app-user ALL=(ALL) NOPASSWD:ALL added (NOPASSWD)" },
    { id: 6, rule_id: "PAM-BRUTE-FORCE", severity: 4, agent_name: "lx-web02", entity: "sshd@198.51.100.7", event_count: 214, last_seen: "2026-11-05T02:14:00Z", detail: "214 failures on sshd from 198.51.100.7 (3 user names) in 10 min" }],
  users: [{ user: "root", events: 7, hosts: 3, failures: 0 }], sources: [{ source_ip: "198.51.100.7", events: 214, users: 3, hosts: 1, failures: 214 }], timeline: [{ t: "2026-11-05T00:00:00Z", success: 5, failure: 2 }] };
const PAM_INV = { agent_name: "lx-db02", latest: { id: 2, taken_at: "2026-11-05T10:00:00Z", host: "db-02", os: "Linux", summary: {}, findings: [{ id: "nopasswd_sudo", severity: "high", file: "app", detail: "app-user ALL=(ALL) NOPASSWD:ALL" }],
  facts: { accounts: [{ name: "root", uid: 0, shell: "/bin/bash", last_password_change_days: 400, max_days: 99999, no_expiry: true }], shadow_readable: true },
  sudoers: { grants: [{ who: "app-user", host: "ALL", spec: "(ALL) NOPASSWD:ALL", file: "/etc/sudoers.d/app", nopasswd: true }], groups: { wheel: ["alice"] } }, ssh_keys: { total: 1, users: { oracle: { path: "/home/oracle/.ssh/authorized_keys", keys: [{ type: "ssh-ed25519", fingerprint: "SHA256:ccc", comment: "k" }] } } },
  logins: { last: [], failed: [], never_logged_in: [] }, config_hashes: { "/etc/pam.d/sshd": "aaaa1111", "/etc/sudoers": "bbbb2222" }, config_errors: {},
  diff: { changed: true, config: { changed: ["/etc/sudoers"], added: ["/etc/sudoers.d/app"], removed: [] }, sudoers: { added: [{ who: "app-user", host: "ALL", spec: "(ALL) NOPASSWD:ALL", file: "/etc/sudoers.d/app", nopasswd: true }], removed: [] }, sudo_groups: { added: [] }, ssh_keys: { added: [{ user: "oracle", fingerprint: "SHA256:ccc", type: "ssh-ed25519" }], removed: [] }, findings: { added: [{ id: "nopasswd_sudo" }] }, uid0: { added: [] } } },
  previous: { id: 1, taken_at: "2026-11-05T04:00:00Z", config_hashes: { "/etc/pam.d/sshd": "aaaa1111", "/etc/sudoers": "old" } },
  config_changes: [{ id: 7, timestamp: "2026-11-05T09:00:00Z", severity: "critical", files: ["/etc/sudoers.d/app"], changes: [{ path: "/etc/sudoers.d/app", kind: "added", diff: "--- /etc/sudoers.d/app (before)\n+++ /etc/sudoers.d/app (after)\n+app-user ALL=(ALL) NOPASSWD:ALL", added_lines: 1, removed_lines: 0 }], new_findings: [{ id: "nopasswd_sudo", detail: "x" }], sudoers_added: [] }] };
const CONN = { id: 3, name: "Prod tenant", tenant_id: "allatone.onmicrosoft.com", tenant_domain: "allatone.onmicrosoft.com", config: { sync_minutes: 5 }, credential_hint: "client 11111111…", enabled: true, state: "ok",
  last_test_ok: true, last_test_detail: { permissions: { "AuditLog.Read.All": "ok" } }, last_sync: "2026-11-05T17:50:00Z", last_sync_count: 6, error: null, signins: 120, audits: 4 };
const PERMS = [{ permission: "AuditLog.Read.All", required: true, for: "sign-in logs" }, { permission: "Policy.Read.All", required: false, for: "CA policies" }];
const ENTRA_EMPTY = { connectors: [], connector: null, window: {}, kpis: {}, inventory: null, alerts: [], signins: [] };
const ENTRA = { connectors: [CONN], connector: CONN, window: {}, kpis: { tenant: "allatone.onmicrosoft.com", state: "ok", sync_minutes: 5, last_sync: "2026-11-05T17:50:00Z", signins: 120, signins_failed: 3, risky_signins: 4,
    risk_by_type: { unfamiliarFeatures: 2, anonymizedIPAddress: 1, impossibleTravel: 1 }, global_admins: 3, global_admins_added: 1, global_admins_without_mfa: 1, mfa_readable: true, legacy_signins: 19, legacy_accounts: 2, legacy_apps: ["IMAP", "Authenticated SMTP"], ca_policies: 2, ca_enabled: 2 },
  inventory: { id: 1, taken_at: "2026-11-05T17:50:00Z", summary: {}, diff: {}, errors: {}, roles: [{ name: "Global Administrator", members: [{ id: "1", upn: "it.admin@allatone.onmicrosoft.com", mfa_registered: true }, { id: "2", upn: "breakglass@allatone.onmicrosoft.com", mfa_registered: false }], eligible: [], added: ["new.admin@allatone.onmicrosoft.com"], removed: [] }],
    risky_users: [{ id: "u", userPrincipalName: "r.sharma@allatone.onmicrosoft.com", riskLevel: "medium", riskState: "atRisk" }], risk_detections: [], ca_policies: [{ id: "c1", name: "Block legacy auth", state: "enabled", modified: "2026-10-01T00:00:00Z" }] },
  alerts: [{ id: 9, rule_id: "ENTRA-IMPOSSIBLE-TRAVEL", severity: 4, agent_name: "entra:Prod tenant", entity: "r.sharma@allatone.onmicrosoft.com", event_count: 1, last_seen: "2026-11-05T17:31:00Z", detail: "r.sharma: sign-in from Lagos flagged impossibleTravel" }], signins: [] };
const SIGNINS = { total: 2, page: 1, page_size: 50, items: [
  { id: 1, ts: "2026-11-05T17:55:00Z", user: "r.sharma@allatone.onmicrosoft.com", app: "Outlook Web", client_app: "Browser", ip: "103.1.1.1", city: "Mumbai", country: "IN", success: true, risk_level: "none", risk_events: [], legacy_auth: false },
  { id: 2, ts: "2026-11-05T17:31:00Z", user: "r.sharma@allatone.onmicrosoft.com", app: "Exchange ActiveSync", client_app: "Exchange ActiveSync", ip: "197.1.1.1", city: "Lagos", country: "NG", success: true, risk_level: "high", risk_events: ["impossibleTravel"], legacy_auth: true }] };

function Probe() { const l = useLocation(); return <div data-testid="url">{l.pathname + l.search}</div>; }
const page = (url = "/app/identity") => render(<MemoryRouter initialEntries={[url]}><Routes><Route path="/app/identity" element={<><IdentityPage /><Probe /></>} /></Routes></MemoryRouter>);
let state;
beforeEach(() => {
  jest.clearAllMocks();
  state = { summary: SUMMARY, ad: AD, pam: PAM, entra: ENTRA };
  api.get.mockImplementation((url) => {
    if (url.startsWith("/identity/summary")) return ok(state.summary);
    if (url.startsWith("/identity/ad/overview")) return ok(state.ad);
    if (url.startsWith("/identity/ad/events")) return ok(AD_EVENTS);
    if (url.startsWith("/identity/ad/objects")) return ok({ total: 1, items: [{ id: 1, kind: "user", name: "old.svc", findings: ["stale"], attributes: { last_logon_days: 120 } }] });
    if (url.startsWith("/identity/entity/")) return ok(ENTITY);
    if (url.startsWith("/identity/pam/overview")) return ok(state.pam);
    if (url.startsWith("/identity/pam/events")) return ok({ total: 0, page: 1, items: [] });
    if (url.startsWith("/identity/pam/inventory/")) return ok(PAM_INV);
    if (url.startsWith("/identity/entra/overview")) return ok(state.entra);
    if (url.startsWith("/identity/entra/connectors")) return ok({ connectors: state.entra.connectors, permissions: PERMS });
    if (url.startsWith("/identity/entra/signins")) return ok(SIGNINS);
    if (url.startsWith("/identity/report")) return ok({ title: "Identity report — allatone.local", generated_at: "2026-11-05T18:00:00Z", window_days: 30, overview: AD, policy: { min_length: 8, findings: ["min_length_below_14"] }, risky_accounts: [{ name: "svc-backup", privileged: true, findings: ["stale"], pwd_age_days: 1404 }], alerts_by_rule: [{ rule_id: "AD-NEW-ADMIN", alerts: 1, severity: 5, events: 1 }], pam: [], entra: null, notes: [] });
    return ok([]);
  });
});

test("parseAt: ISO, epoch and the unencoded offset", () => {
  expect(parseAt("2026-11-05T16:40:00.000Z").toISOString()).toBe("2026-11-05T16:40:00.000Z");
  expect(parseAt("1762360800000").toISOString()).toBe("2025-11-05T16:40:00.000Z");
  expect(parseAt("2026-11-05T16:40:00 05:30").toISOString()).toBe("2026-11-05T11:10:00.000Z");
  expect(parseAt("")).toBeNull(); expect(parseAt("garbage")).toBeNull();
});

test("empty Active Directory state says what to install", async () => {
  state = { summary: SUMMARY_EMPTY, ad: EMPTY_AD, pam: PAM_EMPTY, entra: ENTRA_EMPTY };
  page();
  expect(await screen.findByText(/No Active Directory data yet/)).toBeInTheDocument();
  expect(screen.getByText(/every domain controller/)).toBeInTheDocument();
  expect(screen.getByText(/Directory Service Changes/)).toBeInTheDocument();
  expect(screen.getByText(/3 Windows agent\(s\) are enrolled/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("tab", { name: /Linux \(PAM\)/ }));
  expect(await screen.findByText(/No Linux PAM data yet/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("tab", { name: /Entra ID/ }));
  expect(await screen.findByText(/No Entra ID connector/)).toBeInTheDocument();
  expect(screen.getByText(/IdentityRiskEvent\.Read\.All/)).toBeInTheDocument();
});

test("Active Directory tab: KPIs, alerts with Trace / Block IP, privileged diff, DCs, events; URL carries tab, domain, window, filters", async () => {
  page("/app/identity?hours=24");
  expect(await screen.findByText("2 healthy")).toBeInTheDocument();
  expect(screen.getByText(/1 replication lag 42 min/)).toBeInTheDocument();
  expect(screen.getByText("+1 since last scan")).toBeInTheDocument();
  expect(screen.getByText(/9 of them one user/)).toBeInTheDocument();
  expect(screen.getByText(/14 stale/)).toBeInTheDocument();
  expect(screen.getByText("AD-PRIV-GROUP-CHANGE")).toBeInTheDocument();
  expect(screen.getByText((_, el) => el.classList?.contains("wo-pill") && el.textContent === "+ svc-backup")).toBeInTheDocument();
  expect(screen.getByText("− temp.helpdesk")).toBeInTheDocument();
  expect(screen.getByText("42 min behind")).toBeInTheDocument();
  expect(screen.getByText("PDC, RID, Infra")).toBeInTheDocument();
  expect(screen.getByRole("img", { name: /Logon activity: 40 successful, 41 failed/ })).toBeInTheDocument();
  // events table with the DC filter kept in the URL
  expect(await screen.findByText("A member was added to a security-enabled global group")).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Category"), { target: { value: "kerberos" } });
  await waitFor(() => expect(screen.getByTestId("url").textContent).toContain("category=kerberos"));
  await waitFor(() => expect(api.get.mock.calls.some(([u]) => u.includes("/identity/ad/events?") && u.includes("category=kerberos"))).toBe(true));
  // Block IP from the spray alert: in-page confirm, then POST /response/block
  api.post.mockImplementation(() => ok({}, "10.20.5.44 blocked"));
  fireEvent.click(screen.getByRole("button", { name: "Block IP" }));
  expect(screen.getByRole("alertdialog")).toHaveTextContent("Block 10.20.5.44 everywhere");
  fireEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Block IP" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/response/block", expect.objectContaining({ ip: "10.20.5.44" }), expect.anything()));
  expect(await screen.findByRole("status")).toHaveTextContent("10.20.5.44 blocked");
  // Trace opens the drill-down tab with the user in the URL
  fireEvent.click(screen.getByRole("button", { name: "Trace" }));
  await waitFor(() => expect(screen.getByTestId("url").textContent).toContain("tab=user"));
  expect(screen.getByTestId("url").textContent).toContain("user=svc-backup");
});

test("the shared clock ?at= drives the overview and the drill-down and can be cleared", async () => {
  page("/app/identity?at=2026-11-05T16%3A40%3A00.000Z&tab=user&user=r.sharma");
  expect(await screen.findByText(/Timeline — AD \+ PAM \+ Entra together/)).toBeInTheDocument();
  expect(api.get.mock.calls.some(([u]) => u.startsWith("/identity/entity/r.sharma") && u.includes("at=2026-11-05T16%3A40%3A00.000Z"))).toBe(true);
  expect(screen.getByText(/^at$/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Back to live" }));
  await waitFor(() => expect(screen.getByTestId("url").textContent).not.toContain("at="));
});

test("user drill-down: facts, merged timeline, Disable with in-page confirmation and audit note; reset password needs a long password", async () => {
  page("/app/identity?tab=user&user=r.sharma");
  expect(await screen.findByRole("heading", { name: "r.sharma" })).toBeInTheDocument();
  expect(screen.getByText("risky")).toBeInTheDocument();
  expect(screen.getByText(/last password change 211 d ago/)).toBeInTheDocument();
  expect(screen.getByText(/Entra Exchange ActiveSync:/)).toBeInTheDocument();
  expect(screen.getByText(/AD DC-01:/)).toBeInTheDocument();
  expect(screen.getByText(/PAM erp-app-01:/)).toBeInTheDocument();
  expect(screen.getByText("Finance-Reports-Admins")).toBeInTheDocument();
  expect(screen.getByText("erp-app-01 (sudo)")).toBeInTheDocument();
  expect(screen.getByText(/MFA registered · 2 sign-in\(s\)/)).toBeInTheDocument();
  expect(screen.getByText(/Disable \/ reset run on a domain controller/)).toBeInTheDocument();
  api.post.mockImplementation((url, body) => (body.action === "disable" ? ok({ agent: "dc-01", enabled: false }, "disable done for r.sharma on dc-01") : fail(502, "The password does not meet the complexity requirement")));
  fireEvent.click(screen.getByRole("button", { name: /Disable account/ }));
  expect(screen.getByRole("alertdialog")).toHaveTextContent("Disable the AD account r.sharma?");
  expect(api.post).not.toHaveBeenCalled();
  fireEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Disable" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/identity/ad/action", expect.objectContaining({ user: "r.sharma", action: "disable", domain: "allatone.local" }), expect.anything()));
  expect(await screen.findByRole("status")).toHaveTextContent("disable done for r.sharma on dc-01");
  fireEvent.click(screen.getByRole("button", { name: /Unlock/ }));
  fireEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Cancel" }));
  expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /Reset password/ }));
  const dlg = screen.getByRole("alertdialog");
  fireEvent.click(within(dlg).getByRole("button", { name: "Reset password" }));
  expect(api.post).toHaveBeenCalledTimes(1);                               // too short: not sent
  fireEvent.change(within(dlg).getByLabelText("New password"), { target: { value: "Str0ng-Pass-2026!" } });
  fireEvent.click(within(dlg).getByRole("button", { name: "Reset password" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/identity/ad/action", expect.objectContaining({ action: "reset_password", new_password: "Str0ng-Pass-2026!", must_change: true }), expect.anything()));
  expect(await screen.findByRole("alert")).toHaveTextContent("complexity");
});

test("Linux (PAM) tab: KPIs, facilities, hosts with 'changed', inventory diff with the unified diff", async () => {
  page("/app/identity?tab=pam");
  expect(await screen.findByText("Linux hosts")).toBeInTheDocument();
  expect(screen.getByText("2 from a new source")).toBeInTheDocument();
  expect(screen.getByText(/db-02 \/etc\/sudoers.d\/app: app-user ALL=\(ALL\) NOPASSWD:ALL added$/)).toBeInTheDocument();
  expect(screen.getByText("PAM-SUDOERS-CHANGE")).toBeInTheDocument();
  const fac = screen.getByRole("row", { name: /^sshd / });
  expect(fac).toHaveTextContent("1,204");
  expect(fac).toHaveTextContent("233");
  expect(screen.getByText("changed")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "db-02" }));
  await waitFor(() => expect(screen.getByTestId("url").textContent).toContain("host=lx-db02"));
  expect(await screen.findByText(/Inventory — db-02/)).toBeInTheDocument();
  expect(screen.getByText(/Changed since last scan:/)).toHaveTextContent("sudo grants +app-user (ALL) NOPASSWD:ALL");
  fireEvent.click(screen.getByRole("tab", { name: /Diffs/ }));
  expect(screen.getByText(/\+app-user ALL=\(ALL\) NOPASSWD:ALL/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("tab", { name: /Config files/ }));
  expect(screen.getByRole("row", { name: /^\/etc\/sudoers / })).toHaveTextContent("changed");
  fireEvent.click(screen.getByRole("tab", { name: /SSH keys/ }));
  expect(screen.getAllByText(/SHA256:ccc/).length).toBeGreaterThan(0);
  // Block the brute-force source from the alert (in-page confirm)
  fireEvent.click(screen.getAllByRole("button", { name: "Block IP" })[0]);
  expect(screen.getByRole("alertdialog")).toHaveTextContent("198.51.100.7");
});

test("Entra tab: KPIs, roles diff, sign-ins, connector editor with the permissions, Test / Sync, Delete confirm, secret never displayed", async () => {
  page("/app/identity?tab=entra");
  expect(await screen.findByText("connected")).toBeInTheDocument();
  expect(screen.getAllByText("allatone.onmicrosoft.com").length).toBeGreaterThan(0);
  expect(screen.getByText(/2 "unfamiliar features"/)).toBeInTheDocument();
  expect(screen.getByText(/\+1 since last sync/)).toBeInTheDocument();
  expect(screen.getByText(/1 without MFA/)).toBeInTheDocument();
  expect(screen.getByText(/IMAP \/ Authenticated SMTP from 2 account\(s\)/)).toBeInTheDocument();
  expect(screen.getByText("+ new.admin")).toBeInTheDocument();
  expect(screen.getByText("(no MFA)")).toBeInTheDocument();
  expect(await screen.findByText("impossible travel")).toBeInTheDocument();
  expect(screen.getByText("ENTRA-IMPOSSIBLE-TRAVEL")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("radio", { name: "legacy auth" }));
  await waitFor(() => expect(api.get.mock.calls.some(([u]) => u.includes("/identity/entra/signins?") && u.includes("legacy=true"))).toBe(true));
  // Test and Sync
  api.post.mockImplementation((url) => (url.endsWith("/test") ? ok({ ok: true, tenant: "Allatone" }, "connected to Allatone") : ok({ new_signins: 2, new_audits: 0, alerts: 1 }, "2 new sign-in(s), 0 new audit entries, 1 alert(s)")));
  fireEvent.click(screen.getByRole("button", { name: /^Test$/ }));
  expect(await screen.findByRole("status")).toHaveTextContent("connected to Allatone");
  fireEvent.click(screen.getByRole("button", { name: /Sync now/ }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/identity/entra/connectors/3/sync", {}, expect.anything()));
  // editor
  fireEvent.click(screen.getByRole("button", { name: /Add connector/ }));
  const form = await screen.findByRole("form", { name: "Entra ID connector" });
  expect(within(form).getByText("AuditLog.Read.All")).toBeInTheDocument();
  expect(within(form).getByText("required")).toBeInTheDocument();
  fireEvent.change(within(form).getByLabelText("Name"), { target: { value: "Test tenant" } });
  fireEvent.change(within(form).getByLabelText(/Tenant ID/), { target: { value: "contoso.onmicrosoft.com" } });
  fireEvent.change(within(form).getByLabelText(/Application \(client\) ID/), { target: { value: "app-1" } });
  fireEvent.change(within(form).getByLabelText(/Client secret/), { target: { value: "SECRET-123" } });
  api.post.mockImplementation(() => ok({ ...CONN, id: 4, name: "Test tenant", state: "warn" }, "Test tenant saved — press Test"));
  fireEvent.click(within(form).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/identity/entra/connectors", expect.objectContaining({ name: "Test tenant", tenant_id: "contoso.onmicrosoft.com", credentials: { client_id: "app-1", client_secret: "SECRET-123" } }), expect.anything()));
  expect(await screen.findByRole("status")).toHaveTextContent("saved — press Test");
  expect(document.body.textContent).not.toContain("SECRET-123");
  // delete with in-page confirm
  api.delete.mockImplementation(() => ok({ id: 3 }, "Prod tenant deleted"));
  fireEvent.click(screen.getByRole("button", { name: /Delete/ }));
  expect(screen.getByRole("alertdialog")).toHaveTextContent("Delete the connector Prod tenant");
  fireEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Delete" }));
  await waitFor(() => expect(api.delete).toHaveBeenCalledWith("/identity/entra/connectors/3", expect.anything()));
});

test("Report tab shows the hygiene summary and downloads the PDF; Scan now asks the agents", async () => {
  const { downloadFile } = require("../Console/scheduleFormat");
  page("/app/identity?tab=report");
  expect(await screen.findByText("Identity report — allatone.local")).toBeInTheDocument();
  expect(screen.getByText(/weak: min_length_below_14/)).toBeInTheDocument();
  expect(screen.getByText("AD-NEW-ADMIN")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /Download PDF/ }));
  await waitFor(() => expect(downloadFile).toHaveBeenCalledWith("/identity/report.pdf", "guardlynx-identity-allatone.local.pdf", expect.objectContaining({ domain: "allatone.local" })));
  fireEvent.click(screen.getByRole("tab", { name: /Active Directory/ }));
  api.post.mockImplementation(() => ok([{ agent: "dc-01", ok: true, result: { users: 412 } }], "1 of 1 agent(s) answered"));
  fireEvent.click(await screen.findByRole("button", { name: /Scan now/ }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/identity/scan", expect.objectContaining({ kind: "ad", domain: "allatone.local" }), expect.anything()));
  expect(await screen.findByRole("status")).toHaveTextContent("1 of 1 agent(s) answered");
});
