/**
 * WAF operations UI: certificates (Let's Encrypt / upload / self-signed),
 * traffic routing editor and gateway registration.
 */
import React from "react";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";

import WafCertsTab, { daysTone, splitDomains } from "./WafCerts";
import WafRouting, { describeMatch, describeAction } from "./WafRouting";
import WafGatewaysTab from "./WafGateways";
import api from "../api/api";

jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), patch: jest.fn(), put: jest.fn(), delete: jest.fn() },
}));
jest.mock("../utils/clipboard", () => ({ copyText: jest.fn(() => Promise.resolve(true)) }));

const ok = (data, message = "ok") => Promise.resolve({ data: { status: "success", data, message } });
const SITES = [{ id: 1, name: "Net Banking", hostname: "netbanking.bank.in", tls: true },
  { id: 2, name: "OTP", hostname: "otp.bank.in", tls: true }];

beforeEach(() => { jest.clearAllMocks(); });

describe("helpers", () => {
  test("splitDomains / daysTone", () => {
    expect(splitDomains("a.in, B.in\n*.c.in ;")).toEqual(["a.in", "b.in", "*.c.in"]);
    expect([daysTone(3), daysTone(20), daysTone(80), daysTone(null)]).toEqual(["wo-bad", "wo-warn", "wo-ok", ""]);
  });
  test("route descriptions read like sentences", () => {
    expect(describeMatch({ path_prefix: "/api/", methods: ["GET", "POST"], header: { name: "X-Beta", mode: "equals", value: "1" },
      client_cidrs: ["10.0.0.0/8"] })).toBe("path starts with /api/ · GET/POST · header X-Beta = 1 · from 10.0.0.0/8");
    expect(describeMatch({})).toBe("every request");
    const pools = [{ id: 2, name: "core-api" }, { id: 3, name: "v2" }];
    expect(describeAction({ action: "forward", pool_id: 2, options: { strip_prefix: true, canary_pool_id: 3, canary_percent: 10 } }, pools))
      .toBe("forward to core-api (strip prefix; 10% canary → v2)");
    expect(describeAction({ action: "redirect", options: { code: 301, url: "https://x.in", keep_path: true } }, pools)).toBe("301 redirect to https://x.in + path");
  });
});

describe("certificates", () => {
  const CERTS = [
    { id: 5, site_id: 1, site: "netbanking.bank.in", name: "LE", source: "letsencrypt", status: "active", domains: ["netbanking.bank.in"],
      issuer: "R11", days_left: 12, not_after: "2026-11-07T00:00:00Z", auto_renew: true, acme_challenge: "http-01",
      acme_directory: "letsencrypt", dns_records: [], has_key: true },
    { id: 6, site_id: null, site: null, name: "wild", source: "letsencrypt", status: "awaiting_dns", domains: ["bank.in", "*.bank.in"],
      dns_records: [{ name: "_acme-challenge.bank.in", value: "AAA" }, { name: "_acme-challenge.bank.in", value: "BBB" }],
      auto_renew: true, has_key: false, days_left: null },
  ];
  beforeEach(() => {
    api.get.mockImplementation((url) => (url === "/waf/certificates" ? ok(CERTS) : ok({})));
  });

  test("lists certificates, flags sites without one, shows DNS records and verifies", async () => {
    render(<WafCertsTab sites={SITES} />);
    expect((await screen.findAllByText("netbanking.bank.in", { selector: "td" })).length).toBe(2);
    expect(screen.getByText(/no active certificate for: otp.bank.in/)).toBeInTheDocument();
    expect(screen.getByText("12")).toHaveClass("wo-days");
    expect(screen.getByText("awaiting DNS")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "DNS records" }));
    expect(screen.getByText("AAA")).toBeInTheDocument();
    expect(screen.getByText(/Two values under the same name is expected/)).toBeInTheDocument();
    api.post.mockReturnValue(ok({ ...CERTS[1], status: "pending" }));
    fireEvent.click(screen.getByRole("button", { name: /Verify/ }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/certificates/6/verify-dns", null, expect.anything()));
  });

  test("Let's Encrypt HTTP-01: preflight then issue with the right payload", async () => {
    render(<WafCertsTab sites={SITES} />);
    fireEvent.click(await screen.findByRole("button", { name: "Let's Encrypt" }));
    const dlg = screen.getByRole("dialog", { name: "Add certificate" });
    expect(within(dlg).getByLabelText(/Domain names/)).toHaveValue("netbanking.bank.in");
    fireEvent.change(within(dlg).getByLabelText(/Domain names/), { target: { value: "netbanking.bank.in, www.netbanking.bank.in" } });
    fireEvent.change(within(dlg).getByLabelText(/Contact e-mail/), { target: { value: "soc@bank.in" } });
    api.get.mockImplementation((url, cfg) => (url === "/waf/acme/preflight"
      ? ok({ domain: cfg.params.domain, resolves_to: ["203.0.113.20"], http_reachable: true, detail: "OK — reachable" }) : ok(CERTS)));
    fireEvent.click(within(dlg).getByRole("button", { name: "Check reachability" }));
    expect(await within(dlg).findByText("www.netbanking.bank.in")).toBeInTheDocument();
    api.post.mockReturnValue(ok({ id: 9, status: "pending", domains: ["netbanking.bank.in", "www.netbanking.bank.in"], dns_records: [] }, "issuance started"));
    fireEvent.click(within(dlg).getByRole("button", { name: "Issue certificate" }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/certificates/acme", {
      site_id: 1, domains: ["netbanking.bank.in", "www.netbanking.bank.in"], email: "soc@bank.in",
      directory: "letsencrypt", challenge: "http-01", auto_renew: true }, expect.anything()));
    expect(await within(dlg).findByText(/Talking to the CA/)).toBeInTheDocument();
  });

  test("a wildcard forces DNS-01 and returns the TXT records to publish", async () => {
    render(<WafCertsTab sites={SITES} />);
    fireEvent.click(await screen.findByRole("button", { name: "Let's Encrypt" }));
    const dlg = screen.getByRole("dialog", { name: "Add certificate" });
    fireEvent.change(within(dlg).getByLabelText(/Domain names/), { target: { value: "*.bank.in bank.in" } });
    expect(within(dlg).getByRole("button", { name: "HTTP-01 (automatic)" })).toBeDisabled();
    fireEvent.change(within(dlg).getByLabelText(/Contact e-mail/), { target: { value: "soc@bank.in" } });
    fireEvent.change(within(dlg).getByLabelText("Certificate authority"), { target: { value: "custom" } });
    fireEvent.change(within(dlg).getByLabelText("ACME directory URL"), { target: { value: "https://ca.bank.local/acme/directory" } });
    api.post.mockReturnValue(ok({ ...CERTS[1], id: 11 }));
    fireEvent.click(within(dlg).getByRole("button", { name: "Create order" }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/certificates/acme", expect.objectContaining({
      domains: ["*.bank.in", "bank.in"], challenge: "dns-01", directory: "https://ca.bank.local/acme/directory" }), expect.anything()));
    expect(await within(dlg).findByText("BBB")).toBeInTheDocument();
  });

  const CHECK = { subject: "netbanking.bank.in, Bank", issuer: "Bank Issuing CA", domains: ["netbanking.bank.in", "www.netbanking.bank.in"],
    not_before: "2026-10-01T00:00:00Z", not_after: "2027-10-01T00:00:00Z", days_left: 340, key_type: "RSA 2048",
    fingerprint_sha256: "AA:BB", self_signed: false, covers_site: "netbanking.bank.in", key_matches: true,
    chain: [{ role: "leaf", subject: "netbanking.bank.in" }, { role: "intermediate", subject: "Bank Issuing CA" }, { role: "root", subject: "Bank Root CA" }],
    warnings: ["the root CA certificate was included — it is not needed and was left out of the served chain"] };

  const openUpload = async () => {
    render(<WafCertsTab sites={SITES} />);
    fireEvent.click(await screen.findByRole("button", { name: /Upload certificate/ }));
    return screen.getByRole("dialog", { name: "Add certificate" });
  };
  const paste = (dlg, label, text) => {
    const slot = within(dlg).getByRole("group", { name: (n) => n.startsWith(label) });
    fireEvent.click(within(slot).getByRole("button", { name: "or paste text" }));
    fireEvent.change(within(slot).getByLabelText(`${label} text`), { target: { value: text } });
  };

  test("upload: certificate + private key + CA bundle → Check shows details → Save", async () => {
    const dlg = await openUpload();
    expect(within(dlg).getByText("Certificate", { selector: ".wo-slot-label" })).toBeInTheDocument();
    expect(within(dlg).getByText("Private key", { selector: ".wo-slot-label" })).toBeInTheDocument();
    expect(within(dlg).getByText("CA bundle (intermediate certificates)", { selector: ".wo-slot-label" })).toBeInTheDocument();
    paste(dlg, "Certificate", "-----BEGIN CERTIFICATE-----x");
    paste(dlg, "Private key", "-----BEGIN PRIVATE KEY-----y");
    paste(dlg, "CA bundle (intermediate certificates)", "-----BEGIN CERTIFICATE-----z");
    api.post.mockReturnValue(ok({ check: CHECK }));
    fireEvent.click(within(dlg).getByRole("button", { name: "Check" }));
    expect(await within(dlg).findByText(/Certificate and private key match/)).toBeInTheDocument();
    expect(within(dlg).getByText(/intermediate: Bank Issuing CA/)).toBeInTheDocument();
    expect(within(dlg).getByText(/root CA certificate was included/)).toBeInTheDocument();
    expect(api.post).toHaveBeenLastCalledWith("/waf/certificates/upload", { site_id: 1, cert_pem: "-----BEGIN CERTIFICATE-----x",
      key_pem: "-----BEGIN PRIVATE KEY-----y", chain_pem: "-----BEGIN CERTIFICATE-----z", passphrase: null, dry_run: true }, expect.anything());
    api.post.mockReturnValue(ok({ id: 30, check: CHECK }));
    fireEvent.click(within(dlg).getByRole("button", { name: "Save & activate" }));
    await waitFor(() => expect(api.post).toHaveBeenLastCalledWith("/waf/certificates/upload",
      expect.objectContaining({ dry_run: false, cert_pem: "-----BEGIN CERTIFICATE-----x" }), expect.anything()));
    expect(await within(dlg).findByText(/saved and active/)).toBeInTheDocument();
  });

  test("upload: binary files are sent as base64 (DER .cer works)", async () => {
    const dlg = await openUpload();
    const der = new Uint8Array([0x30, 0x82, 0x01, 0xff, 0x00]);
    fireEvent.change(within(dlg).getByLabelText("Choose Certificate file"), { target: { files: [new File([der], "netbanking.cer")] } });
    expect(await within(dlg).findByText("netbanking.cer")).toBeInTheDocument();
    fireEvent.change(within(dlg).getByLabelText("Choose Private key file"), { target: { files: [new File(["-----BEGIN PRIVATE KEY-----"], "server.key")] } });
    expect(await within(dlg).findByText("server.key")).toBeInTheDocument();
    api.post.mockReturnValue(ok({ check: CHECK }));
    fireEvent.click(within(dlg).getByRole("button", { name: "Check" }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/certificates/upload", expect.objectContaining({
      cert_b64: btoa(String.fromCharCode(...der)), key_b64: btoa("-----BEGIN PRIVATE KEY-----"), dry_run: true }), expect.anything()));
  });

  test("upload: PFX / P12 with password", async () => {
    const dlg = await openUpload();
    fireEvent.click(within(dlg).getByRole("radio", { name: "PFX / P12 file" }));
    fireEvent.change(within(dlg).getByLabelText("Choose PFX / P12 file"), { target: { files: [new File([new Uint8Array([1, 2, 3])], "bank.pfx")] } });
    expect(await within(dlg).findByText("bank.pfx")).toBeInTheDocument();
    fireEvent.change(within(dlg).getByLabelText("PFX password"), { target: { value: "pfxpass" } });
    api.post.mockReturnValue(Promise.reject({ response: { data: { detail: "PFX/P12: wrong password, or not a PKCS#12 file" } } }));
    fireEvent.click(within(dlg).getByRole("button", { name: "Check" }));
    expect(await within(dlg).findByText(/wrong password/)).toBeInTheDocument();
    expect(api.post).toHaveBeenCalledWith("/waf/certificates/upload", { site_id: 1, pfx_b64: btoa("\x01\x02\x03"),
      passphrase: "pfxpass", dry_run: true }, expect.anything());
  });
});

describe("routing editor", () => {
  const ROUTING = {
    site: { id: 1, hostname: "netbanking.bank.in" }, default_pool_id: 1,
    pools: [
      { id: 1, name: "default", is_default: true, scheme: "https", lb_method: "round_robin", host_header: "client",
        servers: [{ url: "https://10.20.0.21:8443", weight: 1, backup: false, enabled: true, is_ip: true }] },
      { id: 2, name: "core-api", is_default: false, scheme: "http", lb_method: "least_conn", host_header: "client",
        servers: [{ url: "http://api01.bank.local:8080", weight: 1, backup: false, enabled: true, is_ip: false }] }],
    routes: [
      { id: 10, name: "API", enabled: true, position: 10, match: { path_prefix: "/api/" }, action: "forward", pool_id: 2, options: { strip_prefix: true } },
      { id: 11, name: "Old blog", enabled: true, position: 20, match: { path_prefix: "/blog" }, action: "redirect", options: { url: "https://blog.bank.in", code: 301 } }],
  };
  beforeEach(() => { api.get.mockReturnValue(ok(ROUTING)); });

  test("shows pools, ordered rules and the catch-all", async () => {
    render(<WafRouting site={SITES[0]} onClose={() => {}} />);
    expect(await screen.findByText("1. API")).toBeInTheDocument();
    expect(screen.getByText("http://api01.bank.local:8080")).toBeInTheDocument();
    expect(screen.getByText(/forward to core-api \(strip prefix\)/)).toBeInTheDocument();
    expect(screen.getByText("Everything else")).toBeInTheDocument();
  });

  test("reorder sends every id in the new order", async () => {
    render(<WafRouting site={SITES[0]} onClose={() => {}} />);
    fireEvent.click(await screen.findByRole("button", { name: "Move Old blog up" }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/sites/1/routes/reorder", { ids: [11, 10] }, expect.anything()));
  });

  test("new route: conditions + strip + extra header are posted", async () => {
    api.post.mockReturnValue(ok({}));
    render(<WafRouting site={SITES[0]} onClose={() => {}} />);
    await screen.findByText("1. API");
    fireEvent.click(screen.getByRole("button", { name: /Add route/ }));
    const form = screen.getByRole("form", { name: "New route" });
    fireEvent.change(within(form).getByLabelText("Name"), { target: { value: "Payments" } });
    fireEvent.change(within(form).getByLabelText("Path"), { target: { value: "prefix" } });
    fireEvent.change(within(form).getByLabelText("Prefix"), { target: { value: "/pay/" } });
    fireEvent.click(within(form).getByLabelText("POST"));
    fireEvent.change(within(form).getByLabelText("Client IPs / CIDRs"), { target: { value: "10.0.0.0/8, 192.168.1.5" } });
    fireEvent.change(within(form).getByLabelText("Pool"), { target: { value: "2" } });
    fireEvent.change(within(form).getByLabelText("Path sent to backend"), { target: { value: "strip" } });
    fireEvent.change(within(form).getByLabelText(/Extra request headers/), { target: { value: "X-Tenant: retail" } });
    fireEvent.click(within(form).getByRole("button", { name: "Add route" }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/sites/1/routes", {
      name: "Payments", action: "forward", pool_id: 2,
      match: { path_prefix: "/pay/", methods: ["POST"], client_cidrs: ["10.0.0.0/8", "192.168.1.5"] },
      options: { strip_prefix: true, add_headers: { "X-Tenant": "retail" } } }, expect.anything()));
  });

  test("a mixed-scheme pool shows the server's explanation", async () => {
    render(<WafRouting site={SITES[0]} onClose={() => {}} />);
    await screen.findByText("1. API");
    fireEvent.click(screen.getByRole("button", { name: /Add pool/ }));
    fireEvent.change(screen.getByLabelText("Pool name"), { target: { value: "mixed" } });
    fireEvent.change(screen.getByLabelText("Backend 1"), { target: { value: "http://a.local" } });
    fireEvent.click(screen.getByRole("button", { name: /Add origin/ }));
    fireEvent.change(screen.getByLabelText("Backend 2"), { target: { value: "https://b.local" } });
    api.post.mockReturnValue(Promise.reject({ response: { data: { detail: "all servers in one pool must use the same scheme" } } }));
    fireEvent.click(screen.getByRole("button", { name: "Create pool" }));
    expect(await screen.findByText(/must use the same scheme/)).toBeInTheDocument();
    expect(api.post).toHaveBeenCalledWith("/waf/sites/1/pools", expect.objectContaining({ name: "mixed",
      servers: [expect.objectContaining({ url: "http://a.local" }), expect.objectContaining({ url: "https://b.local" })] }), expect.anything());
  });

  test("simulator explains where a request goes", async () => {
    render(<WafRouting site={SITES[0]} onClose={() => {}} />);
    fireEvent.change(await screen.findByLabelText("Path or URL"), { target: { value: "/api/v1/x" } });
    api.post.mockReturnValue(ok({ matched: true, route: "API", action: "forward", pool: "core-api",
      servers: ["http://api01.bank.local:8080"], upstream_uri: "/v1/x" }));
    fireEvent.click(screen.getByRole("button", { name: "Where does it go?" }));
    expect(await screen.findByText("/v1/x")).toBeInTheDocument();
    expect(api.post).toHaveBeenCalledWith("/waf/sites/1/routing/test", { method: "GET", url: "/api/v1/x", headers: {}, client_ip: null }, expect.anything());
  });
});

describe("gateways", () => {
  const NODE = { id: 1, name: "dmz-waf-01", status: "online", applied_version: "aaa", served_version: "bbb", last_seen: new Date().toISOString(),
    sync_state: "behind", last_sync_result: "applied", sync_failures: 0, agent_version: null, latest_version: "8.8.0", update_available: true,
    events_received: 42, logs_received: 3, stats: { requests_total: 1000, active_connections: 3 }, token_hint: "abc123", geoip: false,
    geo: { loaded: false, error: "no GeoIP database at /etc/nginx/geoip" }, geo_warning: "geo blocking is configured but this gateway has no GeoIP database loaded",
    nginx_version: "1.24.0", node: {}, group_id: null };
  const GROUP = { id: 7, name: "dmz-pair", mode: "active_passive", virtual_ip: "203.0.113.10/24", site_ids: null, sites: null,
    nodes: [{ id: 1, name: "dmz-waf-01", status: "online", sync_state: "behind", ha_state: "MASTER" }],
    status: { state: "degraded", detail: "dmz-waf-01 has not applied the latest configuration yet", consistent: true, versions: ["aaa"] } };
  const route = (extra = {}) => (url) => {
    if (url in extra) return ok(extra[url]);
    if (url === "/waf/gateways") return ok([NODE]);
    if (url === "/waf/gateway-groups") return ok({ groups: [GROUP], ungrouped: [] });
    if (url === "/waf/sites") return ok(SITES);
    if (url === "/waf/config-warnings") return ok({ sites: [], gateways: [], general: [], render_errors: [] });
    return ok({ version: "bbb", files: { "http.conf": "x" }, warnings: [] });
  };

  test("register shows the one-time token with every deployment option", async () => {
    api.get.mockImplementation(route());
    render(<WafGatewaysTab />);
    expect(await screen.findByText("dmz-waf-01", { selector: "b" })).toBeInTheDocument();
    expect(screen.getByText("update pending")).toBeInTheDocument();
    expect(screen.getByText(/geo blocks NOT enforced here/)).toBeInTheDocument();
    expect(screen.getByText(/update available → 8.8.0/)).toBeInTheDocument();
    api.post.mockReturnValue(ok({ id: 2, name: "dmz-waf-02", token: "gwt_SECRET", control_url: "https://gl.bank.local:8000" }));
    fireEvent.change(screen.getByLabelText("New gateway name"), { target: { value: "dmz-waf-02" } });
    fireEvent.change(screen.getByLabelText("Group"), { target: { value: "7" } });
    fireEvent.click(screen.getByRole("button", { name: /Register gateway/ }));
    const dlg = await screen.findByRole("dialog", { name: "Gateway token" });
    expect(api.post).toHaveBeenCalledWith("/waf/gateways", { name: "dmz-waf-02", group_id: 7 }, expect.anything());
    expect(within(dlg).getByText("gwt_SECRET")).toBeInTheDocument();
    expect(within(dlg).getByText(/bash setup-waf.sh --url https:\/\/gl.bank.local:8000 --token gwt_SECRET/)).toBeInTheDocument();
    expect(within(dlg).getByText(/WAF_GATEWAY_TOKEN=gwt_SECRET/)).toBeInTheDocument();
    expect(within(dlg).getByText(/--ha-vip/)).toBeInTheDocument();
  });

  test("group status, group editor with Save / Cancel, delete confirmed in the page", async () => {
    api.get.mockImplementation(route());
    render(<WafGatewaysTab />);
    expect(await screen.findByText("dmz-pair", { selector: "b" })).toBeInTheDocument();
    expect(screen.getByText("degraded")).toBeInTheDocument();
    expect(screen.getByText(/dmz-waf-01 · MASTER/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Edit group dmz-pair" }));
    const dlg = screen.getByRole("dialog", { name: "Edit group dmz-pair" });
    fireEvent.click(within(dlg).getByLabelText("Every proxied site"));
    fireEvent.click(within(dlg).getByLabelText("otp.bank.in"));
    fireEvent.click(within(dlg).getByRole("radio", { name: /Active-active/ }));
    api.patch.mockReturnValue(ok(GROUP));
    fireEvent.click(within(dlg).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(api.patch).toHaveBeenCalledWith("/waf/gateway-groups/7", expect.objectContaining(
      { mode: "active_active", all_sites: false, site_ids: [2], virtual_ip: "203.0.113.10/24" }), expect.anything()));
    fireEvent.click(screen.getByRole("button", { name: "Delete group dmz-pair" }));
    expect(api.delete).not.toHaveBeenCalled();
    const bar = screen.getByRole("alertdialog");
    expect(within(bar).getByText(/stay registered/)).toBeInTheDocument();
    api.delete.mockReturnValue(ok({ id: 7 }));
    fireEvent.click(within(bar).getByRole("button", { name: "Delete group" }));
    await waitFor(() => expect(api.delete).toHaveBeenCalledWith("/waf/gateway-groups/7", expect.anything()));
  });

  test("move a node into a group; remove asks first", async () => {
    api.get.mockImplementation(route());
    render(<WafGatewaysTab />);
    fireEvent.click(await screen.findByRole("button", { name: "Edit gateway dmz-waf-01" }));
    const dlg = screen.getByRole("dialog", { name: "Edit gateway dmz-waf-01" });
    fireEvent.change(within(dlg).getByLabelText("HA group"), { target: { value: "7" } });
    api.patch.mockReturnValue(ok(NODE));
    fireEvent.click(within(dlg).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(api.patch).toHaveBeenCalledWith("/waf/gateways/1", { name: "dmz-waf-01", group_id: 7 }, expect.anything()));
    fireEvent.click(screen.getByRole("button", { name: "Remove" }));
    expect(api.delete).not.toHaveBeenCalled();
    fireEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("alertdialog")).toBeNull();
  });

  test("configuration problems are shown as a banner", async () => {
    api.get.mockImplementation(route({ "/waf/config-warnings": { sites: [], general: [], render_errors: [],
      gateways: [{ id: 1, name: "dmz-waf-01", status: "error", problems: [{ kind: "rejected", message: "host not found in upstream \"x.invalid\"" }] }] } }));
    render(<WafGatewaysTab />);
    const banner = await screen.findByRole("status", { name: "Gateway configuration problems" });
    expect(within(banner).getByText(/host not found in upstream/)).toBeInTheDocument();
  });
});
