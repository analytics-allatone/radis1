/** WAF → Proxy → DNS providers (v8.8) and the country label. */
import React from "react";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";

import WafDnsProviders from "./WafDnsProviders";
import { CountryLabel, countryFlag, countryText } from "./country";
import api from "../api/api";

jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), patch: jest.fn(), put: jest.fn(), delete: jest.fn(), defaults: { baseURL: "/api/v1" } },
}));

const KINDS = [
  { kind: "godaddy", label: "GoDaddy", fields: [{ key: "api_key", label: "API key", secret: false }, { key: "api_secret", label: "API secret", secret: true }],
    options: [{ key: "ote", label: "Use GoDaddy's OTE test environment", type: "bool" }], min_ttl: 600,
    eligibility: "GoDaddy limits its Domains/DNS management API to accounts that qualify: 1 or more domains …", untested: "Live calls to this provider have not been tested" },
  { kind: "manual", label: "Other registrar (manual)", fields: [], options: [], eligibility: "No API access", untested: null },
];
const GD = { id: 3, name: "GoDaddy main", kind: "godaddy", label: "GoDaddy", credential_hint: "…t987", options: {}, zones: [{ name: "vipcars.com", id: "vipcars.com" }],
  last_test_ok: true, last_test_at: "2026-10-30T10:00:00Z" };
const PLAN = { message: "2 change(s)", data: { zone: "vipcars.com", plan_hash: "abcdef0123456789", ttl: 600, manual: false, warnings: [],
  untested: "Live calls to this provider have not been tested", gateway_ips: ["203.0.113.10"],
  changes: [{ name: "shop.vipcars.com", type: "CNAME", before: ["shops.myshopify.com"], after: [], ttl_before: 3600, ttl_after: null },
    { name: "shop.vipcars.com", type: "A", before: [], after: ["203.0.113.10"], ttl_before: null, ttl_after: 600 }] } };

function routes(extra = {}) {
  api.get.mockImplementation((url) => {
    const m = { "/waf/dns/kinds": KINDS, "/waf/dns/providers": [GD], "/waf/dns/changes": [],
      "/waf/dns/providers/3/zones": [{ name: "vipcars.com", id: "vipcars.com", records: 3, proxied: 2 }], ...extra };
    return Promise.resolve({ data: { data: m[url] ?? [] } });
  });
}

beforeEach(() => { jest.clearAllMocks(); routes(); });

test("non-admins see why the panel is empty", async () => {
  api.get.mockRejectedValue({ response: { status: 403, data: { detail: "only an admin" } } });
  render(<WafDnsProviders gatewayIps={["203.0.113.10"]} />);
  expect(await screen.findByText(/Only an admin can connect DNS providers/)).toBeInTheDocument();
});

test("connect GoDaddy: shows the eligibility rule and untested notice, posts credentials, then tests", async () => {
  render(<WafDnsProviders gatewayIps={["203.0.113.10"]} />);
  fireEvent.click(await screen.findByRole("button", { name: /Connect provider/ }));
  const form = screen.getByRole("form", { name: "Connect a DNS provider" });
  expect(within(form).getByText(/1 or more domains/)).toBeInTheDocument();
  expect(within(form).getByText(/have not been tested/)).toBeInTheDocument();
  fireEvent.change(within(form).getByLabelText("API key"), { target: { value: "KEY" } });
  fireEvent.change(within(form).getByLabelText("API secret"), { target: { value: "SECRET" } });
  api.post.mockResolvedValueOnce({ data: { message: "saved", data: { id: 4, kind: "godaddy" } } })
    .mockResolvedValueOnce({ data: { message: "connected — 1 zone(s) visible", data: {} } });
  fireEvent.click(within(form).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/dns/providers",
    { name: "GoDaddy", kind: "godaddy", credentials: { api_key: "KEY", api_secret: "SECRET" }, options: {} }, expect.anything()));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/dns/providers/4/test", null, expect.anything()));
});

test("point to gateway: preview diff, explicit confirm, apply with the plan hash", async () => {
  render(<WafDnsProviders gatewayIps={["203.0.113.10"]} onImported={() => {}} />);
  fireEvent.click(await screen.findByRole("button", { name: "Zones…" }));
  await screen.findByRole("option", { name: /vipcars.com · 2\/3 proxied/ });
  api.post.mockResolvedValueOnce({ data: PLAN });
  fireEvent.click(screen.getByRole("button", { name: /Point proxied records to the gateway/ }));
  expect(await screen.findByText("shops.myshopify.com")).toHaveClass("wdp-before");
  expect(screen.getByText("deleted")).toBeInTheDocument();
  expect(api.post).toHaveBeenCalledWith("/waf/dns/providers/3/zones/vipcars.com/plan", { ttl: 300 }, expect.anything());
  fireEvent.click(screen.getByRole("button", { name: "Apply…" }));
  expect(screen.getByText(/Apply 2 change\(s\) at GoDaddy now\?/)).toBeInTheDocument();
  api.post.mockResolvedValueOnce({ data: { message: "2 change(s) applied at GoDaddy main" } });
  fireEvent.click(screen.getByRole("button", { name: "Apply now" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/dns/providers/3/zones/vipcars.com/apply",
    { ttl: 300, plan_hash: "abcdef0123456789" }, expect.anything()));
  expect(await screen.findByText(/applied at GoDaddy main/)).toBeInTheDocument();
});

test("revert asks first and offers 'Revert anyway' when the records drifted", async () => {
  routes({ "/waf/dns/changes": [{ id: 7, provider: "GoDaddy main", provider_id: 3, zone: "vipcars.com", status: "applied",
    applied_at: "2026-10-30T10:00:00Z", changes: PLAN.data.changes.map((c) => ({ ...c, ok: true })) }] });
  render(<WafDnsProviders gatewayIps={["203.0.113.10"]} />);
  fireEvent.click(await screen.findByText(/vipcars.com · 2 change\(s\)/));
  fireEvent.click(screen.getByRole("button", { name: /Revert…/ }));
  api.post.mockRejectedValueOnce({ response: { status: 409, data: { detail: "these records were changed at the provider after the apply: shop.vipcars.com A" } } });
  fireEvent.click(screen.getByRole("button", { name: "Revert" }));
  expect(await screen.findByText(/changed at the provider after the apply/)).toBeInTheDocument();
  api.post.mockResolvedValueOnce({ data: { message: "previous values restored" } });
  fireEvent.click(screen.getByRole("button", { name: "Revert anyway" }));
  await waitFor(() => expect(api.post).toHaveBeenLastCalledWith("/waf/dns/changes/7/revert", { force: true }, expect.anything()));
});

test("country label: flag + name, Unknown with a reason instead of ??", () => {
  expect(countryFlag("in")).toBe("🇮🇳");
  expect(countryText("IN")).toBe("India (IN)");
  expect(countryText(null)).toBe("Unknown");
  expect(countryText("??")).toBe("Unknown");
  render(<><CountryLabel code="DE" /><CountryLabel code={null} reason="the gateway has no GeoLite2 database" /></>);
  expect(screen.getByText(/Germany \(DE\)/)).toBeInTheDocument();
  expect(screen.getByTitle("the gateway has no GeoLite2 database")).toHaveTextContent("Unknown");
  expect(screen.queryByText("??")).toBeNull();
});
