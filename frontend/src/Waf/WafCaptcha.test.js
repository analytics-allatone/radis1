/**
 * v9.6.3 — the CAPTCHA rule in the site policy editor: it is configured like the other
 * traffic rules, staged until "Apply changes", its action is fixed ("challenge"), and the
 * provider's secret key is typed but never shown (the server only says one is stored).
 */
import React from "react";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";

import WafPage from "./WafPage";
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
  mode: "enforce", tls: true, owner: "IT", events: 0, blocked: 0 };
const rules = (config, enabled = false) => ({
  site: SITE,
  rules: {
    managed: [{ id: 11, site_id: 1, kind: "sqli", name: "SQL injection", action: "block", enabled: true, config: {} }],
    traffic: [{ id: 41, site_id: 1, kind: "captcha", name: "CAPTCHA", action: "challenge", enabled, config }],
    custom: [],
  },
});
const BUILTIN = { paths: ["/login"], ttl_minutes: 30, bind_ip: true, provider: "builtin", site_key: "", title: "", text: "", has_provider_secret: false };

function mockGets(r) {
  api.get.mockImplementation((url) => {
    const table = {
      "/waf/overview": { kpis: { sites: 1, enforcing: 1, events: 0, blocked: 0, block_rate_pct: 0 },
        sites: [SITE], timeline: [], by_kind: [], by_country: [], top_ips: [] },
      "/waf/certificates": [], "/waf/events": { total: 0, events: [] }, "/waf/gateways": [], "/waf/url-checks": [], "/response/blocklist": [],
      "/waf/sites/1/rules": r,
      "/response/policy": { auto_block_bots: false, bot_threshold: 20, window_minutes: 10, raise_alert: true },
    };
    return Promise.resolve({ data: { data: table[url] ?? [] } });
  });
}
async function openPolicy() {
  render(<WafPage />);
  fireEvent.click(await screen.findByRole("button", { name: "Policy" }));
  const dlg = await screen.findByRole("dialog", { name: /Policy for/ });
  await within(dlg).findByText("CAPTCHA");
  return dlg;
}

beforeEach(() => { jest.clearAllMocks(); });

test("the CAPTCHA rule shows what it does and has no action to choose", async () => {
  mockGets(rules(BUILTIN));
  const dlg = await openPolicy();
  expect(within(dlg).getByText("RADIS picture on /login · valid 30 min")).toBeInTheDocument();
  expect(within(dlg).getByTitle("Visitors are asked to solve the CAPTCHA")).toHaveTextContent("challenge");
  expect(within(dlg).queryByRole("combobox", { name: "Action for CAPTCHA" })).not.toBeInTheDocument();
  expect(within(dlg).getByRole("combobox", { name: "Action for SQL injection" })).toBeInTheDocument();
});

test("switching it on with more paths is staged, then sent with Apply changes", async () => {
  mockGets(rules(BUILTIN));
  const dlg = await openPolicy();
  fireEvent.click(within(dlg).getByRole("switch", { name: "Enable CAPTCHA" }));
  fireEvent.click(within(dlg).getByRole("button", { name: "configure" }));
  fireEvent.change(within(dlg).getByLabelText(/Pages that ask for the CAPTCHA/), { target: { value: "/login\n/account/*" } });
  fireEvent.change(within(dlg).getByLabelText(/stays valid/), { target: { value: "120" } });
  expect(api.put).not.toHaveBeenCalled();
  expect(api.patch).not.toHaveBeenCalled();
  expect(within(dlg).getByText(/RADIS picture on \/login, \/account\/\* · valid 120 min/)).toBeInTheDocument();

  api.put.mockResolvedValue({ data: { data: rules(BUILTIN, true), message: "applied" } });
  fireEvent.click(within(dlg).getByRole("button", { name: "Apply changes" }));
  await waitFor(() => expect(api.put).toHaveBeenCalledTimes(1));
  const [url, body] = api.put.mock.calls[0];
  expect(url).toBe("/waf/sites/1/policy");
  expect(body.rules).toHaveLength(1);
  expect(body.rules[0]).toMatchObject({ id: 41, enabled: true, config: { paths: "/login\n/account/*", ttl_minutes: 120, provider: "builtin" } });
});

test("a provider asks for its keys; a stored secret is not shown and is kept when left empty", async () => {
  mockGets(rules({ ...BUILTIN, provider: "turnstile", site_key: "0x4AAA-site", has_provider_secret: true }, true));
  const dlg = await openPolicy();
  expect(within(dlg).getByText(/Cloudflare Turnstile on \/login/)).toBeInTheDocument();
  fireEvent.click(within(dlg).getByRole("button", { name: "configure" }));
  expect(within(dlg).getByLabelText("Site key")).toHaveValue("0x4AAA-site");
  const secret = within(dlg).getByLabelText("Secret key");
  expect(secret).toHaveValue("");
  expect(secret).toHaveAttribute("type", "password");
  expect(secret).toHaveAttribute("placeholder", "stored — leave empty to keep it");
  expect(within(dlg).getByText(/gateways must be able to reach the provider/)).toBeInTheDocument();

  // only the validity changes: no secret is sent, so the server keeps the stored one
  fireEvent.change(within(dlg).getByLabelText(/stays valid/), { target: { value: "60" } });
  api.put.mockResolvedValue({ data: { data: rules(BUILTIN, true), message: "applied" } });
  fireEvent.click(within(dlg).getByRole("button", { name: "Apply changes" }));
  await waitFor(() => expect(api.put).toHaveBeenCalledTimes(1));
  const sent = api.put.mock.calls[0][1].rules[0].config;
  expect(sent.ttl_minutes).toBe(60);
  expect(sent.provider_secret).toBeUndefined();
});
