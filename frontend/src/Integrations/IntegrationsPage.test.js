import React from "react";
import { render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

import IntegrationsPage from "./IntegrationsPage";
import { needsBackBar } from "../components/Layout";
import api from "../api/api";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn() }, getCookie: jest.fn() }));

const SUMMARY = {
  generated_at: "2026-10-30T11:21:55Z",
  sections: [
    { id: "agents", label: "Agents & enrollment", page: "/app/agents", state: "error", configured: 1,
      counts: { ok: 0, warn: 0, error: 1, off: 0 }, agents_total: 0, enroll_page: "/app/installation",
      items: [{ name: "MQTT broker", kind: "mqtt", target: "broker:1883", state: "error", detail: "the API cannot reach broker:1883" }],
      empty_hint: "" },
    { id: "channels", label: "Communication channels", page: "/app/messages", state: "off", configured: 0,
      counts: { ok: 0, warn: 0, error: 0, off: 0 }, items: [], empty_hint: "No notification channel yet: add one under Monitoring → Messages." },
    { id: "waf", label: "WAF gateways", page: "/app/waf?tab=gateways", state: "warn", configured: 1,
      counts: { ok: 0, warn: 1, error: 0, off: 0 },
      items: [{ name: "gw-dmz", kind: "waf-gateway", state: "warn", detail: "registered, never connected", last_seen: null }],
      empty_hint: "" },
    { id: "syslog", label: "Firewall syslog sources", page: "/app/syslog", state: "off", configured: 0,
      counts: { ok: 0, warn: 0, error: 0, off: 0 }, items: [], listener: { enabled: false, udp_port: 5514, tcp_port: 5514 },
      empty_hint: "No firewall sends syslog yet." },
  ],
};

test("lists each integration with its live state and links to the page that manages it", async () => {
  api.get.mockResolvedValue({ data: { data: SUMMARY } });
  render(<MemoryRouter><IntegrationsPage /></MemoryRouter>);

  const agents = await screen.findByRole("region", { name: /Agents & enrollment/ });
  expect(within(agents).getAllByText("Failing").length).toBeGreaterThan(0);
  expect(within(agents).getByText(/cannot reach broker:1883/)).toBeInTheDocument();
  expect(within(agents).getByRole("link", { name: "Deploy an agent" })).toHaveAttribute("href", "/app/installation");

  const channels = screen.getByRole("region", { name: /Communication channels/ });
  expect(within(channels).getByText(/add one under Monitoring → Messages/)).toBeInTheDocument();
  expect(within(channels).getByRole("link", { name: /Open/ })).toHaveAttribute("href", "/app/messages");

  const waf = screen.getByRole("region", { name: /WAF gateways/ });
  expect(within(waf).getByText("gw-dmz")).toBeInTheDocument();
  expect(within(waf).getByRole("link", { name: /Open/ })).toHaveAttribute("href", "/app/waf?tab=gateways");

  const syslog = screen.getByRole("region", { name: /Firewall syslog sources/ });
  expect(within(syslog).getByText(/Listener is switched off/)).toBeInTheDocument();

  expect(screen.getByRole("status")).toHaveTextContent("4 integration types · 1 failing · 1 need attention");
  expect(api.get).toHaveBeenCalledWith("/integrations/summary", expect.anything());
});

test("an API failure is shown, not hidden", async () => {
  api.get.mockRejectedValue({ response: { data: { detail: "Not authenticated" } } });
  render(<MemoryRouter><IntegrationsPage /></MemoryRouter>);
  expect((await screen.findAllByRole("alert"))[0]).toHaveTextContent("Not authenticated");   // v9.1: the Antivirus section shows its own
});

test("drill-down pages get a Back bar, menu pages do not", () => {
  expect(needsBackBar("/app/db-trends", "?agent=a")).toBe(true);
  expect(needsBackBar("/app/installation", "")).toBe(true);
  expect(needsBackBar("/app/reports/capacity", "?agent=x")).toBe(true);
  expect(needsBackBar("/app/dashboard", "")).toBe(false);
  expect(needsBackBar("/app/waf", "?tab=gateways")).toBe(false);
  expect(needsBackBar("/app/integrations", "")).toBe(false);
  expect(needsBackBar("/app/email", "")).toBe(false);   // old address of a menu page
});
