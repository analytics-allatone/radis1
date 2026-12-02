/**
 * The left navigation: one copy of every section, the highlight follows the
 * address (nested routes, query-string pages, aliases), XDR is a group with
 * its two children, and nothing carries a made-up badge.
 */
import React from "react";
import { render, screen, fireEvent, within } from "@testing-library/react";
import { MemoryRouter, Routes, Route, useLocation } from "react-router-dom";

import Sidebar from "./Sidebar";
import api from "../api/api";
import { NAV_ITEMS, NAV_SECTIONS, activeItemId, parentRoute, navLinks } from "./navConfig";

jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), put: jest.fn(), post: jest.fn() },
  getCookie: jest.fn(() => null),
}));
jest.mock("../TwoFactor/TwoFactorToggle", () => () => null);

function Where() {
  const { pathname, search } = useLocation();
  return <output data-testid="where">{pathname}{search}</output>;
}

function renderAt(path) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Sidebar isOpen onClose={() => {}} />
      <Routes><Route path="*" element={<Where />} /></Routes>
    </MemoryRouter>
  );
}

const current = () => screen.getByRole("navigation", { name: "Main" }).querySelector('[aria-current="page"]'); // eslint-disable-line testing-library/no-node-access

beforeEach(() => {
  window.localStorage.clear();
  api.get.mockResolvedValue({ data: { data: { name: "Asha Rao", email: "asha@example.in", role: "admin" } } });
});

test("the user card shows the signed-in user from /me, not a fixed name", async () => {
  renderAt("/app/overview");
  expect(await screen.findByText("Asha Rao")).toBeInTheDocument();
  expect(screen.getByText("Admin")).toBeInTheDocument();
  expect(screen.queryByText("Super Administrator")).toBeNull();
});

describe("menu structure", () => {
  test("each section appears once, each entry once, and Protection holds WAF, AI & Data Flows, APM, VAPT, Threat intelligence", () => {
    const titles = NAV_SECTIONS.map((s) => s.title);
    expect(new Set(titles).size).toBe(titles.length);
    const ids = NAV_SECTIONS.flatMap((s) => s.items);
    expect(new Set(ids).size).toBe(ids.length);
    expect(NAV_SECTIONS.find((s) => s.title === "Protection").items).toEqual(expect.arrayContaining(["waf", "aiflows", "apm", "vapt", "threat"]));   // v9.1: threat

    renderAt("/app/overview");
    const nav = screen.getByRole("navigation", { name: "Main" });
    expect(within(nav).getAllByRole("heading", { name: "Monitoring" })).toHaveLength(1);
    expect(within(nav).getAllByRole("heading", { name: "Protection" })).toHaveLength(1);
  });

  test("every link has a real address, no entry falls back to a placeholder", () => {
    navLinks().forEach((it) => {
      expect(it.path).toMatch(/^\/app\//);
      expect(it.path).not.toMatch(/\*/);
    });
    expect(NAV_ITEMS.agents).toBeUndefined();                       // v9.14: no Agents menu; the list is on the dashboard
    expect(NAV_ITEMS["dashboard-menu"].children).toEqual(["dashboard", "grafana"]);
    // v9.15: Groups sits under Users & access, not under Overview
    expect(NAV_ITEMS["access-menu"]).toMatchObject({ label: "Users & access", children: ["users", "groups"] });
    expect(NAV_SECTIONS.find((x) => x.title === "Overview").items).not.toContain("groups");
    expect(NAV_SECTIONS.find((x) => x.title === "Administration").items).toContain("access-menu");
    expect(NAV_SECTIONS.flatMap((x) => x.items)).not.toContain("users");
    expect(NAV_ITEMS.integrations.path).toBe("/app/integrations");
    expect(Object.values(NAV_ITEMS).some((it) => it.label === "Endpoints")).toBe(false);
  });

  test("Events has no badge and nothing in the menu shows a number", () => {
    renderAt("/app/events");
    const events = screen.getByRole("link", { name: "Events" });
    expect(events).toHaveTextContent(/^Events$/);
    expect(Object.values(NAV_ITEMS).some((it) => "badge" in it)).toBe(false);
    const nav = screen.getByRole("navigation", { name: "Main" });
    expect(nav.querySelector(".nav-badge")).toBeNull(); // eslint-disable-line testing-library/no-node-access
    // no entry carries a count next to its name ("SOC2" is part of a name)
    screen.getAllByRole("link").forEach((a) => expect(a.textContent).not.toMatch(/\D\s*\d+\s*$/));
  });
});

describe("the highlight follows the address", () => {
  test.each([
    ["/app/dashboard", "Agents and services"],
    ["/app/agents?status=active", "Agents and services"],
    ["/app/overview", "Overview"],
    ["/app/soc", "SOC Center"],
    ["/app/waf?tab=gateways", "WAF"],
    ["/app/events?sev=4&mode=exact", "Events"],
    ["/app/alerts", "Events"],
    ["/app/reports/soc2", "SOC2 Reports"],
    ["/app/reports/capacity?agent=web1", "SOC2 Reports"],
    ["/app/db-trends?agent=a&engine=postgres", "Agents and services"],
    ["/app/endpoints", "Agents and services"],
    ["/app/access", "Users"],
    ["/app/integrations", "Integrations"],
  ])("%s → %s", (path, label) => {
    renderAt(path);
    expect(current()).toHaveTextContent(label);
    expect(screen.getAllByRole("link").filter((a) => a.getAttribute("aria-current") === "page")).toHaveLength(1);
  });

  test("clicking an entry moves the highlight without reloading", () => {
    renderAt("/app/dashboard");
    expect(current()).toHaveTextContent("Agents and services");
    fireEvent.click(screen.getByRole("link", { name: "Firewall Logs" }));
    expect(screen.getByTestId("where")).toHaveTextContent("/app/syslog");
    expect(current()).toHaveTextContent("Firewall Logs");
    fireEvent.click(screen.getByRole("link", { name: "Settings" }));
    expect(current()).toHaveTextContent("Settings");
  });

  test("a query-string entry wins over the plain one for the same page", () => {
    const saved = NAV_ITEMS["waf-logs-test"];
    NAV_ITEMS["waf-logs-test"] = { label: "WAF logs", path: "/app/waf", query: { tab: "logs" } };
    try {
      expect(activeItemId("/app/waf", "?tab=logs")).toBe("waf-logs-test");
      expect(activeItemId("/app/waf", "?tab=overview")).toBe("waf");
      expect(activeItemId("/app/waf", "")).toBe("waf");
    } finally {
      if (saved) NAV_ITEMS["waf-logs-test"] = saved; else delete NAV_ITEMS["waf-logs-test"];
    }
  });
});

describe("XDR group", () => {
  test("XDR holds XDR Map and Email security; Email security is current on its page", () => {
    renderAt("/app/xdr/email");
    const toggle = screen.getByRole("button", { name: /XDR/ });
    expect(toggle).toHaveAttribute("aria-expanded", "true");
    expect(toggle).toHaveClass("has-active");
    expect(current()).toHaveTextContent("Email security");
    expect(screen.getByRole("link", { name: "XDR Map" })).toHaveAttribute("href", "/app/xdr");
    expect(screen.getByRole("link", { name: "Email security" })).toHaveAttribute("href", "/app/xdr/email");
  });

  test("XDR Map is current on /app/xdr, the old /app/email still points at Email security", () => {
    expect(activeItemId("/app/xdr")).toBe("xdr-map");
    expect(activeItemId("/app/email")).toBe("xdr-email");
  });

  test("the group collapses and expands", () => {
    renderAt("/app/overview");
    const toggle = screen.getByRole("button", { name: /XDR/ });
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByRole("link", { name: "XDR Map" })).toBeNull();
    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByRole("link", { name: "XDR Map" })).toBeInTheDocument();
    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute("aria-expanded", "false");
  });
});

test("Back without history goes to the logical parent", () => {
  expect(parentRoute("/app/soc")).toBe("/app/overview");
  expect(parentRoute("/app/db-trends")).toBe("/app/db-health");
  expect(parentRoute("/app/xdr/email")).toBe("/app/xdr");
  expect(parentRoute("/app/reports/capacity")).toBe("/app/reports/soc2");
  expect(parentRoute("/app/installation")).toBe("/app/dashboard");
  expect(parentRoute("/app/something/unknown")).toBe("/app/overview");
});
