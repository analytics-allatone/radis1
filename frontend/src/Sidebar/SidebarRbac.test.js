/**
 * Sidebar filtering (v9.3): menus the role cannot read are hidden, a group disappears when none of its
 * children is readable, an empty section disappears, Settings stays, and the user card shows the role name.
 */
import React from "react";
import { render, screen, within, act } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

import Sidebar from "./Sidebar";
import api from "../api/api";
import { resetMe } from "../hooks/useMe";

jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), put: jest.fn(), post: jest.fn() },
  getCookie: jest.fn(() => null),
}));
jest.mock("../TwoFactor/TwoFactorToggle", () => () => null);

const none = {};
["desktop", "overview", "dashboard", "agents", "groups", "soc", "identity", "xdr-map", "xdr-blocking", "xdr-email", "response",
  "syslog", "network", "events", "cloudmon", "grafana", "messages", "activity", "waf", "aiflows", "apm", "vapt", "threat",
  "compliance", "reports", "policies", "integrations", "users", "settings", "cloud", "vpn", "agent-updates"].forEach((m) => { none[m] = "none"; });

function renderWith(eff) {
  api.get.mockResolvedValue({ data: { data: { name: "Ravi", email: "r@x", role: "view_only", role_name: "Events team",
    permissions: eff, effective_permissions: eff } } });
  return render(<MemoryRouter initialEntries={["/app/events"]}><Sidebar isOpen onClose={() => {}} /></MemoryRouter>);
}

beforeEach(() => { act(() => resetMe()); window.localStorage.clear(); });

test("only readable modules are listed", async () => {
  renderWith({ ...none, events: "read", "xdr-map": "read", agents: "write", compliance: "read" });
  expect(await screen.findByText("Events team")).toBeInTheDocument();
  const nav = screen.getByRole("navigation", { name: "Main" });
  expect(within(nav).getByText("Events")).toBeInTheDocument();
  expect(within(nav).getByText("Agents and services")).toBeInTheDocument();   // v9.14: under Dashboard
  expect(within(nav).getByText("Compliance")).toBeInTheDocument();
  expect(within(nav).getByText("XDR")).toBeInTheDocument();             // group: one readable child
  expect(within(nav).queryByText("WAF")).toBeNull();
  expect(within(nav).queryByText("Users")).toBeNull();
  expect(within(nav).queryByText("Email security")).toBeNull();
  expect(within(nav).queryByRole("heading", { name: "Protection" })).toBeNull();   // nothing readable there
  expect(within(nav).getByText("Settings")).toBeInTheDocument();         // own profile: always there
});

test("a group with no readable child is hidden; everything shows while /me loads", async () => {
  api.get.mockReturnValue(new Promise(() => {}));
  const { unmount } = render(<MemoryRouter><Sidebar isOpen onClose={() => {}} /></MemoryRouter>);
  expect(within(screen.getByRole("navigation", { name: "Main" })).getByText("WAF")).toBeInTheDocument();
  unmount();
  act(() => resetMe());
  renderWith({ ...none, events: "read", "xdr-hunt": "none" });
  expect(await screen.findByText("Events team")).toBeInTheDocument();
  expect(within(screen.getByRole("navigation", { name: "Main" })).queryByText("XDR")).toBeNull();
});

test("v9.19.0: a role from before Threat hunting existed gets it from its Events right", async () => {
  renderWith({ ...none, events: "read" });                              // no "xdr-hunt" key at all (older server)
  expect(await screen.findByText("Events team")).toBeInTheDocument();
  const nav = screen.getByRole("navigation", { name: "Main" });
  expect(within(nav).getByText("XDR")).toBeInTheDocument();
  expect(within(nav).queryByText("XDR Map")).toBeNull();
});
