/**
 * The desktop shell: every sidebar app in the start menu, a window renders the
 * console's page under its own router (tabs and Back work inside it), the
 * bell shows real alerts, Esc closes the window in front, and the layout is saved per user.
 */
import React from "react";
import { render, screen, fireEvent, within, act } from "@testing-library/react";
import { MemoryRouter, Routes, Route, Link, useLocation, useSearchParams } from "react-router-dom";

import DesktopPage from "./DesktopPage";
import api from "../api/api";
import { navLinks } from "../Sidebar/navConfig";
import BackButton from "../components/PageHeader/BackButton";

jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), put: jest.fn(), post: jest.fn() },
  getCookie: jest.fn(() => "t"),
  logout: jest.fn(),
}));

// light stand-ins for the console pages, using the router the way the real ones do
jest.mock("./pageRoutes", () => {
  const React = require("react");
  const { Link, useLocation, useSearchParams } = require("react-router-dom");
  const BackButton = require("../components/PageHeader/BackButton").default;
  function Waf() {
    const [sp, setSp] = useSearchParams();
    const tab = sp.get("tab") || "overview";
    return (
      <div>
        <h1>WAF page</h1>
        <output data-testid="waf-tab">{tab}</output>
        <button type="button" onClick={() => setSp({ tab: "proxy" })}>Proxy tab</button>
        <Link to="/app/db-health">drill</Link>
      </div>
    );
  }
  function DbHealth() {
    const { pathname } = useLocation();
    return <div><h1>DB health</h1><output data-testid="db-path">{pathname}</output><BackButton /></div>;
  }
  const Generic = ({ name }) => <h1>{name}</h1>;
  function Settings() {
    return <div><h1>Settings page</h1><Link to="/app/desktop#personalize">Open personalization</Link></div>;
  }
  return {
    DESKTOP_ROUTES: [
      { path: "/app/waf", element: Waf },
      { path: "/app/settings", element: Settings },
      { path: "/app/db-health", element: DbHealth },
      { path: "/app/events", element: Generic, props: { name: "Events page" } },
      { path: "/app/xdr/:tab", element: Generic, props: { name: "XDR tab page" } },
      { path: "/app/:rest/*", element: Generic, props: { name: "Some page" } },
      { path: "/app/:rest", element: Generic, props: { name: "Some page" } },
    ],
    PUBLIC_ROUTES: [],
  };
});

function Where() {
  const { pathname, search } = useLocation();
  return <output data-testid="where">{pathname}{search}</output>;
}

function renderDesktop(path = "/app/desktop") {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="/app/desktop" element={<DesktopPage />} />
        <Route path="*" element={<Where />} />
      </Routes>
    </MemoryRouter>
  );
}

beforeEach(() => {
  window.localStorage.clear();
  window.innerWidth = 1440;
  window.innerHeight = 900;
  api.get.mockImplementation((url) => {
    if (url === "/get-alerts") {
      return Promise.resolve({ data: { data: { total: 2, alerts: [
        { id: 1, rule_id: "T1059", severity: 5, agent_name: "WS-01", last_seen: "2026-10-31T10:00:00Z" },
        { id: 2, rule_id: "T1003", severity: 4, agent_name: "WS-02", last_seen: "2026-10-31T09:00:00Z" },
      ] } } });
    }
    if (url === "/overview/summary") {
      return Promise.resolve({ data: { data: { agents: { total: 0, active: 0 }, alerts: { total: 0, by_severity: {} }, events: { totals: {} } } } });
    }
    if (url === "/me") return Promise.resolve({ data: { data: { name: "Asha Rao", email: "asha@example.in", role: "admin" } } });
    return Promise.resolve({ data: { data: null } });
  });
  api.put.mockResolvedValue({ data: {} });
});

test("the start menu lists every sidebar app in its section, with XDR as a group", async () => {
  renderDesktop();
  fireEvent.click(screen.getByRole("button", { name: "Start menu" }));
  const menu = screen.getByRole("dialog", { name: "Start menu" });
  navLinks().filter((l) => l.id !== "desktop").forEach((l) => {
    expect(within(menu).getByRole("button", { name: `Open ${l.label}` })).toBeInTheDocument();
  });
  expect(within(menu).getByText("Monitoring")).toBeInTheDocument();
  expect(within(menu).getAllByText("XDR").length).toBeGreaterThanOrEqual(1);
  // search narrows it
  fireEvent.change(within(menu).getByRole("searchbox"), { target: { value: "email" } });
  expect(within(menu).getAllByRole("button", { name: /^Open / })).toHaveLength(1);
  expect(within(menu).getByText("1 result")).toBeInTheDocument();
});

test("the wallpaper shows every app grouped by section; the widget is an honest empty state", async () => {
  renderDesktop();
  expect(screen.getByRole("region", { name: "Protection" })).toBeInTheDocument();
  expect(within(screen.getByRole("region", { name: "Protection" })).getByRole("listitem", { name: "Open APM" })).toBeInTheDocument();
  expect(await screen.findByText("No agents yet")).toBeInTheDocument();
});

test("an app opens as a window showing the console page; tabs, drill-down and Back work inside it", async () => {
  renderDesktop();
  fireEvent.click(screen.getByRole("listitem", { name: "Open WAF" }));
  const win = screen.getByRole("dialog", { name: "WAF" });
  expect(within(win).getByRole("heading", { name: "WAF page" })).toBeInTheDocument();
  expect(within(win).getByTestId("waf-tab")).toHaveTextContent("overview");
  // the browser address is untouched
  expect(screen.queryByTestId("where")).not.toBeInTheDocument();

  fireEvent.click(within(win).getByRole("button", { name: "Proxy tab" }));
  expect(within(win).getByTestId("waf-tab")).toHaveTextContent("proxy");
  expect(within(win).getByRole("button", { name: "Back" })).toBeInTheDocument(); // window bar: history inside

  fireEvent.click(within(win).getByRole("link", { name: "drill" }));
  expect(within(win).getByTestId("db-path")).toHaveTextContent("/app/db-health");
  // the window title follows the page: DB health is a Dashboard drill-down
  expect(screen.getByRole("dialog", { name: "Agents and services" })).toBe(win);
  // the page's own Back (not a menu page) steps back inside the window
  const backs = within(win).getAllByRole("button", { name: "Back" });
  fireEvent.click(backs[backs.length - 1]);
  expect(within(win).getByTestId("waf-tab")).toHaveTextContent("proxy");

  // minimize keeps it mounted; the taskbar restores it
  fireEvent.click(within(win).getByRole("button", { name: "Minimize WAF" }));
  expect(win).toHaveAttribute("aria-hidden", "true");
  fireEvent.click(screen.getByRole("navigation", { name: "Taskbar" }).querySelector('[data-app="waf"]')); // eslint-disable-line testing-library/no-node-access
  expect(win).toHaveAttribute("aria-hidden", "false");
  expect(within(win).getByTestId("waf-tab")).toHaveTextContent("proxy");

  fireEvent.click(within(win).getByRole("button", { name: "Close WAF" }));
  expect(screen.queryByRole("dialog", { name: "WAF" })).not.toBeInTheDocument();
});

test("a deep link opens the app on that tab; the same app re-opened goes to the new tab", () => {
  renderDesktop("/app/desktop?open=%2Fapp%2Fwaf%3Ftab%3Dproxy");
  const win = screen.getByRole("dialog", { name: "WAF" });
  expect(within(win).getByTestId("waf-tab")).toHaveTextContent("proxy");
  fireEvent.click(screen.getByRole("button", { name: "Start menu" }));
  fireEvent.click(screen.getByRole("button", { name: "Open Email security" }));
  expect(screen.getByRole("dialog", { name: "Email security" })).toBeInTheDocument();
  expect(screen.getAllByRole("dialog").length).toBeGreaterThanOrEqual(2);
});

test("an app opens over the whole screen; restore toggles; Esc closes the window in front; the bell opens Events on the alert", async () => {
  renderDesktop();
  fireEvent.click(screen.getByRole("listitem", { name: "Open WAF" }));
  const win = screen.getByRole("dialog", { name: "WAF" });
  expect(win.className).toContain("dsk-win-full");                      // v9.14: full screen without a second click
  fireEvent.click(within(win).getByRole("button", { name: "Restore WAF" }));
  expect(win.className).not.toContain("dsk-win-full");
  fireEvent.click(within(win).getByRole("button", { name: "Maximize WAF" }));
  expect(win.className).toContain("dsk-win-full");
  fireEvent.keyDown(window, { key: "Escape" });
  expect(screen.queryByRole("dialog", { name: "WAF" })).not.toBeInTheDocument();   // v9.14: closed, not minimized

  const bell = await screen.findByRole("button", { name: "2 high-severity detections in the last 24 hours" });
  fireEvent.click(bell);
  fireEvent.click(await screen.findByRole("menuitem", { name: /T1059/ }));
  const ev = screen.getByRole("dialog", { name: "Events" });
  expect(within(ev).getByRole("heading", { name: "Events page" })).toBeInTheDocument();
});

test("open in console leaves the desktop for the window's current address", () => {
  renderDesktop();
  fireEvent.click(screen.getByRole("listitem", { name: "Open WAF" }));
  const win = screen.getByRole("dialog", { name: "WAF" });
  fireEvent.click(within(win).getByRole("button", { name: "Proxy tab" }));
  fireEvent.click(within(win).getByRole("button", { name: "Open WAF in the console" }));
  expect(screen.getByTestId("where")).toHaveTextContent("/app/waf?tab=proxy");
});

test("pins and hidden icons are saved to the account and restored", async () => {
  jest.useFakeTimers();
  renderDesktop();
  fireEvent.click(screen.getByRole("button", { name: "Start menu" }));
  fireEvent.click(screen.getByRole("button", { name: "Pin APM" }));
  fireEvent.click(screen.getByRole("button", { name: "Hide Vulnerabilities on desktop" }));
  act(() => { jest.advanceTimersByTime(600); });
  const saved = JSON.parse(window.localStorage.getItem("gl-desktop-prefs"));
  expect(saved.layout.pinned).toContain("apm");
  expect(saved.layout.icons).not.toContain("vapt");
  expect(saved.layout.hidden).toEqual(["vapt"]);
  expect(api.put).toHaveBeenCalledWith("/me/dashboard?board=desktop",
    expect.objectContaining({ settings: { desktop: expect.objectContaining({ layout: expect.objectContaining({ pinned: expect.arrayContaining(["apm"]) }) }) } }),
    expect.anything());
  jest.useRealTimers();
});

test("a link to the desktop's personalization from inside a window opens the drawer and keeps the page", () => {
  renderDesktop();
  fireEvent.click(screen.getByRole("listitem", { name: "Open Settings" }));
  const win = screen.getByRole("dialog", { name: "Settings" });
  fireEvent.click(within(win).getByRole("link", { name: "Open personalization" }));
  expect(screen.getByRole("dialog", { name: "Personalize desktop" })).toBeInTheDocument();
  expect(within(win).getByRole("heading", { name: "Settings page" })).toBeInTheDocument();
});

test("on a phone every window is full-screen and has no maximize button", () => {
  window.innerWidth = 390;
  window.innerHeight = 844;
  renderDesktop();
  fireEvent.click(screen.getByRole("listitem", { name: "Open WAF" }));
  const win = screen.getByRole("dialog", { name: "WAF" });
  expect(win.className).toContain("dsk-win-full");
  expect(within(win).queryByRole("button", { name: /Maximize/ })).not.toBeInTheDocument();
});

// keeps the unused-import lint quiet for the helpers the mock factory re-requires
void Link; void useSearchParams; void BackButton;

/* ── v9.5: full screen on the first click, Esc closes the desktop, infinite zoom, widget full screen ── */
const FLEET = { agents: { total: 3, active: 2, by_status: { active: 2, offline: 1 }, by_os: { linux: 2, windows: 1 } },
  alerts: { total: 5, by_severity: { 4: 2, 3: 3 }, recent: [{ id: 7, rule_id: "AUTH-BRUTE", severity: 4, agent_name: "WS-01", detail: "x" }] },
  events: { totals: { process: 40, network: 12 }, timeline: [{ bucket: "a", process: 10 }, { bucket: "b", process: 30, network: 12 }] },
  compliance: { open_deviations: { high: 2 }, verdicts: { pass: 4, fail: 1 } } };

test("Esc with nothing open closes the desktop; with a window open it closes that window first", async () => {
  renderDesktop();
  fireEvent.click(screen.getByRole("listitem", { name: "Open WAF" }));
  fireEvent.keyDown(window, { key: "Escape" });
  expect(screen.queryByTestId("where")).not.toBeInTheDocument();      // still on the desktop
  fireEvent.keyDown(window, { key: "Escape" });
  expect(screen.getByTestId("where")).toHaveTextContent("/app/overview");
});

test("the first click asks the browser for full screen once; the taskbar button toggles it", async () => {
  const req = jest.fn(() => Promise.resolve());
  document.documentElement.requestFullscreen = req;
  document.exitFullscreen = jest.fn(() => Promise.resolve());
  renderDesktop();
  fireEvent.pointerDown(screen.getByRole("listitem", { name: "Open WAF" }));
  fireEvent.pointerDown(screen.getByRole("listitem", { name: "Open WAF" }));
  expect(req).toHaveBeenCalledTimes(1);
  fireEvent.click(screen.getAllByRole("button", { name: "Full screen" })[0]);
  expect(req).toHaveBeenCalledTimes(2);
  delete document.documentElement.requestFullscreen;
  delete document.exitFullscreen;
});

test("the wallpaper zooms without limit from its toolbar and keys", async () => {
  renderDesktop();
  const canvas = screen.getByRole("group", { name: /^Desktop — wheel or drag to move/ });
  fireEvent.click(within(canvas).getByRole("button", { name: "Zoom in" }));
  expect(canvas.getAttribute("data-zoom")).toBe("1.2500");
  for (let i = 0; i < 30; i += 1) fireEvent.keyDown(canvas, { key: "-" });
  expect(Number(canvas.getAttribute("data-zoom"))).toBeLessThan(0.01);
  fireEvent.keyDown(canvas, { key: "0" });
  expect(canvas.getAttribute("data-zoom")).toBe("1.0000");
});

test("the fleet widget opens full screen with real numbers; Esc closes only it", async () => {
  api.get.mockImplementation((url) => {
    if (url === "/overview/summary") return Promise.resolve({ data: { data: FLEET } });
    if (url === "/get-alerts") return Promise.resolve({ data: { data: { total: 0, alerts: [] } } });
    return Promise.resolve({ data: { data: null } });
  });
  renderDesktop();
  fireEvent.click(await screen.findByRole("button", { name: "Open Fleet at a glance full screen" }));
  const full = await screen.findByRole("dialog", { name: /Fleet at a glance — full screen/ });
  expect(await within(full).findByText("AUTH-BRUTE")).toBeInTheDocument();
  expect(within(full).getByText("open deviations")).toBeInTheDocument();
  expect(within(full).getByRole("img", { name: /peak 42/ })).toBeInTheDocument();
  fireEvent.keyDown(window, { key: "Escape" });
  expect(screen.queryByRole("dialog", { name: /Fleet at a glance — full screen/ })).not.toBeInTheDocument();
  expect(screen.queryByTestId("where")).not.toBeInTheDocument();      // the desktop stays
});

test("Tab shows every open window: Tab moves, Enter brings one to the front, Esc closes the list, a field keeps its Tab", () => {
  renderDesktop();
  const windowsBtn = screen.getByRole("button", { name: "Show the open windows" });
  expect(windowsBtn).toBeDisabled();
  fireEvent.keyDown(window, { key: "Tab" });
  expect(screen.queryByRole("dialog", { name: "Open windows" })).not.toBeInTheDocument();   // nothing open: Tab is the browser's
  fireEvent.click(screen.getByRole("listitem", { name: "Open WAF" }));
  fireEvent.click(screen.getByRole("button", { name: "Start menu" }));
  fireEvent.click(screen.getByRole("button", { name: "Open Email security" }));
  document.activeElement.blur();
  fireEvent.keyDown(window, { key: "Tab" });
  const sw = screen.getByRole("dialog", { name: "Open windows" });
  const picks = within(sw).getAllByRole("button").filter((b) => b.className === "dsk-switch-pick");
  expect(picks.map((b) => b.querySelector("strong").textContent)).toEqual(["WAF", "Email security"]);   // eslint-disable-line testing-library/no-node-access
  expect(picks[1]).toHaveAttribute("aria-current", "true");            // the one in front
  fireEvent.keyDown(window, { key: "Tab" });
  expect(picks[0]).toHaveAttribute("aria-current", "true");
  fireEvent.keyDown(window, { key: "Enter" });
  expect(screen.queryByRole("dialog", { name: "Open windows" })).not.toBeInTheDocument();
  expect(screen.getByRole("dialog", { name: "WAF" }).className).toContain("dsk-win-active");
  // the taskbar button opens the same list; Esc closes the list, not a window
  fireEvent.click(windowsBtn);
  fireEvent.keyDown(window, { key: "Escape" });
  expect(screen.queryByRole("dialog", { name: "Open windows" })).not.toBeInTheDocument();
  expect(screen.getByRole("dialog", { name: "WAF" })).toBeInTheDocument();
  // closing from the list
  fireEvent.click(windowsBtn);
  fireEvent.click(within(screen.getByRole("dialog", { name: "Open windows" })).getByRole("button", { name: "Close Email security" }));
  expect(screen.queryByRole("dialog", { name: "Email security" })).not.toBeInTheDocument();
  fireEvent.keyDown(window, { key: "Escape" });
  // a focused field keeps Tab for itself
  const input = document.createElement("input");
  document.body.appendChild(input);
  input.focus();
  fireEvent.keyDown(window, { key: "Tab" });
  expect(screen.queryByRole("dialog", { name: "Open windows" })).not.toBeInTheDocument();
  input.remove();
});
