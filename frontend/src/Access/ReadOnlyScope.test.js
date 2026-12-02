/**
 * Read-only rendering (v9.3): useCan / makeCan from /me permissions, and ReadOnlyScope greying out the
 * write controls of a page (tooltip "read-only access", clicks stopped) while reads keep working.
 */
import React from "react";
import { render, screen, fireEvent, waitFor, act } from "@testing-library/react";

import ReadOnlyScope, { WRITE_LABEL, applyReadOnly } from "./ReadOnlyScope";
import { makeCan } from "./AccessContext";
import useCan, { levelFor, canRead, canWrite } from "../hooks/useCan";
import { setMe, resetMe } from "../hooks/useMe";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(() => new Promise(() => {})) } }));

const ME = {
  id: 3, email: "ro@x", role: "view_only", role_name: "Read-only",
  permissions: { events: "read", waf: "read", users: "none", apm: "read" },
  effective_permissions: { events: "read", waf: "read", users: "none", apm: "none" },
};

afterEach(() => act(() => resetMe()));

test("levels come from effective permissions; settings is always open; pre-9.3 servers allow everything", () => {
  expect(levelFor(ME, "events")).toBe("read");
  expect(levelFor(ME, "apm")).toBe("none");                 // limited by organization / scope
  expect(levelFor(ME, "settings")).toBe("write");
  expect(levelFor(null, "events")).toBeNull();
  expect(levelFor({ role: "admin" }, "waf")).toBe("write");
  expect(canRead(ME, "waf") && !canWrite(ME, "waf")).toBe(true);
  const can = makeCan(ME);
  expect(can("view")).toBe(true);
  expect(can("manageUsers")).toBe(false);
  expect(can("edit")).toBe(false);
  expect(can("waf:read")).toBe(true);
  expect(can("waf:write")).toBe(false);
  expect(makeCan({ ...ME, effective_permissions: { users: "write" } })("manageUsers")).toBe(true);
});

function Probe({ module }) {
  const c = useCan(module);
  return <output data-testid={`can-${module}`}>{`${c.loading}/${c.read}/${c.write}`}</output>;
}

test("useCan follows /me", () => {
  render(<><Probe module="events" /><Probe module="users" /></>);
  expect(screen.getByTestId("can-events")).toHaveTextContent("true/false/false");
  act(() => setMe(ME));
  expect(screen.getByTestId("can-events")).toHaveTextContent("false/true/false");
  expect(screen.getByTestId("can-users")).toHaveTextContent("false/false/false");
});

test("the write-verb heuristic", () => {
  ["Save", "+ Add user", "Delete", "Block IP", "Kill process", "Upgrade 3 agents", "Remove", "Acknowledge"].forEach((t) =>
    expect(WRITE_LABEL.test(t)).toBe(true));
  ["Refresh", "Apply", "Export CSV", "Download PDF", "Filter", "Search", "Open", "Close", "Cancel", "Next", "Last 24 h"].forEach((t) =>
    expect(WRITE_LABEL.test(t)).toBe(false));
});

function Page() {
  const [n, setN] = React.useState(0);
  const [extra, setExtra] = React.useState(false);
  return (
    <div>
      <button type="button" onClick={() => setN(n + 1)}>Save rule</button>
      <button type="button" onClick={() => setN(n + 1)}>Refresh</button>
      <button type="button" aria-label="Delete site" onClick={() => setN(n + 1)}>🗑</button>
      <button type="button" data-rbac="write" onClick={() => setN(n + 1)}>Go</button>
      <div data-rbac="read"><button type="button" onClick={() => setN(n + 1)}>Add filter</button></div>
      <button type="button" onClick={() => setExtra(true)}>Show more</button>
      {extra && <button type="button" onClick={() => setN(n + 1)}>Block country</button>}
      <output data-testid="n">{n}</output>
    </div>
  );
}

test("read-only scope greys out write controls with a tooltip and stops their clicks", async () => {
  render(<ReadOnlyScope active label="WAF"><Page /></ReadOnlyScope>);
  expect(screen.getByRole("note")).toHaveTextContent("Read-only access to WAF");
  const save = screen.getByRole("button", { name: "Save rule" });
  expect(save).toHaveAttribute("aria-disabled", "true");
  expect(save).toHaveAttribute("title", "read-only access");
  expect(screen.getByRole("button", { name: "Delete site" })).toHaveAttribute("data-rbac-locked", "1");
  expect(screen.getByRole("button", { name: "Go" })).toHaveAttribute("data-rbac-locked", "1");
  expect(screen.getByRole("button", { name: "Add filter" })).not.toHaveAttribute("data-rbac-locked");
  fireEvent.click(save);
  expect(screen.getByTestId("n")).toHaveTextContent("0");
  fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
  expect(screen.getByTestId("n")).toHaveTextContent("1");
  fireEvent.click(screen.getByRole("button", { name: "Add filter" }));
  expect(screen.getByTestId("n")).toHaveTextContent("2");
  // controls that appear later are caught too
  fireEvent.click(screen.getByRole("button", { name: "Show more" }));
  await waitFor(() => expect(screen.getByRole("button", { name: "Block country" })).toHaveAttribute("title", "read-only access"));
});

test("inactive scope changes nothing", () => {
  render(<ReadOnlyScope active={false}><Page /></ReadOnlyScope>);
  expect(screen.queryByRole("note")).toBeNull();
  expect(screen.getByRole("button", { name: "Save rule" })).not.toHaveAttribute("aria-disabled");
  const root = document.createElement("div");
  root.innerHTML = '<button>Save</button><button>View</button>';
  expect(applyReadOnly(root)).toBe(1);
});
