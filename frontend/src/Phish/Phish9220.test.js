/* v9.22.0 - help for "No public base URL configured": a setup checklist that says what is missing and where to set
   it, and a one-click way to fill in this server's own address. */
import React from "react";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import "@testing-library/jest-dom";

import api from "../api/api";
import Readiness from "./Readiness";
import Settings from "./Settings";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), patch: jest.fn(), delete: jest.fn() } }));
const ok = (data, message = "ok") => Promise.resolve({ data: { data, message } });

const check = (key, isOk, where, extra = {}) => ({ key, ok: isOk, title: key, state: isOk ? "set" : "not set", fix: `fix ${key} here`, where, ...extra });
const NOT_READY = { ready: false, warning: null, checks: [
  check("domains", true, "settings"), check("public_url", false, "settings", { title: "Public base URL", fix: "Settings: enter the address ending in /api/v1" }),
  check("sender", false, "alerts"), check("audience", true, "audiences")] };
const READY = { ready: true, warning: null, checks: NOT_READY.checks.map((c) => ({ ...c, ok: true })) };
beforeEach(() => { jest.clearAllMocks(); });

test("the checklist says what is missing, how to fix it, and opens the place to fix it", async () => {
  api.get.mockImplementation(() => ok(NOT_READY));
  const onGo = jest.fn();
  render(<Readiness onGo={onGo} />);
  expect(await screen.findByText(/2 of 4 still to do/)).toBeInTheDocument();
  expect(screen.getByText(/enter the address ending in \/api\/v1/)).toBeInTheDocument();
  expect(screen.getAllByText("Done").length).toBe(2);
  fireEvent.click(screen.getByRole("button", { name: "Open Settings" }));
  expect(onGo).toHaveBeenCalledWith("settings");
  expect(screen.getByRole("link", { name: "Open Alerts" })).toHaveAttribute("href", "/app/messages");
});

test("in a campaign the checklist stays out of the way once everything is set, and shows a warning when there is one", async () => {
  api.get.mockImplementation(() => ok(READY));
  const { unmount } = render(<Readiness onlyWhenMissing />);
  await waitFor(() => expect(api.get).toHaveBeenCalled());
  expect(screen.queryByTestId("phish-readiness")).not.toBeInTheDocument();
  unmount();
  api.get.mockImplementation(() => ok({ ...READY, warning: "The public base URL does not end in /api/v1." }));
  render(<Readiness onlyWhenMissing />);
  expect(await screen.findByText(/does not end in \/api\/v1/)).toBeInTheDocument();
});

test("Settings offers this server's own address and re-reads the checklist after saving", async () => {
  api.get.mockImplementation((u) => (u.startsWith("/phish/readiness") ? ok(NOT_READY) : ok({ verified_domains: ["acme.test"], public_base_url: "" })));
  api.put.mockImplementation(() => ok({}, "Settings saved."));
  render(<Settings canEdit onGo={() => {}} />);
  await screen.findByText("acme.test");
  expect(screen.getByText(/recipients’ computers must be able to open it/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /Use this server’s address/ }));
  const want = `${window.location.origin}/api/v1`;
  expect(screen.getByPlaceholderText("https://radis.yourco.com/api/v1")).toHaveValue(want);
  const before = api.get.mock.calls.filter(([u]) => u.startsWith("/phish/readiness")).length;
  fireEvent.click(screen.getByRole("button", { name: /Save settings/ }));
  await waitFor(() => expect(api.put).toHaveBeenCalledWith("/phish/settings", expect.objectContaining({ public_base_url: want }), expect.anything()));
  await waitFor(() => expect(api.get.mock.calls.filter(([u]) => u.startsWith("/phish/readiness")).length).toBeGreaterThan(before));
});
