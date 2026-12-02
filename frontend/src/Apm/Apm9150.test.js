import React from "react";
import { render, screen, fireEvent, within, waitFor } from "@testing-library/react";
import "@testing-library/jest-dom";

import api from "../api/api";
import ApmBrowser, { BrowserErrors, CheckResult } from "./ApmBrowser";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), patch: jest.fn(), delete: jest.fn() } }));

const ok = (data, message) => Promise.resolve({ data: { data, message } });
beforeEach(() => jest.clearAllMocks());

const ERRORS = { total: 4, by_kind: { script: 2, promise: 1, resource: 1 }, step_seconds: 60, series: [{ t: "2026-11-20T10:00:00Z", errors: 4 }],
  groups: [{ kind: "script", message: "Uncaught TypeError: cart is undefined", src: "https://shop.example.in/static/app.js", line: 42, count: 2, visitors: 2, pages: 1,
    browsers: ["Chrome", "Edge"], example_page: "/cart", first: "2026-11-20T10:00:00Z", last: "2026-11-20T10:05:00Z" },
  { kind: "resource", message: "img did not load", src: "https://cdn.example.com/logo.png", line: null, count: 1, visitors: 1, pages: 1, browsers: ["Chrome"], example_page: "/",
    first: "2026-11-20T10:00:00Z", last: "2026-11-20T10:00:00Z" },
  { kind: "promise", message: "payment service said no", src: null, line: null, count: 1, visitors: 1, pages: 1, browsers: [null], example_page: "/checkout",
    first: "2026-11-20T10:00:00Z", last: "2026-11-20T10:00:00Z" }],
  by_path: [{ path: "/cart", errors: 2 }, { path: "/", errors: 1 }], note: "A script on another site that fails reports only 'Script error'." };
const SETUP = { waf_sites: [{ id: 5, name: "shop", hostname: "shop.example.in", enabled: true, loads_24h: 0 }], sites: [], console_url: "https://radis.example.in", console_https: true,
  what_is_sent: "Times, the page path and errors. No cookies.", snippet_note: "The snippet loads from this console." };
const EMPTY = { loads: 0, finding: null, slowest: [], phases: [], series: [], by_path: [], by_browser: [], by_country: [], by_site: [] };

test("browser errors: totals by kind, the same error grouped with its file and line, who saw it", () => {
  render(<BrowserErrors e={ERRORS} />);
  const card = screen.getByTestId("apm-br-errors");
  expect(within(card).getByText("Script errors").parentElement).toHaveTextContent("2");
  expect(within(card).getByText("Files that did not load").parentElement).toHaveTextContent("1");
  expect(within(card).getByText("Uncaught TypeError: cart is undefined")).toBeInTheDocument();
  expect(within(card).getByText("https://shop.example.in/static/app.js, line 42")).toBeInTheDocument();
  expect(within(card).getByText("file not reported by the browser")).toBeInTheDocument();
  expect(within(card).getByText("File that did not load")).toBeInTheDocument();
  fireEvent.click(within(card).getAllByRole("button", { name: "Who saw it" })[0]);
  expect(within(card).getByText(/2 visitor address\(es\), 1 page\(s\), for example/)).toHaveTextContent("Browsers: Chrome, Edge.");
  expect(within(card).getByRole("row", { name: /\/cart/ })).toHaveTextContent("2");
  expect(within(card).getByText(/reports only 'Script error'/)).toBeInTheDocument();
});

test("no error: said so; errors are shown even when no page load arrived", async () => {
  const { unmount } = render(<BrowserErrors e={{ total: 0, by_kind: {}, groups: [], by_path: [], series: [] }} />);
  expect(screen.getByText(/No page reported an error in this window/)).toBeInTheDocument();
  unmount();
  api.get.mockImplementation((url) => (url === "/apm/browser" ? ok({ ...EMPTY, errors: ERRORS }) : ok(SETUP)));
  render(<ApmBrowser hours={6} isAdmin />);
  expect(await screen.findByText(/If the script is on and nothing arrives, press Check next to the site/)).toBeInTheDocument();
  expect(screen.getByText("payment service said no")).toBeInTheDocument();
});

test("Check walks the chain, names the first thing to fix, and checks another page on request", async () => {
  const asked = [];
  const CHECK = { site: { id: 5, hostname: "shop.example.in" }, path: "/", ok: false,
    verdict: "First fix this: These nodes run a version before 9.14.0: waf-01 (9.13.0). Update them: WAF, Gateways, Update gateways.",
    steps: [{ step: "switch", ok: true, text: "The browser script is switched on for this site.", fix: null },
      { step: "gateway_version", ok: false, text: "These nodes run a version before 9.14.0: waf-01 (9.13.0).", fix: "Update them: WAF, Gateways, Update gateways." },
      { step: "page:waf-01", ok: null, text: "waf-01: / answers with a redirect to /login - check with the path of a real page (type it in the box).", fix: null }] };
  api.get.mockImplementation((url, cfg) => {
    if (url === "/apm/browser") return ok(EMPTY);
    if (url === "/apm/browser/check") { asked.push(cfg.params); return ok({ ...CHECK, path: cfg.params.path }); }
    return ok(SETUP);
  });
  render(<ApmBrowser hours={6} isAdmin />);
  fireEvent.click(await screen.findByRole("button", { name: "Check why shop.example.in sends or does not send browser times" }));
  const box = await screen.findByRole("group", { name: "Check of shop.example.in" });
  expect(asked[0]).toEqual({ site_id: 5, path: "/" });
  expect(within(box).getByText(/^First fix this: These nodes run a version before 9.14.0/)).toBeInTheDocument();
  const items = within(box).getAllByRole("listitem");
  expect(items.map((li) => li.className)).toEqual(["ok", "bad", "na"]);
  expect(items[1]).toHaveTextContent("problem");
  expect(items[1]).toHaveTextContent("What to do: Update them: WAF, Gateways, Update gateways.");
  expect(items[2]).toHaveTextContent("not checked");
  fireEvent.change(within(box).getByLabelText("Page to check (path)"), { target: { value: "/login" } });
  fireEvent.click(within(box).getByRole("button", { name: "Check this page" }));
  await waitFor(() => expect(asked[asked.length - 1]).toEqual({ site_id: 5, path: "/login" }));
  fireEvent.click(within(await screen.findByRole("group", { name: "Check of shop.example.in" })).getByRole("button", { name: "Close" }));
  expect(screen.queryByRole("group", { name: "Check of shop.example.in" })).toBeNull();
});

test("someone who is not an admin has no Check button; a check that fails says why", async () => {
  api.get.mockImplementation((url) => (url === "/apm/browser" ? ok(EMPTY) : ok(SETUP)));
  const { unmount } = render(<ApmBrowser hours={6} />);
  await screen.findByText("shop.example.in");
  expect(screen.queryByRole("button", { name: /Check why/ })).toBeNull();
  unmount();
  render(<CheckResult c={{ hostname: "shop.example.in", error: "site not found", steps: [] }} onClose={() => {}} />);
  expect(screen.getByRole("alert")).toHaveTextContent("site not found");
});
