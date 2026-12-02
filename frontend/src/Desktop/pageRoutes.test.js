/**
 * The window route table must match the console: every signed-in page App.js
 * serves has a row here (same component, so there is no desktop-only copy),
 * and every sidebar link lands on one of them.
 */
import fs from "fs";
import path from "path";
import { matchPath } from "react-router-dom";

import { DESKTOP_ROUTES, PUBLIC_ROUTES } from "./pageRoutes";
import { navLinks } from "../Sidebar/navConfig";

const appJs = fs.readFileSync(path.join(__dirname, "..", "App.js"), "utf8");
const appPaths = [...appJs.matchAll(/<Route\s+path="(\/app[^"]*)"/g)].map((m) => m[1]);

test("App.js was read and has the routes we expect", () => {
  expect(appPaths).toEqual(expect.arrayContaining(["/app/waf", "/app/xdr/:tab", "/app/desktop"]));
});

test("every signed-in route in App.js has a row in the desktop route table", () => {
  const ours = new Set(DESKTOP_ROUTES.map((r) => r.path));
  const missing = appPaths.filter((p) => !PUBLIC_ROUTES.includes(p) && !ours.has(p));
  expect(missing).toEqual([]);
});

test("every desktop row is a route App.js knows (no desktop-only pages)", () => {
  const extra = DESKTOP_ROUTES.map((r) => r.path).filter((p) => !appPaths.includes(p));
  expect(extra).toEqual([]);
});

test("the table renders the same components App.js imports for the same addresses", () => {
  // App.js: <Route path="/app/waf" element={<ProtectedRoute element={<WafPage />} />} />
  const pairs = [...appJs.matchAll(/<Route\s+path="(\/app[^"]*)"\s+element=\{<ProtectedRoute\s+element=\{<(\w+)/g)]
    .map((m) => [m[1], m[2]]).filter(([p]) => !PUBLIC_ROUTES.includes(p));
  expect(pairs.length).toBeGreaterThan(15);
  pairs.forEach(([p, comp]) => {
    const row = DESKTOP_ROUTES.find((r) => r.path === p);
    expect(row).toBeDefined();
    const name = row.element.displayName || row.element.name;
    expect(`${p}: ${name}`).toBe(`${p}: ${comp}`);
  });
});

test("every sidebar link (and its aliases) has a window route", () => {
  const match = (p) => DESKTOP_ROUTES.some((r) => matchPath({ path: r.path, end: true }, p));
  const links = navLinks().filter((l) => l.id !== "desktop");
  const unmatched = links.flatMap((l) => [l.path, ...(l.aliases || [])]).filter((p) => !match(p));
  expect(unmatched).toEqual([]);
});
