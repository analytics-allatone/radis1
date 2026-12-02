/**
 * Saved desktops from any version read cleanly: prefs kept, unknown app ids
 * dropped, renamed ones mapped, every new app appended, window geometry sane.
 */
import { buildCatalogue } from "./catalogue";
import { migrateLayout, DEFAULT_PREFS, DEFAULT_PINNED, clampGeometry, defaultGeometry, MIN_W, MIN_H, LAYOUT_VERSION } from "./layout";

jest.mock("./pageRoutes", () => ({ DESKTOP_ROUTES: [{ path: "/app/:any/*" }, { path: "/app/:any" }] }));

const cat = buildCatalogue();
const all = cat.apps.map((a) => a.id);

test("nothing saved: defaults, every app on the desktop, the default pins", () => {
  const l = migrateLayout(null, cat);
  expect(l).toMatchObject(DEFAULT_PREFS);
  expect(l.layout.version).toBe(LAYOUT_VERSION);
  expect(l.layout.icons).toEqual(all);
  expect(l.layout.pinned).toEqual(DEFAULT_PINNED);
  expect(l.layout.windows).toEqual({});
});

test("a v1 save (prefs only, from the fixed-list desktop) keeps its prefs and gets every app", () => {
  const l = migrateLayout({ accent: "#d6336c", wallpaper: "grid", iconStyle: "glass", widgets: false, bogus: 1 }, cat);
  expect(l).toMatchObject({ accent: "#d6336c", wallpaper: "grid", iconStyle: "glass", widgets: false, iconSize: "md" });
  expect(l.bogus).toBeUndefined();
  expect(l.layout.icons).toEqual(all);
});

test("a saved order is kept, unknown ids are dropped, old ids mapped, new apps appended", () => {
  const saved = { layout: { version: 2, icons: ["waf", "xdr", "flows", "ghost", "soc", "waf"], pinned: ["ghost", "xdr", "events"],
    windows: { xdr: { x: 10, y: 20, w: 900, h: 600, maximized: true }, ghost: { x: 1 }, soc: { x: "a", w: 10, h: 10 } } } };
  const l = migrateLayout(saved, cat);
  expect(l.layout.icons.slice(0, 4)).toEqual(["waf", "xdr-map", "aiflows", "soc"]);
  expect(l.layout.icons).toHaveLength(all.length);
  expect(new Set(l.layout.icons).size).toBe(all.length);
  all.forEach((id) => expect(l.layout.icons).toContain(id));
  expect(l.layout.pinned).toEqual(["xdr-map", "events"]);
  expect(l.layout.windows).toEqual({
    "xdr-map": { x: 10, y: 20, w: 900, h: 600, maximized: true },
    soc: { x: 40, y: 32, w: MIN_W, h: MIN_H, maximized: false },
  });
});

test("an app the user hid stays hidden, but is never lost", () => {
  const l = migrateLayout({ layout: { icons: ["waf"], hidden: ["soc"] } }, cat);
  expect(l.layout.icons).not.toContain("soc");
  expect(l.layout.hidden).toEqual(["soc"]);
  expect(l.layout.icons).toHaveLength(all.length - 1);
});

test("a wrong-typed pref falls back to the default", () => {
  const l = migrateLayout({ widgets: "yes", iconSize: 3 }, cat);
  expect(l.widgets).toBe(true);
  expect(l.iconSize).toBe("md");
});

test("geometry stays inside the viewport and above the minimum", () => {
  const vp = { width: 1440, height: 844 };
  expect(clampGeometry({ x: 1400, y: 900, w: 300, h: 200 }, vp)).toEqual({ x: 1440 - MIN_W, y: 844 - MIN_H, w: MIN_W, h: MIN_H });
  expect(clampGeometry({ x: -50, y: -10, w: 2000, h: 2000 }, vp)).toEqual({ x: 0, y: 0, w: 1440, h: 844 });
  const g = defaultGeometry(vp, 0);
  expect(g.w).toBeLessThanOrEqual(1180);
  expect(g.x + g.w).toBeLessThanOrEqual(1440);
  expect(defaultGeometry(vp, 1).x).toBe(g.x + 28);
  const small = defaultGeometry({ width: 390, height: 788 }, 0);
  expect(small.w).toBe(390);
});
