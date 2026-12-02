/**
 * The desktop's app list is the sidebar's: every link becomes an app, groups
 * stay groups, query-string tabs keep their address, and a page added to
 * navConfig shows up without touching the desktop.
 */
import { NAV_ITEMS, NAV_SECTIONS, navLinks } from "../Sidebar/navConfig";
import { buildCatalogue, appForLocation, searchApps, resolveAppId, isEmbeddable, addressOf } from "./catalogue";
import { DESKTOP_ROUTES } from "./pageRoutes";

jest.mock("./pageRoutes", () => ({
  DESKTOP_ROUTES: [
    { path: "/app/overview" }, { path: "/app/xdr" }, { path: "/app/xdr/:tab" }, { path: "/app/waf" },
    { path: "/app/soc", chrome: "dark" }, { path: "/app/alerts", redirect: true },
  ],
}));

const Icon = () => null;

test("every sidebar link is an app, in its sidebar section and group; the desktop entry is not", () => {
  const cat = buildCatalogue();
  const linkIds = navLinks().map((l) => l.id).filter((id) => id !== "desktop");
  expect(cat.apps.map((a) => a.id).sort()).toEqual(linkIds.sort());
  expect(cat.byId.desktop).toBeUndefined();
  expect(cat.byId["xdr-email"]).toMatchObject({ section: "Monitoring", group: "xdr", groupLabel: "XDR", path: "/app/xdr/email" });
  expect(cat.sections.map((s) => s.title)).toEqual(NAV_SECTIONS.map((s) => s.title));
  const monitoring = cat.sections.find((s) => s.title === "Monitoring");
  const xdr = monitoring.entries.find((e) => e.group);
  expect(xdr.apps.map((a) => a.id)).toEqual(NAV_ITEMS.xdr.children);
});

test("a page added to the sidebar appears as an app automatically, with the sidebar's icon and label", () => {
  const items = {
    ...NAV_ITEMS,
    "waf-logs": { label: "WAF logs", icon: Icon, path: "/app/waf", query: { tab: "logs" } },
    newpage: { label: "Brand new", icon: Icon, path: "/app/brand-new" },
  };
  const sections = [...NAV_SECTIONS, { title: "Extra", items: ["waf-logs", "newpage"] }];
  const cat = buildCatalogue(items, sections);
  expect(cat.byId["waf-logs"]).toMatchObject({ label: "WAF logs", icon: Icon, address: "/app/waf?tab=logs", embeddable: true });
  // no route yet for the brand-new page: still listed, opens in the console
  expect(cat.byId.newpage).toMatchObject({ label: "Brand new", embeddable: false, section: "Extra" });
});

test("embeddable follows the route table, pattern routes included; redirects do not count", () => {
  expect(isEmbeddable("/app/xdr/blocking")).toBe(true);
  expect(isEmbeddable("/app/soc")).toBe(true);
  expect(isEmbeddable("/app/alerts")).toBe(false);
  expect(isEmbeddable("/app/nowhere")).toBe(false);
  expect(buildCatalogue().byId.soc.chrome).toBe("dark");
});

test("appForLocation finds the app for a deep link, tabs and nested paths included", () => {
  const cat = buildCatalogue();
  expect(appForLocation(cat, "/app/waf", "?tab=proxy").id).toBe("waf");
  expect(appForLocation(cat, "/app/xdr/email").id).toBe("xdr-email");
  expect(appForLocation(cat, "/app/xdr/blocking").id).toBe("xdr-blocking");
  expect(appForLocation(cat, "/app/xdr").id).toBe("xdr-map");
  expect(appForLocation(cat, "/app/apm", "?tab=setup").id).toBe("apm");
  expect(appForLocation(cat, "/app/db-health").id).toBe("dashboard"); // a drill-down of Dashboard
  expect(appForLocation(cat, "/app/desktop")).toBeNull();
});

test("search matches label, group and address", () => {
  const cat = buildCatalogue();
  expect(searchApps(cat, "email").map((a) => a.id)).toEqual(["xdr-email"]);
  expect(searchApps(cat, "xdr").map((a) => a.id)).toEqual(expect.arrayContaining(["xdr-map", "xdr-blocking", "xdr-email"]));
  expect(searchApps(cat, "/app/waf").map((a) => a.id)).toEqual(["waf"]);
  expect(searchApps(cat, "")).toHaveLength(cat.apps.length);
});

test("old desktop ids resolve to today's, unknown ids to null", () => {
  const cat = buildCatalogue();
  expect(resolveAppId(cat, "xdr")).toBe("xdr-map");
  expect(resolveAppId(cat, "flows")).toBe("aiflows");
  expect(resolveAppId(cat, "waf")).toBe("waf");
  expect(resolveAppId(cat, "gone")).toBeNull();
});

test("addressOf keeps a query-string tab", () => {
  expect(addressOf({ path: "/app/waf", query: { tab: "logs" } })).toBe("/app/waf?tab=logs");
  expect(addressOf({ path: "/app/waf" })).toBe("/app/waf");
  expect(DESKTOP_ROUTES.length).toBeGreaterThan(0);
});
