/**
 * The desktop's app catalogue, derived from the console's navigation.
 *
 * There is no list of desktop apps to maintain: every sidebar link
 * (Sidebar/navConfig.js — items, groups, query-string tabs, icons, labels) is
 * an app, grouped the way the sidebar groups it. A page added to the sidebar
 * appears on the desktop with the same build. The route table
 * (pageRoutes.js) says which addresses can render inside a window; a link
 * with no route is still listed, and opens in the console instead.
 */
import { matchPath } from "react-router-dom";

import { NAV_ITEMS, NAV_SECTIONS, activeItemId } from "../Sidebar/navConfig";
import { DESKTOP_ROUTES } from "./pageRoutes";

/** Ids the desktop used before the catalogue was derived from the sidebar. */
export const LEGACY_IDS = {
  xdr: "xdr-map",
  flows: "aiflows",
  activity: "activity",
  settings: "settings",
};

/** One colour per sidebar section; a few apps keep the tone they always had. */
const SECTION_TONES = {
  Overview: "#4f7df6",
  Monitoring: "#26c6da",
  Protection: "#8d6e63",
  Reports: "#29b6f6",
  Administration: "#78909c",
};
const APP_TONES = {
  overview: "#4f7df6", dashboard: "#5c6bc0", agents: "#5c6bc0", groups: "#7e57c2",
  soc: "#ef5350", "xdr-map": "#26c6da", "xdr-blocking": "#ef6c00", "xdr-email": "#ab47bc",
  syslog: "#ffa726", network: "#66bb6a", events: "#ec407a", grafana: "#f4511e", messages: "#26a69a",
  activity: "#78909c", waf: "#8d6e63", aiflows: "#ab47bc", apm: "#43a047", vapt: "#d81b60",
  compliance: "#29b6f6", reports: "#0288d1", policies: "#3949ab", integrations: "#00897b",
  users: "#6d4c41", "design-system": "#8e24aa", settings: "#9e9e9e",
};

export function addressOf(item) {
  const search = item.query ? `?${new URLSearchParams(item.query).toString()}` : "";
  return `${item.path}${search}`;
}

/** True when the desktop has a route that renders this address inside a window. */
export function isEmbeddable(pathname, routes = DESKTOP_ROUTES) {
  return routes.some((r) => !r.redirect && matchPath({ path: r.path, end: true }, pathname));
}

function toApp(id, item, section, group, routes) {
  return {
    id,
    label: item.label,
    icon: item.icon,
    path: item.path,
    query: item.query || null,
    address: addressOf(item),
    section: section.title,
    group: group ? group.id : null,
    groupLabel: group ? group.label : null,
    tone: APP_TONES[id] || SECTION_TONES[section.title] || "#4f7df6",
    chrome: (routes.find((r) => matchPath({ path: r.path, end: true }, item.path)) || {}).chrome || "light",
    embeddable: isEmbeddable(item.path, routes),
  };
}

/**
 * The catalogue: sidebar sections, each holding apps and groups of apps.
 *   { sections: [{ title, entries: [app | { group: true, id, label, icon, apps: [app] }] }],
 *     apps: [app], byId: { id: app } }
 * The desktop's own menu entry is left out — it is where we already are.
 */
export function buildCatalogue(navItems = NAV_ITEMS, navSections = NAV_SECTIONS, routes = DESKTOP_ROUTES) {
  const apps = [];
  const sections = navSections.map((section) => {
    const entries = [];
    section.items.forEach((id) => {
      const item = navItems[id];
      if (!item || id === "desktop") return;
      if (item.children) {
        const group = { id, label: item.label };
        const children = item.children
          .filter((cid) => navItems[cid] && navItems[cid].path)
          .map((cid) => toApp(cid, navItems[cid], section, group, routes));
        children.forEach((a) => apps.push(a));
        entries.push({ group: true, id, label: item.label, icon: item.icon, apps: children });
      } else if (item.path) {
        const app = toApp(id, item, section, null, routes);
        apps.push(app);
        entries.push(app);
      }
    });
    return { title: section.title, entries };
  }).filter((s) => s.entries.length);
  return { sections, apps, byId: Object.fromEntries(apps.map((a) => [a.id, a])) };
}

/** The app whose page is at this address (its tab/query included), or null. */
export function appForLocation(catalogue, pathname, search = "") {
  const id = activeItemId(pathname, search);
  return id && catalogue.byId[id] ? catalogue.byId[id] : null;
}

/** Search the catalogue: label, section, group and address, case-insensitive. */
export function searchApps(catalogue, q) {
  const needle = (q || "").trim().toLowerCase();
  if (!needle) return catalogue.apps;
  return catalogue.apps.filter((a) =>
    [a.label, a.section, a.groupLabel, a.address].some((s) => s && s.toLowerCase().includes(needle)));
}

/** A saved id from any version of the desktop → today's id, or null if gone. */
export function resolveAppId(catalogue, id) {
  if (catalogue.byId[id]) return id;
  const legacy = LEGACY_IDS[id];
  return legacy && catalogue.byId[legacy] ? legacy : null;
}
