/**
 * What the desktop remembers per user, and how older saved copies are read.
 *
 * Saved in localStorage (instant restore) and in the server board store
 * (PUT /me/dashboard?board=desktop → settings.desktop), so it follows the user
 * to any browser:
 *
 *   {
 *     ...prefs                       accent, wallpaper, iconStyle, iconSize, …
 *     layout: {
 *       version: 2,
 *       icons:   [appId]             order of the icons on the wallpaper
 *       pinned:  [appId]             apps always on the taskbar
 *       windows: { appId: { x, y, w, h, maximized } }   last geometry per app
 *     }
 *   }
 *
 * Version 1 had the prefs only and a fixed app list; reading one keeps the
 * prefs, drops ids that no longer exist (or maps the renamed ones) and appends
 * every app the catalogue has since gained — so nothing new is ever hidden.
 */
import { resolveAppId } from "./catalogue";

export const LAYOUT_VERSION = 2;

export const DEFAULT_PREFS = {
  accent: "",            // "" = theme default; else a hex
  wallpaper: "aurora",   // aurora | orbit3d | grid | minimal
  iconStyle: "tiles",    // tiles | depth3d | glass
  iconSize: "md",        // sm | md | lg
  taskbarLabels: true,
  taskbarCentered: false,
  widgets: true,
  fullscreen: true,      // v9.5: the first click on the desktop takes the browser full screen
};

/** On the taskbar before anyone pins anything: the pages people live in. */
export const DEFAULT_PINNED = ["overview", "soc", "xdr-map", "events", "waf", "dashboard", "settings"];

export const MIN_W = 480;
export const MIN_H = 320;

function uniqueResolved(ids, catalogue) {
  const out = [];
  (Array.isArray(ids) ? ids : []).forEach((id) => {
    const r = resolveAppId(catalogue, id);
    if (r && !out.includes(r)) out.push(r);
  });
  return out;
}

/**
 * Normalise anything that was ever saved into today's shape.
 *   saved     the stored settings.desktop object (any version, or null)
 *   catalogue buildCatalogue()
 */
export function migrateLayout(saved, catalogue) {
  const src = saved && typeof saved === "object" ? saved : {};
  const prefs = {};
  Object.keys(DEFAULT_PREFS).forEach((k) => {
    prefs[k] = src[k] !== undefined && typeof src[k] === typeof DEFAULT_PREFS[k] ? src[k] : DEFAULT_PREFS[k];
  });
  const old = src.layout && typeof src.layout === "object" ? src.layout : {};
  const allIds = catalogue.apps.map((a) => a.id);

  // icons: the saved order first, then every app that is new since
  const icons = uniqueResolved(old.icons, catalogue);
  const hidden = uniqueResolved(old.hidden, catalogue);
  allIds.forEach((id) => { if (!icons.includes(id) && !hidden.includes(id)) icons.push(id); });

  const pinned = old.pinned ? uniqueResolved(old.pinned, catalogue)
    : DEFAULT_PINNED.filter((id) => catalogue.byId[id]);

  const windows = {};
  Object.entries(old.windows || {}).forEach(([id, g]) => {
    const r = resolveAppId(catalogue, id);
    if (r && g && typeof g === "object") windows[r] = sanitizeGeometry(g);
  });

  return { ...prefs, layout: { version: LAYOUT_VERSION, icons, hidden, pinned, windows } };
}

export function sanitizeGeometry(g) {
  const n = (v, d) => (Number.isFinite(Number(v)) ? Number(v) : d);
  return {
    x: n(g.x, 40), y: n(g.y, 32),
    w: Math.max(MIN_W, n(g.w, 1080)), h: Math.max(MIN_H, n(g.h, 680)),
    maximized: !!g.maximized,
  };
}

/** The geometry a window opens with when the user never placed it: centred, nth window offset. */
export function defaultGeometry(viewport, nth = 0) {
  const vw = viewport.width;
  const vh = viewport.height;
  const w = Math.max(MIN_W, Math.min(1180, Math.round(vw * 0.82)));
  const h = Math.max(MIN_H, Math.min(820, Math.round(vh * 0.82)));
  const step = 28 * (nth % 6);
  return clampGeometry({ x: Math.round((vw - w) / 2) + step, y: Math.round((vh - h) / 2 - 10) + step, w, h, maximized: false }, viewport);
}

/** Keep a window reachable: inside the viewport, never smaller than the minimum. */
export function clampGeometry(g, viewport) {
  const w = Math.min(Math.max(MIN_W, g.w), viewport.width);
  const h = Math.min(Math.max(MIN_H, g.h), viewport.height);
  const x = Math.min(Math.max(0, g.x), Math.max(0, viewport.width - w));
  const y = Math.min(Math.max(0, g.y), Math.max(0, viewport.height - h));
  return { ...g, x, y, w, h };
}
