import React, { useCallback, useEffect, useMemo, useReducer, useRef, useState } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import {
  LuX, LuPanelsTopLeft, LuLogOut, LuPaintbrush, LuBell, LuUserRound, LuChevronDown, LuSearch, LuMaximize, LuMinimize, LuExpand, LuLayoutGrid,
} from "react-icons/lu";

import api, { logout } from "../api/api";
import ThemeToggle from "../theme/ThemeToggle";
import useMe, { roleLabel } from "../hooks/useMe";
import { useRecentHighAlerts, SEV_TONE } from "../DashboardHeader/dashboard-Header";
import { formatDateTime } from "../utils/timezone";
import Drawer, { openDrawerCount } from "../components/Drawer/Drawer";
import "../DashboardHeader/dashboard-Header.css";
import "../Console/Console.css";
import "./Desktop.css";

import { buildCatalogue, appForLocation } from "./catalogue";
import { DEFAULT_PREFS, defaultGeometry, clampGeometry, migrateLayout } from "./layout";
import { windowsReducer, initialWindows, visibleWindow, stackOrder } from "./windowManager";
import AppWindow from "./AppWindow";
import StartMenu from "./StartMenu";
import FleetView from "./FleetView";                         // v9.5: the widget full screen
import ZoomCanvas from "../components/ZoomCanvas/ZoomCanvas"; // v9.5: infinite pan / zoom wallpaper

/**
 * Desktop mode — /app/desktop
 *
 * The console as an operating-system desktop: wallpaper with app icons, a
 * start menu and taskbar, every page opening as a window (full-screen on a
 * phone). The app list is the sidebar's (Sidebar/navConfig.js) — see
 * catalogue.js — and each window shows the console's own page component under
 * its own router (AppWindow.js), so tabs, drawers, deep links and Back all
 * work inside the window. Open apps stay mounted while minimized.
 */
const ACCENTS = ["", "#5046E5", "#0ea5b7", "#7c3aed", "#0f9d58", "#e8871e", "#d6336c"];
const PREFS_KEY = "gl-desktop-prefs";
const PHONE_MAX = 760;
const BAR_H = 56;

/* layers a page opens inside a window; Esc belongs to them first */
const LAYER_SELECTOR = [
  "[data-gl-drawer]", ".gl-drawer", "[aria-modal='true']", ".agent-fullview", ".wf-drawer", ".sl-drawer",
  ".nm-drawer", ".wb-drawer", ".wd-full", ".wo-full", ".apm-full", ".tr-full", ".wf-modal-scrim",
  ".wo-scrim", ".wd-scrim", ".sbd-scrim", ".ipd-full", ".dsk-sm",
].join(", ");

function loadLocalPrefs(catalogue) {
  let raw = null;
  try { raw = JSON.parse(localStorage.getItem(PREFS_KEY)); } catch { /* private mode / corrupt */ }
  return migrateLayout(raw, catalogue);
}

function Seg({ label, value, options, onChange }) {
  return (
    <div className="dsk-pz-field">
      <span className="dsk-pz-label">{label}</span>
      <div className="dsk-pz-seg" role="group" aria-label={label}>
        {options.map(([v, text]) => (
          <button key={v} type="button" className={value === v ? "active" : ""}
            onClick={() => onChange(v)} aria-pressed={value === v}>{text}</button>
        ))}
      </div>
    </div>
  );
}

/**
 * The numbers on the wallpaper, from GET /overview/summary — the same call the
 * Overview board makes. Nothing here is made up: with no agents or no events
 * the widget says so and what to do about it.
 */
function DeskWidget({ onOpen, onExpand }) {
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  useEffect(() => {
    let alive = true;
    const pull = () => api.get("/overview/summary", { params: { hours: 24 }, skipGlobalLoader: true })
      .then((r) => { if (alive) { setD(r.data?.data || {}); setErr(null); } })
      .catch((e) => { if (alive) setErr(e?.response?.data?.detail || e.message); });
    pull();
    const t = setInterval(pull, 60_000);
    return () => { alive = false; clearInterval(t); };
  }, []);

  if (err) {
    return (
      <div className="dsk-widget dsk-widget-empty" aria-label="Fleet at a glance">
        <strong>Overview unavailable</strong>
        <span>{String(err)}</span>
      </div>
    );
  }
  if (!d) return <div className="dsk-widget dsk-widget-empty" aria-busy="true"><span>Loading overview…</span></div>;

  const agents = d.agents || {};
  const alerts = d.alerts || {};
  const sev = alerts.by_severity || {};
  const high = Object.entries(sev).reduce((s, [k, v]) => (Number(k) >= 4 ? s + v : s), 0);
  const events = Object.values(d.events?.totals || {}).reduce((s, n) => s + n, 0);
  const openDev = Object.values(d.compliance?.open_deviations || {}).reduce((s, n) => s + n, 0);

  if (!agents.total) {
    return (
      <div className="dsk-widget dsk-widget-empty" aria-label="Fleet at a glance">
        <strong>No agents yet</strong>
        <span>Install the endpoint agent to see fleet numbers here.</span>
        <button type="button" className="cs-btn" onClick={() => onOpen("dashboard", "/app/installation")}>Install an agent</button>
      </div>
    );
  }
  return (
    <div className="dsk-widget" aria-label="Fleet at a glance"
      onClick={(e) => { if (onExpand && !e.target.closest("button")) onExpand(); }}>
      <div className="dsk-widget-head">
        <span>Fleet at a glance</span>
        {onExpand && <button type="button" className="dsk-widget-expand" onClick={onExpand} title="Open full screen"
          aria-label="Open Fleet at a glance full screen"><LuExpand aria-hidden="true" /></button>}
      </div>
      <button type="button" className="dsk-widget-kpi" onClick={() => onOpen("dashboard", "/app/agents")}>
        <strong>{agents.active ?? 0}/{agents.total ?? 0}</strong><span>agents active</span>
      </button>
      <button type="button" className="dsk-widget-kpi" onClick={() => onOpen("events", "/app/events?range=24h")}>
        <strong>{alerts.total ?? 0}</strong><span>alerts · 24 h</span>
      </button>
      <button type="button" className={`dsk-widget-kpi ${high ? "dsk-widget-bad" : ""}`}
        onClick={() => onOpen("events", "/app/events?sev=4&mode=min&range=24h")}>
        <strong>{high}</strong><span>high severity</span>
      </button>
      <button type="button" className="dsk-widget-kpi" onClick={() => onOpen("events")}>
        <strong>{events.toLocaleString()}</strong><span>events · 24 h</span>
      </button>
      <button type="button" className={`dsk-widget-kpi ${openDev ? "dsk-widget-warn" : ""}`} onClick={() => onOpen("compliance")}>
        <strong>{openDev}</strong><span>open deviations</span>
      </button>
    </div>
  );
}

function useClock() {
  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    const t = setInterval(() => setNow(new Date()), 20_000);
    return () => clearInterval(t);
  }, []);
  return now;
}

function useViewport() {
  const read = () => ({
    width: window.innerWidth, height: Math.max(200, window.innerHeight - BAR_H), phone: window.innerWidth < PHONE_MAX,
  });
  const [vp, setVp] = useState(read);
  useEffect(() => {
    const on = () => setVp(read());
    window.addEventListener("resize", on);
    return () => window.removeEventListener("resize", on);
  }, []);
  return vp;
}

/** The notification bell — the header's real alerts, opening the Events app. */
function Bell({ onOpen }) {
  const [open, setOpen] = useState(false);
  const [alerts, reload] = useRecentHighAlerts();
  const ref = useRef(null);
  useEffect(() => {
    if (!open) return undefined;
    const onDown = (e) => { if (ref.current && !ref.current.contains(e.target)) setOpen(false); };
    const onKey = (e) => { if (e.key === "Escape") { e.stopPropagation(); setOpen(false); } };
    document.addEventListener("mousedown", onDown);
    window.addEventListener("keydown", onKey, true);
    return () => { document.removeEventListener("mousedown", onDown); window.removeEventListener("keydown", onKey, true); };
  }, [open]);
  const go = (addr) => { setOpen(false); onOpen("events", addr); };
  return (
    <div className="notification-wrapper dsk-bell" ref={ref}>
      <button type="button" className="notification-btn" onClick={() => { if (!open) reload(); setOpen((o) => !o); }}
        aria-label={alerts.total ? `${alerts.total} high-severity detections in the last 24 hours` : "Notifications"}
        aria-expanded={open} aria-haspopup="true">
        <LuBell aria-hidden="true" />
        {alerts.total > 0 && <span className="notification-badge">{alerts.total > 99 ? "99+" : alerts.total}</span>}
      </button>
      {open && (
        <div className="notification-dropdown dsk-pop" role="menu">
          <div className="notification-header">High-severity detections · 24 h</div>
          {alerts.error && <div className="notification-item">Could not load: {String(alerts.error)}</div>}
          {!alerts.error && alerts.total === 0 && (
            <div className="notification-item">No high or critical detections in the last 24 hours.</div>
          )}
          {alerts.items.map((a) => (
            <button key={a.id} type="button" role="menuitem" className="notification-item notification-link"
              onClick={() => go(`/app/events?sev=${a.severity}&mode=exact&range=24h`)}>
              <span className={`notification-dot ${SEV_TONE[a.severity] || "purple"}`} aria-hidden="true" />
              <span className="notification-text">
                <span className="notification-title">{a.rule_id} · {a.agent_name || a.entity || "—"}</span>
                <span className="notification-time">{formatDateTime(a.last_seen, { mode: "short" })}</span>
              </span>
            </button>
          ))}
          <button type="button" role="menuitem" className="notification-all" onClick={() => go("/app/events")}>Open Events</button>
        </div>
      )}
    </div>
  );
}

function UserMenu({ onOpen, onConsole }) {
  const me = useMe();
  const [open, setOpen] = useState(false);
  const ref = useRef(null);
  useEffect(() => {
    if (!open) return undefined;
    const onDown = (e) => { if (ref.current && !ref.current.contains(e.target)) setOpen(false); };
    const onKey = (e) => { if (e.key === "Escape") { e.stopPropagation(); setOpen(false); } };
    document.addEventListener("mousedown", onDown);
    window.addEventListener("keydown", onKey, true);
    return () => { document.removeEventListener("mousedown", onDown); window.removeEventListener("keydown", onKey, true); };
  }, [open]);
  const go = (id, addr) => { setOpen(false); onOpen(id, addr); };
  return (
    <div className="profile-section dsk-user" ref={ref}>
      <button className="profile-btn" type="button" aria-haspopup="true" aria-expanded={open} onClick={() => setOpen((o) => !o)}>
        <span className="avatar"><LuUserRound aria-hidden="true" /></span>
        <span className="profile-user-info">
          <span className="user-name">{me?.name || me?.email || "Signed in"}</span>
          <span className="user-role">{roleLabel(me?.role)}</span>
        </span>
        <span className="profile-arrow"><LuChevronDown aria-hidden="true" /></span>
      </button>
      {open && (
        <div className="profile-dropdown dsk-pop" role="menu">
          <button type="button" role="menuitem" className="profile-item" onClick={() => go("settings", "/app/settings#profile")}>
            My profile &amp; time zone
          </button>
          <button type="button" role="menuitem" className="profile-item" onClick={() => go("settings")}>Settings</button>
          <button type="button" role="menuitem" className="profile-item" onClick={() => { setOpen(false); onConsole(); }}>
            Classic console
          </button>
          <hr />
          <button type="button" role="menuitem" className="profile-item logout" onClick={logout}>Logout</button>
        </div>
      )}
    </div>
  );
}

/** The browser's Fullscreen API (absent on iPhone Safari: `supported` false, the buttons hide). */
export function useFullscreen() {
  const doc = typeof document !== "undefined" ? document : null;
  const supported = !!(doc && doc.documentElement && (doc.documentElement.requestFullscreen || doc.documentElement.webkitRequestFullscreen));
  const read = () => !!(doc && (doc.fullscreenElement || doc.webkitFullscreenElement));
  const [active, setActive] = useState(read);
  useEffect(() => {
    if (!doc) return undefined;
    const on = () => setActive(read());
    doc.addEventListener("fullscreenchange", on);
    doc.addEventListener("webkitfullscreenchange", on);
    return () => { doc.removeEventListener("fullscreenchange", on); doc.removeEventListener("webkitfullscreenchange", on); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const enter = useCallback(() => {
    const el = doc && doc.documentElement;
    if (!el) return;
    try {
      const r = el.requestFullscreen ? el.requestFullscreen({ navigationUI: "hide" }) : el.webkitRequestFullscreen();
      if (r && r.catch) r.catch(() => {});
    } catch { /* refused: not from a click, or blocked by the browser */ }
  }, [doc]);
  const exit = useCallback(() => {
    try {
      const r = doc.exitFullscreen ? doc.exitFullscreen() : doc.webkitExitFullscreen && doc.webkitExitFullscreen();
      if (r && r.catch) r.catch(() => {});
    } catch { /* not in full screen */ }
  }, [doc]);
  return useMemo(() => ({ supported, active, enter, exit }), [supported, active, enter, exit]);
}

export default function DesktopPage() {
  const catalogue = useMemo(() => buildCatalogue(), []);
  const navigate = useNavigate();
  const location = useLocation();
  const viewport = useViewport();
  const now = useClock();

  const [prefs, setPrefs] = useState(() => loadLocalPrefs(catalogue));
  const [wm, dispatch] = useReducer(windowsReducer, initialWindows);
  const [startOpen, setStartOpen] = useState(false);
  const [personalize, setPersonalize] = useState(() => window.location.hash === "#personalize");
  const [fleetFull, setFleetFull] = useState(false);
  const [switcher, setSwitcher] = useState(null);     // v9.14: Tab shows every open window; the number is the highlighted one
  const fs = useFullscreen();

  /* ── persistence: localStorage now, the account's board store shortly after ── */
  const saveTimer = useRef(null);
  const savePrefs = useCallback((next) => {
    setPrefs(next);
    try { localStorage.setItem(PREFS_KEY, JSON.stringify(next)); } catch { /* private mode */ }
    clearTimeout(saveTimer.current);
    saveTimer.current = setTimeout(() => {
      api.put("/me/dashboard?board=desktop", { version: 2, widgets: [], settings: { desktop: next } },
        { skipGlobalLoader: true }).catch(() => {});
    }, 500);
  }, []);
  const prefsRef = useRef(prefs);
  prefsRef.current = prefs;
  const patchLayout = useCallback((patch) => {
    const cur = prefsRef.current;
    savePrefs({ ...cur, layout: { ...cur.layout, ...patch } });
  }, [savePrefs]);
  const setPref = (k, v) => savePrefs({ ...prefsRef.current, [k]: v });

  useEffect(() => {
    api.get("/me/dashboard", { params: { board: "desktop" }, skipGlobalLoader: true })
      .then((r) => {
        const saved = r.data?.data?.settings?.desktop;
        if (saved) {
          const merged = migrateLayout({ ...prefsRef.current, ...saved,
            layout: { ...(prefsRef.current.layout || {}), ...(saved.layout || {}) } }, catalogue);
          setPrefs(merged);
          try { localStorage.setItem(PREFS_KEY, JSON.stringify(merged)); } catch { /* private mode */ }
        }
      }).catch(() => {});
  }, [catalogue]);

  /* ── windows ─────────────────────────────────────────────────────────── */
  const open = useCallback((id, address) => {
    const app = catalogue.byId[id];
    if (!app) return;
    const addr = address || app.address;
    if (!app.embeddable) { navigate(addr); return; }
    const saved = prefsRef.current.layout.windows[id];
    const geometry = clampGeometry(saved || defaultGeometry(viewport, Object.keys(wm.windows).length), viewport);
    // v9.14: an app always opens over the whole screen; the window's own button gives it back its size
    dispatch({ type: "open", id, address: addr, geometry, maximized: true });
  }, [catalogue, navigate, viewport, wm.windows]);

  const launchApp = useCallback((app) => open(app.id, app.address), [open]);
  const minimize = useCallback((id) => dispatch({ type: "minimize", id }), []);
  const close = useCallback((id) => dispatch({ type: "close", id }), []);
  const focus = useCallback((id) => dispatch({ type: "focus", id }), []);
  const locate = useCallback((id, address) => dispatch({ type: "locate", id, address }), []);
  const toggleMaximize = useCallback((id) => {
    dispatch({ type: "toggleMaximize", id });
    const w = wm.windows[id];
    if (w) patchLayout({ windows: { ...prefsRef.current.layout.windows, [id]: { ...w.geometry, maximized: !w.maximized } } });
  }, [wm.windows, patchLayout]);
  const setGeometry = useCallback((id, geometry) => {
    dispatch({ type: "setGeometry", id, geometry });
    patchLayout({ windows: { ...prefsRef.current.layout.windows, [id]: { ...geometry, maximized: false } } });
  }, [patchLayout]);
  const openInConsole = useCallback((address) => navigate(address), [navigate]);
  const onDesktopLink = useCallback((hash) => { if (hash === "#personalize") setPersonalize(true); }, []);
  const toConsole = useCallback(() => navigate("/app/overview"), [navigate]);

  // /app/desktop?open=/app/waf%3Ftab%3Dproxy — a deep link into a window
  const openedFromUrl = useRef(false);
  useEffect(() => {
    if (openedFromUrl.current) return;
    const sp = new URLSearchParams(location.search);
    const target = sp.get("open");
    if (!target) return;
    openedFromUrl.current = true;
    const u = new URL(target, window.location.origin);
    const match = appForLocation(catalogue, u.pathname, u.search);
    if (match) open(match.id, `${u.pathname}${u.search}${u.hash}`);
    navigate("/app/desktop", { replace: true });
  }, [location.search, catalogue, open, navigate]);

  const visible = visibleWindow(wm);
  const onTaskbar = (id) => {
    if (!wm.windows[id]) return open(id);
    if (visible === id) return minimize(id);
    return dispatch({ type: "restore", id });
  };

  // Esc: a layer inside the app (drawer, drill-down, dialog, this menu) owns it; otherwise the window in front closes (v9.14).
  // Tab: with no field or button in focus, shows every open window side by side to pick one (v9.14).
  useEffect(() => {
    const onKey = (e) => {
      if (e.defaultPrevented) return;
      const layer = openDrawerCount() > 0 || document.querySelector(LAYER_SELECTOR) || startOpen || personalize || fleetFull;
      if (switcher !== null) {
        const n = wm.order.length;
        if (e.key === "Escape") { e.preventDefault(); setSwitcher(null); return; }
        if (n === 0) { setSwitcher(null); return; }
        if (e.key === "Tab" || e.key === "ArrowRight" || e.key === "ArrowLeft") {
          e.preventDefault();
          const back = e.key === "ArrowLeft" || (e.key === "Tab" && e.shiftKey);
          setSwitcher((i) => ((i + (back ? -1 : 1)) % n + n) % n);
        } else if (e.key === "Enter") {
          e.preventDefault();
          dispatch({ type: "restore", id: wm.order[switcher] });
          setSwitcher(null);
        }
        return;
      }
      if (e.key === "Tab" && !e.ctrlKey && !e.altKey && !e.metaKey) {
        const a = document.activeElement;
        const free = !a || a === document.body || a.classList?.contains("dsk") || a.classList?.contains("dsk-win");
        if (!layer && free && wm.order.length > 0) {
          e.preventDefault();
          setSwitcher(Math.max(0, wm.order.indexOf(visible || wm.order[0])));
        }
        return;
      }
      if (e.key !== "Escape" || layer) return;
      if (visible) { close(visible); return; }
      // v9.5: nothing open on the desktop — Esc closes the desktop (back to the classic console)
      navigate("/app/overview");
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [visible, close, startOpen, personalize, fleetFull, navigate, switcher, wm.order]);

  // v9.5: the first click on the desktop takes the browser full screen (Fullscreen API needs a click);
  // the browser's own Esc leaves full screen, the next Esc closes the desktop
  const fsTried = useRef(false);
  const onFirstPointer = useCallback(() => {
    if (fsTried.current || !prefsRef.current.fullscreen) return;
    fsTried.current = true;
    if (!fs.active) fs.enter();
  }, [fs]);

  // the viewport shrank: keep every window reachable
  useEffect(() => {
    wm.order.forEach((id) => {
      const g = wm.windows[id].geometry;
      const c = clampGeometry(g, viewport);
      if (c.x !== g.x || c.y !== g.y || c.w !== g.w || c.h !== g.h) dispatch({ type: "setGeometry", id, geometry: c });
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [viewport.width, viewport.height]);

  const togglePin = (id) => {
    const p = prefsRef.current.layout.pinned;
    patchLayout({ pinned: p.includes(id) ? p.filter((x) => x !== id) : [...p, id] });
  };
  const toggleIcon = (id) => {
    const { icons, hidden = [] } = prefsRef.current.layout;
    if (icons.includes(id)) patchLayout({ icons: icons.filter((x) => x !== id), hidden: [...hidden, id] });
    else patchLayout({ icons: [...icons, id], hidden: hidden.filter((x) => x !== id) });
  };

  const dateLine = useMemo(
    () => now.toLocaleDateString("en-IN", { weekday: "short", day: "2-digit", month: "short" }), [now]);
  const timeLine = now.toLocaleTimeString("en-IN", { hour: "2-digit", minute: "2-digit" });
  const accentStyle = prefs.accent
    ? { "--accent": prefs.accent, "--accent-soft": `${prefs.accent}26`, "--primary": prefs.accent }
    : undefined;

  const layout = prefs.layout;
  const taskbarIds = [...layout.pinned, ...wm.order.filter((id) => !layout.pinned.includes(id))]
    .filter((id) => catalogue.byId[id]);
  const iconApps = layout.icons.map((id) => catalogue.byId[id]).filter(Boolean);
  const sectionsOnWall = useMemo(() => {
    const by = new Map();
    iconApps.forEach((a) => { if (!by.has(a.section)) by.set(a.section, []); by.get(a.section).push(a); });
    return [...by.entries()];
  }, [iconApps]);

  return (
    <div className={`dsk ${viewport.phone ? "dsk-phone" : ""}`} data-visible-app={visible || "none"}
      data-wallpaper={prefs.wallpaper} data-iconstyle={prefs.iconStyle}
      data-iconsize={prefs.iconSize} data-labels={prefs.taskbarLabels ? "on" : "off"}
      data-align={prefs.taskbarCentered ? "center" : "left"} data-fullscreen={fs.active ? "on" : "off"}
      style={accentStyle} onPointerDownCapture={onFirstPointer}>
      {/* ── wallpaper + launcher icons ─────────────────────────────────── */}
      <div className="dsk-wall" onPointerDown={(e) => { if (e.target === e.currentTarget || e.target.classList.contains("zc")) dispatch({ type: "focus", id: null }); }}>
        <ZoomCanvas label="Desktop" className="dsk-canvas" grid={prefs.wallpaper !== "minimal"}
          contentWidth={viewport.phone ? "100%" : "min(1180px, 100%)"}
          toolbarExtra={fs.supported ? (
            <button type="button" onClick={fs.active ? fs.exit : fs.enter} aria-label={fs.active ? "Leave full screen" : "Full screen"}
              title={fs.active ? "Leave full screen (Esc)" : "Full screen"}>
              {fs.active ? <LuMinimize aria-hidden="true" /> : <LuMaximize aria-hidden="true" />}</button>) : null}>
          <div className="dsk-canvas-content">
            <div className="dsk-brand" aria-hidden="true">
              <span className="dsk-brand-mark">R</span>
              <span className="dsk-brand-name">RADIS</span>
              <span className="dsk-brand-sub">Security Operations Desktop</span>
            </div>
            <div className="dsk-sections">
              {sectionsOnWall.map(([title, apps]) => (
                <section key={title} className="dsk-section" aria-label={title}>
                  <h2 className="dsk-section-title">{title}</h2>
                  <div className="dsk-icons" role="list">
                    {apps.map((a) => {
                      const Icon = a.icon;
                      return (
                        <button key={a.id} type="button" role="listitem" className={`dsk-icon ${wm.windows[a.id] ? "running" : ""}`}
                          onClick={() => launchApp(a)} onDoubleClick={(e) => e.preventDefault()}
                          title={a.embeddable ? `Open ${a.label}` : `${a.label} (opens in the console)`} data-app={a.id}>
                          <span className="dsk-icon-glyph" style={{ "--tone": a.tone }}>
                            <Icon aria-hidden="true" />
                          </span>
                          <span className="dsk-icon-label">{a.label}</span>
                          {a.groupLabel && <span className="dsk-icon-sub">{a.groupLabel}</span>}
                        </button>
                      );
                    })}
                  </div>
                </section>
              ))}
              {!iconApps.length && (
                <p className="dsk-wall-empty">Every app is hidden from the desktop. Open the start menu (R) and use the eye to show them again.</p>
              )}
            </div>
            {viewport.phone && (
              <>
                <div className="dsk-clock" aria-hidden="true"><strong>{timeLine}</strong><span>{dateLine}</span></div>
                {prefs.widgets && <DeskWidget onOpen={open} onExpand={() => setFleetFull(true)} />}
              </>)}
          </div>
        </ZoomCanvas>
        {!viewport.phone && (
          <div className="dsk-overlay">
            <div className="dsk-clock" aria-hidden="true">
              <strong>{timeLine}</strong>
              <span>{dateLine}</span>
            </div>
            {prefs.widgets && <DeskWidget onOpen={open} onExpand={() => setFleetFull(true)} />}
          </div>)}
      </div>
      {fleetFull && <FleetView onClose={() => setFleetFull(false)} onOpen={open} />}

      {/* ── app windows, kept mounted while minimized ───────────────────── */}
      {stackOrder(wm).map((id) => {
        const app = catalogue.byId[id];
        if (!app) return null;
        return (
          <AppWindow key={id} app={app} win={wm.windows[id]} catalogue={catalogue} viewport={viewport}
            phone={viewport.phone} active={wm.active === id}
            onFocus={focus} onMinimize={minimize} onToggleMaximize={toggleMaximize} onClose={close}
            onGeometry={setGeometry} onLocate={locate} onOpenInConsole={openInConsole} onDesktop={onDesktopLink} />
        );
      })}

      {/* ── v9.14: every open window, to pick one (Tab) ─────────────────── */}
      {switcher !== null && (
        <div className="dsk-switch" role="dialog" aria-modal="true" aria-label="Open windows" onPointerDown={() => setSwitcher(null)}>
          <div className="dsk-switch-box" onPointerDown={(e) => e.stopPropagation()}>
            <h2>Open windows</h2>
            {wm.order.length === 0 ? <p className="dsk-switch-none">No window is open.</p> : (
              <ul className="dsk-switch-list">
                {wm.order.map((id, i) => {
                  const a = catalogue.byId[id];
                  if (!a) return null;
                  const Icon = a.icon;
                  return (
                    <li key={id} className={i === switcher ? "on" : ""}>
                      <button type="button" className="dsk-switch-pick" aria-current={i === switcher ? "true" : undefined}
                        onClick={() => { dispatch({ type: "restore", id }); setSwitcher(null); }}>
                        <span className="dsk-switch-ico" style={{ background: a.tone }}><Icon aria-hidden="true" /></span>
                        <strong>{a.label}</strong>
                        <span className="dsk-switch-sub">{wm.windows[id].minimized ? "minimized" : id === visible ? "in front" : "open"}</span>
                      </button>
                      <button type="button" className="dsk-switch-x" aria-label={`Close ${a.label}`} title={`Close ${a.label}`}
                        onClick={() => { close(id); setSwitcher((v) => (wm.order.length <= 1 ? null : Math.max(0, Math.min(v, wm.order.length - 2)))); }}>
                        <LuX aria-hidden="true" />
                      </button>
                    </li>);
                })}
              </ul>)}
            <p className="dsk-switch-keys">Tab or the arrow keys move, Enter opens, Esc closes this list.</p>
          </div>
        </div>)}

      {/* ── start menu ──────────────────────────────────────────────────── */}
      {startOpen && (
        <>
          <div className="dsk-sm-scrim" onPointerDown={() => setStartOpen(false)} aria-hidden="true" />
          <StartMenu catalogue={catalogue} running={wm.order} pinned={layout.pinned} icons={layout.icons}
            onLaunch={launchApp} onPin={togglePin} onShow={toggleIcon} onClose={() => setStartOpen(false)}
            onPersonalize={() => setPersonalize(true)} onConsole={toConsole} />
        </>
      )}

      {/* ── taskbar ─────────────────────────────────────────────────────── */}
      <nav className="dsk-bar" aria-label="Taskbar">
        <button type="button" className={`dsk-start ${startOpen ? "active" : ""}`} title="Start — all apps"
          aria-label="Start menu" aria-expanded={startOpen} aria-haspopup="dialog"
          onClick={() => setStartOpen((o) => !o)}>
          R
        </button>
        <button type="button" className="dsk-search" onClick={() => setStartOpen(true)} title="Search apps">
          <LuSearch aria-hidden="true" /><span>Search</span>
        </button>
        <div className="dsk-bar-apps">
          {taskbarIds.map((id) => {
            const a = catalogue.byId[id];
            const Icon = a.icon;
            const isOpen = !!wm.windows[id];
            const isActive = visible === id;
            return (
              <button key={id} type="button"
                className={`dsk-task ${isOpen ? "open" : ""} ${isActive ? "active" : ""}`}
                onClick={() => onTaskbar(id)}
                title={isActive ? `Minimize ${a.label}` : `Open ${a.label}`}
                aria-pressed={isActive} data-app={id}>
                <Icon aria-hidden="true" />
                <span className="dsk-task-label">{a.label}</span>
                <i className="dsk-task-dot" aria-hidden="true" />
              </button>
            );
          })}
        </div>
        <div className="dsk-tray">
          <button type="button" className="dsk-exit dsk-exit-icon dsk-exit-windows" onClick={() => setSwitcher(Math.max(0, wm.order.indexOf(visible || wm.order[0])))}
            title="Open windows (Tab)" aria-label="Show the open windows" disabled={wm.order.length === 0}>
            <LuLayoutGrid aria-hidden="true" />
          </button>
          <Bell onOpen={open} />
          <ThemeToggle className="dsk-theme" />
          {fs.supported && (
            <button type="button" className="dsk-exit dsk-exit-icon dsk-exit-fs" onClick={fs.active ? fs.exit : fs.enter}
              title={fs.active ? "Leave full screen (Esc)" : "Full screen"} aria-label={fs.active ? "Leave full screen" : "Full screen"}
              aria-pressed={fs.active}>
              {fs.active ? <LuMinimize aria-hidden="true" /> : <LuMaximize aria-hidden="true" />}
            </button>)}
          <button type="button" className="dsk-exit dsk-exit-icon dsk-exit-personalize" onClick={() => setPersonalize(true)}
            title="Personalize the desktop" aria-label="Personalize the desktop">
            <LuPaintbrush aria-hidden="true" />
          </button>
          <button type="button" className="dsk-exit dsk-exit-classic" onClick={toConsole} title="Exit to the classic console">
            <LuPanelsTopLeft aria-hidden="true" />
            <span>Classic</span>
          </button>
          <UserMenu onOpen={open} onConsole={toConsole} />
          <button type="button" className="dsk-exit dsk-exit-icon" onClick={logout} title="Sign out" aria-label="Sign out">
            <LuLogOut aria-hidden="true" />
          </button>
          <span className="dsk-time" aria-hidden="true">
            <strong>{timeLine}</strong>
            <span>{dateLine}</span>
          </span>
        </div>
      </nav>

      {/* ── personalization drawer (also reachable from Settings) ───────── */}
      {personalize && (
        <Drawer className="dsk-pz" label="Personalize desktop" onClose={() => setPersonalize(false)}>
          <header className="dsk-pz-head">
            <strong><LuPaintbrush aria-hidden="true" /> Personalize</strong>
            <button type="button" onClick={() => setPersonalize(false)} aria-label="Close">
              <LuX aria-hidden="true" />
            </button>
          </header>

          <div className="dsk-pz-field">
            <span className="dsk-pz-label">Accent color</span>
            <div className="dsk-pz-swatches" role="group" aria-label="Accent color">
              {ACCENTS.map((c) => (
                <button key={c || "default"} type="button"
                  className={`dsk-pz-swatch ${prefs.accent === c ? "active" : ""} ${c ? "" : "dsk-pz-swatch-auto"}`}
                  style={c ? { background: c } : undefined}
                  title={c || "Theme default"} aria-pressed={prefs.accent === c}
                  onClick={() => setPref("accent", c)}>
                  {!c && "A"}
                </button>
              ))}
            </div>
          </div>

          <Seg label="Wallpaper" value={prefs.wallpaper} onChange={(v) => setPref("wallpaper", v)}
            options={[["aurora", "Aurora"], ["orbit3d", "Orbit 3D"], ["grid", "Grid"], ["minimal", "Minimal"]]} />
          <Seg label="Icon style" value={prefs.iconStyle} onChange={(v) => setPref("iconStyle", v)}
            options={[["tiles", "Tiles"], ["depth3d", "3D"], ["glass", "Glass"]]} />
          <Seg label="Icon size" value={prefs.iconSize} onChange={(v) => setPref("iconSize", v)}
            options={[["sm", "Small"], ["md", "Medium"], ["lg", "Large"]]} />
          <Seg label="Taskbar labels" value={prefs.taskbarLabels ? "on" : "off"}
            onChange={(v) => setPref("taskbarLabels", v === "on")}
            options={[["on", "Show"], ["off", "Icons only"]]} />
          <Seg label="Taskbar alignment" value={prefs.taskbarCentered ? "center" : "left"}
            onChange={(v) => setPref("taskbarCentered", v === "center")}
            options={[["left", "Left"], ["center", "Centered"]]} />
          <Seg label="Full screen on the first click" value={prefs.fullscreen ? "on" : "off"}
            onChange={(v) => setPref("fullscreen", v === "on")}
            options={[["on", "On"], ["off", "Off"]]} />
          <Seg label="Desktop widgets" value={prefs.widgets ? "on" : "off"}
            onChange={(v) => setPref("widgets", v === "on")}
            options={[["on", "Show"], ["off", "Hide"]]} />

          <p className="dsk-pz-note">Saved to your account — the desktop, its pinned apps and window sizes look
            the same on any browser you sign in from. Which apps show on the wallpaper and the taskbar is set
            in the start menu (R). Theme (light / dark / Zero Gravity) is the moon button on the taskbar. The wallpaper zooms
            without limit: the wheel scrolls, Ctrl + wheel or a pinch zooms, drag to move, 0 for 100 %. An app opens over the whole screen. Esc leaves full screen, then closes the window in front, and with nothing open
            closes the desktop. Tab (with no field in focus) shows every open window to pick one.</p>
          <button type="button" className="dsk-pz-reset"
            onClick={() => savePrefs(migrateLayout({ ...DEFAULT_PREFS }, catalogue))}>
            Reset to defaults
          </button>
        </Drawer>
      )}
    </div>
  );
}
