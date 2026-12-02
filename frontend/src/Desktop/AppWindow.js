/**
 * One app window: the console page in a frame with Back, title, minimize,
 * maximize, "open in console" and close; draggable by its bar and resizable
 * from its edges on a wide screen, full-screen on a phone.
 *
 * The page is the console's own component for that address (pageRoutes.js),
 * mounted under the window's private router (WindowRouter): tabs, filters,
 * drill-downs and Back all happen inside the window. Fixed-position layers a
 * page opens (WAF drill-down, APM request page, SOC) are kept inside the
 * window by `contain: layout` on the body; the shared <Drawer> portals to
 * <body> at z-index 1000 and so opens above every window.
 */
import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Routes, Route, useLocation, useNavigate } from "react-router-dom";
import {
  LuArrowLeft, LuMinus, LuX, LuMaximize2, LuMinimize2, LuExternalLink, LuPanelsTopLeft,
} from "react-icons/lu";

import ErrorBoundary from "../components/ErrorBoundary/ErrorBoundary";
import { EmbeddedHistory } from "../components/PageHeader/BackButton";
import BackButton from "../components/PageHeader/BackButton";
import { isMenuPage } from "../Sidebar/navConfig";
import { DESKTOP_ROUTES } from "./pageRoutes";
import { appForLocation } from "./catalogue";
import { MIN_H, MIN_W, clampGeometry } from "./layout";
import createMemoryHistory from "./memoryHistory";
import WindowRouter from "./WindowRouter";

/** An address the console has no page for (inside a window). */
function WindowNotFound({ onOpenInConsole }) {
  const { pathname, search } = useLocation();
  return (
    <div className="dsk-win-empty" role="status">
      <strong>No page at {pathname}{search}</strong>
      <p>This address is not one of the console's pages, so there is nothing to show in a window.</p>
      <button type="button" className="cs-btn" onClick={() => onOpenInConsole(`${pathname}${search}`)}>
        <LuExternalLink aria-hidden="true" /> Try it in the console
      </button>
    </div>
  );
}

/** A page inside a window linked to the desktop itself (Settings → "Open personalization"): act on the desktop, stay on the page. */
function DesktopLink({ onDesktop }) {
  const { hash } = useLocation();
  const navigate = useNavigate();
  useEffect(() => { onDesktop(hash); navigate(-1); }, [hash, onDesktop, navigate]);
  return null;
}

/** Reports the window's address to the manager (title, saved layout) and adds the Back bar for drill-downs. */
function WindowShell({ id, onLocate, children }) {
  const { pathname, search } = useLocation();
  useEffect(() => { onLocate(id, `${pathname}${search}`); }, [id, pathname, search, onLocate]);
  const back = !isMenuPage(pathname, search);
  return (
    <>
      {back && <div className="layout-backbar dsk-win-backbar"><BackButton /></div>}
      {children}
    </>
  );
}

export default function AppWindow({
  app, win, catalogue, viewport, phone, active,
  onFocus, onMinimize, onToggleMaximize, onClose, onGeometry, onLocate, onOpenInConsole, onDesktop,
}) {
  const history = useMemo(() => createMemoryHistory({ initialEntries: [win.address] }),
    // one history for the life of the window
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [app.id]);
  const [histState, setHistState] = useState(() => ({ index: history.index, location: history.location }));
  useEffect(() => history.listen(() => setHistState({ index: history.index, location: history.location })), [history]);

  // a deep link opened while the window is already running (start menu, bell)
  const lastNav = useRef(win.nav || 0);
  useEffect(() => {
    if ((win.nav || 0) !== lastNav.current && win.navigateTo) {
      lastNav.current = win.nav;
      history.push(win.navigateTo);
    }
  }, [win.nav, win.navigateTo, history]);

  const here = appForLocation(catalogue, histState.location.pathname, histState.location.search) || app;
  const Icon = here.icon;
  const address = `${histState.location.pathname}${histState.location.search}${histState.location.hash}`;
  const embedded = useMemo(() => ({ index: histState.index }), [histState.index]);

  /* ── drag & resize (pointer events; wide screens only) ─────────────────── */
  const el = useRef(null);
  const drag = useRef(null);
  const geometry = win.geometry;
  const fullscreen = phone || win.maximized;

  const startDrag = (e, mode) => {
    if (fullscreen || e.button !== 0) return;
    if (mode === "move" && e.target.closest("button, a, input")) return;
    e.preventDefault();
    drag.current = { mode, sx: e.clientX, sy: e.clientY, g: { ...geometry }, live: { ...geometry } };
    e.currentTarget.setPointerCapture?.(e.pointerId);
    onFocus(app.id);
  };
  const onPointerMove = (e) => {
    const d = drag.current;
    if (!d) return;
    const dx = e.clientX - d.sx;
    const dy = e.clientY - d.sy;
    let g = { ...d.g };
    if (d.mode === "move") { g.x += dx; g.y += dy; }
    if (d.mode.includes("e")) g.w = Math.max(MIN_W, d.g.w + dx);
    if (d.mode.includes("s")) g.h = Math.max(MIN_H, d.g.h + dy);
    if (d.mode.includes("w")) { const w = Math.max(MIN_W, d.g.w - dx); g.x = d.g.x + (d.g.w - w); g.w = w; }
    if (d.mode.includes("n")) { const h = Math.max(MIN_H, d.g.h - dy); g.y = d.g.y + (d.g.h - h); g.h = h; }
    g = clampGeometry(g, viewport);
    d.live = g;
    if (el.current) {
      el.current.style.transform = `translate(${g.x}px, ${g.y}px)`;
      el.current.style.width = `${g.w}px`;
      el.current.style.height = `${g.h}px`;
    }
  };
  const endDrag = () => {
    const d = drag.current;
    if (!d) return;
    drag.current = null;
    onGeometry(app.id, { ...geometry, ...d.live });
  };

  const style = fullscreen ? undefined : {
    transform: `translate(${geometry.x}px, ${geometry.y}px)`, width: geometry.w, height: geometry.h,
  };

  const canGoBack = histState.index > 0;
  const back = useCallback(() => (canGoBack ? history.go(-1) : onMinimize(app.id)), [canGoBack, history, onMinimize, app.id]);

  return (
    <section ref={el}
      className={`dsk-win ${fullscreen ? "dsk-win-full" : ""} ${win.minimized ? "dsk-win-hidden" : ""} ${active ? "dsk-win-active" : ""} ${here.chrome === "dark" ? "dsk-win-dark" : ""}`}
      style={{ ...style, zIndex: 5 + win.z }} role="dialog" aria-label={here.label} aria-hidden={win.minimized}
      data-app={app.id} onPointerDownCapture={() => { if (!active) onFocus(app.id); }}>
      <header className="dsk-win-bar" onPointerDown={(e) => startDrag(e, "move")}
        onPointerMove={onPointerMove} onPointerUp={endDrag} onPointerCancel={endDrag}
        onDoubleClick={() => { if (!phone) onToggleMaximize(app.id); }}>
        <button type="button" className="gl-back gl-back-ghost dsk-win-back" onClick={back}
          title={canGoBack ? "Back to the previous view in this window" : "Back to the desktop"}>
          <LuArrowLeft aria-hidden="true" />
          <span>{canGoBack ? "Back" : "Desktop"}</span>
        </button>
        <span className="dsk-win-id" title={address}>
          <i className="dsk-win-dot" style={{ background: here.tone }} aria-hidden="true" />
          <Icon aria-hidden="true" />
          <span className="dsk-win-title">{here.label}</span>
          {here.groupLabel && <span className="dsk-win-crumb">{here.groupLabel}</span>}
        </span>
        <span className="dsk-win-actions">
          <button type="button" onClick={() => onOpenInConsole(address)}
            title="Open this page in the console" aria-label={`Open ${here.label} in the console`}>
            <LuPanelsTopLeft aria-hidden="true" />
          </button>
          <button type="button" onClick={() => onMinimize(app.id)}
            title={`Minimize ${here.label}`} aria-label={`Minimize ${here.label}`}>
            <LuMinus aria-hidden="true" />
          </button>
          {!phone && (
            <button type="button" onClick={() => onToggleMaximize(app.id)}
              title={win.maximized ? "Restore window size" : "Maximize"}
              aria-label={win.maximized ? `Restore ${here.label}` : `Maximize ${here.label}`}>
              {win.maximized ? <LuMinimize2 aria-hidden="true" /> : <LuMaximize2 aria-hidden="true" />}
            </button>
          )}
          <button type="button" className="dsk-win-close" onClick={() => onClose(app.id)}
            title={`Close ${here.label}`} aria-label={`Close ${here.label}`}>
            <LuX aria-hidden="true" />
          </button>
        </span>
      </header>

      <div className="dsk-win-body">
        <div className="dsk-win-scroll">
          <WindowRouter history={history}>
            <EmbeddedHistory.Provider value={embedded}>
              <ErrorBoundary>
                <WindowShell id={app.id} onLocate={onLocate}>
                  <Routes>
                    {DESKTOP_ROUTES.map((r) => {
                      const El = r.element;
                      return <Route key={r.path} path={r.path} element={<El {...(r.props || {})} />} />;
                    })}
                    <Route path="/app/desktop" element={<DesktopLink onDesktop={onDesktop} />} />
                    <Route path="*" element={<WindowNotFound onOpenInConsole={onOpenInConsole} />} />
                  </Routes>
                </WindowShell>
              </ErrorBoundary>
            </EmbeddedHistory.Provider>
          </WindowRouter>
        </div>
      </div>

      {!fullscreen && ["n", "s", "e", "w", "ne", "nw", "se", "sw"].map((edge) => (
        <span key={edge} className={`dsk-win-edge dsk-win-edge-${edge}`} aria-hidden="true"
          onPointerDown={(e) => startDrag(e, edge)} onPointerMove={onPointerMove}
          onPointerUp={endDrag} onPointerCancel={endDrag} />
      ))}
    </section>
  );
}
