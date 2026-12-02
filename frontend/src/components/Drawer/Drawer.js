import React, { useEffect, useRef } from "react";
import { createPortal } from "react-dom";
import { LuX } from "react-icons/lu";

import "./Drawer.css";

/**
 * Drawer — the one right-side panel of the console.
 *
 * Every drawer used to place itself: some at z-index 55 (under the 900 top
 * bar, so their header and close button were hidden), some at 1300, each with
 * its own close button or none at the bottom. This component fixes all of that
 * in one place:
 *
 *  - rendered into <body> through a portal, so no parent stacking context
 *    (a desktop window, a transformed card) can trap it under the top bar;
 *  - the panel is at z-index var(--z-drawer) = 1000, its scrim just below;
 *  - a Close button at the top AND at the bottom, and Esc closes it — only
 *    the top-most drawer when two are stacked (WAF event → IP drill-down);
 *  - focus moves into the panel on open and back where it was on close.
 *
 * Existing drawers keep their markup and CSS: pass their class as `className`
 * (it lands on the panel) and their content as children. Give `title` to get
 * the standard header; leave it out when the content already has a header —
 * then mark that header's close button with <DrawerCloseButton>.
 *
 * Props: onClose (required), title, subtitle, label (aria-label when there is
 * no title), className, bodyClassName, width ("md" 440 | "wide" 560 | "xl" 640
 * | css length), headerActions, footer (extra footer content, false = no
 * standard footer — then render <DrawerCloseButton> yourself), scrim
 * (default true), closeOnScrim (default true).
 */

const stack = [];
let listening = false;

function onKeyDown(e) {
  if (e.key !== "Escape" || !stack.length) return;
  const top = stack[stack.length - 1];
  // the drawer owns Esc while it is open: the desktop window, APM layers or
  // the sidebar underneath must not also react to the same key press
  e.stopPropagation();
  e.preventDefault();
  top.current();
}

function register(ref) {
  stack.push(ref);
  if (!listening && typeof window !== "undefined") {
    window.addEventListener("keydown", onKeyDown, true);
    listening = true;
  }
  return () => {
    const i = stack.lastIndexOf(ref);
    if (i >= 0) stack.splice(i, 1);
    if (!stack.length && listening) {
      window.removeEventListener("keydown", onKeyDown, true);
      listening = false;
    }
  };
}

/** Esc closes the top-most open drawer. For panels that are not <Drawer>. */
export function useDrawerEscape(onClose, active = true) {
  const ref = useRef(onClose);
  ref.current = onClose;
  useEffect(() => (active ? register(ref) : undefined), [active]);
}

/** Number of drawers open right now (tests, Desktop's Esc handling). */
export function openDrawerCount() {
  return stack.length;
}

export function DrawerCloseButton({ onClose, label = "Close", variant = "text", className = "" }) {
  if (variant === "icon") {
    return (
      <button type="button" className={`gl-drawer-x ${className}`} onClick={onClose}
        aria-label={label} title={label} data-drawer-close="top">
        <LuX aria-hidden="true" />
      </button>
    );
  }
  return (
    <button type="button" className={`cs-btn gl-drawer-close ${className}`} onClick={onClose}
      data-drawer-close="bottom">
      {label}
    </button>
  );
}

/** The standard bottom bar: extra actions on the left, Close on the right. */
export function DrawerFooter({ onClose, children, closeLabel = "Close" }) {
  return (
    <footer className="gl-drawer-foot">
      <div className="gl-drawer-foot-extra">{children}</div>
      <DrawerCloseButton onClose={onClose} label={closeLabel} />
    </footer>
  );
}

const WIDTHS = { md: "min(440px, 94vw)", wide: "min(560px, 96vw)", xl: "min(640px, 96vw)" };

export default function Drawer({
  onClose,
  title,
  subtitle,
  label,
  className = "",
  bodyClassName = "",
  width,
  headerActions,
  footer,
  scrim = true,
  closeOnScrim = true,
  closeLabel = "Close",
  children,
}) {
  const panel = useRef(null);
  useDrawerEscape(onClose);

  useEffect(() => {
    const before = document.activeElement;
    // focus the panel itself; a field inside may take it after
    if (panel.current && !panel.current.contains(document.activeElement)) {
      panel.current.focus({ preventScroll: true });
    }
    return () => {
      if (before && typeof before.focus === "function" && document.contains(before)) {
        try { before.focus({ preventScroll: true }); } catch { /* gone */ }
      }
    };
  }, []);

  const style = width ? { width: WIDTHS[width] || width } : undefined;
  const titleId = useRef(`gl-drawer-${Math.random().toString(36).slice(2, 9)}`).current;

  const node = (
    <>
      {scrim && (
        <div className="gl-drawer-scrim" aria-hidden="true"
          onClick={closeOnScrim ? onClose : undefined} />
      )}
      <aside ref={panel} className={`gl-drawer ${className}`} role="dialog" aria-modal="true"
        aria-labelledby={title ? titleId : undefined} aria-label={title ? undefined : label}
        tabIndex={-1} style={style} data-gl-drawer="">
        {title !== undefined && (
          <header className="gl-drawer-head">
            <div className="gl-drawer-titles">
              <h2 id={titleId} className="gl-drawer-title">{title}</h2>
              {subtitle && <p className="gl-drawer-sub">{subtitle}</p>}
            </div>
            <div className="gl-drawer-head-actions">
              {headerActions}
              <DrawerCloseButton onClose={onClose} label={closeLabel} variant="icon" />
            </div>
          </header>
        )}
        <div className={`gl-drawer-body ${bodyClassName}`}>{children}</div>
        {footer !== false && <DrawerFooter onClose={onClose} closeLabel={closeLabel}>{footer}</DrawerFooter>}
      </aside>
    </>
  );

  return typeof document !== "undefined" ? createPortal(node, document.body) : node;
}
