/**
 * ReadOnlyScope — renders a page read-only for users whose role only reads its module (v9.3).
 *
 * Wraps the page (ProtectedRoute does it for every route whose module is "read")
 * and shows a banner. Controls that change something are greyed out with the
 * tooltip "read-only access", and clicks / form submits on them are stopped:
 *
 *  - an element marked data-rbac="write" is always treated as a change;
 *  - an element inside data-rbac="read" never is (filters, tabs, exports);
 *  - otherwise a button whose label (text, aria-label or title) starts with a
 *    verb that changes something (Save, Delete, Block, Kill, Upgrade, …) is.
 *
 * Pages need no change for this to work; a page can still use useCan(module)
 * to hide or explain a control itself. The server refuses the change anyway
 * (403 "Read-only access …"), so this is about not offering what will fail.
 */
import React, { useEffect, useRef } from "react";
import { READ_ONLY_TIP } from "../hooks/useCan";
import "./Access.css";

export const WRITE_LABEL = new RegExp(
  "^\\s*[+]?\\s*(add|new|create|save|delete|remove|edit|block|unblock|kill|isolate|upgrade|install|" +
    "uninstall|enable|disable|deploy|undeploy|invite|import|upload|restore|retry|purge|reset|rotate|renew|pause|" +
    "resume|restart|acknowledge|ack|assign|move|revoke|approve|reject|connect|disconnect|push|trace|quarantine|" +
    "release|duplicate|scan now|sync now|run now|test connection|set as current|set current|start upgrade|" +
    "generate install|mark|attest|accept|dismiss|suppress|unsuppress|whitelist|allowlist|exclude)\\b",
  "i"
);

const SELECTOR = 'button, input[type="submit"], input[type="button"], [role="button"]';

function labelOf(el) {
  return (el.getAttribute("aria-label") || el.textContent || el.value || el.getAttribute("title") || "").trim();
}

export function isWriteControl(el) {
  if (el.closest('[data-rbac="read"]')) return false;
  if (el.getAttribute("data-rbac") === "write") return true;
  if (el.getAttribute("data-drawer-close")) return false;
  return WRITE_LABEL.test(labelOf(el));
}

function lock(el) {
  if (el.getAttribute("data-rbac-locked") === "1") return;
  el.setAttribute("data-rbac-locked", "1");
  el.setAttribute("aria-disabled", "true");
  if (!el.hasAttribute("data-rbac-title")) el.setAttribute("data-rbac-title", el.getAttribute("title") || "");
  el.setAttribute("title", READ_ONLY_TIP);
}

function unlock(el) {
  if (el.getAttribute("data-rbac-locked") !== "1") return;
  el.removeAttribute("data-rbac-locked");
  el.removeAttribute("aria-disabled");
  const t = el.getAttribute("data-rbac-title");
  if (t) el.setAttribute("title", t);
  else el.removeAttribute("title");
  el.removeAttribute("data-rbac-title");
}

/** Marks every write control under `root`; returns how many are locked. */
export function applyReadOnly(root) {
  let n = 0;
  root.querySelectorAll(SELECTOR).forEach((el) => {
    if (isWriteControl(el)) {
      lock(el);
      n += 1;
    } else unlock(el);
  });
  return n;
}

export default function ReadOnlyScope({ active, label, children }) {
  const ref = useRef(null);

  useEffect(() => {
    const root = ref.current;
    if (!active || !root) return undefined;
    applyReadOnly(root);
    // drawers render into <body>: watch the whole document while the page is read-only
    const scan = () => {
      applyReadOnly(root);
      document.querySelectorAll(".gl-drawer").forEach((d) => applyReadOnly(d));
    };
    const obs = new MutationObserver(scan);
    obs.observe(document.body, { childList: true, subtree: true, characterData: true });
    const stop = (e) => {
      const t = e.target && e.target.closest ? e.target.closest('[data-rbac-locked="1"]') : null;
      if (t) {
        e.preventDefault();
        e.stopPropagation();
      }
    };
    const stopSubmit = (e) => {
      const form = e.target;
      if (form && form.querySelector && form.querySelector('[type="submit"][data-rbac-locked="1"], button:not([type])[data-rbac-locked="1"]')) {
        e.preventDefault();
        e.stopPropagation();
      }
    };
    document.addEventListener("click", stop, true);
    document.addEventListener("submit", stopSubmit, true);
    return () => {
      obs.disconnect();
      document.removeEventListener("click", stop, true);
      document.removeEventListener("submit", stopSubmit, true);
      root.querySelectorAll('[data-rbac-locked="1"]').forEach(unlock);
      document.querySelectorAll('[data-rbac-locked="1"]').forEach(unlock);
    };
  }, [active]);

  // the wrapper is always there (display: contents, so it does not change the layout): the page is not
  // re-mounted when /me arrives and turns read-only on
  return (
    <div ref={ref} className="rbac-ro-scope" data-rbac-readonly={active ? "1" : undefined} style={{ display: "contents" }}>
      {active && (
        <div className="rbac-ro-banner" role="note" data-rbac="read">
          Read-only access{label ? ` to ${label}` : ""}: you can look at everything here, but changes are switched off
          for your role. Ask an administrator if you need to change something.
        </div>
      )}
      {children}
    </div>
  );
}
