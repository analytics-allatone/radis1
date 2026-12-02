import React, { createContext, useContext } from "react";
import { useInRouterContext, useLocation, useNavigate } from "react-router-dom";
import { LuArrowLeft } from "react-icons/lu";

import { parentRoute, routeLabel } from "../../Sidebar/navConfig";
import { UrlStateScope } from "../../hooks/useUrlFilters";
import "./PageHeader.css";

/**
 * Was this page reached by navigating inside the console? React Router's
 * BrowserRouter numbers its own history entries (history.state.idx): 0 is the
 * entry the tab arrived on — a bookmark, a pasted link, a new tab — and going
 * back from there would leave the console.
 */
/**
 * A desktop window keeps its own history (Desktop/memoryHistory): it provides
 * { index } here so Back inside the window steps back inside the window.
 */
export const EmbeddedHistory = createContext(null);

export function hasInAppHistory() {
  try {
    const idx = window.history.state && window.history.state.idx;
    return typeof idx === "number" && idx > 0;
  } catch {
    return false;
  }
}

/**
 * Back — to the previous page when there is one inside the console, else to
 * the page's logical parent (SOC Center → Overview, DB trends → DB health…).
 *
 * `onBack` replaces the navigation entirely: in-page full-screen views (APM
 * layers, WAF drill-down, a desktop window) pass their own close/minimize.
 * `to` forces the fallback parent.
 */
/** Outside a router only an explicit onBack can work; plain history otherwise. */
function PlainBack({ onBack, label, className = "", variant = "default" }) {
  return (
    <button type="button" className={`gl-back gl-back-${variant} ${className}`} data-gl-back=""
      onClick={() => (onBack ? onBack() : window.history.back())} title="Back">
      <LuArrowLeft aria-hidden="true" />
      <span>{label || "Back"}</span>
    </button>
  );
}

export default function BackButton(props) {
  return useInRouterContext() ? <RoutedBack {...props} /> : <PlainBack {...props} />;
}

function RoutedBack({ onBack, to, label, className = "", variant = "default" }) {
  const navigate = useNavigate();
  const { pathname } = useLocation();
  // Inside a desktop-mode window the window bar has its own Back (to the
  // desktop); a page-level Back there would leave the desktop altogether.
  const embedded = useContext(UrlStateScope);
  const windowHistory = useContext(EmbeddedHistory);
  if (embedded && !onBack) return null;
  const parent = to || parentRoute(pathname);
  const canGoBack = windowHistory ? windowHistory.index > 0 : hasInAppHistory();
  const text = label || (onBack ? "Back" : canGoBack ? "Back" : `Back to ${routeLabel(parent)}`);

  const go = () => {
    if (onBack) return onBack();
    if (!to && canGoBack) return navigate(-1);
    return navigate(parent);
  };

  return (
    <button type="button" className={`gl-back gl-back-${variant} ${className}`} onClick={go}
      title={onBack ? "Back" : canGoBack ? "Back to the previous page" : `Back to ${routeLabel(parent)}`}
      data-gl-back="">
      <LuArrowLeft aria-hidden="true" />
      <span>{text}</span>
    </button>
  );
}
