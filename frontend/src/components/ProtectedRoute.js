import React, { useEffect, useState } from "react";
import { Navigate, useLocation } from "react-router-dom";
import Layout from "./Layout";
import useAuth from "../hooks/useAuth";
import useMe, { loadMe } from "../hooks/useMe";
import { SELF_SERVICE, levelFor } from "../hooks/useCan";             // v9.3 per-module permissions
import { NAV_ITEMS, activeItemId } from "../Sidebar/navConfig";
import ReadOnlyScope from "../Access/ReadOnlyScope";
import { isAuthorized } from "../utils/authz";
import "./ProtectedRoute.css";

/**
 * Route guard.
 *
 * Props
 *  - element | children : the protected UI (either works; `element` kept for
 *                         backward-compatibility with existing call sites)
 *  - roles  : string[]  allowed role keys, e.g. ["admin", "super_admin"].
 *                       Omitted/empty => any authenticated user is allowed.
 *  - perm   : string    a required permission action, e.g. "manageUsers".
 *  - withLayout : bool  wrap the element in the app chrome (default true).
 *
 * Behaviour
 *  - Not authenticated                    -> /login (remembers the attempt).
 *  - Authenticated but lacking role/perm  -> /unauthorized (passes the attempt
 *                                            and the reason for the 403 page).
 *  - Authorized                           -> renders the element.
 *  - v9.3: the page's module (its menu entry, navConfig) is checked against
 *    the user's effective permissions from /me: none -> /unauthorized,
 *    read -> the page renders read-only (ReadOnlyScope), write -> as is.
 *
 * Direct URL access and page refresh are both covered: the guard re-evaluates
 * the cookie + RBAC state on every render, so there is no way around it by
 * typing a restricted URL, and a refresh keeps the session (cookie-backed).
 */
const CHECK_GRACE_MS = 500;

function PermissionSpinner() {
  return (
    <div className="pr-checking" role="status" aria-live="polite">
      <span className="pr-spinner" aria-hidden="true" />
      <span className="pr-checking-label">Checking permissions…</span>
    </div>
  );
}

export default function ProtectedRoute({ element, children, roles, perm, withLayout = true }) {
  const location = useLocation();
  const { isAuthenticated, role, can } = useAuth();

  // The profile (name, role, display time zone) is read once per page load,
  // for pages with and without the app chrome alike.
  useEffect(() => {
    if (isAuthenticated) loadMe();
  }, [isAuthenticated]);

  const me = useMe(false);
  const module = activeItemId(location.pathname, location.search);
  const moduleLevel = levelFor(me, module);   // null while /me loads
  const node = element !== undefined ? element : children;
  const needsAuthz = (Array.isArray(roles) && roles.length > 0) || !!perm;

  // Give AccessContext a brief moment to resolve the current user on first load
  // so a role-gated route doesn't flash a false 403 before RBAC hydrates. Plain
  // auth-only routes skip this entirely and render immediately, as before.
  const [settled, setSettled] = useState(!needsAuthz);
  useEffect(() => {
    if (!needsAuthz || role) {
      setSettled(true);
      return undefined;
    }
    const t = setTimeout(() => setSettled(true), CHECK_GRACE_MS);
    return () => clearTimeout(t);
  }, [needsAuthz, role]);

  if (!isAuthenticated) {
    return <Navigate to="/app/login" replace state={{ from: location }} />;
  }

  if (needsAuthz && !settled) {
    return <PermissionSpinner />;
  }

  if (needsAuthz && !isAuthorized({ userRole: role, can, roles, perm })) {
    return (
      <Navigate
        to="/app/unauthorized"
        replace
        state={{ from: location, requiredRoles: roles || [], requiredPerm: perm || null }}
      />
    );
  }

  if (module && moduleLevel === "none") {
    return (
      <Navigate
        to="/app/unauthorized"
        replace
        state={{ from: location, requiredRoles: [], requiredPerm: `read access to ${NAV_ITEMS[module]?.label || module}` }}
      />
    );
  }

  const page = (
    <ReadOnlyScope active={moduleLevel === "read" && !SELF_SERVICE.has(module)} label={NAV_ITEMS[module]?.label}>
      {node}
    </ReadOnlyScope>
  );
  return withLayout ? <Layout>{page}</Layout> : page;
}
