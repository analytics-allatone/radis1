/**
 * Access context (v9.3) — the signed-in user's role and permissions, from the server.
 *
 * Before 9.3 this was a browser-only store of invited users in localStorage,
 * disconnected from the real accounts. It now reads GET /me (useMe): the
 * account, its role, organization, scope and per-module permissions. User
 * management itself is the Users page (Access/AccessManagement.js), backed by
 * /api/v1/rbac.
 *
 * `can(action)` keeps the old action names working for ProtectedRoute's
 * `perm` prop and useAuth():
 *   view         — any signed-in user
 *   create/edit/delete — write access to at least one module
 *   manageUsers  — write on "users"
 * or a module check: can("waf:write"), can("events:read").
 */
import React, { createContext, useContext, useMemo } from "react";
import useMe from "../hooks/useMe";
import { levelFor } from "../hooks/useCan";

export const ROLES = {
  super_admin: { key: "super_admin", label: "Super admin" },
  admin: { key: "admin", label: "Org admin" },
  analyst: { key: "analyst", label: "Security analyst" },
  view_only: { key: "view_only", label: "Read-only" },
};

export const ACTIONS = ["view", "create", "edit", "delete", "manageUsers"];

/** The permission predicate for a /me payload (pure; exported for tests). */
export function makeCan(me) {
  return (action) => {
    if (!me) return false;
    if (typeof action === "string" && action.includes(":")) {
      const [mod, lvl] = action.split(":");
      const have = levelFor(me, mod);
      return lvl === "write" ? have === "write" : have === "read" || have === "write";
    }
    const eff = me.effective_permissions || me.permissions;
    switch (action) {
      case "view":
        return true;
      case "manageUsers":
        return eff ? eff.users === "write" : ["super_admin", "admin"].includes(me.role);
      case "create":
      case "edit":
      case "delete":
        return eff ? Object.values(eff).includes("write") : me.role !== "view_only";
      default:
        return false;
    }
  };
}

const AccessContext = createContext(null);

export function AccessProvider({ children }) {
  const me = useMe(false);
  const value = useMemo(() => {
    const can = makeCan(me);
    const currentUser = me
      ? { id: me.id, email: me.email, name: me.name, role: me.role, roleName: me.role_name, status: "active" }
      : null;
    return { currentUser, me, can, perms: Object.fromEntries(ACTIONS.map((a) => [a, can(a)])) };
  }, [me]);
  return <AccessContext.Provider value={value}>{children}</AccessContext.Provider>;
}

export function useAccess() {
  const ctx = useContext(AccessContext);
  if (!ctx) throw new Error("useAccess must be used within an AccessProvider");
  return ctx;
}

/** Renders `children` only when the user holds `perm` (an action or "module:level"). */
export function RequirePermission({ perm, fallback = null, children }) {
  const { can } = useAccess();
  return can(perm) ? <>{children}</> : <>{fallback}</>;
}
