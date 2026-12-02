/**
 * OrgSwitcher — the header's organization picker for super admins (v9.3).
 *
 * "All organizations" or one organization; the choice is kept in this browser
 * and sent as the X-Org header on every API call, so every page shows that
 * organization's data only. The page reloads so nothing stale stays on screen.
 * Renders nothing for everyone else.
 */
import React from "react";
import { LuBuilding2 } from "react-icons/lu";

import useMe from "../hooks/useMe";
import { currentOrg, setCurrentOrg } from "./orgSelection";
import "./Access.css";

export default function OrgSwitcher({ reload = () => window.location.reload() }) {
  const me = useMe(false);
  if (!me?.is_super_admin) return null;
  const orgs = me.organizations || [];
  const value = me.organization ? me.organization.slug : currentOrg() || "";
  const change = (e) => {
    setCurrentOrg(e.target.value);
    reload();
  };
  return (
    <label className="rbac-orgswitch" title="Organization you are working in">
      <LuBuilding2 aria-hidden="true" />
      <span className="rbac-sr">Organization</span>
      <select value={value} onChange={change} aria-label="Organization">
        <option value="">All organizations</option>
        {orgs.map((o) => <option key={o.id} value={o.slug}>{o.name}</option>)}
      </select>
    </label>
  );
}
