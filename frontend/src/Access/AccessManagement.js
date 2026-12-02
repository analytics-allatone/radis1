/**
 * Administration → Users (/app/access), v9.3 — role based access for every
 * organization.
 *
 * Tabs (in the URL, ?tab=): Users (accounts, role, scope, 2FA, status),
 * Roles (built-in + custom permission matrices), Sites (locations holding
 * agents and groups), Organizations (super admins: isolated tenants).
 * Reading needs read on "users" (Org admin, Auditor, Super admin by default);
 * changes need write. Everything comes from /api/v1/rbac and is audited.
 */
import React, { useCallback, useEffect, useState } from "react";
import { LuUserCog, LuUsers, LuShieldCheck, LuMapPin, LuBuilding2 } from "react-icons/lu";

import useMe from "../hooks/useMe";
import useCan from "../hooks/useCan";
import useUrlFilters from "../hooks/useUrlFilters";
import UsersTab from "./UsersTab";
import RolesTab from "./RolesTab";
import SitesTab from "./SitesTab";
import OrgsTab from "./OrgsTab";
import { Flash } from "./common";
import { err, rbacApi } from "./accessApi";
import "../Console/Console.css";
import "../Waf/WafOps.css";
import "./Access.css";

const TABS = [
  { id: "users", label: "Users", icon: LuUsers },
  { id: "roles", label: "Roles", icon: LuShieldCheck },
  { id: "sites", label: "Sites", icon: LuMapPin },
  { id: "orgs", label: "Organizations", icon: LuBuilding2, superOnly: true },
];

export default function AccessManagement() {
  const me = useMe();
  const { write: canWrite, read: canRead, loading } = useCan("users");
  const [f, setF] = useUrlFilters({ tab: "users", q: "", role: "" });
  const isSuper = !!me?.is_super_admin;
  const tabs = TABS.filter((t) => !t.superOnly || isSuper);
  const tab = tabs.some((t) => t.id === f.tab) ? f.tab : "users";
  const [catalog, setCatalog] = useState(null);
  const [orgs, setOrgs] = useState(null);
  const [flash, setFlash] = useState(null);
  const [error, setError] = useState(null);

  const loadOrgs = useCallback(async () => {
    try { setOrgs((await rbacApi.orgs()) || []); } catch (e) { setError(err(e)); setOrgs([]); }
  }, []);
  useEffect(() => {
    if (!canRead) return;
    rbacApi.catalog().then(setCatalog).catch((e) => setError(err(e)));
    loadOrgs();
  }, [canRead, loadOrgs]);
  const clearFlash = useCallback(() => setFlash(null), []);

  if (loading) return <div className="cs-page"><div className="cs-empty">Loading…</div></div>;
  if (!canRead) {
    return (
      <div className="cs-page rbac-page">
        <h1><LuUserCog aria-hidden="true" /> Users &amp; access</h1>
        <div className="cs-empty">Your role ({me?.role_name || me?.role}) cannot see user management. Ask an administrator.</div>
      </div>
    );
  }

  const where = me?.organization ? me.organization.name : isSuper ? "all organizations" : me?.home_organization?.name;
  return (
    <div className="cs-page rbac-page">
      <header className="cs-head">
        <div>
          <h1><LuUserCog aria-hidden="true" /> Users &amp; access</h1>
          <p className="cs-lede">Who can sign in, what each role may read or change per menu, and which sites, groups or agents
            each user sees — in <b>{where}</b>. Every change is written to the activity log.</p>
        </div>
        <span className="cs-badge rbac-me-role" title="Your role">{me?.role_name}</span>
      </header>
      {!canWrite && <div className="cs-msg rbac-note" role="note">Read-only access: you can review users and roles but not change them.</div>}
      <Flash msg={flash} onDone={clearFlash} />
      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      <div className="rbac-tabs" role="tablist" aria-label="User management">
        {tabs.map(({ id, label, icon: Icon }) => (
          <button key={id} type="button" role="tab" data-rbac="read" aria-selected={tab === id} id={`rbac-tab-${id}`}
            aria-controls={`rbac-panel-${id}`} className={`rbac-tab-btn ${tab === id ? "active" : ""}`}
            onClick={() => setF({ tab: id })}><Icon aria-hidden="true" /> {label}</button>
        ))}
      </div>
      <div role="tabpanel" id={`rbac-panel-${tab}`} aria-labelledby={`rbac-tab-${tab}`}>
        {tab === "users" && <UsersTab me={me} canWrite={canWrite} orgs={orgs} q={f.q}
          setQ={(q) => setF({ q }, { replace: true })} onFlash={setFlash} />}
        {tab === "roles" && <RolesTab me={me} canWrite={canWrite} catalog={catalog} roleParam={f.role}
          setRoleParam={(role) => setF({ role })} onFlash={setFlash} />}
        {tab === "sites" && <SitesTab me={me} canWrite={canWrite} orgs={orgs} onFlash={setFlash} />}
        {tab === "orgs" && isSuper && <OrgsTab me={me} orgs={orgs} reloadOrgs={loadOrgs} onFlash={setFlash} />}
      </div>
    </div>
  );
}
