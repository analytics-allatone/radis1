/**
 * Users tab — the accounts of the organization: role, scope, 2FA, status.
 * Add / edit in a drawer (Save / Cancel); disable, reset 2FA and delete are
 * confirmed in the page. Writes need write access to "Users, roles &
 * organizations"; the server audits every change (rbac.user.*).
 */
import React, { useCallback, useEffect, useMemo, useState } from "react";
import { LuPlus, LuPencil, LuKeyRound, LuShieldOff, LuTrash2, LuBan, LuCircleCheck } from "react-icons/lu";

import Drawer from "../components/Drawer/Drawer";
import { READ_ONLY_TIP } from "../hooks/useCan";
import ScopePicker from "./ScopePicker";
import { InlineConfirm, SaveCancel } from "./common";
import { err, rbacApi, scopeSummary } from "./accessApi";

const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function rolesForOrg(roles, orgId, isSuper) {
  return (roles || []).filter((r) => (r.org_id == null || r.org_id === orgId) && (isSuper || r.builtin_key !== "super_admin"));
}

export function UserEditor({ user, me, roles, orgs, defaultOrg, onSaved, onClose }) {
  const creating = !user;
  const isSuper = !!me?.is_super_admin;
  const self = user && user.id === me?.id;
  const [f, setF] = useState(() => ({
    name: user?.name || "",
    email: user?.email || "",
    password: "",
    org_id: user?.org_id || defaultOrg || me?.home_organization?.id || null,
    role_id: user?.role_id || (roles || []).find((r) => r.builtin_key === "read_only")?.id || "",
    scope: { kind: user?.scope?.kind || "all", ids: user?.scope?.ids || [] },
    is_active: user ? user.is_active : true,
  }));
  const [options, setOptions] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const set = (k) => (e) => setF((p) => ({ ...p, [k]: e.target.type === "checkbox" ? e.target.checked : e.target.value }));

  useEffect(() => {
    let live = true;
    rbacApi.scopeOptions(isSuper ? f.org_id : undefined)
      .then((o) => live && setOptions(o))
      .catch((e) => live && setError(err(e)));
    return () => { live = false; };
  }, [f.org_id, isSuper]);

  const orgRoles = rolesForOrg(roles, Number(f.org_id), isSuper);
  const orgChanged = user && Number(f.org_id) !== Number(user.org_id);

  const save = async (e) => {
    e.preventDefault();
    setError(null);
    if (creating && !EMAIL.test(f.email.trim())) { setError("Enter a valid email address"); return; }
    if (creating && !f.password) { setError("Set an initial password (the user can change it in Settings)"); return; }
    if (!f.role_id) { setError("Pick a role"); return; }
    if (f.scope.kind !== "all" && f.scope.ids.length === 0) {
      setError(`Pick at least one of the ${f.scope.kind}, or choose All agents`); return;
    }
    setBusy(true);
    try {
      if (creating) {
        await rbacApi.createUser({
          name: f.name.trim(), email: f.email.trim(), password: f.password, role_id: Number(f.role_id),
          scope_kind: f.scope.kind, scope_ids: f.scope.ids, org_id: isSuper ? Number(f.org_id) : undefined,
        });
        onSaved(`User ${f.email.trim()} created`);
      } else {
        const body = { name: f.name.trim() };
        if (!self) {
          body.role_id = Number(f.role_id);
          body.scope_kind = f.scope.kind;
          body.scope_ids = f.scope.ids;
          body.is_active = !!f.is_active;
          if (isSuper && orgChanged) body.org_id = Number(f.org_id);
        }
        await rbacApi.updateUser(user.id, body);
        onSaved(`Saved ${user.email}`);
      }
    } catch (x) {
      setError(err(x));
      setBusy(false);
    }
  };

  return (
    <Drawer title={creating ? "Add user" : `Edit ${user.email}`} subtitle={creating ? "They sign in with this email and password, then can turn on 2FA." : undefined}
      onClose={onClose} closeOnScrim={false} width="wide" footer={false}>
      <form className="wo-form rbac-form" onSubmit={save} aria-label={creating ? "Add user" : "Edit user"}>
        {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
        <div className="wo-grid2 rbac-grid2">
          <div className="cs-field"><label htmlFor="u-name">Name</label>
            <input id="u-name" value={f.name} onChange={set("name")} maxLength={128} autoComplete="off" /></div>
          <div className="cs-field"><label htmlFor="u-email">Email</label>
            <input id="u-email" type="email" value={f.email} onChange={set("email")} disabled={!creating} required={creating} autoComplete="off" /></div>
          {creating && (
            <div className="cs-field"><label htmlFor="u-pw">Initial password</label>
              <input id="u-pw" type="password" value={f.password} onChange={set("password")} autoComplete="new-password"
                aria-describedby="u-pw-hint" />
              <span id="u-pw-hint" className="cs-sub">At least 10 characters (server setting PASSWORD_MIN_LENGTH) with a letter and a digit, not a common password and not containing the email name.</span></div>
          )}
          {isSuper && (
            <div className="cs-field"><label htmlFor="u-org">Organization</label>
              <select id="u-org" value={f.org_id || ""} disabled={self}
                onChange={(e) => setF((p) => ({ ...p, org_id: Number(e.target.value), scope: { kind: "all", ids: [] },
                  role_id: (roles || []).find((r) => r.builtin_key === "read_only")?.id || "" }))}>
                {(orgs || []).map((o) => <option key={o.id} value={o.id}>{o.name}</option>)}
              </select>
              {orgChanged && <span className="cs-sub">Moving the user resets their scope to all agents of the new organization.</span>}</div>
          )}
          <div className="cs-field"><label htmlFor="u-role">Role</label>
            <select id="u-role" value={f.role_id} onChange={set("role_id")} disabled={self}>
              <option value="">Pick a role…</option>
              {orgRoles.map((r) => <option key={r.id} value={r.id}>{r.name}{r.is_builtin ? "" : " (custom)"}</option>)}
            </select>
            {self && <span className="cs-sub">You cannot change your own role, scope or status.</span>}</div>
        </div>
        {!self && <ScopePicker options={options} value={f.scope} onChange={(scope) => setF((p) => ({ ...p, scope }))} idPrefix="u" />}
        {!creating && !self && (
          <label className="wo-check"><input type="checkbox" checked={!!f.is_active} onChange={set("is_active")} /> Account active (can sign in)</label>
        )}
        <SaveCancel onCancel={onClose} busy={busy} saveLabel={creating ? "Create user" : "Save"} />
      </form>
    </Drawer>
  );
}

function PasswordEditor({ user, onSaved, onClose }) {
  const [pw, setPw] = useState("");
  const [pw2, setPw2] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const save = async (e) => {
    e.preventDefault();
    setError(null);
    if (!pw || pw !== pw2) { setError("Type the same new password twice"); return; }
    setBusy(true);
    try {
      await rbacApi.setPassword(user.id, pw);
      onSaved(`New password set for ${user.email}`);
    } catch (x) { setError(err(x)); setBusy(false); }
  };
  return (
    <Drawer title={`Set a password — ${user.email}`} subtitle="Tell the user through a separate channel; they can change it in Settings."
      onClose={onClose} closeOnScrim={false} footer={false}>
      <form className="wo-form rbac-form" onSubmit={save} aria-label="Set password">
        {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
        <div className="cs-field"><label htmlFor="pw1">New password</label>
          <input id="pw1" type="password" value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="new-password" /></div>
        <div className="cs-field"><label htmlFor="pw2">Repeat</label>
          <input id="pw2" type="password" value={pw2} onChange={(e) => setPw2(e.target.value)} autoComplete="new-password" /></div>
        <SaveCancel onCancel={onClose} busy={busy} saveLabel="Set password" />
      </form>
    </Drawer>
  );
}

export default function UsersTab({ me, canWrite, orgs, q, setQ, onFlash }) {
  const [users, setUsers] = useState(null);
  const [roles, setRoles] = useState([]);
  const [error, setError] = useState(null);
  const [editing, setEditing] = useState(null);        // user | "new"
  const [pwUser, setPwUser] = useState(null);
  const [confirm, setConfirm] = useState(null);        // {id, kind}
  const [busy, setBusy] = useState(false);
  const allOrgs = !!me?.is_super_admin && !me?.organization;

  const load = useCallback(async () => {
    try {
      const [u, r] = await Promise.all([rbacApi.users(), rbacApi.roles()]);
      setUsers(u || []);
      setRoles(r || []);
      setError(null);
    } catch (e) { setError(err(e)); setUsers([]); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const shown = useMemo(() => {
    const t = (q || "").trim().toLowerCase();
    if (!t) return users || [];
    return (users || []).filter((u) => `${u.name} ${u.email} ${u.role_name} ${u.org_name}`.toLowerCase().includes(t));
  }, [users, q]);

  const saved = (msg) => { setEditing(null); setPwUser(null); onFlash({ ok: true, text: msg }); load(); };
  const run = async (fn, msg) => {
    setBusy(true);
    try { await fn(); setConfirm(null); onFlash({ ok: true, text: msg }); load(); }
    catch (e) { onFlash({ ok: false, text: err(e) }); }
    finally { setBusy(false); }
  };
  const tip = canWrite ? undefined : READ_ONLY_TIP;

  return (
    <section aria-label="Users" className="rbac-tab">
      <div className="cs-row rbac-toolbar">
        <input type="search" className="rbac-search" placeholder="Search name, email, role…" value={q || ""}
          onChange={(e) => setQ(e.target.value)} aria-label="Search users" data-rbac="read" />
        <button type="button" className="cs-btn cs-btn-primary" onClick={() => setEditing("new")} disabled={!canWrite} title={tip}>
          <LuPlus aria-hidden="true" /> Add user
        </button>
      </div>
      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      {users === null ? <div className="cs-empty">Loading users…</div> : shown.length === 0 ? (
        <div className="cs-empty">{users.length ? `No user matches “${q}”.` : "No users in this organization yet — add the first one."}</div>
      ) : (
        <div className="cs-table-wrap">
          <table className="cs-table rbac-users">
            <thead>
              <tr>
                <th scope="col">User</th>
                <th scope="col">Role</th>
                <th scope="col">Scope</th>
                {allOrgs && <th scope="col">Organization</th>}
                <th scope="col">2FA</th>
                <th scope="col">Status</th>
                <th scope="col"><span className="rbac-sr">Actions</span></th>
              </tr>
            </thead>
            <tbody>
              {shown.map((u) => {
                const self = u.id === me?.id;
                return (
                  <React.Fragment key={u.id}>
                    <tr>
                      <td data-label="User"><b>{u.name || u.email}</b>{self && <span className="cs-badge rbac-you">you</span>}<div className="cs-sub">{u.email}</div></td>
                      <td data-label="Role"><span className={`cs-badge ${u.role_key === "super_admin" ? "cs-badge-warning" : ""}`}>{u.role_name || u.tier}</span></td>
                      <td data-label="Scope">{scopeSummary(u.scope)}</td>
                      {allOrgs && <td data-label="Organization">{u.org_name}</td>}
                      <td data-label="2FA">{u.two_fa_enabled ? <span className="cs-badge cs-badge-success">on</span> : <span className="cs-sub">off</span>}</td>
                      <td data-label="Status">{u.is_active ? <span className="cs-badge cs-badge-success">active</span> : <span className="cs-badge cs-badge-danger">disabled</span>}</td>
                      <td data-label="Actions">
                        <div className="wo-actions rbac-row-actions">
                          <button type="button" className="cs-btn" onClick={() => setEditing(u)} disabled={!canWrite} title={tip}
                            aria-label={`Edit ${u.email}`}><LuPencil aria-hidden="true" /> Edit</button>
                          {!self && <button type="button" className="cs-btn" onClick={() => setPwUser(u)} disabled={!canWrite} title={tip}
                            aria-label={`Set password for ${u.email}`}><LuKeyRound aria-hidden="true" /> Password</button>}
                          {u.two_fa_enabled && <button type="button" className="cs-btn" onClick={() => setConfirm({ id: u.id, kind: "2fa" })}
                            disabled={!canWrite} title={tip} aria-label={`Reset 2FA for ${u.email}`}><LuShieldOff aria-hidden="true" /> Reset 2FA</button>}
                          {!self && <button type="button" className="cs-btn" onClick={() => setConfirm({ id: u.id, kind: "active" })}
                            disabled={!canWrite} title={tip} aria-label={`${u.is_active ? "Disable" : "Enable"} ${u.email}`}>
                            {u.is_active ? <><LuBan aria-hidden="true" /> Disable</> : <><LuCircleCheck aria-hidden="true" /> Enable</>}</button>}
                          {!self && <button type="button" className="cs-btn cs-btn-danger" onClick={() => setConfirm({ id: u.id, kind: "delete" })}
                            disabled={!canWrite} title={tip} aria-label={`Delete ${u.email}`}><LuTrash2 aria-hidden="true" /> Delete</button>}
                        </div>
                      </td>
                    </tr>
                    {confirm && confirm.id === u.id && (
                      <tr className="rbac-confirm-row">
                        <td colSpan={allOrgs ? 7 : 6}>
                          {confirm.kind === "delete" && <InlineConfirm busy={busy} action="Delete user" onNo={() => setConfirm(null)}
                            text={`Delete ${u.email}? They can no longer sign in; their past actions stay in the audit log.`}
                            onYes={() => run(() => rbacApi.deleteUser(u.id), `${u.email} deleted`)} />}
                          {confirm.kind === "active" && <InlineConfirm busy={busy} danger={u.is_active}
                            action={u.is_active ? "Disable account" : "Enable account"} onNo={() => setConfirm(null)}
                            text={u.is_active ? `Disable ${u.email}? Their open sessions stop working within seconds.` : `Enable ${u.email} again with their current role and scope?`}
                            onYes={() => run(() => rbacApi.updateUser(u.id, { is_active: !u.is_active }), `${u.email} ${u.is_active ? "disabled" : "enabled"}`)} />}
                          {confirm.kind === "2fa" && <InlineConfirm busy={busy} action="Reset 2FA" onNo={() => setConfirm(null)}
                            text={`Turn off two-factor sign-in for ${u.email}? Use this when they lost their authenticator; they sign in with the password and set 2FA up again.`}
                            onYes={() => run(() => rbacApi.reset2fa(u.id), `2FA reset for ${u.email}`)} />}
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {editing && (
        <UserEditor user={editing === "new" ? null : editing} me={me} roles={roles} orgs={orgs}
          defaultOrg={me?.organization?.id} onSaved={saved} onClose={() => setEditing(null)} />
      )}
      {pwUser && <PasswordEditor user={pwUser} onSaved={saved} onClose={() => setPwUser(null)} />}
    </section>
  );
}
