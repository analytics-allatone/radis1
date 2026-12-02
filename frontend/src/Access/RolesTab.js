/**
 * Roles tab — built-in roles (read-only, copy them) and the organization's
 * custom roles, each a matrix of module × none / read / write.
 * The selected role is in the URL (?role=). Save / Cancel; delete is confirmed
 * in the page and refused by the server while users hold the role.
 */
import React, { useCallback, useEffect, useMemo, useState } from "react";
import { LuPlus, LuCopy, LuTrash2, LuLock } from "react-icons/lu";

import { READ_ONLY_TIP } from "../hooks/useCan";
import RoleMatrix, { countLevels } from "./RoleMatrix";
import { InlineConfirm, SaveCancel } from "./common";
import { err, rbacApi } from "./accessApi";

const TIER_LABEL = { super_admin: "Super admin", admin: "Admin", analyst: "Analyst", view_only: "Viewer" };

export function blankFrom(role, modules) {
  const perms = {};
  (modules || []).forEach((m) => { perms[m.id] = (role?.permissions || {})[m.id] || "none"; });
  return perms;
}

export default function RolesTab({ me, canWrite, catalog, roleParam, setRoleParam, onFlash }) {
  const [roles, setRoles] = useState(null);
  const [error, setError] = useState(null);
  const [draft, setDraft] = useState(null);     // {id|null, name, description, permissions, copy_from}
  const [busy, setBusy] = useState(false);
  const [confirmDel, setConfirmDel] = useState(false);
  const [copySeed, setCopySeed] = useState(null);   // role a "Copy into a new role" starts from
  const modules = useMemo(() => catalog?.modules || [], [catalog]);

  const load = useCallback(async () => {
    try { setRoles((await rbacApi.roles()) || []); setError(null); } catch (e) { setError(err(e)); setRoles([]); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const selected = useMemo(() => {
    if (!roles) return null;
    if (roleParam === "new") return null;
    return roles.find((r) => String(r.id) === String(roleParam)) || roles[0] || null;
  }, [roles, roleParam]);

  // start editing whenever the selection changes
  useEffect(() => {
    setConfirmDel(false);
    if (roleParam === "new") {
      const base = copySeed || (roles || []).find((r) => r.builtin_key === "read_only");
      setDraft({ id: null, name: copySeed ? `${copySeed.name} (copy)` : "", description: copySeed?.description || "",
        permissions: blankFrom(base, modules), copy_from: base?.id || "" });
    } else if (selected) {
      setDraft({ id: selected.id, name: selected.name, description: selected.description || "",
        permissions: blankFrom(selected, modules), copy_from: "" });
    }
  }, [roleParam, selected, roles, modules, copySeed]);

  const builtin = !!selected?.is_builtin && roleParam !== "new";
  const editable = canWrite && !builtin;
  const dirty = useMemo(() => {
    if (!draft) return false;
    if (!draft.id) return true;
    const s = selected || {};
    return draft.name !== s.name || (draft.description || "") !== (s.description || "") ||
      JSON.stringify(draft.permissions) !== JSON.stringify(blankFrom(s, modules));
  }, [draft, selected, modules]);

  const copyFrom = (id) => {
    const src = (roles || []).find((r) => String(r.id) === String(id));
    setDraft((d) => ({ ...d, copy_from: id, permissions: src ? blankFrom(src, modules) : d.permissions }));
  };
  const startCopy = () => {
    if (!selected) return;
    setCopySeed(selected);
    setRoleParam("new");
  };

  const save = async (e) => {
    e.preventDefault();
    if (!draft.name.trim()) { onFlash({ ok: false, text: "Give the role a name" }); return; }
    setBusy(true);
    try {
      const body = { name: draft.name.trim(), description: draft.description || null, permissions: draft.permissions };
      if (draft.id) {
        await rbacApi.updateRole(draft.id, body);
        onFlash({ ok: true, text: `Role ${body.name} saved — its users get the change within seconds` });
        await load();
      } else {
        const r = await rbacApi.createRole(body);
        setCopySeed(null);
        onFlash({ ok: true, text: `Role ${body.name} created` });
        await load();
        setRoleParam(String(r.id));
      }
    } catch (x) { onFlash({ ok: false, text: err(x) }); } finally { setBusy(false); }
  };
  const cancel = () => {
    if (roleParam === "new") { setCopySeed(null); setRoleParam(selected ? String(selected.id) : ""); }
    else if (selected) setDraft({ id: selected.id, name: selected.name, description: selected.description || "",
      permissions: blankFrom(selected, modules), copy_from: "" });
  };
  const del = async () => {
    setBusy(true);
    try {
      await rbacApi.deleteRole(selected.id);
      onFlash({ ok: true, text: `Role ${selected.name} deleted` });
      setConfirmDel(false);
      setRoleParam("");
      await load();
    } catch (x) { onFlash({ ok: false, text: err(x) }); } finally { setBusy(false); }
  };

  const tip = canWrite ? undefined : READ_ONLY_TIP;
  if (roles === null || !catalog) return <div className="cs-empty">Loading roles…</div>;
  const counts = draft ? countLevels(draft.permissions, modules) : null;

  return (
    <section aria-label="Roles" className="rbac-tab rbac-roles">
      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      <nav className="rbac-rolelist" aria-label="Roles">
        <button type="button" className="cs-btn cs-btn-primary rbac-newrole" onClick={() => { setCopySeed(null); setRoleParam("new"); }}
          disabled={!canWrite} title={tip}><LuPlus aria-hidden="true" /> New role</button>
        <ul>
          {roles.map((r) => (
            <li key={r.id}>
              <button type="button" data-rbac="read"
                className={`rbac-roleitem ${roleParam !== "new" && selected?.id === r.id ? "on" : ""}`}
                aria-current={roleParam !== "new" && selected?.id === r.id ? "true" : undefined}
                onClick={() => setRoleParam(String(r.id))}>
                <span className="rbac-roleitem-name">{r.is_builtin && <LuLock aria-label="built-in" />} {r.name}</span>
                <span className="cs-sub">{r.users} user{r.users === 1 ? "" : "s"}{r.is_builtin ? " · built-in" : ""}</span>
              </button>
            </li>
          ))}
        </ul>
      </nav>

      {draft && (
        <form className="rbac-roleedit wo-form" onSubmit={save} aria-label={draft.id ? `Role ${draft.name}` : "New role"}>
          <div className="cs-row">
            <h2>{draft.id ? (builtin ? draft.name : `Edit ${selected?.name}`) : "New role"}</h2>
            {builtin && (
              <button type="button" className="cs-btn" onClick={startCopy} disabled={!canWrite} title={tip || "Built-in roles cannot be changed: start a custom role from this one"}>
                <LuCopy aria-hidden="true" /> Copy into a new role</button>
            )}
          </div>
          {builtin && <p className="wo-hint">Built-in role — kept up to date by RADIS and the same in every organization. {selected.description}</p>}
          {!builtin && (
            <div className="wo-grid2 rbac-grid2">
              <div className="cs-field"><label htmlFor="r-name">Name</label>
                <input id="r-name" value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })} maxLength={80} disabled={!editable} /></div>
              {!draft.id && (
                <div className="cs-field"><label htmlFor="r-copy">Copy from</label>
                  <select id="r-copy" value={draft.copy_from || ""} onChange={(e) => copyFrom(e.target.value)} disabled={!editable}>
                    <option value="">— start empty (no access) —</option>
                    {roles.filter((r) => r.builtin_key !== "super_admin").map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}
                  </select></div>
              )}
              <div className="cs-field rbac-span2"><label htmlFor="r-desc">Description</label>
                <input id="r-desc" value={draft.description || ""} onChange={(e) => setDraft({ ...draft, description: e.target.value })}
                  maxLength={1000} disabled={!editable} placeholder="What this role is for" /></div>
            </div>
          )}
          <p className="cs-sub rbac-matrix-sum">
            {counts.write} write · {counts.read} read · {counts.none} none
            {selected && draft.id && <> · pre-9.3 tier: {TIER_LABEL[selected.tier] || selected.tier}</>}
          </p>
          <RoleMatrix modules={modules} value={draft.permissions} readOnly={!editable}
            onChange={(permissions) => setDraft({ ...draft, permissions })} />
          {editable && <SaveCancel onCancel={cancel} busy={busy} dirty={dirty} saveLabel={draft.id ? "Save role" : "Create role"} />}
          {editable && draft.id && !confirmDel && (
            <button type="button" className="cs-btn cs-btn-danger rbac-delrole" onClick={() => setConfirmDel(true)}>
              <LuTrash2 aria-hidden="true" /> Delete role</button>
          )}
          {confirmDel && (
            <InlineConfirm busy={busy} action="Delete role" onNo={() => setConfirmDel(false)} onYes={del}
              text={selected.users ? `${selected.users} user(s) hold ${selected.name}: give them another role first.` : `Delete the role ${selected.name}?`} />
          )}
        </form>
      )}
    </section>
  );
}
