/**
 * Sites tab — locations inside the organization (a branch, a data centre).
 * A site holds agents and agent groups; a user's scope can be "these sites".
 * Add / edit (name, description, members) in a drawer with Save / Cancel;
 * delete is confirmed in the page.
 */
import React, { useCallback, useEffect, useMemo, useState } from "react";
import { LuPlus, LuPencil, LuTrash2 } from "react-icons/lu";

import Drawer from "../components/Drawer/Drawer";
import { READ_ONLY_TIP } from "../hooks/useCan";
import { InlineConfirm, SaveCancel } from "./common";
import { err, rbacApi } from "./accessApi";

function Checklist({ label, items, selected, onChange }) {
  const [q, setQ] = useState("");
  const shown = useMemo(() => {
    const t = q.trim().toLowerCase();
    return t ? items.filter((i) => `${i.label} ${i.sub || ""}`.toLowerCase().includes(t)) : items;
  }, [items, q]);
  const toggle = (id) => {
    const next = new Set(selected);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    onChange([...next]);
  };
  return (
    <fieldset className="rbac-scope">
      <legend>{label} <span className="cs-sub">({selected.length} selected)</span></legend>
      <input type="search" placeholder={`Search ${label.toLowerCase()}…`} value={q} onChange={(e) => setQ(e.target.value)}
        aria-label={`Search ${label.toLowerCase()}`} />
      {items.length === 0 ? <div className="cs-empty">None in this organization yet.</div> : (
        <ul className="rbac-checklist" aria-label={label}>
          {shown.map((i) => (
            <li key={i.id}><label><input type="checkbox" checked={selected.includes(i.id)} onChange={() => toggle(i.id)} />
              <span>{i.label}</span>{i.sub && <span className="cs-sub">{i.sub}</span>}</label></li>
          ))}
        </ul>
      )}
    </fieldset>
  );
}

function SiteEditor({ site, me, orgs, onSaved, onClose }) {
  const creating = !site;
  const isSuper = !!me?.is_super_admin;
  const [f, setF] = useState({ name: site?.name || "", description: site?.description || "",
    org_id: site?.org_id || me?.organization?.id || me?.home_organization?.id,
    agent_ids: site?.agent_ids || [], group_ids: site?.group_ids || [] });
  const [opts, setOpts] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  useEffect(() => {
    let live = true;
    rbacApi.scopeOptions(isSuper ? f.org_id : undefined).then((o) => live && setOpts(o)).catch((e) => live && setError(err(e)));
    return () => { live = false; };
  }, [f.org_id, isSuper]);
  const agents = (opts?.agents || []).map((a) => ({ id: a.id, label: a.name, sub: [a.host_name, a.main_ip].filter(Boolean).join(" · ") }));
  const groups = (opts?.groups || []).map((g) => ({ id: g.id, label: g.name }));
  const save = async (e) => {
    e.preventDefault();
    setError(null);
    if (!f.name.trim()) { setError("Give the site a name"); return; }
    setBusy(true);
    try {
      let id = site?.id;
      if (creating) {
        const r = await rbacApi.createSite({ name: f.name.trim(), description: f.description || null, org_id: isSuper ? f.org_id : undefined });
        id = r.id;
      } else {
        await rbacApi.updateSite(id, { name: f.name.trim(), description: f.description || null });
      }
      await rbacApi.setSiteMembers(id, { agent_ids: f.agent_ids, group_ids: f.group_ids });
      onSaved(`Site ${f.name.trim()} saved`);
    } catch (x) { setError(err(x)); setBusy(false); }
  };
  return (
    <Drawer title={creating ? "Add site" : `Edit site ${site.name}`} onClose={onClose} closeOnScrim={false} width="wide" footer={false}
      subtitle="Agents are in the site directly or through their group.">
      <form className="wo-form rbac-form" onSubmit={save} aria-label={creating ? "Add site" : "Edit site"}>
        {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
        <div className="wo-grid2 rbac-grid2">
          <div className="cs-field"><label htmlFor="s-name">Name</label>
            <input id="s-name" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} maxLength={120} /></div>
          {creating && isSuper && (
            <div className="cs-field"><label htmlFor="s-org">Organization</label>
              <select id="s-org" value={f.org_id || ""} onChange={(e) => setF({ ...f, org_id: Number(e.target.value), agent_ids: [], group_ids: [] })}>
                {(orgs || []).map((o) => <option key={o.id} value={o.id}>{o.name}</option>)}
              </select></div>
          )}
          <div className="cs-field rbac-span2"><label htmlFor="s-desc">Description</label>
            <input id="s-desc" value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} maxLength={2000}
              placeholder="Address, data centre, contact" /></div>
        </div>
        <Checklist label="Groups" items={groups} selected={f.group_ids} onChange={(group_ids) => setF({ ...f, group_ids })} />
        <Checklist label="Agents" items={agents} selected={f.agent_ids} onChange={(agent_ids) => setF({ ...f, agent_ids })} />
        <SaveCancel onCancel={onClose} busy={busy} saveLabel={creating ? "Create site" : "Save"} />
      </form>
    </Drawer>
  );
}

export default function SitesTab({ me, canWrite, orgs, onFlash }) {
  const [sites, setSites] = useState(null);
  const [error, setError] = useState(null);
  const [editing, setEditing] = useState(null);
  const [confirm, setConfirm] = useState(null);
  const [busy, setBusy] = useState(false);
  const orgName = (id) => (orgs || []).find((o) => o.id === id)?.name || `#${id}`;
  const allOrgs = !!me?.is_super_admin && !me?.organization;
  const load = useCallback(async () => {
    try { setSites((await rbacApi.sites()) || []); setError(null); } catch (e) { setError(err(e)); setSites([]); }
  }, []);
  useEffect(() => { load(); }, [load]);
  const del = async (s) => {
    setBusy(true);
    try {
      const r = await rbacApi.deleteSite(s.id);
      onFlash({ ok: true, text: `Site ${s.name} deleted${r.scopes_updated ? ` — ${r.scopes_updated} user scope(s) no longer name it` : ""}` });
      setConfirm(null);
      load();
    } catch (x) { onFlash({ ok: false, text: err(x) }); } finally { setBusy(false); }
  };
  const tip = canWrite ? undefined : READ_ONLY_TIP;
  return (
    <section aria-label="Sites" className="rbac-tab">
      <div className="cs-row rbac-toolbar">
        <p className="cs-lede">A site groups agents by location. Give a user the scope “Sites” to limit them to those agents.</p>
        <button type="button" className="cs-btn cs-btn-primary" onClick={() => setEditing("new")} disabled={!canWrite} title={tip}>
          <LuPlus aria-hidden="true" /> Add site</button>
      </div>
      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      {sites === null ? <div className="cs-empty">Loading sites…</div> : sites.length === 0 ? (
        <div className="cs-empty">No sites yet. Add one, then assign agents or agent groups to it.</div>
      ) : (
        <div className="cs-table-wrap">
          <table className="cs-table">
            <thead><tr><th scope="col">Site</th>{allOrgs && <th scope="col">Organization</th>}<th scope="col">Agents</th>
              <th scope="col">Groups</th><th scope="col"><span className="rbac-sr">Actions</span></th></tr></thead>
            <tbody>
              {sites.map((s) => (
                <React.Fragment key={s.id}>
                  <tr>
                    <td data-label="Site"><b>{s.name}</b>{s.description && <div className="cs-sub">{s.description}</div>}</td>
                    {allOrgs && <td data-label="Organization">{orgName(s.org_id)}</td>}
                    <td data-label="Agents">{s.agent_count}</td>
                    <td data-label="Groups">{s.group_ids.length}</td>
                    <td data-label="Actions"><div className="wo-actions rbac-row-actions">
                      <button type="button" className="cs-btn" onClick={() => setEditing(s)} disabled={!canWrite} title={tip}
                        aria-label={`Edit site ${s.name}`}><LuPencil aria-hidden="true" /> Edit</button>
                      <button type="button" className="cs-btn cs-btn-danger" onClick={() => setConfirm(s.id)} disabled={!canWrite} title={tip}
                        aria-label={`Delete site ${s.name}`}><LuTrash2 aria-hidden="true" /> Delete</button>
                    </div></td>
                  </tr>
                  {confirm === s.id && (
                    <tr className="rbac-confirm-row"><td colSpan={allOrgs ? 5 : 4}>
                      <InlineConfirm busy={busy} action="Delete site" onNo={() => setConfirm(null)} onYes={() => del(s)}
                        text={`Delete ${s.name}? Its agents and groups stay in the organization without a site; users scoped only to this site will see no agents until their scope is changed.`} />
                    </td></tr>
                  )}
                </React.Fragment>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {editing && <SiteEditor site={editing === "new" ? null : editing} me={me} orgs={orgs}
        onSaved={(m) => { setEditing(null); onFlash({ ok: true, text: m }); load(); }} onClose={() => setEditing(null)} />}
    </section>
  );
}
