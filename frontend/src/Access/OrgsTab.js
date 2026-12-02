/**
 * Organizations tab (super admins) — isolated tenants with their own agents,
 * sites, users and data. Create / rename in a drawer (Save / Cancel), move
 * agents between organizations, work in one (sets the header switcher),
 * delete an empty one after an in-page confirmation.
 */
import React, { useCallback, useEffect, useMemo, useState } from "react";
import { LuPlus, LuPencil, LuTrash2, LuArrowRightLeft, LuLogIn } from "react-icons/lu";

import Drawer from "../components/Drawer/Drawer";
import { InlineConfirm, SaveCancel, fmtDate } from "./common";
import { err, rbacApi } from "./accessApi";
import { setCurrentOrg } from "./orgSelection";

function OrgEditor({ org, onSaved, onClose }) {
  const creating = !org;
  const [f, setF] = useState({ name: org?.name || "", slug: org?.slug || "", contact: org?.settings?.contact || "" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const save = async (e) => {
    e.preventDefault();
    setError(null);
    if (f.name.trim().length < 2) { setError("Give the organization a name"); return; }
    setBusy(true);
    const body = { name: f.name.trim(), slug: f.slug.trim() || undefined, settings: { ...(org?.settings || {}), contact: f.contact.trim() || undefined } };
    try {
      if (creating) await rbacApi.createOrg(body);
      else await rbacApi.updateOrg(org.id, body);
      onSaved(`Organization ${body.name} ${creating ? "created" : "saved"}`);
    } catch (x) { setError(err(x)); setBusy(false); }
  };
  return (
    <Drawer title={creating ? "Add organization" : `Edit ${org.name}`} onClose={onClose} closeOnScrim={false} footer={false}
      subtitle={creating ? "It starts empty: move agents into it, or install agents while working in it, then add its users." : undefined}>
      <form className="wo-form rbac-form" onSubmit={save} aria-label={creating ? "Add organization" : "Edit organization"}>
        {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
        <div className="cs-field"><label htmlFor="o-name">Name</label>
          <input id="o-name" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} maxLength={120} /></div>
        <div className="cs-field"><label htmlFor="o-slug">Short id (slug)</label>
          <input id="o-slug" value={f.slug} onChange={(e) => setF({ ...f, slug: e.target.value.toLowerCase() })} maxLength={64}
            placeholder="derived from the name" className="wo-mono" />
          <span className="cs-sub">Lowercase letters, digits and dashes. API clients can send it as the X-Org header.</span></div>
        <div className="cs-field"><label htmlFor="o-contact">Contact (optional)</label>
          <input id="o-contact" value={f.contact} onChange={(e) => setF({ ...f, contact: e.target.value })} maxLength={200}
            placeholder="security@customer.example" /></div>
        <SaveCancel onCancel={onClose} busy={busy} saveLabel={creating ? "Create organization" : "Save"} />
      </form>
    </Drawer>
  );
}

function MoveAgents({ org, orgs, onSaved, onClose }) {
  const [agents, setAgents] = useState(null);
  const [sel, setSel] = useState([]);
  const [q, setQ] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  useEffect(() => { rbacApi.allAgents().then(setAgents).catch((e) => setError(err(e))); }, []);
  const name = (id) => (orgs || []).find((o) => o.id === id)?.name || `#${id}`;
  const shown = useMemo(() => {
    const t = q.trim().toLowerCase();
    return (agents || []).filter((a) => a.org_id !== org.id)
      .filter((a) => !t || `${a.name} ${a.host_name || ""} ${a.main_ip || ""} ${name(a.org_id)}`.toLowerCase().includes(t));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [agents, q, org.id]);
  const toggle = (id) => setSel((s) => (s.includes(id) ? s.filter((x) => x !== id) : [...s, id]));
  const save = async (e) => {
    e.preventDefault();
    if (!sel.length) { setError("Pick the agents to move"); return; }
    setBusy(true);
    try { const r = await rbacApi.moveAgents(org.id, sel); onSaved(r.message || `Agents moved to ${org.name}`); }
    catch (x) { setError(err(x)); setBusy(false); }
  };
  return (
    <Drawer title={`Move agents into ${org.name}`} width="wide" onClose={onClose} closeOnScrim={false} footer={false}
      subtitle="Moved agents leave their site, and their group when it belongs to the old organization. Their history moves with them.">
      <form className="wo-form rbac-form" onSubmit={save} aria-label="Move agents">
        {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
        <input type="search" placeholder="Search agents…" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search agents" />
        {agents === null ? <div className="cs-empty">Loading agents…</div> : shown.length === 0 ? (
          <div className="cs-empty">{q ? "Nothing matches." : "Every agent is already in this organization."}</div>
        ) : (
          <ul className="rbac-checklist rbac-checklist-tall" aria-label="Agents">
            {shown.map((a) => (
              <li key={a.id}><label><input type="checkbox" checked={sel.includes(a.id)} onChange={() => toggle(a.id)} />
                <span>{a.name}</span><span className="cs-sub">{name(a.org_id)}{a.host_name ? ` · ${a.host_name}` : ""}{a.main_ip ? ` · ${a.main_ip}` : ""}</span></label></li>
            ))}
          </ul>
        )}
        <SaveCancel onCancel={onClose} busy={busy} saveLabel={`Move ${sel.length || ""} agent${sel.length === 1 ? "" : "s"}`} />
      </form>
    </Drawer>
  );
}

export default function OrgsTab({ me, orgs, reloadOrgs, onFlash }) {
  const [editing, setEditing] = useState(null);
  const [moving, setMoving] = useState(null);
  const [confirm, setConfirm] = useState(null);
  const [busy, setBusy] = useState(false);
  const reload = useCallback(() => reloadOrgs(), [reloadOrgs]);
  const done = (m) => { setEditing(null); setMoving(null); onFlash({ ok: true, text: m }); reload(); };
  const del = async (o) => {
    setBusy(true);
    try { await rbacApi.deleteOrg(o.id); setConfirm(null); done(`Organization ${o.name} deleted`); }
    catch (x) { onFlash({ ok: false, text: err(x) }); } finally { setBusy(false); }
  };
  const workIn = (o) => { setCurrentOrg(o ? o.slug : ""); window.location.reload(); };
  const current = me?.organization?.id;
  return (
    <section aria-label="Organizations" className="rbac-tab">
      <div className="cs-row rbac-toolbar">
        <p className="cs-lede">Each organization is isolated: its users only ever see its agents, sites, users and data.
          You {current ? <>are working in <b>{me.organization.name}</b></> : <>see <b>all organizations</b></>}.</p>
        <button type="button" className="cs-btn cs-btn-primary" onClick={() => setEditing("new")}><LuPlus aria-hidden="true" /> Add organization</button>
      </div>
      {orgs === null ? <div className="cs-empty">Loading organizations…</div> : (
        <div className="cs-table-wrap">
          <table className="cs-table">
            <thead><tr><th scope="col">Organization</th><th scope="col">Users</th><th scope="col">Agents</th>
              <th scope="col">Sites</th><th scope="col">Groups</th><th scope="col">Created</th><th scope="col"><span className="rbac-sr">Actions</span></th></tr></thead>
            <tbody>
              {orgs.map((o) => {
                const empty = !o.counts.users && !o.counts.agents;
                return (
                  <React.Fragment key={o.id}>
                    <tr className={current === o.id ? "rbac-current" : ""}>
                      <td data-label="Organization"><b>{o.name}</b> {o.is_default && <span className="cs-badge">default</span>}
                        {current === o.id && <span className="cs-badge cs-badge-success">working here</span>}
                        <div className="cs-sub">{o.slug}{o.settings?.contact ? ` · ${o.settings.contact}` : ""}</div></td>
                      <td data-label="Users">{o.counts.users}</td>
                      <td data-label="Agents">{o.counts.agents}</td>
                      <td data-label="Sites">{o.counts.sites}</td>
                      <td data-label="Groups">{o.counts.groups}</td>
                      <td data-label="Created">{fmtDate(o.created_at)}</td>
                      <td data-label="Actions"><div className="wo-actions rbac-row-actions">
                        {current !== o.id && <button type="button" className="cs-btn" data-rbac="read" onClick={() => workIn(o)}
                          aria-label={`Work in ${o.name}`}><LuLogIn aria-hidden="true" /> Work in it</button>}
                        <button type="button" className="cs-btn" onClick={() => setMoving(o)} aria-label={`Move agents into ${o.name}`}>
                          <LuArrowRightLeft aria-hidden="true" /> Move agents here</button>
                        <button type="button" className="cs-btn" onClick={() => setEditing(o)} aria-label={`Edit ${o.name}`}>
                          <LuPencil aria-hidden="true" /> Edit</button>
                        {!o.is_default && <button type="button" className="cs-btn cs-btn-danger" onClick={() => setConfirm(o.id)}
                          disabled={!empty} title={empty ? undefined : "Move or remove its users and agents first"}
                          aria-label={`Delete ${o.name}`}><LuTrash2 aria-hidden="true" /> Delete</button>}
                      </div></td>
                    </tr>
                    {confirm === o.id && (
                      <tr className="rbac-confirm-row"><td colSpan={7}>
                        <InlineConfirm busy={busy} action="Delete organization" onNo={() => setConfirm(null)} onYes={() => del(o)}
                          text={`Delete ${o.name}? Its sites and custom roles are deleted too. This cannot be undone.`} />
                      </td></tr>
                    )}
                  </React.Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {current && <p className="cs-sub"><button type="button" className="rbac-linkbtn" data-rbac="read" onClick={() => workIn(null)}>
        Back to all organizations</button></p>}
      {editing && <OrgEditor org={editing === "new" ? null : editing} onSaved={done} onClose={() => setEditing(null)} />}
      {moving && <MoveAgents org={moving} orgs={orgs} onSaved={done} onClose={() => setMoving(null)} />}
    </section>
  );
}
