/* Entra ID tab: connector management (app registration with the exact Graph permissions, Test, Sync,
   secrets never shown again), tenant KPIs, sign-ins with filters, alerts, roles / risky users / CA policies. */
import React, { useCallback, useEffect, useState } from "react";
import { LuPlus, LuPencil, LuTrash2, LuPlugZap, LuRefreshCw, LuCloud } from "react-icons/lu";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import { Q, err, hhmm, when, n, Pill, Kpi, AlertsTable, Pager, Confirm } from "./common";

const EMPTY = { name: "", tenant_id: "", client_id: "", client_secret: "", sync_minutes: 10, signin_hours: 24, graph_url: "", login_url: "" };

export function ConnectorEditor({ conn, permissions, onSaved, onClose }) {
  const edit = !!conn;
  const [f, setF] = useState(edit ? { ...EMPTY, name: conn.name, tenant_id: conn.tenant_id, sync_minutes: conn.config?.sync_minutes ?? 10, signin_hours: conn.config?.signin_hours ?? 24,
    graph_url: conn.config?.graph_url || "", login_url: conn.config?.login_url || "" } : EMPTY);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const set = (k) => (e) => setF({ ...f, [k]: e.target.value });
  const save = async (e) => {
    e.preventDefault(); setBusy(true); setError(null);
    const body = { name: f.name.trim(), tenant_id: f.tenant_id.trim(), credentials: { client_id: f.client_id.trim(), client_secret: f.client_secret },
      config: { sync_minutes: Number(f.sync_minutes), signin_hours: Number(f.signin_hours), graph_url: f.graph_url.trim(), login_url: f.login_url.trim() } };
    try {
      const r = edit ? await api.patch(`/identity/entra/connectors/${conn.id}`, body, Q) : await api.post("/identity/entra/connectors", body, Q);
      onSaved(r.data?.data, r.data?.message);
    } catch (x) { setError(err(x)); setBusy(false); }
  };
  return (
    <Drawer className="wo-drawer" label={edit ? `Edit ${conn.name}` : "Add Entra ID connector"} onClose={onClose} closeOnScrim={false} width="xl">
      <form className="wo-form" onSubmit={save} aria-label="Entra ID connector">
        <h2><LuCloud aria-hidden="true" /> {edit ? `Edit ${conn.name}` : "Add an Entra ID connector"}</h2>
        <p className="wo-hint">In the Microsoft Entra admin center create an <b>app registration</b> (single tenant), add a client secret, and grant these
          <b> application</b> permissions for Microsoft Graph with admin consent:</p>
        <ul className="id-perms">{(permissions || []).map((p) => <li key={p.permission}><code>{p.permission}</code> {p.required ? <Pill cls="wo-bad">required</Pill> : <Pill>optional</Pill>} <span className="cs-sub">{p.for}</span></li>)}</ul>
        {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
        <div className="wo-grid2">
          <div className="cs-field"><label htmlFor="en-name">Name</label><input id="en-name" required maxLength={120} value={f.name} onChange={set("name")} placeholder="Production tenant" /></div>
          <div className="cs-field"><label htmlFor="en-tenant">Tenant ID (directory id or verified domain)</label><input id="en-tenant" required className="wo-mono" value={f.tenant_id} onChange={set("tenant_id")} placeholder="contoso.onmicrosoft.com" /></div>
          <div className="cs-field"><label htmlFor="en-cid">Application (client) ID{edit ? " — empty = keep" : ""}</label><input id="en-cid" className="wo-mono" required={!edit} value={f.client_id} onChange={set("client_id")} autoComplete="off" /></div>
          <div className="cs-field"><label htmlFor="en-sec">Client secret{edit ? " — empty = keep" : ""}</label><input id="en-sec" type="password" className="wo-mono" required={!edit} value={f.client_secret} onChange={set("client_secret")} autoComplete="new-password" /></div>
          <div className="cs-field"><label htmlFor="en-sync">Sync every (minutes)</label><input id="en-sync" type="number" min="2" max="1440" value={f.sync_minutes} onChange={set("sync_minutes")} /></div>
          <div className="cs-field"><label htmlFor="en-hours">First sync reads sign-ins of the last (hours)</label><input id="en-hours" type="number" min="1" max="720" value={f.signin_hours} onChange={set("signin_hours")} /></div>
          <div className="cs-field"><label htmlFor="en-graph">Graph URL (sovereign clouds only)</label><input id="en-graph" className="wo-mono" value={f.graph_url} onChange={set("graph_url")} placeholder="https://graph.microsoft.com/v1.0" /></div>
          <div className="cs-field"><label htmlFor="en-login">Login URL (sovereign clouds only)</label><input id="en-login" className="wo-mono" value={f.login_url} onChange={set("login_url")} placeholder="https://login.microsoftonline.com" /></div>
        </div>
        <p className="wo-hint">The secret is stored encrypted and never shown again.</p>
        <div className="wo-actions"><button type="submit" className="cs-btn cs-btn-primary" disabled={busy}>Save</button><button type="button" className="cs-btn" onClick={onClose}>Cancel</button></div>
      </form>
    </Drawer>
  );
}

function Signins({ cid, hours, param, f, setF, openUser }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const { page, user, q, view } = f;
  const load = useCallback(async () => {
    const qs = new URLSearchParams({ hours, page: page || 1, page_size: 50 });
    if (cid) qs.set("connector_id", cid);
    if (user) qs.set("user", user);
    if (q) qs.set("q", q);
    if (view === "risky") qs.set("risky", "true");
    if (view === "legacy") qs.set("legacy", "true");
    if (view === "failed") qs.set("failed", "true");
    try { const r = await api.get(`/identity/entra/signins?${qs.toString()}${param}`, Q); setData(r.data?.data); setError(null); } catch (e) { setError(err(e)); }
  }, [cid, hours, param, page, user, q, view]);
  useEffect(() => { load(); }, [load]);
  const risk = (s) => {
    const ev = (s.risk_events || []).map((x) => x.replace(/([A-Z])/g, " $1").toLowerCase().trim());
    if (ev.length) return <Pill cls="wo-bad">{ev.join(", ")}</Pill>;
    if (s.risk_level && s.risk_level !== "none" && s.risk_level !== "hidden") return <Pill cls="wo-warn">{s.risk_level} risk</Pill>;
    if (s.legacy_auth) return <Pill cls="wo-warn">legacy auth</Pill>;
    return "—";
  };
  return (
    <section className="cs-card" aria-labelledby="id-si">
      <div className="cs-row"><h2 id="id-si">Sign-ins</h2><span className="cs-sub">{data ? `${n(data.total)} in the window` : ""}</span></div>
      <div className="cs-filters">
        <div className="wo-seg" role="radiogroup" aria-label="Sign-in view">{[["", "all"], ["risky", "risky"], ["legacy", "legacy auth"], ["failed", "failed"]].map(([v, l]) => (
          <button key={v} type="button" role="radio" aria-checked={(f.view || "") === v} className={`cs-btn id-seg ${(f.view || "") === v ? "active" : ""}`} onClick={() => setF({ view: v, page: 1 })}>{l}</button>))}</div>
        <input aria-label="User" placeholder="user" value={f.user} onChange={(e) => setF({ user: e.target.value, page: 1 }, { replace: true })} />
        <input aria-label="Search" placeholder="search app, IP, city" value={f.q} onChange={(e) => setF({ q: e.target.value, page: 1 }, { replace: true })} />
        <button type="button" className="cs-btn" onClick={load}><LuRefreshCw aria-hidden="true" /></button>
      </div>
      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      {data && data.items.length === 0 && <p className="cs-sub">No sign-in matches in this window.</p>}
      {data && data.items.length > 0 && (
        <div className="cs-table-wrap"><table className="cs-table id-events"><thead><tr><th>When</th><th>User</th><th>App</th><th>Location</th><th>Result</th><th>Risk</th></tr></thead>
          <tbody>{data.items.map((s) => <tr key={s.id} className={(s.risk_events || []).length ? "id-row-bad" : ""}>
            <td className="wo-mono id-when">{hhmm(s.ts)}</td>
            <td><button type="button" className="id-link" onClick={() => openUser(s.user)}>{(s.user || "").split("@")[0]}</button><div className="cs-sub">{s.ip}</div></td>
            <td>{s.app}<div className="cs-sub">{s.client_app}</div></td>
            <td>{[s.city, s.country].filter(Boolean).join(", ") || "—"}</td>
            <td>{s.success ? <Pill cls="wo-ok">success</Pill> : <Pill cls="wo-bad">failed</Pill>}{!s.success && <div className="cs-sub wo-wrap">{s.failure_reason || s.status_code}</div>}</td>
            <td>{risk(s)}</td></tr>)}</tbody></table></div>)}
      {data && <Pager total={data.total} page={data.page} pageSize={50} setPage={(p) => setF({ page: p })} />}
    </section>
  );
}

export default function EntraTab({ ov, hours, param, f, setF, openUser, onChange, canAdmin }) {
  const [drawer, setDrawer] = useState(null);
  const [confirm, setConfirm] = useState(null);
  const [busy, setBusy] = useState(null);
  const [msg, setMsg] = useState(null);
  const [error, setError] = useState(null);
  const [perms, setPerms] = useState(null);
  useEffect(() => { api.get("/identity/entra/connectors", Q).then((r) => setPerms(r.data?.data?.permissions || [])).catch(() => setPerms([])); }, []);
  if (!ov) return <p className="cs-sub">Loading…</p>;
  const conns = ov.connectors || [];
  const conn = ov.connector;
  const k = ov.kpis || {};
  const inv = ov.inventory;
  const act = async (c, what) => {
    setBusy(`${c.id}:${what}`); setMsg(null); setError(null);
    try { const r = await api.post(`/identity/entra/connectors/${c.id}/${what}`, {}, Q); setMsg(`${c.name}: ${r.data?.message}`); onChange(); }
    catch (e) { setError(`${c.name}: ${err(e)}`); onChange(); } finally { setBusy(null); }
  };
  const remove = (c) => setConfirm({ text: `Delete the connector ${c.name} with its synced sign-ins and audit logs?`, run: async () => {
    setConfirm(null);
    try { await api.delete(`/identity/entra/connectors/${c.id}`, Q); setMsg(`${c.name} deleted`); onChange(); } catch (e) { setError(err(e)); }
  } });
  const done = (saved, m) => { setDrawer(null); setMsg(m); if (saved?.id) setF({ connector: saved.id }); onChange(); };
  return (
    <>
      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
      {confirm && <Confirm text={confirm.text} action="Delete" onYes={confirm.run} onNo={() => setConfirm(null)} />}
      <section className="cs-card" aria-labelledby="id-ec">
        <div className="cs-row"><h2 id="id-ec"><LuCloud aria-hidden="true" /> Connectors — Microsoft Graph app registrations</h2>
          {canAdmin && <button type="button" className="cs-btn cs-btn-primary" onClick={() => setDrawer({ kind: "add" })}><LuPlus aria-hidden="true" /> Add connector</button>}</div>
        {!conns.length && (
          <div className="cs-empty id-howto"><b>No Entra ID connector.</b> Register an application in the Microsoft Entra admin center, add a client secret, grant the Microsoft Graph
            <b> application</b> permissions AuditLog.Read.All, Directory.Read.All and IdentityRiskEvent.Read.All (optionally IdentityRiskyUser.Read.All, Policy.Read.All,
            RoleManagement.Read.Directory) with admin consent, then Add connector with the tenant id, client id and secret and press Test.</div>)}
        {conns.length > 0 && (
          <div className="cs-table-wrap"><table className="cs-table"><thead><tr><th>Connector</th><th>Tenant</th><th>State</th><th>Last sync</th><th aria-label="actions" /></tr></thead>
            <tbody>{conns.map((c) => <tr key={c.id} className={conn?.id === c.id ? "id-selected" : ""}>
              <td><button type="button" className="id-link" onClick={() => setF({ connector: c.id })} aria-current={conn?.id === c.id ? "true" : undefined}><b>{c.name}</b></button><div className="cs-sub">{c.credential_hint}{!c.enabled ? " · disabled" : ""}</div></td>
              <td className="wo-mono">{c.tenant_domain || c.tenant_id}</td>
              <td><Pill cls={c.state === "ok" ? "wo-ok" : c.state === "error" ? "wo-bad" : c.state === "warn" ? "wo-warn" : ""}>{c.state === "warn" ? "not synced" : c.state}</Pill>
                {c.error && <div className="cs-sub id-bad wo-wrap">{c.error}</div>}
                {c.last_test_detail?.permissions && <div className="cs-sub">{Object.entries(c.last_test_detail.permissions).filter(([, v]) => v !== "ok").map(([p]) => `${p}: not granted`).join(" · ") || "all permissions ok"}</div>}</td>
              <td>{c.last_sync ? `${when(c.last_sync)} · ${n(c.signins)} sign-ins` : "never"}</td>
              <td><div className="wo-actions">
                <button type="button" className="cs-btn" onClick={() => act(c, "test")} disabled={busy === `${c.id}:test`}><LuPlugZap aria-hidden="true" /> {busy === `${c.id}:test` ? "Testing…" : "Test"}</button>
                <button type="button" className="cs-btn" onClick={() => act(c, "sync")} disabled={busy === `${c.id}:sync`}><LuRefreshCw aria-hidden="true" /> {busy === `${c.id}:sync` ? "Syncing…" : "Sync now"}</button>
                {canAdmin && <button type="button" className="cs-btn" onClick={() => setDrawer({ kind: "edit", conn: c })}><LuPencil aria-hidden="true" /> Edit</button>}
                {canAdmin && <button type="button" className="cs-btn cs-btn-danger" onClick={() => remove(c)}><LuTrash2 aria-hidden="true" /> Delete</button>}
              </div></td></tr>)}</tbody></table></div>)}
      </section>
      {conn && (
        <>
          <div className="id-kpis">
            <Kpi title="Tenant" value={<span className="id-kpi-small">{k.tenant}</span>}><Pill cls={k.state === "ok" ? "wo-ok" : k.state === "error" ? "wo-bad" : "wo-warn"}>{k.state === "ok" ? "connected" : k.state}</Pill> sync {k.sync_minutes} min · Graph app registration{k.last_sync ? ` · last ${hhmm(k.last_sync)}` : ""}</Kpi>
            <Kpi title={`Risky sign-ins, ${hours} h`} value={n(k.risky_signins)} tone={k.risky_signins ? "bad" : ""}>{Object.entries(k.risk_by_type || {}).map(([t, c]) => `${c} "${t.replace(/([A-Z])/g, " $1").toLowerCase().trim()}"`).join(" · ") || `${n(k.signins)} sign-ins, ${n(k.signins_failed)} failed`}</Kpi>
            <Kpi title="Global admins" value={n(k.global_admins)} tone={k.global_admins_added ? "warn" : ""}>{k.global_admins_added ? <span className="id-bad">+{k.global_admins_added} since last sync</span> : "no change since last sync"}{k.mfa_readable ? ` · ${n(k.global_admins_without_mfa)} without MFA` : " · MFA registration not readable"}{k.pim_eligible ? ` · ${k.pim_eligible} PIM eligible` : ""}</Kpi>
            <Kpi title="Legacy auth sign-ins" value={n(k.legacy_signins)} tone={k.legacy_signins ? "warn" : ""}>{k.legacy_signins ? `${(k.legacy_apps || []).join(" / ")} from ${k.legacy_accounts} account(s)` : "none — keep the Conditional Access block"}</Kpi>
          </div>
          <div className="id-grid2">
            <section className="cs-card" aria-labelledby="id-eal"><h2 id="id-eal">Alerts</h2>
              <AlertsTable alerts={ov.alerts} empty="No Entra alert in the window." actions={(a) => <button type="button" className="cs-btn" onClick={() => openUser((a.entity || "").split(":").pop())}>Trace</button>} /></section>
            <section className="cs-card" aria-labelledby="id-roles"><h2 id="id-roles">Directory roles</h2>
              {!inv ? <p className="cs-sub">No inventory yet — press Sync now.</p> : (
                <>
                  <div className="cs-table-wrap"><table className="cs-table"><thead><tr><th>Role</th><th>Members</th><th>Change since last sync</th></tr></thead>
                    <tbody>{(inv.roles || []).map((r) => <tr key={r.name}><td>{r.name}{r.eligible?.length ? <div className="cs-sub">PIM eligible: {r.eligible.join(", ")}</div> : null}</td>
                      <td>{r.members.length}<div className="cs-sub">{r.members.slice(0, 6).map((m) => <React.Fragment key={m.id || m.upn}><button type="button" className="id-link" onClick={() => openUser(m.upn || m.name)}>{(m.upn || m.name || "").split("@")[0]}</button>{m.mfa_registered === false ? <span className="id-bad"> (no MFA)</span> : null}{" "}</React.Fragment>)}{r.members.length > 6 ? "…" : ""}</div></td>
                      <td>{r.added.map((m) => <Pill key={m} cls="wo-bad">+ {m.split("@")[0]}</Pill>)}{r.removed.map((m) => <Pill key={m} cls="wo-ok">− {m.split("@")[0]}</Pill>)}{!r.added.length && !r.removed.length && <span className="cs-sub">none</span>}</td></tr>)}</tbody></table></div>
                  <h3 className="id-h3">Risky users ({(inv.risky_users || []).length})</h3>
                  {(inv.risky_users || []).length ? <ul className="id-objlist">{inv.risky_users.map((u) => <li key={u.id}><button type="button" className="id-link" onClick={() => openUser(u.userPrincipalName)}>{u.userPrincipalName}</button> <Pill cls={u.riskLevel === "high" ? "wo-bad" : "wo-warn"}>{u.riskLevel} · {u.riskState}</Pill></li>)}</ul> : <p className="cs-sub">none{inv.errors?.risky_users ? ` (${inv.errors.risky_users})` : ""}</p>}
                  <h3 className="id-h3">Conditional Access policies ({n(k.ca_policies)}, {n(k.ca_enabled)} enabled)</h3>
                  {(inv.ca_policies || []).length ? <ul className="id-objlist">{inv.ca_policies.map((p) => <li key={p.id}>{p.name} <Pill cls={p.state === "enabled" ? "wo-ok" : ""}>{p.state}</Pill> <span className="cs-sub">modified {when(p.modified)}{(inv.diff?.ca_policies?.changed || []).includes(p.name) ? " · changed since last sync" : ""}</span></li>)}</ul>
                    : <p className="cs-sub">{inv.errors?.ca_policies ? `not readable: ${inv.errors.ca_policies}` : "none"}</p>}
                  {Object.keys(inv.errors || {}).length ? <p className="cs-sub">Sync notes: {Object.entries(inv.errors).map(([a, b]) => `${a}: ${String(b).slice(0, 100)}`).join(" · ")}</p> : null}
                </>)}
            </section>
          </div>
          <Signins cid={conn.id} hours={hours} param={param} f={f} setF={setF} openUser={openUser} />
        </>)}
      {drawer?.kind === "add" && <ConnectorEditor permissions={perms} onSaved={done} onClose={() => setDrawer(null)} />}
      {drawer?.kind === "edit" && <ConnectorEditor conn={drawer.conn} permissions={perms} onSaved={done} onClose={() => setDrawer(null)} />}
    </>
  );
}
