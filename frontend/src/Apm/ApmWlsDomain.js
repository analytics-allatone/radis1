import React, { useState } from "react";
import { LuWand } from "react-icons/lu";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import { Diff, errText } from "./ApmConfigure";

const STATUS_TEXT = {
  applied: "applied", applied_not_reloaded: "applied - Oracle HTTP Server not reloaded yet",
  applied_restart_required: "applied - some servers must restart", failed: "failed", no_change: "nothing to change",
};

/** One row per server / system component of the domain: what its access log holds now. */
function Components({ rows, pick }) {
  if (!(rows || []).length) return null;
  const box = (r) => {
    if (!pick) return null;
    const isOhs = r.kind !== "server" && String(r.type || "").toUpperCase() === "OHS";
    const can = r.kind === "server" ? !r.ok : (isOhs && pick.ohsPending);
    if (!can) return <span className="cs-sub">{r.kind === "server" ? "already set" : (isOhs ? "nothing to change here" : "")}</span>;
    const on = r.kind === "server" ? pick.servers.has(r.name) : pick.ohs;
    return (
      <label className="apm-check"><input type="checkbox" checked={on} disabled={pick.busy}
        onChange={(e) => (r.kind === "server" ? pick.toggle(r.name, e.target.checked) : pick.setOhs(e.target.checked))} />
        {" "}change {r.name} in this step</label>);
  };
  return (
    <div className="cs-table-wrap">
      <table className="cs-table apm-wls-comps">
        <caption className="cs-sub">What the Administration Server reports for this domain</caption>
        <thead><tr><th scope="col">Component</th><th scope="col">Access log</th></tr></thead>
        <tbody>{rows.map((r) => (
          <tr key={`${r.kind}-${r.name}`}>
            <th scope="row">{r.name}<div className="cs-sub">{r.kind === "server" ? `WebLogic server${r.port ? ` - port ${r.port}` : ""}` : (r.type || "system component")}{r.state ? ` - ${r.state}` : ""}</div></th>
            <td>{r.kind !== "server" ? <span className="cs-sub">{String(r.type || "").toUpperCase() === "OHS" ? "set up through its configuration files (below)" : "not an HTTP server"}</span>
              : r.ok ? <span className="cs-badge cs-badge-success">request time logged</span>
                : <><span className="cs-badge cs-badge-warning">no request time</span><div className="cs-sub">format {r.format || "common"}</div></>}
              {pick && <div className="apm-wls-pick">{box(r)}</div>}</td>
          </tr>))}</tbody>
      </table>
    </div>
  );
}

/**
 * v9.6.8 - APM for a whole WebLogic domain with the WebLogic sign-in: the agent asks the Administration Server
 * for every server (AdminServer, WLS_FORMS, WLS_REPORTS, ...) and system component, shows what would change
 * (nothing is written), then Apply sets the access log of every server in one edit session and changes Oracle
 * HTTP Server on the same machine. A user that may only read is asked for an administrator once (not stored).
 */
export function WlsDomainSetup({ agent, service, title, onDone, label = "Set up APM for this domain", className = "cs-btn cs-btn-primary apm-configure-btn" }) {
  const [open, setOpen] = useState(false);
  const [preview, setPreview] = useState(null);
  const [result, setResult] = useState(null);
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(false);
  const [reload, setReload] = useState(true);
  const [needAdmin, setNeedAdmin] = useState(false);
  const [adminUser, setAdminUser] = useState("");
  const [adminPw, setAdminPw] = useState("");
  const [servers, setServers] = useState(new Set());     // v9.6.9: what this step changes
  const [ohs, setOhs] = useState(true);
  const id = `wls-${String(agent || "x").replace(/[^a-z0-9]+/gi, "-")}`;
  const body = () => ({ agent_name: agent, component: "wls_domain", service_name: service || undefined,
    ...(adminUser.trim() ? { admin_user: adminUser.trim(), admin_password: adminPw } : {}) });

  const check = async () => {
    setPreview(null); setResult(null); setErr(null); setBusy(true);
    try {
      const r = await api.post("/apm/configure", { ...body(), action: "preview" }, { skipGlobalLoader: true });
      const d = r.data?.data;
      setPreview(d);
      setServers(new Set((d?.components || []).filter((c) => c.kind === "server" && !c.ok).map((c) => c.name)));
      setOhs(true);
      if (d?.needs_admin) setNeedAdmin(true);
    } catch (e) { setErr(errText(e)); }
    setBusy(false);
  };
  const start = () => { setOpen(true); setNeedAdmin(false); setAdminUser(""); setAdminPw(""); check(); };
  const close = () => { setOpen(false); setAdminPw(""); };
  const apply = async () => {
    setBusy(true); setErr(null);
    try {
      const r = await api.post("/apm/configure", { ...body(), action: "apply", reload: reload && ohsOn,
        ...(picked === todo ? {} : { servers: Array.from(servers), ohs: ohsOn }) },      // everything ticked = the whole domain, as in 9.6.8
        { skipGlobalLoader: true });
      const d = r.data?.data;
      if (d?.needs_admin && !d?.success) { setNeedAdmin(true); setErr(`${d.error}${d.hint ? ` - ${d.hint}` : ""}`); }
      else { setResult(d); setAdminPw(""); if (onDone) onDone(d); }
    } catch (e) { setErr(errText(e)); }
    setBusy(false);
  };
  const hasOhs = !!(preview?.ohs && preview.ohs.success && !preview.ohs.no_change);
  const ohsOn = hasOhs && ohs;
  const todo = (preview?.components || []).filter((c) => c.kind === "server" && !c.ok).length + (hasOhs ? 1 : 0);
  const picked = servers.size + (ohsOn ? 1 : 0);
  const canApply = preview && preview.success !== false && !preview.no_change && picked > 0 && (!needAdmin || (adminUser.trim() && adminPw));
  const pick = { servers, ohs, ohsPending: hasOhs, busy, setOhs,
    toggle: (name, on) => setServers((cur) => { const n = new Set(cur); if (on) n.add(name); else n.delete(name); return n; }) };
  const applyLabel = picked === todo ? "Apply to the whole domain" : `Apply to ${picked} of ${todo} selected`;
  return (
    <>
      <button type="button" className={className} onClick={start}><LuWand aria-hidden="true" /> {label}</button>
      {open && (
        <Drawer onClose={close} width="xl" title={`APM for the WebLogic domain${title ? ` - ${title}` : ""}`} className="apm-configure-drawer"
          subtitle={`Agent ${agent}${service ? ` - WebLogic sign-in ${service}` : ""}`}
          footer={result ? null : (
            <>
              {ohsOn && (
                <label className="apm-check"><input type="checkbox" checked={reload} onChange={(e) => setReload(e.target.checked)} disabled={busy} />
                  {" "}reload Oracle HTTP Server gracefully after the change</label>)}
              <button type="button" className="cs-btn cs-btn-primary" onClick={apply} disabled={busy || !canApply}>{busy ? "Working..." : applyLabel}</button>
              <button type="button" className="cs-btn" onClick={close} disabled={busy}>Cancel</button>
            </>)}>
          {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
          {busy && !preview && !result && <div className="cs-sub" role="status">Asking the agent {agent} to read the domain from the Administration Server...</div>}
          {preview && !result && (
            <>
              {preview.success === false && (
                <div className="cs-msg cs-msg-err" role="alert">{preview.error}{preview.hint ? ` - ${preview.hint}` : ""}</div>)}
              {preview.success !== false && (
                <dl className="apm-kv">
                  <dt>Domain</dt><dd>{preview.domain || "-"}</dd>
                  <dt>Administration Server</dt><dd>{preview.url}</dd>
                  <dt>Signed in as</dt><dd>{preview.user || "-"}</dd>
                </dl>)}
              <Components rows={preview.components} pick={preview.success !== false && !preview.no_change ? pick : null} />
              {preview.success !== false && !preview.no_change && (
                <p className="cs-sub">Untick what should wait: you can change one server now, check it, and come back for the rest. Each step is
                  listed under Configuration changes with its own Rollback.</p>)}
              {(preview.notes || []).length > 0 && <ul className="apm-notes">{preview.notes.map((n) => <li key={n}>{n}</li>)}</ul>}
              {preview.success !== false && (preview.restart_servers || []).length > 0 && (
                <div className="cs-msg" role="status">WebLogic says these servers must restart before their new log format is written: <b>{preview.restart_servers.join(", ")}</b>.</div>)}
              {preview.success !== false && !preview.no_change && <Diff diff={preview.diff} />}
              {preview.success !== false && preview.no_change && <div className="cs-empty">Every server of this domain already logs the request time. Nothing to change.</div>}
              {needAdmin && (
                <fieldset className="apm-wls-admin">
                  <legend>WebLogic administrator, for this change only</legend>
                  <p className="cs-sub">The saved sign-in may read the domain but not change it. Enter a user in the group Administrators.
                    It is sent to the agent for this change and is not stored anywhere.</p>
                  <div className="apm-wls-admin-row">
                    <div className="cs-field"><label htmlFor={`${id}-u`}>Administrator user</label>
                      <input id={`${id}-u`} value={adminUser} onChange={(e) => setAdminUser(e.target.value)} autoComplete="off" spellCheck={false} disabled={busy} placeholder="weblogic" /></div>
                    <div className="cs-field"><label htmlFor={`${id}-p`}>Password</label>
                      <input id={`${id}-p`} type="password" value={adminPw} onChange={(e) => setAdminPw(e.target.value)} autoComplete="new-password" disabled={busy} /></div>
                  </div>
                </fieldset>)}
              {preview.success !== false && !preview.no_change && !needAdmin && (
                <p className="cs-sub">Apply changes every server in one WebLogic edit session and activates it; a failure cancels the session.
                  No server is restarted. The earlier settings are kept on the agent, and the change is listed under Configuration changes with a Rollback button.
                  {" "}<button type="button" className="apm-mini-btn" onClick={() => setNeedAdmin(true)}>Use another WebLogic user for this change</button></p>)}
            </>
          )}
          {result && (
            <div>
              <div className={`cs-msg ${result.success ? "cs-msg-ok" : "cs-msg-err"}`} role="status">
                {result.success ? ((result.left || []).length ? `This step was applied. Still to do: ${result.left.join(", ")}.` : `The domain ${result.domain || ""} was set up.`)
                  : `Not applied: ${result.error || "failed"}`}
                {result.success && result.error ? ` ${result.error}` : ""}{result.hint ? ` - ${result.hint}` : ""}
              </div>
              <dl className="apm-kv">
                <dt>Status</dt><dd>{STATUS_TEXT[result.status] || result.status}</dd>
                {result.tested && <><dt>Checked</dt><dd>{result.tested.ok ? "ok" : "NOT OK"} - {String(result.tested.output || "").slice(0, 400)}</dd></>}
                {(result.restart_servers || []).length > 0 && <><dt>Restart needed</dt><dd>{result.restart_servers.join(", ")} - RADIS does not restart servers</dd></>}
                {result.ohs && <><dt>Oracle HTTP Server</dt><dd>{result.ohs.success === false ? `not changed: ${result.ohs.error}` : `${result.ohs.file || "changed"}${result.reloaded ? " - reloaded" : " - not reloaded yet"}`}</dd></>}
                {result.backup_path && <><dt>Earlier settings</dt><dd>{result.backup_path}</dd></>}
              </dl>
              <Components rows={result.components} />
              {(result.notes || []).length > 0 && <ul className="apm-notes">{result.notes.map((n) => <li key={n}>{n}</li>)}</ul>}
              {result.success && (result.left || []).length > 0 && (
                <button type="button" className="cs-btn cs-btn-primary" onClick={check} disabled={busy}>Next step: choose from what is left</button>)}
              {" "}<button type="button" className="cs-btn" onClick={close}>Close</button>
            </div>
          )}
        </Drawer>
      )}
    </>
  );
}

export default WlsDomainSetup;
