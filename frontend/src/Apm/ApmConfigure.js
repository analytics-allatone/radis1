import React, { useCallback, useEffect, useState } from "react";
import { LuHistory, LuUndo2, LuWand } from "react-icons/lu";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import { fmtWhen } from "./apmFormat";
import { WlsDomainSetup } from "./ApmWlsDomain";

const STATUS_BADGE = {
  applied: ["applied + reloaded", "cs-badge-success"], applied_not_reloaded: ["applied · not reloaded", "cs-badge-warning"],
  applied_restart_required: ["applied · restart required", "cs-badge-warning"], failed_restored: ["test failed · backup restored", "cs-badge-danger"],
  rolled_back: ["rolled back", ""], failed: ["failed", "cs-badge-danger"], no_change: ["nothing to change", ""],
};

export const errText = (e) => e?.response?.data?.detail || e?.response?.data?.message || e?.message || String(e);

/** Unified diff with +/- lines coloured. */
export function Diff({ diff }) {
  if (!diff) return <div className="cs-empty">No change needed — the file already holds the settings.</div>;
  return (
    <pre className="apm-diff" aria-label="Configuration diff">
      {diff.split("\n").map((ln, i) => (
        <span key={i} className={ln.startsWith("+") && !ln.startsWith("+++") ? "add" : ln.startsWith("-") && !ln.startsWith("---") ? "del"
          : ln.startsWith("@@") ? "hunk" : ""}>{ln}{"\n"}</span>
      ))}
    </pre>
  );
}

/** v9.9.0 - the IIS sites of the machine: what each one logs now. */
function IisSites({ rows }) {
  const sites = (rows || []).filter((r) => r.kind === "site");
  if (!sites.length) return null;
  return (
    <div className="cs-table-wrap">
      <table className="cs-table apm-wls-comps">
        <caption className="cs-sub">The sites of this IIS and what each one logs now</caption>
        <thead><tr><th scope="col">Site</th><th scope="col">Log</th></tr></thead>
        <tbody>{sites.map((r) => (
          <tr key={r.name}>
            <th scope="row">{r.name}<div className="cs-sub">{(r.bindings || []).join(", ") || `site ${r.id}`}</div></th>
            <td>{r.ok ? <span className="cs-badge cs-badge-success">request time logged</span>
              : <span className="cs-badge cs-badge-warning">{!r.enabled ? "logging off" : r.format !== "W3C" ? `${r.format} format` : "no request time"}</span>}
              {r.request_id && <> <span className="cs-badge cs-badge-success">request id</span></>}
              <div className="cs-sub apm-wrap">{r.fields}{r.inherits ? " (from the server defaults)" : ""}</div>
              <div className="cs-sub apm-mono apm-wrap">{r.folder}</div></td>
          </tr>))}</tbody>
      </table>
    </div>
  );
}

/** What the agent found on the machine: the binary, its version, running or not. */
function Detected({ d }) {
  if (!d || !Object.keys(d).length) return null;
  const bits = [d.ctl || d.exe, d.version && `version ${d.version}`, d.running === true ? "running" : d.running === false ? "not running now" : null]
    .filter(Boolean);
  return bits.length ? <><dt>Found</dt><dd>{bits.join(" · ")}</dd></> : null;
}

/**
 * APM → Setup → "Configure now": asks the agent for the exact diff first (nothing written), then
 * Apply backs every changed file up, writes, tests and (when ticked) reloads; Cancel closes.
 * v9.5.2: the File box holds the main configuration file the agent found (Linux, Windows or Unix
 * path); type another one and press Check again when the agent found none or the wrong one.
 */
export function ConfigureNow({ c, onDone, label = "Configure now" }) {
  const cfg = c.configure;
  const [open, setOpen] = useState(false);
  const [preview, setPreview] = useState(null);
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(false);
  const [reload, setReload] = useState(false);
  const [result, setResult] = useState(null);
  const [file, setFile] = useState("");
  const [checked, setChecked] = useState("");          // the file the diff on screen was made for
  const [rid, setRid] = useState(false);               // v9.9.0, IIS: also log the X-Request-ID header
  const iis = cfg?.component === "iis";
  const body = { agent_name: cfg?.agent_name, component: cfg?.component, service_name: cfg?.service_name || undefined };
  const fileId = `apm-cfg-file-${String(c.id || cfg?.component || "x").replace(/[^a-z0-9]+/gi, "-")}`;

  const check = async (f, withRid = rid) => {
    const want = (f || "").trim();
    setPreview(null); setResult(null); setErr(null); setBusy(true);
    try {
      const r = await api.post("/apm/configure", { ...body, action: "preview", file: want || undefined, ...(iis ? { request_id: withRid } : {}) }, { skipGlobalLoader: true });
      const d = r.data?.data;
      setPreview(d);
      const found = d?.main || d?.file || want;
      setFile(found || ""); setChecked(found || "");
    } catch (e) { setErr(errText(e)); }
    setBusy(false);
  };
  const start = () => { setOpen(true); setFile(cfg?.file || ""); setChecked(""); check(cfg?.file || ""); };
  const apply = async () => {
    setBusy(true); setErr(null);
    try {
      const r = await api.post("/apm/configure", { ...body, action: "apply", reload: iis ? true : reload, file: checked || undefined,
        ...(iis ? { request_id: rid } : {}) }, { skipGlobalLoader: true });
      setResult(r.data?.data);
      if (onDone) onDone(r.data?.data);
    } catch (e) { setErr(errText(e)); }
    setBusy(false);
  };
  if (!cfg?.supported) return null;
  if (cfg.component === "wls_domain") {              // v9.6.8: a whole WebLogic domain, with the WebLogic sign-in
    return <WlsDomainSetup agent={cfg.agent_name} service={cfg.service_name} title={c.title} onDone={onDone} />;
  }
  const close = () => setOpen(false);
  const noFile = cfg.component === "oracle" || iis;   // Oracle: nothing is written; IIS: its one configuration file is found by itself
  const dirty = file.trim() !== checked;
  const others = (preview?.files || []).map((f) => f.file).filter((f) => f && f !== (preview.main || preview.file));
  const cands = (preview?.candidates || []).filter((f) => f !== checked);
  return (
    <>
      <button type="button" className="cs-btn cs-btn-primary apm-configure-btn" onClick={start}>
        <LuWand aria-hidden="true" /> {label}
      </button>
      {open && (
        <Drawer onClose={close} width="xl" title={`Configure ${c.title}`} className="apm-configure-drawer"
          subtitle={cfg.what}
          footer={result ? null : (
            <>
              {iis ? <span className="cs-sub">IIS applies it at once - nothing is restarted</span> : (
                <label className="apm-check"><input type="checkbox" checked={reload} onChange={(e) => setReload(e.target.checked)} disabled={busy} />
                  {" "}reload now{cfg.needs_restart ? " (settings that need a restart are only written)" : ""}</label>)}
              <button type="button" className="cs-btn cs-btn-primary" onClick={apply}
                disabled={busy || dirty || !preview || preview.no_change || !preview.file || preview.success === false}>
                {busy ? "Working…" : "Apply"}</button>
              <button type="button" className="cs-btn" onClick={close} disabled={busy}>Cancel</button>
            </>)}>
          {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
          {!result && !noFile && (
            <form className="cs-field apm-cfg-file" onSubmit={(e) => { e.preventDefault(); check(file); }}>
              <label htmlFor={fileId}>Main configuration file on {cfg.agent_name}</label>
              <div className="apm-cfg-file-row">
                <input id={fileId} value={file} onChange={(e) => setFile(e.target.value)} disabled={busy} spellCheck={false}
                  autoComplete="off" placeholder="found by the agent - or type the path" />
                <button type="submit" className="cs-btn" disabled={busy}>{busy && !preview ? "Checking…" : "Check again"}</button>
              </div>
              <span className="cs-sub">The path on the agent's machine. Leave it empty to let the agent look for it
                {cfg.file_example ? ` (for example ${cfg.file_example})` : ""}.{dirty && preview ? " Press Check again to see the change for this file." : ""}</span>
              {cands.length > 0 && (
                <div className="apm-cfg-cands" role="group" aria-label="Files the agent found">
                  <span className="cs-sub">The agent also found:</span>
                  {cands.slice(0, 6).map((f) => <button type="button" key={f} className="apm-mini-btn" disabled={busy}
                    onClick={() => { setFile(f); check(f); }}>{f}</button>)}
                </div>)}
            </form>)}
          {busy && !preview && !result && <div className="cs-sub">Asking the agent {cfg.agent_name} for the configuration file and the diff…</div>}
          {preview && !result && (
            <>
              {preview.success === false && <div className="cs-msg cs-msg-err" role="alert">{preview.error}{preview.hint ? ` — ${preview.hint}` : ""}</div>}
              <dl className="apm-kv">
                <dt>File</dt><dd className="apm-mono">{preview.file || "—"}</dd>
                {others.length > 0 && <><dt>Also changed</dt><dd className="apm-mono">{others.join("\n")}</dd></>}
                <Detected d={preview.detected} />
                <dt>Backup</dt><dd>{iis ? "an IIS restore point (appcmd add backup guardlynx-apm-<timestamp>) and the earlier values, kept for Rollback" : preview.file ? (others.length ? "every changed file is copied to <file>.guardlynx-<timestamp>.bak before any change"
                  : `${preview.file}.guardlynx-<timestamp>.bak (written before any change)`) : "—"}</dd>
                {cfg.component === "oracle" && preview.checks && (<><dt>Grants</dt><dd>{Object.entries(preview.checks).map(([k, v]) => `${k}: ${v}`).join(" · ")}</dd></>)}
              </dl>
              {preview.grants_missing?.length > 0 && <pre className="apm-code">{preview.grants_missing.join("\n")}</pre>}
              {iis && <IisSites rows={preview.components} />}
              {iis && preview.success !== false && (
                <label className="apm-check apm-iis-rid"><input type="checkbox" checked={rid} disabled={busy}
                  onChange={(e) => { setRid(e.target.checked); check(checked, e.target.checked); }} />
                  {" "}also log the X-Request-ID header (joins IIS requests to the WAF gateway; needs IIS 8.5 or newer - the log files are then named u_ex&lt;date&gt;_x.log)</label>)}
              {(preview.notes || []).length > 0 && <ul className="apm-notes">{preview.notes.map((n) => <li key={n}>{n}</li>)}</ul>}
              {cfg.component !== "oracle" && preview.success !== false && <Diff diff={preview.diff} />}
              {iis ? <p className="cs-sub">Apply makes the IIS restore point, then sets exactly these values with appcmd.exe. A refused step puts back
                what was already changed. Every change is listed in the history below with a Rollback button.</p>
                : <p className="cs-sub">Apply writes exactly this diff after taking the backup, runs the syntax test (a failed test restores the
                  backup at once) and reloads only when “reload now” is ticked. Every change is listed in the history below with a Rollback button.</p>}
            </>
          )}
          {result && (
            <div>
              <div className={`cs-msg ${result.success ? "cs-msg-ok" : "cs-msg-err"}`} role="status">
                {result.success ? `Applied to ${result.file}${(result.files || []).length > 1 ? ` and ${result.files.length - 1} more file(s)` : ""}`
                  : `Not applied: ${result.error || "failed"}`}
                {result.hint ? ` — ${result.hint}` : ""}
              </div>
              <dl className="apm-kv">
                <dt>Status</dt><dd>{(STATUS_BADGE[result.status] || [result.status])[0]}</dd>
                {(result.files || []).length > 1
                  ? <><dt>Backups</dt><dd className="apm-mono">{result.files.map((f) => f.backup_path).filter(Boolean).join("\n") || "—"}</dd></>
                  : result.backup_path && <><dt>Backup</dt><dd className="apm-mono">{result.backup_path}</dd></>}
                {result.tested && <><dt>{iis ? "Check" : "Syntax test"}</dt><dd>{result.tested.ok ? "ok" : "FAILED"} — <span className="apm-mono">{String(result.tested.output || "").slice(0, 400)}</span></dd></>}
                {result.reload_output != null && <><dt>Reload</dt><dd className="apm-mono">{typeof result.reload_output === "string" ? result.reload_output : JSON.stringify(result.reload_output)}</dd></>}
                {result.restart_required && <><dt>Restart</dt><dd>required — the service reads this setting at start</dd></>}
              </dl>
              <button type="button" className="cs-btn" onClick={close}>Close</button>
            </div>
          )}
        </Drawer>
      )}
    </>
  );
}

/**
 * APM → Setup → "Configure another server" (v9.5.2): a web or app server that no agent has reported
 * yet (Tomcat, a stopped server, an unusual install path) - pick the agent and the server, then the
 * same preview / Apply window as Configure now.
 */
export function ConfigureOther({ agents, servers, agent, onDone }) {
  const [a, setA] = useState(agent || "");
  const [comp, setComp] = useState("");
  useEffect(() => { if (agent) setA(agent); }, [agent]);
  const srv = (servers || []).find((s) => s.component === comp);
  if (!(agents || []).length || !(servers || []).length) return null;
  return (
    <div className="cs-card" id="setup-configure-other">
      <h2><span><LuWand aria-hidden="true" /> Configure another server</span>
        <small>a web or app server that is not listed above — any agent, Linux, Windows or Unix</small></h2>
      <div className="apm-cfg-other">
        <div className="cs-field"><label htmlFor="apm-cfg-agent">Agent (the machine the server runs on)</label>
          <select id="apm-cfg-agent" value={a} onChange={(e) => setA(e.target.value)}>
            <option value="">— pick an agent —</option>
            {agents.map((n) => <option key={n} value={n}>{n}</option>)}</select></div>
        <div className="cs-field"><label htmlFor="apm-cfg-server">Server</label>
          <select id="apm-cfg-server" value={comp} onChange={(e) => setComp(e.target.value)}>
            <option value="">— pick a server —</option>
            {servers.map((s) => <option key={s.component} value={s.component}>{s.label}</option>)}</select></div>
        <div className="apm-cfg-other-go">
          {a && srv
            ? <ConfigureNow key={`${a}|${comp}`} label="Find and configure" onDone={onDone}
                c={{ id: `other-${a}-${comp}`, title: `${srv.label} · ${a}`,
                  configure: { supported: true, component: comp, agent_name: a, what: srv.what, needs_restart: srv.needs_restart, file_example: srv.file_example } }} />
            : <button type="button" className="cs-btn cs-btn-primary" disabled><LuWand aria-hidden="true" /> Find and configure</button>}
        </div>
      </div>
      <p className="cs-sub">{srv ? `${srv.what}. ` : ""}The agent looks for the running server and its configuration file, shows the exact change first
        and backs every file up before writing. gunicorn and Node.js have no server configuration file: use the reference steps below.</p>
    </div>
  );
}

/** The change log with Rollback (in-page confirm). */
export function ConfigureHistory({ agent, tick }) {
  const [rows, setRows] = useState(null);
  const [err, setErr] = useState(null);
  const [confirm, setConfirm] = useState(null);     // change id
  const [reload, setReload] = useState(false);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState(null);
  const [adminUser, setAdminUser] = useState("");     // v9.6.8: a WebLogic domain change is put back by an administrator
  const [adminPw, setAdminPw] = useState("");
  const load = useCallback(() => api.get("/apm/configure/changes", { params: agent ? { agent } : {}, skipGlobalLoader: true })
    .then((r) => { setRows(r.data?.data?.changes || []); setErr(null); })
    .catch((e) => setErr(errText(e))), [agent]);
  useEffect(() => { load(); }, [load, tick]);
  const rollback = async (id) => {
    setBusy(true); setMsg(null);
    try {
      const r = await api.post(`/apm/configure/changes/${id}/rollback`,
        { reload, ...(adminUser.trim() ? { admin_user: adminUser.trim(), admin_password: adminPw } : {}) }, { skipGlobalLoader: true });
      const d = r.data?.data;
      setMsg(d?.success ? (d.component === "wls_domain" ? "The earlier access-log settings of the WebLogic domain were put back."
        : `Restored ${d.backup_path} over ${d.file}`) : `Rollback failed: ${d?.error || "unknown"}${d?.hint ? ` - ${d.hint}` : ""}`);
      if (d?.success || !d?.needs_admin) { setConfirm(null); setAdminPw(""); }
      load();
    } catch (e) { setMsg(`Rollback failed: ${errText(e)}`); }
    setBusy(false);
  };
  return (
    <div className="cs-card" id="setup-changes">
      <h2><span><LuHistory aria-hidden="true" /> Configuration changes</span><small>every one-click change, its backup and whether it can be rolled back</small></h2>
      {err && <div className="cs-msg cs-msg-err">{err}</div>}
      {msg && <div className="cs-msg" role="status">{msg}</div>}
      {rows && rows.length === 0 && <div className="cs-empty">No configuration change made from here yet. Use “Configure now” on a component above; the agent backs the file up before writing.</div>}
      {rows?.length > 0 && (
        <div className="cs-table-wrap"><table className="cs-table apm-changes">
          <thead><tr><th>When</th><th>Agent · component</th><th>File</th><th>Status</th><th>By</th><th /></tr></thead>
          <tbody>{rows.map((r) => {
            const [lbl, cls] = STATUS_BADGE[r.status] || [r.status, ""];
            return (
              <React.Fragment key={r.id}>
                <tr>
                  <td>{fmtWhen(r.created_at)}</td>
                  <td>{r.agent_name}<div className="cs-sub">{r.component}{r.service_name ? ` · ${r.service_name}` : ""}</div></td>
                  <td className="apm-mono apm-wrap">{r.file || "—"}{(r.files || []).length > 1 && <div className="cs-sub">+ {r.files.length - 1} more file(s): {r.files.map((f) => f.file).filter((f) => f !== r.file).join(", ")}</div>}
                    {r.backup_path && <div className="cs-sub">backup {r.backup_path}</div>}</td>
                  <td><span className={`cs-badge ${cls}`}>{lbl}</span>{r.error && <div className="cs-sub apm-bad">{r.error}</div>}
                    {r.rolled_back_at && <div className="cs-sub">rolled back {fmtWhen(r.rolled_back_at)} by {r.rolled_back_by}</div>}</td>
                  <td>{r.applied_by || "—"}</td>
                  <td>
                    {r.rollback_available && confirm !== r.id && (
                      <button type="button" className="cs-btn cs-btn-danger" onClick={() => setConfirm(r.id)} disabled={busy}><LuUndo2 aria-hidden="true" /> Rollback</button>)}
                    {r.diff && <details><summary className="cs-sub">diff</summary><Diff diff={r.diff} /></details>}
                  </td>
                </tr>
                {confirm === r.id && (
                  <tr className="apm-confirm-row"><td colSpan={6}>
                    {r.component === "wls_domain" ? (
                      <>
                        <b>Put the earlier settings back?</b> Every WebLogic server of the domain gets its earlier access-log format through
                        the Administration Server, and the Oracle HTTP Server files are restored from their backups.
                        <span className="apm-wls-admin-row">
                          <span className="cs-field"><label htmlFor={`rb-u-${r.id}`}>WebLogic administrator (only when the saved sign-in may not change the domain)</label>
                            <input id={`rb-u-${r.id}`} value={adminUser} onChange={(e) => setAdminUser(e.target.value)} autoComplete="off" spellCheck={false} /></span>
                          <span className="cs-field"><label htmlFor={`rb-p-${r.id}`}>Password</label>
                            <input id={`rb-p-${r.id}`} type="password" value={adminPw} onChange={(e) => setAdminPw(e.target.value)} autoComplete="new-password" /></span>
                        </span>
                      </>
                    ) : (
                      <><b>Restore the backup?</b> {r.backup_path} is copied back over {r.file}; the current file is kept as
                        {" "}<span className="apm-mono">{r.file}.guardlynx-&lt;timestamp&gt;.rollback.bak</span>.</>
                    )}
                    <label className="apm-check"><input type="checkbox" checked={reload} onChange={(e) => setReload(e.target.checked)} /> reload now</label>
                    <button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={() => rollback(r.id)}>{busy ? "Restoring…" : "Restore backup"}</button>
                    <button type="button" className="cs-btn" disabled={busy} onClick={() => setConfirm(null)}>Cancel</button>
                  </td></tr>
                )}
              </React.Fragment>
            );
          })}</tbody>
        </table></div>
      )}
    </div>
  );
}
