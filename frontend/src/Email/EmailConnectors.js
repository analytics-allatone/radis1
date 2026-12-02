import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { LuPlus, LuX, LuRefreshCw, LuPlugZap, LuCopy } from "react-icons/lu";

import api from "../api/api";
import { KIND_LABEL, connectorHealth, fmtWhen, isDirty, relTime, splitList } from "./emailHelpers";
import Drawer from "../components/Drawer/Drawer";

const errText = (e) => {
  const d = e?.response?.data?.detail;
  if (Array.isArray(d)) return d.map((x) => x.msg).join("; ");
  return d || e?.message || "request failed";
};

const BLANK = {
  m365: { tenant_id: "", client_id: "", mailboxes: "", all_users: false, initial_lookback_hours: 24, apply_actions: true, quarantine_folder: "" },
  gmail: { admin_email: "", mailboxes: "", all_users: false, domain: "", initial_lookback_hours: 24, apply_actions: true },
  mailserver: { flavor: "postfix", server_ips: "", ssh_host: "", ssh_user: "", ssh_port: 22, use_sudo: false },
};

/** API connector → editable draft (lists as text, secrets blank = keep). */
export function toDraft(c, kind) {
  const k = c?.kind || kind;
  const cfg = { ...BLANK[k], ...(c?.config || {}) };
  if (Array.isArray(cfg.mailboxes)) cfg.mailboxes = cfg.mailboxes.join("\n");
  if (Array.isArray(cfg.server_ips)) cfg.server_ips = cfg.server_ips.join(", ");
  return { name: c?.name || "", kind: k, enabled: c ? !!c.enabled : true, poll_seconds: c?.poll_seconds || 120, config: cfg, secrets: {} };
}

/** Draft → API body. Blank secrets are left out so the stored ones are kept. */
export function toBody(d) {
  const config = { ...d.config };
  if ("mailboxes" in config) config.mailboxes = splitList(config.mailboxes);
  if ("server_ips" in config) config.server_ips = splitList(config.server_ips);
  Object.keys(config).forEach((k) => { if (config[k] === "") delete config[k]; });
  const secrets = {};
  Object.entries(d.secrets || {}).forEach(([k, v]) => { if (v && String(v).trim()) secrets[k] = v; });
  return { name: d.name.trim(), kind: d.kind, enabled: d.enabled, poll_seconds: Number(d.poll_seconds) || 120, config, secrets };
}

function Copy({ text }) {
  const [done, setDone] = useState(false);
  return (
    <button type="button" className="cs-btn em-copy" onClick={() => {
      navigator.clipboard?.writeText(text).then(() => { setDone(true); setTimeout(() => setDone(false), 1500); }).catch(() => {});
    }}><LuCopy aria-hidden="true" /> {done ? "Copied" : "Copy"}</button>
  );
}

function SecretField({ id, label, has, value, onChange, multiline, placeholder }) {
  const ph = has ? "stored — leave blank to keep" : placeholder;
  return (
    <div className="cs-field"><label htmlFor={id}>{label}{has && <span className="cs-badge cs-badge-success em-ml">stored</span>}</label>
      {multiline
        ? <textarea id={id} rows={4} className="em-textarea wf-mono" value={value || ""} placeholder={ph} onChange={(e) => onChange(e.target.value)} autoComplete="off" spellCheck={false} />
        : <input id={id} type="password" value={value || ""} placeholder={ph} onChange={(e) => onChange(e.target.value)} autoComplete="new-password" />}
    </div>
  );
}

export function ConnectorEditor({ connector, kind, perms, onClose, onSaved }) {
  const initial = useMemo(() => toDraft(connector, kind), [connector, kind]);
  const [d, setD] = useState(initial);
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState(null);
  const firstRef = useRef(null);
  const dirty = isDirty(toBody(d), toBody(initial));
  const has = connector?.secrets || {};
  const k = d.kind;
  const ro = !perms?.canAdmin;

  const close = useCallback(() => {
    if (dirty && !window.confirm("Discard unsaved changes to this connector?")) return;
    onClose();
  }, [dirty, onClose]);

  useEffect(() => {
    firstRef.current?.focus();
    const onKey = (e) => { if (e.key === "Escape") close(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [close]);

  const cfg = (key, val) => setD({ ...d, config: { ...d.config, [key]: val } });
  const sec = (key, val) => setD({ ...d, secrets: { ...d.secrets, [key]: val } });

  const test = async () => {
    setBusy("test"); setMsg(null);
    try {
      const b = toBody(d);
      const r = await api.post("/email/connectors/test", { kind: k, config: b.config, secrets: b.secrets, connector_id: connector?.id || null }, { skipGlobalLoader: true });
      const res = r.data?.data || {};
      setMsg({ ok: res.ok, text: res.detail });
    } catch (e) { setMsg({ ok: false, text: errText(e) }); } finally { setBusy(null); }
  };

  const save = async (e) => {
    e.preventDefault();
    setBusy("save"); setMsg(null);
    try {
      const b = toBody(d);
      if (connector) await api.put(`/email/connectors/${connector.id}`, { name: b.name, enabled: b.enabled, poll_seconds: b.poll_seconds, config: b.config, secrets: b.secrets }, { skipGlobalLoader: true });
      else await api.post("/email/connectors", b, { skipGlobalLoader: true });
      onSaved(connector ? "Connector saved." : "Connector added — use Test connection, then Poll now.");
    } catch (ex) { setMsg({ ok: false, text: errText(ex) }); setBusy(null); }
  };

  const loadKeyFile = (file) => {
    if (!file) return;
    const r = new FileReader();
    r.onload = () => sec("service_account", String(r.result || ""));
    r.readAsText(file);
  };

  return (
    <Drawer className="wf-drawer wf-drawer-wide em-drawer" label={connector ? `Edit ${connector.name}` : `Add ${KIND_LABEL[k]} connector`} onClose={close} closeOnScrim={false}>
      <div className="cs-row">
        <strong>{connector ? `Edit ${connector.name}` : `Add ${KIND_LABEL[k]}`}</strong>
        <span className="em-actions"><span className="em-unsaved" role="status">{dirty ? "● Unsaved changes" : ""}</span>
          <button type="button" className="cs-btn" onClick={close} aria-label="Close editor"><LuX aria-hidden="true" /></button></span>
      </div>
      {ro && <div className="cs-msg cs-msg-err">Only an admin can change connector settings and credentials.</div>}
      <form className="wf-form" onSubmit={save}>
        <fieldset disabled={ro} className="em-fieldset">
          <div className="cs-field"><label htmlFor="em-c-name">Name</label>
            <input id="em-c-name" ref={firstRef} required value={d.name} onChange={(e) => setD({ ...d, name: e.target.value })}
              placeholder={k === "m365" ? "Exchange Online" : k === "gmail" ? "Google Workspace" : "mx1 Postfix"} /></div>

          {k === "m365" && (<>
            <div className="wf-form-grid">
              <div className="cs-field"><label htmlFor="em-c-tenant">Directory (tenant) ID</label>
                <input id="em-c-tenant" required value={d.config.tenant_id} onChange={(e) => cfg("tenant_id", e.target.value.trim())} placeholder="00000000-0000-…" /></div>
              <div className="cs-field"><label htmlFor="em-c-client">Application (client) ID</label>
                <input id="em-c-client" required value={d.config.client_id} onChange={(e) => cfg("client_id", e.target.value.trim())} /></div>
            </div>
            <SecretField id="em-c-secret" label="Client secret (value)" has={has.client_secret} value={d.secrets.client_secret}
              onChange={(v) => sec("client_secret", v)} placeholder="from Certificates & secrets" />
          </>)}

          {k === "gmail" && (<>
            <SecretField id="em-c-sa" label="Service-account JSON key" has={has.service_account} multiline value={d.secrets.service_account}
              onChange={(v) => sec("service_account", v)} placeholder='{"type": "service_account", "client_email": …, "private_key": …}' />
            <div className="cs-field"><label htmlFor="em-c-safile">…or load the key file</label>
              <input id="em-c-safile" type="file" accept="application/json,.json" onChange={(e) => loadKeyFile(e.target.files?.[0])} /></div>
            {has.service_account_email && <span className="cs-sub">Stored key: {has.service_account_email}</span>}
            <div className="wf-form-grid">
              <div className="cs-field"><label htmlFor="em-c-admin">Admin to impersonate for the user list</label>
                <input id="em-c-admin" type="email" value={d.config.admin_email} onChange={(e) => cfg("admin_email", e.target.value.trim())} placeholder="admin@example.com" /></div>
              <div className="cs-field"><label htmlFor="em-c-domain">Only this domain (optional)</label>
                <input id="em-c-domain" value={d.config.domain} onChange={(e) => cfg("domain", e.target.value.trim())} /></div>
            </div>
          </>)}

          {(k === "m365" || k === "gmail") && (<>
            <label className="xdr-check"><input type="checkbox" checked={!!d.config.all_users} onChange={(e) => cfg("all_users", e.target.checked)} /> Monitor all users' mailboxes</label>
            <div className="cs-field"><label htmlFor="em-c-boxes">{d.config.all_users ? "Mailboxes (ignored while 'all users' is on)" : "Mailboxes to monitor (one per line)"}</label>
              <textarea id="em-c-boxes" rows={3} className="em-textarea" value={d.config.mailboxes} disabled={!!d.config.all_users}
                onChange={(e) => cfg("mailboxes", e.target.value)} placeholder={"finance@example.com\nceo@example.com"} /></div>
            <div className="wf-form-grid">
              <div className="cs-field"><label htmlFor="em-c-poll">Poll every (seconds)</label>
                <input id="em-c-poll" type="number" min={30} max={86400} value={d.poll_seconds} onChange={(e) => setD({ ...d, poll_seconds: e.target.value })} /></div>
              <div className="cs-field"><label htmlFor="em-c-look">First poll looks back (hours)</label>
                <input id="em-c-look" type="number" min={1} max={720} value={d.config.initial_lookback_hours} onChange={(e) => cfg("initial_lookback_hours", Number(e.target.value))} /></div>
            </div>
            <div className="cs-field"><span className="em-label">Mode</span>
              <div className="wf-mode-row" role="group" aria-label="Mode">
                <button type="button" aria-pressed={d.config.apply_actions !== false} className={`wf-mode ${d.config.apply_actions !== false ? "active wf-mode-enforce" : ""}`}
                  onClick={() => cfg("apply_actions", true)}>Enforce policy actions</button>
                <button type="button" aria-pressed={d.config.apply_actions === false} className={`wf-mode ${d.config.apply_actions === false ? "active wf-mode-monitor" : ""}`}
                  onClick={() => cfg("apply_actions", false)}>Monitor only</button>
              </div>
              <span className="cs-sub">Monitor only scores and records mail but never moves it.</span></div>
          </>)}

          {k === "mailserver" && (<>
            <div className="wf-form-grid">
              <div className="cs-field"><label htmlFor="em-c-flavor">Mail server</label>
                <select id="em-c-flavor" value={d.config.flavor} onChange={(e) => cfg("flavor", e.target.value)}>
                  <option value="postfix">Postfix</option><option value="zimbra">Zimbra</option>
                  <option value="sendmail">Sendmail</option><option value="exchange">Exchange (on-premises)</option>
                </select></div>
              <div className="cs-field"><label htmlFor="em-c-ips">Server IPs sending logs / policy requests</label>
                <input id="em-c-ips" value={d.config.server_ips} onChange={(e) => cfg("server_ips", e.target.value)} placeholder="10.0.0.25, 10.0.0.26" /></div>
            </div>
            {d.config.flavor !== "exchange" && d.config.flavor !== "sendmail" && (
              <details className="em-details">
                <summary>Optional: SSH so release / delete run postsuper on the server</summary>
                <div className="wf-form-grid">
                  <div className="cs-field"><label htmlFor="em-c-sshhost">SSH host</label>
                    <input id="em-c-sshhost" value={d.config.ssh_host} onChange={(e) => cfg("ssh_host", e.target.value.trim())} /></div>
                  <div className="cs-field"><label htmlFor="em-c-sshuser">SSH user</label>
                    <input id="em-c-sshuser" value={d.config.ssh_user} onChange={(e) => cfg("ssh_user", e.target.value.trim())} /></div>
                  <div className="cs-field"><label htmlFor="em-c-sshport">SSH port</label>
                    <input id="em-c-sshport" type="number" value={d.config.ssh_port} onChange={(e) => cfg("ssh_port", Number(e.target.value))} /></div>
                  <label className="xdr-check"><input type="checkbox" checked={!!d.config.use_sudo} onChange={(e) => cfg("use_sudo", e.target.checked)} /> Run with sudo -n</label>
                </div>
                <SecretField id="em-c-sshpw" label="SSH password" has={has.ssh_password} value={d.secrets.ssh_password} onChange={(v) => sec("ssh_password", v)} />
                <SecretField id="em-c-sshkey" label="…or SSH private key" has={has.ssh_key} multiline value={d.secrets.ssh_key} onChange={(v) => sec("ssh_key", v)} placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" />
              </details>
            )}
          </>)}

          <label className="xdr-check"><input type="checkbox" checked={d.enabled} onChange={(e) => setD({ ...d, enabled: e.target.checked })} /> Enabled</label>
        </fieldset>

        {msg && <div className={`cs-msg ${msg.ok ? "cs-msg-ok" : "cs-msg-err"}`} role="status">{msg.text}</div>}
        <div className="em-actions">
          {!ro && <button type="submit" className="cs-btn cs-btn-primary" disabled={!!busy || (connector && !dirty)}>{busy === "save" ? "Saving…" : connector ? "Save" : "Add connector"}</button>}
          {perms?.canAct && <button type="button" className="cs-btn" disabled={!!busy} onClick={test}><LuPlugZap aria-hidden="true" /> {busy === "test" ? "Testing…" : "Test connection"}</button>}
          <button type="button" className="cs-btn" onClick={close}>Cancel</button>
        </div>
      </form>
    </Drawer>
  );
}

function SetupGuide({ setup }) {
  if (!setup) return null;
  const ms = setup.mailserver || {};
  return (
    <div className="cs-card em-setup">
      <h2>Setup instructions</h2>
      <details className="em-details">
        <summary>Microsoft 365 / Exchange Online — Azure app registration</summary>
        <ol className="em-steps">{(setup.m365?.steps || []).map((s) => <li key={s}>{s}</li>)}</ol>
        <div className="cs-sub">Application permissions: {(setup.m365?.permissions || []).join(", ")}</div>
      </details>
      <details className="em-details">
        <summary>Google Workspace — service account with domain-wide delegation</summary>
        <ol className="em-steps">{(setup.gmail?.steps || []).map((s) => <li key={s}>{s}</li>)}</ol>
        <div className="cs-sub">Scopes (comma-separated in the Admin console):</div>
        <pre className="cs-pre">{(setup.gmail?.scopes || []).join(",")}</pre>
        <Copy text={(setup.gmail?.scopes || []).join(",")} />
      </details>
      <details className="em-details">
        <summary>Own mail server — Postfix policy server ({setup.policy_running ? `listening on :${setup.policy_port}` : "not running: set EMAIL_POLICY_PORT"})</summary>
        <pre className="cs-pre em-pre-tall">{ms.postfix_main_cf}</pre><Copy text={ms.postfix_main_cf || ""} />
        <pre className="cs-pre">{ms.zimbra}</pre><Copy text={ms.zimbra || ""} />
      </details>
      <details className="em-details">
        <summary>Own mail server — forward mail logs over syslog ({setup.syslog_enabled ? `udp/tcp ${setup.syslog_udp_port}` : "syslog listener disabled: SYSLOG_ENABLED=false"})</summary>
        <pre className="cs-pre">{ms.rsyslog}</pre><Copy text={ms.rsyslog || ""} />
        <pre className="cs-pre em-pre-tall">{ms.exchange}</pre><Copy text={ms.exchange || ""} />
        <ul className="em-steps">{(ms.notes || []).map((n) => <li key={n}>{n}</li>)}</ul>
      </details>
    </div>
  );
}

export default function EmailConnectors({ perms }) {
  const [rows, setRows] = useState([]);
  const [setup, setSetup] = useState(null);
  const [editing, setEditing] = useState(null);   // {connector} | {kind}
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState(null);
  const [loaded, setLoaded] = useState(false);

  const load = useCallback(async () => {
    try {
      const [c, s] = await Promise.all([
        api.get("/email/connectors", { skipGlobalLoader: true }),
        api.get("/email/setup", { skipGlobalLoader: true }),
      ]);
      setRows(c.data?.data || []);
      setSetup(s.data?.data || null);
    } catch (e) { setMsg({ ok: false, text: errText(e) }); } finally { setLoaded(true); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const run = async (c, what) => {
    setBusy(`${what}-${c.id}`); setMsg(null);
    try {
      const r = await api.post(`/email/connectors/${c.id}/${what}`, {}, { skipGlobalLoader: true });
      const d = r.data?.data || {};
      setMsg({ ok: !!d.ok, text: what === "test" ? `${c.name}: ${d.detail}`
        : d.ok ? `${c.name}: ${d.messages} new message(s), ${d.actions || 0} action(s) applied${d.error ? ` — ${d.error}` : ""}` : `${c.name}: ${d.error}` });
      load();
    } catch (e) { setMsg({ ok: false, text: errText(e) }); } finally { setBusy(null); }
  };
  const remove = async (c) => {
    if (!window.confirm(`Remove the connector “${c.name}”? Its message records are kept.`)) return;
    try {
      await api.delete(`/email/connectors/${c.id}`, { skipGlobalLoader: true });
      setMsg({ ok: true, text: `${c.name} removed.` });
      load();
    } catch (e) { setMsg({ ok: false, text: errText(e) }); }
  };

  return (
    <div className="em-stack">
      <div className="cs-row">
        <span className="cs-sub">Connect every mail source your organisation uses; each one is scanned with the same policy and lists.</span>
        <div className="em-actions">
          <button type="button" className="cs-btn" onClick={load}><LuRefreshCw aria-hidden="true" /> Refresh</button>
          {perms?.canAdmin && ["m365", "gmail", "mailserver"].map((k) => (
            <button key={k} type="button" className="cs-btn cs-btn-primary" onClick={() => setEditing({ kind: k })}>
              <LuPlus aria-hidden="true" /> {KIND_LABEL[k]}</button>
          ))}
        </div>
      </div>
      {msg && <div className={`cs-msg ${msg.ok ? "cs-msg-ok" : "cs-msg-err"}`} role="status">{msg.text}</div>}

      {loaded && rows.length === 0 ? (
        <div className="cs-empty">No mail source connected yet. Add Microsoft 365 (Graph app registration), Google Workspace
          (service account with domain-wide delegation) or your own mail server (Postfix policy server + mail logs over syslog) —
          the steps are below.</div>
      ) : (
        <div className="em-conn-grid">
          {rows.map((c) => {
            const h = connectorHealth(c);
            return (
              <div key={c.id} className="cs-card em-conn">
                <div className="cs-row">
                  <span><strong>{c.name}</strong> <span className="cs-sub">{KIND_LABEL[c.kind]}{c.kind === "mailserver" && c.config?.flavor ? ` · ${c.config.flavor}` : ""}</span></span>
                  <span className={`cs-badge ${h.tone}`}>{h.label}</span>
                </div>
                <dl className="em-dl em-dl-tight">
                  {c.kind !== "mailserver" ? (<>
                    <dt>Last poll</dt><dd title={fmtWhen(c.last_poll_at)}>{relTime(c.last_poll_at)} · every {c.poll_seconds}s</dd>
                    <dt>Last success</dt><dd>{relTime(c.last_success_at)}</dd>
                    <dt>Mailboxes</dt><dd>{c.config?.all_users ? `all users (${c.mailboxes})` : (c.config?.mailboxes || []).length}</dd>
                    <dt>Mode</dt><dd>{c.config?.apply_actions === false ? "monitor only" : "enforce"}</dd>
                  </>) : (<>
                    <dt>Server IPs</dt><dd>{(c.config?.server_ips || []).join(", ") || "any (first mail-server connector)"}</dd>
                    <dt>Release via</dt><dd>{c.config?.ssh_host ? `SSH ${c.config.ssh_user}@${c.config.ssh_host}` : "manual postsuper command"}</dd>
                  </>)}
                  <dt>Messages seen</dt><dd>{(c.messages_seen || 0).toLocaleString()}</dd>
                </dl>
                {c.last_error && <div className="cs-msg cs-msg-err em-wrap" title={fmtWhen(c.last_error_at)}>{c.last_error}</div>}
                <div className="em-actions">
                  {perms?.canAct && <button type="button" className="cs-btn" disabled={!!busy} onClick={() => run(c, "test")}>
                    {busy === `test-${c.id}` ? "Testing…" : "Test connection"}</button>}
                  {perms?.canAct && c.kind !== "mailserver" && <button type="button" className="cs-btn" disabled={!!busy || !c.enabled} onClick={() => run(c, "poll")}>
                    {busy === `poll-${c.id}` ? "Polling…" : "Poll now"}</button>}
                  <button type="button" className="cs-btn" onClick={() => setEditing({ connector: c })}>{perms?.canAdmin ? "Edit" : "View"}</button>
                  {perms?.canAdmin && <button type="button" className="cs-btn cs-btn-danger" onClick={() => remove(c)}>Remove</button>}
                </div>
              </div>
            );
          })}
        </div>
      )}

      <SetupGuide setup={setup} />

      {editing && (
        <ConnectorEditor connector={editing.connector} kind={editing.kind} perms={perms}
          onClose={() => setEditing(null)}
          onSaved={(text) => { setEditing(null); setMsg({ ok: true, text }); load(); }} />
      )}
    </div>
  );
}
