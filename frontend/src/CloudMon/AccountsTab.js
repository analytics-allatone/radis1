/** Accounts tab: one card per monitored account (status, counts, last sync, schedules), Test / Edit / Sync / Delete,
    the Add-account drawer with provider-specific fields (secrets never shown again) and the help panel. */
import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { LuPlugZap, LuPencil, LuRefreshCw, LuTrash2, LuPlus } from "react-icons/lu";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import { Q, errText, Pill, Confirm, Empty } from "./CloudMonParts";
import { PROVIDERS, rel } from "./cloudmonFormat";

const EMPTY = { provider: "oci", name: "", regions: "", oci_account_id: "", compartments: "", access_key_id: "", secret_access_key: "", role_arn: "", external_id: "",
  tenant_id: "", client_id: "", client_secret: "", subscriptions: "", service_account_json: "", projects: "", token: "", storage_quota_tb: "",
  inventory_min: 10, metrics_min: 5, events_min: 5, flows_min: 5, cost_hours: 24, budget_per_min: 60, enabled: true };
const list = (s) => String(s || "").split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);

export function AccountEditor({ account, ociKeys, help, onSaved, onClose }) {
  const edit = !!account;
  const [f, setF] = useState(() => {
    if (!edit) return EMPTY;
    const c = account.config || {}; const s = account.schedules || {};
    return { ...EMPTY, provider: account.provider, name: account.name, regions: (account.regions || []).join(", "), oci_account_id: account.oci_account_id || "",
      compartments: (c.compartments || []).join(", "), role_arn: c.role_arn || "", external_id: c.external_id || "", subscriptions: (c.subscriptions || []).join(", "),
      projects: (c.projects || []).join(", "), storage_quota_tb: c.storage_quota_tb || "", inventory_min: s.inventory_min, metrics_min: s.metrics_min, events_min: s.events_min,
      flows_min: s.flows_min, cost_hours: s.cost_hours, budget_per_min: account.budget_per_min, enabled: account.enabled };
  });
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const set = (k) => (e) => setF({ ...f, [k]: e?.target ? (e.target.type === "checkbox" ? e.target.checked : e.target.value) : e });
  const p = f.provider;
  const save = async (e) => {
    e.preventDefault(); setBusy(true); setError(null);
    const config = { storage_quota_tb: f.storage_quota_tb ? Number(f.storage_quota_tb) : undefined };
    if (p === "oci") config.compartments = list(f.compartments);
    if (p === "aws") { config.role_arn = f.role_arn.trim() || undefined; config.external_id = f.external_id.trim() || undefined; }
    if (p === "azure") config.subscriptions = list(f.subscriptions);
    if (p === "gcp") config.projects = list(f.projects);
    const body = { provider: p, name: f.name.trim(), regions: list(f.regions), config, enabled: f.enabled,
      schedules: { inventory_min: +f.inventory_min, metrics_min: +f.metrics_min, events_min: +f.events_min, flows_min: +f.flows_min, cost_hours: +f.cost_hours },
      budget_per_min: +f.budget_per_min || 60 };
    if (p === "oci") body.oci_account_id = f.oci_account_id ? Number(f.oci_account_id) : null;
    ["access_key_id", "secret_access_key", "tenant_id", "client_id", "client_secret", "service_account_json", "token"].forEach((k) => { if (f[k]?.trim()) body[k] = f[k].trim(); });
    try {
      const r = edit ? await api.patch(`/cloudmon/accounts/${account.id}`, body, Q) : await api.post("/cloudmon/accounts", body, Q);
      onSaved(r.data?.data, r.data?.message);
    } catch (x) { setError(errText(x)); setBusy(false); }
  };
  const h = help?.[p];
  return (
    <Drawer title={edit ? `Edit ${account.name}` : "Add account"} onClose={onClose} width="wide" footer={false} className="cm-drawer">
      <form className="cm-form" onSubmit={save}>
        {!edit && (
          <div className="cm-providers" role="radiogroup" aria-label="Provider">
            {Object.entries(PROVIDERS).map(([id, label]) => (
              <button type="button" key={id} className={p === id ? "on" : ""} aria-pressed={p === id} onClick={() => setF({ ...f, provider: id })}>{label}</button>
            ))}
          </div>
        )}
        {h && <div className="cm-note">This form asks for: {h.fields.join(" · ")}.{h.notes ? ` ${h.notes}` : ""}</div>}
        <div className="cs-field"><label htmlFor="cm-name">Name</label><input id="cm-name" value={f.name} onChange={set("name")} required placeholder={p === "oci" ? "oci-prod" : p === "aws" ? "aws-mumbai" : p === "azure" ? "azure-east" : p === "gcp" ? "gcp-apps" : "linode-sg"} /></div>
        {p === "oci" && (
          <>
            <div className="cs-field"><label htmlFor="cm-key">Oracle Cloud API key</label>
              <select id="cm-key" value={f.oci_account_id} onChange={set("oci_account_id")} required>
                <option value="">— pick a key from Cloud &amp; SSH keys —</option>
                {(ociKeys || []).map((k) => <option key={k.id} value={k.id}>{k.name} · {k.region}</option>)}
              </select>
              {!ociKeys?.length && <span className="wo-hint">No OCI key yet — add one under <Link to="/app/cloud">Administration → Cloud &amp; SSH keys</Link>.</span>}
            </div>
            <div className="cs-field"><label htmlFor="cm-comp">Compartments to watch (OCIDs, comma separated; empty = the key's compartment)</label><textarea id="cm-comp" rows={2} value={f.compartments} onChange={set("compartments")} /></div>
          </>
        )}
        {p === "aws" && (
          <>
            <div className="cs-field"><label htmlFor="cm-ak">Access key ID</label><input id="cm-ak" value={f.access_key_id} onChange={set("access_key_id")} placeholder={edit ? "(unchanged)" : "AKIA…"} autoComplete="off" /></div>
            <div className="cs-field"><label htmlFor="cm-sk">Secret access key</label><input id="cm-sk" type="password" value={f.secret_access_key} onChange={set("secret_access_key")} placeholder={edit ? "(unchanged)" : ""} autoComplete="new-password" /><span className="wo-hint">Stored encrypted, never shown again.</span></div>
            <div className="cs-field"><label htmlFor="cm-role">Role ARN (optional, STS AssumeRole)</label><input id="cm-role" value={f.role_arn} onChange={set("role_arn")} placeholder="arn:aws:iam::123456789012:role/GuardLynxReadOnly" /></div>
            <div className="cs-field"><label htmlFor="cm-ext">External ID (optional)</label><input id="cm-ext" value={f.external_id} onChange={set("external_id")} /></div>
            <div className="cs-field"><label htmlFor="cm-reg">Regions (comma separated)</label><input id="cm-reg" value={f.regions} onChange={set("regions")} placeholder="ap-south-1, us-east-1" /></div>
          </>
        )}
        {p === "azure" && (
          <>
            <div className="cs-field"><label htmlFor="cm-ten">Tenant ID</label><input id="cm-ten" value={f.tenant_id} onChange={set("tenant_id")} placeholder={edit ? "(unchanged)" : "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"} /></div>
            <div className="cs-field"><label htmlFor="cm-cid">Client (application) ID</label><input id="cm-cid" value={f.client_id} onChange={set("client_id")} placeholder={edit ? "(unchanged)" : ""} /></div>
            <div className="cs-field"><label htmlFor="cm-cs">Client secret</label><input id="cm-cs" type="password" value={f.client_secret} onChange={set("client_secret")} placeholder={edit ? "(unchanged)" : ""} autoComplete="new-password" /></div>
            <div className="cs-field"><label htmlFor="cm-subs">Subscription IDs (comma separated)</label><input id="cm-subs" value={f.subscriptions} onChange={set("subscriptions")} required={!edit} /></div>
          </>
        )}
        {p === "gcp" && (
          <>
            <div className="cs-field"><label htmlFor="cm-sa">Service-account JSON key</label><textarea id="cm-sa" rows={6} value={f.service_account_json} onChange={set("service_account_json")} placeholder={edit ? "(unchanged)" : '{ "type": "service_account", … }'} spellCheck={false} /></div>
            <div className="cs-field"><label htmlFor="cm-proj">Project IDs (comma separated; empty = the key's project)</label><input id="cm-proj" value={f.projects} onChange={set("projects")} /></div>
          </>
        )}
        {p === "linode" && (
          <div className="cs-field"><label htmlFor="cm-tok">Personal access token (read-only scopes)</label><input id="cm-tok" type="password" value={f.token} onChange={set("token")} placeholder={edit ? "(unchanged)" : ""} autoComplete="new-password" /></div>
        )}
        <div className="cs-field"><label htmlFor="cm-quota">Object storage quota (TB, optional — Trends shows the date it is reached)</label><input id="cm-quota" type="number" min="0" step="0.1" value={f.storage_quota_tb} onChange={set("storage_quota_tb")} /></div>
        <div className="cm-grid-4">
          <div className="cs-field"><label htmlFor="cm-s1">Inventory (min)</label><input id="cm-s1" type="number" min="1" value={f.inventory_min} onChange={set("inventory_min")} /></div>
          <div className="cs-field"><label htmlFor="cm-s2">Metrics (min)</label><input id="cm-s2" type="number" min="1" value={f.metrics_min} onChange={set("metrics_min")} /></div>
          <div className="cs-field"><label htmlFor="cm-s3">Events (min)</label><input id="cm-s3" type="number" min="1" value={f.events_min} onChange={set("events_min")} /></div>
          <div className="cs-field"><label htmlFor="cm-s4">Cost (hours)</label><input id="cm-s4" type="number" min="1" value={f.cost_hours} onChange={set("cost_hours")} /></div>
        </div>
        <div className="cm-grid-2">
          <div className="cs-field"><label htmlFor="cm-bud">API budget (requests / min)</label><input id="cm-bud" type="number" min="5" value={f.budget_per_min} onChange={set("budget_per_min")} /></div>
          <div className="cs-field"><label htmlFor="cm-en">Enabled</label><input id="cm-en" type="checkbox" checked={!!f.enabled} onChange={set("enabled")} /></div>
        </div>
        {h?.policy && (
          <details><summary className="cm-note">Permissions to grant ({PROVIDERS[p]})</summary>
            <pre className="cs-pre">{Array.isArray(h.policy) ? h.policy.join("\n") : JSON.stringify(h.policy, null, 2)}</pre></details>
        )}
        {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
        <div className="cm-actions">
          <button type="submit" className="cs-btn cs-btn-primary" disabled={busy}>{edit ? "Save" : "Save account"}</button>
          <button type="button" className="cs-btn" onClick={onClose}>Cancel</button>
        </div>
      </form>
    </Drawer>
  );
}

function AccountCard({ a, onTest, onEdit, onSync, onDelete, busy }) {
  const c = a.counts || {};
  const parts = [["instance", "instances"], ["db", "databases"], ["volume", "volumes"], ["bucket", "buckets"], ["lb", "LBs"], ["k8s", "clusters"], ["function", "functions"]]
    .filter(([k]) => c[k]).map(([k, l]) => `${c[k]} ${l}`);
  const s = a.schedules || {};
  const sub = a.provider === "oci" ? `${a.oci_account_name || "OCI key"} · ${(a.config?.compartments || []).length || 1} compartment(s)`
    : a.provider === "aws" ? `${(a.regions || []).join(", ") || "us-east-1"} · ${a.credential_hint}` : a.provider === "azure" ? `${(a.config?.subscriptions || []).length} subscription(s) · ${a.credential_hint}`
      : a.provider === "gcp" ? `${(a.config?.projects || []).join(", ")} · ${a.credential_hint}` : a.credential_hint;
  return (
    <div className="cs-card">
      <div className="cm-card-title"><b>{a.name}</b><Pill status={a.status} /></div>
      <div className="cm-muted">{PROVIDERS[a.provider]} · {sub}</div>
      <div className="cm-mono">{parts.length ? parts.join(" · ") : "no resources yet — press Sync"}</div>
      <div className="cm-muted">
        {a.last_sync ? `last sync ${rel(a.last_sync)}` : "never synced"} · inventory {s.inventory_min} min · metrics {s.metrics_min} min · events {s.events_min} min · cost every {s.cost_hours} h · budget {a.budget_per_min} req/min
      </div>
      {a.status === "throttled" && <div className="cm-note cm-tone-warning">Provider API throttled (429) — retrying {rel(a.throttled_until)?.replace(" ago", "")}.</div>}
      {a.last_error && a.status !== "throttled" && <div className="cs-msg cs-msg-err">{a.last_error}</div>}
      {a.last_summary?.notes?.length > 0 && <div className="cm-note">{a.last_summary.notes.slice(0, 3).join(" · ")}</div>}
      {a.last_test_at && <div className="cm-muted">test {a.last_test_ok ? "ok" : "failed"} {rel(a.last_test_at)}{a.last_test_detail?.identity ? ` · ${a.last_test_detail.identity}` : ""}{a.last_test_error ? ` · ${a.last_test_error}` : ""}</div>}
      {a.last_test_ok && a.last_test_detail?.missing?.length > 0 && (
        <div className="cm-note cm-tone-warning" role="note">Token lacks {a.last_test_detail.missing.map((m) => `${m}: Read Only`).join(", ")} - those parts are skipped.
          {a.last_test_detail.help ? ` ${a.last_test_detail.help}.` : ""}</div>)}
      <div className="cm-actions">
        <button type="button" className="cs-btn" onClick={onTest} disabled={busy}><LuPlugZap aria-hidden="true" /> Test</button>
        <button type="button" className="cs-btn" onClick={onEdit}><LuPencil aria-hidden="true" /> Edit</button>
        <button type="button" className="cs-btn" onClick={onSync} disabled={busy}><LuRefreshCw aria-hidden="true" /> Sync</button>
        <button type="button" className="cs-btn cs-btn-danger" onClick={onDelete}><LuTrash2 aria-hidden="true" /> Delete</button>
      </div>
    </div>
  );
}

export default function AccountsTab({ accounts, reload, canManage, addOpen, setAddOpen }) {
  const [editing, setEditing] = useState(null);
  const [confirm, setConfirm] = useState(null);
  const [busy, setBusy] = useState(null);
  const [msg, setMsg] = useState(null);
  const [help, setHelp] = useState(null);
  const [ociKeys, setOciKeys] = useState([]);
  useEffect(() => {
    api.get("/cloudmon/accounts/help", Q).then((r) => setHelp(r.data?.data)).catch(() => {});
    if (canManage) api.get("/cloud/accounts", Q).then((r) => setOciKeys(r.data?.data || [])).catch(() => {});
  }, [canManage]);
  const act = async (a, what) => {
    setBusy(a.id); setMsg(null);
    try {
      const r = await api.post(`/cloudmon/accounts/${a.id}/${what}`, what === "sync" ? {} : undefined, Q);
      const d = r.data?.data;
      setMsg({ ok: what === "test" ? d.ok : d.result?.ok, text: `${a.name}: ${r.data?.message}${what === "sync" && d.result?.error ? ` — ${d.result.error}` : ""}${what === "test" && d.last_test_error ? ` — ${d.last_test_error}` : ""}${what === "test" && d.ok && d.last_test_detail?.missing?.length ? ` — ${d.last_test_detail.detail}` : ""}` });
      reload();
    } catch (e) { setMsg({ ok: false, text: errText(e) }); }
    finally { setBusy(null); }
  };
  const del = async (a) => {
    try { await api.delete(`/cloudmon/accounts/${a.id}`, Q); setConfirm(null); setMsg({ ok: true, text: `${a.name} deleted` }); reload(); } catch (e) { setMsg({ ok: false, text: errText(e) }); }
  };
  return (
    <>
      {msg && <div className={`cs-msg ${msg.ok ? "cs-msg-ok" : "cs-msg-err"}`} role="status">{msg.text}</div>}
      {confirm && <Confirm text={`Delete ${confirm.name} and everything collected for it (inventory, metrics, events, cost, flows)?`} action="Delete account" onYes={() => del(confirm)} onNo={() => setConfirm(null)} />}
      {!accounts.length ? (
        <Empty>No cloud account is monitored yet. {canManage ? <>Press <b>+ Add account</b> and connect Oracle Cloud (reusing the key from Cloud &amp; SSH keys), AWS, Azure, Google Cloud or Linode.</> : "Ask an admin to add one."}</Empty>
      ) : (
        <div className="cm-cards">
          {accounts.map((a) => <AccountCard key={a.id} a={a} busy={busy === a.id} onTest={() => act(a, "test")} onSync={() => act(a, "sync")} onEdit={() => setEditing(a)} onDelete={() => setConfirm(a)} />)}
        </div>
      )}
      {help && (
        <div className="cs-card">
          <h2>Add account — what the form asks</h2>
          <div className="cm-grid-4" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))" }}>
            {Object.entries(PROVIDERS).map(([id, label]) => (
              <div key={id}><b>{label}</b><div className="cm-note">{help[id]?.fields.join(". ")}.{help[id]?.notes ? ` ${help[id].notes}` : ""}</div></div>
            ))}
          </div>
          {canManage && <div><button type="button" className="cs-btn cs-btn-primary" onClick={() => setAddOpen(true)}><LuPlus aria-hidden="true" /> Add account</button></div>}
        </div>
      )}
      {(addOpen || editing) && <AccountEditor account={editing} ociKeys={ociKeys} help={help} onClose={() => { setAddOpen(false); setEditing(null); }}
        onSaved={(d, m) => { setAddOpen(false); setEditing(null); setMsg({ ok: true, text: m }); reload(); }} />}
    </>
  );
}
