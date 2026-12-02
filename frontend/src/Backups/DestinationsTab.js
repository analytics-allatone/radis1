/* Backups → Destinations (v9.3): buckets / containers per provider, credentials write-only, Test (write + read +
   delete a small object, every step's exact result), least-privilege policy to grant, in-page delete confirm. */
import React, { useEffect, useState } from "react";
import { LuPencil, LuTrash2, LuFlaskConical, LuShieldCheck, LuCopy, LuDatabaseBackup } from "react-icons/lu";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import { Q, err, PROVIDERS, providerLabel, when, copy } from "./backup";

const BLANK = { name: "", provider: "s3", bucket: "", prefix: "guardlynx", region: "", endpoint: "", path_style: false, storage_class: "", sse: "none",
  kms_key_id: "", oci_namespace: "", oci_account_id: "", account_name: "", enabled: true, oci_mode: "account",
  access_key_id: "", secret_access_key: "", account_key: "", service_account_json: "", tenancy_ocid: "", user_ocid: "", fingerprint: "", private_key: "", passphrase: "" };
const SECRETS = ["access_key_id", "secret_access_key", "account_key", "service_account_json", "tenancy_ocid", "user_ocid", "fingerprint", "private_key", "passphrase"];

export function DestinationForm({ initial, catalog, onSaved, onClose }) {
  const editing = !!initial?.id;
  const [f, setF] = useState(() => ({ ...BLANK, ...(initial || {}), sse: initial?.sse || "none", oci_account_id: initial?.oci_account_id || "",
    oci_mode: initial && initial.provider === "oci" && !initial.oci_account_id ? "own" : "account" }));
  const [ociAccounts, setOciAccounts] = useState([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const set = (k) => (e) => setF({ ...f, [k]: e.target.type === "checkbox" ? e.target.checked : e.target.value });
  const prov = (catalog?.providers || []).find((p) => p.id === f.provider) || { storage_classes: [], sse: ["none"] };
  useEffect(() => {
    if (f.provider !== "oci") return;
    api.get("/cloud/accounts", Q).then((r) => setOciAccounts(r.data?.data || [])).catch(() => setOciAccounts([]));
  }, [f.provider]);
  const save = async (e) => {
    e.preventDefault(); setError(null); setBusy(true);
    const body = { name: f.name.trim(), provider: f.provider, bucket: f.bucket.trim(), prefix: f.prefix || null, region: f.region || null,
      endpoint: f.endpoint || null, path_style: !!f.path_style, storage_class: f.storage_class || null, sse: f.sse || "none", kms_key_id: f.kms_key_id || null,
      oci_namespace: f.oci_namespace || null, account_name: f.account_name || null, enabled: !!f.enabled };
    if (f.provider === "oci" && f.oci_mode === "account") body.oci_account_id = f.oci_account_id ? Number(f.oci_account_id) : null;
    SECRETS.forEach((k) => { if (f[k]) body[k] = f[k]; });
    try {
      const r = editing ? await api.patch(`/backups/destinations/${initial.id}`, body, Q) : await api.post("/backups/destinations", body, Q);
      onSaved(r.data?.data, r.data?.message);
    } catch (x) { setError(err(x)); setBusy(false); }
  };
  const keep = editing ? "leave blank to keep the stored value" : "";
  return (
    <Drawer className="wo-drawer" label={editing ? "Edit destination" : "Add destination"} onClose={onClose} closeOnScrim={false} width="xl">
      <form className="wo-form" onSubmit={save} aria-label="Backup destination">
        <h2><LuDatabaseBackup aria-hidden="true" /> {editing ? `Edit ${initial.name}` : "Add a backup destination"}</h2>
        <p className="wo-hint">The bucket backups are written to. Credentials are encrypted on the server and never leave it: agents upload with
          short-lived signed URLs (S3 / Google V4 presigned URLs, Azure SAS, OCI pre-authenticated requests) made for one object at a time.</p>
        {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
        <div className="bk-choices" role="radiogroup" aria-label="Provider">
          {PROVIDERS.map((p) => (
            <button type="button" key={p.id} role="radio" aria-checked={f.provider === p.id} className="cs-btn" disabled={editing && f.provider !== p.id && false}
              onClick={() => setF({ ...f, provider: p.id, storage_class: "", sse: "none" })}>{p.label}</button>))}
        </div>
        <div className="wo-grid2">
          <div className="cs-field"><label htmlFor="bd-name">Name</label><input id="bd-name" required value={f.name} onChange={set("name")} placeholder="prod-backups" /></div>
          <div className="cs-field"><label htmlFor="bd-bucket">{f.provider === "azure" ? "Container" : "Bucket"}</label>
            <input id="bd-bucket" required value={f.bucket} onChange={set("bucket")} className="wo-mono" /></div>
          <div className="cs-field"><label htmlFor="bd-prefix">Folder (prefix) inside it</label>
            <input id="bd-prefix" value={f.prefix || ""} onChange={set("prefix")} className="wo-mono" placeholder="guardlynx" /></div>
          {["s3", "s3compat", "oci"].includes(f.provider) && (
            <div className="cs-field"><label htmlFor="bd-region">Region</label>
              <input id="bd-region" required value={f.region || ""} onChange={set("region")} className="wo-mono"
                placeholder={f.provider === "oci" ? "ap-mumbai-1" : f.provider === "s3" ? "ap-south-1" : "us-east-1"} /></div>)}
          {f.provider === "s3compat" && (
            <div className="cs-field"><label htmlFor="bd-endpoint">Endpoint</label>
              <input id="bd-endpoint" required value={f.endpoint || ""} onChange={set("endpoint")} className="wo-mono" placeholder="https://us-east-1.linodeobjects.com" /></div>)}
          {f.provider === "azure" && (
            <div className="cs-field"><label htmlFor="bd-acct">Storage account name</label>
              <input id="bd-acct" required value={f.account_name || ""} onChange={set("account_name")} className="wo-mono" placeholder="glxbackups" /></div>)}
          {f.provider === "oci" && (
            <div className="cs-field"><label htmlFor="bd-ns">Namespace (blank = read with the key)</label>
              <input id="bd-ns" value={f.oci_namespace || ""} onChange={set("oci_namespace")} className="wo-mono" /></div>)}
          <div className="cs-field"><label htmlFor="bd-sc">Storage class / tier</label>
            <select id="bd-sc" value={f.storage_class || ""} onChange={set("storage_class")}><option value="">Bucket default</option>
              {prov.storage_classes.map((s) => <option key={s} value={s}>{s}</option>)}</select></div>
          <div className="cs-field"><label htmlFor="bd-sse">Server-side encryption</label>
            <select id="bd-sse" value={f.sse || "none"} onChange={set("sse")}>{prov.sse.map((s) => <option key={s} value={s}>{s === "none" ? "Provider default" : s}</option>)}</select></div>
          {["aws:kms", "kms"].includes(f.sse) && (
            <div className="cs-field"><label htmlFor="bd-kms">KMS key (ARN / OCID / key name)</label>
              <input id="bd-kms" value={f.kms_key_id || ""} onChange={set("kms_key_id")} className="wo-mono" /></div>)}
        </div>
        {f.provider === "s3compat" && <label className="wo-check"><input type="checkbox" checked={!!f.path_style} onChange={set("path_style")} /> Path-style addressing (endpoint/bucket/key - MinIO)</label>}
        {f.provider === "azure" && <p className="wo-hint">Azure always encrypts at rest. The account key gives full access to the storage account - use one dedicated to backups.</p>}

        <fieldset className="bk-fieldset"><legend>Credentials {editing && <span className="cs-sub">({initial.credential_hint || "stored"} - {keep})</span>}</legend>
          {["s3", "s3compat"].includes(f.provider) && (
            <div className="wo-grid2">
              <div className="cs-field"><label htmlFor="bd-ak">Access key ID</label><input id="bd-ak" value={f.access_key_id} onChange={set("access_key_id")} className="wo-mono" autoComplete="off" placeholder={keep} /></div>
              <div className="cs-field"><label htmlFor="bd-sk">Secret access key</label><input id="bd-sk" type="password" value={f.secret_access_key} onChange={set("secret_access_key")} autoComplete="new-password" placeholder={keep} /></div>
            </div>)}
          {f.provider === "azure" && (
            <div className="cs-field"><label htmlFor="bd-azk">Account key (key1 / key2)</label><input id="bd-azk" type="password" value={f.account_key} onChange={set("account_key")} autoComplete="new-password" placeholder={keep} /></div>)}
          {f.provider === "gcs" && (
            <div className="cs-field"><label htmlFor="bd-sa">Service account key (JSON)</label>
              <textarea id="bd-sa" value={f.service_account_json} onChange={set("service_account_json")} placeholder={keep || '{"type": "service_account", ...}'} /></div>)}
          {f.provider === "oci" && (
            <>
              <div className="bk-choices" role="radiogroup" aria-label="OCI key">
                <button type="button" role="radio" aria-checked={f.oci_mode === "account"} className="cs-btn" onClick={() => setF({ ...f, oci_mode: "account" })}>Use a Cloud &amp; SSH keys account</button>
                <button type="button" role="radio" aria-checked={f.oci_mode === "own"} className="cs-btn" onClick={() => setF({ ...f, oci_mode: "own", oci_account_id: "" })}>Its own API key</button>
              </div>
              {f.oci_mode === "account" ? (
                <div className="cs-field"><label htmlFor="bd-ocia">Cloud &amp; SSH keys account</label>
                  <select id="bd-ocia" value={f.oci_account_id || ""} onChange={set("oci_account_id")}><option value="">Choose…</option>
                    {ociAccounts.map((a) => <option key={a.id} value={a.id}>{a.name} ({a.region})</option>)}</select>
                  {ociAccounts.length === 0 && <span className="cs-sub">No OCI key under Administration → Cloud &amp; SSH keys - add one there or use its own key.</span>}</div>
              ) : (
                <div className="wo-grid2">
                  <div className="cs-field"><label htmlFor="bd-ten">Tenancy OCID</label><input id="bd-ten" value={f.tenancy_ocid} onChange={set("tenancy_ocid")} className="wo-mono" placeholder={keep} /></div>
                  <div className="cs-field"><label htmlFor="bd-usr">User OCID</label><input id="bd-usr" value={f.user_ocid} onChange={set("user_ocid")} className="wo-mono" placeholder={keep} /></div>
                  <div className="cs-field"><label htmlFor="bd-fp">Fingerprint</label><input id="bd-fp" value={f.fingerprint} onChange={set("fingerprint")} className="wo-mono" placeholder={keep || "aa:bb:…"} /></div>
                  <div className="cs-field"><label htmlFor="bd-pp">Key passphrase (if any)</label><input id="bd-pp" type="password" value={f.passphrase} onChange={set("passphrase")} autoComplete="new-password" /></div>
                  <div className="cs-field bk-span2"><label htmlFor="bd-pk">Private key (PEM)</label><textarea id="bd-pk" value={f.private_key} onChange={set("private_key")} placeholder={keep || "-----BEGIN PRIVATE KEY-----"} /></div>
                </div>)}
            </>)}
        </fieldset>
        <label className="wo-check"><input type="checkbox" checked={!!f.enabled} onChange={set("enabled")} /> Enabled</label>
        <div className="wo-actions">
          <button type="submit" className="cs-btn cs-btn-primary" disabled={busy}>{busy ? "Saving…" : "Save"}</button>
          <button type="button" className="cs-btn" onClick={onClose} disabled={busy}>Cancel</button>
        </div>
      </form>
    </Drawer>
  );
}

function TestResult({ d }) {
  if (!d.last_test_at) return <span className="cs-sub">never tested</span>;
  return (
    <div>
      <span className={`bk-pill ${d.last_test_ok ? "bk-ok" : "bk-bad"}`}>{d.last_test_ok ? "works" : "failed"}</span> <span className="cs-sub">{when(d.last_test_at)}</span>
      {(d.last_test_detail || []).length > 0 && (
        <ul className="bk-steps" aria-label={`Test steps of ${d.name}`}>
          {d.last_test_detail.map((s, i) => <li key={i} className={s.ok ? "" : "bk-step-bad"}><b>{s.step}</b> {s.ok ? "ok" : "failed"} - {s.detail}</li>)}
        </ul>)}
    </div>
  );
}

export default function DestinationsTab({ destinations, catalog, reload, onMsg, addOpen, setAddOpen }) {
  const [edit, setEdit] = useState(null);
  const [confirm, setConfirm] = useState(null);
  const [testing, setTesting] = useState(null);
  const [perm, setPerm] = useState(null);
  const test = async (d) => {
    setTesting(d.id);
    try { const r = await api.post(`/backups/destinations/${d.id}/test`, {}, Q); onMsg(r.data?.message, r.data?.data?.ok ? null : r.data?.message); reload(); }
    catch (e) { onMsg(null, err(e)); } finally { setTesting(null); }
  };
  const remove = async (d) => {
    setConfirm(null);
    try { const r = await api.delete(`/backups/destinations/${d.id}`, Q); onMsg(r.data?.message); reload(); } catch (e) { onMsg(null, err(e)); }
  };
  const saved = (data, m) => { setEdit(null); setAddOpen(false); onMsg(m); reload(); };
  return (
    <section className="cs-card" aria-labelledby="bk-dest">
      <div className="cs-row"><h2 id="bk-dest">Destinations</h2><span className="cs-sub">{destinations ? `${destinations.length} bucket(s)` : ""}</span></div>
      {confirm && (
        <div className="wv-confirm" role="alertdialog" aria-label="Confirm delete">
          <span>Delete destination <b>{confirm.name}</b> and its stored credentials? Nothing in the bucket is touched.</span>
          <button type="button" className="cs-btn cs-btn-danger" onClick={() => remove(confirm)}>Delete</button>
          <button type="button" className="cs-btn" onClick={() => setConfirm(null)}>Cancel</button>
        </div>)}
      {destinations && destinations.length === 0 && (
        <div className="cs-empty bk-howto"><b>No destination yet.</b> Add the bucket backups go to: Oracle Cloud Object Storage (reuse a Cloud &amp; SSH keys
          API key), Amazon S3, Azure Blob Storage, Google Cloud Storage or an S3-compatible store (Linode Object Storage, Wasabi, MinIO), then press
          <b> Test</b> - it writes, reads back and deletes a small object.</div>)}
      {destinations && destinations.length > 0 && (
        <div className="cs-table-wrap"><table className="cs-table bk-table">
          <thead><tr><th>Destination</th><th>Where</th><th>Credentials</th><th>Last test</th><th aria-label="actions" /></tr></thead>
          <tbody>{destinations.map((d) => (
            <React.Fragment key={d.id}>
              <tr>
                <td><b>{d.name}</b>{!d.enabled && <span className="bk-pill bk-dim"> disabled</span>}<div className="cs-sub">{providerLabel(d.provider)}</div>
                  <div className="cs-sub">{d.used_by ? `${d.used_by} polic${d.used_by === 1 ? "y" : "ies"}` : "not used yet"}</div></td>
                <td className="wo-mono bk-wrap">{d.bucket}/{d.prefix || ""}<div className="cs-sub">{[d.region, d.endpoint, d.storage_class, d.sse].filter(Boolean).join(" · ")}</div></td>
                <td>{d.credential_hint || "—"}</td>
                <td className="bk-test"><TestResult d={d} /></td>
                <td><div className="wo-actions">
                  <button type="button" className="cs-btn" onClick={() => test(d)} disabled={testing === d.id} aria-label={`Test ${d.name}`}><LuFlaskConical aria-hidden="true" /> {testing === d.id ? "Testing…" : "Test"}</button>
                  <button type="button" className="cs-btn" onClick={() => setPerm(perm === d.id ? null : d.id)} aria-expanded={perm === d.id} aria-label={`Permissions for ${d.name}`}><LuShieldCheck aria-hidden="true" /> Permissions</button>
                  <button type="button" className="cs-btn" onClick={() => setEdit(d)} aria-label={`Edit ${d.name}`}><LuPencil aria-hidden="true" /> Edit</button>
                  <button type="button" className="cs-btn cs-btn-danger" onClick={() => setConfirm(d)} aria-label={`Delete ${d.name}`}><LuTrash2 aria-hidden="true" /> Delete</button>
                </div></td>
              </tr>
              {perm === d.id && d.iam && (
                <tr className="bk-sub-row"><td colSpan={5}>
                  <p className="wo-hint">Least privilege for this destination - grant exactly this to the credential stored here:</p>
                  <pre className="cs-pre bk-pre" aria-label={`Policy for ${d.name}`}>{d.iam.text}</pre>
                  <button type="button" className="cs-btn" onClick={() => copy(d.iam.text)}><LuCopy aria-hidden="true" /> Copy</button>
                  {(d.iam.notes || []).map((n, i) => <p key={i} className="wo-hint">{n}</p>)}
                </td></tr>)}
            </React.Fragment>))}</tbody>
        </table></div>)}
      {(addOpen || edit) && <DestinationForm initial={edit} catalog={catalog} onSaved={saved} onClose={() => { setEdit(null); setAddOpen(false); }} />}
    </section>
  );
}
