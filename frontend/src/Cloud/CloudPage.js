/* Cloud & SSH keys (v9.0) — /app/cloud, admin only.
     * Oracle Cloud accounts: the API key RADIS uses to create WAF gateway VMs and an OCI
       Network Load Balancer (tenancy / user OCID, fingerprint, private key by paste or file +
       optional passphrase, region, compartment). The key is stored encrypted and never shown
       again; Test checks it live; launch defaults come from live dropdowns after a test.
     * SSH keys: public keys added to every gateway machine RADIS creates.
   Nothing here is needed for the manual path (any server, one-line installer). */
import React, { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { LuCloud, LuKeyRound, LuPlus, LuPencil, LuTrash2, LuPlugZap, LuSlidersHorizontal, LuUpload } from "react-icons/lu";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import ImagePicker from "./ImagePicker";
import "../Console/Console.css";
import "../Waf/WafOps.css";
import "../Waf/WafOpsViews.css";
import "./Cloud.css";

export const err = (e) => {
  const d = e?.response?.data?.detail;
  if (Array.isArray(d)) return d.map((x) => x.msg || JSON.stringify(x)).join("; ");
  return d || e?.message || String(e);
};
const Q = { skipGlobalLoader: true };
const short = (s) => (s && s.length > 34 ? `${s.slice(0, 18)}…${s.slice(-10)}` : s || "—");
const when = (iso) => (iso ? new Date(iso).toLocaleString() : "never");

export function Confirm({ text, action, onYes, onNo, danger = true }) {
  return (
    <div className="wv-confirm" role="alertdialog" aria-label="Confirm">
      <span>{text}</span>
      <button type="button" className={`cs-btn ${danger ? "cs-btn-danger" : "cs-btn-primary"}`} onClick={onYes}>{action}</button>
      <button type="button" className="cs-btn" onClick={onNo}>Cancel</button>
    </div>
  );
}

/* a textarea that can also be filled from a file */
export function PasteOrFile({ id, label, value, onChange, accept, placeholder, hint, rows = 6 }) {
  const pick = (e) => {
    const f = e.target.files?.[0];
    if (!f) return;
    const r = new FileReader();
    r.onload = () => onChange(String(r.result || ""));
    r.readAsText(f);
    e.target.value = "";
  };
  return (
    <div className="cs-field">
      <div className="cs-row"><label htmlFor={id}>{label}</label>
        <label className="cs-btn wo-file-btn"><LuUpload aria-hidden="true" /> Choose file
          <input type="file" className="wo-file-input" accept={accept} aria-label={`${label} file`} onChange={pick} /></label></div>
      <textarea id={id} rows={rows} value={value} onChange={(e) => onChange(e.target.value)} placeholder={placeholder}
        spellCheck={false} autoComplete="off" className="cl-mono-area" />
      {hint && <span className="wo-hint">{hint}</span>}
    </div>
  );
}

/* ── account editor (add / edit) ─────────────────────────────────────────── */
const EMPTY = { name: "", region: "", tenancy_ocid: "", user_ocid: "", fingerprint: "", compartment_ocid: "", private_key: "", passphrase: "" };

function AccountEditor({ account, onSaved, onClose }) {
  const edit = !!account;
  const [f, setF] = useState(edit ? { ...EMPTY, ...account, compartment_ocid: account.compartment_ocid === account.tenancy_ocid ? "" : account.compartment_ocid,
    private_key: "", passphrase: "" } : EMPTY);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const set = (k) => (e) => setF({ ...f, [k]: typeof e === "string" ? e : e.target.value });
  const save = async (e) => {
    e.preventDefault(); setBusy(true); setError(null);
    const body = { name: f.name.trim(), region: f.region.trim(), tenancy_ocid: f.tenancy_ocid.trim(), user_ocid: f.user_ocid.trim(),
      fingerprint: f.fingerprint.trim(), compartment_ocid: f.compartment_ocid.trim() || (edit ? "" : null) };
    if (f.private_key.trim()) { body.private_key = f.private_key; body.passphrase = f.passphrase || null; }
    try {
      const r = edit ? await api.patch(`/cloud/accounts/${account.id}`, body, Q) : await api.post("/cloud/accounts", body, Q);
      onSaved(r.data?.data, r.data?.message);
    } catch (x) { setError(err(x)); setBusy(false); }
  };
  return (
    <Drawer className="wo-drawer" label={edit ? `Edit ${account.name}` : "Add Oracle Cloud account"} onClose={onClose} closeOnScrim={false} width="xl">
      <form className="wo-form" onSubmit={save} aria-label="Oracle Cloud account">
        <h2><LuCloud aria-hidden="true" /> {edit ? `Edit ${account.name}` : "Add an Oracle Cloud API key"}</h2>
        <p className="wo-hint">From OCI: Profile → your user → API keys → Add API key. The “Configuration file preview” shows the user, fingerprint,
          tenancy and region. The private key is stored encrypted and is never shown again.</p>
        {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
        <div className="wo-grid2">
          <div className="cs-field"><label htmlFor="ca-name">Name in RADIS</label>
            <input id="ca-name" required maxLength={120} value={f.name} onChange={set("name")} /></div>
          <div className="cs-field"><label htmlFor="ca-region">Region identifier</label>
            <input id="ca-region" required value={f.region} onChange={set("region")} placeholder="region= line of the preview" /></div>
        </div>
        <div className="cs-field"><label htmlFor="ca-tenancy">Tenancy OCID</label>
          <input id="ca-tenancy" required className="wo-mono" value={f.tenancy_ocid} onChange={set("tenancy_ocid")} placeholder="ocid1.tenancy.oc1.." /></div>
        <div className="cs-field"><label htmlFor="ca-user">User OCID</label>
          <input id="ca-user" required className="wo-mono" value={f.user_ocid} onChange={set("user_ocid")} placeholder="ocid1.user.oc1.." /></div>
        <div className="wo-grid2">
          <div className="cs-field"><label htmlFor="ca-fp">Key fingerprint</label>
            <input id="ca-fp" required className="wo-mono" value={f.fingerprint} onChange={set("fingerprint")} placeholder="xx:xx:…  (16 pairs)" /></div>
          <div className="cs-field"><label htmlFor="ca-comp">Compartment OCID (empty = the tenancy)</label>
            <input id="ca-comp" className="wo-mono" value={f.compartment_ocid} onChange={set("compartment_ocid")} placeholder="ocid1.compartment.oc1.." /></div>
        </div>
        <PasteOrFile id="ca-key" label={edit ? "Private key — leave empty to keep the stored key" : "Private key (PEM)"} value={f.private_key}
          onChange={set("private_key")} accept=".pem,.key,.txt" placeholder="-----BEGIN PRIVATE KEY-----" rows={7}
          hint="Paste the .pem file you downloaded with the API key, or choose the file. RADIS checks that it matches the fingerprint." />
        <div className="cs-field"><label htmlFor="ca-pass">Passphrase (only for an encrypted key)</label>
          <input id="ca-pass" type="password" autoComplete="new-password" value={f.passphrase} onChange={set("passphrase")} /></div>
        <div className="wo-actions">
          <button type="submit" className="cs-btn cs-btn-primary" disabled={busy || (!edit && !f.private_key.trim())}>Save</button>
          <button type="button" className="cs-btn" onClick={onClose}>Cancel</button>
        </div>
      </form>
    </Drawer>
  );
}

/* ── launch defaults (live dropdowns) ─────────────────────────────────────── */
export function useLookup(accountId, kind, params, enabled = true) {
  const [s, setS] = useState({ data: null, error: null, loading: false });
  const key = JSON.stringify(params || {});
  useEffect(() => {
    if (!accountId || !enabled) { setS({ data: null, error: null, loading: false }); return undefined; }
    let live = true;
    setS((p) => ({ ...p, loading: true, error: null }));
    api.get(`/cloud/accounts/${accountId}/${kind}`, { ...Q, params: JSON.parse(key) })
      .then((r) => live && setS({ data: r.data?.data || [], error: null, loading: false }))
      .catch((e) => live && setS({ data: null, error: err(e), loading: false }));
    return () => { live = false; };
  }, [accountId, kind, key, enabled]);
  return s;
}

function DefaultsEditor({ account, onSaved, onClose }) {
  const d = account.defaults || {};
  const [f, setF] = useState({ availability_domain: d.availability_domain || "", subnet_id: d.subnet_id || "", shape: d.shape || "",
    ocpus: d.ocpus ?? "", memory_gb: d.memory_gb ?? "", image_id: d.image_id || "", boot_volume_gb: d.boot_volume_gb ?? "",
    assign_public_ip: d.assign_public_ip ?? true, nlb_subnet_id: d.nlb_subnet_id || "", control_url: d.control_url || "" });
  const [error, setError] = useState(null);
  const ads = useLookup(account.id, "availability-domains");
  const subnets = useLookup(account.id, "subnets");
  const shapes = useLookup(account.id, "shapes", { availability_domain: f.availability_domain || undefined }, !!f.availability_domain);
  const [imgErr, setImgErr] = useState(null);
  const shape = (shapes.data || []).find((s) => s.shape === f.shape);
  const set = (k) => (e) => setF({ ...f, [k]: e.target.type === "checkbox" ? e.target.checked : e.target.value });
  const save = async (e) => {
    e.preventDefault(); setError(null);
    const num = (v) => (v === "" || v == null ? null : Number(v));
    const defaults = { ...f, ocpus: num(f.ocpus), memory_gb: num(f.memory_gb), boot_volume_gb: num(f.boot_volume_gb) };
    Object.keys(defaults).forEach((k) => { if (defaults[k] === "" || defaults[k] == null) delete defaults[k]; });
    try { const r = await api.patch(`/cloud/accounts/${account.id}`, { defaults }, Q); onSaved(r.data?.data, "launch defaults saved"); }
    catch (x) { setError(err(x)); }
  };
  const lookErr = ads.error || subnets.error || shapes.error || imgErr;
  return (
    <Drawer className="wo-drawer" label={`Launch defaults ${account.name}`} onClose={onClose} closeOnScrim={false} width="xl">
      <form className="wo-form" onSubmit={save} aria-label={`Launch defaults ${account.name}`}>
        <h2><LuSlidersHorizontal aria-hidden="true" /> Launch defaults — {account.name}</h2>
        <p className="wo-hint">Prefilled when a WAF node is created automatically in this account; every value can still be changed there.
          The lists are read live from Oracle Cloud: every image the region offers for the shape — Oracle Linux, Ubuntu, your custom
          images and the Marketplace CentOS Stream / Rocky Linux / AlmaLinux images (those need their terms accepted once).</p>
        {(error || lookErr) && <div className="cs-msg cs-msg-err" role="alert">{error || lookErr}</div>}
        <div className="wo-grid2">
          <div className="cs-field"><label htmlFor="df-ad">Availability domain</label>
            <select id="df-ad" value={f.availability_domain} onChange={set("availability_domain")}>
              <option value="">{ads.loading ? "loading…" : "— choose —"}</option>
              {(ads.data || []).map((a) => <option key={a.name} value={a.name}>{a.name}</option>)}</select></div>
          <div className="cs-field"><label htmlFor="df-subnet">Subnet for the gateways</label>
            <select id="df-subnet" value={f.subnet_id} onChange={set("subnet_id")}>
              <option value="">{subnets.loading ? "loading…" : "— choose —"}</option>
              {(subnets.data || []).map((s) => <option key={s.id} value={s.id}>{s.vcn} / {s.name} {s.cidr} ({s.public ? "public" : "private"})</option>)}</select></div>
          <div className="cs-field"><label htmlFor="df-shape">Shape</label>
            <select id="df-shape" value={f.shape} onChange={set("shape")} disabled={!f.availability_domain}>
              <option value="">{!f.availability_domain ? "choose the AD first" : shapes.loading ? "loading…" : "— choose —"}</option>
              {(shapes.data || []).map((s) => <option key={s.shape} value={s.shape}>{s.shape}{s.flexible ? " (flexible)" : ""}</option>)}</select></div>
          <ImagePicker accountId={account.id} shape={f.shape} value={f.image_id} onChange={(image_id) => setF((p) => ({ ...p, image_id }))}
            idPrefix="df" onError={setImgErr} />
          {shape?.flexible && <>
            <div className="cs-field"><label htmlFor="df-ocpu">OCPUs ({shape.ocpus_min}–{shape.ocpus_max})</label>
              <input id="df-ocpu" type="number" min={shape.ocpus_min || 1} max={shape.ocpus_max || 64} step="1" value={f.ocpus} onChange={set("ocpus")} /></div>
            <div className="cs-field"><label htmlFor="df-mem">Memory GB ({shape.memory_min_gb}–{shape.memory_max_gb})</label>
              <input id="df-mem" type="number" min={shape.memory_min_gb || 1} max={shape.memory_max_gb || 1024} step="1" value={f.memory_gb} onChange={set("memory_gb")} /></div>
          </>}
          <div className="cs-field"><label htmlFor="df-boot">Boot volume GB (empty = image default)</label>
            <input id="df-boot" type="number" min="50" max="2048" value={f.boot_volume_gb} onChange={set("boot_volume_gb")} /></div>
          <div className="cs-field"><label htmlFor="df-nlb">Subnet for the load balancer (public)</label>
            <select id="df-nlb" value={f.nlb_subnet_id} onChange={set("nlb_subnet_id")}>
              <option value="">same as the gateways</option>
              {(subnets.data || []).filter((s) => s.public).map((s) => <option key={s.id} value={s.id}>{s.vcn} / {s.name} {s.cidr}</option>)}</select></div>
        </div>
        <label className="wo-check"><input type="checkbox" checked={!!f.assign_public_ip} onChange={set("assign_public_ip")} /> Give each new gateway a public IP
          (needed in a public subnet; in a private subnet the VM reaches RADIS through a NAT gateway)</label>
        <div className="cs-field"><label htmlFor="df-url">RADIS address the new VMs call (empty = the address you use for this console)</label>
          <input id="df-url" className="wo-mono" value={f.control_url} onChange={set("control_url")} placeholder="http://<RADIS public or private IP>:8000" /></div>
        <div className="wo-actions">
          <button type="submit" className="cs-btn cs-btn-primary">Save</button>
          <button type="button" className="cs-btn" onClick={onClose}>Cancel</button>
        </div>
      </form>
    </Drawer>
  );
}

/* ── SSH key editor ───────────────────────────────────────────────────────── */
function SshKeyEditor({ onSaved, onClose }) {
  const [f, setF] = useState({ name: "", public_key: "", add_to_gateways: true });
  const [error, setError] = useState(null);
  const save = async (e) => {
    e.preventDefault(); setError(null);
    try { const r = await api.post("/cloud/ssh-keys", { ...f, name: f.name.trim() }, Q); onSaved(r.data?.data, r.data?.message); }
    catch (x) { setError(err(x)); }
  };
  return (
    <Drawer className="wo-drawer" label="Add SSH key" onClose={onClose} closeOnScrim={false}>
      <form className="wo-form" onSubmit={save} aria-label="Add SSH key">
        <h2><LuKeyRound aria-hidden="true" /> Add an SSH public key</h2>
        {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
        <div className="cs-field"><label htmlFor="sk-name">Name</label>
          <input id="sk-name" required maxLength={120} value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="whose key, which laptop" /></div>
        <PasteOrFile id="sk-key" label="Public key (one line)" value={f.public_key} onChange={(v) => setF({ ...f, public_key: v })} accept=".pub,.txt"
          placeholder="ssh-ed25519 AAAA… user@host" rows={4} hint="The content of the .pub file (ssh-ed25519, ssh-rsa 2048+ or ecdsa). Never the private key." />
        <label className="wo-check"><input type="checkbox" checked={f.add_to_gateways} onChange={(e) => setF({ ...f, add_to_gateways: e.target.checked })} />
          Add to new gateway machines RADIS creates</label>
        <div className="wo-actions">
          <button type="submit" className="cs-btn cs-btn-primary" disabled={!f.public_key.trim()}>Save</button>
          <button type="button" className="cs-btn" onClick={onClose}>Cancel</button>
        </div>
      </form>
    </Drawer>
  );
}

/* ── v9.15.1: the private half of an SSH key ─────────────────────────────── */
export function SshPrivateEditor({ sshKey, onSaved, onClose }) {
  const [f, setF] = useState({ private_key: "", passphrase: "" });
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const save = async (e) => {
    e.preventDefault(); setError(null); setBusy(true);
    try {
      const r = await api.put(`/cloud/ssh-keys/${sshKey.id}/private-key`, { private_key: f.private_key, ...(f.passphrase ? { passphrase: f.passphrase } : {}) }, Q);
      onSaved(r.data?.data, r.data?.message);
    } catch (x) { setError(err(x)); }
    setBusy(false);
  };
  return (
    <Drawer className="wo-drawer" label={`Private key of ${sshKey.name}`} onClose={onClose} closeOnScrim={false}>
      <form className="wo-form" onSubmit={save} aria-label={`Private key of ${sshKey.name}`} autoComplete="off">
        <h2><LuKeyRound aria-hidden="true" /> Private key of {sshKey.name}</h2>
        <p className="cs-sub">With the private half stored, the console signs in to the gateway machines this key was attached to when they were created -
          for Restart / stop, Host logs and Update gateways - and nothing has to be prepared on the hosts. It is stored encrypted, is never shown again
          and never written to a log. It must be the pair of the public key {sshKey.fingerprint}.</p>
        <p className="cs-sub"><b>What this means:</b> on those machines this key belongs to a user with full administrator rights (opc, ubuntu) or to root.
          The console still runs only its fixed commands, but whoever controls the RADIS server controls those machines.</p>
        {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
        <PasteOrFile id="sk-priv" label="Private key (the file without .pub)" value={f.private_key} onChange={(v) => setF({ ...f, private_key: v })} accept=".pem,.key,.txt,*"
          placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" rows={7} hint="The whole file, from -----BEGIN to -----END. A PuTTY .ppk must be exported as OpenSSH key first." />
        <div className="cs-field"><label htmlFor="sk-pass">Passphrase of the key (only when it has one)</label>
          <input id="sk-pass" type="password" autoComplete="new-password" value={f.passphrase} onChange={(e) => setF({ ...f, passphrase: e.target.value })} /></div>
        <div className="wo-actions">
          <button type="submit" className="cs-btn cs-btn-primary" disabled={busy || f.private_key.trim().length < 100}>{busy ? "Checking..." : "Save"}</button>
          <button type="button" className="cs-btn" onClick={onClose}>Cancel</button>
        </div>
      </form>
    </Drawer>
  );
}

/* ── the page ────────────────────────────────────────────────────────────── */
export default function CloudPage() {
  const [accounts, setAccounts] = useState(null);
  const [keys, setKeys] = useState(null);
  const [error, setError] = useState(null);
  const [msg, setMsg] = useState(null);
  const [drawer, setDrawer] = useState(null);       // {kind: account|defaults|key, account?}
  const [confirm, setConfirm] = useState(null);
  const [testing, setTesting] = useState(null);

  const load = useCallback(async () => {
    try {
      const [a, k] = await Promise.all([api.get("/cloud/accounts", Q), api.get("/cloud/ssh-keys", Q)]);
      setAccounts(a.data?.data || []); setKeys(k.data?.data || []);
    } catch (e) {
      setError(e?.response?.status === 403 ? "Only an admin can manage cloud accounts and SSH keys." : err(e));
    }
  }, []);
  useEffect(() => { load(); }, [load]);

  const done = (_, m) => { setDrawer(null); setMsg(m || "saved"); setError(null); load(); };
  const test = async (a) => {
    setTesting(a.id); setMsg(null); setError(null);
    try {
      const r = await api.post(`/cloud/accounts/${a.id}/test`, {}, Q);
      if (r.data?.data?.ok) setMsg(`${a.name}: connection works`); else setError(`${a.name}: ${r.data?.data?.last_test_error}`);
      await load();
    } catch (e) { setError(err(e)); } finally { setTesting(null); }
  };
  const remove = (what, url, name) => setConfirm({ text: what, action: "Delete", run: async () => {
    setConfirm(null);
    try { await api.delete(url, Q); setMsg(`${name} deleted`); setError(null); load(); } catch (e) { setError(err(e)); }
  } });
  const toggleKey = async (k) => {
    try { await api.patch(`/cloud/ssh-keys/${k.id}`, { add_to_gateways: !k.add_to_gateways }, Q); setError(null); load(); } catch (e) { setError(err(e)); }
  };

  return (
    <div className="cs-page cl-page">
      <header className="cs-head">
        <div><h1>Cloud &amp; SSH keys</h1>
          <p className="cs-lede">The Oracle Cloud API key lets RADIS create WAF gateway VMs and a Network Load Balancer for you (WAF → Admin → Add node →
            Automatic). SSH keys go into every machine it creates. Not needed for the manual path — any server with the one-line installer.</p></div>
        <Link className="cs-btn" to="/app/waf?tab=admin">WAF → Admin</Link>
      </header>
      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
      {confirm && <Confirm text={confirm.text} action={confirm.action} onYes={confirm.run} onNo={() => setConfirm(null)} />}

      <section className="cs-card" aria-labelledby="cl-oci">
        <div className="cs-row">
          <h2 id="cl-oci"><LuCloud aria-hidden="true" /> Oracle Cloud accounts</h2>
          <button type="button" className="cs-btn cs-btn-primary" onClick={() => setDrawer({ kind: "account" })} disabled={accounts === null}>
            <LuPlus aria-hidden="true" /> Add account</button>
        </div>
        {accounts && accounts.length === 0 && (
          <div className="cs-empty cl-howto">
            <b>No Oracle Cloud account.</b> To let RADIS create gateway VMs:
            <ol>
              <li>In the OCI console create (or pick) a user for RADIS and a group it belongs to.</li>
              <li>Give the group policies in the compartment for the gateways: <code>manage instance-family</code>, <code>use virtual-network-family</code>,
                <code>manage network-load-balancers</code> and <code>read app-catalog-listing</code> (e.g. “Allow group &lt;group&gt; to manage instance-family in compartment &lt;compartment&gt;”).</li>
              <li>User → API keys → Add API key → Generate API key pair → download the private key → Add. Copy the values of the configuration file preview.</li>
              <li>Add account here, paste the values and the private key, Save, then Test.</li>
            </ol>
          </div>)}
        {accounts && accounts.length > 0 && (
          <div className="cs-table-wrap">
            <table className="cs-table">
              <thead><tr><th>Account</th><th>Tenancy / compartment</th><th>Key</th><th>Connection</th><th>Defaults</th><th aria-label="actions" /></tr></thead>
              <tbody>{accounts.map((a) => (
                <tr key={a.id}>
                  <td><b>{a.name}</b><div className="cs-sub">{a.region}</div></td>
                  <td className="wo-mono cl-ocid"><div title={a.tenancy_ocid}>{short(a.tenancy_ocid)}</div>
                    <div className="cs-sub" title={a.compartment_ocid}>{a.compartment_ocid === a.tenancy_ocid ? "root compartment" : short(a.compartment_ocid)}</div></td>
                  <td><div className="wo-mono">{a.fingerprint}</div><div className="cs-sub">{a.key_hint}</div></td>
                  <td>{a.last_test_ok === true ? <span className="wo-pill wo-ok">works</span> : a.last_test_ok === false ? <span className="wo-pill wo-bad">failed</span>
                    : <span className="wo-pill">not tested</span>}
                    <div className="cs-sub">{a.last_test_at ? `tested ${when(a.last_test_at)}` : "run Test"}</div>
                    {a.last_test_ok && a.last_test_detail && <div className="cs-sub">user {a.last_test_detail.user} · {a.last_test_detail.availability_domains?.length} AD(s)</div>}
                    {a.last_test_ok === false && <div className="cs-sub cl-danger wo-wrap">{a.last_test_error}</div>}</td>
                  <td className="cs-sub">{a.defaults?.shape ? `${a.defaults.shape}${a.defaults.ocpus ? ` · ${a.defaults.ocpus} OCPU` : ""}` : "none"}
                    {a.in_use?.load_balancers > 0 && <div>{a.in_use.load_balancers} load balancer(s)</div>}</td>
                  <td><div className="wo-actions">
                    <button type="button" className="cs-btn" onClick={() => test(a)} disabled={testing === a.id}><LuPlugZap aria-hidden="true" /> {testing === a.id ? "Testing…" : "Test"}</button>
                    <button type="button" className="cs-btn" disabled={!a.last_test_ok} title={a.last_test_ok ? "" : "run a successful Test first"}
                      onClick={() => setDrawer({ kind: "defaults", account: a })}><LuSlidersHorizontal aria-hidden="true" /> Defaults</button>
                    <button type="button" className="cs-btn" onClick={() => setDrawer({ kind: "account", account: a })}><LuPencil aria-hidden="true" /> Edit</button>
                    <button type="button" className="cs-btn cs-btn-danger" onClick={() => remove(`Delete the Oracle Cloud account ${a.name} and its stored key? VMs and load balancers it created stay in OCI.`,
                      `/cloud/accounts/${a.id}`, a.name)}><LuTrash2 aria-hidden="true" /> Delete</button>
                  </div></td>
                </tr>))}</tbody>
            </table>
          </div>)}
      </section>

      <section className="cs-card" aria-labelledby="cl-ssh">
        <div className="cs-row">
          <h2 id="cl-ssh"><LuKeyRound aria-hidden="true" /> SSH keys</h2>
          <button type="button" className="cs-btn cs-btn-primary" onClick={() => setDrawer({ kind: "key" })} disabled={keys === null}><LuPlus aria-hidden="true" /> Add key</button>
        </div>
        {keys && keys.length === 0 && <div className="cs-empty">No SSH key. Create one on your computer with <code>ssh-keygen -t ed25519</code> and add the content of the
          <code>.pub</code> file — without a key you can reach the gateway VMs only through the OCI serial console.</div>}
        {keys && keys.length > 0 && (
          <div className="cs-table-wrap">
            <table className="cs-table">
              <thead><tr><th>Name</th><th>Type</th><th>Fingerprint</th><th>New gateway machines</th><th>Private key (console sign-in)</th><th aria-label="actions" /></tr></thead>
              <tbody>{keys.map((k) => (
                <tr key={k.id}>
                  <td><b>{k.name}</b>{k.comment && <div className="cs-sub">{k.comment}</div>}</td>
                  <td className="cs-sub">{k.key_type} · {k.bits} bit</td>
                  <td className="wo-mono wo-wrap">{k.fingerprint}</td>
                  <td><label className="wo-check"><input type="checkbox" checked={k.add_to_gateways} onChange={() => toggleKey(k)}
                    aria-label={`add ${k.name} to new gateway machines`} /> {k.add_to_gateways ? "added" : "not added"}</label></td>
                  <td>{k.has_private_key
                    ? (<><span className="wo-pill wo-ok">stored</span><div className="cs-sub">by {k.private_by}</div>
                      <div className="wo-actions"><button type="button" className="cs-btn" aria-label={`Replace the private key of ${k.name}`} onClick={() => setDrawer({ kind: "private", key: k })}>Replace</button>
                        <button type="button" className="cs-btn cs-btn-danger" aria-label={`Remove the private key of ${k.name}`}
                          onClick={() => remove(`Remove the stored private key of ${k.name}? Gateway hosts the console reaches with it can no longer be reached until it is stored again. The public key and the machines are not touched.`, `/cloud/ssh-keys/${k.id}/private-key`, `private key of ${k.name}`)}>Remove</button></div></>)
                    : (<><span className="cs-sub">not stored</span>
                      <div className="wo-actions"><button type="button" className="cs-btn" aria-label={`Add the private key of ${k.name}`} onClick={() => setDrawer({ kind: "private", key: k })}>Add private key</button></div></>)}</td>
                  <td><div className="wo-actions"><button type="button" className="cs-btn cs-btn-danger"
                    onClick={() => remove(`Delete the SSH key ${k.name}? Machines created earlier keep it in authorized_keys.`, `/cloud/ssh-keys/${k.id}`, k.name)}>
                    <LuTrash2 aria-hidden="true" /> Delete</button></div></td>
                </tr>))}</tbody>
            </table>
          </div>)}
      </section>

      {drawer?.kind === "account" && <AccountEditor account={drawer.account} onSaved={done} onClose={() => setDrawer(null)} />}
      {drawer?.kind === "defaults" && <DefaultsEditor account={drawer.account} onSaved={done} onClose={() => setDrawer(null)} />}
      {drawer?.kind === "key" && <SshKeyEditor onSaved={done} onClose={() => setDrawer(null)} />}
      {drawer?.kind === "private" && <SshPrivateEditor sshKey={drawer.key} onSaved={done} onClose={() => setDrawer(null)} />}
    </div>
  );
}
