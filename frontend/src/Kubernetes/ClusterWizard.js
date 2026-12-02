/** Add / edit a cluster (shared Drawer, Save / Cancel). Mode: API | Agent on each node | Both.
    API access: API server URL + CA bundle + service-account bearer token, OR an uploaded kubeconfig (pick a context;
    exec / auth-provider plugins are refused with the reason). TLS verification is on by default; optional proxy and
    namespaces. Secrets are sent once and never shown again. Help: the read-only ClusterRole YAML (+ optional operator
    role), shell-labelled kubectl commands and notes for OKE / EKS / AKS / GKE / self-managed.
    Agent on each node: the DaemonSet YAML rendered by the Containers area (GET /containers/k8s/daemonset.yaml), with
    copy / download and the kubectl apply command card (Linux - bash). */
import React, { useEffect, useState } from "react";
import { LuCopy, LuDownload, LuUpload } from "react-icons/lu";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import { Q, errText } from "../CloudMon/CloudMonParts";
import CommandCards from "../InstallationProcess/CommandCards";
import ServerAddressPicker from "../InstallationProcess/ServerAddressPicker";
import useCopyFlash from "../hooks/useCopyFlash";
import { MODES, downloadText } from "./k8sFormat";

const NAME_RE = /^[a-z0-9]([-a-z0-9]{0,38}[a-z0-9])?$/;
const NOT_INSTALLED = "The node-agent DaemonSet generator (Containers, RADIS 9.4) is not installed on this server yet. Update the RADIS server, then open this panel again — nothing has to change on the cluster record.";
const list = (s) => String(s || "").split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);

function readFile(e, cb) {
  const f = e.target.files?.[0];
  if (!f) return;
  const r = new FileReader();
  r.onload = () => cb(String(r.result || ""));
  r.readAsText(f);
}

function YamlBlock({ id, title, text, filename }) {
  const [flash, copy] = useCopyFlash();
  return (
    <div className="k8-yamlblock">
      <div className="cm-toolbar"><b>{title}</b><span className="cm-right">
        <button type="button" className="cs-btn" onClick={() => copy(id, text)}><LuCopy aria-hidden="true" /> {flash.id === id ? (flash.ok ? "Copied" : "Select and copy by hand") : "Copy"}</button>
        <button type="button" className="cs-btn" onClick={() => downloadText(filename, text, "application/yaml")}><LuDownload aria-hidden="true" /> Download {filename}</button></span></div>
      <pre className="cm-pre k8-yaml">{text}</pre>
    </div>
  );
}

export function ApiHelp({ help }) {
  if (!help) return null;
  return (
    <details className="k8-help">
      <summary className="cm-note"><b>How to create a read-only service account</b> (OKE, EKS, AKS, GKE, self-managed)</summary>
      <p className="cm-note">{help.exec_note}</p>
      <div className="cs-table-wrap cm-table-wrap"><table className="cs-table"><thead><tr><th>Cluster</th><th>Get a kubeconfig once (admin workstation)</th><th>Note</th></tr></thead>
        <tbody>{help.providers.map((p) => <tr key={p.id}><td>{p.label}</td><td className="cm-mono wrap">{p.kubeconfig}</td><td className="wrap">{p.note}</td></tr>)}</tbody></table></div>
      <YamlBlock id="ro" title="1. Read-only ClusterRole, ServiceAccount and token Secret (no Secrets are ever read)" text={help.readonly_yaml} filename="guardlynx-k8s-readonly.yaml" />
      <CommandCards cards={help.commands} os="linux" title="2. Apply it and print the token, CA and server URL" testId="k8-setup-cards"
        hint="Run on a workstation where kubectl already talks to the cluster as an administrator." macNote={help.macos} />
      <YamlBlock id="op" title="Optional: operator role for the console's actions (delete pod, restart / scale, cordon)" text={help.operator_yaml} filename="guardlynx-k8s-operator.yaml" />
    </details>
  );
}

function AgentSection({ name, help }) {
  const [server, setServer] = useState("");
  const [yamlText, setYaml] = useState(null);
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(false);
  const valid = NAME_RE.test(name || "");
  const load = async () => {
    setBusy(true); setErr(null); setYaml(null);
    try {
      const r = await api.get("/containers/k8s/daemonset.yaml", { ...Q, params: { cluster: name, server: server || undefined }, responseType: "text" });
      const text = typeof r.data === "string" ? r.data : JSON.stringify(r.data, null, 2);
      // a server without the endpoint answers the console's index.html (SPA fallback) instead of a 404
      if (String(r.headers?.["content-type"] || "").includes("text/html") || /^\s*<(!doctype|html)/i.test(text)) setErr(NOT_INSTALLED);
      else setYaml(text);
    } catch (e) {
      if (e?.response?.status === 404) setErr(NOT_INSTALLED);
      else setErr(errText(e));
    } finally { setBusy(false); }
  };
  const file = `guardlynx-node-agent-${name || "cluster"}.yaml`;
  return (
    <fieldset className="k8-fieldset"><legend>Agent on each node (DaemonSet)</legend>
      <p className="cm-note">{help?.agent_note || "The RADIS Linux agent runs on every node as a DaemonSet; nodes appear as agents named <cluster>-<node>."} The agents use the server address below.</p>
      <ServerAddressPicker value={server} onChange={(v) => setServer(v)} />
      <div className="cm-actions"><button type="button" className="cs-btn cs-btn-primary" onClick={load} disabled={!valid || busy}>{busy ? "Loading…" : "Show DaemonSet YAML"}</button>
        {!valid && <span className="cm-muted">enter a valid cluster name first</span>}</div>
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      {yamlText && <>
        <YamlBlock id="ds" title={`DaemonSet for ${name}`} text={yamlText} filename={file} />
        <p className="wo-hint">This manifest holds a new enrollment token. RADIS does not keep it and cannot show it again - download it now and keep it private.</p>
        <CommandCards os="linux" testId="k8-ds-cards" title="Apply it" hint="Download the YAML first, then on a workstation with kubectl admin access to this cluster:" macNote={help?.macos}
          cards={[{ id: "ds-apply", os: "linux", shell: "bash", label: "Linux - bash (admin workstation with kubectl): deploy the node agent", command: `kubectl apply -f ${file}`,
            what: `Creates the RADIS namespace, service account, enrollment Secret and DaemonSet; one agent per node appears as ${name}-<node>.` }]} />
      </>}
    </fieldset>
  );
}

const EMPTY = { name: "", mode: "both", auth_kind: "token", api_server: "", ca_pem: "", token: "", kubeconfig: "", context: "", verify_tls: true, proxy_url: "", namespaces: "", enabled: true };

export default function ClusterWizard({ cluster, onSaved, onClose }) {
  const edit = !!cluster;
  const [f, setF] = useState(() => (edit ? { ...EMPTY, name: cluster.name, mode: cluster.mode, auth_kind: cluster.auth_kind && cluster.auth_kind !== "none" ? cluster.auth_kind : "token",
    api_server: cluster.api_server || "", verify_tls: cluster.verify_tls, proxy_url: cluster.proxy_url || "", namespaces: (cluster.namespaces || []).join(", "), enabled: cluster.enabled,
    context: cluster.kube_context || "" } : EMPTY));
  const [help, setHelp] = useState(null);
  const [ctxs, setCtxs] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => { api.get("/k8s/help", Q).then((r) => setHelp(r.data?.data)).catch(() => {}); }, []);
  const set = (k) => (e) => setF({ ...f, [k]: e?.target ? (e.target.type === "checkbox" ? e.target.checked : e.target.value) : e });
  const api_ = f.mode !== "agent";
  const readContexts = async () => {
    setError(null); setCtxs(null);
    try {
      const r = await api.post("/k8s/kubeconfig/contexts", { kubeconfig: f.kubeconfig }, Q);
      const d = r.data?.data;
      setCtxs(d);
      const pick = d.contexts.find((c) => c.name === d.current && c.supported) || d.contexts.find((c) => c.supported);
      setF((x) => ({ ...x, context: pick?.name || "", api_server: pick?.server || x.api_server }));
    } catch (e) { setError(errText(e)); }
  };
  const save = async (e) => {
    e.preventDefault(); setBusy(true); setError(null);
    const body = { name: f.name.trim(), mode: f.mode, enabled: f.enabled, verify_tls: f.verify_tls, namespaces: list(f.namespaces) };
    if (api_) {
      body.auth_kind = f.auth_kind;
      body.proxy_url = f.proxy_url.trim();
      if (f.ca_pem.trim()) body.ca_pem = f.ca_pem.trim();
      if (f.auth_kind === "token") {
        body.api_server = f.api_server.trim();
        if (f.token.trim()) body.token = f.token.trim();
      } else {
        if (f.kubeconfig.trim()) { body.kubeconfig = f.kubeconfig; body.context = f.context || undefined; }
        if (edit && f.api_server.trim() && f.api_server.trim() !== cluster.api_server) body.api_server = f.api_server.trim();
      }
    }
    try {
      const r = edit ? await api.patch(`/k8s/clusters/${cluster.id}`, body, Q) : await api.post("/k8s/clusters", body, Q);
      onSaved(r.data?.data, r.data?.message);
    } catch (x) { setError(errText(x)); setBusy(false); }
  };
  const ctx = ctxs?.contexts.find((c) => c.name === f.context);
  return (
    <Drawer title={edit ? `Edit ${cluster.name}` : "Add cluster"} onClose={onClose} width="xl" footer={false} className="cm-drawer k8-wizard">
      <form className="cm-form" onSubmit={save}>
        <div className="cs-field"><label htmlFor="k8-name">Cluster name</label>
          <input id="k8-name" value={f.name} onChange={set("name")} required placeholder="oke-prod" pattern="[a-z0-9]([-a-z0-9]{0,38}[a-z0-9])?" />
          <span className="wo-hint">lowercase letters, digits and dashes (a DNS label) — node agents are named {f.name || "<name>"}-&lt;node&gt;</span></div>
        <div className="cs-field"><span className="k8-label" id="k8-mode-l">How to monitor</span>
          <div className="cm-providers" role="radiogroup" aria-labelledby="k8-mode-l">
            {Object.entries(MODES).map(([id, m]) => <button type="button" key={id} role="radio" aria-checked={f.mode === id} className={f.mode === id ? "on" : ""} onClick={() => setF({ ...f, mode: id })}>{m.label}</button>)}
          </div>
          <span className="wo-hint">{MODES[f.mode].hint}</span></div>

        {api_ && (
          <fieldset className="k8-fieldset"><legend>API access</legend>
            <div className="cm-providers" role="radiogroup" aria-label="Credentials">
              <button type="button" role="radio" aria-checked={f.auth_kind === "token"} className={f.auth_kind === "token" ? "on" : ""} onClick={() => setF({ ...f, auth_kind: "token" })}>Service-account token</button>
              <button type="button" role="radio" aria-checked={f.auth_kind === "kubeconfig"} className={f.auth_kind === "kubeconfig" ? "on" : ""} onClick={() => setF({ ...f, auth_kind: "kubeconfig" })}>Upload kubeconfig</button>
            </div>
            {edit && cluster.credential_hint && <div className="cm-note">Stored: {cluster.credential_hint}{cluster.has_ca ? " · custom CA" : ""}. Leave the secret fields empty to keep them.</div>}
            {f.auth_kind === "token" ? (
              <>
                <div className="cs-field"><label htmlFor="k8-server">API server URL</label><input id="k8-server" value={f.api_server} onChange={set("api_server")} placeholder="https://10.0.0.5:6443" required={!edit} /></div>
                <div className="cs-field"><label htmlFor="k8-token">Bearer token (service account)</label>
                  <input id="k8-token" type="password" value={f.token} onChange={set("token")} placeholder={edit ? "(unchanged)" : "eyJhbGciOi…"} autoComplete="new-password" required={!edit} />
                  <span className="wo-hint">Stored encrypted, never shown again.</span></div>
              </>
            ) : (
              <>
                <div className="cs-field"><label htmlFor="k8-kc">kubeconfig</label>
                  <textarea id="k8-kc" rows={6} value={f.kubeconfig} onChange={set("kubeconfig")} placeholder={edit ? "(unchanged — paste a new one to replace it)" : "apiVersion: v1\nkind: Config\n…"} spellCheck={false} />
                  <span className="cm-actions"><label className="cs-btn k8-file"><LuUpload aria-hidden="true" /> Load file<input type="file" accept=".yaml,.yml,.conf,.config,*" onChange={(e) => readFile(e, (t) => setF((x) => ({ ...x, kubeconfig: t })))} /></label>
                    <button type="button" className="cs-btn" onClick={readContexts} disabled={!f.kubeconfig.trim()}>Read contexts</button></span>
                  <span className="wo-hint">Export with <span className="cm-mono">kubectl config view --raw --flatten --minify</span>. exec / auth-provider plugins (aws, gcloud, kubelogin, oci) are not supported — use a service-account token.</span></div>
                {ctxs && (
                  <div className="cs-field"><label htmlFor="k8-ctx">Context</label>
                    <select id="k8-ctx" value={f.context} onChange={(e) => { const c = ctxs.contexts.find((x) => x.name === e.target.value); setF({ ...f, context: e.target.value, api_server: c?.server || f.api_server }); }}>
                      {ctxs.contexts.map((c) => <option key={c.name} value={c.name} disabled={!c.supported}>{c.name} · {c.server || "?"} · {c.auth}{c.supported ? "" : " (not supported)"}</option>)}
                    </select>
                    {ctxs.contexts.filter((c) => !c.supported).map((c) => <span key={c.name} className="wo-hint">{c.name}: {c.problem}</span>)}
                    {ctx?.insecure_skip_tls_verify && <span className="wo-hint cm-tone-warning">This context skips TLS verification; RADIS keeps verifying unless you turn it off below — paste the CA instead.</span>}
                  </div>)}
              </>
            )}
            <div className="cs-field"><label htmlFor="k8-ca">CA bundle (PEM){f.auth_kind === "kubeconfig" ? " — optional, overrides the kubeconfig's" : ""}</label>
              <textarea id="k8-ca" rows={3} value={f.ca_pem} onChange={set("ca_pem")} placeholder={edit && cluster.has_ca ? "(unchanged)" : "-----BEGIN CERTIFICATE-----"} spellCheck={false} />
              <span className="cm-actions"><label className="cs-btn k8-file"><LuUpload aria-hidden="true" /> Load ca.crt<input type="file" accept=".crt,.pem,.cer" onChange={(e) => readFile(e, (t) => setF((x) => ({ ...x, ca_pem: t })))} /></label></span></div>
            <div className="cm-grid-2 k8-grid-2">
              <div className="cs-field"><label htmlFor="k8-tls"><input id="k8-tls" type="checkbox" checked={!!f.verify_tls} onChange={set("verify_tls")} /> Verify the API server's TLS certificate</label>
                {!f.verify_tls && <span className="wo-hint cm-tone-danger">Off: anyone between RADIS and the cluster can read the token. Use only for a first test.</span>}</div>
              <div className="cs-field"><label htmlFor="k8-proxy">HTTP(S) proxy (optional)</label><input id="k8-proxy" value={f.proxy_url} onChange={set("proxy_url")} placeholder="http://proxy.internal:3128" /></div>
            </div>
            <div className="cs-field"><label htmlFor="k8-ns">Namespaces to watch (comma separated; empty = all)</label><input id="k8-ns" value={f.namespaces} onChange={set("namespaces")} placeholder="shop, payments" /></div>
            <ApiHelp help={help} />
          </fieldset>
        )}
        {f.mode !== "api" && <AgentSection name={f.name.trim()} help={help} />}
        <div className="cs-field"><label htmlFor="k8-en"><input id="k8-en" type="checkbox" checked={!!f.enabled} onChange={set("enabled")} /> Enabled</label></div>
        {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
        <div className="cm-actions">
          <button type="submit" className="cs-btn cs-btn-primary" disabled={busy}>{edit ? "Save" : "Save cluster"}</button>
          <button type="button" className="cs-btn" onClick={onClose}>Cancel</button>
        </div>
      </form>
    </Drawer>
  );
}
