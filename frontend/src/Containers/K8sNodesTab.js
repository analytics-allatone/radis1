/* Kubernetes nodes (v9.4): run the RADIS-Agent on every node as a DaemonSet.
   1. build + push the node-agent image (command cards), 2. fill in cluster / server / image / runtime and press
   "Show manifest" (GET /containers/k8s/daemonset.yaml, admin; the first call creates the cluster's enrollment
   token), 3. copy or download it and `kubectl apply -f` it. Clusters list: nodes enrolled, rotate / revoke the
   token (in-page confirmation). v9.4.1: each manifest carries a new token that the server does not keep. */
import React, { useCallback, useEffect, useState } from "react";
import { LuDownload, LuCopy, LuKeyRound, LuRefreshCw, LuShieldOff } from "react-icons/lu";

import api from "../api/api";
import useMe from "../hooks/useMe";
import useCopyFlash from "../hooks/useCopyFlash";
import CommandCards from "../InstallationProcess/CommandCards";
import { Q, ago, canAdmin, errText, when } from "./containers";

const RUNTIMES = [["containerd", "containerd (OKE, EKS, AKS, GKE, kubeadm)"], ["cri-o", "CRI-O (OpenShift, OLCNE)"], ["k3s", "k3s embedded containerd"],
  ["docker", "Docker Engine (cri-dockerd)"]];
const CLUSTER_RE = /^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$/;

export function buildCards(image) {
  const img = /^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$/.test(image || "") ? image : "REGISTRY/guardlynx/node-agent:9.4.0";
  return [
    { id: "k8s-build-linux", os: "linux", shell: "bash", label: "Linux - bash (Docker or Podman, in the RADIS folder)",
      command: `cd k8s && cp ../src/binaries/linux_agent . && docker build -t ${img} . && docker push ${img}`,
      what: "Builds the node-agent image from k8s/Dockerfile (agent binary + crictl) and pushes it. With Podman write podman instead of docker. Log in to OCIR / ECR / ACR / Artifact Registry first." },
    { id: "k8s-apply-linux", os: "linux", shell: "bash", label: "Linux - bash (a machine with kubectl access to the cluster)",
      command: "kubectl apply -f guardlynx-node-agent.yaml && kubectl -n guardlynx rollout status daemonset/guardlynx-node-agent",
      what: "Creates the namespace, service account, read-only role, Secret and the DaemonSet, then waits until a pod runs on every node." },
    { id: "k8s-apply-windows", os: "windows", shell: "powershell", label: "Windows - PowerShell (a machine with kubectl access to the cluster)",
      command: "kubectl apply -f .\\guardlynx-node-agent.yaml; kubectl -n guardlynx rollout status daemonset/guardlynx-node-agent",
      what: "The same from Windows. Building the image needs Linux (Docker Desktop with Linux containers works too)." },
  ];
}

export default function K8sNodesTab() {
  const me = useMe();
  const admin = canAdmin(me?.role);
  const [form, setForm] = useState({ cluster: "", server: "", image: "", runtime: "containerd", privileged: false, group: "" });
  const [res, setRes] = useState(null);
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(false);
  const [clusters, setClusters] = useState(null);
  const [ask, setAsk] = useState(null);
  const [msg, setMsg] = useState(null);
  const [flash, copy] = useCopyFlash();
  const loadClusters = useCallback(() => {
    api.get("/containers/k8s/clusters", Q).then((r) => setClusters(r.data?.data?.clusters || [])).catch((e) => setErr(errText(e)));
  }, []);
  useEffect(() => { loadClusters(); }, [loadClusters]);
  const set = (k) => (e) => setForm((f) => ({ ...f, [k]: e.target.type === "checkbox" ? e.target.checked : e.target.value }));
  const clusterOk = CLUSTER_RE.test(form.cluster.trim());
  const show = async (e) => {
    e?.preventDefault();
    setBusy(true); setErr(null); setRes(null);
    try {
      const r = await api.get("/containers/k8s/daemonset.yaml", { ...Q, params: { cluster: form.cluster.trim(), server: form.server.trim() || undefined,
        image: form.image.trim() || undefined, runtime: form.runtime, privileged: form.privileged || undefined, group: form.group.trim() || undefined, format: "json" } });
      setRes(r.data?.data); loadClusters();
    } catch (ex) { setErr(errText(ex)); } finally { setBusy(false); }
  };
  const download = () => {
    const blob = new Blob([res.yaml], { type: "application/yaml" });
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url; a.download = "guardlynx-node-agent.yaml"; document.body.appendChild(a); a.click(); a.remove(); window.URL.revokeObjectURL(url);
  };
  const tokenAction = async () => {
    try {
      const r = await api.post(`/containers/k8s/clusters/${encodeURIComponent(ask.cluster)}/${ask.action}`, {}, Q);
      setMsg(r.data?.message); setAsk(null); setRes(null); loadClusters();
    } catch (e) { setErr(errText(e)); setAsk(null); }
  };
  return (
    <div className="ct-panel">
      <section className="cs-card">
        <h2>Agent on every Kubernetes node</h2>
        <p className="cs-sub">The Linux agent runs as a DaemonSet: it sees every process of the node (hostPID), the node's connections (hostNetwork), the containers through the
          runtime socket (containerd / CRI-O via crictl, or Docker), container logs and per-container network flows. Each node enrolls itself as
          <b> &lt;cluster&gt;-&lt;nodeName&gt;</b> with the cluster's enrollment token. Monitoring through the Kubernetes API is on the Kubernetes page;
          both can run together. Windows nodes and macOS are not supported.</p>
        {!admin && <div className="ra-note">Only an admin can create the manifest (it contains the cluster's enrollment token).</div>}
        <form className="ct-form" onSubmit={show} aria-label="DaemonSet manifest">
          <label className="cs-field">Cluster name<input value={form.cluster} onChange={set("cluster")} placeholder="prod-oke" aria-invalid={form.cluster !== "" && !clusterOk} required /></label>
          <label className="cs-field">RADIS address the nodes reach<input value={form.server} onChange={set("server")} placeholder="siem.example.com or https://siem.example.com" /></label>
          <label className="cs-field ct-grow">Image you built and pushed<input value={form.image} onChange={set("image")} placeholder="<region>.ocir.io/<namespace>/guardlynx/node-agent:9.4.0" /></label>
          <label className="cs-field">Container runtime<select value={form.runtime} onChange={set("runtime")}>{RUNTIMES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></label>
          <label className="cs-field">Agent group (optional)<input value={form.group} onChange={set("group")} placeholder="k8s-prod" /></label>
          <label className="ra-check"><input type="checkbox" checked={form.privileged} onChange={set("privileged")} /> privileged (only if the cluster's policies block the
            minimal capabilities SYS_PTRACE, DAC_READ_SEARCH, KILL)</label>
          <div className="bo-actions">
            <button type="button" className="cs-btn" onClick={() => { setForm({ cluster: "", server: "", image: "", runtime: "containerd", privileged: false, group: "" }); setRes(null); setErr(null); }}>Cancel</button>
            <button type="submit" className="cs-btn cs-btn-primary" disabled={!admin || !clusterOk || busy}>{busy ? "Preparing…" : "Show manifest"}</button>
          </div>
        </form>
        {form.cluster !== "" && !clusterOk && <div className="cs-sub">Cluster name: lower-case letters, digits and '-', up to 40 characters.</div>}
        {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
        {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
        {res && (
          <div className="ct-yaml-box">
            <div className="cs-row"><strong>guardlynx-node-agent.yaml</strong>
              <span className="ct-row-gap">
                <button type="button" className="cs-btn" onClick={() => copy("yaml", res.yaml)}><LuCopy aria-hidden="true" /> {flash.id === "yaml" ? (flash.ok ? "Copied" : "Select and copy by hand") : "Copy"}</button>
                <button type="button" className="cs-btn" onClick={download}><LuDownload aria-hidden="true" /> Download</button>
              </span></div>
            {res.image_is_placeholder && <div className="ra-note">The image is still the placeholder - build and push the image (below) and enter its name, or set CONTAINERS_NODE_AGENT_IMAGE on the server.</div>}
            <div className="cs-sub">This manifest holds a new enrollment token. RADIS does not keep it and cannot show it again - copy or download the file now and keep it private. Tokens in manifests you made earlier keep working until you rotate. Nodes reach RADIS at {res.server_url}.</div>
            <pre className="ct-yaml" aria-label="Manifest">{res.yaml}</pre>
          </div>
        )}
      </section>
      <CommandCards cards={buildCards(form.image.trim())} os="linux" title="Build the image, then apply the manifest" testId="k8s-cards"
        hint="The image is built once per agent version (k8s/Dockerfile in the RADIS package) and pushed to your registry." />
      <section className="cs-card">
        <div className="cs-row"><h2>Clusters</h2><button type="button" className="cs-btn" onClick={loadClusters} aria-label="Refresh"><LuRefreshCw aria-hidden="true" /></button></div>
        {clusters && clusters.length === 0 && <div className="ipd-empty">No cluster yet - create a manifest above. A cluster appears here as soon as its token exists or a node agent reports.</div>}
        {clusters?.map((c) => (
          <article key={c.cluster} className="ct-cluster">
            <div className="cs-row"><strong>{c.cluster}</strong>
              <span className="cs-sub">{c.nodes.length} node agent(s) reporting · {c.running} of {c.containers} container(s) running</span>
              {c.token && admin && !c.token.revoked && (
                <span className="ct-row-gap">
                  <button type="button" className="cs-btn ra-btn-sm" onClick={() => setAsk({ cluster: c.cluster, action: "rotate" })}><LuKeyRound aria-hidden="true" /> Rotate token</button>
                  <button type="button" className="cs-btn cs-btn-danger ra-btn-sm" onClick={() => setAsk({ cluster: c.cluster, action: "revoke" })}><LuShieldOff aria-hidden="true" /> Revoke</button>
                </span>)}
            </div>
            {c.token ? <div className="cs-sub">Token {c.token.revoked ? "revoked" : "active"} · created by {c.token.created_by || "?"} {ago(c.token.created_at)}
              {c.token.rotated_at ? ` · rotated ${ago(c.token.rotated_at)}` : ""} · {c.token.valid_tokens ?? 1} valid token(s) · {c.token.uses} enrollment(s), {c.token.nodes_enrolled} node(s), last {when(c.token.last_used_at)}</div>
              : <div className="cs-sub">No token on this server (the nodes were enrolled elsewhere or the token was deleted).</div>}
            {ask?.cluster === c.cluster && (
              <div className="ra-confirm" role="group" aria-label={`Confirm ${ask.action}`}>
                <strong className="ra-confirm-title">{ask.action === "rotate" ? "Replace" : "Revoke"} the enrollment token of {c.cluster}?</strong>
                <span className="ra-hint">{ask.action === "rotate" ? "Every token issued for this cluster stops working at once. Running agents keep reporting; a node pod that restarts needs a new Secret - create the manifest again (it carries a new token) and apply it."
                  : "No node can enroll with it any more. Running agents keep reporting until you remove them on the Agents page."}</span>
                <div className="bo-actions"><button type="button" className="cs-btn" onClick={() => setAsk(null)}>Cancel</button>
                  <button type="button" className="cs-btn cs-btn-danger" onClick={tokenAction}>Apply</button></div>
              </div>)}
            {c.nodes.length > 0 && (
              <div className="cs-table-wrap"><table className="cs-table"><thead><tr><th>Node</th><th>Agent</th><th>Kubelet</th><th>Ready</th><th>Last inventory</th></tr></thead>
                <tbody>{c.nodes.map((n) => <tr key={n.agent_name}><td>{n.node || "—"}</td><td>{n.agent_name}{n.stale && <span className="ct-flag"> stale</span>}</td>
                  <td className="cs-sub">{n.kubelet || "—"}</td><td>{n.ready == null ? "—" : n.ready ? "yes" : "no"}</td><td className="cs-sub">{when(n.inventory_at)}</td></tr>)}</tbody></table></div>)}
          </article>))}
      </section>
    </div>
  );
}
