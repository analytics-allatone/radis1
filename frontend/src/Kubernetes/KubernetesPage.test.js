/**
 * Kubernetes (v9.4): empty state, the add-cluster wizard in both modes (token / kubeconfig contexts; DaemonSet YAML from
 * the containers area or a clear 404 message), Test / Sync / Delete with in-page confirmation, overview, pods with URL
 * filters, the pod drill-down (logs search, YAML, Containers-page link, delete with the typed name), workload scale,
 * read-only users see no actions, the service map clock.
 */
import React from "react";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";
import { MemoryRouter, useLocation } from "react-router-dom";

import KubernetesPage from "./KubernetesPage";
import api from "../api/api";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), patch: jest.fn(), put: jest.fn(), delete: jest.fn() } }));
let mockMe = { role: "super_admin", email: "admin@example.com", effective_permissions: { kubernetes: "write" } };
jest.mock("../hooks/useMe", () => ({ __esModule: true, default: () => mockMe }));
jest.mock("recharts", () => {
  const R = jest.requireActual("recharts");
  return { ...R, ResponsiveContainer: ({ children }) => <div style={{ width: 800, height: 300 }}>{children}</div> };
});

const ok = (data, message = "ok") => Promise.resolve({ data: { status: "success", data, message } });
const iso = (s) => new Date(Date.now() - s * 1000).toISOString();
const CL = { id: 1, name: "oke-prod", mode: "both", auth_kind: "token", api_server: "https://10.0.0.5:6443", credential_hint: "service-account token …1234", has_ca: true, verify_tls: true,
  proxy_url: null, namespaces: [], enabled: true, version: "v1.31.4", status: "connected", last_sync: iso(60), last_sync_ok: true, last_error: null, last_summary: {},
  last_test_at: iso(300), last_test_ok: true, last_test_detail: { version: "v1.31.4", read_allowed: 24, read_total: 24, operator_allowed: [], metrics_api: "metrics.k8s.io/v1beta1", secrets_readable: false,
    checks: [{ label: "list pods", resource: "pods", group: "core", verb: "list", for: "read", allowed: true }, { label: "delete pods (restart)", resource: "pods", group: "core", verb: "delete", for: "operator", allowed: false }], rules: {} },
  metrics_api: "metrics.k8s.io/v1beta1", metrics_absent: false, denied: [], stats: { nodes: 2, nodes_ready: 1, pods: { Running: 5, Pending: 1 }, crashloop: 1, workloads: 4, warnings_1h: 3, agents: 2, agents_online: 2 } };
const HELP = { readonly_yaml: "apiVersion: v1\nkind: Namespace\n---\nkind: ClusterRole\nrules:\n- resources: [pods, pods/log]\n", operator_yaml: "kind: ClusterRole\nname: guardlynx-operator\n",
  commands: [{ id: "ro-apply", os: "linux", shell: "bash", label: "Linux - bash (admin workstation with kubectl): create the read-only account", command: "kubectl apply -f guardlynx-k8s-readonly.yaml", what: "creates" }],
  providers: [{ id: "oke", label: "Oracle OKE", kubeconfig: "oci ce cluster create-kubeconfig", note: "exec plugin not usable" }], exec_note: "exec and auth-provider plugins are not supported", agent_note: "DaemonSet note", macos: "macOS is not supported" };
const OVERVIEW = { cluster: CL, api: true, has_inventory: true, nodes: { total: 2, ready: 1, not_ready: ["worker-2"], cordoned: [] }, pods: { total: 6, by_phase: { Running: 5, Pending: 1 }, problem_count: 1,
  problems: [{ namespace: "shop", name: "cart-7f9b8c6d5-zzzzz", status: "CrashLoopBackOff", restarts: 7, node: "worker-1", ready: "0/1" }] }, namespaces: 3,
  workloads: { total: 4, unhealthy: [{ kind: "Deployment", namespace: "shop", name: "cart", ready: "0/2", why: "MinimumReplicasUnavailable" }] },
  top_restarts: [{ namespace: "shop", name: "cart-7f9b8c6d5-zzzzz", restarts: 7, status: "CrashLoopBackOff", workload: "Deployment/cart" }],
  namespace_usage: [{ namespace: "shop", cpu_cores: 0.153, memory_bytes: 315621376, pods_running: 5, pods_pending: 0, restarts: 8 }], metrics_api: "metrics.k8s.io/v1beta1", metrics_absent: false,
  warnings: [{ at: iso(120), reason: "BackOff", message: "Back-off restarting failed container", kind: "Pod", namespace: "shop", name: "cart-7f9b8c6d5-zzzzz", count: 5 }], alerts: { "K8S-POD-CRASHLOOP": 1 },
  agents: [{ agent_name: "oke-prod-worker-1", node: "worker-1", last_seen: iso(30) }] };
const POD = { namespace: "shop", name: "web-6d4cf56db6-abcde", status: "Running", ready: "1/1", node: "worker-1", pod_ip: "10.244.1.10", qos: "Burstable", created: iso(7200), api: true, metrics_absent: false,
  workload: { kind: "Deployment", name: "web" }, node_agent: { agent_name: "oke-prod-worker-1" }, agent_containers: [], events: [{ at: iso(600), type: "Normal", reason: "Scheduled", message: "assigned", count: 1 }], alerts: [],
  containers: [{ name: "app", image: "registry.example.com/shop/web:1.4.2", ready: true, restarts: 2, state: "running", reason: null, last_reason: "OOMKilled", last_exit_code: 137, last_finished: iso(900),
    resources: { requests: { cpu: 0.25, memory: 268435456 }, limits: { cpu: 1, memory: 536870912 } }, usage: { cpu: 0.153, memory: 315621376 }, ports: [{ port: 8080, protocol: "TCP" }] }],
  containers_link: { k8s_cluster: "oke-prod", namespace: "shop", pod: "web-6d4cf56db6-abcde" } };

let state;
beforeEach(() => {
  jest.clearAllMocks();
  mockMe = { role: "super_admin", email: "admin@example.com", effective_permissions: { kubernetes: "write" } };
  state = { clusters: [], daemonset: 404 };
  api.get.mockImplementation((url, cfg) => {
    if (url === "/k8s/clusters") return ok(state.clusters);
    if (url === "/k8s/help") return ok(HELP);
    if (url === "/agents/install/addresses") return ok({ candidates: [{ value: "siem.example.com", sources: [{ source: "public", label: "PUBLIC_BASE_URL" }], usable: true }], recommended: "siem.example.com" });
    if (url === "/containers/k8s/daemonset.yaml") {
      if (state.daemonset === 404) return Promise.reject({ response: { status: 404, data: { detail: "Not Found" } } });
      if (state.daemonset === "html") return Promise.resolve({ data: "<!doctype html><html><head></head></html>", headers: { "content-type": "text/html; charset=utf-8" } });
      return Promise.resolve({ data: `apiVersion: apps/v1\nkind: DaemonSet\nmetadata:\n  name: guardlynx-node-agent\n# cluster=${cfg.params.cluster} server=${cfg.params.server}\n` });
    }
    if (url === "/k8s/clusters/1/overview") return ok(OVERVIEW);
    if (url === "/k8s/clusters/1/series") return ok({ buckets: [iso(120), iso(60)], series: { cpu_cores: [0.2, 0.3], memory_bytes: [1e9, 1.1e9], pods_running: [5, 5], pods_pending: [1, 0], pods_failed: [0, 0], pods_crashloop: [1, 1] }, meta: {}, has_data: true });
    if (url === "/k8s/clusters/1/pods") return ok({ items: [{ namespace: "shop", name: "web-6d4cf56db6-abcde", status: "Running", ready: "1/1", restarts: 2, node: "worker-1", pod_ip: "10.244.1.10", created: iso(7200), cpu: 0.153, memory: 315621376, node_agent: true, workload: { kind: "Deployment", name: "web" } }], total: 1, namespaces: ["kube-system", "shop"], nodes: ["worker-1", "worker-2"], api: true });
    if (url === "/k8s/clusters/1/pods/shop/web-6d4cf56db6-abcde") return ok(POD);
    if (url === "/k8s/clusters/1/pods/shop/web-6d4cf56db6-abcde/logs") {
      const all = [{ at: "2026-11-07T09:58:00.1Z", message: "GET /api/cart 200 58ms" }, { at: "2026-11-07T09:59:00.1Z", message: "ERROR db timeout after 30s" }];
      return ok({ lines: cfg.params.q ? all.filter((l) => new RegExp(cfg.params.q, "i").test(l.message)) : all });
    }
    if (url === "/k8s/clusters/1/pods/shop/web-6d4cf56db6-abcde/yaml") return ok({ yaml: "kind: Pod\nenv:\n- name: DB_PASSWORD\n  value: (redacted)\n", source: "api" });
    if (url === "/k8s/clusters/1/workloads") return ok({ items: [{ kind: "Deployment", namespace: "shop", name: "web", summary: { desired: 2, available: 2, images: ["registry.example.com/shop/web:1.4.2"] }, status: "healthy", created: iso(86400 * 3), pods: 2, restarts: 2 }], hpas: [], pvcs: [], api: true });
    if (url === "/k8s/clusters/1/servicemap") return ok({ at: cfg.params.at, window: 5, nodes: [{ id: "ing:shop/shop", label: "shop", kind: "Ingress", type: "ingress", namespace: "shop", bytes: 0 }, { id: "svc:shop/web", label: "web", kind: "Service", type: "service", namespace: "shop", bytes: 0 }, { id: "wl:shop/Deployment/web", label: "web", kind: "Deployment", type: "workload", namespace: "shop", bytes: 4000 }, { id: "ext:52.95.110.1", label: "52.95.110.1", kind: "External", type: "external", bytes: 9000 }],
      edges: [{ source: "ing:shop/shop", target: "svc:shop/web", class: "ingress", bytes: 0, flows: 0 }, { source: "svc:shop/web", target: "wl:shop/Deployment/web", class: "endpoints", bytes: 0, flows: 0, endpoints: 2, ready: 2 }, { source: "wl:shop/Deployment/web", target: "ext:52.95.110.1", class: "egress", bytes: 9000, flows: 1, ports: [443] }],
      flows: [{ at: iso(120), src: "10.244.1.10", dst: "52.95.110.1", dst_port: 443, bytes: 9000, process: "java", src_node: "wl:shop/Deployment/web", dst_node: "ext:52.95.110.1", class: "egress" }], flow_count: 1, profile: [{ minute: 600, flows: 3 }], days: [], agents: 2, note: null, namespaces: ["shop"] });
    return ok({});
  });
  api.post.mockImplementation((url, body) => {
    if (url === "/k8s/clusters") { state.clusters = [{ ...CL, id: 2, name: body.name, mode: body.mode, status: body.mode === "agent" ? "agent mode" : "never synced", stats: {} }]; return ok(state.clusters[0], "cluster added — press Test"); }
    if (url === "/k8s/kubeconfig/contexts") return ok({ current: "prod", contexts: [{ name: "prod", server: "https://k8s:6443", auth: "token", supported: true }, { name: "dev", server: "https://dev:6443", auth: "exec", supported: false, problem: "exec plugin (gke-gcloud-auth-plugin) — use a service-account token" }] });
    if (url.endsWith("/test")) return ok({ ...CL, ok: true }, "connection works");
    if (url.endsWith("/sync")) return ok({ ...CL, result: { ok: true } }, "sync finished");
    if (url.endsWith("/actions")) return ok({ done: "done" }, body.action === "scale" ? `Deployment shop/web scaled to ${body.replicas}` : `pod ${body.namespace}/${body.name} deleted`);
    return ok({});
  });
  api.delete.mockImplementation(() => { state.clusters = []; return ok({ id: 1 }, "deleted"); });
});

function Where() { const l = useLocation(); return <div data-testid="where">{l.search}</div>; }
const page = (url = "/app/kubernetes") => render(<MemoryRouter initialEntries={[url]}><KubernetesPage /><Where /></MemoryRouter>);

test("empty state; add an API-mode cluster with a service-account token, never echoing it", async () => {
  page();
  expect(await screen.findByText(/No Kubernetes cluster is monitored yet/)).toBeInTheDocument();
  expect(await screen.findByText(/How to create a read-only service account/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /Add cluster/ }));
  const d = await screen.findByRole("dialog", { name: /Add cluster/ });
  fireEvent.change(within(d).getByLabelText("Cluster name"), { target: { value: "oke-prod" } });
  fireEvent.click(within(d).getByRole("radio", { name: "API" }));
  expect(within(d).queryByText(/Agent on each node \(DaemonSet\)/)).not.toBeInTheDocument();
  fireEvent.change(within(d).getByLabelText("API server URL"), { target: { value: "https://10.0.0.5:6443" } });
  fireEvent.change(within(d).getByLabelText(/Bearer token/), { target: { value: "eyJhbGciOiJSUzI1NiJ9.secret-token" } });
  fireEvent.change(within(d).getByLabelText(/CA bundle/), { target: { value: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----" } });
  expect(within(d).getByLabelText(/Verify the API server/)).toBeChecked();
  fireEvent.click(within(d).getByRole("button", { name: "Save cluster" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/k8s/clusters", expect.objectContaining({ name: "oke-prod", mode: "api", auth_kind: "token", api_server: "https://10.0.0.5:6443",
    token: "eyJhbGciOiJSUzI1NiJ9.secret-token", verify_tls: true }), expect.anything()));
  expect(await screen.findByText(/cluster added/)).toBeInTheDocument();
  expect(screen.queryByText(/secret-token/)).not.toBeInTheDocument();
});

test("agent mode: DaemonSet YAML from the containers area with copy / download and the kubectl card, or a clear 404", async () => {
  page();
  fireEvent.click(await screen.findByRole("button", { name: /Add cluster/ }));
  const d = await screen.findByRole("dialog", { name: /Add cluster/ });
  fireEvent.change(within(d).getByLabelText("Cluster name"), { target: { value: "k3s-lab" } });
  fireEvent.click(within(d).getByRole("radio", { name: "Agent on each node" }));
  expect(within(d).queryByLabelText("API server URL")).not.toBeInTheDocument();
  fireEvent.click(within(d).getByRole("button", { name: "Show DaemonSet YAML" }));
  expect(await within(d).findByText(/DaemonSet generator \(Containers, RADIS 9.4\) is not installed/)).toBeInTheDocument();
  state.daemonset = "html";                       // an older server answers the SPA's index.html for unknown API paths
  fireEvent.click(within(d).getByRole("button", { name: "Show DaemonSet YAML" }));
  await waitFor(() => expect(api.get.mock.calls.filter(([u]) => u === "/containers/k8s/daemonset.yaml")).toHaveLength(2));
  expect(await within(d).findByText(/is not installed/)).toBeInTheDocument();
  expect(within(d).queryByText(/doctype/)).not.toBeInTheDocument();
  state.daemonset = 200;
  fireEvent.click(within(d).getByRole("button", { name: "Show DaemonSet YAML" }));
  expect(await within(d).findByText(/kind: DaemonSet/)).toBeInTheDocument();
  expect(api.get).toHaveBeenCalledWith("/containers/k8s/daemonset.yaml", expect.objectContaining({ params: { cluster: "k3s-lab", server: "siem.example.com" } }));
  const card = within(d).getByTestId("card-ds-apply");
  expect(card).toHaveTextContent("Linux - bash");
  expect(card).toHaveTextContent("kubectl apply -f guardlynx-node-agent-k3s-lab.yaml");
  expect(within(d).getByRole("button", { name: /Download guardlynx-node-agent-k3s-lab.yaml/ })).toBeInTheDocument();
  fireEvent.click(within(d).getByRole("button", { name: "Save cluster" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/k8s/clusters", expect.objectContaining({ name: "k3s-lab", mode: "agent" }), expect.anything()));
  expect(api.post.mock.calls[0][1].token).toBeUndefined();
});

test("kubeconfig upload: contexts are read, exec-plugin contexts cannot be picked", async () => {
  page();
  fireEvent.click(await screen.findByRole("button", { name: /Add cluster/ }));
  const d = await screen.findByRole("dialog", { name: /Add cluster/ });
  fireEvent.change(within(d).getByLabelText("Cluster name"), { target: { value: "aks-east" } });
  fireEvent.click(within(d).getByRole("radio", { name: "Upload kubeconfig" }));
  fireEvent.change(within(d).getByLabelText("kubeconfig"), { target: { value: "apiVersion: v1\nkind: Config\n" } });
  fireEvent.click(within(d).getByRole("button", { name: "Read contexts" }));
  const sel = await within(d).findByLabelText("Context");
  expect(sel).toHaveValue("prod");
  expect(within(sel).getByRole("option", { name: /dev .*not supported/ })).toBeDisabled();
  expect(within(d).getByText(/gke-gcloud-auth-plugin/)).toBeInTheDocument();
  fireEvent.click(within(d).getByRole("button", { name: "Save cluster" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/k8s/clusters", expect.objectContaining({ name: "aks-east", mode: "both", auth_kind: "kubeconfig", context: "prod", kubeconfig: expect.stringContaining("kind: Config") }), expect.anything()));
});

test("cluster card: Test, Sync, Delete with in-page confirmation", async () => {
  state.clusters = [CL];
  page();
  expect(await screen.findByText("oke-prod")).toBeInTheDocument();
  expect(screen.getByText("1/2")).toBeInTheDocument();
  expect(screen.getByText(/1 crash-looping/)).toBeInTheDocument();
  expect(screen.getByText(/read permissions 24\/24/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /Test/ }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/k8s/clusters/1/test", undefined, expect.anything()));
  expect(await screen.findByText(/connection works/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /^Sync$/ }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/k8s/clusters/1/sync", {}, expect.anything()));
  fireEvent.click(screen.getByRole("button", { name: /Delete/ }));
  expect(screen.getByRole("alertdialog")).toHaveTextContent(/Delete oke-prod and everything collected/);
  expect(api.delete).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Delete cluster" }));
  await waitFor(() => expect(api.delete).toHaveBeenCalledWith("/k8s/clusters/1", expect.anything()));
});

test("overview → pods with filters in the URL → pod drill-down: logs search, YAML, Containers link, delete needs the typed name", async () => {
  state.clusters = [CL];
  page("/app/kubernetes?cluster=1");
  expect(await screen.findByText("Nodes ready")).toBeInTheDocument();
  expect(screen.getByText(/not ready: worker-2/)).toBeInTheDocument();
  expect(screen.getAllByText("shop/cart-7f9b8c6d5-zzzzz", { selector: "button" })).toHaveLength(2);   // problems + most restarts
  fireEvent.click(screen.getByRole("button", { name: "shop" }));               // namespace row → Pods tab filtered
  await waitFor(() => expect(screen.getByTestId("where").textContent).toMatch(/tab=pods.*ns=shop|ns=shop.*tab=pods/));
  await waitFor(() => expect(api.get).toHaveBeenCalledWith("/k8s/clusters/1/pods", expect.objectContaining({ params: expect.objectContaining({ namespace: "shop" }) })));
  fireEvent.change(await screen.findByLabelText("Status"), { target: { value: "problem" } });
  await waitFor(() => expect(screen.getByTestId("where").textContent).toMatch(/status=problem/));
  fireEvent.click(await screen.findByRole("button", { name: "shop/web-6d4cf56db6-abcde" }));
  const d = await screen.findByRole("dialog", { name: /Pod web-6d4cf56db6-abcde/ });
  expect(screen.getByTestId("where").textContent).toMatch(/pod=shop%2Fweb-6d4cf56db6-abcde/);
  expect(await within(d).findByText(/OOMKilled \(exit 137\)/)).toBeInTheDocument();
  expect(within(d).getByRole("link", { name: /Processes, network & container logs/ })).toHaveAttribute("href", "/app/containers?k8s_cluster=oke-prod&namespace=shop&pod=web-6d4cf56db6-abcde");
  fireEvent.click(within(d).getByRole("tab", { name: "Logs" }));
  expect(await within(d).findByText(/GET \/api\/cart 200/)).toBeInTheDocument();
  fireEvent.change(within(d).getByLabelText("Search logs"), { target: { value: "ERROR" } });
  await waitFor(() => expect(within(d).queryByText(/GET \/api\/cart 200/)).not.toBeInTheDocument());
  expect(within(d).getByText(/ERROR db timeout/)).toBeInTheDocument();
  expect(api.get).toHaveBeenCalledWith("/k8s/clusters/1/pods/shop/web-6d4cf56db6-abcde/logs", expect.objectContaining({ params: expect.objectContaining({ container: "app", tail: 500, q: "ERROR" }) }));
  fireEvent.click(within(d).getByRole("tab", { name: "YAML" }));
  expect(await within(d).findByText(/value: \(redacted\)/)).toBeInTheDocument();
  fireEvent.click(within(d).getByRole("button", { name: /Delete pod/ }));
  const confirm = within(d).getByRole("alertdialog");
  const go = within(confirm).getByRole("button", { name: "Delete pod" });
  expect(go).toBeDisabled();
  fireEvent.change(within(confirm).getByLabelText("Type the name to confirm"), { target: { value: "web-6d4cf56db6-abcde" } });
  expect(go).toBeEnabled();
  fireEvent.click(go);
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/k8s/clusters/1/actions", { action: "delete_pod", kind: "Pod", namespace: "shop", name: "web-6d4cf56db6-abcde", confirm: "web-6d4cf56db6-abcde" }, expect.anything()));
  expect(await screen.findByText(/pod shop\/web-6d4cf56db6-abcde deleted/)).toBeInTheDocument();
});

test("workloads: scale asks for replicas and the typed name; read-only users see no action", async () => {
  state.clusters = [CL];
  const { unmount } = page("/app/kubernetes?cluster=1&tab=workloads");
  fireEvent.click(await screen.findByRole("button", { name: /Scale/ }));
  const c = screen.getByRole("alertdialog");
  fireEvent.change(within(c).getByLabelText("Replicas"), { target: { value: "4" } });
  fireEvent.change(within(c).getByLabelText("Type the name to confirm"), { target: { value: "web" } });
  fireEvent.click(within(c).getByRole("button", { name: "Scale" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/k8s/clusters/1/actions", expect.objectContaining({ action: "scale", kind: "Deployment", name: "web", replicas: 4, confirm: "web" }), expect.anything()));
  expect(await screen.findByText(/scaled to 4/)).toBeInTheDocument();
  unmount();
  mockMe = { role: "view_only", email: "viewer@example.com", effective_permissions: { kubernetes: "read" } };
  page("/app/kubernetes?cluster=1&tab=workloads");
  expect(await screen.findByText("shop/web")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /Scale/ })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /Restart/ })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /Sync now/ })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /Edit/ })).not.toBeInTheDocument();
});

test("service map: clock in the URL, ingress → service → workload → external, flow table", async () => {
  state.clusters = [CL];
  page("/app/kubernetes?cluster=1&tab=map");
  expect(await screen.findByLabelText("Minute of the day")).toBeInTheDocument();
  expect(await screen.findByRole("button", { name: "Ingress shop" })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "External 52.95.110.1" })).toBeInTheDocument();
  expect(screen.getByText(/1 flows from 2 node agent/)).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Minute of the day"), { target: { value: "600" } });
  await waitFor(() => expect(screen.getByTestId("where").textContent).toMatch(/at=/));
  await waitFor(() => expect(api.get).toHaveBeenLastCalledWith("/k8s/clusters/1/servicemap", expect.objectContaining({ params: expect.objectContaining({ at: expect.stringMatching(/T/), window: 5 }) })));
  fireEvent.click(screen.getByRole("button", { name: "Deployment web" }));
  await waitFor(() => expect(screen.getByTestId("where").textContent).toMatch(/workload=Deployment%2Fweb/));
});
