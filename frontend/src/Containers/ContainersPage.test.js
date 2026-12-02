/**
 * Containers page (v9.4) with mocked answers shaped like /api/v1/containers/*: list + URL filters reaching the API,
 * the Kubernetes contract (?k8s_cluster=&namespace=&pod= opens that pod's container with Processes / Logs / Network),
 * drill-down tabs, Kill with the in-page confirmation (never window.confirm), log search / download, actions with
 * Cancel / Apply and the read-only role, Hosts, the flow map, the DaemonSet manifest form, sidebar entry and the
 * Desktops drill-down tab.
 */
import React from "react";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter, useLocation } from "react-router-dom";

import ContainersPage from "./ContainersPage";
import { layoutFlow } from "./FlowMap";
import { buildCards } from "./K8sNodesTab";
import { checkCommand } from "../InstallationProcess/shellCheck";
import api from "../api/api";
import { NAV_ITEMS, NAV_SECTIONS, activeItemId } from "../Sidebar/navConfig";
import { DESKTOP_TABS } from "../Xdr/DesktopDrillDown";

jest.mock("recharts", () => {
  const React = require("react");
  const Box = ({ children }) => <div>{children}</div>;
  return { ResponsiveContainer: Box, AreaChart: Box, LineChart: Box, Area: () => null, Line: () => null, XAxis: () => null, YAxis: () => null,
    Tooltip: () => null, CartesianGrid: () => null, Legend: () => null };
});
jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), patch: jest.fn(), delete: jest.fn() },
  logout: jest.fn(),
}));
let mockRole = "analyst";
jest.mock("../hooks/useMe", () => ({ __esModule: true, default: () => ({ role: mockRole, email: "a@example.com" }) }));
jest.mock("../Console/scheduleFormat", () => ({ downloadFile: jest.fn(() => Promise.resolve()) }));

const ok = (data, message = "ok") => Promise.resolve({ data: { status: "success", message, data } });
const WEB = "4232393e8349863fc78b2b1ec8cc9d1233a76696ca89569c59b96be2ac65ae41";
const POD = "a".repeat(64);
const ctr = (over) => ({
  agent_name: "web-01", host_name: "WEB-01", container_id: WEB, short_id: WEB.slice(0, 12), runtime: "docker", name: "web", image: "nginx:1.27",
  image_digest: "sha256:" + "d".repeat(64), state: "running", status_text: "Up 3 minutes", started_at: "2026-11-07T10:00:00Z", restart_count: 3,
  privileged: false, labels: { app: "web" }, ports: [{ ip: "0.0.0.0", container_port: 80, host_port: 8080, protocol: "tcp" }],
  mounts: [{ source: "/srv/www", destination: "/usr/share/nginx/html", rw: false }], networks: ["bridge"], ips: ["172.17.0.2"], command: "nginx",
  actions: ["stop", "start", "restart", "kill", "pause", "unpause"], pid: 4321, k8s: null, cpu_percent: 12.5, mem_bytes: 25000000, mem_limit: 268435456,
  rx_rate: 10, tx_rate: 20, stats_at: "2026-11-07T10:09:00Z", last_seen: "2026-11-07T10:09:00Z", gone_at: null, stale: false, ...over });
const K8S = ctr({ agent_name: "prod-worker-1", host_name: "worker-1", container_id: POD, name: "app", runtime: "containerd", actions: ["stop", "kill", "remove"],
  k8s: { cluster: "prod", namespace: "shop", pod: "app-7d9c-x2", container: "app", owner_kind: "Deployment", owner_name: "app", pod_ip: "10.244.1.7" } });
const LIST = { containers: [ctr(), ctr({ container_id: "7".repeat(64), name: "priv", privileged: true, restart_count: 0 })], total: 2, truncated: false,
  summary: { by_state: { running: 2 }, by_runtime: { docker: 2 }, privileged: 1, restarting: 1, stale_hosts: [] },
  options: { agents: ["web-01", "prod-worker-1"], runtimes: ["docker"], clusters: ["prod"], namespaces: ["shop"], states: ["running"] } };
const DETAIL = (c) => ({ container: c, host: { agent_name: c.agent_name }, alerts: [{ id: 1, rule_id: "CONTAINER-RESTART-LOOP", severity: 3, detail: "web restarted 3 times in 15 min",
  event_count: 3, last_seen: "2026-11-07T10:05:00Z" }], events: [{ ts: "2026-11-07T10:05:00Z", kind: "restarted", detail: { restarts: 3, restart_count: 3, exit_code: 1 } }],
  process_history: [], stats: [{ ts: "2026-11-07T10:00:00Z", cpu: 10, mem: 20000000, rx: 5, tx: 6 }], hours: 24 });
const PROCS = { live: true, source: "cgroup", host_pids: true, processes: [
  { pid: 4321, ppid: 4300, name: "nginx", user: "root", create_time: 1794070001.5, started_at: "2026-11-07T10:00:01Z", cpu_percent: 0.5, memory_rss_mb: 12, ns_pid: 1, main: true, cmdline: "nginx: master" },
  { pid: 4400, ppid: 4321, name: "nginx", user: "www-data", create_time: 1794070002.5, started_at: "2026-11-07T10:00:02Z", cpu_percent: 0.1, memory_rss_mb: 8, ns_pid: 7, main: false, cmdline: "nginx: worker" }] };
const LOGS = { live: true, truncated: false, collected_at: "2026-11-07T10:10:00Z", lines: [
  { ts: "2026-11-07T10:00:02Z", stream: "stdout", text: "GET / 200" }, { ts: "2026-11-07T10:00:04Z", stream: "stderr", text: "upstream timed out" }] };
const NET = { listening: [{ transport: "tcp", port: 80, process_name: "nginx" }], own_ips: ["172.17.0.2"], events: 3, hours: 24, connections: [
  { direction: "inbound", peer_ip: "172.17.0.3", port: 80, local_ip: "172.17.0.2", transport: "tcp", process_name: "nginx", connections: 2, last_seen: "2026-11-07T10:05:00Z",
    peer: { kind: "container", agent_name: "web-01", container_id: "c".repeat(64), name: "client" } },
  { direction: "outbound", peer_ip: "52.95.110.9", peer_port: 443, port: 443, transport: "tcp", process_name: "nginx", connections: 1, external: true, peer: null }] };

let routes;
function Loc() { const l = useLocation(); return <div data-testid="loc">{l.search}</div>; }
const renderAt = (url = "/app/containers") => render(<MemoryRouter initialEntries={[url]}><ContainersPage /><Loc /></MemoryRouter>);

beforeEach(() => {
  mockRole = "analyst";
  jest.clearAllMocks();
  window.confirm = jest.fn(() => { throw new Error("window.confirm must not be used"); });
  routes = (url, cfg) => {
    if (url === "/containers") {
      if (cfg?.params?.pod) return ok({ ...LIST, containers: [K8S], total: 1 });
      return ok(LIST);
    }
    if (url === `/containers/agent/web-01/${WEB}`) return ok(DETAIL(ctr()));
    if (url === `/containers/agent/prod-worker-1/${POD}`) return ok(DETAIL(K8S));
    if (url.endsWith("/processes")) return ok(PROCS);
    if (url.endsWith("/logs")) return ok(LOGS);
    if (url.endsWith("/network")) return ok(NET);
    if (url === "/containers/hosts") return ok({ hosts: [{ agent_name: "web-01", host_name: "WEB-01", os: "Linux", online: true, stale: false,
      runtimes: [{ label: "docker", runtime: "docker", version: "24.0.9", endpoint: "unix:///var/run/docker.sock", ok: true }], absent: { podman: "no Podman socket" },
      containers_running: 2, containers_total: 3, inventory_at: "2026-11-07T10:09:00Z" }] });
    if (url === "/containers/flow-map") return ok({ at: "2026-11-07T10:10:00Z", window: 15, nodes: [
      { id: "ctr:web-01/c", type: "container", label: "client", agent_name: "web-01", container_id: "c".repeat(64), connections: 1 },
      { id: `ctr:web-01/${WEB}`, type: "container", label: "web", agent_name: "web-01", container_id: WEB, connections: 2 },
      { id: "ip:52.95.110.9", type: "external", label: "52.95.110.9", ip: "52.95.110.9", connections: 1 }],
    edges: [{ source: "ctr:web-01/c", target: `ctr:web-01/${WEB}`, connections: 1, ports: [80], transport: ["tcp"], last_seen: "2026-11-07T10:05:00Z" },
      { source: `ctr:web-01/${WEB}`, target: "ip:52.95.110.9", connections: 1, ports: [443], transport: ["tcp"], external: true, last_seen: "2026-11-07T10:05:00Z" }] });
    if (url === "/containers/k8s/clusters") return ok({ clusters: [] });
    if (url === "/containers/k8s/daemonset.yaml") return ok({ yaml: "apiVersion: v1\nkind: Namespace\n", cluster: "prod", server_url: "https://siem.example.com",
      created: true, image: "x", image_is_placeholder: false, apply: {} });
    return Promise.reject(new Error(`unexpected GET ${url}`));
  };
  api.get.mockImplementation((url, cfg) => routes(url, cfg));
  api.post.mockImplementation((url, body) => {
    if (url.endsWith("/kill-process")) return ok({ action: { result: "ok", summary: "in container web: killed 1" }, agent_reply: { killed: [{ pid: body.pid, name: "nginx", signal: "SIGTERM" }] } }, "killed");
    if (url.endsWith("/action")) return ok({ ok: true, before: "running", after: "paused", note: null }, `pause web: running -> paused`);
    if (url.endsWith("/refresh")) return ok({ ok: true, count: 3 }, "3 container(s) on web-01");
    return Promise.reject(new Error(`unexpected POST ${url}`));
  });
});

test("list, URL filters reach the API, KPIs and the privileged flag", async () => {
  renderAt("/app/containers?runtime=docker&q=web");
  expect(await screen.findByText("priv")).toBeInTheDocument();
  expect(api.get).toHaveBeenCalledWith("/containers", expect.objectContaining({ params: { runtime: "docker", q: "web" } }));
  expect(screen.getByRole("button", { name: /Stopped/ })).toHaveTextContent("0");
  expect(screen.getByText("root on the host")).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("State"), { target: { value: "exited" } });
  await waitFor(() => expect(screen.getByTestId("loc").textContent).toContain("state=exited"));
  fireEvent.click(screen.getByRole("button", { name: "Remove Runtime: Docker" }));
  await waitFor(() => expect(screen.getByTestId("loc").textContent).not.toContain("runtime="));
});

test("Kubernetes contract: ?k8s_cluster=&namespace=&pod= opens that pod's container with Processes / Logs / Network", async () => {
  renderAt("/app/containers?k8s_cluster=prod&namespace=shop&pod=app-7d9c-x2");
  await waitFor(() => expect(api.get).toHaveBeenCalledWith("/containers", expect.objectContaining({ params: { k8s_cluster: "prod", namespace: "shop", pod: "app-7d9c-x2" } })));
  const dlg = await screen.findByRole("tablist", { name: "Container drill-down" });
  await waitFor(() => expect(screen.getByTestId("loc").textContent).toContain(`c=prod-worker-1%2F${POD}`));
  for (const t of ["Overview", "Processes", "Logs", "Network", "Events", "Actions"]) expect(within(dlg).getByRole("tab", { name: new RegExp(t) })).toBeInTheDocument();
  expect((await screen.findAllByText("Deployment app")).length).toBeGreaterThan(0);
});

test("processes: Kill asks in the page, Cancel does nothing, Apply posts the host pid + create_time", async () => {
  renderAt(`/app/containers?c=web-01%2F${WEB}&ctab=processes`);
  expect(await screen.findByText("nginx: worker")).toBeInTheDocument();
  const kills = screen.getAllByRole("button", { name: /Kill/ });
  fireEvent.click(kills[1]);
  const box = screen.getByRole("group", { name: "Confirm kill" });
  expect(box).toHaveTextContent("host pid 4400");
  fireEvent.click(within(box).getByRole("button", { name: "Cancel" }));
  expect(api.post).not.toHaveBeenCalled();
  fireEvent.click(screen.getAllByRole("button", { name: /Kill/ })[0]);
  const box2 = screen.getByRole("group", { name: "Confirm kill" });
  expect(box2).toHaveTextContent("main process");
  fireEvent.change(within(box2).getByLabelText("Reason"), { target: { value: "IR-42" } });
  fireEvent.click(within(box2).getByRole("button", { name: "Apply kill" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith(`/containers/agent/web-01/${WEB}/kill-process`,
    { pid: 4321, create_time: 1794070001.5, tree: false, reason: "IR-42" }, expect.anything()));
  expect(await screen.findByText(/killed 1/)).toBeInTheDocument();
  expect(window.confirm).not.toHaveBeenCalled();
});

test("logs: search filters lines, download asks for the text format", async () => {
  const { downloadFile } = require("../Console/scheduleFormat");
  renderAt(`/app/containers?c=web-01%2F${WEB}&ctab=logs`);
  expect(await screen.findByText("upstream timed out")).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Search logs"), { target: { value: "timed" } });
  expect(screen.queryByText("GET / 200")).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /Download/ }));
  await waitFor(() => expect(downloadFile).toHaveBeenCalledWith(`/containers/agent/web-01/${WEB}/logs`, "web.log", expect.objectContaining({ format: "text", q: "timed" })));
});

test("network: peers are containers / internet, a container peer opens that container", async () => {
  renderAt(`/app/containers?c=web-01%2F${WEB}&ctab=network`);
  const peer = await screen.findByRole("button", { name: "client" });
  expect(screen.getByText("internet")).toBeInTheDocument();
  fireEvent.click(peer);
  await waitFor(() => expect(screen.getByTestId("loc").textContent).toContain(`c=web-01%2F${"c".repeat(64)}`));
});

test("actions: confirm in the page with Cancel / Apply; read-only users cannot act", async () => {
  const { unmount } = renderAt(`/app/containers?c=web-01%2F${WEB}&ctab=actions`);
  fireEvent.click(await screen.findByRole("button", { name: /^\s*Pause$/ }));
  const box = screen.getByRole("group", { name: "Confirm pause" });
  fireEvent.click(within(box).getByRole("button", { name: "Cancel" }));
  expect(api.post).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: /^\s*Pause$/ }));
  fireEvent.click(within(screen.getByRole("group", { name: "Confirm pause" })).getByRole("button", { name: "Apply pause" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith(`/containers/agent/web-01/${WEB}/action`, { action: "pause", reason: undefined }, expect.anything()));
  expect(await screen.findByText(/running -> paused/)).toBeInTheDocument();
  unmount();
  mockRole = "view_only";
  renderAt(`/app/containers?c=web-01%2F${WEB}&ctab=actions`);
  expect(await screen.findByText(/Read-only access/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: /^\s*Stop$/ })).toBeDisabled();
});

test("hosts tab shows runtimes and refreshes an agent", async () => {
  renderAt("/app/containers?view=hosts");
  expect(await screen.findByText(/unix:\/\/\/var\/run\/docker.sock/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /Refresh/ }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/containers/agent/web-01/refresh", {}, expect.anything()));
  expect(await screen.findByText("3 container(s) on web-01")).toBeInTheDocument();
});

test("flow map: nodes and edges, the clock lives in ?at=", async () => {
  renderAt("/app/containers?view=flows&at=2026-11-07T10:10:00.000Z");
  expect(await screen.findByRole("img", { name: "Container flow map" })).toBeInTheDocument();
  expect(api.get).toHaveBeenCalledWith("/containers/flow-map", expect.objectContaining({ params: expect.objectContaining({ at: "2026-11-07T10:10:00.000Z", window: 15 }) }));
  fireEvent.click(screen.getByRole("button", { name: "Earlier window" }));
  await waitFor(() => expect(screen.getByTestId("loc").textContent).toContain("at=2026-11-07T09%3A55"));
  const { pos } = layoutFlow([{ id: "a", type: "container" }, { id: "b", type: "container" }, { id: "x", type: "external" }],
    [{ source: "a", target: "b" }, { source: "b", target: "x" }]);
  expect(pos.a.x).toBeLessThan(pos.b.x);
  expect(pos.b.x).toBeLessThan(pos.x.x);
});

test("Kubernetes nodes: manifest only for admins, shell-labelled command cards pass the checks", async () => {
  renderAt("/app/containers?view=k8s");
  expect(await screen.findByText(/Only an admin can create the manifest/)).toBeInTheDocument();
  for (const c of buildCards("ocir.example.com/acme/node-agent:9.4.0")) {
    expect(checkCommand(c)).toEqual([]);
    expect(c.label).toMatch(/^(Linux - bash|Windows - PowerShell)/);
  }
  expect(buildCards("bad image; rm -rf /")[0].command).toContain("REGISTRY/guardlynx/node-agent:9.4.0");
});

test("Kubernetes nodes: an admin gets the manifest with Copy / Download", async () => {
  mockRole = "admin";
  renderAt("/app/containers?view=k8s");
  fireEvent.change(await screen.findByLabelText("Cluster name"), { target: { value: "prod" } });
  fireEvent.click(screen.getByRole("button", { name: "Show manifest" }));
  expect(await screen.findByLabelText("Manifest")).toHaveTextContent("kind: Namespace");
  expect(api.get).toHaveBeenCalledWith("/containers/k8s/daemonset.yaml", expect.objectContaining({ params: expect.objectContaining({ cluster: "prod", runtime: "containerd", format: "json" }) }));
  expect(screen.getByText(/does not keep it and cannot show it again/)).toBeInTheDocument();   // v9.4.1: token issued once
});

test("sidebar entry under Monitoring and the Desktops drill-down tab", () => {
  expect(NAV_ITEMS.containers.path).toBe("/app/containers");
  expect(NAV_SECTIONS.find((s) => s.title === "Monitoring").items).toContain("containers");
  expect(activeItemId("/app/containers", "?view=hosts")).toBe("containers");
  expect(DESKTOP_TABS.map(([k]) => k)).toContain("containers");
});
