/**
 * WAF → Admin, adding nodes (v9.0): Enable HA and Add node offer Automatic in Oracle Cloud and
 * Manual on my own server; automatic is disabled (with the reason and a link) without an OCI
 * account; manual results carry the one-line installer; node jobs show the step timeline with
 * Retry / Remove node (confirmed in the page) / Regenerate; automatic scaling settings.
 */
import React from "react";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";

import WafAdminTab from "./WafAdmin";
import api from "../api/api";

jest.mock("recharts", () => {
  const Box = ({ children }) => <div>{children}</div>;
  return { ResponsiveContainer: Box, LineChart: Box, Line: () => null, XAxis: () => null, YAxis: () => null, Tooltip: () => null,
    CartesianGrid: () => null, Legend: () => null };
});
jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), patch: jest.fn(), put: jest.fn(), delete: jest.fn() },
}));
jest.mock("../utils/clipboard", () => ({ copyText: jest.fn(() => Promise.resolve(true)) }));

const ok = (data, message = "ok") => Promise.resolve({ data: { status: "success", data, message } });
const NODE = (over) => ({ id: 1, name: "waf-old", status: "online", role: "standalone", drain: false, group_id: null, group: null, agent_version: "8.9.1",
  latest_version: "9.0.0", applied_version: "abc", sync_state: "in_sync", geoip: true, last_seen: new Date().toISOString(), remote_ip: "192.168.1.38",
  load: {}, traffic: null, ha: { configured: false }, supports: { load: true, commands: true }, pending_commands: [], public_ips: [], ...over });
const GROUP = { id: 7, name: "edge", mode: "active_active", virtual_ip: null, site_ids: null, ha_router_id: 51, dns_provider_id: null,
  scaling: { enabled: true, cpu_pct: 80, sustain_minutes: 5, auto_create: { enabled: false, max_nodes: 4, cooldown_minutes: 30 } }, nodes: [2],
  status: { state: "healthy", detail: "every node is online", consistent: true, versions: ["abc"] },
  evaluation: { enabled: true, breached: false, reasons: [], thresholds: {}, per_metric: {}, window_minutes: 5, samples: 5, active_nodes: 1 } };
const ADMIN = { nodes: [NODE(), NODE({ id: 2, name: "edge-01", group_id: 7, group: { id: 7, name: "edge", mode: "active_active" } })], groups: [GROUP],
  dns_providers: [], sites: [{ id: 1, hostname: "allatone.tech" }], latest_version: "9.0.0", control_url: "http://140.238.1.1:8000", hint: null,
  vm_note: "Add nodes automatically in Oracle Cloud or manually on any server." };
const ACCT = { id: 4, name: "prod-oci", region: "ap-mumbai-1", last_test_ok: true,
  defaults: { availability_domain: "AD-1", subnet_id: "ocid1.subnet.oc1..pub", shape: "VM.Standard.E4.Flex", ocpus: 2, memory_gb: 16,
    image_id: "ocid1.image.oc1..ol9", assign_public_ip: true } };
const JOB = (over) => ({ id: 31, mode: "automatic", group: { id: 7, name: "edge" }, gateway: { id: 2, name: "edge-01", status: "pending" },
  state: "failed", step: "launch", phase: null, error: "launch instance: OCI 400 LimitExceeded: The following service limits were exceeded: standard-e4-core-count",
  steps: [{ step: "register", label: "Register the gateway in RADIS", status: "done" }, { step: "preflight", label: "Preflight checks in Oracle Cloud", status: "done" },
    { step: "launch", label: "Create the VM in Oracle Cloud", status: "failed" }, { step: "instance", label: "Wait until the VM is running", status: "pending" }],
  timeline: [{ ts: "2026-11-02T10:01:00Z", step: "launch", ok: false, message: "launch instance: OCI 400 LimitExceeded" },
    { ts: "2026-11-02T10:00:00Z", step: "register", ok: true, message: "gateway edge-01 registered in group edge" }],
  shape: "VM.Standard.E4.Flex", elapsed_s: 75, step_elapsed_s: null, installer: null, autoscale: false,
  actions: { retry: true, remove: true, regenerate: false, dismiss: false }, ...over });
let cloud;

function routes(url) {
  if (url === "/waf/admin/nodes") return ok(ADMIN);
  if (url === "/waf-cloud/overview") return ok(cloud);
  if (url.endsWith("/availability-domains")) return ok([{ name: "AD-1" }]);
  if (url.endsWith("/subnets")) return ok([{ id: "ocid1.subnet.oc1..pub", name: "waf", cidr: "192.168.1.0/26", vcn: "prod", public: true }]);
  if (url.endsWith("/shapes")) return ok([{ shape: "VM.Standard.E4.Flex", flexible: true, ocpus_min: 1, ocpus_max: 64, memory_min_gb: 1, memory_max_gb: 1024 }]);
  if (url.endsWith("/images")) return ok({ families: [
      { os: "Oracle Linux", version: "9", label: "Oracle Linux 9", source: "platform", supported: true,
        images: [{ id: "ocid1.image.oc1..ol9", name: "Oracle-Linux-9.4", subscribed: true, source: "platform" }] },
      { os: "Canonical Ubuntu", version: "24.04", label: "Ubuntu 24.04", source: "platform", supported: true,
        images: [{ id: "ocid1.image.oc1..ub24", name: "Canonical-Ubuntu-24.04", subscribed: true, source: "platform" }] }],
      images: [], note: null });
  if (url.endsWith("/instances")) return ok([{ id: "ocid1.instance.oc1..old", name: "waf-old-vm", private_ip: "192.168.1.38" }]);
  return ok({});
}

beforeEach(() => {
  jest.clearAllMocks();
  cloud = { accounts: [], accounts_count: 0, ssh_keys: [], jobs: [], load_balancers: [], autoscale: { 7: { reason: "no Oracle Cloud account", ready: false } },
    control_url: "http://140.238.1.1:8000", geoip_files: [] };
  api.get.mockImplementation(routes);
});

test("without an OCI account the automatic path is shown disabled with the reason; manual returns the one-line installer", async () => {
  api.post.mockReturnValue(ok({ group: { id: 8, name: "dmz" }, notes: ["Copy the tokens and one-line installers now"],
    nodes: [{ node: { id: 5, name: "dmz-a" }, priority: 150, token: "gwt_x", command: "sudo -E bash setup-waf.sh --url http://gl --token gwt_x",
      installer: { job_id: 40, hours: 24, expires_at: "2026-11-03T10:00:00Z", command: "curl -fsSL 'http://gl/api/v1/waf-cloud/bootstrap.sh?code=gbc_1' | sudo bash" } }] }));
  render(<WafAdminTab />);
  fireEvent.click(await screen.findByRole("button", { name: /Enable HA/ }));
  const form = screen.getByRole("form", { name: "Enable HA" });
  const auto = within(form).getByRole("radio", { name: /Automatic in Oracle Cloud/ });
  const manual = within(form).getByRole("radio", { name: /Manual on my own server/ });
  expect(auto).toBeDisabled();
  expect(auto).toHaveTextContent("Needs an Oracle Cloud API key");
  expect(within(auto).getByRole("link", { name: /Cloud & SSH keys/ })).toHaveAttribute("href", "/app/cloud");
  expect(manual).toHaveAttribute("aria-checked", "true");
  expect(manual).toHaveTextContent("another cloud, on-prem, VMware");
  fireEvent.change(within(form).getByLabelText("Group name"), { target: { value: "dmz" } });
  fireEvent.change(within(form).getByLabelText("Virtual IP"), { target: { value: "203.0.113.10/24" } });
  fireEvent.change(within(form).getByLabelText("Node 1 name"), { target: { value: "dmz-a" } });
  fireEvent.change(within(form).getByLabelText("One-line installer valid for"), { target: { value: "72" } });
  fireEvent.click(within(form).getByRole("button", { name: "Enable HA" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/admin/enable-ha", expect.objectContaining({ installer_hours: 72, mode: "active_passive" }), expect.anything()));
  expect(await screen.findByText(/bootstrap.sh\?code=gbc_1/)).toBeInTheDocument();
  expect(screen.getByText(/One-line installer \(recommended\)/)).toBeInTheDocument();
  expect(screen.getByText(/…or the setup-waf.sh command/)).toBeInTheDocument();
});

test("automatic Enable HA: prefilled from the account defaults, existing node as NLB backend, preflight, posts the spec", async () => {
  cloud = { ...cloud, accounts: [ACCT], accounts_count: 1, ssh_keys: [{ id: 3, name: "ops", fingerprint: "SHA256:k", add_to_gateways: true }] };
  api.post.mockImplementation((url) => {
    if (url === "/waf-cloud/preflight") return ok({ ok: false, checks: [{ check: "security_list", level: "error", message: "security list does not allow TCP 443 from 0.0.0.0/0",
      fix: "Add ingress rules: source 0.0.0.0/0, TCP, destination port 443" }, { check: "credentials", level: "ok", message: "API key accepted" }] });
    return ok({ group: { id: 9, name: "edge2", mode: "active_active" }, jobs: [JOB({ id: 50, state: "running", gateway: { id: 9, name: "edge2-01" }, availability_domain: "AD-1" })],
      notes: ["RADIS now creates the VM(s)"], warnings: [], load_balancer: { state: "planned", backends: [{ ip: "192.168.1.38" }] } });
  });
  render(<WafAdminTab />);
  fireEvent.click(await screen.findByRole("button", { name: /Enable HA/ }));
  const form = screen.getByRole("form", { name: "Enable HA" });
  fireEvent.click(within(form).getByRole("radio", { name: /Automatic in Oracle Cloud/ }));
  expect(within(form).queryByLabelText("Virtual IP")).not.toBeInTheDocument();
  await within(form).findByRole("option", { name: "Oracle-Linux-9.4" });
  expect(within(form).getByLabelText("Shape")).toHaveValue("VM.Standard.E4.Flex");
  expect(within(form).getByLabelText("OCPUs")).toHaveValue(2);
  expect(within(form).getByLabelText(/Put an OCI Network Load Balancer in front/)).toBeChecked();
  expect(within(form).getByLabelText(/ops/)).toBeChecked();                                   // flagged SSH key by default
  await within(form).findByRole("option", { name: "waf-old-vm — 192.168.1.38" });
  fireEvent.change(within(form).getByLabelText("waf-old OCI instance"), { target: { value: "ocid1.instance.oc1..old" } });
  expect(within(form).getByLabelText("waf-old private IP")).toHaveValue("192.168.1.38");
  fireEvent.click(within(form).getByRole("button", { name: "Check in Oracle Cloud" }));
  expect(await within(form).findByText(/does not allow TCP 443/)).toBeInTheDocument();
  expect(within(form).getByText(/fix: Add ingress rules/)).toBeInTheDocument();
  fireEvent.change(within(form).getByLabelText("Group name"), { target: { value: "edge2" } });
  fireEvent.change(within(form).getByLabelText("New nodes"), { target: { value: "2" } });
  fireEvent.click(within(form).getByRole("button", { name: "Enable HA and create the VM(s)" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf-cloud/enable-ha", {
    name: "edge2", description: null, all_sites: true, site_ids: null, dns_provider_id: null,
    existing: [{ node_id: 1, instance_ocid: "ocid1.instance.oc1..old", private_ip: "192.168.1.38" }],
    automatic: { account_id: 4, count: 2, availability_domain: "AD-1", subnet_id: "ocid1.subnet.oc1..pub", shape: "VM.Standard.E4.Flex", ocpus: 2,
      memory_gb: 16, image_id: "ocid1.image.oc1..ol9", boot_volume_gb: null, assign_public_ip: true, nlb: true, nlb_subnet_id: null, ssh_key_ids: [3],
      control_url: "http://140.238.1.1:8000" } }, expect.anything()));
  expect(await screen.findByText(/RADIS is creating the VM\(s\)/)).toBeInTheDocument();
  expect(screen.getByText(/192.168.1.38 already planned as backend/)).toBeInTheDocument();
});

test("Add node on a group with a load balancer: automatic adds VMs as backends; manual can join the NLB by private IP", async () => {
  cloud = { ...cloud, accounts: [ACCT], accounts_count: 1,
    load_balancers: [{ group_id: 7, state: "ACTIVE", public_ip: "158.101.20.30", backends: [{ ip: "192.168.1.11", state: "added", gateway: "edge-01" }],
      dns_hint: "Point allatone.tech at 158.101.20.30 (A records)", hostnames: ["allatone.tech"] }] };
  api.post.mockImplementation((url) => (url.startsWith("/waf-cloud/groups/7/nodes")
    ? ok({ group: { id: 7, name: "edge" }, jobs: [], notes: [], warnings: [] })
    : ok({ node: { id: 6, name: "edge-02" }, token: "gwt_y", command: "sudo bash setup-waf.sh", installer: { command: "curl … | sudo bash", expires_at: "2026-11-03T10:00:00Z" } })));
  render(<WafAdminTab />);
  expect(await screen.findByText("158.101.20.30")).toBeInTheDocument();
  expect(screen.getByText(/Point allatone.tech at 158.101.20.30/)).toBeInTheDocument();
  fireEvent.click(screen.getAllByRole("button", { name: /Add node/ })[0]);
  let form = screen.getByRole("form", { name: "Add node to edge" });
  fireEvent.click(within(form).getByRole("radio", { name: /Automatic in Oracle Cloud/ }));
  expect(within(form).getByText(/load balancer gets the new node\(s\) as backends/)).toBeInTheDocument();
  expect(within(form).queryByLabelText(/Put an OCI Network Load Balancer in front/)).not.toBeInTheDocument();
  await within(form).findByRole("option", { name: "Oracle-Linux-9.4" });
  fireEvent.click(within(form).getByRole("button", { name: "Create the VM(s)" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf-cloud/groups/7/nodes", expect.objectContaining({ existing: [] }), expect.anything()));
  fireEvent.click(await screen.findByRole("button", { name: "Done" }));
  fireEvent.click(screen.getAllByRole("button", { name: /Add node/ })[0]);
  form = screen.getByRole("form", { name: "Add node to edge" });
  fireEvent.change(within(form).getByLabelText("New gateway name"), { target: { value: "edge-02" } });
  expect(within(form).getByLabelText(/behind the group's Network Load Balancer/)).toBeChecked();
  fireEvent.change(within(form).getByLabelText(/The node's private IP/), { target: { value: "10.0.0.7" } });
  fireEvent.click(within(form).getByRole("button", { name: "Generate installer + command" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/admin/groups/7/join-command",
    { name: "edge-02", priority: null, installer_hours: 24, lb_backend: true, private_ip: "10.0.0.7" }, expect.anything()));
});

test("node jobs: failed job shows OCI's message and steps; Retry; Remove asks in the page; Regenerate shows a new one-liner", async () => {
  cloud = { ...cloud, jobs: [JOB(), JOB({ id: 32, mode: "manual", state: "waiting", step: "installer", error: null, gateway: { id: 8, name: "dmz-b" },
    installer: { state: "valid", expires_at: "2026-11-03T10:00:00Z" }, steps: [{ step: "installer", label: "Waiting for the installer on your server", status: "current" }],
    actions: { retry: false, remove: true, regenerate: true, dismiss: false } })] };
  api.post.mockImplementation((url) => (url.endsWith("/installer")
    ? ok({ command: "curl -fsSL 'http://gl/api/v1/waf-cloud/bootstrap.sh?code=gbc_new' | sudo bash", expires_at: "2026-11-05T10:00:00Z", hours: 72 })
    : ok({}, url.endsWith("/retry") ? "retrying edge-01 from “launch”" : "removing edge-01")));
  render(<WafAdminTab />);
  await screen.findByText(/LimitExceeded: The following service limits/);
  const job = screen.getByRole("group", { name: "node job edge-01" });
  expect(within(job).getByText("Create the VM in Oracle Cloud")).toHaveClass("failed");
  expect(within(job).getByText("Oracle Cloud")).toBeInTheDocument();
  expect(within(job).getByRole("list", { name: "timeline edge-01" })).toBeInTheDocument();     // failed jobs open their timeline
  fireEvent.click(within(job).getByRole("button", { name: /Retry/ }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf-cloud/jobs/31/retry", {}, expect.anything()));
  expect(await screen.findByText("retrying edge-01 from “launch”")).toBeInTheDocument();
  fireEvent.click(within(job).getByRole("button", { name: /Remove node/ }));
  const dlg = screen.getByRole("alertdialog");
  expect(dlg).toHaveTextContent("its VM is terminated in Oracle Cloud");
  expect(api.post).not.toHaveBeenCalledWith("/waf-cloud/jobs/31/remove", expect.anything(), expect.anything());
  fireEvent.click(within(dlg).getByRole("button", { name: "Remove node" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf-cloud/jobs/31/remove", {}, expect.anything()));
  const manual = screen.getByRole("group", { name: "node job dmz-b" });
  expect(manual).toHaveTextContent("installer code valid until");
  fireEvent.click(within(manual).getByRole("button", { name: "Regenerate installer" }));
  fireEvent.change(screen.getByLabelText("Valid for"), { target: { value: "72" } });
  fireEvent.click(screen.getByRole("button", { name: "Generate" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf-cloud/jobs/32/installer", { hours: 72 }, expect.anything()));
  expect(await screen.findByText(/code=gbc_new/)).toBeInTheDocument();
});

test("scaling settings: without an account the UI says WAF-SCALE-UP stays manual; with one it saves auto_create", async () => {
  api.patch.mockReturnValue(ok({}));
  const { unmount } = render(<WafAdminTab />);
  fireEvent.click(await screen.findByRole("button", { name: /Scaling & DNS/ }));
  let form = screen.getByRole("form", { name: "Scaling settings edge" });
  expect(within(form).getByText(/No Oracle Cloud account: on a breach WAF-SCALE-UP shows the manual one-line installer/)).toBeInTheDocument();
  expect(within(form).queryByLabelText(/Create one node in Oracle Cloud/)).not.toBeInTheDocument();
  unmount();
  cloud = { ...cloud, accounts: [ACCT], accounts_count: 1, autoscale: { 7: { ready: false, reason: "the group has no active OCI Network Load Balancer — add a node automatically with the load balancer option first" } } };
  render(<WafAdminTab />);
  fireEvent.click(await screen.findByRole("button", { name: /Scaling & DNS/ }));
  form = screen.getByRole("form", { name: "Scaling settings edge" });
  expect(within(form).getByText(/Now: the group has no active OCI Network Load Balancer/)).toBeInTheDocument();
  fireEvent.click(within(form).getByLabelText(/Create one node in Oracle Cloud/));
  fireEvent.change(within(form).getByLabelText("At most nodes in the group"), { target: { value: "5" } });
  fireEvent.click(within(form).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.patch).toHaveBeenCalledWith("/waf/admin/groups/7/scaling", expect.objectContaining({
    scaling: expect.objectContaining({ auto_create: { enabled: true, max_nodes: 5, cooldown_minutes: 30, account_id: null } }) }), expect.anything()));
});

test("capacity banner: one click registers the suggested node and shows its one-line installer", async () => {
  const breached = { ...GROUP, evaluation: { ...GROUP.evaluation, breached: true, reasons: ["CPU 91% ≥ 80% for 5 min"], suggested_node_name: "edge-02",
    add_node_command: "sudo bash setup-waf.sh --url http://gl --token <token>" } };
  api.get.mockImplementation((url) => (url === "/waf/admin/nodes" ? ok({ ...ADMIN, groups: [breached] }) : routes(url)));
  api.post.mockReturnValue(ok({ node: { id: 6, name: "edge-02" }, token: "gwt_z", command: "sudo bash setup-waf.sh --url http://gl --token gwt_z",
    installer: { command: "curl -fsSL 'http://gl/api/v1/waf-cloud/bootstrap.sh?code=gbc_scale' | sudo bash", expires_at: "2026-11-03T10:00:00Z" } }));
  render(<WafAdminTab />);
  const banner = await screen.findByRole("alert");
  expect(banner).toHaveTextContent("Automatic node creation is off for this group");
  fireEvent.click(within(banner).getByRole("button", { name: "One-line installer for edge-02" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/admin/groups/7/join-command", { name: "edge-02", installer_hours: 24 }, expect.anything()));
  expect(await screen.findByText(/code=gbc_scale/)).toBeInTheDocument();
});

test("v9.11.0: a group behind a Linode NodeBalancer shows its address and where to point DNS, like the OCI load balancer", async () => {
  cloud = { ...cloud, cloud_load_balancers: [{ group_id: 7, provider: "linode", kind: "Linode NodeBalancer", id: "555", name: "guardlynx-edge", public_ip: "203.0.113.55",
    ports: [80, 443], created_by_guardlynx: true, error: null, dns_hint: "Point allatone.tech at 203.0.113.55 (A records)" }] };
  render(<WafAdminTab />);
  const line = await screen.findByTestId("cloud-lb-7");
  expect(within(line).getByText("203.0.113.55")).toBeInTheDocument();
  expect(line).toHaveTextContent("Linode NodeBalancer 203.0.113.55 · guardlynx-edge · ports 80, 443 · created by RADIS — Point allatone.tech at 203.0.113.55 (A records)");
});

test("v9.11.0: when Linode cannot be asked for the address the card says so", async () => {
  cloud = { ...cloud, cloud_load_balancers: [{ group_id: 7, kind: "Linode NodeBalancer", id: "777", public_ip: null, ports: [80, 443],
    error: "Linode did not return the NodeBalancer: Not found" }] };
  render(<WafAdminTab />);
  const line = await screen.findByTestId("cloud-lb-7");
  expect(line).toHaveTextContent("address not known");
  expect(line).toHaveTextContent("Linode did not return the NodeBalancer: Not found");
});
