/**
 * WAF → Admin (v8.9): nodes dashboard with roles and load, capacity banner with the
 * ready-made command, Enable HA wizard, failover / drain confirmed in the page, DNS node
 * change preview → apply.
 */
import React from "react";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";

import WafAdminTab, { ROLE_LABEL } from "./WafAdmin";
import api from "../api/api";

jest.mock("recharts", () => {
  const React = require("react");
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

const NODE = (over) => ({ id: 1, name: "dmz-01", status: "online", role: "active", drain: false, group_id: 7,
  group: { id: 7, name: "edge", mode: "active_passive", virtual_ip: "203.0.113.10/24" }, agent_version: "8.9.0", latest_version: "8.9.0",
  update_available: false, applied_version: "abc", sync_state: "in_sync", geoip: true, last_seen: new Date().toISOString(), remote_ip: "10.0.0.11",
  load: { cpu_pct: 91.2, mem_pct: 55, mem_used_mb: 900, mem_total_mb: 1600, connections: 120, rps: 700.5, load1: 2.1 },
  traffic: { requests: 210000, rps: 700, latency_p95_ms: 120, error_5xx_pct: 0.5, bandwidth_bps: 8_000_000 },
  ha: { configured: true, state: "MASTER", priority: 150, commands: true }, supports: { load: true, commands: true, ha_control: true },
  pending_commands: [], last_command: null, public_ips: ["203.0.113.21"], ...over });
const DATA = {
  nodes: [NODE(), NODE({ id: 2, name: "dmz-02", role: "standby", ha: { configured: true, state: "BACKUP", priority: 100, commands: true },
    load: { cpu_pct: 20, mem_pct: 40, connections: 10, rps: 50 } })],
  groups: [{ id: 7, name: "edge", mode: "active_passive", virtual_ip: "203.0.113.10/24", site_ids: null, ha_router_id: 51, dns_provider_id: null,
    scaling: { enabled: true, cpu_pct: 80, sustain_minutes: 5 }, nodes: [1, 2],
    status: { state: "healthy", detail: "every node is online", consistent: true, versions: ["abc"], master: "dmz-01" },
    evaluation: { enabled: true, breached: true, reasons: ["CPU 91% ≥ 80% for 5 min"], window_minutes: 5, samples: 5, active_nodes: 2,
      suggested_node_name: "edge-03", add_node_command: "sudo -E bash setup-waf.sh --url https://gl --token <token> --ha-vip 203.0.113.10/24",
      thresholds: { cpu_pct: 80 }, per_metric: { cpu_pct: { threshold: 80, current: 91, breached: true, exceeded_minutes: 5 } } } }],
  dns_providers: [{ id: 3, name: "godaddy-prod", kind: "godaddy", api: true }], sites: [{ id: 1, hostname: "app.bank.in" }],
  latest_version: "8.9.0", control_url: "https://gl", hint: null, vm_note: "Add nodes automatically in Oracle Cloud or manually on any server",
};

const CLOUD = { accounts: [], accounts_count: 0, ssh_keys: [], jobs: [], load_balancers: [], autoscale: {}, control_url: "https://gl" };
const F = (keys) => keys.map(([key, required]) => ({ key, required, help: `${key} help` }));
const OPTS = { providers: ["aws", "azure", "gcp"], provider_labels: { aws: "AWS", azure: "Azure", gcp: "Google Cloud", oci: "Oracle Cloud" },
  accounts: [{ id: 4, name: "prod-aws", provider: "aws", last_test_ok: true }],
  fields: { aws: F([["region", true], ["image_id", true], ["instance_type", true], ["subnet_id", true], ["security_group_ids", true],
    ["assign_public_ip", false], ["target_group_arns", false]]), azure: F([["location", true]]), gcp: F([["zone", true]]) },
  dns_providers: [{ id: 3, name: "godaddy-prod", kind: "godaddy" }] };
beforeEach(() => {
  jest.clearAllMocks();
  api.get.mockImplementation((url) => ok(url === "/waf-cloud/overview" ? CLOUD : url === "/waf/frontdoor/options" ? OPTS : DATA));
});

test("role labels cover every role the API returns", () => {
  ["active", "standby", "standalone", "draining", "fault", "offline", "pending", "unknown"].forEach((r) => expect(ROLE_LABEL[r]).toBeTruthy());
});

test("shows nodes with role, load and HA state; banner carries the add-node command", async () => {
  render(<WafAdminTab />);
  expect(await screen.findByText("dmz-01")).toBeInTheDocument();
  const row = screen.getAllByRole("row").find((r) => within(r).queryByText("dmz-01"));
  expect(within(row).getByText("active")).toBeInTheDocument();
  expect(within(row).getByText("701")).toBeInTheDocument();                      // req/s from the agent (rounded ≥ 100)
  expect(within(row).getByText("91.2%")).toBeInTheDocument();                    // CPU
  expect(within(row).getByText(/MASTER · priority 150/)).toBeInTheDocument();
  expect(screen.getByText("standby")).toBeInTheDocument();
  const banner = screen.getByRole("alert");
  expect(banner).toHaveTextContent("Capacity threshold exceeded in group edge");
  expect(banner).toHaveTextContent("CPU 91% ≥ 80% for 5 min");
  expect(within(banner).getByText(/setup-waf.sh --url https:\/\/gl/)).toBeInTheDocument();
  expect(screen.getAllByText(/Add nodes automatically in Oracle Cloud or manually on any server/).length).toBeGreaterThan(0);
  expect(banner).toHaveTextContent("Automatic node creation is off for this group");
  expect(screen.getByText("91% / 80%")).toBeInTheDocument();                     // threshold bar
});

test("failover asks in the page and queues the command; drain posts", async () => {
  api.post.mockReturnValue(ok({ command: { id: "c1" } }, "queued for dmz-01"));
  render(<WafAdminTab />);
  await screen.findByText("dmz-01");
  fireEvent.click(screen.getByRole("button", { name: "Failover now" }));
  const dlg = screen.getByRole("alertdialog");
  expect(dlg).toHaveTextContent("lowers its VRRP priority to 10");
  expect(api.post).not.toHaveBeenCalled();
  fireEvent.click(within(dlg).getByRole("button", { name: "Failover now" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/admin/nodes/1/commands", { cmd: "failover" }, expect.anything()));
  expect(await screen.findByText("queued for dmz-01")).toBeInTheDocument();
  fireEvent.click(screen.getAllByRole("button", { name: "Drain" })[1]);
  fireEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Drain" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/admin/nodes/2/drain", { drain: true }, expect.anything()));
});

test("Enable HA posts the group with its nodes and shows every node's command", async () => {
  api.post.mockReturnValue(ok({ group: { id: 9, name: "edge2", mode: "active_passive" },
    nodes: [{ node: { id: 5, name: "a1" }, token: "gwt_x", priority: 150, command: "sudo -E bash setup-waf.sh --token gwt_x --ha-priority 150" },
      { node: { id: 6, name: "a2" }, token: "gwt_y", priority: 100, command: "sudo -E bash setup-waf.sh --token gwt_y --ha-priority 100" }],
    notes: ["Copy the tokens now — they are shown only once."] }));
  render(<WafAdminTab />);
  await screen.findByText("dmz-01");
  fireEvent.click(screen.getByRole("button", { name: /Enable HA/ }));
  const form = screen.getByRole("form", { name: "Enable HA" });
  fireEvent.change(within(form).getByLabelText("Group name"), { target: { value: "edge2" } });
  fireEvent.change(within(form).getByLabelText("Virtual IP"), { target: { value: "203.0.113.20/24" } });
  fireEvent.change(within(form).getByLabelText("Node 1 name"), { target: { value: "a1" } });
  fireEvent.change(within(form).getByLabelText("Node 2 name"), { target: { value: "a2" } });
  fireEvent.click(within(form).getByRole("button", { name: "Enable HA" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/admin/enable-ha", expect.objectContaining({
    name: "edge2", mode: "active_passive", virtual_ip: "203.0.113.20/24", all_sites: true, ha_router_id: 51,
    nodes: [{ name: "a1", priority: 150 }, { name: "a2", priority: 100 }] }), expect.anything()));
  expect(await screen.findByText(/Group edge2 created/)).toBeInTheDocument();
  expect(screen.getByText(/--token gwt_y --ha-priority 100/)).toBeInTheDocument();
  expect(screen.getByText(/shown only once/)).toBeInTheDocument();
});

test("active-active group: DNS node change previews before applying", async () => {
  const aa = { ...DATA, groups: [{ ...DATA.groups[0], id: 8, name: "aa", mode: "active_active", dns_provider_id: 3, virtual_ip: null,
    evaluation: { ...DATA.groups[0].evaluation, breached: false } }],
    nodes: DATA.nodes.map((n) => ({ ...n, group_id: 8, group: { id: 8, name: "aa", mode: "active_active" }, role: "active" })) };
  api.get.mockImplementation(() => ok(aa));
  api.post.mockImplementation((url) => url.endsWith("/dns/plan")
    ? ok({ group: "aa", node: "dmz-01", action: "add", addresses: ["203.0.113.21", "203.0.113.22"], provider: { id: 3, name: "godaddy-prod", kind: "godaddy", manual: false },
      changes: [{ zone: "bank.in", name: "app.bank.in", type: "A", before: ["198.51.100.5"], after: ["203.0.113.21", "203.0.113.22"] }], warnings: [], plan_hash: "h1", ttl: 600 })
    : ok({ changes: [] }, "dmz-01 added to DNS at godaddy-prod"));
  render(<WafAdminTab />);
  await screen.findByText("dmz-01");
  fireEvent.click(screen.getByRole("button", { name: /DNS nodes/ }));
  const form = screen.getByRole("form", { name: "DNS changes aa" });
  fireEvent.click(within(form).getByRole("button", { name: "Preview" }));
  expect(await screen.findByText(/1 record change\(s\) at godaddy-prod/)).toBeInTheDocument();
  expect(screen.getByText("198.51.100.5")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Apply at godaddy-prod" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/admin/groups/8/dns/apply", { action: "add", node_id: 1, plan_hash: "h1" }, expect.anything()));
  expect(await screen.findByText("dmz-01 added to DNS at godaddy-prod")).toBeInTheDocument();
});

test("empty state tells what to do", async () => {
  api.get.mockImplementation(() => ok({ ...DATA, nodes: [], groups: [], hint: "No gateway is registered. Use “Enable HA”…" }));
  render(<WafAdminTab />);
  expect(await screen.findByText(/No gateway is registered/)).toBeInTheDocument();
  expect(screen.getByText(/No HA group yet/)).toBeInTheDocument();
});


test("v9.5.1 Enable HA offers AWS / Azure / Google Cloud: template + front door, VMs confirmed in the page", async () => {
  api.post.mockReturnValue(ok({ group: { id: 11, name: "edge-aws", front_door: "cloud_lb", provider: "aws" },
    jobs: [{ id: 21, gateway_name: "edge-aws-01" }, { id: 22, gateway_name: "edge-aws-02" }], lb_nodes: [],
    notes: ["RADIS now creates 2 AWS VM(s): follow WAF → Admin → Node jobs."] }));
  render(<WafAdminTab />);
  await screen.findByText("dmz-01");
  fireEvent.click(screen.getByRole("button", { name: /Enable HA/ }));
  const form = screen.getByRole("form", { name: "Enable HA" });
  expect(within(form).getByRole("radio", { name: /Automatic in Azure/ })).toBeInTheDocument();
  expect(within(form).getByRole("radio", { name: /Automatic in Google Cloud/ })).toBeInTheDocument();
  expect(within(form).getByRole("radio", { name: /Automatic in Oracle Cloud/ })).toBeDisabled();   // no OCI key in CLOUD
  await waitFor(() => expect(within(form).getByRole("radio", { name: /Automatic in Azure/ })).toHaveTextContent(/No account yet/));
  expect(within(form).getByRole("radio", { name: /Automatic in AWS/ })).not.toHaveTextContent(/No account yet/);
  fireEvent.click(within(form).getByRole("radio", { name: /Automatic in AWS/ }));
  expect(await within(form).findByRole("radio", { name: /Your AWS load balancer/ })).toHaveAttribute("aria-checked", "true");
  fireEvent.change(within(form).getByLabelText("Group name"), { target: { value: "edge-aws" } });
  fireEvent.change(within(form).getByLabelText(/AWS account/), { target: { value: "4" } });
  fireEvent.change(within(form).getByLabelText(/RADIS address/), { target: { value: "https://glx.bank.in" } });
  [["region", "ap-south-1"], ["image id", "ami-1"], ["instance type", "t3.medium"], ["subnet id", "subnet-1"],
    ["security group ids", "sg-1, sg-2"], ["target group arns", "arn:a arn:b"]].forEach(([l, v]) =>
    fireEvent.change(within(form).getByLabelText(new RegExp(`^${l}`)), { target: { value: v } }));
  fireEvent.click(within(form).getByRole("button", { name: "Enable HA and create 2 AWS VM(s)" }));
  expect(await within(form).findByRole("alertdialog")).toHaveTextContent("Create 2 AWS VM(s) for edge-aws? AWS bills them");
  expect(api.post).not.toHaveBeenCalled();
  fireEvent.click(within(form).getByRole("button", { name: "Create the group and the VM(s)" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/frontdoor/enable-ha", {
    name: "edge-aws", description: null, all_sites: true, site_ids: null, front_door: "cloud_lb", count: 2, confirm: true,
    cloud: { provider: "aws", account_id: 4, control_url: "https://glx.bank.in", template: { region: "ap-south-1", image_id: "ami-1",
      instance_type: "t3.medium", subnet_id: "subnet-1", security_group_ids: ["sg-1", "sg-2"], target_group_arns: ["arn:a", "arn:b"] } } }, expect.anything()));
  expect(await screen.findByText("Group edge-aws created")).toBeInTheDocument();
  expect(screen.getByText("edge-aws-02")).toBeInTheDocument();
  expect(screen.getByText(/follow WAF → Admin → Node jobs/)).toBeInTheDocument();
});

test("v9.5.1 cloud nodes behind the RADIS LB pair, no VM yet: no billing question, LB installers shown", async () => {
  api.post.mockReturnValue(ok({ group: { id: 12, name: "edge-gcp" }, jobs: [], notes: ["Point DNS at the virtual IP 10.0.0.100."],
    lb_nodes: [{ gateway: "edge-gcp-lb1", priority: "primary", command: "curl -fsSL 'https://gl/api/v1/waf-cloud/bootstrap.sh?code=gbc_1' | sudo WAF_HA_AUTH_PASS='<pw>' bash" },
      { gateway: "edge-gcp-lb2", priority: "backup", command: "curl … code=gbc_2" }] }));
  render(<WafAdminTab />);
  await screen.findByText("dmz-01");
  fireEvent.click(screen.getByRole("button", { name: /Enable HA/ }));
  const form = screen.getByRole("form", { name: "Enable HA" });
  fireEvent.click(within(form).getByRole("radio", { name: /Automatic in Google Cloud/ }));
  fireEvent.click(await within(form).findByRole("radio", { name: /RADIS LB pair/ }));
  fireEvent.change(within(form).getByLabelText("Group name"), { target: { value: "edge-gcp" } });
  fireEvent.change(within(form).getByLabelText(/WAF nodes to create now/), { target: { value: "0" } });
  fireEvent.change(within(form).getByLabelText(/^zone/), { target: { value: "asia-south1-a" } });
  fireEvent.change(within(form).getByLabelText(/Virtual IP/), { target: { value: "10.0.0.100" } });
  fireEvent.click(within(form).getByRole("button", { name: "Enable HA" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/frontdoor/enable-ha", expect.objectContaining({
    front_door: "lb_pair", count: 0, lb_nodes: true, lb_pair: { vip: "10.0.0.100", router_id: 52, interface: null },
    cloud: expect.objectContaining({ provider: "gcp", template: { zone: "asia-south1-a" } }) }), expect.anything()));
  expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
  expect(await screen.findByText(/edge-gcp-lb2 — backup \(priority 100\)/)).toBeInTheDocument();
  expect(screen.getByText(/same 1-8 characters on both/i)).toBeInTheDocument();
});

test("v9.5.1 manual active-active can use the LB pair or DNS-only failover", async () => {
  api.post.mockReturnValue(ok({ group: { id: 13, name: "edge-m", mode: "active_active", front_door: "dns" },
    nodes: [{ node: { id: 7, name: "m1" }, token: "gwt_m", command: "sudo bash setup-waf.sh --token gwt_m" }], lb_nodes: [], notes: ["DNS only: …"] }));
  render(<WafAdminTab />);
  await screen.findByText("dmz-01");
  fireEvent.click(screen.getByRole("button", { name: /Enable HA/ }));
  const form = screen.getByRole("form", { name: "Enable HA" });
  fireEvent.click(within(form).getByRole("radio", { name: /Active-active/ }));
  const door = within(form).getByLabelText("How visitors reach the nodes");
  fireEvent.change(door, { target: { value: "lb_pair" } });
  expect(within(form).getByLabelText(/Virtual IP/)).toBeInTheDocument();
  fireEvent.change(door, { target: { value: "dns" } });
  fireEvent.change(within(form).getByLabelText("Group name"), { target: { value: "edge-m" } });
  fireEvent.change(within(form).getByLabelText(/DNS provider/), { target: { value: "3" } });
  fireEvent.change(within(form).getByLabelText(/Record TTL/), { target: { value: "30" } });
  fireEvent.change(within(form).getByLabelText("Node 1 name"), { target: { value: "m1" } });
  fireEvent.click(within(form).getByRole("button", { name: "Remove node 2" }));
  fireEvent.click(within(form).getByRole("button", { name: "Enable HA" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/admin/enable-ha", expect.objectContaining({
    name: "edge-m", mode: "active_active", front_door: "dns", dns_provider_id: 3,
    dns_failover: { enabled: true, ttl: 30, fail_checks: 2, ok_checks: 2 }, nodes: [{ name: "m1", priority: 150 }] }), expect.anything()));
  expect(await screen.findByText(/Group edge-m created/)).toBeInTheDocument();
});

test("v9.6.6 Enable HA offers Linode (v9.7.2: here the account lists cannot be read, so the typed fields are used): NodeBalancer, token hint, VMs confirmed in the page", async () => {
  const opts = { ...OPTS, providers: [...OPTS.providers, "linode"], provider_labels: { ...OPTS.provider_labels, linode: "Linode (Akamai Cloud)" },
    accounts: [...OPTS.accounts, { id: 9, name: "allatone-linode", provider: "linode", last_test_ok: true }],
    fields: { ...OPTS.fields, linode: F([["region", true], ["type", true], ["image", true], ["ssh_public_key", false], ["firewall_id", false],
      ["private_ip", false], ["nodebalancer_id", false], ["config_ids", false]]) } };
  api.get.mockImplementation((url) => ok(url === "/waf-cloud/overview" ? CLOUD : url === "/waf/frontdoor/options" ? opts : DATA));
  api.post.mockReturnValue(ok({ group: { id: 13, name: "edge-linode", front_door: "cloud_lb", provider: "linode" },
    jobs: [{ id: 31, gateway_name: "edge-linode-01" }, { id: 32, gateway_name: "edge-linode-02" }], lb_nodes: [], notes: [] }));
  render(<WafAdminTab />);
  await screen.findByText("dmz-01");
  fireEvent.click(screen.getByRole("button", { name: /Enable HA/ }));
  const form = screen.getByRole("form", { name: "Enable HA" });
  const radio = within(form).getByRole("radio", { name: /Automatic in Linode/ });
  expect(radio).toHaveTextContent(/adds them as nodes of a NodeBalancer \(ports 80 and 443\) - one it creates for you, or one you already have/);
  await waitFor(() => expect(radio).not.toHaveTextContent(/No account yet/));
  fireEvent.click(radio);
  expect(await within(form).findByRole("radio", { name: /Your Linode \(Akamai Cloud\) load balancer/ })).toHaveAttribute("aria-checked", "true");
  expect(within(form).getByText(/a read-only monitoring token cannot create nodes/)).toBeInTheDocument();
  fireEvent.change(within(form).getByLabelText("Group name"), { target: { value: "edge-linode" } });
  fireEvent.change(within(form).getByLabelText(/Linode \(Akamai Cloud\) account/), { target: { value: "9" } });
  fireEvent.change(within(form).getByLabelText(/RADIS address/), { target: { value: "https://glx.bank.in" } });
  expect(await within(form).findByText(/lists of this Linode account could not be read/)).toBeInTheDocument();     // then the typed fields
  [["region", "in-maa"], ["type", "g6-standard-2"], ["image", "linode/ubuntu24.04"], ["nodebalancer id", "5501"], ["config ids", "71, 72"]].forEach(([l, v]) =>
    fireEvent.change(within(form).getByLabelText(new RegExp(`^${l}`)), { target: { value: v } }));
  fireEvent.click(within(form).getByRole("button", { name: "Enable HA and create 2 Linode (Akamai Cloud) VM(s)" }));
  expect(await within(form).findByRole("alertdialog")).toHaveTextContent("Create 2 Linode (Akamai Cloud) VM(s) for edge-linode?");
  expect(api.post).not.toHaveBeenCalled();
  fireEvent.click(within(form).getByRole("button", { name: "Create the group and the VM(s)" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/frontdoor/enable-ha", expect.objectContaining({
    name: "edge-linode", front_door: "cloud_lb", count: 2, confirm: true,
    cloud: { provider: "linode", account_id: 9, control_url: "https://glx.bank.in",
      template: { region: "in-maa", type: "g6-standard-2", image: "linode/ubuntu24.04", nodebalancer_id: "5501", config_ids: ["71", "72"] } } }), expect.anything()));
});
