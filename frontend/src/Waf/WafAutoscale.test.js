/**
 * WAF → Admin → HA group → Scaling (v9.4): the group's Scaling page opens from the HA group card
 * (group in the URL), shows the decision, nodes with their origin and the metrics vs thresholds;
 * Scale out / in now and Pause are confirmed in the page; the policy editor validates and has
 * Save / Cancel; a manual group shows the install command and no scale buttons; History lists
 * the actions with their step log.
 */
import React from "react";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

import WafAdminTab from "./WafAdmin";
import WafAutoscale, { policyBody, clientCheck, fmtv, niceCeil } from "./WafAutoscale";
import api from "../api/api";

jest.mock("recharts", () => {
  const Box = ({ children }) => <div>{children}</div>;
  return { ResponsiveContainer: Box, LineChart: Box, Line: () => null, XAxis: () => null, YAxis: () => null, Tooltip: () => null,
    CartesianGrid: () => null, Legend: () => null, ReferenceLine: () => null };
});
jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), patch: jest.fn(), put: jest.fn(), delete: jest.fn() },
}));
jest.mock("../utils/clipboard", () => ({ copyText: jest.fn(() => Promise.resolve(true)) }));

const ok = (data, message = "ok") => Promise.resolve({ data: { status: "success", data, message } });
const META = [{ key: "cpu_pct", label: "average CPU", unit: "%", max: 100 }, { key: "mem_pct", label: "average memory", unit: "%", max: 100 },
  { key: "rps_per_node", label: "requests/s per node", unit: "req/s", max: 1e7 }, { key: "conn_per_node", label: "active connections per node", unit: "", max: 1e8 },
  { key: "upstream_p95_ms", label: "upstream p95 latency", unit: "ms", max: 600000 }];
const POLICY = { enabled: true, mode: "automatic", min_nodes: 2, max_nodes: 4, paused: false,
  metrics: { cpu_pct: { out: 75, in: 30 }, mem_pct: { out: null, in: null }, rps_per_node: { out: null, in: null }, conn_per_node: { out: null, in: null },
    upstream_p95_ms: { out: null, in: null } },
  out_window_min: 5, in_window_min: 15, step_out: 1, step_in: 1, cooldown_out_min: 5, cooldown_in_min: 15,
  schedules: [{ days: [0, 1, 2, 3, 4], start: "09:00", end: "19:00", min_nodes: 3 }], timezone: "Asia/Kolkata", max_changes_per_hour: 4,
  protect_manual: true, scale_in_scope: "autoscaled", scale_in_pick: "newest", drain_timeout_s: 300, drain_connections: 1, account_id: null };
const SERIES = [0, 1, 2].map((i) => ({ t: `2026-11-09T06:0${i}:00+00:00`, nodes: 3, cpu_pct: 90 + i, mem_pct: 40, rps_per_node: 120, conn_per_node: 30, upstream_p95_ms: null }));
const RUNNING = { id: 12, direction: "out", kind: "automatic", count: 1, elapsed_s: 140, state: "running", last_message: "edge-03: VM PROVISIONING",
  steps: [{ step: "launch", label: "Create the VM(s) in Oracle Cloud", status: "done" }, { step: "provision", label: "VM running, gateway enrolled, sites deployed, added to the load balancer", status: "current" },
    { step: "done", label: "Done", status: "pending" }] };
const GROUP_DATA = (over = {}) => ({
  group: { id: 7, name: "edge", mode: "active_active" }, saved: true, policy: POLICY, metrics_meta: META, paused: false, effective_mode: "automatic",
  updated_by: "admin@bank.in", updated_at: new Date().toISOString(),
  nodes: [
    { id: 1, name: "edge-m1", origin: "manual", role: "manual", online: true, drain: false, status: "online", job_id: null, load: { cpu_pct: 91, connections: 30, rps: 120, ts: new Date().toISOString(), fresh: true } },
    { id: 2, name: "edge-01", origin: "guardlynx", role: "auto-created (console)", online: true, drain: false, status: "online", job_id: 4, job_state: "done", private_ip: "192.168.1.38", load: {} },
    { id: 3, name: "edge-02", origin: "autoscaler", role: "auto-created (autoscaler)", online: true, drain: false, status: "online", job_id: 9, job_state: "done", private_ip: "192.168.1.50", load: {} }],
  counts: { nodes: 3, manual: 1, guardlynx: 2, online: 3 }, removable: [{ id: 3, name: "edge-02", origin: "autoscaler" }],
  series: SERIES, evaluation: { per_metric: { cpu_pct: { current: 92, out_minutes: 5, in_minutes: 0, out_breached: true, in_satisfied: false } } },
  decision: { action: "out", count: 1, blocked: "cooldown: 3 min left (scale-out cooldown 5 min)", reasons: ["average CPU 92% >= 75% for 5 min"],
    scheduled_min: 3, schedule: "weekdays 09:00-19:00 Asia/Kolkata: min 3", floor: 3 },
  last_eval_at: new Date().toISOString(), next_eval_at: new Date(Date.now() + 20000).toISOString(), eval_every_s: 30,
  oci: { is_oci: true, ready: true, reason: null, lb_state: "ACTIVE", account: "prod-oci", template: "edge-01", shape: "VM.Standard.E4.Flex" },
  in_flight: null, changes_last_hour: 1, running: null, recent: [], manual_command: null, loop: { last_error: null }, timezones_hint: ["UTC", "Asia/Kolkata"],
  ...over });
const ACTIONS = { total: 2, limit: 25, offset: 0, items: [
  { id: 12, group_name: "edge", direction: "out", kind: "automatic", state: "failed", count: 1, nodes_before: 2, nodes_target: 3, created_at: "2026-11-09T06:00:00Z",
    elapsed_s: 300, reasons: ["average CPU 92% >= 75% for 5 min"], gateway_names: ["edge-03"], error: "edge-03: step 'launch' failed: OCI 400 LimitExceeded",
    steps: [{ step: "launch", label: "Create the VM(s) in Oracle Cloud", status: "failed" }] },
  { id: 11, group_name: "edge", direction: "in", kind: "recommend", state: "recommended", count: 1, created_at: "2026-11-09T05:00:00Z", reasons: ["average CPU 10% <= 30% for 15 min"],
    gateway_names: [], steps: [{ step: "recommended", label: "Recommendation recorded (nothing changed)", status: "done" }] }] };
const ADMIN = { nodes: [], groups: [{ id: 7, name: "edge", mode: "active_active", virtual_ip: null, site_ids: null, ha_router_id: 51, dns_provider_id: null,
  scaling: { enabled: false }, nodes: [], status: { state: "healthy", detail: "every node is online", consistent: true, versions: [] },
  evaluation: { enabled: false, breached: false, reasons: [], thresholds: {}, per_metric: {}, window_minutes: 5, samples: 0, active_nodes: 0 } }],
  dns_providers: [], sites: [], latest_version: "9.3.4", control_url: "http://140.238.1.1:8000", hint: null, vm_note: "" };
let group;

beforeEach(() => {
  jest.clearAllMocks();
  group = GROUP_DATA();
  api.get.mockImplementation((url) => {
    if (url === "/waf/admin/nodes") return ok(ADMIN);
    if (url === "/waf-cloud/overview") return ok({ jobs: [], load_balancers: [], autoscale: {}, accounts: [] });
    if (url === "/waf/autoscale/groups/7") return ok(group);
    if (url === "/waf/autoscale/groups/7/actions") return ok(ACTIONS);
    if (url === "/waf/autoscale/actions/12") return ok({ ...ACTIONS.items[0], timeline: [
      { ts: "2026-11-09T06:00:00Z", step: "launch", ok: true, message: "scale-out by 1 (2 -> 3 node(s)) requested by system:autoscale" },
      { ts: "2026-11-09T06:01:00Z", step: "provision", ok: false, message: "edge-03: launch instance: OCI 400 LimitExceeded" }] });
    return Promise.reject(new Error(`unexpected GET ${url}`));
  });
  api.post.mockImplementation(() => ok({ id: 13 }, "scale-out of edge started (action #13)"));
  api.put.mockImplementation(() => ok({ policy: POLICY }, "scaling policy saved"));
});

const route = (over = {}) => ({ groupId: 7, close: jest.fn(), tab: "scaling", setTab: jest.fn(), actionId: 0, setAction: jest.fn(), ...over });

test("the HA group card opens the Scaling page and Back returns to the groups", async () => {
  render(<MemoryRouter initialEntries={["/app/waf?tab=admin"]}><WafAdminTab /></MemoryRouter>);
  fireEvent.click(await screen.findByRole("button", { name: /^Scaling$/ }));
  expect(await screen.findByRole("heading", { name: "edge" })).toBeInTheDocument();
  expect(screen.getByRole("status")).toHaveTextContent("Would scale out by 1, but not now: cooldown: 3 min left");
  expect(screen.getByText("auto-created (autoscaler)")).toBeInTheDocument();
  expect(screen.getByText("weekdays 09:00-19:00 Asia/Kolkata: min 3", { exact: false })).toBeInTheDocument();
  expect(screen.getByRole("group", { name: "average CPU" })).toHaveTextContent("out >= 75% (5/5 min)");
  fireEvent.click(screen.getByRole("button", { name: /HA groups/ }));
  expect(await screen.findByRole("button", { name: /Enable HA/ })).toBeInTheDocument();
});

test("Scale out / in now and Pause are confirmed in the page", async () => {
  const confirmSpy = jest.spyOn(window, "confirm");
  render(<WafAutoscale route={route()} />);
  fireEvent.click(await screen.findByRole("button", { name: /Scale out now/ }));
  const box = screen.getByRole("alertdialog");
  expect(box).toHaveTextContent("billed by the cloud until removed");
  fireEvent.change(within(box).getByLabelText("Nodes to add"), { target: { value: "2" } });
  fireEvent.click(within(box).getByRole("button", { name: "Scale out" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/autoscale/groups/7/scale-out", { count: 2, confirm: true }, expect.anything()));
  expect(await screen.findByText("scale-out of edge started (action #13)")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /Scale in now/ }));
  const box2 = screen.getByRole("alertdialog");
  expect(within(box2).getByLabelText("Node to remove")).toHaveValue("3");
  fireEvent.click(within(box2).getByRole("button", { name: "Scale in" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/autoscale/groups/7/scale-in", { gateway_id: 3, confirm: true }, expect.anything()));
  fireEvent.click(screen.getByRole("button", { name: /Pause automatic scaling/ }));
  fireEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Pause" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/autoscale/groups/7/pause", { paused: true }, expect.anything()));
  expect(confirmSpy).not.toHaveBeenCalled();
});

test("paused group with a running action shows the reason, the steps and Resume", async () => {
  group = GROUP_DATA({ paused: true, paused_reason: "paused after scaling action #11 failed: quota", running: RUNNING });
  render(<WafAutoscale route={route()} />);
  expect(await screen.findByText(/Automatic scaling is paused: paused after scaling action #11 failed/)).toBeInTheDocument();
  const run = screen.getByRole("group", { name: "running action 12" });
  expect(within(run).getByText("VM running, gateway enrolled, sites deployed, added to the load balancer")).toHaveClass("current");
  fireEvent.click(screen.getByRole("button", { name: /Resume automatic scaling/ }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/autoscale/groups/7/pause", { paused: false }, expect.anything()));
});

test("policy editor: client validation, Cancel sends nothing, Save sends the policy, server errors shown", async () => {
  render(<WafAutoscale route={route()} />);
  fireEvent.click(await screen.findByRole("button", { name: /Edit policy/ }));
  const form = screen.getByRole("form", { name: "Scaling policy" });
  fireEvent.change(within(form).getByLabelText("Minimum nodes"), { target: { value: "6" } });
  fireEvent.click(within(form).getByRole("button", { name: "Save" }));
  expect(await within(form).findByRole("alert")).toHaveTextContent("Minimum nodes must not exceed maximum nodes.");
  expect(api.put).not.toHaveBeenCalled();
  fireEvent.click(within(form).getByRole("button", { name: "Cancel" }));
  expect(screen.queryByRole("form", { name: "Scaling policy" })).not.toBeInTheDocument();
  expect(api.put).not.toHaveBeenCalled();
  // edit again: thresholds, a schedule day, mode → Save
  fireEvent.click(screen.getByRole("button", { name: /Edit policy/ }));
  const f2 = screen.getByRole("form", { name: "Scaling policy" });
  fireEvent.change(within(f2).getByLabelText("requests/s per node scale out"), { target: { value: "400" } });
  fireEvent.click(within(within(f2).getByRole("group", { name: "schedule 1" })).getByLabelText("Sat"));
  fireEvent.click(within(f2).getByRole("radio", { name: "Recommend only" }));
  fireEvent.click(within(f2).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.put).toHaveBeenCalled());
  const [url, body] = api.put.mock.calls[0];
  expect(url).toBe("/waf/autoscale/groups/7/policy");
  expect(body.mode).toBe("recommend");
  expect(body.metrics.rps_per_node).toEqual({ out: 400, in: null });
  expect(body.schedules).toEqual([{ days: [0, 1, 2, 3, 4, 5], start: "09:00", end: "19:00", min_nodes: 3 }]);
  expect(await screen.findByText("scaling policy saved")).toBeInTheDocument();
  // a 400 from the server stays in the editor
  api.put.mockImplementationOnce(() => Promise.reject({ response: { data: { detail: "unknown time zone 'Mars/Base'" } } }));
  fireEvent.click(screen.getByRole("button", { name: /Edit policy/ }));
  const f3 = screen.getByRole("form", { name: "Scaling policy" });
  fireEvent.change(within(f3).getByLabelText("Time zone"), { target: { value: "Mars/Base" } });
  fireEvent.click(within(f3).getByRole("button", { name: "Save" }));
  expect(await within(f3).findByRole("alert")).toHaveTextContent("unknown time zone 'Mars/Base'");
});

test("manual group: install command, no scale buttons", async () => {
  group = GROUP_DATA({ effective_mode: "recommend", removable: [], oci: { is_oci: false, ready: false, reason: "manual group" },
    manual_command: "Add 1 node(s) (edge-03): ... (Linux - bash as root):\nsudo bash setup-waf.sh --url http://x:8000 --token <token> \\\n  --node-name edge-03" });
  render(<WafAutoscale route={route()} />);
  expect(await screen.findByText(/RADIS only recommends/)).toBeInTheDocument();
  expect(screen.getByText(/Linux - bash as root/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: /Scale out now/ })).toBeDisabled();
  expect(screen.getByRole("button", { name: /Scale in now/ })).toBeDisabled();
});

test("History tab lists actions and opens the step log", async () => {
  const r = route({ tab: "history" });
  const { rerender } = render(<WafAutoscale route={r} />);
  expect(await screen.findByRole("group", { name: "action 12" })).toHaveTextContent("OCI 400 LimitExceeded");
  expect(screen.getByRole("group", { name: "action 11" })).toHaveTextContent("recommendation");
  fireEvent.click(within(screen.getByRole("group", { name: "action 12" })).getByRole("button", { name: /Step log/ }));
  expect(r.setAction).toHaveBeenCalledWith(12);
  rerender(<WafAutoscale route={{ ...r, actionId: 12 }} />);
  const log = await screen.findByRole("list", { name: "step log 12" });
  expect(within(log).getAllByRole("listitem")[0]).toHaveTextContent("edge-03: launch instance: OCI 400 LimitExceeded");
});

test("policy helpers", () => {
  const f = { ...POLICY, metrics: { cpu_pct: { out: "80", in: "" } }, schedules: [{ days: [5], start: "22:00", end: "02:00", min_nodes: "2" }], account_id: "" };
  expect(policyBody(f).metrics.cpu_pct).toEqual({ out: 80, in: null });
  expect(policyBody(f).schedules[0].min_nodes).toBe(2);
  expect(policyBody(f).account_id).toBeNull();
  expect(clientCheck({ ...f, metrics: { cpu_pct: { out: "50", in: "60" } } })).toMatch(/below the scale-out threshold/);
  expect(clientCheck({ ...f, schedules: [{ days: [], start: "09:00", end: "10:00" }] })).toMatch(/at least one day/);
  expect(clientCheck(f)).toBeNull();
  expect(fmtv(91.26, "%")).toBe("91.3%");
  expect(fmtv(1200, "ms")).toBe("1200 ms");
  expect(fmtv(null)).toBe("-");
  expect([niceCeil(0), niceCeil(46), niceCeil(512.6), niceCeil(9000)]).toEqual([1, 50, 1000, 10000]);
});
