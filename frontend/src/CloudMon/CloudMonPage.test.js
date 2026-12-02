/**
 * Cloud monitoring (v9.2): empty states that say what to connect, the Add-account drawer per provider (secrets never
 * echoed), Test / Sync / Delete with in-page confirm, inventory → resource drill-down, services status, the flows clock.
 */
import React from "react";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

import CloudMonPage from "./CloudMonPage";
import api from "../api/api";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), patch: jest.fn(), put: jest.fn(), delete: jest.fn() } }));
jest.mock("../hooks/useMe", () => ({ __esModule: true, default: () => ({ role: "super_admin", email: "admin@example.com" }) }));
jest.mock("recharts", () => {
  const R = jest.requireActual("recharts");
  return { ...R, ResponsiveContainer: ({ children }) => <div style={{ width: 800, height: 300 }}>{children}</div> };
});

const ok = (data, message = "ok") => Promise.resolve({ data: { status: "success", data, message } });
const ACC = { id: 1, provider: "oci", provider_label: "Oracle Cloud", name: "oci-prod", credential_hint: "OCI API key", config: { compartments: ["ocid1.compartment.oc1..x"] }, regions: [], oci_account_id: 3,
  oci_account_name: "prod-key", enabled: true, schedules: { inventory_min: 10, metrics_min: 5, events_min: 5, flows_min: 5, cost_hours: 24 }, budget_per_min: 60, status: "connected",
  last_sync: new Date(Date.now() - 120000).toISOString(), last_sync_ok: true, last_summary: { notes: [] }, counts: { instance: 21, volume: 9, bucket: 4, lb: 2 }, next: {} };
const RES = { id: 9, provider: "oci", account_id: 1, account: "oci-prod", region: "ap-mumbai-1", resource_type: "instance", type_label: "Compute instances", resource_id: "ocid1.instance..a",
  name: "erp-app-01", state: "running", tags: { env: "prod" }, attributes: { shape: "VM.Standard.E4.Flex", ocpus: 4, memory_gb: 32, private_ip: "10.0.1.14" }, cpu: 91 };

const page = (url = "/app/cloud-monitoring") => render(<MemoryRouter initialEntries={[url]}><CloudMonPage /></MemoryRouter>);
let state;
beforeEach(() => {
  jest.clearAllMocks();
  state = { accounts: [] };
  api.get.mockImplementation((url, cfg) => {
    if (url === "/cloudmon/accounts") return ok(state.accounts);
    if (url === "/cloudmon/accounts/help") return ok({ oci: { fields: ["OCI key"], policy: ["Allow group RADIS to read all-resources in tenancy"] }, aws: { fields: ["access key"], policy: { Version: "2012-10-17" } }, azure: { fields: ["tenant"] }, gcp: { fields: ["json"] }, linode: { fields: ["token"] } });
    if (url === "/cloud/accounts") return ok([{ id: 3, name: "prod-key", region: "ap-mumbai-1" }]);
    if (url === "/cloudmon/inventory") return ok({ resources: state.accounts.length ? [RES] : [], total: state.accounts.length ? 1 : 0, regions: ["ap-mumbai-1"], types: ["instance"] });
    if (url === "/cloudmon/resources/9") return ok({ ...RES, metrics: { cpu_percent: { value: 91, at: new Date().toISOString(), unit: "%", label: "CPU" }, mem_percent: { value: 72, at: new Date().toISOString(), unit: "%", label: "Memory" } },
      events: [{ at: new Date().toISOString(), actor: "naresh", action: "UpdateInstance", severity: 2, category: "compute" }], alerts: [{ id: 1, rule_id: "CLOUD-CPU-HIGH", severity: 3, detail: "CPU 91%", last_seen: new Date().toISOString() }],
      cost: { has_data: true, month_to_date: 38400, forecast: 55000, last_month: 30000, currency: "INR" }, links: {} });
    if (url.startsWith("/cloudmon/resources/9/series")) return ok({ buckets: ["2026-11-05T10:00:00Z", "2026-11-05T10:05:00Z"], series: { cpu_percent: [90, 91] }, meta: { cpu_percent: { label: "CPU", unit: "%" } }, forecast: {} });
    if (url === "/cloudmon/services") return ok({ services: [{ ...RES, id: 12, resource_type: "db", name: "reports-pg", attributes: { engine: "postgres" }, kpis: { db_cpu_percent: 71, db_connections: 210, db_replica_lag_s: 540 }, status: "replica lag", status_why: "lag 540 s", links: {} }], counts: { db: 1 }, total: 1 });
    if (url === "/cloudmon/flows") return ok({ at: "2026-11-05T16:40:00Z", window: 5, nodes: [{ id: "internet", label: "Internet", bytes: 10, flows: 2 }, { id: "rejected", label: "rejected", bytes: 0, flows: 2 }], edges: [{ source: "internet", target: "rejected", class: "rejected", bytes: 0, flows: 2, ports: [22] }],
      flows: [{ id: 1, at: "2026-11-05T16:40:05Z", src: "198.51.100.7", dst: "161.118.171.3", port: 22, bytes: 0, action: "REJECT", class: "rejected" }], timeline: [{ at: "2026-11-05T16:40:00Z", kind: "reject", tone: "bad", text: "Reject burst", ip: "198.51.100.7", link: "threat" }], profile: [{ minute: 1000, bytes: 10, rejects: 2 }], day: "2026-11-05", networks: [], days: ["2026-11-05"], has_data: true });
    if (url === "/cloudmon/findings") return ok([]);
    if (url === "/cloudmon/events") return ok([]);
    if (url === "/cloudmon/costs/summary") return ok({ has_data: false, no_cost: [] });
    if (url === "/cloudmon/costs/trend") return ok({ has_data: false });
    if (url === "/cloudmon/trends") return ok({ has_data: false, tiles: null });
    return ok([]);
  });
  api.post.mockImplementation((url, body) => {
    if (url === "/cloudmon/accounts") { if (!body.name) return Promise.reject({ response: { status: 400, data: { detail: "name required" } } }); state.accounts = [{ ...ACC, id: 2, provider: body.provider, name: body.name, status: "never synced", counts: {} }]; return ok(state.accounts[0], "account added — press Test, then Sync"); }
    if (url.endsWith("/test")) return ok({ ...ACC, ok: true, last_test_ok: true, last_test_at: new Date().toISOString(), last_test_detail: { identity: "guardlynx-api" } }, "connection works");
    if (url.endsWith("/sync")) return ok({ ...ACC, result: { ok: true } }, "sync finished");
    return ok({});
  });
  api.delete.mockImplementation(() => { state.accounts = []; return ok({ id: 1 }, "deleted"); });
});

test("empty state explains what to connect; add an AWS account without echoing the secret", async () => {
  page();
  expect(await screen.findByText(/No cloud account is monitored yet/)).toBeInTheDocument();
  fireEvent.click(screen.getAllByRole("button", { name: /Add account/ })[0]);
  const drawer = await screen.findByRole("dialog", { name: /Add account/ });
  fireEvent.click(within(drawer).getByRole("button", { name: "AWS" }));
  fireEvent.change(within(drawer).getByLabelText("Name"), { target: { value: "aws-mumbai" } });
  fireEvent.change(within(drawer).getByLabelText("Access key ID"), { target: { value: "AKIAEXAMPLEEXAMPLE12" } });
  fireEvent.change(within(drawer).getByLabelText("Secret access key"), { target: { value: "s3cr3t-value" } });
  fireEvent.change(within(drawer).getByLabelText(/Regions/), { target: { value: "ap-south-1, us-east-1" } });
  fireEvent.click(within(drawer).getByRole("button", { name: "Save account" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/cloudmon/accounts", expect.objectContaining({ provider: "aws", name: "aws-mumbai", secret_access_key: "s3cr3t-value", regions: ["ap-south-1", "us-east-1"] }), expect.anything()));
  expect(await screen.findByText(/account added/)).toBeInTheDocument();
  expect(screen.queryByText(/s3cr3t-value/)).not.toBeInTheDocument();
  expect(screen.getByText("aws-mumbai")).toBeInTheDocument();
});

test("account card: Test, Sync, Delete with in-page confirmation", async () => {
  state.accounts = [ACC];
  page();
  expect(await screen.findByText("oci-prod")).toBeInTheDocument();
  expect(screen.getByText(/21 instances · 9 volumes · 4 buckets · 2 LBs/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /Test/ }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/cloudmon/accounts/1/test", undefined, expect.anything()));
  expect(await screen.findByText(/connection works/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /^Sync$/ }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/cloudmon/accounts/1/sync", {}, expect.anything()));
  fireEvent.click(screen.getByRole("button", { name: /Delete/ }));
  expect(screen.getByRole("alertdialog")).toHaveTextContent(/Delete oci-prod and everything collected/);
  expect(api.delete).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Delete account" }));
  await waitFor(() => expect(api.delete).toHaveBeenCalledWith("/cloudmon/accounts/1", expect.anything()));
});

test("inventory opens the resource drill-down with KPIs and related timeline", async () => {
  state.accounts = [ACC];
  page("/app/cloud-monitoring?tab=inventory");
  expect(await screen.findByText("erp-app-01")).toBeInTheDocument();
  expect(screen.getByText("91%")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Open" }));
  expect(await screen.findByRole("heading", { name: "erp-app-01" })).toBeInTheDocument();
  expect(screen.getByText("CPU")).toBeInTheDocument();
  expect(screen.getByText(/Alert CLOUD-CPU-HIGH/)).toBeInTheDocument();
  expect(screen.getByText(/UpdateInstance by naresh/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: /Add to dashboard/ })).toBeInTheDocument();
});

test("managed services show the derived status and the flows tab has a clock", async () => {
  state.accounts = [ACC];
  page("/app/cloud-monitoring?tab=services");
  expect(await screen.findByText("reports-pg")).toBeInTheDocument();
  expect(screen.getByText("replica lag")).toBeInTheDocument();
  expect(screen.getByText(/lag 9.0 min/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("tab", { name: "Network flows" }));
  expect(await screen.findByLabelText("Minute of the day")).toBeInTheDocument();
  expect(await screen.findByText("REJECT")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: /Play/ })).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Minute of the day"), { target: { value: "600" } });
  await waitFor(() => expect(api.get).toHaveBeenCalledWith("/cloudmon/flows", expect.objectContaining({ params: expect.objectContaining({ at: expect.stringMatching(/T/) }) })));
});
