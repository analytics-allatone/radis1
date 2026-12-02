import React from "react";
import { render, screen, waitFor, fireEvent, within } from "@testing-library/react";
import TrafficLists from "./TrafficLists";
import api from "../api/api";
import { downloadFile } from "../Console/scheduleFormat";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), delete: jest.fn() } }));
jest.mock("../Console/scheduleFormat", () => ({ __esModule: true, downloadFile: jest.fn(() => Promise.resolve()) }));

const LIMITS = { url_lists: { used: 1, max: 1000 }, urls: { used: 3, max: 25000 }, ip_addresses: { used: 2, max: 20000 }, fqdns: { used: 0, max: 2000 }, per_url_list: 1000, per_address_list: 1000 };
const URLS = { id: 1, name: "Blocked sites", kind: "url", address_type: null, action: "deny", description: "ad trackers", enabled: true, direction: "outbound", scope: "all",
  scope_groups: [], scope_agents: [], scope_label: "All agents", count: 3, on_agents: 1, cloud_only: 2, cloud: [], updated_at: "2026-11-29T06:00:00+00:00" };
const IPS = { id: 2, name: "partners", kind: "address", address_type: "IP", action: "allow", description: null, enabled: false, direction: "both", scope: "none",
  scope_groups: [], scope_agents: [], scope_label: "Not on agents (cloud only)", count: 2, on_agents: 2, cloud_only: 0,
  cloud: [{ ok: false, error: "OCI 409 IncorrectState: policy is attached", policy: "prod-policy", account: "oci-main", at: "2026-11-29T05:00:00+00:00", by: "soc@x" }] };
const DETAIL = { ...URLS, entries: ["tracker.example.net", "*.ads.example", "example.com/dl/^"],
  plan: [{ entry: "*.ads.example", why: "wildcard in the host name: an agent can only resolve a full host name" }, { entry: "example.com/dl/^", why: "matches a path: a host firewall sees addresses, not the URL inside HTTPS" }],
  agents: [{ agent_name: "web-01", group: "dmz", status: "enforced", backend: "nftables", note: null, domains_supported: true, domains: { "tracker.example.net": { addresses: ["198.51.100.4"], error: null } } },
    { agent_name: "old-02", group: null, status: "enforced", backend: "iptables", note: null, domains_supported: false, domains: {} }] };
const reply = (data, message) => Promise.resolve({ data: { data, message } });
const routes = (extra = {}) => api.get.mockImplementation((url) => {
  if (extra[url]) return extra[url]();
  if (url === "/response/traffic-lists") return reply({ lists: [URLS, IPS], limits: LIMITS, groups: ["dmz", "internal"] });
  if (url === "/response/traffic-lists/1") return reply(DETAIL);
  if (url === "/response/traffic-lists/cloud/accounts") return reply({ accounts: [{ id: 7, name: "oci-main", region: "ap-mumbai-1" }] });
  if (url === "/response/traffic-lists/cloud/policies") return reply({ policies: [{ id: "ocid1.networkfirewallpolicy.oc1..prod", name: "prod-policy", state: "ACTIVE", in_use_by: ["edge-fw"] },
    { id: "ocid1.networkfirewallpolicy.oc1..draft", name: "draft", state: "ACTIVE", in_use_by: [] }] });
  return reply({});
});

beforeEach(() => { ["get", "post", "put", "delete"].forEach((m) => api[m].mockReset()); downloadFile.mockClear(); routes(); });

test("the table shows kind, action, what agents can enforce, the cloud state and the limits in use", async () => {
  render(<TrafficLists />);
  const row = (await screen.findByText("Blocked sites")).closest("tr");
  expect(within(row).getByText("URL list")).toBeInTheDocument();
  expect(within(row).getByText("Denied")).toBeInTheDocument();
  expect(within(row).getByText(/1 of 3 entries; 2 need the cloud firewall/)).toBeInTheDocument();
  expect(within(row).getByText("Not pushed")).toBeInTheDocument();
  const ips = screen.getByText("partners").closest("tr");
  expect(within(ips).getByText("Address list (IP)")).toBeInTheDocument();
  expect(within(ips).getByText("Allowed")).toBeInTheDocument();
  expect(within(ips).getByText("Push failed")).toBeInTheDocument();
  expect(within(ips).getByText("Off")).toBeInTheDocument();
  expect(screen.getByText("25,000", { exact: false })).toHaveTextContent("URLs 3 of 25,000");
});

test("creating an address list sends the lines as typed and shows the server's line error", async () => {
  api.post.mockImplementationOnce(() => Promise.reject({ response: { data: { detail: "Line 2 (updates.example.com): not an IPv4 / IPv6 address or CIDR block" } } }))
    .mockImplementationOnce(() => reply({ id: 9 }, "List 'bad hosts' created with 2 entries"));
  render(<TrafficLists />);
  await screen.findByText("Blocked sites");
  fireEvent.click(screen.getByRole("button", { name: /New address list/ }));
  const ed = screen.getByRole("group", { name: "New list" });
  expect(within(ed).getByRole("button", { name: /Create the list/ })).toBeDisabled();           // empty
  fireEvent.change(within(ed).getByLabelText("Name"), { target: { value: "bad hosts" } });
  fireEvent.change(within(ed).getByLabelText(/Addresses - one per line/), { target: { value: "203.0.113.7\nupdates.example.com" } });
  fireEvent.change(within(ed).getByLabelText("Enforced on"), { target: { value: "groups" } });
  fireEvent.click(within(ed).getByLabelText("dmz"));
  fireEvent.click(within(ed).getByRole("button", { name: "Create the list (2 addresses)" }));
  expect(await within(ed).findByRole("alert")).toHaveTextContent("Line 2 (updates.example.com)");
  expect(api.post.mock.calls[0][1]).toMatchObject({ name: "bad hosts", kind: "address", address_type: "IP", action: "deny", entries: "203.0.113.7\nupdates.example.com",
    scope: "groups", scope_groups: ["dmz"], scope_agents: [], direction: "outbound", enabled: true });
  fireEvent.click(within(ed).getByRole("button", { name: /Create the list/ }));
  expect(await screen.findByText("List 'bad hosts' created with 2 entries")).toBeInTheDocument();
});

test("an open list says what agents cannot enforce, what each agent resolved, and flags an old agent", async () => {
  render(<TrafficLists />);
  fireEvent.click(within((await screen.findByText("Blocked sites")).closest("tr")).getByRole("button", { name: "Open" }));
  const d = await screen.findByTestId("tl-detail");
  expect(within(d).getByText(/2 entries are not enforced on agents/)).toBeInTheDocument();
  expect(within(d).getByText(/wildcard in the host name/)).toBeInTheDocument();
  expect(within(d).getByText(/2 of 2 agents enforce the current list/)).toBeInTheDocument();
  expect(within(within(d).getByText("web-01").closest("tr")).getByText(/198\.51\.100\.4/)).toBeInTheDocument();
  expect(within(within(d).getByText("old-02").closest("tr")).getByText(/older than 9\.28\.0/)).toBeInTheDocument();
});

test("pushing to Oracle Cloud warns about a policy in use, asks first, and shows Oracle's own refusal", async () => {
  api.post.mockReturnValue(reply({ ok: false, action: null, status: 409, entries: 3, error: "OCI 409 IncorrectState: Policy is attached to a firewall" }));
  render(<TrafficLists />);
  fireEvent.click(within((await screen.findByText("Blocked sites")).closest("tr")).getByRole("button", { name: "Open" }));
  const d = await screen.findByTestId("tl-detail");
  fireEvent.change(await within(d).findByLabelText("Oracle Cloud account"), { target: { value: "7" } });
  fireEvent.click(within(d).getByRole("button", { name: "Read the firewall policies" }));
  fireEvent.change(await within(d).findByLabelText("Firewall policy"), { target: { value: "ocid1.networkfirewallpolicy.oc1..prod" } });
  expect(within(d).getByRole("note")).toHaveTextContent("in use by edge-fw");
  fireEvent.click(within(d).getByRole("button", { name: /Push to this policy/ }));
  expect(api.post).not.toHaveBeenCalled();
  fireEvent.click(within(within(d).getByRole("alertdialog", { name: "Confirm push" })).getByRole("button", { name: "Push" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/response/traffic-lists/1/cloud-push",
    { account_id: 7, policy_id: "ocid1.networkfirewallpolicy.oc1..prod", policy_name: "prod-policy", with_rule: true }, expect.anything()));
  expect(await within(d).findByText(/Oracle Cloud did not take the list: OCI 409 IncorrectState/)).toBeInTheDocument();
});

test("delete asks first; export downloads Oracle's import file", async () => {
  api.delete.mockReturnValue(reply({ deleted: "Blocked sites" }, "List 'Blocked sites' deleted"));
  render(<TrafficLists />);
  await screen.findByText("Blocked sites");
  fireEvent.click(screen.getByRole("button", { name: "IP address lists" }));
  expect(downloadFile).toHaveBeenCalledWith("/response/traffic-lists/export", "radis-lists.json", { kind: "address", address_type: "IP" });
  expect(screen.getByRole("button", { name: "FQDN address lists" })).toBeDisabled();
  fireEvent.click(within(screen.getByText("Blocked sites").closest("tr")).getByRole("button", { name: "Open" }));
  const d = await screen.findByTestId("tl-detail");
  fireEvent.click(within(d).getByRole("button", { name: /Delete this list/ }));
  expect(api.delete).not.toHaveBeenCalled();
  fireEvent.click(within(within(d).getByRole("alertdialog", { name: "Confirm delete" })).getByRole("button", { name: "Delete" }));
  await waitFor(() => expect(api.delete).toHaveBeenCalledWith("/response/traffic-lists/1", expect.anything()));
  expect(await screen.findByText("List 'Blocked sites' deleted")).toBeInTheDocument();
});

test("v9.29.0: the push writes the blocking rule too and says whether the list blocks", async () => {
  api.post.mockReturnValue(reply({ ok: true, action: "created", entries: 3, error: null, rule: { ok: true, action: "created", name: "radis-Blocked-sites", error: null, note: null } }));
  render(<TrafficLists />);
  fireEvent.click(within((await screen.findByText("Blocked sites")).closest("tr")).getByRole("button", { name: "Open" }));
  const d = await screen.findByTestId("tl-detail");
  fireEvent.change(await within(d).findByLabelText("Oracle Cloud account"), { target: { value: "7" } });
  fireEvent.click(within(d).getByRole("button", { name: "Read the firewall policies" }));
  fireEvent.change(await within(d).findByLabelText("Firewall policy"), { target: { value: "ocid1.networkfirewallpolicy.oc1..draft" } });
  fireEvent.click(within(d).getByRole("button", { name: /Push to this policy/ }));
  const dlg = within(d).getByRole("alertdialog", { name: "Confirm push" });
  expect(within(dlg).getByRole("checkbox")).toBeChecked();                                   // the rule is on by default
  expect(dlg).toHaveTextContent("security rule that drops this traffic");
  fireEvent.click(within(dlg).getByRole("button", { name: "Push" }));
  expect(await within(d).findByText(/Security rule "radis-Blocked-sites" created: this traffic is dropped by the policy/)).toBeInTheDocument();
});

test("v9.29.0: a failed rule is said plainly - the list is stored but does not block", async () => {
  api.post.mockReturnValue(reply({ ok: true, action: "updated", entries: 3, error: null, rule: { ok: false, action: null, name: "radis-Blocked-sites", error: "OCI 400 InvalidParameter", note: null } }));
  render(<TrafficLists />);
  fireEvent.click(within((await screen.findByText("Blocked sites")).closest("tr")).getByRole("button", { name: "Open" }));
  const d = await screen.findByTestId("tl-detail");
  fireEvent.change(await within(d).findByLabelText("Oracle Cloud account"), { target: { value: "7" } });
  fireEvent.click(within(d).getByRole("button", { name: "Read the firewall policies" }));
  fireEvent.change(await within(d).findByLabelText("Firewall policy"), { target: { value: "ocid1.networkfirewallpolicy.oc1..draft" } });
  fireEvent.click(within(d).getByRole("button", { name: /Push to this policy/ }));
  fireEvent.click(within(within(d).getByRole("alertdialog", { name: "Confirm push" })).getByRole("button", { name: "Push" }));
  expect(await within(d).findByText(/The security rule was not written, so the list does not block yet: OCI 400 InvalidParameter/)).toBeInTheDocument();
});

test("v9.29.0: whole-host and wildcard enforcement are shown per entry and per agent, and the option is sent", async () => {
  routes({ "/response/traffic-lists/1": () => reply({ ...DETAIL, plan: [], agent_paths: true,
    notes: [{ entry: "example.com/dl/^", note: "agents drop the whole host example.com, not only this path" }],
    agents: [{ agent_name: "pc-07", group: null, status: "enforced", backend: "windows-firewall", note: null, domains_supported: true, patterns_supported: true,
      domains: { "*.ads.example": { pattern: true, matches: { "cdn1.ads.example": ["198.51.100.20"] }, addresses: ["198.51.100.20"], error: null } } },
    { agent_name: "ol-01", group: null, status: "enforced", backend: "nftables", note: null, domains_supported: true, patterns_supported: true,
      domains: { "*.ads.example": { pattern: true, matches: {}, addresses: [], error: "this machine has no readable DNS cache" } } },
    { agent_name: "old-02", group: null, status: "enforced", backend: "iptables", note: null, domains_supported: true, patterns_supported: false, domains: {} }] }) });
  api.put.mockReturnValue(reply({ id: 1 }, "List 'Blocked sites' saved with 3 entries"));
  render(<TrafficLists />);
  fireEvent.click(within((await screen.findByText("Blocked sites")).closest("tr")).getByRole("button", { name: "Open" }));
  const d = await screen.findByTestId("tl-detail");
  expect(within(d).getByText(/agents drop the whole host example.com/)).toBeInTheDocument();
  expect(within(within(d).getByText("pc-07").closest("tr")).getByText(/cdn1\.ads\.example \(198\.51\.100\.20\)/)).toBeInTheDocument();
  expect(within(within(d).getByText("ol-01").closest("tr")).getByText(/no readable DNS cache/)).toBeInTheDocument();
  expect(within(within(d).getByText("old-02").closest("tr")).getByText(/older than 9\.29\.0/)).toBeInTheDocument();
  const box = within(d).getByLabelText(/block the whole host for a URL with a path/);
  expect(box).toBeChecked();
  fireEvent.click(box);
  fireEvent.click(within(d).getByRole("button", { name: "Save changes" }));
  await waitFor(() => expect(api.put).toHaveBeenCalled());
  expect(api.put.mock.calls[0][1]).toMatchObject({ agent_paths: false });
});
