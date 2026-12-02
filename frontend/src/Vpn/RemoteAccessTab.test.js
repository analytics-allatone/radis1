/**
 * Remote access tab (v9.1.x): tab switch in the URL, not-configured empty state with the exact steps, Configure drawer
 * with Save / Cancel (defaults follow the protocol; server errors stay in the form), server facts + port warning +
 * last error/fix, Start / Stop, profiles (Add → file handed out once with download + QR for WireGuard; Rename;
 * Revoke with in-page confirm; Delete only when revoked), event log, viewer message; the Installation-page option.
 */
import React from "react";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";

import VpnPage from "./VpnPage";
import VpnEnrollOption from "./VpnEnrollOption";
import api from "../api/api";

jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), patch: jest.fn(), put: jest.fn(), delete: jest.fn() },
}));

const ok = (data, message = "ok", headers = {}) => Promise.resolve({ data: { status: "success", data, message }, headers });
const fail = (status, detail) => Promise.reject({ response: { status, data: { detail } } });
const SIDECAR_OK = { reachable: true, error: null, health: { ok: true, tools: { openvpn: true, "wg-quick": true, iptables: true }, tun: true, active: [] } };
const UNCONFIGURED = { id: 1, enabled: false, protocol: "openvpn", protocol_label: "OpenVPN", port: 1194, subnet: "10.88.0.0/24", server_ip: "10.88.0.1", public_endpoint: null,
  push_routes: [], dns: [], full_access: false, state: "stopped", state_since: null, last_error: null, last_fix: null, last_status: null, summary: {}, configured: false,
  published_port: 51820, port_warning: null };
const RUNNING = { ...UNCONFIGURED, enabled: true, public_endpoint: "vpn.bank.example", configured: true, state: "running", state_since: new Date(Date.now() - 120000).toISOString(),
  push_routes: ["10.10.0.0/16"], summary: { ca_fingerprint: "abcdef0123456789abcdef", ca_not_after: "2036-11-05T10:00:00Z" }, port_warning: null,
  last_status: { listen: "udp/1194", ip_forward: true, firewall: { rules: 20, mqtt_forward: { host: "sentinelmqtt", ip: "172.18.0.3", ports: [1883, 8883] } }, peer_count: 1 } };
const WG_RUNNING = { ...RUNNING, protocol: "wireguard", protocol_label: "WireGuard", port: 51820, subnet: "10.89.0.0/24", server_ip: "10.89.0.1",
  summary: { server_public_key: "SRVPUB=", server_key_fingerprint: "0011223344556677" } };
const P1 = { id: 1, name: "HQ laptop", kind: "user", protocol: "openvpn", protocol_label: "OpenVPN", cn: "HQ-laptop-3", cert_serial: 3, cert_not_after: "2031-11-05T00:00:00Z",
  public_key: null, assigned_ip: "10.88.0.2", downloaded_at: null, downloaded_by: null, agent_name: null, created_by: "admin@bank", revoked_at: null, revoked_by: null,
  connected: true, endpoint: "198.51.100.7:40000", last_handshake: new Date().toISOString(), connected_since: null, rx_bytes: 2048, tx_bytes: 1024,
  downloadable: true, status: "connected", handshake_age_s: 5, filename: "guardlynx-HQ-laptop.ovpn" };
const P2 = { ...P1, id: 2, name: "old phone", downloadable: false, downloaded_at: "2026-11-01T10:00:00Z", downloaded_by: "admin@bank", revoked_at: "2026-11-02T10:00:00Z",
  revoked_by: "admin@bank", connected: false, status: "revoked", handshake_age_s: null };
const EVENTS = [{ id: 2, ts: "2026-11-05T10:00:05Z", level: "info", event: "running", detail: "listening on udp/1194; server address 10.88.0.1", actor: "admin@bank" },
  { id: 1, ts: "2026-11-05T10:00:00Z", level: "info", event: "saved", detail: "changed: protocol, port", actor: "admin@bank" }];

function Probe() { const l = useLocation(); return <div data-testid="url">{l.pathname + l.search}</div>; }
const page = (url = "/app/vpn?tab=remote") => render(<MemoryRouter initialEntries={[url]}><Routes><Route path="/app/vpn" element={<><VpnPage /><Probe /></>} /></Routes></MemoryRouter>);
let state;
beforeEach(() => {
  jest.clearAllMocks();
  state = { server: UNCONFIGURED, profiles: [], events: EVENTS };
  api.get.mockImplementation((url) => {
    if (url === "/vpn/server") return ok({ server: state.server, profiles: state.profiles, sidecar: SIDECAR_OK, summary: { profiles: state.profiles.filter((p) => !p.revoked_at).length, connected: state.profiles.filter((p) => p.connected).length } });
    if (url.startsWith("/vpn/server/events")) return ok(state.events);
    if (url === "/vpn/connections") return ok({ connections: [], sidecar: SIDECAR_OK, summary: {} });
    return ok([]);
  });
});

test("tabs switch through the URL; not-configured state says exactly what to do", async () => {
  page("/app/vpn");
  expect(await screen.findByRole("tab", { name: "Site-to-site" })).toHaveAttribute("aria-selected", "true");
  fireEvent.click(screen.getByRole("tab", { name: "Remote access" }));
  expect(screen.getByTestId("url")).toHaveTextContent("/app/vpn?tab=remote");
  // v9.7.2: no shell command - one button configures with defaults and starts
  expect(await screen.findByText(/Not started yet\./)).toBeInTheDocument();
  expect(screen.getByText(/WireGuard on UDP 51820/)).toBeInTheDocument();
  expect(screen.getByText(/Allow UDP 51820 to this server/)).toBeInTheDocument();
  expect(screen.queryByText(/setup-vpn\.sh/)).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: /Add profile/ })).toBeDisabled();
  const start = screen.getByRole("button", { name: "Start VPN server" });
  expect(start).toBeEnabled();
  api.post.mockImplementationOnce(() => { state.server = { ...WG_RUNNING, port_warning: null }; return ok(state.server, "server running"); });
  fireEvent.click(start);
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/vpn/server/quick-start", {}, expect.anything()));
  expect(await screen.findByRole("button", { name: /Stop/ })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: /Add profile/ })).toBeEnabled();
  expect(api.get).toHaveBeenCalledWith("/vpn/server", expect.anything());
  fireEvent.click(screen.getByRole("tab", { name: "Site-to-site" }));
  expect(screen.getByTestId("url")).toHaveTextContent("/app/vpn");
  expect(await screen.findByText(/No VPN connection\./)).toBeInTheDocument();
});

test("Configure: defaults follow the protocol, Save sends the configuration, server error stays in the form, Cancel closes", async () => {
  page();
  fireEvent.click(await screen.findByRole("button", { name: /Configure/ }));
  const form = screen.getByRole("form", { name: "Remote-access server configuration" });
  expect(within(form).getByLabelText("Protocol")).toHaveValue("wireguard");      // v9.7.2: a new server starts as WireGuard on the published port
  expect(within(form).getByLabelText("UDP port")).toHaveValue(51820);
  fireEvent.change(within(form).getByLabelText("Protocol"), { target: { value: "openvpn" } });
  expect(within(form).getByLabelText("UDP port")).toHaveValue(1194);
  fireEvent.change(within(form).getByLabelText("Protocol"), { target: { value: "wireguard" } });
  expect(within(form).getByLabelText("UDP port")).toHaveValue(51820);
  expect(within(form).getByLabelText(/Client subnet/)).toHaveValue("10.89.0.0/24");
  fireEvent.change(within(form).getByLabelText(/Public endpoint/), { target: { value: "203.0.113.9" } });
  fireEvent.change(within(form).getByLabelText(/Extra networks/), { target: { value: "10.10.0.0/16\n0.0.0.0/0" } });
  fireEvent.click(within(form).getByLabelText(/Full access/));
  api.put.mockImplementationOnce(() => fail(400, "a default route (0.0.0.0/0) cannot be pushed — clients would send all their traffic through RADIS"));
  fireEvent.click(within(form).getByRole("button", { name: "Save" }));
  expect(await within(form).findByRole("alert")).toHaveTextContent("default route");
  expect(api.put).toHaveBeenCalledWith("/vpn/server", { protocol: "wireguard", port: 51820, subnet: "10.89.0.0/24", public_endpoint: "203.0.113.9",
    push_routes: ["10.10.0.0/16", "0.0.0.0/0"], dns: [], full_access: true }, expect.anything());
  fireEvent.change(within(form).getByLabelText(/Extra networks/), { target: { value: "10.10.0.0/16" } });
  api.put.mockImplementationOnce(() => { state.server = WG_RUNNING; return ok(WG_RUNNING, "remote-access server saved"); });
  fireEvent.click(within(form).getByRole("button", { name: "Save" }));
  expect(await screen.findByRole("status")).toHaveTextContent("remote-access server saved");
  await waitFor(() => expect(screen.queryByRole("form", { name: "Remote-access server configuration" })).not.toBeInTheDocument());
  fireEvent.click(screen.getByRole("button", { name: /Configure/ }));
  fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(screen.queryByRole("form", { name: "Remote-access server configuration" })).not.toBeInTheDocument();
  expect(api.put).toHaveBeenCalledTimes(2);
});

test("running server: facts, Stop; profiles with Get file once (download + QR for WireGuard), Rename, Revoke with confirm, Delete revoked", async () => {
  state.server = WG_RUNNING;
  const W1 = { ...P1, protocol: "wireguard", protocol_label: "WireGuard", cn: null, cert_serial: null, cert_not_after: null, public_key: "PEERPUBKEYAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", assigned_ip: "10.89.0.2", filename: "guardlynx-HQ-laptop.conf" };
  state.profiles = [W1, P2];
  page();
  expect(await screen.findByText("WireGuard · udp/51820")).toBeInTheDocument();
  expect(screen.getByText("1 connected of 1")).toBeInTheDocument();
  expect(screen.getByText(/ip_forward on · MQTT → 172.18.0.3 · 20 rules/)).toBeInTheDocument();
  const rows = screen.getAllByRole("row").slice(1);
  expect(rows).toHaveLength(2);
  expect(within(rows[0]).getByText("connected")).toBeInTheDocument();
  expect(within(rows[0]).getByText(/198.51.100.7:40000 · in 2.0 kB · out 1.0 kB · handshake 5s ago/)).toBeInTheDocument();
  expect(within(rows[0]).getByText("not handed out yet")).toBeInTheDocument();
  expect(within(rows[1]).getByText("revoked")).toBeInTheDocument();
  expect(within(rows[1]).queryByRole("button", { name: /Get file/ })).toBeNull();
  expect(within(rows[1]).queryByRole("button", { name: /Revoke/ })).toBeNull();
  // get the file once
  const conf = "[Interface]\nPrivateKey = CLIENTPRIV=\nAddress = 10.89.0.2/24\n\n[Peer]\nPublicKey = SRVPUB=\nEndpoint = vpn.bank.example:51820\nAllowedIPs = 10.89.0.0/24\n";
  api.get.mockImplementation((url) => {
    if (url === "/vpn/server/profiles/1/download") { state.profiles = [{ ...W1, downloadable: false, downloaded_at: "2026-11-05T11:00:00Z", downloaded_by: "admin@bank" }, P2]; return ok(conf, "", { "x-profile-filename": "guardlynx-HQ-laptop.conf" }).then((r) => ({ ...r, data: conf })); }
    if (url === "/vpn/server") return ok({ server: state.server, profiles: state.profiles, sidecar: SIDECAR_OK, summary: { profiles: 1, connected: 1 } });
    if (url.startsWith("/vpn/server/events")) return ok(state.events);
    return ok([]);
  });
  fireEvent.click(within(rows[0]).getByRole("button", { name: /Get file/ }));
  const hand = await screen.findByRole("region", { name: "Profile hand-out" });
  expect(within(hand).getByRole("alert")).toHaveTextContent("Shown once");
  expect(within(hand).getByRole("img", { name: "WireGuard profile as a QR code" })).toBeInTheDocument();
  expect(within(hand).getByLabelText("Profile text")).toHaveValue(conf);
  expect(within(hand).getByRole("button", { name: /Download guardlynx-HQ-laptop.conf/ })).toBeInTheDocument();
  fireEvent.click(within(hand).getByRole("button", { name: "Close" }));
  await waitFor(() => expect(screen.getAllByRole("row")[1]).toHaveTextContent("handed out"));
  expect(within(screen.getAllByRole("row")[1]).queryByRole("button", { name: /Get file/ })).toBeNull();
  // rename
  fireEvent.click(within(screen.getAllByRole("row")[1]).getByRole("button", { name: /Rename/ }));
  const rf = screen.getByRole("form", { name: "Rename profile" });
  fireEvent.change(within(rf).getByLabelText("Name"), { target: { value: "HQ laptop (Ravi)" } });
  api.patch.mockImplementationOnce(() => ok({ ...W1, name: "HQ laptop (Ravi)" }, "profile renamed"));
  fireEvent.click(within(rf).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.patch).toHaveBeenCalledWith("/vpn/server/profiles/1", { name: "HQ laptop (Ravi)" }, expect.anything()));
  // revoke with in-page confirm (no window.confirm)
  fireEvent.click(within(screen.getAllByRole("row")[1]).getByRole("button", { name: /Revoke/ }));
  const dlg = screen.getByRole("alertdialog");
  expect(dlg).toHaveTextContent("Revoke HQ laptop?");
  fireEvent.click(within(dlg).getByRole("button", { name: "Cancel" }));
  expect(api.post).not.toHaveBeenCalled();
  fireEvent.click(within(screen.getAllByRole("row")[1]).getByRole("button", { name: /Revoke/ }));
  api.post.mockImplementationOnce(() => ok({ ...W1, revoked_at: "2026-11-05T12:00:00Z" }, "profile HQ laptop revoked"));
  fireEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Revoke" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/vpn/server/profiles/1/revoke", {}, expect.anything()));
  // delete the revoked one
  fireEvent.click(within(screen.getAllByRole("row")[2]).getByRole("button", { name: /Delete/ }));
  api.delete.mockImplementationOnce(() => ok({ id: 2 }));
  fireEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Delete" }));
  await waitFor(() => expect(api.delete).toHaveBeenCalledWith("/vpn/server/profiles/2", expect.anything()));
  // stop
  api.post.mockImplementationOnce(() => { state.server = { ...WG_RUNNING, state: "stopped", enabled: false }; return ok(state.server, "server stopped"); });
  fireEvent.click(screen.getByRole("button", { name: /Stop/ }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/vpn/server/stop", {}, expect.anything()));
  expect(await screen.findByRole("button", { name: /Start/ })).toBeEnabled();
  // event log
  expect(screen.getByText("listening on udp/1194; server address 10.88.0.1")).toBeInTheDocument();
});

test("Add profile hands the file out right away; last error + fix on the server card; viewer message", async () => {
  state.server = { ...RUNNING, state: "error", last_error: "Address already in use (bind)", last_fix: "another process listens on this UDP port inside the API namespace — pick another port" };
  page();
  expect(await screen.findByRole("alert")).toHaveTextContent("another process listens");
  fireEvent.click(screen.getByRole("button", { name: /Add profile/ }));
  const f = screen.getByRole("form", { name: "Add profile" });
  fireEvent.change(within(f).getByLabelText("Name"), { target: { value: "Branch Pune" } });
  fireEvent.change(within(f).getByLabelText("Kind"), { target: { value: "site" } });
  const NEW = { ...P1, id: 7, name: "Branch Pune", kind: "site", connected: false, status: "never connected", filename: "guardlynx-Branch-Pune.ovpn" };
  api.post.mockImplementationOnce(() => { state.profiles = [NEW]; return ok(NEW, "profile Branch Pune added — download it now; the file is handed out once"); });
  const ovpn = "client\nremote vpn.bank.example 1194\n<key>\nK\n</key>\n";
  api.get.mockImplementation((url) => {
    if (url === "/vpn/server/profiles/7/download") return Promise.resolve({ data: ovpn, headers: { "x-profile-filename": "guardlynx-Branch-Pune.ovpn" } });
    if (url === "/vpn/server") return ok({ server: state.server, profiles: state.profiles, sidecar: SIDECAR_OK, summary: {} });
    if (url.startsWith("/vpn/server/events")) return ok(state.events);
    return ok([]);
  });
  fireEvent.click(within(f).getByRole("button", { name: "Add profile" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/vpn/server/profiles", { name: "Branch Pune", kind: "site" }, expect.anything()));
  const hand = await screen.findByRole("region", { name: "Profile hand-out" });
  expect(within(hand).getByLabelText("Profile text")).toHaveValue(ovpn);
  expect(within(hand).queryByRole("img")).toBeNull();   // no QR for OpenVPN
  expect(api.get).toHaveBeenCalledWith("/vpn/server/profiles/7/download", expect.objectContaining({ responseType: "text" }));
});

test("a viewer sees the admin-only message", async () => {
  api.get.mockImplementation(() => fail(403, "only an admin can manage the remote-access VPN server"));
  page();
  expect(await screen.findByRole("alert")).toHaveTextContent("Only an admin can manage the remote-access VPN server.");
});

test("Installation page option: hidden when nothing is configured, disabled when stopped, generates the VPN command", async () => {
  api.get.mockImplementation((url) => (url === "/vpn/server" ? ok({ server: UNCONFIGURED }) : ok([])));
  const { unmount } = render(<MemoryRouter><VpnEnrollOption os="linux" agentName="srv1" groupName="g1" /></MemoryRouter>);
  await waitFor(() => expect(api.get).toHaveBeenCalled());
  expect(screen.queryByTestId("vpn-enroll-option")).toBeNull();
  unmount();
  api.get.mockImplementation((url) => (url === "/vpn/server" ? ok({ server: { ...RUNNING, state: "stopped" } }) : ok([])));
  const view = render(<MemoryRouter><VpnEnrollOption os="linux" agentName="srv1" groupName="g1" /></MemoryRouter>);
  expect(await screen.findByRole("checkbox")).toBeDisabled();
  expect(screen.getByRole("link", { name: /Remote access/ })).toHaveAttribute("href", "/app/vpn?tab=remote");
  view.unmount();
  api.get.mockImplementation((url) => {
    if (url === "/vpn/server") return ok({ server: RUNNING });
    if (url.startsWith("/vpn/server/enroll-command")) return ok({ installation_command: "curl -fsSL https://glx/api/v1/scripts/setup.sh | sudo bash -s -- --server-url https://glx --agent-name srv1 --token T --vpn --group-name g1",
      notes: ["The agent gets tunnel address 10.88.0.5"], protocol: "openvpn" });
    return ok([]);
  });
  render(<MemoryRouter><VpnEnrollOption os="linux" agentName="srv1" groupName="g1" /></MemoryRouter>);
  const cb = await screen.findByRole("checkbox");
  expect(cb).toBeEnabled();
  expect(screen.getByText(/vpn.bank.example:1194\/udp/)).toBeInTheDocument();
  fireEvent.click(cb);
  fireEvent.click(screen.getByRole("button", { name: "Generate VPN install command" }));
  const region = await screen.findByRole("region", { name: "VPN installation command" });
  expect(region).toHaveTextContent("--vpn --group-name g1");
  expect(region).toHaveTextContent("tunnel address 10.88.0.5");
  expect(api.get).toHaveBeenCalledWith("/vpn/server/enroll-command?os=linux&agent_name=srv1&group_name=g1", expect.anything());
});

test("v9.7.2: without the VPN container the button is off and the one command is shown", async () => {
  api.get.mockImplementation((url) => {
    if (url === "/vpn/server") return ok({ server: UNCONFIGURED, profiles: [], sidecar: { reachable: false, error: "sidecar unreachable" }, summary: {} });
    return ok([]);
  });
  page();
  expect(await screen.findByRole("button", { name: "Start VPN server" })).toBeDisabled();
  expect(screen.getByText("bash update.sh --enable-vpn")).toBeInTheDocument();
});
