/**
 * VPN connections (v9.1): empty state with the exact setup steps, sidecar card with the fix when it is
 * unreachable, add a connection (WireGuard file / fields, OpenVPN with user+password, IPsec fields) with
 * Save / Cancel, server errors shown in the form, Connect / Disconnect / Test / Delete (in-page confirm),
 * selection in the URL, live status facts, last error + fix, event log, the tunnel-down banner.
 */
import React from "react";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";

import VpnPage, { ago, bytes } from "./VpnPage";
import VpnTunnelBanner from "./VpnTunnelBanner";
import api from "../api/api";

jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), patch: jest.fn(), put: jest.fn(), delete: jest.fn() },
}));

const ok = (data, message = "ok") => Promise.resolve({ data: { status: "success", data, message } });
const fail = (status, detail) => Promise.reject({ response: { status, data: { detail } } });
const SIDECAR_OK = { reachable: true, error: null, health: { ok: true, tools: { "wg-quick": true, openvpn: true, ipsec: true }, kernel_wireguard: false, tun: true, active: [1], uptime_s: 120 } };
const SIDECAR_DOWN = { reachable: false, error: "sidecar unreachable at http://127.0.0.1:8470 (ConnectError) — is the sentinel-vpn container running? `docker compose --profile vpn up -d`", health: null };
const CONN = { id: 1, name: "HQ LAN", kind: "wireguard", kind_label: "WireGuard", routes: ["10.10.0.0/16"], dns: [], auto_connect: true, enabled: true, desired: "up",
  state: "connected", state_since: new Date(Date.now() - 90000).toISOString(), last_error: null, last_fix: null,
  last_status: { handshake_age_s: 12, rx_bytes: 1536, tx_bytes: 2048 }, assigned_ip: "10.200.0.2/32", endpoint: "203.0.113.5:51820",
  last_connected_at: "2026-11-04T10:00:00Z", last_test_at: null, last_test: null,
  config_summary: { endpoint: "203.0.113.5:51820", address: "10.200.0.2/32", public_key: "PUBKEY=", keepalive: 25 } };
const DOWN = { ...CONN, id: 2, name: "Branch", kind: "openvpn", kind_label: "OpenVPN", state: "error", last_status: null, assigned_ip: null, routes: ["10.20.0.0/16"],
  last_error: "AUTH_FAILED", last_fix: "the VPN server rejected the user name / password (or the certificate): check the credentials on the server and Edit the connection",
  config_summary: { endpoint: "vpn.bank.example:1194", auth: "user/password", username: "glx" } };
const EVENTS = [{ id: 2, ts: "2026-11-04T10:00:05Z", level: "info", event: "connected", detail: "up; endpoint 203.0.113.5:51820", actor: "system" },
  { id: 1, ts: "2026-11-04T10:00:00Z", level: "info", event: "connect", detail: "WireGuard → 203.0.113.5:51820", actor: "admin@bank" }];

function Probe() { const l = useLocation(); return <div data-testid="url">{l.pathname + l.search}</div>; }
const page = (url = "/app/vpn") => render(<MemoryRouter initialEntries={[url]}><Routes><Route path="/app/vpn" element={<><VpnPage /><Probe /></>} /></Routes></MemoryRouter>);
let state;
beforeEach(() => {
  jest.clearAllMocks();
  jest.useRealTimers();
  state = { connections: [], sidecar: SIDECAR_OK, events: EVENTS };
  api.get.mockImplementation((url) => {
    if (url === "/vpn/connections") return ok({ connections: state.connections, sidecar: state.sidecar, summary: {} });
    if (/\/vpn\/connections\/\d+\/events$/.test(url)) return ok(state.events);
    return ok([]);
  });
});

test("helpers: ago and bytes", () => {
  const now = Date.parse("2026-11-04T12:00:00Z");
  expect(ago("2026-11-04T11:59:30Z", now)).toBe("30s");
  expect(ago("2026-11-04T11:15:00Z", now)).toBe("45 min");
  expect(ago("2026-11-04T09:30:00Z", now)).toBe("2 h 30 min");
  expect(ago("2026-11-02T10:00:00Z", now)).toBe("2 d 2 h");
  expect(ago(null)).toBe("—");
  expect(bytes(0)).toBe("0 B"); expect(bytes(1536)).toBe("1.5 kB"); expect(bytes(5 * 1024 * 1024)).toBe("5.0 MB"); expect(bytes(null)).toBe("—");
});

test("empty state says exactly what to do; sidecar card shows the live facts", async () => {
  page();
  expect(await screen.findByText(/No VPN connection/)).toBeInTheDocument();
  expect(screen.getByText("sudo bash vpn/setup-vpn.sh")).toBeInTheDocument();
  expect(screen.getByText(/create a client \/ peer for RADIS/)).toBeInTheDocument();
  expect(screen.queryByRole("table")).not.toBeInTheDocument();
  expect(screen.getByText(/userspace \(wireguard-go\)/)).toBeInTheDocument();
  expect(screen.getByText("wg-quick, openvpn, ipsec")).toBeInTheDocument();
});

test("sidecar unreachable: the exact command, and Check now re-probes", async () => {
  state.sidecar = SIDECAR_DOWN;
  api.post.mockImplementation((url) => (url === "/vpn/sidecar/check" ? ok({ ...SIDECAR_OK }) : ok({})));
  page();
  expect(await screen.findByRole("alert")).toHaveTextContent("docker compose --profile vpn up -d");
  expect(screen.getAllByText("docker compose --profile vpn up -d --build").length).toBeGreaterThan(0);
  fireEvent.click(screen.getByRole("button", { name: /Check now/ }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/vpn/sidecar/check", {}, expect.anything()));
  expect(await screen.findByText(/Active tunnels/)).toBeInTheDocument();
});

test("add a WireGuard connection from a pasted file: Save posts routes + auto-connect; Cancel closes without saving", async () => {
  api.post.mockReturnValue(ok({ ...CONN }, "VPN connection saved and connecting"));
  page();
  await screen.findByText(/No VPN connection/);
  fireEvent.click(screen.getByRole("button", { name: /Add connection/ }));
  fireEvent.click(within(screen.getByRole("form", { name: "VPN connection" })).getByRole("button", { name: "Cancel" }));
  expect(screen.queryByRole("form", { name: "VPN connection" })).not.toBeInTheDocument();
  expect(api.post).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: /Add connection/ }));
  const f = screen.getByRole("form", { name: "VPN connection" });
  fireEvent.change(within(f).getByLabelText("Name"), { target: { value: "HQ LAN" } });
  fireEvent.change(within(f).getByLabelText("wg-quick file (.conf)"), { target: { value: "[Interface]\nPrivateKey = k\n" } });
  fireEvent.change(within(f).getByLabelText(/^Routes/), { target: { value: "10.10.0.0/16\n192.168.50.0/24" } });
  fireEvent.change(within(f).getByLabelText(/DNS servers/), { target: { value: "10.10.0.53" } });
  fireEvent.click(within(f).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/vpn/connections", { name: "HQ LAN", kind: "wireguard", config_text: "[Interface]\nPrivateKey = k\n",
    routes: ["10.10.0.0/16", "192.168.50.0/24"], dns: ["10.10.0.53"], auto_connect: true }, expect.anything()));
  expect(await screen.findByText("VPN connection saved and connecting")).toBeInTheDocument();
  expect(screen.getByTestId("url")).toHaveTextContent("/app/vpn?id=1");     // the new connection is selected in the URL
});

test("WireGuard by fields, OpenVPN with user/password, IPsec by fields; server errors stay in the form", async () => {
  api.post.mockImplementation(() => fail(400, "route 0.0.0.0/0 would send everything through the tunnel — RADIS must keep its own default route"));
  page();
  await screen.findByText(/No VPN connection/);
  fireEvent.click(screen.getByRole("button", { name: /Add connection/ }));
  let f = screen.getByRole("form", { name: "VPN connection" });
  fireEvent.click(within(f).getByRole("radio", { name: "Fields" }));
  fireEvent.change(within(f).getByLabelText("Name"), { target: { value: "wg" } });
  fireEvent.change(within(f).getByLabelText("Private key"), { target: { value: "PRIV=" } });
  fireEvent.change(within(f).getByLabelText(/Address/), { target: { value: "10.200.0.2/32" } });
  fireEvent.change(within(f).getByLabelText("Peer public key"), { target: { value: "PEER=" } });
  fireEvent.change(within(f).getByLabelText(/Endpoint/), { target: { value: "203.0.113.5:51820" } });
  fireEvent.change(within(f).getByLabelText(/^Routes/), { target: { value: "0.0.0.0/0" } });
  fireEvent.click(within(f).getByRole("button", { name: "Save" }));
  expect(await within(f).findByRole("alert")).toHaveTextContent("keep its own default route");
  expect(api.post).toHaveBeenLastCalledWith("/vpn/connections", expect.objectContaining({ kind: "wireguard",
    fields: expect.objectContaining({ private_key: "PRIV=", peer_public_key: "PEER=", endpoint: "203.0.113.5:51820", persistent_keepalive: "25" }) }), expect.anything());
  expect(screen.getByRole("form", { name: "VPN connection" })).toBeInTheDocument();           // still open to fix it
  // OpenVPN
  fireEvent.change(within(f).getByLabelText("Type"), { target: { value: "openvpn" } });
  fireEvent.change(within(f).getByLabelText("OpenVPN profile (.ovpn)"), { target: { value: "client\nremote x 1194\n" } });
  fireEvent.change(within(f).getByLabelText(/VPN user name/), { target: { value: "glx" } });
  fireEvent.change(within(f).getByLabelText("Password"), { target: { value: "pw" } });
  fireEvent.change(within(f).getByLabelText(/^Routes/), { target: { value: "10.20.0.0/16" } });
  fireEvent.click(within(f).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.post).toHaveBeenLastCalledWith("/vpn/connections", expect.objectContaining({ kind: "openvpn", config_text: "client\nremote x 1194\n",
    username: "glx", password: "pw", routes: ["10.20.0.0/16"] }), expect.anything()));
  // IPsec
  fireEvent.change(within(f).getByLabelText("Type"), { target: { value: "ipsec" } });
  fireEvent.change(within(f).getByLabelText(/Remote gateway/), { target: { value: "gw.bank.example" } });
  fireEvent.change(within(f).getByLabelText(/Local ID/), { target: { value: "glx@bank" } });
  fireEvent.change(within(f).getByLabelText(/Pre-shared key/), { target: { value: "long-enough-psk" } });
  fireEvent.click(within(f).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.post).toHaveBeenLastCalledWith("/vpn/connections", expect.objectContaining({ kind: "ipsec",
    fields: expect.objectContaining({ remote_gateway: "gw.bank.example", auth: "psk", psk: "long-enough-psk", local_id: "glx@bank", virtual_ip: true }) }), expect.anything()));
  expect(within(f).queryByLabelText(/Client certificate/)).not.toBeInTheDocument();
  fireEvent.change(within(f).getByLabelText("Authentication"), { target: { value: "cert" } });
  expect(within(f).getByLabelText("Client certificate (PEM)")).toBeInTheDocument();
});

test("list: status facts, Disconnect / Connect / Delete with in-page confirm, Test from the detail, event log", async () => {
  state.connections = [CONN, DOWN];
  api.post.mockImplementation((url, body) => {
    if (url.endsWith("/disconnect")) { state.connections = [{ ...CONN, state: "disconnected", desired: "down" }, DOWN]; return ok({}, "tunnel down"); }
    if (url.endsWith("/connect")) return ok({}, "tunnel up");
    if (url.endsWith("/test")) return ok({ host: body.host, resolved: body.host, via_interface: "gl1", via_tunnel: true, ok: true,
      ping: { ok: true, sent: 3, received: 3, avg_ms: 2.5 }, tcp: { ok: true, port: body.port, ms: 3.1 },
      traceroute: { hops: [{ hop: 1, ip: "10.200.0.1", ms: 1 }, { hop: 2, ip: body.host, ms: 2.5 }], reached: true }, in_route: true, note: null },
    `${body.host}:${body.port}: ping ok 2.5 ms, tcp open, via gl1`);
    return ok({});
  });
  api.delete.mockReturnValue(ok({ id: 2 }));
  page();
  const table = await screen.findByRole("table");
  const rows = within(table).getAllByRole("row").slice(1);
  expect(rows).toHaveLength(2);
  expect(within(rows[0]).getByText("connected")).toBeInTheDocument();
  expect(within(rows[0]).getByText(/handshake 12s ago/)).toBeInTheDocument();
  expect(within(rows[0]).getByText(/in 1.5 kB · out 2.0 kB/)).toBeInTheDocument();
  expect(within(rows[1]).getByText("error")).toBeInTheDocument();
  expect(within(rows[1]).getByText("AUTH_FAILED")).toBeInTheDocument();
  expect(within(rows[1]).getByRole("button", { name: /Connect/ })).toBeInTheDocument();
  // disconnect the first
  fireEvent.click(within(rows[0]).getByRole("button", { name: /Disconnect/ }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/vpn/connections/1/disconnect", {}, expect.anything()));
  expect(await screen.findByText("HQ LAN: tunnel down")).toBeInTheDocument();
  expect(await within(table).findByText("disconnected")).toBeInTheDocument();
  // select the broken one: detail shows error + fix; test
  fireEvent.click(within(rows[1]).getByRole("button", { name: /Test/ }));
  expect(screen.getByTestId("url")).toHaveTextContent("?id=2");
  const detail = await screen.findByRole("region", { name: /Branch/ });
  expect(within(detail).getByRole("alert")).toHaveTextContent("What to do: the VPN server rejected the user name / password");
  expect(await within(detail).findByText("connected")).toBeInTheDocument();        // event log loaded
  expect(within(detail).getByText(/admin@bank/)).toBeInTheDocument();
  const tf = within(detail).getByRole("form", { name: "Reachability test" });
  expect(within(tf).getByRole("button", { name: /Test/ })).toBeDisabled();
  fireEvent.change(within(tf).getByLabelText(/host inside the LAN/), { target: { value: "10.20.5.20" } });
  fireEvent.change(within(tf).getByLabelText(/TCP port/), { target: { value: "1521" } });
  fireEvent.click(within(tf).getByRole("button", { name: /Test/ }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/vpn/connections/2/test", { host: "10.20.5.20", port: 1521 }, expect.anything()));
  const res = await within(detail).findByRole("status");
  expect(res).toHaveTextContent("Ping: 3/3 replies, avg 2.5 ms");
  expect(res).toHaveTextContent("TCP 1521: open (3.1 ms)");
  expect(res).toHaveTextContent("1 10.200.0.1 1ms → 2 10.20.5.20 2.5ms (reached)");
  // delete with confirm
  fireEvent.click(within(rows[1]).getByRole("button", { name: /Delete/ }));
  const dlg = screen.getByRole("alertdialog");
  expect(dlg).toHaveTextContent("Delete the VPN connection Branch?");
  fireEvent.click(within(dlg).getByRole("button", { name: "Cancel" }));
  expect(api.delete).not.toHaveBeenCalled();
  fireEvent.click(within(rows[1]).getByRole("button", { name: /Delete/ }));
  fireEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Delete" }));
  await waitFor(() => expect(api.delete).toHaveBeenCalledWith("/vpn/connections/2", expect.anything()));
  expect(screen.getByTestId("url")).toHaveTextContent("/app/vpn");
  expect(screen.getByTestId("url")).not.toHaveTextContent("id=");
});

test("edit keeps secrets empty, sends only changed fields and shows this server's public key", async () => {
  state.connections = [CONN];
  api.patch.mockReturnValue(ok({ ...CONN }, "VPN connection saved — the running tunnel still uses the previous settings: Disconnect, then Connect to apply"));
  page("/app/vpn?id=1");
  const table = await screen.findByRole("table");
  fireEvent.click(within(table).getByRole("button", { name: /Edit/ }));
  const f = screen.getByRole("form", { name: "VPN connection" });
  expect(within(f).getByLabelText("Type")).toBeDisabled();
  expect(within(f).getByText("PUBKEY=")).toBeInTheDocument();
  expect(within(f).getByLabelText(/Private key/)).toHaveValue("");
  expect(within(f).getByLabelText(/Endpoint/)).toHaveValue("203.0.113.5:51820");
  fireEvent.change(within(f).getByLabelText(/^Routes/), { target: { value: "10.10.0.0/16\n10.30.0.0/16" } });
  fireEvent.click(within(f).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.patch).toHaveBeenCalledWith("/vpn/connections/1", { name: "HQ LAN", routes: ["10.10.0.0/16", "10.30.0.0/16"], dns: [], auto_connect: true,
    fields: { address: "10.200.0.2/32", endpoint: "203.0.113.5:51820", persistent_keepalive: 25 } }, expect.anything()));
  expect(await screen.findByText(/Disconnect, then Connect to apply/)).toBeInTheDocument();
});

test("a viewer sees the admin-only message", async () => {
  api.get.mockImplementation(() => fail(403, "only an admin can manage VPN connections"));
  page();
  expect(await screen.findByRole("alert")).toHaveTextContent("Only an admin can manage VPN connections.");
});

test("tunnel banner: shown only when the host is behind a tunnel that is down", async () => {
  api.get.mockImplementation((url, cfg) => ok({ host: { host: cfg.params.host, tunnel: cfg.params.host === "10.10.5.20"
    ? { connection_id: 1, name: "HQ LAN", route: "10.10.0.0/16", state: "error", down: true, last_error: "no handshake", last_fix: "check the keys" } : null } }));
  const { rerender } = render(<MemoryRouter><VpnTunnelBanner host="10.10.5.20" /></MemoryRouter>);
  const b = await screen.findByRole("alert");
  expect(b).toHaveTextContent("10.10.5.20 is inside the VPN route 10.10.0.0/16 of connection HQ LAN, which is error: no handshake");
  expect(b).toHaveTextContent("check the keys");
  expect(within(b).getByRole("link", { name: "Open VPN connections" })).toHaveAttribute("href", "/app/vpn?id=1");
  rerender(<MemoryRouter><VpnTunnelBanner host="192.168.1.1" /></MemoryRouter>);
  await waitFor(() => expect(screen.queryByRole("alert")).not.toBeInTheDocument());
  rerender(<MemoryRouter><VpnTunnelBanner host="" /></MemoryRouter>);
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});
