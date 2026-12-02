import React from "react";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";
import { MemoryRouter, Routes, Route } from "react-router-dom";

import api from "../api/api";
import EntityLink, { classify, isPrivateIp, subnetOf, PortList } from "../Response/EntityLink";
import DrillHost from "./DrillHost";
import DesktopsTab from "./DesktopsTab";
import XdrPage from "./XdrPage";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn() } }));
jest.mock("./GeoMap", () => {
  const actual = jest.requireActual("./GeoMap");
  return { __esModule: true, ...actual, default: () => <div data-testid="geomap" /> };
});
jest.mock("../Email/EmailPage", () => ({ __esModule: true, default: () => <div>email</div> }));
jest.mock("recharts", () => {
  const R = jest.requireActual("recharts");
  return { ...R, ResponsiveContainer: ({ children }) => <div style={{ width: 600, height: 300 }}>{children}</div> };
});

const SRV = { agent_name: "wls-01", host_name: "WLS-PROD-01", online: true };
const PORT = {
  port: 7001, ip: "10.0.1.237", hours: 24, service: "weblogic", transports: ["tcp"],
  host: { ip: "10.0.1.237", agents: [SRV], subnet: "10.0.1.0/24", private: true },
  totals: { connections: 5, denied: 2, bytes: 9000, sources: 2, listeners: 1, client_agents: 1 },
  listeners: [{ agent_name: "wls-01", host_name: "WLS-PROD-01", online: true, process_name: "java.exe", process_executable: "C:\\Oracle\\jdk\\bin\\java.exe",
    user: "svc_wls", pid: 4321, local_ip: "0.0.0.0", transport: "tcp", events: 3, last_seen: "2026-11-06T10:00:00Z", inferred: false }],
  connections: [
    { source_ip: "10.0.1.50", source_agent: { agent_name: "pc-anita", host_name: "PC-ANITA", online: false }, source_process: "curl", source_user: "anita",
      dest_ip: "10.0.1.237", dest_agent: SRV, dest_process: "java.exe", seen_by: "agent pc-anita", origin: "agent", connections: 2, denied: 1, bytes: 4300, last_seen: "2026-11-06T10:00:00Z" },
    { source_ip: "34.120.5.23", source_agent: null, source_process: null, dest_ip: "10.0.1.237", dest_agent: SRV, dest_process: null,
      seen_by: "firewall fgt01", origin: "firewall", connections: 1, denied: 1, bytes: 60, last_seen: "2026-11-06T10:01:00Z" }],
  sources: ["10.0.1.50", "34.120.5.23"], timeline: [{ t: "2026-11-06T10:00:00Z", connections: 5, denied: 2 }], bucket_seconds: 900,
  alerts: [{ id: 1, rule_id: "NET-SUSPICIOUS-PORT", severity: 4, agent_name: "wls-01", entity: "10.0.1.237:7001", detail: "admin port from the internet", last_seen: "2026-11-06T10:00:00Z" }],
  block: { endpoint_port_block: { supported: false, reason: "Endpoint port blocking is not supported: the agents' firewall enforcer (ip_block) installs rules for addresses only." },
    listener_agents: ["wls-01"], source_ips: ["34.120.5.23"],
    commands: [{ os: "windows", shell: "Windows - PowerShell (Run as Administrator)", inbound: "New-NetFirewallRule -LocalPort 7001", outbound: "x", undo: "y", note: "fw on" },
      { os: "linux", shell: "Linux - bash as root", inbound: "iptables -I INPUT -p tcp --dport 7001 -j DROP", outbound: "x", undo: "y", note: "not persistent" },
      { os: "macos", shell: "macOS", inbound: "", outbound: "", undo: "", note: "macOS is not supported by RADIS-Agents." }] },
};
const SUBNET = {
  cidr: "10.0.1.0/24", version: 4, prefix: 24, hours: 24, private: true, public: false, addresses: 256, network: "10.0.1.0", geo: null,
  totals: { inbound: 3, outbound: 2, internal: 4, denied: 1, bytes_in: 100, bytes_out: 200, bytes_internal: 50, hosts: 3, agents: 2, unknown_hosts: 1 },
  hosts: [{ ip: "10.0.1.237", agent: SRV, connections: 6, bytes: 500, denied: 1, inbound: 3, outbound: 0, internal: 3, ports: [7001], processes: [], peers: 3, last_seen: null },
    { ip: "10.0.1.99", agent: null, connections: 1, bytes: 10, denied: 0, inbound: 0, outbound: 0, internal: 1, ports: [], processes: [], peers: 1, last_seen: null }],
  top_talkers: [], peers: [{ ip: "34.120.5.23", agent: null, connections: 1, bytes: 60, denied: 1, inside_hosts: ["10.0.1.237"], country: "DE", city: "Berlin" }],
  top_ports: [{ port: 7001, transport: "tcp", service: "weblogic", connections: 5, denied: 2, hosts: 1 }], timeline: [], alerts: [], blocklist: [],
  block_preview: { agents_inside: [SRV], hosts_seen: 3, addresses: 256, protected_inside: [], existing: [],
    warnings: ["1 enrolled agent(s) live in 10.0.1.0/24: a block makes every agent in scope drop their traffic"] },
};
const DESKTOPS = {
  hours: 24, summary: { total: 2, online: 1, with_alerts: 1, groups: ["servers"], os_families: ["linux", "windows"],
    by_risk: { critical: 0, high: 1, medium: 0, low: 0, none: 1 } },
  desktops: [
    { agent_name: "wls-01", host_name: "WLS-PROD-01", main_ip: "10.0.1.237", ips: ["10.0.1.237"], os: "Windows", release: "Server 2019", status: "active", online: true,
      agent_version: "9.3.0", group: "servers", last_seen: "2026-11-06T10:00:00Z", users: [], alerts_24h: 1, max_severity: 4, risk: { level: "high", score: 80, why: "1 alert(s)" } },
    { agent_name: "pc-anita", host_name: "PC-ANITA", main_ip: "10.0.1.50", ips: ["10.0.1.50"], os: "Linux", release: "RHEL 7.9", status: "disconnected", online: false,
      agent_version: "9.2.3", group: null, last_seen: "2026-11-06T08:00:00Z", users: ["anita", "root"], alerts_24h: 0, max_severity: 0, risk: { level: "none", score: 0, why: "no alert" } }],
};
const DESKTOP = {
  agent: { agent_name: "wls-01", host_name: "WLS-PROD-01", main_ip: "10.0.1.237", ips: ["10.0.1.237"], os: "Windows", release: "Server 2019", os_version: "10.0",
    status: "active", online: true, agent_version: "9.3.0", group: "servers", last_seen: "2026-11-06T10:00:00Z", created_at: null, mac_address: null },
  hours: 24, risk: { level: "high", score: 80, why: "1 alert(s) in 24 h, highest severity 4" }, alerts_24h: 1, subnets: ["10.0.1.0/24"],
  users: [{ user: "anita", last_logon: "2026-11-06T09:00:00Z", logons: 2, source_ip: null }],
  logins: [{ ts: "2026-11-06T09:00:00Z", action: "login_failed", outcome: "failure", user: "admin", source_ip: "34.120.5.23", session: null }],
  alerts: [], processes: [{ process_name: "java.exe", process_executable: "C:\\Oracle\\jdk\\bin\\java.exe", pid: 4321, user: "svc_wls", sha256: "c".repeat(64),
    events: 3, last_seen: "2026-11-06T10:00:00Z", create_time: 1762400000.5, last_action: "started" }],
  listening: [{ port: 7001, transport: "tcp", service: "weblogic", process_name: "java.exe", user: "svc_wls", last_seen: null }],
  connections: [{ direction: "inbound", local_ip: "10.0.1.237", local_port: 7001, remote_ip: "34.120.5.23", remote_port: 40000, remote_agent: null,
    process_name: "java.exe", connections: 1, bytes: 1000, denied: 0, last_seen: null, service: null }],
  software: [
    { id: 1, name: "Oracle WebLogic Server 12c", version: "12.2.1.4", publisher: "Oracle", install_date: "2024-02-10", source: "hklm", arch: "x64",
      executables: [{ path: "C:\\Oracle\\jdk\\bin\\java.exe", name: "java.exe", sha256: "c".repeat(64) }], blocked: [] },
    { id: 2, name: "Some Driver Pack", version: "1", publisher: null, source: "hklm", executables: [], blocked: [] }],
  software_inventory: { collected_at: "2026-11-06T09:00:00Z", count: 2, os: "windows", error: null },
  patch_packages: [], patch: null, software_blocks: [],
};
const LIVE = { agent_name: "wls-01", live: true, live_error: null, collected_at: "2026-11-06T10:05:00Z", users: [{ name: "anita" }], errors: {},
  processes: [{ pid: 4321, ppid: 600, name: "java.exe", exe: "C:\\Oracle\\jdk\\bin\\java.exe", user: "svc_wls", create_time: 1762400000.5, cpu_percent: 3.5,
    memory_rss_mb: 812, status: "running", listening: [{ ip: "0.0.0.0", port: 7001, transport: "tcp" }], connections: 2, started_at: null, agent: false }] };

beforeEach(() => {
  jest.clearAllMocks();
  api.get.mockImplementation((url, cfg) => {
    if (url.startsWith("/xdr/port/")) return Promise.resolve({ data: { data: PORT } });
    if (url === "/xdr/subnet") return Promise.resolve({ data: { data: SUBNET } });
    if (url === "/xdr/desktops") {
      if (cfg?.responseType === "blob") return Promise.resolve({ data: "csv", headers: { "content-type": "text/csv", "content-disposition": 'attachment; filename="xdr-desktops.csv"' } });
      return Promise.resolve({ data: { data: DESKTOPS } });
    }
    if (url.endsWith("/live")) return Promise.resolve({ data: { data: LIVE } });
    if (url.startsWith("/xdr/desktop/")) return Promise.resolve({ data: { data: DESKTOP } });
    if (url === "/response/endpoint") return Promise.resolve({ data: { data: { agents: [{ agent_name: "wls-01", group: "servers" }], groups: ["servers"] } } });
    if (url === "/me") return Promise.resolve({ data: { data: { role: "analyst" } } });
    if (url === "/response/actions") return Promise.resolve({ data: { data: { actions: [], counts: {}, hours: 720 } } });
    return Promise.resolve({ data: { data: {} } });
  });
  api.post.mockImplementation((url) => Promise.resolve({ data: { message: `${url} ok`, data: { impact: { agents_seen: 1, running_in_scope: 1, agents_in_scope: 1, agents: [] }, safety: { agent: false, critical: [] }, existing: [] } } }));
});

describe("EntityLink kinds", () => {
  test("classify: ip:port, bare port (only with kind), subnet, private ranges", () => {
    expect(classify("10.0.1.237:7001")).toEqual({ type: "port", ip: "10.0.1.237", port: 7001 });
    expect(classify("7001")).toBeNull();
    expect(classify("7001", { kind: "port" })).toEqual({ type: "port", port: 7001 });
    expect(classify("70000", { kind: "port" })).toBeNull();
    expect(classify("10.0.1.0/24")).toEqual({ type: "subnet", cidr: "10.0.1.0/24" });
    expect(classify("10.0.1.0/40")).toBeNull();
    expect(classify("[2001:db8::1]:443")).toEqual({ type: "port", ip: "2001:db8::1", port: 443 });
    expect(classify("10.0.1.237")).toEqual({ type: "ip", ip: "10.0.1.237" });
    expect(isPrivateIp("10.0.1.237") && isPrivateIp("192.168.4.1") && isPrivateIp("172.20.0.1")).toBe(true);
    expect(isPrivateIp("34.120.5.23") || isPrivateIp("172.32.0.1")).toBe(false);
    expect(subnetOf("10.0.1.237")).toBe("10.0.1.0/24");
    expect(subnetOf("10.0.1.237", 16)).toBe("10.0.0.0/16");
  });

  test("ip:port renders both halves as links; the port opens the port drill-down on that host", async () => {
    render(<EntityLink value="10.0.1.237:7001" />);
    expect(screen.getByRole("button", { name: "10.0.1.237" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "7001" }));
    await waitFor(() => expect(api.get).toHaveBeenCalledWith("/xdr/port/7001", expect.objectContaining({ params: { ip: "10.0.1.237", hours: 24 } })));
    expect(await screen.findByRole("dialog", { name: /Drill-down for Port 7001 on 10.0.1.237/ })).toBeInTheDocument();
  });

  test("a private IP gets an 'in subnet' link; a public one does not", async () => {
    render(<><EntityLink value="10.0.1.50" /><EntityLink value="34.120.5.23" /></>);
    expect(screen.getAllByTitle(/drill into the subnet/)).toHaveLength(1);
    fireEvent.click(screen.getByTitle("10.0.1.50 is in 10.0.1.0/24 — drill into the subnet"));
    await waitFor(() => expect(api.get).toHaveBeenCalledWith("/xdr/subnet", expect.objectContaining({ params: { cidr: "10.0.1.0/24", hours: 24 } })));
    expect(await screen.findByRole("dialog", { name: /Drill-down for subnet 10.0.1.0\/24/ })).toBeInTheDocument();
  });

  test("PortList with onPivot pushes instead of opening a drawer", () => {
    const onPivot = jest.fn();
    render(<PortList ports={[80, 443]} ip="34.120.5.23" onPivot={onPivot} />);
    fireEvent.click(screen.getByRole("button", { name: "443" }));
    expect(onPivot).toHaveBeenCalledWith({ type: "port", port: 443, ip: "34.120.5.23" });
    expect(screen.queryByRole("dialog")).toBeNull();
  });
});

describe("Port drill-down", () => {
  test("listeners, sources with machine names, alerts; Block says what is unsupported and blocks sources after an in-page confirm", async () => {
    render(<DrillHost initial={{ type: "port", port: 7001, ip: "10.0.1.237" }} onClose={() => {}} />);
    const dlg = await screen.findByRole("dialog", { name: /Port 7001 on 10.0.1.237/ });
    expect((await within(dlg).findAllByText("java.exe")).length).toBeGreaterThan(0);
    expect(within(dlg).getByRole("button", { name: "WLS-PROD-01 (wls-01)" })).toBeInTheDocument();
    expect(within(dlg).getByRole("button", { name: "PC-ANITA" })).toBeInTheDocument();
    expect(within(dlg).getByText("NET-SUSPICIOUS-PORT")).toBeInTheDocument();
    expect(within(dlg).getByRole("button", { name: /Trace listener/ })).toBeInTheDocument();

    fireEvent.click(within(dlg).getByRole("button", { name: /Block port/ }));
    const panel = within(dlg).getByRole("region", { name: "Block port" });
    expect(within(panel).getByText(/Endpoint port blocking is not supported/)).toBeInTheDocument();
    expect(within(panel).getByText("Windows - PowerShell (Run as Administrator)")).toBeInTheDocument();
    expect(within(panel).getByText("Linux - bash as root")).toBeInTheDocument();
    expect(within(panel).getByText("macOS is not supported by RADIS-Agents.")).toBeInTheDocument();
    expect(api.post).not.toHaveBeenCalled();
    fireEvent.click(within(panel).getByRole("button", { name: /Apply block \(1\)/ }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/response/block", expect.objectContaining({
      ips: ["34.120.5.23"], direction: "inbound", scope: "agents", scope_agents: ["wls-01"], deny_on_sites: false }), expect.anything()));
  });

  test("Cancel closes the block panel without a request; a listener pivots to its desktop", async () => {
    render(<DrillHost initial={{ type: "port", port: 7001 }} onClose={() => {}} />);
    const dlg = await screen.findByRole("dialog", { name: /Port 7001/ });
    await within(dlg).findAllByText("java.exe");
    fireEvent.click(within(dlg).getByRole("button", { name: /Block port/ }));
    fireEvent.click(within(dlg).getByRole("button", { name: "Cancel" }));
    expect(within(dlg).queryByRole("region", { name: "Block port" })).toBeNull();
    expect(api.post).not.toHaveBeenCalled();
    fireEvent.click(within(dlg).getByRole("button", { name: "WLS-PROD-01 (wls-01)" }));
    await waitFor(() => expect(api.get).toHaveBeenCalledWith("/xdr/desktop/wls-01", expect.anything()));
    expect(await screen.findByRole("button", { name: /Back/ })).toBeInTheDocument();
  });
});

describe("Subnet drill-down", () => {
  test("hosts with machine names and unknown hosts; Block subnet previews what is inside, allow list confirms in the page", async () => {
    render(<DrillHost initial={{ type: "subnet", cidr: "10.0.1.0/24" }} onClose={() => {}} />);
    const dlg = await screen.findByRole("dialog", { name: /subnet 10.0.1.0\/24/ });
    expect(await within(dlg).findByText("unknown host")).toBeInTheDocument();
    expect(within(dlg).getAllByRole("button", { name: "WLS-PROD-01" }).length).toBeGreaterThan(0);
    expect(within(dlg).getByText("Berlin, DE", { exact: false })).toBeInTheDocument();

    fireEvent.click(within(dlg).getByRole("button", { name: /Block subnet/ }));
    const panel = within(dlg).getByRole("region", { name: "Block subnet" });
    expect(within(panel).getByText(/enrolled agent\(s\) live in 10.0.1.0\/24/)).toBeInTheDocument();
    fireEvent.click(within(panel).getByRole("button", { name: "Apply block" }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/response/block", expect.objectContaining({ ip: "10.0.1.0/24", deny_on_sites: false }), expect.anything()));

    fireEvent.click(await within(dlg).findByRole("button", { name: /Add to allow list/ }));
    const allow = within(dlg).getByRole("region", { name: "Confirm allow list" });
    fireEvent.click(within(allow).getByRole("button", { name: "Apply" }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/threat/allowlist", expect.objectContaining({ type: "cidr", value: "10.0.1.0/24" }), expect.anything()));

    fireEvent.click(await within(dlg).findByRole("button", { name: /Add to deny list/ }));
    fireEvent.click(within(within(dlg).getByRole("region", { name: "Confirm deny list" })).getByRole("button", { name: "Apply" }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/response/deny-list", expect.objectContaining({ type: "cidr", value: "10.0.1.0/24" }), expect.anything()));
  });
});

describe("Desktops", () => {
  test("list with machine names, users, risk; filters go to the server; CSV export; click opens", async () => {
    const onOpen = jest.fn();
    URL.createObjectURL = jest.fn(() => "blob:x"); URL.revokeObjectURL = jest.fn();
    jest.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    render(<DesktopsTab onOpen={onOpen} />);
    expect(await screen.findByRole("button", { name: "WLS-PROD-01" })).toBeInTheDocument();
    expect(screen.getByText("anita, root")).toBeInTheDocument();
    expect(screen.getByText("high risk")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Online"), { target: { value: "online" } });
    await waitFor(() => expect(api.get).toHaveBeenLastCalledWith("/xdr/desktops", expect.objectContaining({ params: expect.objectContaining({ online: "online" }) })));
    fireEvent.click(screen.getByRole("button", { name: /CSV/ }));
    await waitFor(() => expect(api.get).toHaveBeenCalledWith("/xdr/desktops", expect.objectContaining({ params: expect.objectContaining({ format: "csv", online: "online" }), responseType: "blob" })));
    fireEvent.click(screen.getByRole("button", { name: "PC-ANITA" }));
    expect(onOpen).toHaveBeenCalledWith("pc-anita");
  });

  test("the desktop drill-down: live processes with Kill / Block software (scope) / Add hash, software Block, all confirmed in the page", async () => {
    render(<DrillHost initial={{ type: "desktop", agent_name: "wls-01", tab: "processes" }} onClose={() => {}} />);
    const dlg = await screen.findByRole("dialog", { name: "WLS-PROD-01" });
    await waitFor(() => expect(api.get).toHaveBeenCalledWith("/xdr/desktop/wls-01/live", expect.anything()));
    await within(dlg).findByText(/1 process\(es\) at/);
    const javaRow = within(dlg).getAllByRole("row").find((r) => within(r).queryByText("3.5%"));
    // listening port is a link on the machine's address
    fireEvent.click(within(javaRow).getByRole("button", { name: "7001" }));
    await waitFor(() => expect(api.get).toHaveBeenCalledWith("/xdr/port/7001", expect.objectContaining({ params: expect.objectContaining({ ip: "10.0.1.237" }) })));
    fireEvent.click(await screen.findByRole("button", { name: /Back/ }));

    const dlg2 = await screen.findByRole("dialog", { name: "WLS-PROD-01" });
    fireEvent.click(within(dlg2).getByRole("tab", { name: /Processes/ }));
    const row = (await within(dlg2).findAllByRole("row")).find((r) => within(r).queryByText("3.5%"));
    // Kill: confirm in the page, nothing sent before Apply
    fireEvent.click(within(row).getByRole("button", { name: /^Kill$/ }));
    expect(within(row).getByText(/Terminate java.exe \(pid 4321\) on wls-01\?/)).toBeInTheDocument();
    expect(api.post).not.toHaveBeenCalledWith("/response/kill", expect.anything(), expect.anything());
    fireEvent.click(within(row).getByRole("button", { name: "Cancel" }));
    // Block software → this agent | group servers | all agents
    fireEvent.click(within(row).getByRole("button", { name: /Block software/ }));
    const scope = within(row).getByRole("group", { name: /Block java.exe on/ });
    fireEvent.click(within(scope).getByRole("button", { name: "group servers" }));
    expect(await screen.findByRole("dialog", { name: "Block software" })).toBeInTheDocument();
    fireEvent.click(within(screen.getByRole("dialog", { name: "Block software" })).getByRole("button", { name: "Cancel" }));

    // history row: Add hash → in-page confirm → deny list
    const hist = within(dlg2).getAllByRole("row").find((r) => within(r).queryByRole("button", { name: /Add hash/ }));
    fireEvent.click(within(hist).getByRole("button", { name: /Add hash/ }));
    const conf = within(hist).getByRole("group", { name: "Confirm deny list" });
    fireEvent.click(within(conf).getByRole("button", { name: "Apply" }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/response/deny-list", { type: "sha256", value: "c".repeat(64), agent_name: "wls-01" }, expect.anything()));

    // software tab: Block per program file; an entry without one cannot be blocked; refresh asks the agent
    fireEvent.click(within(dlg2).getByRole("tab", { name: /Software/ }));
    expect(within(dlg2).getByText(/Uninstall is not offered/)).toBeInTheDocument();
    const wls = within(dlg2).getAllByRole("row").find((r) => within(r).queryByText("Oracle WebLogic Server 12c"));
    expect(within(wls).getByRole("button", { name: /Block software/ })).toBeEnabled();
    const drv = within(dlg2).getAllByRole("row").find((r) => within(r).queryByText("Some Driver Pack"));
    expect(within(drv).getByRole("button", { name: /Block software/ })).toBeDisabled();
    fireEvent.click(within(dlg2).getByRole("button", { name: /Refresh from the agent/ }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/xdr/desktop/wls-01/software/refresh", {}, expect.anything()));
  });

  test("XDR route /app/xdr/desktop/<agent> shows the Desktops tab with that desktop open", async () => {
    render(
      <MemoryRouter initialEntries={["/app/xdr/desktop/wls-01"]}>
        <Routes>
          <Route path="/app/xdr" element={<XdrPage />} />
          <Route path="/app/xdr/:tab" element={<XdrPage />} />
          <Route path="/app/xdr/desktop/:agent" element={<XdrPage />} />
        </Routes>
      </MemoryRouter>,
    );
    expect(screen.getByRole("tab", { name: /Desktops/ })).toHaveAttribute("aria-selected", "true");
    expect(await screen.findByRole("dialog", { name: "WLS-PROD-01" })).toBeInTheDocument();
    expect(await screen.findByRole("button", { name: "PC-ANITA" })).toBeInTheDocument();
  });
});
