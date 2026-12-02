import React from "react";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";

import api from "../api/api";
import KillProcessButton from "./KillProcess";
import TraceDrawer, { TraceButton } from "./TraceDrawer";
import EntityLink, { classify } from "./EntityLink";
import ActionHistory from "./ActionHistory";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn() } }));

const TRACE = {
  id: 7, created_at: "2026-11-04T10:00:00Z", created_by: "ana@example.com", kind: "process", agent_name: "pc-1",
  process_name: "curl", pid: 4120, ip: null, hours: 168, live: true, live_error: null,
  header: { agent_name: "pc-1", process_name: "curl", pid: null, paths: ["/usr/bin/curl"], sha256: ["a".repeat(64)], users: ["priya"],
    first_seen: "2026-11-04T09:00:00Z", last_seen: "2026-11-04T10:00:00Z", events: 4, cmdline: "curl http://203.0.113.77/x", pids: [4120],
    live_pid: 4120, live_user: "priya", live_path: "/usr/bin/curl", live_create_time: 1700000000, live_sha256: "a".repeat(64) },
  timeline: [
    { ts: "2026-11-04T10:00:00Z", type: "network", title: "live tcp ESTABLISHED → 198.51.100.9:443 (cdn.example.net)", agent_name: "pc-1", pid: 4120, remote_ip: "198.51.100.9", live: true },
    { ts: "2026-11-04T09:50:00Z", type: "network", title: "outbound tcp → 203.0.113.77:443 (denied)", agent_name: "pc-1", pid: 4120, remote_ip: "203.0.113.77", denied: true },
    { ts: "2026-11-04T09:40:00Z", type: "file", title: "modified /home/priya/.bashrc", agent_name: "pc-1", path: "/home/priya/.bashrc", action: "modified", user: "priya" },
    { ts: "2026-11-04T09:00:00Z", type: "process", title: "started curl (pid 4120)", agent_name: "pc-1", pid: 4120, parent_name: "bash", user: "priya" },
  ],
  network: [{ ip: "203.0.113.77", hits: 2, bytes_out: 1200, bytes_in: 34000, denied: 4, ports: [80, 443], processes: ["curl"], agents: ["pc-1"],
    directions: ["outbound"], country: "NL", city: null, first_seen: null, last_seen: "2026-11-04T09:50:00Z", blocked: null },
  { ip: "198.51.100.9", hits: 0, bytes_out: 0, bytes_in: 0, denied: 0, ports: [443], processes: ["curl"], agents: ["pc-1"], directions: ["live"],
    country: null, city: null, first_seen: null, last_seen: "2026-11-04T10:00:00Z", blocked: null, live: true, dns_names: ["cdn.example.net"] }],
  files: [{ ts: "2026-11-04T09:40:00Z", type: "file", title: "modified /home/priya/.bashrc", agent_name: "pc-1", path: "/home/priya/.bashrc", action: "modified", user: "priya", size: 120 }],
  auth: [], waf: [], counts: { network: 2, file: 1, process: 1 },
  stored_tree: { parents: [{ pid: 4000, name: "bash" }], children: [{ pid: 4121, name: "sh", path: "/bin/sh", ppid: 4120 }] },
  snapshot: { success: true, instances: [{ pid: 4120, ppid: 4000, name: "curl", path: "/usr/bin/curl", cmdline: "curl http://203.0.113.77/x", user: "priya",
    create_time: 1700000000, started_at: "2026-11-04T09:00:00Z", status: "sleeping", cpu_percent: 0.5, memory_rss_mb: 12, threads: 1,
    connections: [{ transport: "tcp", local_ip: "10.0.0.77", local_port: 51000, remote_ip: "198.51.100.9", remote_port: 443, state: "ESTABLISHED" }],
    open_files: [{ path: "/tmp/out.bin" }], modules: ["/lib64/libc.so.6"], dns: { "198.51.100.9": ["cdn.example.net"] },
    tree: { parents: [{ pid: 4000, name: "bash", path: "/usr/bin/bash", create_time: 1699999000 }], children: [{ pid: 4121, name: "sh", path: "/bin/sh", create_time: 1700000001, children: [] }] } }] },
};

beforeEach(() => {
  jest.clearAllMocks();
  api.get.mockImplementation((url) => {
    if (url.startsWith("/response/trace/")) return Promise.resolve({ data: { data: TRACE, message: "trace #7" } });
    if (url === "/response/actions") return Promise.resolve({ data: { data: { actions: [
      { id: 1, ts: "2026-11-04T10:01:00Z", kind: "kill", agent_name: "pc-1", actor: "ana@example.com", target: { pid: 4120, tree: true },
        target_label: "curl (pid 4120)", reason: "C2", result: "ok", summary: "killed 2", detail: {}, trace_id: null },
      { id: 2, ts: "2026-11-04T10:00:00Z", kind: "trace", agent_name: "pc-1", actor: "ana@example.com", target: { process_name: "curl" },
        target_label: "curl", result: "ok", summary: "4 events · live snapshot", detail: {}, trace_id: 7 }], counts: { kill: 1, trace: 1 }, hours: 720 } } });
    if (url === "/xdr/process") return Promise.resolve({ data: { data: { agent_name: "pc-1", process_name: "curl", agent: null, paths: ["/usr/bin/curl"], sha256: [],
      instances: [], remotes: [], totals: {}, software_blocks: [], software_events: [], ip_block_events: [], other_agents_same_sha256: 0, safety: {} } } });
    if (url === "/xdr/file") return Promise.resolve({ data: { data: { path: "/tmp/evil.sh", sha256: null, name: "evil.sh", hours: 720, paths: ["/tmp/evil.sh"], sha256s: [],
      process_names: ["evil.sh"], agents: [{ agent_name: "pc-1", file_events: 1, runs: 0, writers: ["priya"], runners: [], paths: ["/tmp/evil.sh"], sha256: [], last_seen: null }],
      timeline: [], counts: {}, software_blocks: [], safety: {} } } });
    if (url.startsWith("/response/ip/")) return Promise.resolve({ data: { data: { ip: "203.0.113.77", geo: {}, blocked: false, block: null, denied_on_sites: [],
      endpoint: null, processes: [], files: [], recent_connections: [], firewall: {}, waf_events: [], ai_flows: [] } } });
    return Promise.resolve({ data: { data: {} } });
  });
  api.post.mockImplementation((url, body) => {
    if (url === "/response/kill") {
      return Promise.resolve({ data: { message: "pc-1: killed 2 · software block #9 created so it stays dead", data: {
        action: { id: 1, kind: "kill", result: "ok", summary: "killed 2", target_label: "curl (pid 4120)" },
        agent_reply: { killed: [{ pid: 4121, name: "sh", user: "priya", runtime_s: 3, signal: "SIGTERM", child: true },
          { pid: 4120, name: "curl", user: "priya", path: "/usr/bin/curl", runtime_s: 12.5, signal: "SIGTERM" }], refused: [], failed: [] },
        block: body.block_after ? { id: 9 } : null, block_error: null } } });
    }
    if (url === "/response/trace") return Promise.resolve({ data: { data: TRACE, message: "trace #7: 4 event(s) · live snapshot included" } });
    if (url === "/response/block") return Promise.resolve({ data: { message: "203.0.113.77 blocked" } });
    return Promise.resolve({ data: { data: {} } });
  });
});

describe("Kill confirm flow", () => {
  test("confirms in the page with what will be killed, sends the kill and shows the agent's answer", async () => {
    const onDone = jest.fn();
    render(<KillProcessButton agentName="pc-1" pid={4120} createTime={1700000000} processName="curl" onDone={onDone} />);
    expect(api.post).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: /kill/i }));
    expect(screen.getByText(/Terminate curl \(pid 4120\) on pc-1\?/)).toBeInTheDocument();
    expect(screen.getByText(/checks it is still the same one/)).toBeInTheDocument();
    fireEvent.click(screen.getByLabelText(/Also terminate its child processes/));
    fireEvent.click(screen.getByLabelText(/Also block it/));
    fireEvent.change(screen.getByLabelText("Reason"), { target: { value: "C2 beacon" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply kill" }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/response/kill",
      { agent_name: "pc-1", pid: 4120, create_time: 1700000000, process_name: undefined, sha256: undefined, path: undefined, tree: true,
        reason: "C2 beacon", block_after: true }, expect.anything()));
    expect(await screen.findByText(/Killed — killed 2/)).toBeInTheDocument();
    expect(screen.getByText(/curl pid 4120 · priya · ran 13 s · SIGTERM/)).toBeInTheDocument();
    expect(screen.getByText(/sh pid 4121 .* child/)).toBeInTheDocument();
    expect(screen.getByText(/software block #9 created/)).toBeInTheDocument();
    expect(onDone).toHaveBeenCalledWith(expect.stringContaining("killed 2"), expect.anything());
  });

  test("Cancel sends nothing; a name selector says every instance", () => {
    render(<KillProcessButton agentName="pc-1" processName="chrome.exe" />);
    fireEvent.click(screen.getByRole("button", { name: /kill/i }));
    expect(screen.getByText(/Terminate every running instance of chrome.exe on pc-1\?/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByText(/Terminate every/)).not.toBeInTheDocument();
    expect(api.post).not.toHaveBeenCalled();
  });
});

describe("Trace drawer", () => {
  test("opens from the button, shows the header, timeline, Network / Files / Tree / Live tabs, filter and export", async () => {
    render(<TraceButton agentName="pc-1" processName="curl" />);
    fireEvent.click(screen.getByRole("button", { name: /trace/i }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/response/trace",
      { agent_name: "pc-1", process_name: "curl", pid: undefined, create_time: undefined, seconds: 0, hours: 168, live: true }, expect.anything()));
    const dlg = await screen.findByRole("dialog", { name: /Trace of curl/ });
    expect(within(dlg).getByText("live snapshot")).toBeInTheDocument();
    expect(within(dlg).getByText("priya")).toBeInTheDocument();
    expect(within(dlg).getByText("4120", { selector: "b" })).toBeInTheDocument();
    // timeline: 4 events, denied one highlighted, parent name shown
    expect(within(dlg).getAllByRole("listitem")).toHaveLength(4);
    expect(within(dlg).getByText(/outbound tcp → .*:443 \(denied\)/)).toHaveClass("ra-denied");
    expect(within(dlg).getByText(/parent bash/)).toBeInTheDocument();
    // type filter
    fireEvent.click(within(dlg).getByRole("button", { name: /File 1/ }));
    expect(within(dlg).getAllByRole("listitem")).toHaveLength(1);
    fireEvent.click(within(dlg).getByRole("button", { name: /File 1/ }));
    fireEvent.change(within(dlg).getByLabelText("Search timeline"), { target: { value: "bashrc" } });
    expect(within(dlg).getAllByRole("listitem")).toHaveLength(1);
    // Network tab: per-IP table with Block IP / Drill IP, DNS name on the live address
    fireEvent.click(within(dlg).getByRole("tab", { name: /Network/ }));
    expect(within(dlg).getByText("cdn.example.net")).toBeInTheDocument();
    const row = within(dlg).getAllByRole("row").find((r) => within(r).queryByRole("button", { name: "203.0.113.77" }));
    expect(within(row).getByText("4")).toHaveClass("xdr-deny");
    fireEvent.click(within(row).getByRole("button", { name: /Block IP/ }));
    expect(within(row).getByText(/Block 203.0.113.77 on the blocklist/)).toBeInTheDocument();
    fireEvent.click(within(row).getByRole("button", { name: "Apply block" }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/response/block", { ip: "203.0.113.77", reason: "blocked from a trace" }, expect.anything()));
    // Drill IP opens the IP drill-down on top of the trace
    fireEvent.click(within(row).getByRole("button", { name: "Drill IP" }));
    expect(await screen.findByRole("dialog", { name: /Drill-down for 203.0.113.77/ })).toBeInTheDocument();
    fireEvent.click(screen.getAllByRole("button", { name: "Close" }).pop());
    // Files tab
    fireEvent.click(within(dlg).getByRole("tab", { name: /Files/ }));
    expect(within(dlg).getByText("/home/priya/.bashrc")).toBeInTheDocument();
    expect(within(dlg).getByText(/File telemetry carries no process id/)).toBeInTheDocument();
    // Tree tab: live tree, parent → me → child, Kill per node
    fireEvent.click(within(dlg).getByRole("tab", { name: /Tree/ }));
    expect(within(dlg).getByText(/Live tree from the agent/)).toBeInTheDocument();
    const me = within(dlg).getByText("curl", { selector: ".ra-node-me" });
    expect(me).toBeInTheDocument();
    expect(within(dlg).getAllByRole("button", { name: /^Kill$/ }).length).toBeGreaterThanOrEqual(2);   // header + child (+ parent bash)
    // Live tab
    fireEvent.click(within(dlg).getByRole("tab", { name: /Live/ }));
    expect(within(dlg).getByText("/tmp/out.bin")).toBeInTheDocument();
    // v9.3: Export ▾ → PDF / CSV / JSON / HTML from the server (the saved trace)
    const url = jest.fn(() => "blob:x");
    URL.createObjectURL = url; URL.revokeObjectURL = jest.fn();
    const click = jest.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    fireEvent.click(within(dlg).getByRole("button", { name: /^Export$/ }));
    const menu = within(dlg).getByRole("menu", { name: "Export format" });
    ["PDF report", "CSV (ZIP)", "JSON", "HTML page"].forEach((l) => expect(within(menu).getByText(l)).toBeInTheDocument());
    expect(within(menu).getAllByRole("menuitem")).toHaveLength(4);
    fireEvent.click(within(menu).getByRole("menuitem", { name: /JSON/ }));
    await waitFor(() => expect(api.get).toHaveBeenCalledWith("/response/traces/7/export", expect.objectContaining({ params: { format: "json" }, responseType: "blob" })));
    await waitFor(() => expect(click).toHaveBeenCalled());
    expect(url).toHaveBeenCalled();
  });

  test("a saved trace is re-read by id and an offline agent shows history only", async () => {
    api.get.mockImplementation((url) => Promise.resolve({ data: { data: { ...TRACE, live: false, live_error: "the agent did not answer (offline, paused, or older than 9.1)", snapshot: null } } }));
    render(<TraceDrawer traceId={7} onClose={() => {}} />);
    await screen.findByRole("dialog", { name: /Trace of curl/ });
    expect(api.get).toHaveBeenCalledWith("/response/trace/7", expect.anything());
    expect(screen.getByText("history only")).toBeInTheDocument();
    expect(screen.getByText(/No live part: the agent did not answer/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: /Tree/ }));
    expect(screen.getByText(/tree stored telemetry saw/)).toBeInTheDocument();
    expect(screen.getByText("sh")).toBeInTheDocument();
  });

  test("an address trace lists the processes that talked to it with Trace / Kill", async () => {
    api.post.mockImplementation(() => Promise.resolve({ data: { data: { ...TRACE, kind: "ip", ip: "203.0.113.77", live: false, live_error: "an address has no live part",
      header: { ip: "203.0.113.77", country: "NL", agents: ["pc-1"], first_seen: null, last_seen: null, events: 1 }, snapshot: null,
      processes: [{ agent_name: "pc-1", process_name: "curl", process_executable: "/usr/bin/curl", pid: 4120, user: "priya", events: 2, denied: 3, first_seen: null, last_seen: null }] } } }));
    render(<TraceButton ip="203.0.113.77" />);
    fireEvent.click(screen.getByRole("button", { name: /trace/i }));
    const dlg = await screen.findByRole("dialog", { name: /Trace of 203.0.113.77/ });
    fireEvent.click(within(dlg).getByRole("tab", { name: /Processes/ }));
    expect(within(dlg).getByText("3 denied")).toBeInTheDocument();
    expect(within(dlg).getByRole("button", { name: /^Kill$/ })).toBeInTheDocument();
    fireEvent.click(within(dlg).getByRole("button", { name: /^Trace$/ }));
    await waitFor(() => expect(api.post).toHaveBeenLastCalledWith("/response/trace", expect.objectContaining({ agent_name: "pc-1", process_name: "curl" }), expect.anything()));
    expect(await screen.findByRole("button", { name: /Back/ })).toBeInTheDocument();
  });
});

describe("SIEM entity links", () => {
  test("classify: process, path, hash, ip, free text", () => {
    expect(classify("powershell.exe", { category: "process" })).toEqual({ type: "process", process_name: "powershell.exe" });
    expect(classify("curl")).toEqual({ type: "process", process_name: "curl" });
    expect(classify("C:\\Users\\bob\\evil.exe", { category: "process" })).toEqual({ type: "process", path: "C:\\Users\\bob\\evil.exe" });
    expect(classify("/tmp/evil.sh", { category: "file" })).toEqual({ type: "file", path: "/tmp/evil.sh" });
    expect(classify("a".repeat(64))).toEqual({ type: "file", sha256: "a".repeat(64) });
    expect(classify("203.0.113.7")).toEqual({ type: "ip", ip: "203.0.113.7" });
    expect(classify("priya@10.0.0.5")).toBeNull();
    expect(classify("winword.exe → cmd.exe")).toBeNull();
    expect(classify("disk")).toBeNull();
    expect(classify("priya", { category: "file" })).toBeNull();
    expect(classify("", {})).toBeNull();
  });

  test("a process entity opens the process drill-down, a path opens the file drill-down, an IP the IP drill-down", async () => {
    const { unmount } = render(<EntityLink value="curl" agentName="pc-1" category="process" />);
    fireEvent.click(screen.getByTitle("Drill into curl on pc-1"));
    await waitFor(() => expect(api.get).toHaveBeenCalledWith("/xdr/process", expect.objectContaining({ params: expect.objectContaining({ agent_name: "pc-1", process_name: "curl" }) })));
    expect(await screen.findByRole("dialog", { name: /Process curl on pc-1/ })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /^Kill$/ })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /^Trace$/ })).toBeInTheDocument();
    unmount();

    render(<EntityLink value="/tmp/evil.sh" agentName="pc-1" category="file" />);
    fireEvent.click(screen.getByTitle("Drill into this file"));
    await waitFor(() => expect(api.get).toHaveBeenCalledWith("/xdr/file", expect.objectContaining({ params: expect.objectContaining({ path: "/tmp/evil.sh", agent: "pc-1" }) })));
    expect(await screen.findByText(/written by priya/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Add path to deny list/ })).toBeInTheDocument();
  });

  test("an address opens the IP drill-down; plain text stays text", async () => {
    render(<><EntityLink value="203.0.113.77" /><EntityLink value="priya@10.0.0.5" /></>);
    expect(screen.getByText("priya@10.0.0.5").tagName).toBe("SPAN");
    fireEvent.click(screen.getByTitle("Drill into 203.0.113.77"));
    expect(await screen.findByRole("dialog", { name: /Drill-down for 203.0.113.77/ })).toBeInTheDocument();
  });
});

describe("Action history", () => {
  test("lists kills and traces; a trace row opens the saved trace", async () => {
    render(<ActionHistory />);
    expect(await screen.findByText("curl (pid 4120)")).toBeInTheDocument();
    expect(screen.getByText("Killed")).toBeInTheDocument();
    expect(screen.getByText("Traced")).toBeInTheDocument();
    expect(screen.getByText(/with children/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "curl" }));
    expect(await screen.findByRole("dialog", { name: /Trace of curl/ })).toBeInTheDocument();
    expect(api.get).toHaveBeenCalledWith("/response/trace/7", expect.anything());
  });
});
