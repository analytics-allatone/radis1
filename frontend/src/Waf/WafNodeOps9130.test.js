import React from "react";
import { render, screen, fireEvent, within, waitFor } from "@testing-library/react";
import "@testing-library/jest-dom";

import api from "../api/api";
import { NodeRestart, NodeRemote, RestartList } from "./WafNodeOps";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), patch: jest.fn(), delete: jest.fn() } }));

const ok = (data, message) => Promise.resolve({ data: { data, message } });
const NODE = { id: 7, name: "Allatone-WAF-Cloud-01" };
const PLAN = {
  node: { id: 7, name: NODE.name, status: "offline", last_error: "refused", agent_version: "9.13.0" },
  group: { id: 2, name: "Allatone-WAF-Cloud" }, healthy_peers: ["Allatone-WAF-Cloud-02"], last_healthy: false, refuse: null, chosen: "cloud",
  acknowledge: "Allatone-WAF-Cloud-01 is offline and serves nothing now. I want to restart it.",
  host_commands: "# bash, on the gateway host\nsudo podman restart sentinel-waf", console_note: "This button works from the console.",
  routes: [{ route: "sync", label: "x", available: false, why_not: "the node is not connected to the console", does: "d1" },
    { route: "cloud", label: "x", available: true, why_not: null, does: "Linode reboot. The whole machine restarts.", provider: "linode" },
    { route: "ssh", label: "x", available: false, why_not: "SSH access to this host is not set up", does: null }] };
const SENT = { id: 3, gateway_id: 7, gateway_name: NODE.name, route: "cloud", route_label: "by restarting its virtual machine in the cloud", state: "sent",
  outcome: "waiting for the node to report its new start", actor: "admin@example.com", status_before: "offline", error_before: "refused", requested_at: "2026-11-19T16:00:00Z" };

beforeEach(() => { jest.clearAllMocks(); });

test("a restart shows its route, needs the tick box, and nothing is sent before the button", async () => {
  let hist = [];
  api.get.mockImplementation((url) => ok(url.endsWith("/restart-plan") ? PLAN : hist));
  api.post.mockImplementation(() => { hist = [SENT]; return ok({ restart: SENT }, "restart of Allatone-WAF-Cloud-01 sent by restarting its virtual machine in the cloud"); });
  const done = jest.fn();
  render(<NodeRestart node={NODE} onClose={() => {}} onDone={done} />);
  const box = await screen.findByRole("checkbox");
  expect(screen.getByText(/Its last error:/)).toHaveTextContent("refused");
  const routes = within(screen.getByRole("radiogroup", { name: "Route" })).getAllByRole("radio");
  expect(routes.map((r) => r.disabled)).toEqual([true, false, true]);
  expect(routes[1]).toBeChecked();
  expect(screen.getByText(/Not possible: the node is not connected to the console/)).toBeInTheDocument();
  expect(screen.getByText(/Linode reboot/)).toBeInTheDocument();
  const btn = screen.getByRole("button", { name: /Restart Allatone-WAF-Cloud-01 now/ });
  expect(btn).toBeDisabled();
  expect(screen.getByText(/sudo podman restart sentinel-waf/)).toBeInTheDocument();
  fireEvent.click(box);
  expect(btn).toBeEnabled();
  expect(api.post).not.toHaveBeenCalled();
  fireEvent.click(btn);
  await screen.findByText(/restart of Allatone-WAF-Cloud-01 sent/);
  expect(api.post).toHaveBeenCalledWith("/waf/admin/nodes/7/restart", { acknowledged: true, route: "cloud", action: "restart", hard: false }, expect.anything());
  expect(done).toHaveBeenCalled();
  expect(await screen.findByText("waiting for the node to report its new start")).toBeInTheDocument();
  expect(screen.getByRole("checkbox")).not.toBeChecked();              // a second restart needs a second tick
});

test("the last healthy node says so, and a node nothing reaches gets the host commands instead of a button", async () => {
  api.get.mockImplementation((url) => ok(url.endsWith("/restart-plan")
    ? { ...PLAN, last_healthy: true, chosen: "sync", acknowledge: "X is the only healthy node serving the sites of group G. While it restarts NOTHING serves them", routes: [{ ...PLAN.routes[0], available: true, why_not: null }, PLAN.routes[1], PLAN.routes[2]] } : []));
  const { unmount } = render(<NodeRestart node={NODE} onClose={() => {}} />);
  expect(await screen.findByText(/NOTHING serves them/)).toBeInTheDocument();
  expect(screen.getByRole("checkbox").closest(".wn-ack")).toHaveClass("danger");
  unmount();
  api.get.mockImplementation((url) => ok(url.endsWith("/restart-plan") ? { ...PLAN, chosen: null, routes: PLAN.routes.map((r) => ({ ...r, available: false, why_not: r.why_not || "the cloud account of this node was deleted" })) } : []));
  render(<NodeRestart node={NODE} onClose={() => {}} />);
  expect(await screen.findByText(/The console cannot restart this node by any route/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /Restart Allatone-WAF-Cloud-01 now/ })).toBeNull();
  expect(screen.getByRole("button", { name: "Copy the commands" })).toBeInTheDocument();
});

test("a refused node and a failed restart are said in words", async () => {
  api.get.mockImplementation((url) => ok(url.endsWith("/restart-plan") ? { ...PLAN, refuse: "this node is a stopped standby of the warm pool", chosen: null } : []));
  const { unmount } = render(<NodeRestart node={NODE} onClose={() => {}} />);
  expect(await screen.findByText(/Not possible: this node is a stopped standby/)).toBeInTheDocument();
  expect(screen.queryByRole("checkbox")).toBeNull();
  unmount();
  api.get.mockImplementation((url) => ok(url.endsWith("/restart-plan") ? PLAN : []));
  api.post.mockRejectedValue({ response: { data: { detail: "the cloud refused the restart: the instance is being terminated" } } });
  render(<NodeRestart node={NODE} onClose={() => {}} />);
  fireEvent.click(await screen.findByRole("checkbox"));
  fireEvent.click(screen.getByRole("button", { name: /Restart Allatone-WAF-Cloud-01 now/ }));
  expect(await screen.findByRole("alert")).toHaveTextContent("the cloud refused the restart");
});

test("the restart list shows who, how and how it ended", () => {
  render(<RestartList rows={[{ ...SENT, id: 1, state: "back", outcome: "back after 34 s", last_healthy: true }, { ...SENT, id: 2, state: "not_back", outcome: "NOT back", error: "the node did not report a new start within 15 minutes" }]} />);
  const a = screen.getByTestId("wn-restart-1");
  expect(a).toHaveTextContent("back after 34 s");
  expect(a).toHaveTextContent("by admin@example.com");
  expect(a).toHaveTextContent("it was the last healthy node of its group");
  expect(a).toHaveTextContent("last error: refused");
  expect(screen.getByTestId("wn-restart-2")).toHaveTextContent("did not report a new start within 15 minutes");
});

const ACCESS = { node: NODE, library: true, suggested_host: null, units: ["sentinel-waf-ha", "keepalived"], tail: { min: 10, max: 2000, default: 200 },
  identity: { public_key: "ssh-ed25519 AAAAC3 guardlynx-console", fingerprint: "SHA256:abc" }, setup: "# bash, as root, on the gateway host - once\nuseradd guardlynx",
  access: { host: "203.0.113.7", port: 22, username: "guardlynx", use_sudo: true, runtime: "podman", container: "sentinel-waf", host_key_fingerprint: "SHA256:host", ready: true } };

test("containers, a container's log and inspect are read from the host; only read actions are asked", async () => {
  api.get.mockImplementation(() => ok(ACCESS));
  api.post.mockImplementation((url, body) => ok(body.action === "ps"
    ? { ok: true, action: "ps", containers: [{ name: "sentinel-waf", image: "guardlynx/waf:9.13.0", status: "Up 3 hours (healthy)" }, { name: "old", image: "x", status: "Exited (1) 2 days ago" }] }
    : body.action === "logs" ? { ok: true, action: "logs", target: body.container, host: "203.0.113.7", lines: 2, text: "line one\nstatus failed: refused GATEWAY_TOKEN=***", truncated: false }
      : body.action === "inspect" ? { ok: true, action: "inspect", summary: { status: "running", health: "healthy", restart_count: 3, restart_policy: "unless-stopped", started_at: "2026-11-18T16:45:00Z", image: "img", network_mode: "n", env: ["GATEWAY_TOKEN=***", "NODE_NAME=a"], mounts: ["/a -> /b"] }, json: "{}" }
        : { ok: false, action: "journal", error: "user guardlynx may not run this without a password." }));
  render(<NodeRemote node={NODE} onClose={() => {}} />);
  const row = (await screen.findByText("sentinel-waf")).closest("tr");
  expect(within(row).getByText("Up 3 hours (healthy)")).toHaveClass("wo-ok");
  expect(screen.getByText("Exited (1) 2 days ago")).toHaveClass("wo-bad");
  fireEvent.click(within(row).getByRole("button", { name: "Log of sentinel-waf" }));
  expect(await screen.findByText(/status failed: refused GATEWAY_TOKEN=\*\*\*/)).toBeInTheDocument();
  expect(api.post).toHaveBeenLastCalledWith("/waf/admin/nodes/7/remote", { action: "logs", container: "sentinel-waf", tail: 200 }, expect.anything());
  fireEvent.click(screen.getByRole("tab", { name: "Inspect" }));
  fireEvent.click(screen.getByRole("button", { name: "Read" }));
  expect(await screen.findByText("GATEWAY_TOKEN=***")).toBeInTheDocument();
  expect(screen.getByText(/policy unless-stopped/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("tab", { name: "System journal" }));
  fireEvent.change(screen.getByLabelText("Unit"), { target: { value: "keepalived" } });
  fireEvent.click(screen.getByRole("button", { name: "Read" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("may not run this without a password");
  expect(api.post).toHaveBeenLastCalledWith("/waf/admin/nodes/7/remote", { action: "journal", unit: "keepalived", tail: 200 }, expect.anything());
  expect(api.post.mock.calls.every((c) => ["ps", "logs", "inspect", "journal"].includes(c[1].action))).toBe(true);
});

test("without SSH access the page opens on the setup, saves with Save and tests with Test", async () => {
  let cur = { ...ACCESS, access: null, identity: null, setup: null, suggested_host: "172.105.1.9" };
  api.get.mockImplementation(() => ok(cur));
  api.put.mockImplementation((url, body) => { cur = { ...ACCESS, access: { ...body, ready: false, host_key_fingerprint: null } }; return ok({ access: cur.access }); });
  api.post.mockImplementation(() => { cur = { ...cur, access: { ...cur.access, ready: true, runtime: "podman", host_key_fingerprint: "SHA256:host" } };
    return ok({ ok: true, runtime: "podman", host_key_fingerprint: "SHA256:host", host_key_first_seen: true }); });
  render(<NodeRemote node={NODE} onClose={() => {}} />);
  const host = await screen.findByLabelText(/Host \(address/);
  expect(host).toHaveValue("172.105.1.9");
  expect(screen.getByRole("tab", { name: "Containers" })).toBeDisabled();
  expect(screen.getByRole("button", { name: "Test" })).toBeDisabled();
  expect(api.put).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  await screen.findByText(/Saved\. Put the key on the host/);
  expect(api.put).toHaveBeenCalledWith("/waf/admin/nodes/7/access", { host: "172.105.1.9", port: 22, username: "guardlynx", use_sudo: true, container: "sentinel-waf", ssh_key_id: null }, expect.anything());
  expect(screen.getByText(/useradd guardlynx/)).toBeInTheDocument();
  await waitFor(() => expect(screen.getByRole("button", { name: "Test" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "Test" }));
  await screen.findByText(/Connected\. podman holds the gateway container\. Host key SHA256:host stored now/);
  await waitFor(() => expect(screen.getByRole("tab", { name: "Containers" })).toBeEnabled());
  // the host key is forgotten only on a confirmed button
  fireEvent.click(screen.getByRole("button", { name: "Forget the host key" }));
  expect(api.post).toHaveBeenCalledTimes(1);
  fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(api.post).toHaveBeenCalledTimes(1);
});

test("a failed Test shows the sentence from the server", async () => {
  api.get.mockImplementation(() => ok({ ...ACCESS, access: { ...ACCESS.access, ready: false, last_test_error: "old" } }));
  api.post.mockImplementation(() => ok({ ok: false, error: "203.0.113.7 refused the console's key for user guardlynx. Add the console's public key" }));
  render(<NodeRemote node={NODE} onClose={() => {}} />);
  fireEvent.click(await screen.findByRole("button", { name: "Test" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("refused the console's key for user guardlynx");
});

// ── v9.14: stop / start, soft / hard ─────────────────────────────────────────
test("stop and start are chosen on the panel; hard is asked for by name; start needs no tick box", async () => {
  const asked = [];
  api.get.mockImplementation((url, cfg) => {
    if (!url.endsWith("/restart-plan")) return ok([]);
    asked.push(cfg.params);
    const a = cfg.params.action;
    return ok({ ...PLAN, action: a, hard: cfg.params.hard, chosen: "cloud",
      acknowledge: a === "start" ? null : `I want to ${a} it now.${cfg.params.hard ? " HARD" : ""}`,
      routes: [{ ...PLAN.routes[0], why_not: a === "restart" ? PLAN.routes[0].why_not : `a gateway cannot ${a} through its own connection` },
        { ...PLAN.routes[1], does: `${a} ${cfg.params.hard ? "hard" : "soft"} through the cloud` }, PLAN.routes[2]] });
  });
  api.post.mockImplementation(() => ok({}, "sent"));
  render(<NodeRestart node={NODE} onClose={() => {}} />);
  await screen.findByText("restart soft through the cloud");
  fireEvent.click(within(screen.getByRole("group", { name: "What to do" })).getByRole("button", { name: "Stop" }));
  await screen.findByText("stop soft through the cloud");
  expect(screen.getByText(/a gateway cannot stop through its own connection/)).toBeInTheDocument();
  fireEvent.click(within(screen.getByRole("group", { name: "How" })).getByRole("button", { name: "Hard" }));
  await screen.findByText("stop hard through the cloud");
  expect(screen.getByText(/Requests in progress are cut and nothing waits/)).toBeInTheDocument();
  const btn = screen.getByRole("button", { name: /Hard stop Allatone-WAF-Cloud-01 now/ });
  expect(btn).toBeDisabled();
  fireEvent.click(screen.getByRole("checkbox"));
  fireEvent.click(btn);
  await screen.findByText(/^sent/);
  expect(api.post).toHaveBeenLastCalledWith("/waf/admin/nodes/7/restart", { acknowledged: true, route: "cloud", action: "stop", hard: true }, expect.anything());
  // start: soft / hard is not offered and there is no tick box
  fireEvent.click(within(screen.getByRole("group", { name: "What to do" })).getByRole("button", { name: "Start" }));
  await screen.findByText("start soft through the cloud");
  expect(screen.queryByRole("group", { name: "How" })).toBeNull();
  expect(screen.queryByRole("checkbox")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: /Start Allatone-WAF-Cloud-01 now/ }));
  await waitFor(() => expect(api.post).toHaveBeenLastCalledWith("/waf/admin/nodes/7/restart", { acknowledged: true, route: "cloud", action: "start", hard: false }, expect.anything()));
  expect(asked.map((a) => `${a.action}:${a.hard}`)).toEqual(["restart:false", "stop:false", "stop:true", "start:false"]);
});

test("the list says what was done: a hard stop that stopped", () => {
  render(<RestartList rows={[{ ...SENT, id: 9, action: "stop", hard: true, what: "hard stop", state: "stopped", outcome: "stopped" }]} />);
  expect(screen.getByTestId("wn-restart-9")).toHaveTextContent("hard stop by admin@example.com");
  expect(screen.getByText("stopped")).toHaveClass("wo-ok");
});
