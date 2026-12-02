/**
 * v9.5 XDR machine → Map: radial layout from the loaded connections, clicks pivot.
 *   CI=true npm test -- --watchAll=false src/Xdr/MachineMap
 */
import React from "react";
import { fireEvent, render, screen } from "@testing-library/react";

import MachineMap, { buildMap } from "./MachineMap";

jest.mock("./DrillHost", () => () => null);

const CONNS = [
  { direction: "outbound", remote_ip: "203.0.113.7", remote_port: 443, process_name: "chrome", process_executable: "C:\\chrome.exe", connections: 12, bytes: 900, denied: 0 },
  { direction: "outbound", remote_ip: "203.0.113.7", remote_port: 80, process_name: "curl", connections: 2, denied: 2 },
  { direction: "inbound", remote_ip: "10.0.0.9", remote_port: 22, process_name: "sshd", connections: 3, denied: 0, remote_agent: { agent_name: "db01", host_name: "DB01" } },
];

test("buildMap: host, one node per process and per address, edges weighted by connections", () => {
  const m = buildMap(CONNS, [{ port: 22, process_name: "sshd" }], "WS-01");
  const kinds = m.nodes.reduce((o, n) => ({ ...o, [n.kind]: (o[n.kind] || 0) + 1 }), {});
  expect(kinds).toEqual({ host: 1, process: 3, remote: 2 });
  const r = m.nodes.find((n) => n.id === "r:203.0.113.7");
  expect(r.ports).toEqual([80, 443]);
  expect(r.conns).toBe(14);
  expect(r.denied).toBe(2);
  expect(m.nodes.find((n) => n.id === "p:sshd").listen).toEqual([22]);
  expect(m.edges.find((e) => e.from === "p:curl").denied).toBe(true);
  expect(m.edges.find((e) => e.from === "p:sshd").inbound).toBe(true);
  // processes sit on the inner ring, addresses further out
  const d = (n) => Math.hypot(n.x, n.y);
  expect(d(r)).toBeGreaterThan(d(m.nodes.find((n) => n.id === "p:chrome")));
});

test("clicking an address pivots to the IP, a RADIS machine to its desktop, a process to its drill-down", () => {
  const onPivot = jest.fn();
  render(<MachineMap connections={CONNS} listening={[]} hostLabel="WS-01" agentName="ws-01" onPivot={onPivot} />);
  fireEvent.click(screen.getByRole("button", { name: /Address 203\.0\.113\.7/ }));
  expect(onPivot).toHaveBeenLastCalledWith({ type: "ip", ip: "203.0.113.7" });
  fireEvent.click(screen.getByRole("button", { name: /Address 10\.0\.0\.9/ }));
  expect(onPivot).toHaveBeenLastCalledWith({ type: "desktop", agent_name: "db01" });
  fireEvent.keyDown(screen.getByRole("button", { name: /Process chrome/ }), { key: "Enter" });
  expect(onPivot).toHaveBeenLastCalledWith({ type: "process", agent_name: "ws-01", process_name: "chrome", process_executable: "C:\\chrome.exe" });
  expect(screen.getByRole("group", { name: /Network map of WS-01/ })).toBeInTheDocument();
});

test("no connection: says what the map would show", () => {
  render(<MachineMap connections={[]} listening={[]} hostLabel="WS-01" agentName="ws-01" />);
  expect(screen.getByText(/No connection or listening port/)).toBeInTheDocument();
});
