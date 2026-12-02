/** Firewall logs page: public port, non-traffic message, sample banner, per-device lines and time zone. */
import React from "react";
import { render, screen, fireEvent } from "@testing-library/react";

import SyslogPage from "./SyslogPage";
import api from "../api/api";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), put: jest.fn() } }));
jest.mock("recharts", () => {
  const Stub = ({ children }) => <div>{children}</div>;
  return { AreaChart: Stub, Area: Stub, XAxis: Stub, YAxis: Stub, Tooltip: Stub, Legend: Stub, ResponsiveContainer: Stub, CartesianGrid: Stub };
});

const SOURCES = [
  { id: 1, name: "SAMPLE fw-hq-asa", vendor: "cisco_asa", ip: "10.1.1.1", status: "active", enabled: true, events_total: 0, parse_errors: 0, rejected: 0 },
  { id: 2, name: "unknown-45.82.78.100", vendor: "generic", ip: "45.82.78.100", status: "pending", enabled: true, events_total: 21, parse_errors: 0, rejected: 1, timezone: null },
];

beforeEach(() => {
  api.get.mockImplementation((url) => Promise.resolve({ data: { data:
    url === "/syslog/overview" ? { total: 21, timeline: [], by_action: {}, by_type: { auth: 12, system: 9 }, sources: { active: 1, total: 2 } }
    : url === "/syslog/sources" ? SOURCES
    : url === "/syslog/status" ? { udp_port: 5514, tcp_port: 5514, public_port: 514, received: 21, stored: 20, rejected: 1, vendors: [{ id: "generic", label: "Generic" }] }
    : url === "/syslog/events" ? { items: [] }
    : url.startsWith("/syslog/setup/") ? { label: "Generic", host: "80.225.239.163", udp_port: 514, tcp_port: 514, note: "Devices send to port 514", config: "*.* @80.225.239.163:514" }
    : url === "/syslog/sources/2/lines" ? [{ received_at: "2026-10-30T11:30:00Z", timestamp: "2026-10-30T11:30:00Z", event_type: "auth", action: "login_failed", raw: "<38>Oct 30 17:00:00 h sshd[1]: Failed password for root from 1.2.3.4" }]
    : null } }));
});

test("shows the public port, explains non-traffic events and flags sample devices", async () => {
  render(<SyslogPage />);
  expect(await screen.findByText(/devices send to UDP\/TCP 514/)).toBeInTheDocument();
  expect(screen.getByText(/1 refused by the database/)).toBeInTheDocument();
  expect(screen.getByText(/21 events received in this window, none of them traffic/)).toBeInTheDocument();
  expect(screen.getByText(/demo content from an earlier version/)).toBeInTheDocument();
  expect(screen.getByText("pending approval")).toBeInTheDocument();
});

test("reviewing a device shows its recent raw lines and a time-zone field", async () => {
  render(<SyslogPage />);
  fireEvent.click(await screen.findByRole("button", { name: "Review" }));
  expect(await screen.findByText(/Failed password for root/)).toBeInTheDocument();
  expect(screen.getByLabelText("Device time zone")).toHaveAttribute("placeholder", "Infer from timestamps");
  expect(screen.getByText("Devices send to port 514")).toBeInTheDocument();
});
