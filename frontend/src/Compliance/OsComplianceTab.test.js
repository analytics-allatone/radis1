/** Compliance → OS compliance (v9.1): fleet scores, per-agent table, control table with filters, PDF. */
import React from "react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";

import OsComplianceTab from "./OsComplianceTab";
import api from "../api/api";
import { downloadFile } from "../Console/scheduleFormat";

jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), delete: jest.fn() },
}));
jest.mock("../Console/scheduleFormat", () => ({ downloadFile: jest.fn(() => Promise.resolve()) }));
jest.mock("recharts", () => {
  const Stub = ({ children }) => <div>{children}</div>;
  return { LineChart: Stub, Line: Stub, XAxis: Stub, YAxis: Stub, Tooltip: Stub, Legend: Stub, ResponsiveContainer: Stub, CartesianGrid: Stub };
});

const R = (id, result, category, evidence, extra = {}) => ({ id, title: `title ${id}`, reference: `CIS ${id}`, category, result, evidence,
  remediation: result === "pass" ? null : `fix ${id}`, ...extra });
const REPORT = {
  title: "OS-level compliance report", generated_at: "2026-11-03T10:00:00Z", days: 30,
  summary: { agents: 3, judged: 2, not_judged: 1, fleet_score: 71.5, lowest: "web-01", lowest_score: 60, failed_controls: 2, failed_checks: 3, unknown_checks: 4 },
  by_os: [{ os_family: "linux", agents: 1, score: 60, min_score: 60, passed: 12, failed: 2, unknown: 1 }, { os_family: "windows", agents: 1, score: 83, min_score: 83, passed: 20, failed: 1, unknown: 3 }],
  agents: [
    { agent_name: "fin-pc-01", host_name: "FIN-PC-01", os: "Windows 11", status: "active", judged: true, os_family: "windows", benchmark: "RADIS OS benchmark (CIS Level 1 aligned) windows v1",
      score: 83, passed: 20, failed: 1, unknown: 3, not_applicable: 1, judged_at: "2026-11-03T06:00:00Z", collected_at: "2026-11-03T05:59:00Z",
      results: [R("WIN-FW-01", "fail", "Network", "a profile is off: Public=OFF"), R("WIN-AV-01", "pass", "Malware defence", "real-time protection on"), R("WIN-AUD-01", "unknown", "Audit policy", "unknown — the agent could not read it (auditpol.exe not found)")] },
    { agent_name: "web-01", host_name: "web-01", os: "linux", status: "active", judged: true, os_family: "linux", benchmark: "RADIS OS benchmark (CIS Level 1 aligned) linux v1",
      score: 60, passed: 12, failed: 2, unknown: 1, not_applicable: 0, judged_at: "2026-11-03T06:00:00Z", collected_at: "2026-11-03T05:59:00Z",
      results: [R("LNX-SSH-01", "fail", "Remote access", "PermitRootLogin yes"), R("LNX-SUDO-01", "fail", "Accounts", "1 NOPASSWD grant(s)"), R("LNX-FW-01", "pass", "Network", "firewalld running")] },
    { agent_name: "hr-pc-02", host_name: "HR-PC-02", os: "Windows 10", status: "disconnected", judged: false, score: null, note: "no posture report with benchmark facts yet (agent v9.1 posture collector, online)" },
  ],
  failed_controls: [{ id: "LNX-SSH-01", title: "SSH root", reference: "CIS 5.2.10", category: "Remote access", remediation: "Set PermitRootLogin no", agents: [{ agent_name: "web-01", evidence: "PermitRootLogin yes" }] }],
  trend: [{ agent_name: "fin-pc-01", day: "2026-11-02", score: 80 }, { agent_name: "fin-pc-01", day: "2026-11-03", score: 83 }, { agent_name: "web-01", day: "2026-11-03", score: 60 }],
};

beforeEach(() => {
  jest.clearAllMocks();
  api.get.mockImplementation((url) => Promise.resolve({ data: { data: url === "/compliance/os" ? REPORT : null } }));
});

const ui = (path = "/app/compliance/os") => render(
  <MemoryRouter initialEntries={[path]}>
    <Routes><Route path="/app/compliance/:tab" element={<OsComplianceTab />} /></Routes>
  </MemoryRouter>);

test("fleet score per OS, per-agent rows and the fleet control table (failed first)", async () => {
  ui();
  expect(await screen.findByText("72%")).toBeInTheDocument();                   // fleet score
  expect(screen.getByText("linux score")).toBeInTheDocument();
  expect(screen.getByText("windows score")).toBeInTheDocument();
  const agents = screen.getByRole("table", { name: "OS compliance per agent" });
  expect(within(agents).getAllByRole("row")).toHaveLength(4);
  expect(within(agents).getByText(/no posture report with benchmark facts yet/)).toBeInTheDocument();
  const ctl = screen.getByRole("table", { name: "OS benchmark controls" });
  const rows = within(ctl).getAllByRole("row").slice(1);
  expect(rows).toHaveLength(6);
  expect(within(rows[0]).getByText("LNX-SSH-01")).toBeInTheDocument();         // fails first, then unknown, then pass
  expect(within(rows[3]).getByText("WIN-AUD-01")).toBeInTheDocument();
  expect(within(rows[0]).getByText("Fix: fix LNX-SSH-01")).toBeInTheDocument();
  expect(within(rows[0]).getByText("PermitRootLogin yes")).toBeInTheDocument();
  expect(api.get).toHaveBeenCalledWith("/compliance/os", expect.objectContaining({ params: { days: 30 } }));
});

test("picking an agent narrows the controls, filters work, and the PDF carries the agent", async () => {
  ui("/app/compliance/os?agent=fin-pc-01");
  expect(await screen.findByText("Controls — fin-pc-01")).toBeInTheDocument();
  expect(screen.queryByRole("table", { name: "OS compliance per agent" })).not.toBeInTheDocument();
  let rows = within(screen.getByRole("table", { name: "OS benchmark controls" })).getAllByRole("row").slice(1);
  expect(rows).toHaveLength(3);
  fireEvent.change(screen.getByLabelText("Result"), { target: { value: "unknown" } });
  await waitFor(() => expect(within(screen.getByRole("table", { name: "OS benchmark controls" })).getAllByRole("row").slice(1)).toHaveLength(1));
  expect(screen.getByText(/auditpol.exe not found/)).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Result"), { target: { value: "" } });
  fireEvent.change(screen.getByLabelText("Search controls"), { target: { value: "public" } });
  await waitFor(() => { rows = within(screen.getByRole("table", { name: "OS benchmark controls" })).getAllByRole("row").slice(1); expect(rows).toHaveLength(1); });
  fireEvent.click(screen.getByText("Download PDF"));
  await waitFor(() => expect(downloadFile).toHaveBeenCalledWith("/compliance/os/report.pdf", "guardlynx-os-compliance-fin-pc-01.pdf", { agent: "fin-pc-01", days: 30 }));
  expect(screen.getByRole("link", { name: "Schedule" })).toHaveAttribute("href", "/app/policies");
});

test("an empty fleet and an unjudged fleet say what to do", async () => {
  api.get.mockResolvedValueOnce({ data: { data: { ...REPORT, summary: { ...REPORT.summary, agents: 0, judged: 0 }, by_os: [], agents: [], failed_controls: [], trend: [] } } });
  const { unmount } = ui();
  expect(await screen.findByText(/No agents enrolled/)).toBeInTheDocument();
  unmount();
  api.get.mockResolvedValueOnce({ data: { data: { ...REPORT, by_os: [], agents: [REPORT.agents[2]], failed_controls: [], trend: [] } } });
  ui();
  expect(await screen.findByText(/No agent has been judged yet/)).toBeInTheDocument();
});
