/** Compliance page v8.8: evidence-based controls, per-agent results, manual attestation, posture. */
import React from "react";
import { MemoryRouter } from "react-router-dom";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";

import CompliancePage from "./CompliancePage";
import { collectGaps, postureFacts, verdictLabel, sortControls } from "./complianceFormat";
import api from "../api/api";

jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), delete: jest.fn() },
}));
jest.mock("recharts", () => {
  const Stub = ({ children }) => <div>{children}</div>;
  return { BarChart: Stub, Bar: Stub, XAxis: Stub, YAxis: Stub, Tooltip: Stub, Legend: Stub, ResponsiveContainer: Stub, CartesianGrid: Stub };
});

const FW = {
  control_id: "RBI-CSF-04-FIREWALL", source_code: "RBI-CSF-2016", category: "Network security", severity: "high",
  title: "Host firewall enabled on every endpoint", requirement: "The host firewall is on.", origin_clause: "RBI CSF 2016, Annex 1 §4",
  verdict: "partial", verdict_reason: "1 of 2 agents meet the requirement; 1 fail.", automation: "automated",
  evidence_sources: ["agent posture: Windows Firewall profiles"],
  evidence: [{ type: "live_observation", label: "Host firewall — per agent", value: "1 pass · 1 fail · 0 no data", status: "fail", observed_at: "2026-10-30T10:00:00Z" }],
  agent_results: [{ agent: "fin-pc-01", status: "fail", detail: "Domain=on, Private=on, Public=OFF", observed_at: "2026-10-30T10:00:00Z" },
                  { agent: "web-01", status: "pass", detail: "firewalld running", observed_at: "2026-10-30T09:00:00Z" }],
  coverage_gaps: ["1 agent(s) have not sent a posture report in 7 days: hr-pc-02 — deploy agent v8.8 (posture collector) and keep it online."],
  assets_in_scope: 2, assets_compliant: 1, last_assessed_at: "2026-10-30T10:01:00Z",
};
const BCP = {
  control_id: "RBI-ITGOV-BCP", source_code: "RBI-ITGOV-2023", category: "Resilience", severity: "critical",
  title: "Business continuity, backups and DR drills", requirement: "Backups are restore-tested.", origin_clause: "Chapter V",
  verdict: "manual", verdict_reason: "Manual — attach evidence.", automation: "manual", evidence: [], agent_results: [],
  coverage_gaps: ["No current attestation. Attach: Backup job report"],
};
const DASH = {
  overview: { assets: { total: 3, managed: 3, unmanaged: 0 }, os_n1: { total: 0, compliant: 0, eos: 0, sla_breached: 0, percent: null },
    db_n1: { total: 0, compliant: 0, eos: 0, sla_breached: 0, percent: null },
    controls: { total: 2, passing: 0, partial: 1, failing: 0, not_assessed: 0, manual: 1, automated: 1, percent: 0 },
    deviations: { open: 1, new: 1, closed: 0, reopened: 0 }, critical_alerts: { security_24h: 0, compliance_open: 0 } },
  inventory: { by_class: [], by_owner: [], by_discovery: [], unmanaged: [], agents: { total: 3, active: 2 } },
  patching_os: { families: [], items: [] }, patching_db: { families: [], items: [] },
  sources: [{ code: "RBI-CSF-2016", name: "RBI CSF", kind: "framework", issuer: "RBI", sync_status: "builtin",
    verdicts: { pass: 0, partial: 1, fail: 0, not_assessed: 0, manual: 0, total: 1, pass_percent: 0 } }],
  controls: [FW, BCP], deviations: { items: [], summary: {}, routing_rules: [] },
  dataflow: { stages: [], rule_sources: [] }, scheduled_reports: [], sample_mode: false, evaluation: { status: "ok" },
};
const POSTURE = [
  { agent_name: "fin-pc-01", host_name: "FIN-PC-01", status: "active", collected_at: "2026-10-30T10:00:00Z", errors: {},
    posture: { os: { name: "Windows 11 Pro", build: "22631.4317" }, antivirus: { protected: true, products: [{ name: "Microsoft Defender Antivirus", enabled: true }] },
      firewall: { enabled: false }, disk_encryption: { system_volume_encrypted: true }, patching: { patch_age_days: 15 },
      admins: { non_builtin_users: ["FIN-PC-01\\priya"] } } },
  { agent_name: "hr-pc-02", host_name: "HR-PC-02", status: "disconnected", posture: null, errors: {} },
];

beforeEach(() => {
  jest.clearAllMocks();
  api.get.mockImplementation((url) => Promise.resolve({ data: { data:
    url === "/compliance/dashboard" ? DASH : url === "/compliance/posture" ? POSTURE
      : url.endsWith("/attestations") ? [] : null } }));
});

const ui = () => render(<MemoryRouter><CompliancePage /></MemoryRouter>);

test("helpers", () => {
  expect(verdictLabel("not_assessed")).toBe("no data");
  expect(sortControls([BCP, FW]).map((c) => c.verdict)).toEqual(["partial", "manual"]);
  expect(collectGaps([FW, BCP]).map((g) => g.controls)).toEqual([["RBI-CSF-04-FIREWALL"]]);
  expect(postureFacts(POSTURE[0].posture)).toMatchObject({ firewall: "OFF", encryption: "encrypted", admins: 1, avOk: true });
});

test("shows per-agent evidence, coverage gaps and posture; no sample headline", async () => {
  ui();
  const detail = await screen.findByRole("region", { name: "Control RBI-CSF-04-FIREWALL" });
  expect(within(detail).getByText("Domain=on, Private=on, Public=OFF")).toBeInTheDocument();
  expect(within(detail).getByText(/hr-pc-02 — deploy agent v8.8/)).toBeInTheDocument();
  expect(within(detail).getByText(/Sources: agent posture/)).toBeInTheDocument();
  expect(screen.getByText(/No posture report — this agent needs v8.8/)).toBeInTheDocument();
  expect(screen.queryByText(/SAMPLE DATA/)).not.toBeInTheDocument();
  expect(screen.getByText(/No N \/ N-1 version catalogue/)).toBeInTheDocument();
});

test("manual control: attach evidence posts a multipart attestation with explicit Save/Cancel", async () => {
  api.post.mockResolvedValue({ data: { data: { id: 1 } } });
  ui();
  await screen.findByRole("region", { name: "Control RBI-CSF-04-FIREWALL" });
  fireEvent.click(screen.getByRole("button", { name: /Business continuity/ }));
  const detail = await screen.findByRole("region", { name: "Control RBI-ITGOV-BCP" });
  expect(within(detail).getAllByText("manual — attach evidence").length).toBeGreaterThan(0);
  fireEvent.click(within(detail).getByRole("button", { name: "Attach evidence" }));
  fireEvent.click(within(detail).getByRole("button", { name: "Cancel" }));
  expect(api.post).not.toHaveBeenCalled();
  fireEvent.click(within(detail).getByRole("button", { name: "Attach evidence" }));
  fireEvent.change(within(detail).getByLabelText("Statement"), { target: { value: "DR drill on 12 Oct, restore of core DB verified" } });
  fireEvent.change(within(detail).getByLabelText("Evidence date"), { target: { value: "2026-10-12" } });
  fireEvent.click(within(detail).getByRole("button", { name: "Save attestation" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/compliance/controls/RBI-ITGOV-BCP/attestations", expect.any(FormData), expect.anything()));
  const fd = api.post.mock.calls[0][1];
  expect(fd.get("statement")).toMatch(/DR drill/);
  expect(fd.get("evidence_date")).toBe("2026-10-12");
});

test("Evaluate now calls the engine", async () => {
  api.post.mockResolvedValue({ data: { data: { controls: { pass: 1, manual: 1 } } } });
  ui();
  await screen.findByRole("region", { name: "Control RBI-CSF-04-FIREWALL" });
  fireEvent.click(screen.getByRole("button", { name: "Evaluate now" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/compliance/evaluate", null, expect.anything()));
  expect(await screen.findByText(/Evaluated 2 controls/)).toBeInTheDocument();
});

test("an attested manual control reads 'manual — attested', never pass", () => {
  const attested = { ...BCP, evidence: [{ type: "attestation", label: "Attested by ciso@bank.in", value: "DR drill", status: "info" }] };
  expect(verdictLabel("manual", attested)).toBe("manual — attested");
  expect(verdictLabel("manual", BCP)).toBe("manual — attach evidence");
});
