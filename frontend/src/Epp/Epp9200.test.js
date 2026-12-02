/* v9.20.0 - Endpoint protection UI. What must hold: nothing is sent before Save / Apply, letting the agents act asks
   first in the page (never window.confirm), Cancel puts the form back, and a server refusal is shown in the page. */
import React from "react";
import { render, screen, fireEvent, within, waitFor } from "@testing-library/react";
import "@testing-library/jest-dom";
import { MemoryRouter } from "react-router-dom";

import api from "../api/api";
import { NAV_ITEMS } from "../Sidebar/navConfig";
import { FALLBACK } from "../hooks/useCan";
import Detections, { MitigateDialog } from "./Detections";
import Exclusions from "./Exclusions";
import Overview from "./Overview";
import Policies from "./Policies";
import Rules from "./Rules";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), patch: jest.fn(), delete: jest.fn() } }));
jest.mock("recharts", () => { const P = ({ children }) => <div>{children}</div>; return { ResponsiveContainer: P, BarChart: P, Bar: () => null, XAxis: () => null, YAxis: () => null, Tooltip: () => null, CartesianGrid: () => null }; });
jest.mock("../components/Drawer/Drawer", () => ({ __esModule: true, default: ({ children, title }) => <div role="dialog" aria-label={title}>{children}</div> }));

const ok = (data, message = "Saved") => Promise.resolve({ data: { data, message } });
const REASON = (status, detail) => ({ response: { status, data: { detail } } });
const SET = { scan: { enabled: true, action: "quarantine", max_mb: 32 }, heuristic: { enabled: true, threshold: 70 },
  ransomware: { enabled: true, action: "kill", files: 30, seconds: 30, canaries: false, isolate_minutes: 240 } };
const POLS = (over = {}) => ({ can_edit: true, yara_on_server: true, groups: [{ id: 3, name: "Finance servers", machines: 4 }, { id: 4, name: "HR", machines: 9 }],
  policies: [{ id: 1, name: "Default", is_default: true, mode: "off", settings: SET, group_ids: [], version: 1, machines: 9 },
    { id: 2, name: "Servers", is_default: false, mode: "audit", settings: SET, group_ids: [3], version: 4, machines: 4, updated_by: "anita", ...over }] });
const DET = (id, over = {}) => ({ id, agent_name: "fin-app-07", timestamp: "2026-11-25T12:00:00+00:00", engine: "pattern", rule_id: "RULE-2", rule_name: "Cradle", severity: "high", score: 100,
  action: "detected", file_path: "/tmp/x.ps1", file_name: "x.ps1", file_sha256: "c".repeat(64), status: "new", owner: null, ...over });
beforeEach(() => { jest.clearAllMocks(); });

test("the menu has Endpoint protection under XDR, and an older role gets it from Response actions", () => {
  expect(NAV_ITEMS["xdr-protect"]).toMatchObject({ label: "Endpoint protection", path: "/app/xdr/protection" });
  expect(NAV_ITEMS.xdr.children).toContain("xdr-protect");
  expect(FALLBACK["xdr-protect"]).toBe("response");
});

describe("Policies", () => {
  const open = async (over) => { api.get.mockImplementation((u) => (u.includes("audit-preview") ? ok({ days: 14, machines: 4, would_have_acted: 9, false_positives: 1 }) : ok(POLS(over))));
    render(<Policies />); fireEvent.click(await screen.findByRole("button", { name: /^Servers/ })); };

  test("Save is off until something changes; Cancel puts it back; nothing is sent meanwhile", async () => {
    await open();
    const save = screen.getByRole("button", { name: "Save and send to agents" });
    expect(save).toBeDisabled();
    expect(screen.getByTestId("mode-hint")).toHaveTextContent("Nothing is ever stopped");
    expect(screen.getByLabelText("When a rule matches")).toBeDisabled();           // Audit: the action cannot be chosen, it is report only
    fireEvent.change(screen.getByLabelText("Largest file in MB"), { target: { value: "64" } });
    expect(save).toBeEnabled();
    expect(screen.getByText(/Nothing is sent to the agents until you save/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.getByLabelText("Largest file in MB")).toHaveValue(32);
    expect(save).toBeDisabled();
    expect(api.put).not.toHaveBeenCalled();
  });

  test("a harmless change saves at once; switching to Protect asks first, in the page", async () => {
    const spy = jest.spyOn(window, "confirm");
    await open();
    api.put.mockReturnValue(ok(POLS().policies[1], "Saved as version 5. It is being sent to the agents."));
    fireEvent.change(screen.getByLabelText("Largest file in MB"), { target: { value: "64" } });
    fireEvent.click(screen.getByRole("button", { name: "Save and send to agents" }));
    await waitFor(() => expect(api.put).toHaveBeenCalledTimes(1));
    expect(api.put.mock.calls[0][0]).toBe("/epp/policies/2");
    expect(api.put.mock.calls[0][1]).toMatchObject({ name: "Servers", mode: "audit", group_ids: [3], settings: { scan: { max_mb: 64 } } });
    expect(await screen.findByText(/Saved as version 5/)).toBeInTheDocument();

    fireEvent.click(within(screen.getByRole("group", { name: "Mode" })).getByRole("button", { name: "Protect" }));
    fireEvent.click(screen.getByRole("button", { name: "Save and send to agents" }));
    const dlg = await screen.findByRole("dialog", { name: "Let the agents act by themselves?" });
    expect(api.put).toHaveBeenCalledTimes(1);                                       // not sent yet
    expect(dlg).toHaveTextContent("4 machines");
    expect(dlg).toHaveTextContent("quarantine files");
    expect(dlg).toHaveTextContent(/only reported 9 detections it would have acted on; 1 of them was marked as false positive/);
    fireEvent.click(within(dlg).getByRole("button", { name: "Cancel" }));
    expect(api.put).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole("button", { name: "Save and send to agents" }));
    fireEvent.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Yes, save and send" }));
    await waitFor(() => expect(api.put).toHaveBeenCalledTimes(2));
    expect(api.put.mock.calls[1][1].mode).toBe("protect");
    expect(spy).not.toHaveBeenCalled();
    spy.mockRestore();
  });

  test("a user without the write right can look but not change", async () => {
    api.get.mockReturnValue(ok({ ...POLS(), can_edit: false }));
    render(<Policies />);
    await screen.findByRole("button", { name: /^Servers/ });
    expect(screen.queryByRole("button", { name: "Save and send to agents" })).toBeNull();
    expect(screen.queryByRole("button", { name: "New policy" })).toBeNull();
    expect(within(screen.getByRole("group", { name: "Mode" })).getByRole("button", { name: "Protect" })).toBeDisabled();
  });

  test("a server refusal on save is shown in the page", async () => {
    await open();
    api.put.mockRejectedValueOnce(REASON(409, "a group is already in the policy 'Workstations'; a group can have one policy"));
    fireEvent.change(screen.getByLabelText("Largest file in MB"), { target: { value: "8" } });
    fireEvent.click(screen.getByRole("button", { name: "Save and send to agents" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("a group can have one policy");
  });
});

describe("Mitigate", () => {
  test("only what fits is offered; isolate is not pre-ticked for an ordinary file; Apply sends the ticked actions and shows each result", async () => {
    const onDone = jest.fn();
    render(<MitigateDialog list={[DET(7)]} onClose={() => {}} onDone={onDone} />);
    expect(screen.getByLabelText("Kill the process")).toBeChecked();
    expect(screen.getByLabelText("Quarantine the file")).toBeChecked();
    expect(screen.getByLabelText("Add the hash to the blocklist")).not.toBeChecked();
    expect(screen.getByLabelText("Isolate the machine")).not.toBeChecked();
    expect(api.post).not.toHaveBeenCalled();
    fireEvent.click(screen.getByLabelText("Kill the process"));
    fireEvent.click(screen.getByLabelText("Add the hash to the blocklist"));
    fireEvent.change(screen.getByLabelText("Reason"), { target: { value: "confirmed" } });
    api.post.mockReturnValue(ok({ results: [{ id: 7, agent_name: "fin-app-07", results: [{ action: "quarantine", ok: true, text: "quarantined x.ps1" }, { action: "blocklist", ok: false, text: "this detection has no file hash" }] }], done: 1, failed: 1 }, "1 action(s) done, 1 failed"));
    fireEvent.click(screen.getByRole("button", { name: "Apply the ticked actions" }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/epp/mitigate", { ids: [7], actions: ["quarantine", "blocklist", "resolve"], reason: "confirmed", isolate_minutes: 240 }, expect.anything()));
    const res = await screen.findByTestId("mitigate-result");
    expect(res).toHaveTextContent("done quarantined x.ps1");
    expect(res).toHaveTextContent("failed this detection has no file hash");          // a failed step is said, not hidden
    fireEvent.click(screen.getByRole("button", { name: "Close" }));
    expect(onDone).toHaveBeenCalledWith("1 action(s) done, 1 failed");
  });

  test("ransomware pre-ticks isolate with its release time; a detection without a file cannot be quarantined; no tick, no call", async () => {
    render(<MitigateDialog list={[DET(9, { engine: "ransomware", file_path: null, file_sha256: null, process_pid: null, action: "killed" })]} onClose={() => {}} onDone={() => {}} />);
    expect(screen.getByLabelText("Isolate the machine")).toBeChecked();
    expect(screen.getByLabelText("Release after")).toHaveValue("240");
    expect(screen.getByLabelText("Quarantine the file")).toBeDisabled();
    expect(screen.getByLabelText("Add the hash to the blocklist")).toBeDisabled();
    expect(screen.getByLabelText("Kill the process")).toBeDisabled();
    fireEvent.click(screen.getByLabelText("Isolate the machine"));
    fireEvent.click(screen.getByLabelText("Mark as resolved"));
    fireEvent.click(screen.getByRole("button", { name: "Apply the ticked actions" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Tick at least one action");
    expect(api.post).not.toHaveBeenCalled();
  });
});

describe("Detections", () => {
  test("filters go to the server; ticking rows shows the bulk bar; bulk false positive is one call", async () => {
    api.get.mockReturnValue(ok({ detections: [DET(1), DET(2, { rule_name: "Other", severity: "critical" })], count: 2 }));
    api.patch.mockReturnValue(ok({ updated: 2, detections: [] }, "2 detection(s) updated"));
    render(<MemoryRouter><Detections canEdit openId={null} onOpen={() => {}} /></MemoryRouter>);
    await screen.findByText("Other");
    expect(api.get.mock.calls[0][1].params).toEqual({ status: "open", limit: 200 });
    fireEvent.change(screen.getByLabelText("Severity"), { target: { value: "critical" } });
    await waitFor(() => expect(api.get.mock.calls.at(-1)[1].params).toEqual({ status: "open", severity: "critical", limit: 200 }));
    expect(screen.queryByTestId("bulk-bar")).toBeNull();
    fireEvent.click(screen.getByLabelText("Select all"));
    expect(within(screen.getByTestId("bulk-bar")).getByText("2 selected")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Mark false positive" }));
    await waitFor(() => expect(api.patch).toHaveBeenCalledWith("/epp/detections", { ids: [1, 2], status: "false_positive" }, expect.anything()));
    expect(await screen.findByText(/Add an exclusion so they are not reported again/)).toBeInTheDocument();
  });

  test("a read-only user gets no tick boxes and no Mitigate", async () => {
    api.get.mockReturnValue(ok({ detections: [DET(1)], count: 1 }));
    render(<MemoryRouter><Detections canEdit={false} openId={null} onOpen={() => {}} /></MemoryRouter>);
    await screen.findByText("Cradle");
    expect(screen.queryByRole("button", { name: /Mitigate/ })).toBeNull();
    expect(screen.queryByLabelText("Select all")).toBeNull();
  });
});

describe("Rules, exclusions, overview", () => {
  const RULES = { can_edit: true, yara_on_server: false, rules: [{ id: 1, name: "EICAR test file", kind: "pattern", severity: 3, body: "{}", enabled: true, builtin: true, source: "Built-in", hits: 4, false_positives: 3 },
    { id: 9, name: "Mine", kind: "yara", severity: 5, body: "rule A { condition: true }", enabled: true, builtin: false, source: "Yours", created_by: "ravi", hits: 0, false_positives: 0 }] };
  const wire = () => api.get.mockImplementation((u) => (u === "/epp/rules" ? ok(RULES) : ok({ hashes: [], from_feeds: 12, can_edit: true })));

  test("a rule is checked before it is saved; deleting asks in the row; built-in rules cannot be deleted", async () => {
    wire();
    render(<Rules />);
    await screen.findByText("EICAR test file");
    expect(screen.getByText("3 of 4")).toBeInTheDocument();                          // false positives of a rule are shown
    expect(screen.getByText(/YARA is not installed on the RADIS server/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Delete EICAR test file" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Delete Mine" }));
    expect(api.delete).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("button", { name: "Apply delete" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Add a rule" }));
    const dlg = await screen.findByRole("dialog", { name: "Add a rule" });
    api.post.mockReturnValueOnce(ok({ valid: false, error: "string 1: a text of fewer than 3 characters would match almost every file" }));
    fireEvent.click(within(dlg).getByRole("button", { name: "Check and test" }));
    expect(await within(dlg).findByTestId("rule-test")).toHaveTextContent("Not valid: string 1");
    expect(within(dlg).getByRole("button", { name: "Save" })).toBeDisabled();        // no name yet
    fireEvent.change(within(dlg).getByLabelText("Rule name"), { target: { value: "New one" } });
    api.post.mockRejectedValueOnce(REASON(400, "the rule is not valid JSON"));
    fireEvent.click(within(dlg).getByRole("button", { name: "Save" }));
    expect(await within(dlg).findByText(/the rule is not valid JSON/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: /Hash blocklist/ }));
    expect(screen.getByText(/12 malicious file hashes of your threat-intelligence feeds/)).toBeInTheDocument();
  });

  test("an exclusion the server refuses is explained in the dialog", async () => {
    api.get.mockImplementation((u) => (u === "/epp/exclusions" ? ok({ exclusions: [], can_edit: true }) : ok(POLS())));
    api.post.mockRejectedValueOnce(REASON(400, "refused: every user can write to this folder, so malware could hide there."));
    render(<Exclusions />);
    fireEvent.click(await screen.findByRole("button", { name: "Add an exclusion" }));
    const dlg = screen.getByRole("dialog");
    expect(within(dlg).getByRole("button", { name: "Add" })).toBeDisabled();         // a value and a reason are required
    fireEvent.change(within(dlg).getByLabelText("Value"), { target: { value: "/tmp" } });
    fireEvent.change(within(dlg).getByLabelText("Reason"), { target: { value: "noise" } });
    fireEvent.click(within(dlg).getByRole("button", { name: "Add" }));
    expect(await within(dlg).findByRole("alert")).toHaveTextContent("malware could hide there");
    expect(api.post).toHaveBeenCalledWith("/epp/exclusions", { kind: "path", value: "/tmp", reason: "noise", policy_id: null, expires_days: 90 }, expect.anything());
  });

  test("the overview says plainly when protection is off, and shows the server's numbers", async () => {
    const OV = { days: 14, total: 0, auto_handled: 0, open: 0, open_critical: 0, oldest_open: null, mean_seconds_to_respond: null, responded: 0, per_day: [], by_engine: [], by_machine: [], coverage: { off: 5 }, machines: 5 };
    api.get.mockImplementation((u) => (u === "/epp/overview" ? ok(OV) : ok({ detections: [], count: 0 })));
    const onGo = jest.fn();
    const { unmount } = render(<Overview onGo={onGo} onOpen={() => {}} />);
    expect(await screen.findByTestId("epp-all-off")).toHaveTextContent("Endpoint protection is switched off");
    fireEvent.click(screen.getByRole("button", { name: "Open Policies" }));
    expect(onGo).toHaveBeenCalledWith("policies");
    unmount();
    api.get.mockImplementation((u) => (u === "/epp/overview" ? ok({ ...OV, total: 8, auto_handled: 6, open: 2, open_critical: 1, mean_seconds_to_respond: 240, responded: 7, coverage: { protect: 3, audit: 1, off: 1 },
      by_engine: [{ engine: "pattern", count: 5 }], per_day: [{ day: "2026-11-25", critical: 1, high: 0, medium: 0, low: 0 }] }) : ok({ detections: [DET(1)], count: 1 })));
    render(<Overview onGo={onGo} onOpen={() => {}} />);
    expect(await screen.findByText("of 8 detections · 75% without a person")).toBeInTheDocument();
    expect(screen.queryByTestId("epp-all-off")).toBeNull();
    expect(screen.getByText("4 min")).toBeInTheDocument();
    expect(screen.getByRole("img", { name: "60% of machines in Protect mode" })).toBeInTheDocument();
  });
});
