/* v9.19.0 - EDR UI: host isolation, file quarantine, threat hunting, storyline.
   Verifies the three invariants that matter: nothing destructive fires without the in-page confirm (no window.confirm),
   the confirm sends the right body, and a server refusal shows as an in-page error. */
import React from "react";
import { render, screen, fireEvent, within, waitFor } from "@testing-library/react";
import "@testing-library/jest-dom";
import { MemoryRouter, Route, Routes } from "react-router-dom";

import api from "../api/api";
import IsolateButton from "./IsolateButton";
import QuarantineButton from "./QuarantineButton";
import HuntPage from "./HuntPage";
import Storyline from "./Storyline";
import ContainmentPanel from "./ContainmentPanel";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), patch: jest.fn(), delete: jest.fn() } }));

const ok = (data, message = "Done") => Promise.resolve({ data: { data, message } });
// a rejection REASON (built lazily via mockRejectedValueOnce, so no unhandled rejection before a handler attaches)
const REASON = (status, detail) => ({ response: { status, data: { detail } } });
const NOTISO = { agent_name: "web-01", isolated: false, allow: [] };
const ISO = { agent_name: "web-01", isolated: true, allow: [], isolated_by: "admin", isolated_at: "2026-11-24T10:00:00+00:00", last_result: "ok" };

beforeEach(() => jest.clearAllMocks());

/* ───────────────────────── host isolation ───────────────────────── */
describe("IsolateButton", () => {
  test("isolate needs the in-page confirm and sends the machine + options; no window.confirm", async () => {
    const spy = jest.spyOn(window, "confirm");
    api.get.mockReturnValue(ok(NOTISO));           // isolationOf on mount
    api.post.mockReturnValue(ok({ ...NOTISO, isolated: true }, "isolated"));
    const onMsg = jest.fn();
    render(<IsolateButton agentName="web-01" onMsg={onMsg} />);
    await waitFor(() => expect(api.get).toHaveBeenCalledWith("/edr/isolation/web-01", expect.anything()));

    fireEvent.click(screen.getByRole("button", { name: /isolate machine/i }));
    const dialog = await screen.findByRole("dialog");
    expect(api.post).not.toHaveBeenCalled();        // opening the confirm did not act

    fireEvent.change(within(dialog).getByLabelText(/^reason$/i), { target: { value: "ransomware" } });
    fireEvent.change(within(dialog).getByLabelText(/also keep reachable/i), { target: { value: "10.0.0.5" } });
    fireEvent.change(within(dialog).getByLabelText(/release by itself after/i), { target: { value: "60" } });
    fireEvent.click(within(dialog).getByRole("button", { name: /isolate this machine/i }));

    await waitFor(() => expect(onMsg).toHaveBeenCalledWith("isolated"));
    expect(api.post).toHaveBeenCalledWith("/edr/isolate",
      { agent_name: "web-01", reason: "ransomware", allow: ["10.0.0.5"], auto_release_minutes: 60 }, expect.anything());
    expect(spy).not.toHaveBeenCalled();             // never the browser dialog (inert in artifacts/shells)
    expect(await screen.findByText(/Isolated/)).toBeInTheDocument();
    spy.mockRestore();
  });

  test("an isolated machine shows Release, which calls /edr/release", async () => {
    api.get.mockReturnValue(ok(ISO));
    api.post.mockReturnValue(ok({ ...ISO, isolated: false }, "released"));
    const onMsg = jest.fn();
    render(<IsolateButton agentName="web-01" onMsg={onMsg} />);
    const rel = await screen.findByRole("button", { name: /release/i });
    fireEvent.click(rel);
    await waitFor(() => expect(onMsg).toHaveBeenCalledWith("released"));
    expect(api.post).toHaveBeenCalledWith("/edr/release", { agent_name: "web-01", reason: "released from the console" }, expect.anything());
  });

  test("a server refusal is shown in the page, not thrown", async () => {
    api.get.mockReturnValue(ok(NOTISO));
    api.post.mockRejectedValueOnce(REASON(403, "you cannot isolate this machine"));
    render(<IsolateButton agentName="web-01" onMsg={jest.fn()} />);
    fireEvent.click(await screen.findByRole("button", { name: /isolate machine/i }));
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: /isolate this machine/i }));
    expect(await screen.findByText(/cannot isolate this machine/i)).toBeInTheDocument();
  });
});

/* ───────────────────────── file quarantine ───────────────────────── */
describe("QuarantineButton", () => {
  test("renders nothing without a path", () => {
    const { container } = render(<QuarantineButton agentName="web-01" onMsg={jest.fn()} />);
    expect(container).toBeEmptyDOMElement();
  });

  test("confirm sends path + hash check and reports a failed result in-page", async () => {
    api.post.mockReturnValueOnce(ok({ ok: false }, "that file is critical to the OS and was refused"));
    render(<QuarantineButton agentName="web-01" path="/tmp/evil.exe" sha256="ABCDEF" fromAlertId={7} onMsg={jest.fn()} />);
    fireEvent.click(screen.getByRole("button", { name: /quarantine/i }));
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: /quarantine this file/i }));
    expect(api.post).toHaveBeenCalledWith("/edr/quarantine",
      { agent_name: "web-01", path: "/tmp/evil.exe", reason: null, sha256: "ABCDEF", from_alert_id: 7 }, expect.anything());
    expect(await screen.findByText(/critical to the OS/i)).toBeInTheDocument();
  });

  test("a good quarantine closes and reports", async () => {
    api.post.mockReturnValueOnce(ok({ ok: true, file_name: "evil.exe" }, "quarantined evil.exe"));
    const onMsg = jest.fn();
    render(<QuarantineButton agentName="web-01" path="/tmp/evil.exe" onMsg={onMsg} />);
    fireEvent.click(screen.getByRole("button", { name: /quarantine/i }));
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: /quarantine this file/i }));
    await waitFor(() => expect(onMsg).toHaveBeenCalledWith("quarantined evil.exe"));
  });
});

/* ───────────────────────── threat hunting ───────────────────────── */
const CATALOG = [
  { id: "process", label: "Processes",
    fields: [{ name: "process_name", label: "Process name", type: "str", ops: [{ op: "eq", label: "is" }, { op: "contains", label: "contains" }, { op: "set", label: "is set" }] }],
    columns: ["timestamp", "agent_name", "process_name"] },
  { id: "file", label: "Files",
    fields: [{ name: "file_path", label: "Path", type: "str", ops: [{ op: "contains", label: "contains" }] }],
    columns: ["timestamp", "agent_name", "file_path"] },
];

describe("HuntPage", () => {
  test("builds a query from a condition and renders the result rows", async () => {
    api.get.mockReturnValue(ok({ sources: CATALOG, saved: [] }));                 // huntCatalog
    api.post.mockReturnValue(ok({ source: "process", columns: ["timestamp", "agent_name", "process_name"],
      rows: [{ id: 1, timestamp: "2026-11-24T10:00:00+00:00", agent_name: "web-01", process_name: "mimikatz.exe" }],
      count: 1, returned: 1, truncated: false }));
    render(<MemoryRouter><HuntPage /></MemoryRouter>);
    await screen.findByText("Processes");
    const field = await screen.findByLabelText("Field");
    fireEvent.change(field, { target: { value: "process_name" } });
    fireEvent.change(screen.getByLabelText("Operator"), { target: { value: "contains" } });
    fireEvent.change(screen.getByLabelText(/value/i), { target: { value: "mimikatz" } });
    fireEvent.click(screen.getByRole("button", { name: /^run/i }));

    await screen.findByText("mimikatz.exe");
    const body = api.post.mock.calls.find((c) => c[0] === "/edr/hunt")[1];
    expect(body.source).toBe("process");
    expect(body.conditions).toEqual([{ field: "process_name", op: "contains", value: "mimikatz" }]);
  });

  test("an injection string in a value is sent as data, not SQL, and returns nothing without error", async () => {
    api.get.mockReturnValue(ok({ sources: CATALOG, saved: [] }));
    api.post.mockReturnValue(ok({ source: "process", columns: ["timestamp", "agent_name", "process_name"], rows: [], count: 0, returned: 0, truncated: false }));
    render(<MemoryRouter><HuntPage /></MemoryRouter>);
    await screen.findByText("Processes");
    fireEvent.change(await screen.findByLabelText("Field"), { target: { value: "process_name" } });
    fireEvent.change(screen.getByLabelText("Operator"), { target: { value: "eq" } });
    fireEvent.change(screen.getByLabelText(/value/i), { target: { value: "' OR 1=1 --" } });
    fireEvent.click(screen.getByRole("button", { name: /^run/i }));
    await waitFor(() => expect(api.post).toHaveBeenCalled());
    const body = api.post.mock.calls.find((c) => c[0] === "/edr/hunt")[1];
    expect(body.conditions[0].value).toBe("' OR 1=1 --");   // passed verbatim as a value field
    expect(await screen.findByText(/no (matches|results)|nothing/i)).toBeInTheDocument();
  });
});

/* ───────────────────────── storyline ───────────────────────── */
const STORY = {
  alert: { id: 42, rule_id: "CRED-DUMP", category: "credential-access", severity: 5, agent_name: "web-01",
    entity: "mimikatz.exe (pid 1234)", detail: "LSASS access", technique: "T1003", first_seen: "2026-11-24T10:00:00+00:00",
    last_seen: "2026-11-24T10:05:00+00:00", status: "open", event_count: 3 },
  matched: { pid: 1234, names: ["mimikatz.exe"], found_process: true, process_count: 1 },
  tree: { parents: [{ pid: 10, name: "cmd.exe" }], process: { pid: 1234, name: "mimikatz.exe", executable: "C:\\t\\mimikatz.exe" }, children: [] },
  network: [], files: [], responses: [{ ts: "2026-11-24T10:06:00+00:00", kind: "isolate", actor: "admin", result: "ok", summary: "isolated", label: "isolate web-01" }],
  isolation: { isolated: true, last_result: "ok" }, quarantined: [],
  timeline: [{ ts: "2026-11-24T10:00:00+00:00", kind: "alert", text: "CRED-DUMP: LSASS access" }],
  window: { from: "2026-11-24T09:30:00+00:00", to: "2026-11-24T10:35:00+00:00" },
};

describe("Storyline", () => {
  const renderAt = (id) => render(
    <MemoryRouter initialEntries={[`/app/xdr/storyline/${id}`]}>
      <Routes><Route path="/app/xdr/storyline/:id" element={<Storyline />} /></Routes>
    </MemoryRouter>);

  test("loads the alert and shows the process, tree and response", async () => {
    api.get.mockReturnValue(ok(STORY));
    renderAt(42);
    await waitFor(() => expect(api.get).toHaveBeenCalledWith("/edr/storyline/42", expect.anything()));
    expect(await screen.findByRole("heading", { name: "CRED-DUMP" })).toBeInTheDocument();
    expect(screen.getAllByText(/mimikatz\.exe/).length).toBeGreaterThan(0);
    expect(screen.getByText(/cmd\.exe/)).toBeInTheDocument();           // parent in the tree
    expect(screen.getAllByText(/isolated/i).length).toBeGreaterThan(0); // isolation badge + response row
  });
});

/* ───────────────────────── containment panel ───────────────────────── */
describe("ContainmentPanel", () => {
  const FILE = { id: 5, agent_name: "web-01", original_path: "/tmp/evil.exe", file_name: "evil.exe", sha256: "ab".repeat(32), status: "quarantined", quarantined_by: "admin", quarantined_at: "2026-11-24T10:00:00+00:00" };
  const wire = () => api.get.mockImplementation((url) => (url === "/edr/isolation" ? ok({ isolated: [ISO], count: 1 }) : ok({ files: [FILE], count: 1 })));

  test("restore needs the in-row confirm and sends the overwrite choice", async () => {
    wire();
    api.post.mockReturnValue(ok({ ...FILE, status: "restored" }, "Restored to /tmp/evil.exe."));
    render(<ContainmentPanel />);
    fireEvent.click(await screen.findByRole("button", { name: "Restore evil.exe" }));
    expect(api.post).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.click(screen.getByRole("button", { name: "Apply restore of evil.exe" }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/edr/quarantine/5/restore", { overwrite: true }, expect.anything()));
    expect(await screen.findByText("Restored to /tmp/evil.exe.")).toBeInTheDocument();
  });

  test("release of an isolated machine, and a 403 hides the panel", async () => {
    wire();
    api.post.mockReturnValue(ok({ ...ISO, isolated: false }, "web-01 released"));
    const { unmount } = render(<ContainmentPanel />);
    fireEvent.click(await screen.findByRole("button", { name: "Release web-01" }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/edr/release", { agent_name: "web-01", reason: "released from the console" }, expect.anything()));
    unmount();
    api.get.mockImplementation(() => Promise.reject(REASON(403, "no")));
    const { container } = render(<ContainmentPanel />);
    await waitFor(() => expect(container).toBeEmptyDOMElement());
  });
});
