/* Remove agent (v9.2.1): admin-only button, in-page confirm with the two options, DELETE with the right
 * query, report shown, Done refreshes; the manual-uninstall hint for offline agents. */
import React from "react";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";

const mockRole = { v: "admin" };
jest.mock("../../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), delete: jest.fn() } }));
jest.mock("../../hooks/useMe", () => ({ __esModule: true, default: () => ({ role: mockRole.v }) }));

import api from "../../api/api";
import RemoveAgentButton from "./RemoveAgent";

beforeEach(() => { jest.clearAllMocks(); mockRole.v = "admin"; });

test("analysts do not see the button", () => {
  mockRole.v = "analyst";
  const { container } = render(<RemoveAgentButton agent={{ name: "hrms", status: "online" }} />);
  expect(container).toBeEmptyDOMElement();
});

test("confirm, options, request and report", async () => {
  api.delete.mockResolvedValue({ data: { data: {
    agent_name: "hrms", uninstall: { ok: true, detail: "uninstaller started on the machine (/etc/sentinel-agent/uninstall.sh)" },
    access: { broker: "deleted", enrollments_revoked: 1 }, deleted: { agents: 1, patch_inventory: 1 }, kept_history: ["process_events"] } } });
  const onRemoved = jest.fn();
  render(<RemoveAgentButton agent={{ name: "hrms", status: "online" }} onRemoved={onRemoved} />);
  fireEvent.click(screen.getByRole("button", { name: /remove/i }));
  expect(screen.getByRole("alertdialog")).toHaveTextContent("Remove hrms from RADIS?");
  expect(screen.queryByText(/UNINSTALL\.md/)).toBeNull();                   // online + uninstall ticked: no manual hint
  fireEvent.click(screen.getByLabelText(/delete its event and metric history/i));
  fireEvent.click(screen.getByRole("button", { name: "Remove agent" }));
  await waitFor(() => expect(api.delete).toHaveBeenCalledTimes(1));
  expect(api.delete.mock.calls[0][0]).toBe("/agents/hrms");
  expect(api.delete.mock.calls[0][1].params).toEqual({ uninstall: true, purge_history: true, keep_config: false, force: false });
  expect(await screen.findByRole("status")).toHaveTextContent("hrms removed");
  expect(screen.getByRole("status")).toHaveTextContent("patch_inventory (1)");
  expect(screen.getByRole("status")).toHaveTextContent("History kept in 1 event");
  fireEvent.click(screen.getByRole("button", { name: "Done" }));
  expect(onRemoved).toHaveBeenCalledWith("hrms");
});

test("offline agent shows the manual uninstall hint and Cancel closes", () => {
  render(<RemoveAgentButton agent={{ name: "old", status: "offline" }} />);
  fireEvent.click(screen.getByRole("button", { name: /remove/i }));
  expect(screen.getByText(/UNINSTALL\.md/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(screen.queryByRole("alertdialog")).toBeNull();
  expect(api.delete).not.toHaveBeenCalled();
});

test("offline machine: pending state with Remove now / Keep the agent", async () => {
  api.delete.mockResolvedValueOnce({ data: { data: { agent_name: "old", pending: true, uninstall: { ok: false, kind: "offline", detail: "no answer (offline)" } } } });
  render(<RemoveAgentButton agent={{ name: "old", status: "offline" }} />);
  fireEvent.click(screen.getByRole("button", { name: /remove/i }));
  fireEvent.click(screen.getByRole("button", { name: "Remove agent" }));
  expect(await screen.findByText(/Removal pending/)).toBeInTheDocument();
  expect(screen.getByText(/Last attempt: no answer/)).toBeInTheDocument();
  api.delete.mockResolvedValueOnce({ data: { data: { agent_name: "old", pending: false, deleted: { agents: 1 }, access: { broker: "deleted", enrollments_revoked: 0 } } } });
  fireEvent.click(screen.getByRole("button", { name: /Remove now/ }));
  await waitFor(() => expect(api.delete.mock.calls[1][1].params).toEqual({ uninstall: false, purge_history: false, keep_config: false, force: true }));
  expect(await screen.findByText(/old removed/)).toBeInTheDocument();
});

test("an agent already pending shows Keep the agent → cancel request", async () => {
  api.delete.mockResolvedValue({ data: { status: "success" } });
  const onRemoved = jest.fn();
  render(<RemoveAgentButton agent={{ name: "p1", status: "offline", decommission: { state: "pending", detail: "no answer" } }} onRemoved={onRemoved} />);
  fireEvent.click(screen.getByRole("button", { name: "Keep the agent" }));
  await waitFor(() => expect(api.delete).toHaveBeenCalledWith("/agents/p1/removal", expect.anything()));
  await waitFor(() => expect(onRemoved).toHaveBeenCalledWith("p1", { cancelled: true }));
});

test("v9.3.5: uninstaller started -> Uninstalling, not removed yet", async () => {
  api.delete.mockResolvedValueOnce({ data: { data: { agent_name: "web1", pending: true, verifying: true,
    uninstall: { ok: true, detail: "uninstaller started on the machine (/etc/sentinel-agent/uninstall.sh)" } } } });
  render(<RemoveAgentButton agent={{ name: "web1", status: "online" }} />);
  fireEvent.click(screen.getByRole("button", { name: /remove/i }));
  fireEvent.click(screen.getByRole("button", { name: "Remove agent" }));
  expect(await screen.findByText(/Uninstalling/)).toBeInTheDocument();
  expect(screen.getByText(/once it has stopped answering/)).toBeInTheDocument();
  expect(screen.queryByText(/web1 removed/)).toBeNull();
});

test("v9.3.5: still running after the uninstaller -> needs you, with the upgrade hint", () => {
  render(<RemoveAgentButton agent={{ name: "w2", status: "online",
    decommission: { state: "manual", kind: "still_running", detail: "the uninstaller was started but the agent (version 9.2.1) is still running" } }} />);
  expect(screen.getByText(/Removal needs you/)).toBeInTheDocument();
  expect(screen.getByText(/Upgrade the agent and press Remove again/)).toBeInTheDocument();
});
