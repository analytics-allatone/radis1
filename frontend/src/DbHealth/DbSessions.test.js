/**
 * v9.5.1 DB health → Sessions: when the agent lost its inspector (agent restart), the page says why and
 * Start the inspector now restarts it, then reloads the sessions.
 */
import React from "react";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";

import DbSessions from "./DbSessions";
import api from "../api/api";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn() } }));
jest.mock("../Apm/ApmKill", () => ({ SessionActions: () => <span>actions</span> }));

const ok = (data, message = "ok") => Promise.resolve({ data: { status: "success", data, message } });
const LOST = { agent_name: "ARYANFOOD", service_name: "ALLATONE", source: "stored snapshot of the last 60 s (the agent could not read the database now)",
  error: "the agent has no running inspector for ALLATONE", hint: "The agent was restarted (an upgrade or a reboot) …", rows: [], restorable: true, engine: null };

beforeEach(() => jest.clearAllMocks());

test("offers Start the inspector now and reloads after it started", async () => {
  jest.useFakeTimers();
  api.get.mockReturnValueOnce(ok(LOST)).mockReturnValue(ok({ ...LOST, source: "agent (now)", error: null, hint: null, restorable: false,
    rows: [{ session_id: "12,345", user_name: "APP", state: "ACTIVE", elapsed_ms: 1200, statement: "SELECT 1 FROM dual", engine: "oracle" }] }));
  api.post.mockReturnValue(ok({ reachable: true, started: ["ALLATONE"], failed: [], running: [] }, "started ALLATONE"));
  render(<DbSessions agent="ARYANFOOD" engine="oracle" service="ALLATONE" />);
  expect(await screen.findByText("the agent has no running inspector for ALLATONE")).toBeInTheDocument();
  expect(screen.getByText(/The agent was restarted/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Start the inspector now" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/monitor-credentials/restore", { agent_name: "ARYANFOOD", service_name: "ALLATONE" }, expect.anything()));
  expect(await screen.findByRole("status")).toHaveTextContent("started ALLATONE");
  jest.advanceTimersByTime(3100);
  expect(await screen.findByText("SELECT 1 FROM dual")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Start the inspector now" })).not.toBeInTheDocument();
  jest.useRealTimers();
});

test("a failed start shows the agent's reason; other errors offer no button", async () => {
  api.get.mockReturnValueOnce(ok(LOST));
  api.post.mockReturnValue(ok({ reachable: true, started: [], failed: [{ service_name: "ALLATONE", reason: "boom" }], running: [] }, "ALLATONE: boom"));
  const { unmount } = render(<DbSessions agent="ARYANFOOD" engine="oracle" service="ALLATONE" />);
  fireEvent.click(await screen.findByRole("button", { name: "Start the inspector now" }));
  expect(await screen.findByRole("status")).toHaveTextContent("ALLATONE: boom");
  expect(screen.getByRole("status")).toHaveClass("dbs-bad");
  unmount();
  api.get.mockReturnValueOnce(ok({ ...LOST, error: "DPY-6005: cannot connect", restorable: false }));
  render(<DbSessions agent="ARYANFOOD" engine="oracle" service="ALLATONE" />);
  expect(await screen.findByText(/DPY-6005/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Start the inspector now" })).not.toBeInTheDocument();
});
