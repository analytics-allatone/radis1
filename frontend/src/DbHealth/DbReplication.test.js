/**
 * v9.1 Primary / DR: the Replication page lists pairs with role / lag / gap, the add form has
 * explicit Save / Cancel, delete confirms in the page; the DbHealth Replication view and the badge.
 *
 *   CI=true npm test -- --watchAll=false src/DbHealth/DbReplication
 */
import React from "react";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

import api from "../api/api";
import DbReplicationPage from "./DbReplicationPage";
import DbReplication, { fmtLag } from "./DbReplication";
import ReplicationBadge from "./ReplicationBadge";

jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), patch: jest.fn(), delete: jest.fn() },
  logout: jest.fn(),
}));
jest.mock("recharts", () => {
  const Box = ({ children }) => <div>{children}</div>;
  const Nil = () => null;
  return { ResponsiveContainer: Box, AreaChart: Box, LineChart: Box, Area: Nil, Line: Nil, XAxis: Nil, YAxis: Nil,
    Tooltip: Nil, CartesianGrid: Nil, Legend: Nil };
});

const ok = (data) => Promise.resolve({ data: { status: "success", message: "ok", data } });

const PAIR = {
  id: 3, name: "ERP ↔ DR", engine: "oracle", primary_agent: "db-prim", primary_service: "PRODCDB", standby_agent: "db-dr", standby_service: "PRODCDB_DR",
  lag_warn_s: 60, lag_crit_s: 300, enabled: true, state: "crit", lag_s: 420,
  reasons: ["apply lag 420 s ≥ 300 s", "standby: archive / GTID gap — thread 1: sequences 1021–1023"],
  primary: { agent_name: "db-prim", service_name: "PRODCDB", role: "primary", health: "ok", apply_lag_s: null, transport_lag_s: null, gap: false,
    apply_running: null, transport_running: true, errors: [], detail: { mode: { protection_mode: "MAXIMUM PERFORMANCE", open_mode: "READ WRITE" }, peers: [{ name: "PRODCDB_DR", state: "VALID" }] },
    last_sample: "2026-11-04T10:00:00+00:00", age_s: 30, stale: false },
  standby: { agent_name: "db-dr", service_name: "PRODCDB_DR", role: "standby", health: "broken", apply_lag_s: 420, transport_lag_s: 2, gap: true,
    apply_running: true, transport_running: true, errors: [], detail: { mode: { mrp_status: "WAIT_FOR_GAP", open_mode: "READ ONLY WITH APPLY" }, gap_detail: "thread 1: sequences 1021–1023", peers: [] },
    last_sample: "2026-11-04T10:00:10+00:00", age_s: 20, stale: false },
  current_primary: { agent_name: "db-prim", service_name: "PRODCDB" }, role_changes: [], last_role_change: null, last_switchover_status: "TO STANDBY",
};
const CANDS = [{ agent_name: "db-prim", service_name: "PRODCDB", engine: "oracle", role: "primary" },
  { agent_name: "db-dr", service_name: "PRODCDB_DR", engine: "oracle", role: "standby", apply_lag_s: 420 }];

beforeEach(() => jest.clearAllMocks());

test("fmtLag", () => {
  expect(fmtLag(null)).toBe("—"); expect(fmtLag(0.2)).toBe("200 ms"); expect(fmtLag(42)).toBe("42 s"); expect(fmtLag(900)).toBe("15 min"); expect(fmtLag(7200)).toBe("2.0 h");
});

test("Replication page: pair with roles, lag, gap and reasons; add form Save / Cancel; delete confirms in the page", async () => {
  api.get.mockImplementation((url) => {
    if (url === "/db/replication/pairs") return ok({ pairs: [PAIR] });
    if (url === "/db/replication/candidates") return ok({ instances: CANDS });
    if (url.endsWith("/history")) return ok({ primary: [], standby: [{ t: "2026-11-04T10:00:00+00:00", apply_lag_s: 420 }] });
    return ok({});
  });
  api.post.mockImplementation(() => ok({ ...PAIR, id: 4, name: "HR ↔ DR" }));
  render(<MemoryRouter><DbReplicationPage /></MemoryRouter>);
  const card = await screen.findByRole("region", { name: "DR pair ERP ↔ DR" });
  expect(within(card).getByText("broken / lagging")).toBeInTheDocument();
  expect(within(card).getByText(/apply lag 420 s ≥ 300 s/)).toBeInTheDocument();
  const standby = within(card).getByRole("article", { name: /Standby \/ DR \(configured\) PRODCDB_DR/ });
  expect(within(standby).getByText("standby")).toBeInTheDocument();
  expect(within(standby).getByText("7 min")).toBeInTheDocument();                 // apply lag
  expect(within(standby).getByText(/YES — thread 1: sequences 1021–1023/)).toBeInTheDocument();
  expect(within(standby).getByText("WAIT_FOR_GAP")).toBeInTheDocument();
  expect(within(card).getByText(/Last switchover status: TO STANDBY/)).toBeInTheDocument();

  fireEvent.click(screen.getByRole("button", { name: /Add DR pair/ }));
  const form = screen.getByRole("heading", { name: "Add a DR pair" }).closest("form");
  fireEvent.change(within(form).getByLabelText("Name"), { target: { value: "HR ↔ DR" } });
  fireEvent.change(within(form).getByLabelText("Engine"), { target: { value: "oracle" } });
  fireEvent.change(within(form).getByLabelText("primary instance"), { target: { value: "db-prim|PRODCDB" } });
  fireEvent.change(within(form).getByLabelText("standby instance"), { target: { value: "db-dr|PRODCDB_DR" } });
  expect(within(form).getByRole("button", { name: "Cancel" })).toBeInTheDocument();
  fireEvent.click(within(form).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/db/replication/pairs", expect.objectContaining({
    name: "HR ↔ DR", engine: "oracle", primary_agent: "db-prim", primary_service: "PRODCDB", standby_agent: "db-dr", standby_service: "PRODCDB_DR",
    lag_warn_s: 60, lag_crit_s: 300 }), expect.anything()));

  api.delete.mockImplementation(() => ok({ id: 3 }));
  fireEvent.click(within(card).getByRole("button", { name: /Delete/ }));
  expect(api.delete).not.toHaveBeenCalled();
  expect(screen.getByRole("alertdialog", { name: "Confirm delete" })).toHaveTextContent("Delete the pair ERP ↔ DR?");
  fireEvent.click(screen.getByRole("button", { name: "Yes, delete" }));
  await waitFor(() => expect(api.delete).toHaveBeenCalledWith("/db/replication/pairs/3", expect.anything()));
});

test("empty state says what to enable", async () => {
  api.get.mockImplementation((url) => ok(url === "/db/replication/pairs" ? { pairs: [] } : { instances: [] }));
  render(<MemoryRouter><DbReplicationPage /></MemoryRouter>);
  await screen.findByText(/Attach the database credential of the primary and of the standby/);
});

test("DbHealth → Replication view for one instance", async () => {
  api.get.mockImplementation((url) => {
    if (url === "/db/replication/instance") return ok({ instance: PAIR.standby, pairs: [PAIR], role_changes: [{ at: "2026-11-03T08:00:00+00:00", from: "primary", to: "standby" }] });
    if (url.endsWith("/history")) return ok({ primary: [], standby: [] });
    return ok({});
  });
  render(<MemoryRouter><DbReplication agent="db-dr" engine="oracle" service="PRODCDB_DR" /></MemoryRouter>);
  const me = await screen.findByRole("article", { name: /This instance PRODCDB_DR/ });
  expect(within(me).getByText("standby")).toBeInTheDocument();
  expect(screen.getByText(/Role changes \(7 days\): primary → standby/)).toBeInTheDocument();
  expect(api.get).toHaveBeenCalledWith("/db/replication/instance", expect.objectContaining({ params: expect.objectContaining({ agent_name: "db-dr", service_name: "PRODCDB_DR" }) }));
  await screen.findByRole("region", { name: "DR pair ERP ↔ DR" });
});

test("badge summarises the worst pair state", async () => {
  api.get.mockImplementation(() => ok({ pairs: 2, ok: 1, warn: 0, crit: 1, unknown: 0, disabled: 0, worst: "crit" }));
  render(<MemoryRouter><ReplicationBadge /></MemoryRouter>);
  const b = await screen.findByTestId("replication-badge");
  expect(b).toHaveTextContent("DR replication: 1 broken / lagging");
  expect(b).toHaveAttribute("href", "/app/db-replication");
});
