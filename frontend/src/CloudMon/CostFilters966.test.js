/** v9.6.6 — Cost delta report: filter by cloud account and service, yesterday vs the day before, and the
 *  exports / "Schedule report" carry the same filters. */
import React from "react";
import { MemoryRouter } from "react-router-dom";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";

import CostTab from "./CostTab";
import api from "../api/api";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), put: jest.fn() } }));
jest.mock("recharts", () => {
  const Box = ({ children }) => <div>{children}</div>;
  const Nil = () => null;
  return new Proxy({}, { get: (_, k) => (k === "__esModule" ? true : ["ResponsiveContainer", "BarChart", "LineChart", "AreaChart", "ComposedChart"].includes(k) ? Box : Nil) });
});

const ACCOUNTS = [{ id: 3, name: "TCIL_CLOUD", provider: "oci", enabled: true }, { id: 4, name: "ALLATONE_CLOUD", provider: "oci", enabled: true }];
const DELTA = { by: "service", kind: "month", bounds: { previous: ["2026-10-01", "2026-10-31"], current: ["2026-11-01", "2026-11-17"] }, currency: "INR",
  normalised: { current_factor: 1.76, previous_factor: 1 },
  totals: { previous: 100, current: 130, delta: 30, delta_pct: 30, increases: 30, increases_n: 1, decreases: 0, decreases_n: 0, new: 0, new_amount: 0, removed: 0 },
  lines: [{ key: "Database", account: "TCIL_CLOUD", previous: 100, current: 130, previous_raw: 100, current_raw: 74, delta: 30, delta_pct: 30, status: "changed", why: "usage-driven" }],
  filters: { account_id: null, account: null, services: [] } };

beforeEach(() => {
  jest.clearAllMocks();
  api.get.mockImplementation((url, cfg) => Promise.resolve({ data: { data:
    url === "/cloudmon/costs/delta" ? DELTA
      : url === "/cloudmon/costs/services" ? { services: cfg?.params?.account === "3" ? [{ service: "Database", amount: 1 }, { service: "Compute", amount: 1 }] : [{ service: "Database", amount: 2 }] }
        : url === "/cloudmon/costs/summary" ? { has_data: true, currency: "INR", accounts: [], categories: [], no_cost: [], idle: { stopped_with_volumes: [], unattached_volumes: [], low_cpu: [] }, total_mtd: 1, forecast: 1, total_last: 1 }
          : null } }));
});

const lastDelta = () => api.get.mock.calls.filter((c) => c[0] === "/cloudmon/costs/delta").pop()[1].params;

test("the report is narrowed to an account and a service, and exports and the schedule follow", async () => {
  render(<MemoryRouter><CostTab accounts={ACCOUNTS} openResource={() => {}} canManage /></MemoryRouter>);
  expect(await screen.findByText("Cost delta report")).toBeInTheDocument();
  await waitFor(() => expect(lastDelta()).toMatchObject({ period: "month", by: "service" }));
  expect(lastDelta().account).toBeUndefined();

  fireEvent.change(screen.getByLabelText("Cloud account"), { target: { value: "3" } });
  await waitFor(() => expect(lastDelta().account).toBe("3"));
  await screen.findByRole("option", { name: "Compute" });
  fireEvent.change(screen.getByLabelText("Service"), { target: { value: "Database" } });
  await waitFor(() => expect(lastDelta()).toMatchObject({ account: "3", service: "Database" }));
  fireEvent.change(screen.getByLabelText("Periods"), { target: { value: "1d" } });
  await waitFor(() => expect(lastDelta()).toMatchObject({ period: "1d", account: "3", service: "Database" }));

  expect(screen.getByRole("link", { name: /CSV/ })).toHaveAttribute("href", "/api/v1/cloudmon/costs/export.csv?period=1d&by=service&account=3&service=Database");
  expect(screen.getByRole("link", { name: /PDF/ })).toHaveAttribute("href", "/api/v1/cloudmon/costs/export.pdf?period=1d&by=service&account=3&service=Database");
  expect(screen.getByRole("link", { name: /Schedule report/ })).toHaveAttribute("href",
    "/app/policies?tab=reports&new=cloud_cost&by=service&cadence=daily&account=3&services=Database");

  // another account: its own services, the service choice is reset
  fireEvent.change(screen.getByLabelText("Cloud account"), { target: { value: "4" } });
  await waitFor(() => expect(lastDelta()).toMatchObject({ account: "4" }));
  expect(lastDelta().service).toBeUndefined();
});
