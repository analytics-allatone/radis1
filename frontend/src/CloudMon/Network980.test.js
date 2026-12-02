/** v9.8.0 - Cloud monitoring -> Network use: bytes in / out per account, the Internet part, peak, top instances. */
import React from "react";
import { render, screen, fireEvent, within } from "@testing-library/react";

import NetworkTab from "./NetworkTab";
import { fmtRate, TABS } from "./cloudmonFormat";
import api from "../api/api";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn() } }));
jest.mock("./CloudMonParts", () => ({
  Q: {}, errText: (e) => e.message, PALETTE: ["#2563eb"],
  Kpi: ({ title, value, sub }) => <div data-testid={`kpi-${title}`}>{title}: {value} <small>{sub}</small></div>,
  Empty: ({ children }) => <div>{children}</div>, SeriesChart: ({ rows }) => <div data-testid="chart">{rows.length} points</div>,
}));

const GB = 1024 ** 3;
const DATA = {
  range: "24h", step_seconds: 3600, has_data: true,
  totals: { in_bytes: 13 * GB, out_bytes: 9 * GB, lb_bytes: 7 * GB, external_in_bytes: 6 * GB, external_out_bytes: 5.5 * GB, external_accounts: 2, accounts: 3 },
  series: { buckets: ["2026-11-19T06:00:00Z", "2026-11-19T07:00:00Z"], in: [6 * GB, 7 * GB], out: [4 * GB, 5 * GB], by_account: {} },
  accounts: [
    { account_id: 1, name: "prod-tenancy", provider: "oci", has_data: true, instances: 2, in_bytes: 9 * GB, out_bytes: 4 * GB, total_bytes: 13 * GB,
      avg_in_bps: 894784.9, avg_out_bps: 397682.2, peak_in_bps: 14316557.7, peak_out_bps: 7158278.8, peak_in_at: "2026-11-19T06:00:00Z", peak_out_at: "2026-11-19T07:00:00Z",
      lb_bytes: 7 * GB, external: { in_bytes: 2 * GB, out_bytes: GB / 2, source: "flow_logs", note: "from the stored flow-log records" },
      top: [{ resource_id: "ocid1.web1", id: 41, name: "WEB1", in_bytes: 8 * GB, out_bytes: GB }] },
    { account_id: 2, name: "linode-main", provider: "linode", has_data: true, instances: 1, in_bytes: 4 * GB, out_bytes: 5 * GB, total_bytes: 9 * GB,
      avg_in_bps: 1, avg_out_bps: 1, peak_in_bps: 1, peak_out_bps: 1, lb_bytes: 0,
      external: { in_bytes: 4 * GB, out_bytes: 5 * GB, source: "public_interface", note: "Linode reports the public IPv4 traffic" }, top: [] },
    { account_id: 3, name: "aws-idle", provider: "aws", has_data: false, instances: 0, in_bytes: 0, out_bytes: 0, total_bytes: 0, lb_bytes: 0,
      external: { in_bytes: null, out_bytes: null, source: "none", note: "Switch on flow logs for this account" }, top: [] }],
};
const ACCOUNTS = [{ id: 1, name: "prod-tenancy" }, { id: 2, name: "linode-main" }, { id: 3, name: "aws-idle" }];

beforeEach(() => { jest.clearAllMocks(); api.get.mockResolvedValue({ data: { data: DATA } }); });

test("totals, one row per account with the Internet part, and the details of an account", async () => {
  const openResource = jest.fn();
  render(<NetworkTab accounts={ACCOUNTS} openResource={openResource} />);
  const row = await screen.findByTestId("net-row-1");
  expect(api.get).toHaveBeenCalledWith("/cloudmon/network", expect.objectContaining({ params: { range: "24h", account: undefined } }));
  expect(screen.getByTestId("kpi-Received (in)")).toHaveTextContent("13.0 GB");
  expect(screen.getByTestId("kpi-To the Internet (egress)")).toHaveTextContent("5.5 GB");
  expect(screen.getByTestId("kpi-From the Internet (ingress)")).toHaveTextContent("2 of 3 accounts report it");
  expect(screen.getByTestId("chart")).toHaveTextContent("2 points");
  expect(within(row).getByRole("rowheader")).toHaveTextContent("prod-tenancy");
  expect(within(row).getByRole("rowheader")).toHaveTextContent("Oracle Cloud · 2 instances");
  expect(within(row).getByText("9.0 GB")).toBeInTheDocument();
  expect(within(row).getByText("2.0 GB")).toBeInTheDocument();                 // Internet in, from flow logs
  expect(within(row).getByText("512 MB")).toBeInTheDocument();
  expect(within(row).getByText(/14\.3 Mbit\/s in/)).toBeInTheDocument();
  const idle = screen.getByTestId("net-row-3");
  expect(within(idle).getAllByText("not known")).toHaveLength(2);
  expect(within(idle).getByRole("rowheader")).toHaveTextContent("no network metric stored");

  fireEvent.click(within(row).getByRole("button", { name: "Details" }));
  expect(screen.getByText(/from flow logs/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "WEB1" }));
  expect(openResource).toHaveBeenCalledWith(41);

  fireEvent.change(screen.getByLabelText("Range"), { target: { value: "7d" } });
  fireEvent.change(screen.getByLabelText("Account"), { target: { value: "2" } });
  await screen.findByTestId("net-row-1");
  expect(api.get.mock.calls[api.get.mock.calls.length - 1][1].params).toEqual({ range: "7d", account: "2" });
});

test("no stored metric says what is missing; rates are formatted in bit/s; the tab exists", async () => {
  api.get.mockResolvedValue({ data: { data: { ...DATA, has_data: false, accounts: [], series: { buckets: [], in: [], out: [], by_account: {} } } } });
  render(<NetworkTab accounts={ACCOUNTS} />);
  expect(await screen.findByText(/No network metric is stored for this range yet/)).toBeInTheDocument();
  expect(fmtRate(950)).toBe("950 bit/s");
  expect(fmtRate(12400000)).toBe("12.4 Mbit/s");
  expect(fmtRate(null)).toBe("—");
  expect(TABS.map(([k]) => k)).toContain("network");
});
