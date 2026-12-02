/** Settings → Sample data: lists categories, needs an in-page confirmation, sends only chosen keys. */
import React from "react";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";

import SampleData from "./SampleData";
import api from "../api/api";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn() } }));

const FOUND = { total: 406, categories: [
  { key: "syslog", label: "Sample firewalls (Firewall Logs)", selected: true, count: 404, detail: ["SAMPLE fw-hq-asa (10.1.1.1)"] },
  { key: "netmon", label: "Sample network devices", selected: true, count: 2, detail: ["SAMPLE rtr-edge-01 (10.255.0.1)"] },
  { key: "agents", label: "Sample agents", selected: true, count: 0, detail: [] },
  { key: "waf", label: "Demo WAF sites (not removed here)", selected: false, report_only: true, count: 1,
    detail: ["netbanking.guardlynx.in → 10.20.0.21:8443 (sample origin — point it at your real server or delete it in WAF → Sites)"] },
] };

beforeEach(() => jest.clearAllMocks());

test("lists what was found and removes only the chosen categories after confirming", async () => {
  api.get.mockResolvedValue({ data: { data: FOUND } });
  api.post.mockResolvedValue({ data: { data: { removed: [{ key: "syslog", label: "Sample firewalls (Firewall Logs)", count: 404 }] } } });
  render(<SampleData />);
  expect(await screen.findByText("SAMPLE fw-hq-asa (10.1.1.1)")).toBeInTheDocument();
  expect(screen.getByText(/netbanking.guardlynx.in/)).toBeInTheDocument();
  expect(screen.queryByRole("checkbox", { name: /Demo WAF sites/ })).toBeNull();     // report only
  fireEvent.click(screen.getByRole("checkbox", { name: /Sample network devices/ }));  // untick netmon
  fireEvent.click(screen.getByRole("button", { name: /Remove selected/ }));
  expect(api.post).not.toHaveBeenCalled();                                            // needs confirmation
  fireEvent.click(screen.getByRole("button", { name: "Yes, remove" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/admin/sample-data/purge", { categories: ["syslog"] }, expect.anything()));
  expect(await screen.findByText(/Removed: Sample firewalls/)).toBeInTheDocument();
});

test("hidden for users who are not super admins", async () => {
  api.get.mockRejectedValue({ response: { status: 403 } });
  const { container } = render(<SampleData />);
  await waitFor(() => expect(api.get).toHaveBeenCalled());
  expect(container).toBeEmptyDOMElement();
});
