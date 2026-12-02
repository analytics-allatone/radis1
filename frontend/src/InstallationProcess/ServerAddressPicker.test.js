/* v9.3 server address picker: candidates from GET /agents/install/addresses, preselection, warnings for the
   selected address, Add address (Save / Cancel), make default, remove with an in-page confirm. */
import React, { useState } from "react";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";

import api from "../api/api";
import ServerAddressPicker from "./ServerAddressPicker";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), delete: jest.fn() } }));

const cand = (value, extra = {}) => ({
  value, kind: /^\d/.test(value) ? "ip" : "domain", sources: [{ source: "public_base_url", label: "PUBLIC_BASE_URL (.env)" }],
  label: null, saved_id: null, is_default: false, loopback: false, private: false, container: false, on_cert: true,
  resolves: true, resolved_to: ["203.0.113.10"], warnings: [], usable: true, ...extra,
});

const DATA = {
  recommended: "siem.example.com",
  in_docker: true,
  mqtt: { host: "203.0.113.10", port: 1883, tls: true },
  certificate: { found: true, source: "file /x", names: ["siem.example.com"], error: null },
  items: [
    cand("siem.lan", { saved_id: 4, label: "Office LAN", sources: [{ source: "saved", label: "Saved address" }],
      on_cert: false, resolves: false, warnings: ["Not on the MQTT TLS certificate (it lists: siem.example.com)."] }),
    cand("siem.example.com"),
    cand("172.18.0.4", { sources: [{ source: "interface", label: "Server network interface", detail: "eth0" }],
      container: true, private: true, on_cert: false, resolves: null, usable: false,
      warnings: ["Docker container address: only reachable inside the server's docker network."] }),
  ],
};

function Host({ initial = "" }) {
  const [v, setV] = useState(initial);
  return (<><ServerAddressPicker value={v} onChange={setV} /><output data-testid="chosen">{v}</output></>);
}

beforeEach(() => {
  api.get.mockResolvedValue({ data: { data: DATA } });
});

test("lists saved and detected addresses and preselects the recommended one", async () => {
  render(<Host />);
  await waitFor(() => expect(screen.getByTestId("chosen")).toHaveTextContent("siem.example.com"));
  const select = screen.getByLabelText(/server address the agents will use/i);
  expect(select).toHaveValue("siem.example.com");
  expect(within(select).getByRole("group", { name: "Saved addresses" })).toBeInTheDocument();
  expect(within(select).getByRole("option", { name: /172\.18\.0\.4 .*container IP/ })).toBeInTheDocument();
  expect(screen.getByTestId("server-facts")).toHaveTextContent("MQTT TLS certificate: matches");
});

test("an address from the URL is kept; container / not-on-certificate warnings show for the selection", async () => {
  render(<Host initial="172.18.0.4" />);
  await screen.findByTestId("server-facts");
  expect(screen.getByTestId("chosen")).toHaveTextContent("172.18.0.4");
  expect(screen.getByText(/Docker container address/)).toBeInTheDocument();
  expect(screen.getByTestId("server-facts")).toHaveTextContent("does not match");
  fireEvent.change(screen.getByLabelText(/server address the agents will use/i), { target: { value: "siem.lan" } });
  expect(await screen.findByText(/Not on the MQTT TLS certificate/)).toBeInTheDocument();
  expect(screen.getByTestId("server-facts")).toHaveTextContent("does not resolve from the server");
});

test("Add address: Cancel closes without saving, Save posts and selects it", async () => {
  render(<Host />);
  await screen.findByTestId("server-facts");
  fireEvent.click(screen.getByRole("button", { name: "Add address..." }));
  fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(screen.queryByLabelText("Host name or IP address")).not.toBeInTheDocument();
  expect(api.post).not.toHaveBeenCalled();

  api.post.mockResolvedValue({ data: { data: { id: 9, value: "10.0.0.5", is_default: true } } });
  fireEvent.click(screen.getByRole("button", { name: "Add address..." }));
  fireEvent.change(screen.getByLabelText("Host name or IP address"), { target: { value: "10.0.0.5" } });
  fireEvent.change(screen.getByLabelText("Label (optional)"), { target: { value: "LAN" } });
  fireEvent.click(screen.getByLabelText(/preselect it for everyone/i));
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/agents/install/addresses",
    { value: "10.0.0.5", label: "LAN", is_default: true }, expect.anything()));
  await waitFor(() => expect(screen.getByTestId("chosen")).toHaveTextContent("10.0.0.5"));
  expect(screen.getByText("10.0.0.5 saved.")).toHaveAttribute("role", "status");
});

test("an invalid address is refused with the server's reason", async () => {
  api.post.mockRejectedValue({ response: { status: 422, data: { detail: "Enter a host name (siem.example.com) or an IP address" } } });
  render(<Host />);
  await screen.findByTestId("server-facts");
  fireEvent.click(screen.getByRole("button", { name: "Add address..." }));
  fireEvent.change(screen.getByLabelText("Host name or IP address"), { target: { value: "bad host" } });
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(/Enter a host name/);
});

test("removing a saved address asks in the page first", async () => {
  api.delete.mockResolvedValue({ data: { data: { id: 4 } } });
  render(<Host initial="siem.lan" />);
  await screen.findByTestId("server-facts");
  fireEvent.click(screen.getByRole("button", { name: "Remove saved address" }));
  expect(api.delete).not.toHaveBeenCalled();
  const confirm = screen.getByRole("group", { name: "Confirm removal" });
  fireEvent.click(within(confirm).getByRole("button", { name: "Remove" }));
  await waitFor(() => expect(api.delete).toHaveBeenCalledWith("/agents/install/addresses/4", expect.anything()));
  await waitFor(() => expect(screen.getByTestId("chosen")).toHaveTextContent("siem.example.com"));
});

test("Make default posts for the saved address", async () => {
  api.post.mockResolvedValue({ data: { data: {} } });
  render(<Host initial="siem.lan" />);
  await screen.findByTestId("server-facts");
  fireEvent.click(screen.getByRole("button", { name: "Make default" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/agents/install/addresses/4/default", {}, expect.anything()));
});

test("a non-admin sees why the list is empty", async () => {
  api.get.mockRejectedValue({ response: { status: 403, data: { detail: "Insufficient privileges" } } });
  render(<Host />);
  expect(await screen.findByRole("alert")).toHaveTextContent("Insufficient privileges");
});
