/* v9.3 Installation page: the server address comes from the dropdown and the URL (?server=), drives the
   generated command, and the result is shown as shell-labelled cards with OS tabs; macOS is not offered. */
import React from "react";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";

import api from "../api/api";
import fixture from "./__fixtures__/commands.json";
import InstallationProcess from "./InstallationProcess";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), delete: jest.fn() } }));
jest.setTimeout(20000);

const ADDR = {
  recommended: "siem.example.com", in_docker: false, mqtt: { host: "siem.example.com", port: 1883, tls: false },
  certificate: { found: false, error: "no MQTT TLS listener and no certificate file", names: [] },
  items: [
    { value: "siem.example.com", kind: "domain", sources: [{ source: "public_base_url", label: "PUBLIC_BASE_URL (.env)" }],
      saved_id: null, is_default: false, loopback: false, private: false, container: false, on_cert: null, resolves: true,
      resolved_to: ["203.0.113.10"], warnings: [], usable: true },
    { value: "10.0.0.5", kind: "ip", sources: [{ source: "browser", label: "Address your browser used" }],
      saved_id: null, is_default: false, loopback: false, private: true, container: false, on_cert: null, resolves: null,
      resolved_to: ["10.0.0.5"], warnings: ["Private address: only agents on the same network (or connected through the VPN) can reach it."],
      usable: true },
  ],
};

function Where() {
  const loc = useLocation();
  return <output data-testid="search">{loc.search}</output>;
}

function renderPage(url = "/app/installation") {
  return render(
    <MemoryRouter initialEntries={[url]}>
      <Routes><Route path="/app/installation" element={<><InstallationProcess /><Where /></>} /></Routes>
    </MemoryRouter>,
  );
}

const installCards = fixture.cards.filter((c) => c.id.startsWith("install-"));

beforeEach(() => {
  api.get.mockImplementation((url) => {
    const u = String(url);
    if (u.startsWith("/agents/install/addresses")) return Promise.resolve({ data: { data: ADDR } });
    if (u.startsWith("/existing-groups")) return Promise.resolve({ data: { data: { groups: [{ group_id: 1, group_name: "Finance" }] } } });
    if (u.startsWith("/is-valid-agent-name")) return Promise.resolve({ data: { data: { valid: true } } });
    if (u.startsWith("/agent-installation-command")) {
      return Promise.resolve({ data: { data: { installation_command: installCards[0].command, commands: installCards,
        server_url: "https://siem.example.com", mqtt_host: "siem.example.com", mqtt_port: 1883, warnings: [], expires_minutes: 60 } } });
    }
    return Promise.reject({ response: { status: 404, data: { detail: "not mocked" } } });
  });
});

test("macOS is shown but not selectable", async () => {
  renderPage();
  const mac = screen.getByRole("button", { name: /macOS.*not supported yet/i });
  expect(mac).toBeDisabled();
});

test("the recommended address goes into the URL", async () => {
  renderPage();
  await waitFor(() => expect(screen.getByTestId("search")).toHaveTextContent("?server=siem.example.com"));
});

test("an address from the link is kept and its warning shown", async () => {
  renderPage("/app/installation?server=10.0.0.5");
  expect(await screen.findByText(/Private address: only agents/)).toBeInTheDocument();
  expect(screen.getByTestId("search")).toHaveTextContent("?server=10.0.0.5");
});

test("Done sends the chosen address and shows shell-labelled cards with OS tabs", async () => {
  renderPage("/app/installation?server=10.0.0.5");
  await screen.findByTestId("server-facts");
  fireEvent.change(screen.getByPlaceholderText("e.g., my-agent-01"), { target: { value: "pc-01" } });
  await act(async () => { await new Promise((r) => setTimeout(r, 1100)); });    // the name check is debounced 1 s
  fireEvent.change(screen.getByPlaceholderText(/search or type a new group/i), { target: { value: "Finance" } });
  await waitFor(() => expect(screen.getByRole("button", { name: "Done" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "Done" }));
  await waitFor(() => expect(api.get).toHaveBeenCalledWith(expect.stringMatching(
    /^\/agent-installation-command\?os=windows&arch=x64&agent_name=pc-01&server=10\.0\.0\.5&group_name=Finance$/)));
  const cards = await screen.findByTestId("install-cards");
  expect(cards).toHaveTextContent("Windows - PowerShell (Run as Administrator)");
  expect(cards).toHaveTextContent("Windows - Command Prompt (cmd.exe, as Administrator)");
  fireEvent.click(screen.getByRole("tab", { name: "Linux" }));
  expect(cards).toHaveTextContent("Linux - bash as root (sudo)");
  expect(screen.getByText(/MQTT at/)).toHaveTextContent("siem.example.com:1883");
});
