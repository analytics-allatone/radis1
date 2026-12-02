/**
 * v9.5: "Configure now" on the APM component view (click a web server / database tile) — matched to the
 * Setup components of that tile, opens the same preview drawer.
 *
 *   CI=true npm test -- --watchAll=false src/Apm/ApmComponentConfigure
 */
import React from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

import api from "../api/api";
import { ComponentConfigure } from "./ApmComponentView";

jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), patch: jest.fn(), delete: jest.fn() },
  logout: jest.fn(),
}));

const ok = (data) => Promise.resolve({ data: { status: "success", message: "ok", data } });
const comp = (id, anchor, engine, supported = true) => ({
  id, anchor, kind: "web", engine, agent_name: "web01", title: `${engine} · web01`,
  configure: { supported, component: engine, agent_name: "web01", what: `${engine} access log` },
});

beforeEach(() => {
  jest.resetAllMocks();
  api.get.mockImplementation(() => ok({ components: [
    comp("web|web01|/var/log/nginx/access.log", "setup-web-web01-var-log-nginx-access-log", "nginx"),
    comp("web|web01|/other.log", "setup-web-web01-other-log", "apache"),
    comp("forms|web01|x", "setup-forms-web01-x", "forms", false),
  ] }));
  api.post.mockImplementation(() => ok({ success: true, file: "/etc/nginx/nginx.conf", diff: "--- a\n+++ b\n+x\n", notes: [] }));
});

test("shows Configure now only for this tile's configurable component and opens the preview", async () => {
  render(<MemoryRouter><ComponentConfigure agent="web01"
    anchors={["setup-web-web01-var-log-nginx-access-log", "setup-forms-web01-x"]} /></MemoryRouter>);
  const btn = await screen.findByRole("button", { name: /Configure now/ });
  expect(screen.getAllByRole("button", { name: /Configure now/ })).toHaveLength(1);
  expect(screen.getByText(/nginx · web01/)).toBeInTheDocument();
  expect(api.get).toHaveBeenCalledWith("/apm/setup", expect.objectContaining({ params: { agent: "web01" } }));
  fireEvent.click(btn);
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/apm/configure",
    expect.objectContaining({ agent_name: "web01", component: "nginx", action: "preview" }), expect.anything()));
  expect(await screen.findByText("/etc/nginx/nginx.conf")).toBeInTheDocument();
});

test("renders nothing when no component of the tile can be configured", async () => {
  const { container } = render(<MemoryRouter><ComponentConfigure agent="web01" anchors={["setup-forms-web01-x"]} /></MemoryRouter>);
  await waitFor(() => expect(api.get).toHaveBeenCalled());
  expect(container.textContent).toBe("");
});
