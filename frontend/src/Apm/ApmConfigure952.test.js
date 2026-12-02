/**
 * v9.5.2 one-click configure: the File box (the main configuration file the agent found, or a typed
 * Linux / Windows / Unix path + Check again), the files the agent offers when it found none, a change
 * over several files, and "Configure another server" for a server no agent has reported.
 *
 *   CI=true npm test -- --watchAll=false src/Apm/ApmConfigure952
 */
import React from "react";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";

import api from "../api/api";
import { ConfigureNow, ConfigureOther } from "./ApmConfigure";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn() }, logout: jest.fn() }));

const ok = (data) => Promise.resolve({ data: { status: "success", message: "ok", data } });
const C = (over = {}) => ({ id: "web|w1|/var/log/httpd/access_log", title: "Apache httpd · w1",
  configure: { supported: true, component: "apache", agent_name: "w1", what: "Apache LogFormat", file: "/etc/httpd/conf/httpd.conf",
    file_example: "/etc/httpd/conf/httpd.conf", ...over } });
const FILES = [{ file: "/etc/httpd/conf/httpd.conf", backup_path: null }, { file: "/etc/httpd/conf.d/ssl.conf", backup_path: null }];
const PREVIEW = (file) => ({ success: true, file, main: file, diff: "--- a\n+++ b\n+LogFormat guardlynx\n", notes: ["2 CustomLog directive(s) switched to guardlynx"],
  no_change: false, files: FILES.map((f, i) => (i ? f : { ...f, file })), candidates: [file], detected: { ctl: "/usr/sbin/apachectl", version: "2.4.58", running: true } });

beforeEach(() => jest.resetAllMocks());

test("offers the reported main file, a typed path needs Check again, Apply uses the checked file", async () => {
  api.post.mockImplementation((url, body) => (body.action === "preview" ? ok(PREVIEW(body.file))
    : ok({ success: true, status: "applied", file: body.file, files: FILES.map((f) => ({ ...f, backup_path: `${f.file}.guardlynx-20261110-120000.bak` })),
      backup_path: `${body.file}.guardlynx-20261110-120000.bak`, tested: { ok: true, output: "Syntax OK" }, reloaded: true, reload_output: "systemctl reload httpd" })));
  render(<ConfigureNow c={C()} />);
  fireEvent.click(screen.getByRole("button", { name: /Configure now/ }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/apm/configure",
    { agent_name: "w1", component: "apache", service_name: undefined, action: "preview", file: "/etc/httpd/conf/httpd.conf" }, expect.anything()));
  const box = await screen.findByLabelText("Main configuration file on w1");
  await waitFor(() => expect(box).toHaveValue("/etc/httpd/conf/httpd.conf"));
  expect(screen.getByText("/etc/httpd/conf.d/ssl.conf")).toBeInTheDocument();                     // Also changed
  expect(screen.getByText("/usr/sbin/apachectl · version 2.4.58 · running")).toBeInTheDocument();
  expect(screen.getByText(/every changed file is copied/)).toBeInTheDocument();
  const apply = screen.getByRole("button", { name: "Apply" });
  expect(apply).toBeEnabled();

  fireEvent.change(box, { target: { value: "C:\\Apache24\\conf\\httpd.conf" } });
  expect(apply).toBeDisabled();                                                                    // the diff on screen is for another file
  expect(screen.getByText(/Press Check again to see the change for this file/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Check again" }));
  await waitFor(() => expect(api.post).toHaveBeenLastCalledWith("/apm/configure",
    expect.objectContaining({ action: "preview", file: "C:\\Apache24\\conf\\httpd.conf" }), expect.anything()));
  await waitFor(() => expect(screen.getByRole("button", { name: "Apply" })).toBeEnabled());
  fireEvent.click(screen.getByLabelText(/reload now/));
  fireEvent.click(screen.getByRole("button", { name: "Apply" }));
  await waitFor(() => expect(api.post).toHaveBeenLastCalledWith("/apm/configure",
    expect.objectContaining({ action: "apply", reload: true, file: "C:\\Apache24\\conf\\httpd.conf" }), expect.anything()));
  expect(await screen.findByRole("status")).toHaveTextContent("Applied to C:\\Apache24\\conf\\httpd.conf and 1 more file(s)");
  expect(screen.getByText(/ssl\.conf\.guardlynx-20261110-120000\.bak/)).toBeInTheDocument();
});

test("no file found: the reason, what to do, and the files the agent offers", async () => {
  api.post.mockImplementation((url, body) => (body.file ? ok({ ...PREVIEW(body.file), files: [{ file: body.file }] })
    : ok({ success: false, error: "nginx.conf not found on this agent", hint: "Type the path of the main nginx configuration file",
      candidates: ["/opt/nginx/conf/nginx.conf", "/usr/local/openresty/nginx/conf/nginx.conf"], detected: { running: false } })));
  render(<ConfigureNow c={C({ component: "nginx", file: null })} />);
  fireEvent.click(screen.getByRole("button", { name: /Configure now/ }));
  expect(await screen.findByRole("alert")).toHaveTextContent("nginx.conf not found on this agent — Type the path");
  expect(api.post.mock.calls[0][1].file).toBeUndefined();                                          // the agent looks for it itself
  expect(screen.getByRole("button", { name: "Apply" })).toBeDisabled();
  expect(screen.getByText("not running now")).toBeInTheDocument();
  const offered = screen.getByRole("group", { name: "Files the agent found" });
  fireEvent.click(within(offered).getByRole("button", { name: "/opt/nginx/conf/nginx.conf" }));
  await waitFor(() => expect(api.post).toHaveBeenLastCalledWith("/apm/configure",
    expect.objectContaining({ action: "preview", component: "nginx", file: "/opt/nginx/conf/nginx.conf" }), expect.anything()));
  await waitFor(() => expect(screen.getByRole("button", { name: "Apply" })).toBeEnabled());
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});

test("Oracle has no file to type (nothing is written)", async () => {
  api.post.mockImplementation(() => ok({ success: true, file: null, diff: "", notes: ["Oracle needs no configuration change"], no_change: true, checks: { "V$SESSION": "ok" } }));
  render(<ConfigureNow c={C({ component: "oracle", service_name: "PROD", file: null })} />);
  fireEvent.click(screen.getByRole("button", { name: /Configure now/ }));
  expect(await screen.findByText("V$SESSION: ok")).toBeInTheDocument();
  expect(screen.queryByLabelText(/Main configuration file/)).not.toBeInTheDocument();
});

test("Configure another server: pick the agent and the server, then the same preview", async () => {
  const servers = [{ component: "tomcat", label: "Apache Tomcat", what: "Tomcat server.xml: an access-log valve", needs_restart: true, file_example: "/opt/tomcat/conf/server.xml" },
    { component: "wildfly", label: "WildFly / JBoss EAP", what: "standalone.xml", needs_restart: true }];
  api.post.mockImplementation((url, body) => ok({ ...PREVIEW("/opt/tomcat/conf/server.xml"), files: [{ file: "/opt/tomcat/conf/server.xml" }],
    notes: ["AccessLogValve added to 1 <Host>", "RESTART required: Tomcat reads server.xml at start"], detected: { running: true, version: "9.0.93" } }));
  const { rerender } = render(<ConfigureOther agents={["app01", "web01"]} servers={servers} />);
  const go = screen.getByRole("button", { name: /Find and configure/ });
  expect(go).toBeDisabled();
  fireEvent.change(screen.getByLabelText(/^Agent/), { target: { value: "app01" } });
  expect(screen.getByRole("button", { name: /Find and configure/ })).toBeDisabled();               // no server yet
  fireEvent.change(screen.getByLabelText("Server"), { target: { value: "tomcat" } });
  expect(screen.getByText(/Tomcat server\.xml: an access-log valve\./)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /Find and configure/ }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/apm/configure",
    expect.objectContaining({ agent_name: "app01", component: "tomcat", action: "preview", file: undefined }), expect.anything()));
  expect(await screen.findByText(/RESTART required: Tomcat reads server\.xml at start/)).toBeInTheDocument();
  expect(screen.getByText(/settings that need a restart are only written/)).toBeInTheDocument();
  rerender(<ConfigureOther agents={[]} servers={servers} />);
  expect(screen.queryByText("Configure another server")).not.toBeInTheDocument();                  // no agent: nothing to offer
});
