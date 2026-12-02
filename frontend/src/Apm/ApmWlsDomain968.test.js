/**
 * v9.6.8 - APM for a whole WebLogic domain with the WebLogic sign-in: every server is listed, the change is
 * shown before Apply, a sign-in that may only read asks for an administrator once (never kept), servers that
 * need a restart are named.
 */
import React from "react";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";

import { WlsDomainSetup } from "./ApmWlsDomain";
import { ConfigureNow } from "./ApmConfigure";
import api from "../api/api";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn() } }));

const COMPS = [
  { kind: "server", name: "AdminServer", state: "RUNNING", port: 7001, ok: false, format: "common" },
  { kind: "server", name: "WLS_FORMS", state: "RUNNING", port: 9001, ok: false, format: "common" },
  { kind: "server", name: "WLS_REPORTS", state: "RUNNING", port: 9002, ok: true, format: "extended" },
  { kind: "component", name: "ohs1", type: "OHS", state: "RUNNING" },
];
const PREVIEW = { success: true, component: "wls_domain", domain: "forms_domain", url: "http://127.0.0.1:7001", user: "guardlynx_mon",
  components: COMPS, no_change: false, notes: ["2 WebLogic server(s) get the extended access log with time-taken: AdminServer, WLS_FORMS"],
  diff: "--- WebLogic server WLS_FORMS: HTTP access log\n+++ WebLogic server WLS_FORMS: HTTP access log (new)\n-logFileFormat: common\n+logFileFormat: extended\n",
  ohs: { success: true, no_change: false, file: "/u01/domain/config/fmwconfig/components/OHS/instances/ohs1/httpd.conf" }, restart_servers: [] };
const ok = (data) => Promise.resolve({ data: { data } });

beforeEach(() => jest.clearAllMocks());

test("the domain is read first, every component is listed, and Apply changes the whole domain", async () => {
  api.post.mockImplementation((url, body) => ok(body.action === "preview" ? PREVIEW
    : { ...PREVIEW, success: true, applied: true, status: "applied_restart_required", restart_servers: ["WLS_FORMS"], reloaded: true,
      tested: { ok: true, output: "WebLogic reports the extended format" }, backup_path: "/opt/guardlynx/apm-state/apm-wls-domain-1.json",
      components: COMPS.map((c) => ({ ...c, ok: true })) }));
  const done = jest.fn();
  render(<WlsDomainSetup agent="ARYANFOOD" service="weblogic" onDone={done} />);
  fireEvent.click(screen.getByRole("button", { name: /Set up APM for this domain/ }));
  const table = await screen.findByRole("table");
  for (const n of ["AdminServer", "WLS_FORMS", "WLS_REPORTS", "ohs1"]) expect(within(table).getByRole("rowheader", { name: new RegExp(n) })).toBeInTheDocument();
  expect(within(table).getAllByText("no request time")).toHaveLength(2);
  expect(screen.getByLabelText("Configuration diff")).toHaveTextContent("+logFileFormat: extended");
  expect(api.post).toHaveBeenCalledTimes(1);
  expect(api.post.mock.calls[0][1]).toEqual({ agent_name: "ARYANFOOD", component: "wls_domain", service_name: "weblogic", action: "preview" });
  expect(screen.getByRole("checkbox", { name: /reload Oracle HTTP Server gracefully/ })).toBeChecked();
  fireEvent.click(screen.getByRole("button", { name: "Apply to the whole domain" }));
  await screen.findByText(/The domain forms_domain was set up/);
  expect(api.post.mock.calls[1][1]).toMatchObject({ action: "apply", reload: true });
  expect(api.post.mock.calls[1][1].servers).toBeUndefined();          // everything ticked: the whole domain, no selection sent
  expect(api.post.mock.calls[1][1].admin_user).toBeUndefined();
  expect(screen.getByText(/WLS_FORMS - RADIS does not restart servers/)).toBeInTheDocument();
  expect(done).toHaveBeenCalled();
});

test("a sign-in that may only read asks for an administrator, sends it once and forgets it", async () => {
  api.post.mockImplementation((url, body) => {
    if (body.action === "preview") return ok(PREVIEW);
    return ok(body.admin_user ? { ...PREVIEW, applied: true, status: "applied", components: COMPS }
      : { success: false, needs_admin: true, error: "this WebLogic user may read but not change the configuration (HTTP 403)", hint: "Enter one below" });
  });
  render(<WlsDomainSetup agent="ARYANFOOD" service="weblogic" />);
  fireEvent.click(screen.getByRole("button", { name: /Set up APM for this domain/ }));
  await screen.findByRole("table");
  fireEvent.click(screen.getByRole("button", { name: "Apply to the whole domain" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("may read but not change");
  const apply = screen.getByRole("button", { name: "Apply to the whole domain" });
  expect(apply).toBeDisabled();
  fireEvent.change(screen.getByLabelText("Administrator user"), { target: { value: "weblogic" } });
  fireEvent.change(screen.getByLabelText("Password"), { target: { value: "Adm1n-pw" } });
  expect(apply).toBeEnabled();
  fireEvent.click(apply);
  await screen.findByText(/was set up/);
  expect(api.post.mock.calls[2][1]).toMatchObject({ action: "apply", admin_user: "weblogic", admin_password: "Adm1n-pw" });
  expect(document.body.innerHTML).not.toContain("Adm1n-pw");
});

test("nothing to change, and an agent that cannot reach WebLogic, are said plainly; Cancel writes nothing", async () => {
  api.post.mockResolvedValueOnce({ data: { data: { ...PREVIEW, no_change: true, diff: "", components: COMPS.map((c) => ({ ...c, ok: true })) } } });
  const { unmount } = render(<WlsDomainSetup agent="ARYANFOOD" />);
  fireEvent.click(screen.getByRole("button", { name: /Set up APM/ }));
  await screen.findByText(/already logs the request time/);
  expect(screen.getByRole("button", { name: "Apply to the whole domain" })).toBeDisabled();
  fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
  await waitFor(() => expect(screen.queryByRole("table")).not.toBeInTheDocument());
  expect(api.post).toHaveBeenCalledTimes(1);
  unmount();
  api.post.mockResolvedValueOnce({ data: { data: { success: false, error: "no WebLogic sign-in is running on this agent", hint: "Connect WebLogic first" } } });
  render(<WlsDomainSetup agent="ARYANFOOD" />);
  fireEvent.click(screen.getByRole("button", { name: /Set up APM/ }));
  expect(await screen.findByRole("alert")).toHaveTextContent("no WebLogic sign-in is running on this agent - Connect WebLogic first");
});

test("APM Setup's Configure now opens the domain setup for a WebLogic with a sign-in", async () => {
  api.post.mockResolvedValue({ data: { data: PREVIEW } });
  render(<ConfigureNow c={{ id: "app|A|weblogic", title: "Weblogic - weblogic",
    configure: { supported: true, component: "wls_domain", agent_name: "A", service_name: "weblogic", what: "x" } }} />);
  fireEvent.click(screen.getByRole("button", { name: /Set up APM for this domain/ }));
  await screen.findByRole("table");
  expect(api.post.mock.calls[0][1].component).toBe("wls_domain");
});

test("v9.6.9 step by step: only what is ticked is sent, and what is left is offered next", async () => {
  api.post.mockImplementation((url, body) => ok(body.action === "preview" ? PREVIEW
    : { ...PREVIEW, applied: true, status: "applied", left: ["WLS_FORMS", "Oracle HTTP Server"], components: COMPS }));
  render(<WlsDomainSetup agent="ARYANFOOD" service="weblogic" />);
  fireEvent.click(screen.getByRole("button", { name: /Set up APM for this domain/ }));
  await screen.findByRole("table");
  expect(screen.queryByRole("checkbox", { name: /change WLS_REPORTS/ })).not.toBeInTheDocument();      // already set: nothing to tick
  fireEvent.click(screen.getByRole("checkbox", { name: "change WLS_FORMS in this step" }));
  fireEvent.click(screen.getByRole("checkbox", { name: "change ohs1 in this step" }));
  expect(screen.queryByRole("checkbox", { name: /reload Oracle HTTP Server/ })).not.toBeInTheDocument();
  const apply = screen.getByRole("button", { name: "Apply to 1 of 3 selected" });
  fireEvent.click(screen.getByRole("checkbox", { name: "change AdminServer in this step" }));
  expect(screen.getByRole("button", { name: "Apply to 0 of 3 selected" })).toBeDisabled();
  fireEvent.click(screen.getByRole("checkbox", { name: "change AdminServer in this step" }));
  fireEvent.click(apply);
  await screen.findByText(/This step was applied. Still to do: WLS_FORMS, Oracle HTTP Server/);
  expect(api.post.mock.calls[1][1]).toMatchObject({ action: "apply", servers: ["AdminServer"], ohs: false, reload: false });
  fireEvent.click(screen.getByRole("button", { name: "Next step: choose from what is left" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledTimes(3));
  expect(api.post.mock.calls[2][1].action).toBe("preview");
});
