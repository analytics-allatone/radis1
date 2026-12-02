/**
 * v9.1 APM console: one-click Configure now (diff first, Apply / Cancel, reload tick, history + Rollback
 * confirm), Kill session / Cancel query with in-page confirm, Kill / Trace gated on the response endpoints.
 *
 *   CI=true npm test -- --watchAll=false src/Apm/Apm91
 */
import React from "react";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

import api from "../api/api";
import ApmSetup from "./ApmSetup";
import { KillTraceButtons, SessionActions, resetKillProbe } from "./ApmKill";

jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), patch: jest.fn(), delete: jest.fn() },
  logout: jest.fn(),
}));

const ok = (data) => Promise.resolve({ data: { status: "success", message: "ok", data } });

const SETUP = {
  summary: { red: 1, amber: 0, grey: 0, green: 0 }, families: {}, reference: [],
  components: [{
    id: "db|erp-db-01|prod-core", anchor: "setup-db-erp-db-01-prod-core", kind: "db", engine: "postgresql", agent_name: "erp-db-01",
    title: "PostgreSQL · prod-core", subtitle: "on erp-db-01", status: "unavailable", state: "red", hint: "pg_stat_statements is not installed",
    current: { service_name: "prod-core", user: "guardlynx_mon", dbname: "erp", detail: "x", os_name: "Oracle Linux" },
    configure: { supported: true, component: "postgresql", agent_name: "erp-db-01", service_name: "prod-core",
      what: "postgresql.conf: shared_preload_libraries=pg_stat_statements", needs_restart: true },
    guide: { purpose: "p", steps: [{ title: "1 · x", text: "", code: "a", lang: "ini" }], confirm: "c" },
  }],
};
const DIFF = "--- /var/lib/pgsql/16/data/postgresql.conf\n+++ /var/lib/pgsql/16/data/postgresql.conf (new)\n@@ -1 +1,2 @@\n-#shared_preload_libraries = ''\n+shared_preload_libraries = 'pg_stat_statements'\n";

function mockSetup({ changes = [] } = {}) {
  api.get.mockImplementation((url) => {
    if (url === "/apm/setup") return ok(SETUP);
    if (url === "/apm/configure/changes") return ok({ changes });
    return ok({});
  });
}

beforeEach(() => { jest.clearAllMocks(); resetKillProbe(); });

test("Configure now: shows the exact diff first, Apply sends reload only when ticked, result lists the backup", async () => {
  mockSetup();
  api.post.mockImplementation((url, body) => {
    if (url === "/apm/configure" && body.action === "preview") {
      return ok({ success: true, file: "/var/lib/pgsql/16/data/postgresql.conf", diff: DIFF, notes: ["shared_preload_libraries = 'pg_stat_statements'"], no_change: false });
    }
    if (url === "/apm/configure" && body.action === "apply") {
      return ok({ success: true, status: "applied_restart_required", file: "/var/lib/pgsql/16/data/postgresql.conf",
        backup_path: "/var/lib/pgsql/16/data/postgresql.conf.guardlynx-20261104-101500.bak", tested: { ok: true, output: "parsed" },
        restart_required: true, reloaded: true, reload_output: { extension: "created / present" } });
    }
    return ok({});
  });
  render(<MemoryRouter><ApmSetup agent="" focus={null} tick={0} /></MemoryRouter>);
  const btn = await screen.findByRole("button", { name: /Configure now/ });
  fireEvent.click(btn);
  const dlg = await screen.findByRole("dialog");
  await within(dlg).findByText("+shared_preload_libraries = 'pg_stat_statements'");
  expect(api.post).toHaveBeenCalledWith("/apm/configure", expect.objectContaining({ action: "preview", component: "postgresql", agent_name: "erp-db-01", service_name: "prod-core" }), expect.anything());
  // nothing written yet
  expect(api.post.mock.calls.filter((c) => c[1]?.action === "apply")).toHaveLength(0);
  expect(within(dlg).getByRole("button", { name: "Cancel" })).toBeInTheDocument();
  fireEvent.click(within(dlg).getByLabelText(/reload now/));
  fireEvent.click(within(dlg).getByRole("button", { name: "Apply" }));
  await within(dlg).findByText(/Applied to \/var\/lib\/pgsql\/16\/data\/postgresql.conf/);
  expect(api.post).toHaveBeenCalledWith("/apm/configure", expect.objectContaining({ action: "apply", reload: true }), expect.anything());
  expect(within(dlg).getByText(/postgresql.conf.guardlynx-20261104-101500.bak/)).toBeInTheDocument();
  expect(within(dlg).getByText(/applied · restart required/)).toBeInTheDocument();
});

test("Configure now: Cancel closes without applying", async () => {
  mockSetup();
  api.post.mockImplementation(() => ok({ success: true, file: "/etc/nginx/nginx.conf", diff: DIFF, notes: [], no_change: false }));
  render(<MemoryRouter><ApmSetup agent="" focus={null} tick={0} /></MemoryRouter>);
  fireEvent.click(await screen.findByRole("button", { name: /Configure now/ }));
  const dlg = await screen.findByRole("dialog");
  await within(dlg).findByText(/\+shared_preload_libraries/);
  fireEvent.click(within(dlg).getByRole("button", { name: "Cancel" }));
  await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  expect(api.post.mock.calls.filter((c) => c[1]?.action === "apply")).toHaveLength(0);
});

test("history: Rollback asks in the page first, then restores the backup", async () => {
  mockSetup({ changes: [{ id: 7, created_at: "2026-11-04T10:15:00+00:00", agent_name: "erp-db-01", component: "postgresql", service_name: "prod-core",
    file: "/etc/postgresql.conf", backup_path: "/etc/postgresql.conf.guardlynx-20261104-101500.bak", diff: DIFF, notes: [], status: "applied_restart_required",
    tested: { ok: true }, reloaded: false, restart_required: true, rollback_available: true, applied_by: "admin@example.com" }] });
  api.post.mockImplementation((url) => (url.endsWith("/rollback") ? ok({ success: true, file: "/etc/postgresql.conf",
    backup_path: "/etc/postgresql.conf.guardlynx-20261104-101500.bak" }) : ok({})));
  render(<MemoryRouter><ApmSetup agent="" focus={null} tick={0} /></MemoryRouter>);
  fireEvent.click(await screen.findByRole("button", { name: /Rollback/ }));
  expect(api.post).not.toHaveBeenCalled();
  expect(screen.getByText("Restore the backup?")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Restore backup" }));
  await screen.findByText(/Restored \/etc\/postgresql.conf.guardlynx-20261104-101500.bak/);
  expect(api.post).toHaveBeenCalledWith("/apm/configure/changes/7/rollback", { reload: false }, expect.anything());
});

test("Kill session: in-page confirm, audited call, grant hint on refusal", async () => {
  api.post.mockImplementation(() => ok({ success: false, error: "ORA-01031: insufficient privileges", hint: "GRANT ALTER SYSTEM TO GUARDLYNX_MON;" }));
  render(<SessionActions agent="erp-db-01" engine="oracle" service="PRODCDB" row={{ session_id: "132,4411", user_name: "APPS", statement: "SELECT ?" }} />);
  fireEvent.click(screen.getByRole("button", { name: /Kill session/ }));
  expect(api.post).not.toHaveBeenCalled();
  expect(screen.getByRole("alertdialog", { name: "Confirm kill" })).toHaveTextContent("Kill session 132,4411 (APPS) on PRODCDB?");
  fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /Cancel query/ }));
  fireEvent.click(screen.getByRole("button", { name: "Yes, cancel the query" }));
  await screen.findByText(/GRANT ALTER SYSTEM TO GUARDLYNX_MON/);
  expect(api.post).toHaveBeenCalledWith("/apm/db/kill-session", expect.objectContaining({ agent_name: "erp-db-01", engine: "oracle",
    service_name: "PRODCDB", session_id: "132,4411", mode: "cancel" }), expect.anything());
});

test("Kill / Trace buttons appear only when /response/kill and /response/trace exist (probe → 422)", async () => {
  api.post.mockImplementation((url) => Promise.resolve({ status: url === "/response/kill" ? 422 : 405, data: {} }));
  render(<KillTraceButtons agent="erp-app-01" pid={4120} processName="java (weblogic.Server)" wholeServer label="weblogic WLS_FORMS" />);
  await screen.findByRole("button", { name: /Kill process/ });
  expect(screen.queryByRole("button", { name: /Trace/ })).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /Kill process/ }));
  expect(screen.getByRole("alertdialog")).toHaveTextContent(/stops every request and session of that server/);
  expect(api.post.mock.calls.filter((c) => c[0] === "/response/kill" && c[1]?.pid)).toHaveLength(0);
  fireEvent.click(screen.getByRole("button", { name: "Yes, kill it" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/response/kill", expect.objectContaining({ agent_name: "erp-app-01", pid: 4120 }), expect.anything()));
});
