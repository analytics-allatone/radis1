/**
 * Backups (v9.3): empty states that say what to set up; Destinations (add with secrets never echoed, Test steps,
 * permissions, in-page delete confirm, Save / Cancel); Policies (database form fed by the agent's services, the
 * encryption key shown once with download, Backup now, in-page delete); History (live run row, run drawer with step
 * log, Retry, Cancel confirm, download link, restore steps); admin-only message; URL state.
 */
import React from "react";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

import BackupsPage from "./BackupsPage";
import { bytes, dur, whatText, keepText, stateClass, pct } from "./backup";
import api from "../api/api";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), patch: jest.fn(), put: jest.fn(), delete: jest.fn() } }));

const ok = (data, message = "ok") => Promise.resolve({ data: { status: "success", data, message } });
const CATALOG = {
  providers: [{ id: "oci", storage_classes: ["Standard", "InfrequentAccess", "Archive"], sse: ["none", "kms"] },
    { id: "s3", storage_classes: ["STANDARD", "STANDARD_IA"], sse: ["none", "AES256", "aws:kms"] },
    { id: "azure", storage_classes: ["Hot", "Cool"], sse: ["none"] }, { id: "gcs", storage_classes: ["STANDARD"], sse: ["none", "kms"] },
    { id: "s3compat", storage_classes: ["STANDARD"], sse: ["none", "AES256"] }],
  engines: [{ engine: "postgresql", methods: [{ id: "pg_dump", label: "pg_dump -Fc (logical, per database)" }, { id: "pg_basebackup", label: "pg_basebackup" }] }],
  app_presets: [{ id: "nginx", label: "nginx configuration", linux: ["/etc/nginx"], windows: ["C:\\nginx\\conf"], excludes: [] }, { id: "custom", label: "Custom paths", linux: [], windows: [], excludes: [] }],
  guardlynx_items: ["database", "env", "compose", "certs", "mosquitto", "vpn"],
};
const DEST = { id: 4, name: "prod-s3", provider: "s3", bucket: "glx-backups", prefix: "guardlynx", region: "ap-south-1", enabled: true, used_by: 1,
  credential_hint: "access key AKIA...MPLE", has_credentials: true, last_test_at: "2026-11-06T09:00:00Z", last_test_ok: true,
  last_test_detail: [{ step: "write", ok: true, detail: "write guardlynx/.guardlynx-test/t.txt (67 bytes)" }, { step: "read", ok: true, detail: "read" }, { step: "delete", ok: true, detail: "deleted" }],
  iam: { format: "json", text: '{"Version": "2012-10-17"}', notes: ["Attach to a dedicated IAM user"] } };
const POLICY = { id: 7, name: "ERP nightly", kind: "database", agent_name: "erp-db-01", destination_id: 4, destination: { id: 4, name: "prod-s3", provider: "s3", bucket: "glx-backups" },
  enabled: true, source: { engine: "postgresql", method: "pg_dump", service_name: "erp-pg" }, schedule: { mode: "daily", time: "02:00", timezone: "Asia/Kolkata" },
  schedule_text: "Daily at 02:00 (Asia/Kolkata)", keep_last: 7, keep_days: null, options: { encrypt: true }, encryption_key_id: "1345a774ab108cdb",
  next_run_at: "2026-11-06T20:30:00Z", last_run: { id: 12, state: "done", created_at: "2026-11-05T20:30:00Z" }, last_success_at: "2026-11-05T20:31:00Z" };
const RUN_DONE = { id: 12, policy_id: 7, policy_name: "ERP nightly", kind: "database", agent_name: "erp-db-01", trigger: "schedule", state: "done", size_bytes: 52428800,
  duration_s: 95, created_at: "2026-11-05T20:30:00Z", started_at: "2026-11-05T20:30:01Z", finished_at: "2026-11-05T20:31:36Z", encrypted: true, key_id: "1345a774ab108cdb",
  checksum: "e3736f050cbdcdd8cb953a7e0c30707ab1aae96a2fed5665c7f116ce86210910", progress: { phase: "done" },
  objects: [{ key: "guardlynx/erp-nightly/2026/11/05/erp-nightly-20261105-203000-run12-erp.dump.enc", role: "backup", size: 52428800 },
    { key: "guardlynx/erp-nightly/2026/11/05/erp-nightly-20261105-203000-run12-erp.dump.enc.manifest.json", role: "manifest", size: 900 }] };
const RUN_ACTIVE = { ...RUN_DONE, id: 13, state: "uploading", trigger: "manual", size_bytes: null, duration_s: null, finished_at: null, checksum: null, objects: [],
  progress: { phase: "uploading", bytes_done: 26214400, bytes_total: 52428800, parts_done: 1, parts_total: 2 } };
const RUN_FAILED = { ...RUN_DONE, id: 11, state: "failed", error: "agent: not enough free space in /var/tmp/guardlynx-backup: 0.20 GB free", objects: [], checksum: null, size_bytes: null };

let state;
const page = (url = "/app/backups") => render(<MemoryRouter initialEntries={[url]}><BackupsPage /></MemoryRouter>);

beforeEach(() => {
  jest.clearAllMocks();
  state = { destinations: [], policies: [], runs: [], forbidden: false };
  api.get.mockImplementation((url) => {
    if (state.forbidden) return Promise.reject({ response: { status: 403, data: { detail: "only an admin can manage backups" } } });
    if (url === "/backups/catalog") return ok(CATALOG);
    if (url === "/backups/overview") return ok({ destinations: state.destinations.length, policies: state.policies.length, enabled_policies: state.policies.length, last_24h: { done: 1, failed: 1 },
      active_runs: state.runs.filter((r) => r.state === "uploading").length, next_runs: state.policies.length ? [{ policy_id: 7, name: "ERP nightly", at: "2026-11-06T20:30:00Z" }] : [],
      stale_policies: [], loop: { max_concurrent: 3 }, self_backup: { pg_dump: "/usr/bin/pg_dump" } });
    if (url === "/backups/destinations") return ok(state.destinations);
    if (url === "/backups/policies") return ok(state.policies);
    if (url === "/backups/runs") return ok({ items: state.runs, total: state.runs.length });
    if (url === "/backups/agents") return ok([{ agent_name: "erp-db-01", os: "Linux", os_key: "linux", online: true, agent_version: "9.3.0", supports_backup: true }]);
    if (url === "/backups/sources") return ok({ agent: { agent_name: "erp-db-01", os_key: "linux" }, services: [{ engine: "postgresql", service_name: "erp-pg", host: "127.0.0.1", port: 5432, methods: ["pg_dump", "pg_basebackup"] }] });
    if (url === "/cloud/accounts") return ok([]);
    const m = url.match(/^\/backups\/runs\/(\d+)$/);
    if (m) return ok({ ...state.runs.find((r) => r.id === Number(m[1])), steps: [{ t: "2026-11-05T20:30:00Z", step: "queued", detail: "scheduled run" }, { t: "2026-11-05T20:31:36Z", step: "verified", detail: "52428800 bytes in the bucket = backup file" }] });
    if (/\/restore$/.test(url)) return ok({ manual: true, note: "Restore is manual: RADIS never overwrites a database or a server by itself.",
      steps: [{ title: "Download the backup", shell: "Linux - bash as root", commands: ["curl -fSL -o 'x' '<download link>'"] }, { title: "Restore with pg_restore", shell: "Linux - bash as root", commands: ["pg_restore -h <host> ..."] }] });
    return ok([]);
  });
  api.post.mockImplementation((url, body) => {
    if (url === "/backups/destinations") { state.destinations = [{ ...DEST, id: 5, name: body.name, provider: body.provider, bucket: body.bucket, last_test_at: null, last_test_detail: null, credential_hint: "access key AKIA...0000" }]; return ok(state.destinations[0], "destination added - run Test"); }
    if (/\/destinations\/\d+\/test$/.test(url)) return ok({ ok: false, steps: [{ step: "write", ok: false, detail: "put: HTTP 403 AccessDenied: Access Denied - the credential needs s3:PutObject on bucket 'glx-backups'" }] }, "test failed: put: HTTP 403 AccessDenied");
    if (url === "/backups/schedule/preview") return ok({ description: "Daily at 02:00 (Asia/Kolkata)", next: [{ utc: "2026-11-06T20:30:00Z", in_window: true }] });
    if (url === "/backups/policies") { state.policies = [{ ...POLICY, id: 9, name: body.name }]; return ok({ ...state.policies[0], encryption_key: "DZfnFwYd0iAcYtAmdeSmmHjJxuqwju9co6dMPhPbSVs=", encryption_key_id: "aa11bb22cc33dd44", encryption_key_warning: "Download this key now - it is shown only once." }, "policy saved - download the encryption key now"); }
    if (/\/policies\/\d+\/run$/.test(url)) { state.runs = [RUN_ACTIVE, ...state.runs]; return ok(RUN_ACTIVE, "backup run #13 queued"); }
    if (/\/runs\/\d+\/download-link$/.test(url)) return ok({ links: [{ key: RUN_DONE.objects[0].key, role: "backup", size: 1, url: "https://glx-backups.s3.ap-south-1.amazonaws.com/x?X-Amz-Signature=abc", expires_at: "2026-11-06T10:15:00Z" }] }, "link(s) valid 15 min");
    if (/\/runs\/\d+\/retry$/.test(url)) return ok({ id: 14 }, "run #14 queued (retry of #11)");
    if (/\/runs\/\d+\/cancel$/.test(url)) return ok({ ...RUN_ACTIVE, state: "cancelling" }, "run #13 cancelling");
    return ok({});
  });
  api.delete.mockImplementation(() => { state.destinations = []; return ok({ id: 4 }, "destination 'prod-s3' deleted (the bucket was not touched)"); });
  global.URL.createObjectURL = jest.fn(() => "blob:x");
  global.URL.revokeObjectURL = jest.fn();
});

test("empty states say what to set up", async () => {
  page();
  expect(await screen.findByText(/No backup has run yet/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("tab", { name: "Destinations" }));
  expect(await screen.findByText(/No destination yet/)).toBeInTheDocument();
  expect(screen.getByText(/writes, reads back and deletes a small object/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("tab", { name: "Policies" }));
  expect(await screen.findByText(/No backup policy yet/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: /New policy/ })).toBeDisabled();
});

test("only admins: the page says so", async () => {
  state.forbidden = true;
  page();
  expect(await screen.findByText("Only an admin can manage backups.")).toBeInTheDocument();
});

test("add a destination (secret sent once, never shown), test it, permissions, delete with in-page confirm", async () => {
  page("/app/backups?tab=destinations");
  await screen.findByText(/No destination yet/);
  fireEvent.click(screen.getByRole("button", { name: "Add destination" }));
  const form = await screen.findByRole("form", { name: "Backup destination" });
  fireEvent.click(within(form).getByRole("radio", { name: "Amazon S3" }));
  fireEvent.change(within(form).getByLabelText("Name"), { target: { value: "prod-s3" } });
  fireEvent.change(within(form).getByLabelText("Bucket"), { target: { value: "glx-backups" } });
  fireEvent.change(within(form).getByLabelText("Region"), { target: { value: "ap-south-1" } });
  fireEvent.change(within(form).getByLabelText("Access key ID"), { target: { value: "AKIAEXAMPLEEXAMPLE00" } });
  fireEvent.change(within(form).getByLabelText("Secret access key"), { target: { value: "Very-Secret-Key" } });
  fireEvent.change(within(form).getByLabelText("Server-side encryption"), { target: { value: "AES256" } });
  fireEvent.click(within(form).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/backups/destinations", expect.objectContaining({ provider: "s3", bucket: "glx-backups", region: "ap-south-1",
    sse: "AES256", secret_access_key: "Very-Secret-Key" }), expect.anything()));
  expect(await screen.findByText(/destination added/)).toBeInTheDocument();
  expect(screen.queryByText(/Very-Secret-Key/)).not.toBeInTheDocument();
  expect(screen.getByText("access key AKIA...0000")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Test prod-s3" }));
  expect(await screen.findByText(/test failed: put: HTTP 403 AccessDenied/)).toBeInTheDocument();
  state.destinations = [DEST];
  fireEvent.click(screen.getByRole("button", { name: "Test prod-s3" }));
  await screen.findByLabelText("Test steps of prod-s3");
  fireEvent.click(screen.getByRole("button", { name: "Permissions for prod-s3" }));
  expect(screen.getByLabelText("Policy for prod-s3")).toHaveTextContent("2012-10-17");
  fireEvent.click(screen.getByRole("button", { name: "Delete prod-s3" }));
  const dlg = screen.getByRole("alertdialog", { name: "Confirm delete" });
  expect(dlg).toHaveTextContent("Nothing in the bucket is touched");
  fireEvent.click(within(dlg).getByRole("button", { name: "Delete" }));
  await waitFor(() => expect(api.delete).toHaveBeenCalledWith("/backups/destinations/4", expect.anything()));
});

test("new database policy from the agent's services; the encryption key is shown once with a download", async () => {
  state.destinations = [DEST];
  page("/app/backups?tab=policies");
  await screen.findByText(/No backup policy yet/);
  fireEvent.click(screen.getByRole("button", { name: /New policy/ }));
  const form = await screen.findByRole("form", { name: "Backup policy" });
  fireEvent.change(within(form).getByLabelText("Name"), { target: { value: "ERP nightly" } });
  await waitFor(() => expect(within(form).getByRole("option", { name: /erp-db-01/ })).toBeInTheDocument());
  fireEvent.change(within(form).getByLabelText("Agent"), { target: { value: "erp-db-01" } });
  await waitFor(() => expect(within(form).getByRole("option", { name: /erp-pg/ })).toBeInTheDocument());
  fireEvent.change(within(form).getByLabelText("Service"), { target: { value: "erp-pg" } });
  expect(within(form).getByLabelText("Method")).toHaveValue("pg_dump");
  fireEvent.change(within(form).getByLabelText("Schedule"), { target: { value: "daily" } });
  expect(await within(form).findByLabelText("Next runs")).toHaveTextContent("Daily at 02:00 (Asia/Kolkata)");
  fireEvent.click(within(form).getByLabelText(/Encrypt before upload/));
  expect(within(form).getByText(/shown once after Save/)).toBeInTheDocument();
  fireEvent.click(within(form).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/backups/policies", expect.objectContaining({ kind: "database", agent_name: "erp-db-01", destination_id: 4,
    source: expect.objectContaining({ engine: "postgresql", method: "pg_dump", service_name: "erp-pg" }), schedule: expect.objectContaining({ mode: "daily", time: "02:00" }),
    options: expect.objectContaining({ encrypt: true }) }), expect.anything()));
  const key = await screen.findByRole("alertdialog", { name: "Encryption key" });
  expect(key).toHaveTextContent("DZfnFwYd0iAcYtAmdeSmmHjJxuqwju9co6dMPhPbSVs=");
  expect(key).toHaveTextContent("shown only once");
  fireEvent.click(within(key).getByRole("button", { name: /Download key file/ }));
  expect(URL.createObjectURL).toHaveBeenCalled();
  fireEvent.click(within(key).getByRole("button", { name: "Done" }));
  expect(screen.queryByRole("alertdialog", { name: "Encryption key" })).not.toBeInTheDocument();
  expect(screen.queryByText("DZfnFwYd0iAcYtAmdeSmmHjJxuqwju9co6dMPhPbSVs=")).not.toBeInTheDocument();
});

test("Backup now opens the history with the live run", async () => {
  state.destinations = [DEST];
  state.policies = [POLICY];
  state.runs = [RUN_DONE];
  page("/app/backups?tab=policies");
  expect(await screen.findByText("Daily at 02:00 (Asia/Kolkata)")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Backup now ERP nightly" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/backups/policies/7/run", {}, expect.anything()));
  expect((await screen.findAllByLabelText("Progress of run 13"))[0]).toHaveTextContent("25 MB of 50 MB");
  expect(await screen.findByRole("dialog", { name: "Backup run 13" })).toBeInTheDocument();      // the new run opens in the drawer
  expect(screen.getByText(/live · refreshes every 4 s/)).toBeInTheDocument();
});

test("run drawer: step log, download link, restore steps; failed run retry; active run cancel confirm", async () => {
  state.destinations = [DEST];
  state.policies = [POLICY];
  state.runs = [RUN_ACTIVE, RUN_DONE, RUN_FAILED];
  page("/app/backups?run=12");
  const log = await screen.findByLabelText("Step log");
  expect(log).toHaveTextContent("52428800 bytes in the bucket = backup file");
  fireEvent.click(screen.getByRole("button", { name: /Get download link/ }));
  expect(await screen.findByLabelText("Download links")).toHaveTextContent("anyone with the link can download");
  expect(screen.getByLabelText("Restore steps")).toHaveTextContent("Restore is manual");
  expect(screen.getByLabelText("Restore steps")).toHaveTextContent("Linux - bash as root");
  fireEvent.click(screen.getByRole("button", { name: /Download .log/ }));
  fireEvent.click(screen.getAllByRole("button", { name: "Close" })[0]);
  fireEvent.click(await screen.findByRole("button", { name: /#11 ERP nightly/ }));
  fireEvent.click(await screen.findByRole("button", { name: /Retry/ }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/backups/runs/11/retry", {}, expect.anything()));
  fireEvent.click(screen.getAllByRole("button", { name: "Close" })[0]);
  fireEvent.click(await screen.findByRole("button", { name: /#13 ERP nightly/ }));
  fireEvent.click(await screen.findByRole("button", { name: /Cancel run/ }));
  const dlg = screen.getByRole("alertdialog", { name: "Confirm cancel" });
  fireEvent.click(within(dlg).getByRole("button", { name: "Cancel the run" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/backups/runs/13/cancel", {}, expect.anything()));
});

test("helpers", () => {
  expect(bytes(52428800)).toBe("50 MB");
  expect(bytes(512)).toBe("512 B");
  expect(dur(95)).toBe("1 min 35s");
  expect(whatText(POLICY)).toBe("postgresql · pg_dump · erp-pg");
  expect(whatText({ kind: "app", source: { paths: ["/etc/nginx"], preset: "nginx", excludes: ["*.log"] } })).toBe("1 path(s) · nginx · 1 exclude(s)");
  expect(keepText({ keep_last: 7, keep_days: 30 })).toBe("last 7 + 30 days");
  expect(keepText({})).toBe("everything");
  expect(stateClass("failed")).toBe("bk-bad");
  expect(pct({ bytes_done: 5, bytes_total: 10 })).toBe(50);
});
