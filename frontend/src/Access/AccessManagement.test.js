/**
 * Users page (v9.3): real users from /rbac/users with role, scope, 2FA and status; Add user in a drawer
 * (role, scope picker, Save / Cancel); disable and reset 2FA confirmed in the page; tabs in the URL;
 * Organizations only for super admins; read-only for users without write on "users".
 */
import React from "react";
import { render, screen, fireEvent, waitFor, within, act } from "@testing-library/react";
import { MemoryRouter, Routes, Route, useLocation } from "react-router-dom";

import AccessManagement from "./AccessManagement";
import api from "../api/api";
import { setMe, resetMe } from "../hooks/useMe";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), delete: jest.fn() } }));

const ok = (data, message = "ok") => Promise.resolve({ data: { status: "success", data, message } });
const PERMS_ADMIN = { users: "write", events: "write" };
const ME_SUPER = { id: 1, email: "root@x", role: "super_admin", role_name: "Super admin", is_super_admin: true,
  organization: null, home_organization: { id: 1, name: "Default", slug: "default" },
  organizations: [{ id: 1, name: "Default", slug: "default" }, { id: 2, name: "Acme", slug: "acme" }],
  permissions: PERMS_ADMIN, effective_permissions: PERMS_ADMIN };
const USERS = [
  { id: 1, name: "Root", email: "root@x", is_active: true, two_fa_enabled: true, org_id: 1, org_name: "Default", role_id: 1,
    role_name: "Super admin", role_key: "super_admin", tier: "super_admin", scope: { kind: "all", ids: [], labels: [] } },
  { id: 7, name: "Asha", email: "asha@x", is_active: true, two_fa_enabled: true, org_id: 1, org_name: "Default", role_id: 3,
    role_name: "Security analyst", role_key: "analyst", tier: "analyst", scope: { kind: "groups", ids: [10], labels: ["finance"] } },
];
const ROLES = [
  { id: 1, name: "Super admin", builtin_key: "super_admin", is_builtin: true, org_id: null, permissions: {}, users: 1 },
  { id: 3, name: "Security analyst", builtin_key: "analyst", is_builtin: true, org_id: null, permissions: {}, users: 1 },
  { id: 5, name: "Read-only", builtin_key: "read_only", is_builtin: true, org_id: null, permissions: {}, users: 0 },
  { id: 9, name: "Acme auditors", builtin_key: null, is_builtin: false, org_id: 2, permissions: {}, users: 0 },
];
const OPTIONS = { org_id: 1, sites: [], groups: [{ id: 10, name: "finance" }], agents: [{ id: 100, name: "web-01" }] };

let meNow = ME_SUPER;
const meIs = (m) => { meNow = m; act(() => setMe(m)); };

function Probe() { const l = useLocation(); return <output data-testid="url">{l.pathname + l.search}</output>; }
const page = (url = "/app/access") => render(
  <MemoryRouter initialEntries={[url]}><Routes><Route path="/app/access" element={<><AccessManagement /><Probe /></>} /></Routes></MemoryRouter>);

beforeEach(() => {
  jest.clearAllMocks();
  meIs(ME_SUPER);
  api.get.mockImplementation((url) => {
    if (url === "/rbac/users") return ok(USERS);
    if (url === "/rbac/roles") return ok(ROLES);
    if (url === "/rbac/catalog") return ok({ modules: [], builtin_roles: [], levels: ["none", "read", "write"] });
    if (url === "/rbac/organizations") return ok([{ id: 1, name: "Default", slug: "default", is_default: true, settings: {}, counts: { users: 2, agents: 3, sites: 0, groups: 1 } },
      { id: 2, name: "Acme", slug: "acme", is_default: false, settings: {}, counts: { users: 0, agents: 0, sites: 0, groups: 0 } }]);
    if (url === "/rbac/scope-options") return ok(OPTIONS);
    if (url === "/me") return ok(meNow);
    return ok(null);
  });
  api.post.mockImplementation(() => ok({ id: 8 }));
  api.put.mockImplementation(() => ok({}));
});
afterEach(() => act(() => resetMe()));

test("lists the organization's users with role, scope, 2FA and status", async () => {
  page();
  const row = (await screen.findByText("asha@x")).closest("tr"); // eslint-disable-line testing-library/no-node-access
  expect(within(row).getByText("Security analyst")).toBeInTheDocument();
  expect(within(row).getByText("Groups: finance")).toBeInTheDocument();
  expect(within(row).getByText("on")).toBeInTheDocument();
  // your own row: no disable / delete
  const mine = screen.getByText("root@x").closest("tr"); // eslint-disable-line testing-library/no-node-access
  expect(within(mine).queryByRole("button", { name: /Delete/ })).toBeNull();
  expect(screen.getByRole("tab", { name: /Organizations/ })).toBeInTheDocument();
});

test("Add user: drawer with role and scope, Save posts, Cancel closes without saving", async () => {
  page();
  await screen.findByText("asha@x");
  fireEvent.click(screen.getByRole("button", { name: /Add user/ }));
  const form = await screen.findByRole("form", { name: "Add user" });
  fireEvent.click(within(form).getByRole("button", { name: "Cancel" }));
  await waitFor(() => expect(screen.queryByRole("form", { name: "Add user" })).toBeNull());
  expect(api.post).not.toHaveBeenCalled();

  fireEvent.click(screen.getByRole("button", { name: /Add user/ }));
  const f2 = await screen.findByRole("form", { name: "Add user" });
  fireEvent.change(within(f2).getByLabelText("Email"), { target: { value: "new@x.in" } });
  fireEvent.change(within(f2).getByLabelText("Initial password"), { target: { value: "Very-long-pass-2026" } });
  expect(within(within(f2).getByLabelText("Role")).queryByText(/Acme auditors/)).toBeNull();   // other org's custom role
  fireEvent.change(within(f2).getByLabelText("Role"), { target: { value: "3" } });
  fireEvent.click(within(f2).getByLabelText("Groups"));
  fireEvent.click(await within(f2).findByLabelText(/finance/));
  fireEvent.click(within(f2).getByRole("button", { name: "Create user" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/rbac/users", expect.objectContaining({
    email: "new@x.in", role_id: 3, scope_kind: "groups", scope_ids: [10], org_id: 1 }), expect.anything()));
  expect(await screen.findByText("User new@x.in created")).toBeInTheDocument();
});

test("disable and reset 2FA are confirmed in the page", async () => {
  page();
  const row = (await screen.findByText("asha@x")).closest("tr"); // eslint-disable-line testing-library/no-node-access
  fireEvent.click(within(row).getByRole("button", { name: "Disable asha@x" }));
  const confirm = await screen.findByRole("alertdialog", { name: "Disable account" });
  fireEvent.click(within(confirm).getByRole("button", { name: "Cancel" }));
  expect(api.put).not.toHaveBeenCalled();
  fireEvent.click(within(row).getByRole("button", { name: "Reset 2FA for asha@x" }));
  fireEvent.click(within(await screen.findByRole("alertdialog", { name: "Reset 2FA" })).getByRole("button", { name: "Reset 2FA" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/rbac/users/7/reset-2fa", {}, expect.anything()));
});

test("tabs live in the URL; non-super admins have no Organizations tab; read-only shows a notice", async () => {
  page("/app/access?tab=sites");
  expect(await screen.findByText(/No sites yet/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("tab", { name: /Roles/ }));
  expect(screen.getByTestId("url")).toHaveTextContent("tab=roles");
  meIs({ ...ME_SUPER, is_super_admin: false, role_name: "Auditor", permissions: { users: "read" }, effective_permissions: { users: "read" } });
  expect(await screen.findByText(/Read-only access: you can review users/)).toBeInTheDocument();
  expect(screen.queryByRole("tab", { name: /Organizations/ })).toBeNull();
});

test("no read access to users: the page says so", async () => {
  meIs({ ...ME_SUPER, is_super_admin: false, role_name: "Read-only", permissions: { users: "none" }, effective_permissions: { users: "none" } });
  page();
  expect(await screen.findByText(/cannot see user management/)).toBeInTheDocument();
});
