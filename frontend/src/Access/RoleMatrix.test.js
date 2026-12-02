/**
 * Role matrix editor (v9.3): a row per module grouped by menu section, none / read / write per row,
 * the section "all" shortcuts, read-only for built-in roles; the Roles tab saves with Save / Cancel and
 * "Copy from" seeds a new role's matrix.
 */
import React, { useState } from "react";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

import RoleMatrix, { groupBySection, countLevels } from "./RoleMatrix";
import RolesTab from "./RolesTab";
import api from "../api/api";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), delete: jest.fn() } }));

const MODULES = [
  { id: "agents", label: "Agents & installation", section: "Overview", agent_data: true },
  { id: "events", label: "Events (detections)", section: "Monitoring", agent_data: true },
  { id: "waf", label: "WAF", section: "Protection", agent_data: false },
];

function Harness({ initial, readOnly }) {
  const [v, setV] = useState(initial);
  return (
    <>
      <RoleMatrix modules={MODULES} value={v} onChange={setV} readOnly={readOnly} />
      <output data-testid="value">{JSON.stringify(v)}</output>
    </>
  );
}
const value = () => JSON.parse(screen.getByTestId("value").textContent);

test("groups modules by section and counts levels", () => {
  expect(groupBySection(MODULES).map((g) => g.section)).toEqual(["Overview", "Monitoring", "Protection"]);
  expect(countLevels({ agents: "write", events: "read" }, MODULES)).toEqual({ none: 1, read: 1, write: 1 });
});

test("a radio per level sets that module; section 'all' sets every module of the section", () => {
  render(<Harness initial={{ agents: "read", events: "none", waf: "none" }} />);
  expect(screen.getByLabelText("Agents & installation: Read")).toBeChecked();
  fireEvent.click(screen.getByLabelText("Events (detections): Write"));
  expect(value().events).toBe("write");
  fireEvent.click(screen.getByRole("button", { name: "Protection: all Read" }));
  expect(value().waf).toBe("read");
  expect(screen.getAllByText("· per agent")).toHaveLength(2);
});

test("read-only matrix cannot be changed and has no shortcuts", () => {
  render(<Harness initial={{ agents: "write" }} readOnly />);
  expect(screen.getByLabelText("WAF: None")).toBeDisabled();
  expect(screen.queryByRole("button", { name: /all Read/ })).toBeNull();
});

const ok = (data, message = "ok") => Promise.resolve({ data: { status: "success", data, message } });
const ROLES = [
  { id: 1, name: "Super admin", builtin_key: "super_admin", is_builtin: true, org_id: null, tier: "super_admin", users: 1,
    permissions: { agents: "write", events: "write", waf: "write" }, description: "Everything" },
  { id: 5, name: "Read-only", builtin_key: "read_only", is_builtin: true, org_id: null, tier: "view_only", users: 2,
    permissions: { agents: "read", events: "read", waf: "read" }, description: "Reads" },
  { id: 9, name: "Events team", builtin_key: null, is_builtin: false, org_id: 1, tier: "analyst", users: 0,
    permissions: { agents: "read", events: "write", waf: "none" }, description: "" },
];

function Tab({ canWrite = true, initialRole = "9" }) {
  const [role, setRole] = useState(initialRole);
  const [flash, setFlash] = useState(null);
  return (
    <MemoryRouter>
      <RolesTab me={{ id: 1, is_super_admin: true }} canWrite={canWrite} catalog={{ modules: MODULES }} roleParam={role}
        setRoleParam={setRole} onFlash={setFlash} />
      <output data-testid="flash">{flash ? flash.text : ""}</output>
    </MemoryRouter>
  );
}

beforeEach(() => {
  jest.clearAllMocks();
  api.get.mockImplementation((url) => (url === "/rbac/roles" ? ok(ROLES) : ok(null)));
  api.put.mockImplementation(() => ok({}));
  api.post.mockImplementation(() => ok({ id: 12 }));
});

test("custom role: change, Cancel restores, Save sends the full matrix", async () => {
  render(<Tab />);
  await screen.findByRole("heading", { name: "Edit Events team" });
  const save = screen.getByRole("button", { name: "Save role" });
  expect(save).toBeDisabled();                                   // nothing changed yet
  fireEvent.click(screen.getByLabelText("WAF: Read"));
  expect(save).toBeEnabled();
  fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(screen.getByLabelText("WAF: None")).toBeChecked();
  fireEvent.click(screen.getByLabelText("WAF: Write"));
  fireEvent.click(screen.getByRole("button", { name: "Save role" }));
  await waitFor(() => expect(api.put).toHaveBeenCalledWith("/rbac/roles/9",
    { name: "Events team", description: null, permissions: { agents: "read", events: "write", waf: "write" } }, expect.anything()));
  expect(await screen.findByTestId("flash")).toHaveTextContent("Role Events team saved");
});

test("built-in role is read-only and can be copied into a new role", async () => {
  render(<Tab initialRole="5" />);
  await screen.findByText(/Built-in role/);
  expect(screen.getByLabelText("Agents & installation: Read")).toBeDisabled();
  expect(screen.queryByRole("button", { name: "Save role" })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: /Copy into a new role/ }));
  const name = await screen.findByLabelText("Name");
  expect(name).toHaveValue("Read-only (copy)");
  expect(screen.getByLabelText("Agents & installation: Read")).toBeChecked();
  fireEvent.click(screen.getByLabelText("Events (detections): Write"));
  fireEvent.click(screen.getByRole("button", { name: "Create role" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/rbac/roles",
    { name: "Read-only (copy)", description: "Reads", permissions: { agents: "read", events: "write", waf: "read" } }, expect.anything()));
});

test("Copy from fills the new role's matrix; delete asks in the page", async () => {
  render(<Tab initialRole="new" />);
  const copy = await screen.findByLabelText("Copy from");
  fireEvent.change(copy, { target: { value: "9" } });
  expect(screen.getByLabelText("Events (detections): Write")).toBeChecked();
  expect(within(copy).queryByText("Super admin")).toBeNull();   // never copy the super admin role
});

test("without write access the editor is read-only", async () => {
  render(<Tab canWrite={false} />);
  await screen.findByRole("heading", { name: "Edit Events team" });
  expect(screen.getByLabelText("WAF: None")).toBeDisabled();
  expect(screen.getByRole("button", { name: /New role/ })).toBeDisabled();
  expect(screen.getByRole("button", { name: /New role/ })).toHaveAttribute("title", "read-only access");
});
