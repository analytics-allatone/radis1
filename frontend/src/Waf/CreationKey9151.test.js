import React from "react";
import { render, screen, fireEvent, within, waitFor } from "@testing-library/react";
import "@testing-library/jest-dom";
import { MemoryRouter } from "react-router-dom";

import api from "../api/api";
import CloudPage, { SshPrivateEditor } from "../Cloud/CloudPage";
import { NodeRemote, GatewayUpdates } from "./WafNodeOps";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), patch: jest.fn(), delete: jest.fn() } }));

const ok = (data, message) => Promise.resolve({ data: { data, message } });
const NODE = { id: 7, name: "Allatone-WAF-Cloud-01" };
const KEYS = [{ id: 3, name: "ha-key", fingerprint: "SHA256:ha", has_private_key: true, attached: true }, { id: 4, name: "laptop", fingerprint: "SHA256:lp", has_private_key: false, attached: false }];
const INFO = { node: NODE, access: null, identity: null, setup: null, library: true, suggested_host: "140.238.1.9", suggested_user: "opc", cloud: true, keys: KEYS,
  creation_key: KEYS[0], attached_without_private: [], units: ["keepalived"], tail: { min: 10, max: 2000, default: 200 } };
const PEM = "-----BEGIN OPENSSH PRIVATE KEY-----\n" + "b3BlbnNzaC1rZXktdjEAAAAA".repeat(6) + "\n-----END OPENSSH PRIVATE KEY-----";

beforeEach(() => { jest.clearAllMocks(); });

test("a machine created with a stored key is set up in one step, with nothing to run on the host", async () => {
  let cur = INFO;
  api.get.mockImplementation(() => ok(cur));
  api.post.mockImplementation(() => { cur = { ...INFO, access: { host: "140.238.1.9", port: 22, username: "opc", use_sudo: true, container: "sentinel-waf", ssh_key_id: 3, ready: true, host_key_fingerprint: "SHA256:host" } };
    return ok({ ok: true, host_key_fingerprint: "SHA256:host", host_key_first_seen: true, key: { id: 3, name: "ha-key" }, access: cur.access }, "signed in"); });
  render(<NodeRemote node={NODE} onClose={() => {}} />);
  const box = await screen.findByRole("group", { name: "Creation key" });
  expect(box).toHaveTextContent("created with the SSH key ha-key");
  expect(box).toHaveTextContent("opc@140.238.1.9");
  expect(api.post).not.toHaveBeenCalled();
  fireEvent.click(within(box).getByRole("button", { name: "Set up with the creation key" }));
  await screen.findByText(/Signed in with ha-key\. Host key SHA256:host stored now/);
  expect(api.post).toHaveBeenCalledWith("/waf/admin/nodes/7/access/creation-key", {}, expect.anything());
  await waitFor(() => expect(screen.getByRole("tab", { name: "Containers" })).toBeEnabled());
  // with such a key there are no lines to run on the host
  expect(screen.getByLabelText("Sign in with")).toHaveValue("3");
  expect(screen.getByText(/With this key nothing has to be prepared on the host/)).toBeInTheDocument();
  expect(screen.queryByText("Once, on the gateway host")).toBeNull();
});

test("the key is chosen in the form; only keys whose private half is stored are offered", async () => {
  api.get.mockImplementation(() => ok({ ...INFO, creation_key: null, cloud: false, identity: { fingerprint: "SHA256:console" }, setup: "# bash\nuseradd guardlynx" }));
  api.put.mockImplementation((url, body) => ok({ access: { ...body, ready: false } }));
  render(<NodeRemote node={NODE} onClose={() => {}} />);
  const sel = await screen.findByLabelText("Sign in with");
  expect(within(sel).getAllByRole("option").map((o) => o.textContent)).toEqual([
    "the console's own key (the host is prepared once with the lines below)", "ha-key - attached when this machine was created"]);
  expect(screen.getByText("Once, on the gateway host")).toBeInTheDocument();
  fireEvent.change(sel, { target: { value: "3" } });
  expect(screen.getByLabelText("User on the host")).toHaveValue("opc");          // the image's user, not guardlynx
  expect(screen.queryByText("Once, on the gateway host")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.put).toHaveBeenCalledWith("/waf/admin/nodes/7/access",
    { host: "140.238.1.9", port: 22, username: "opc", use_sudo: true, container: "sentinel-waf", ssh_key_id: 3 }, expect.anything()));
  await screen.findByText("Saved. Press Test.");
});

test("a machine whose key has no private half stored says where to add it", async () => {
  api.get.mockImplementation(() => ok({ ...INFO, creation_key: null, keys: [{ ...KEYS[0], has_private_key: false }], attached_without_private: ["ha-key"] }));
  render(<NodeRemote node={NODE} onClose={() => {}} />);
  expect(await screen.findByText(/This machine was created with the SSH key ha-key\. Add its private key under Administration, Cloud & SSH keys/)).toBeInTheDocument();
  expect(screen.queryByRole("group", { name: "Creation key" })).toBeNull();
});

test("the private key is pasted in a form, stored with Save, and never shown again", async () => {
  const saved = jest.fn();
  api.put.mockImplementationOnce(() => Promise.reject({ response: { data: { detail: "this private key is not the pair of “ha-key”" } } }))
    .mockImplementation(() => ok({ id: 3, has_private_key: true }, "private key stored"));
  render(<SshPrivateEditor sshKey={{ id: 3, name: "ha-key", fingerprint: "SHA256:ha" }} onSaved={saved} onClose={() => {}} />);
  expect(screen.getByText(/whoever controls the RADIS server controls those machines/)).toBeInTheDocument();
  const save = screen.getByRole("button", { name: "Save" });
  expect(save).toBeDisabled();
  fireEvent.change(screen.getByLabelText("Private key (the file without .pub)"), { target: { value: PEM } });
  fireEvent.click(save);
  expect(await screen.findByRole("alert")).toHaveTextContent("is not the pair of");
  fireEvent.change(screen.getByLabelText(/Passphrase of the key/), { target: { value: "pp" } });
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(saved).toHaveBeenCalled());
  expect(api.put).toHaveBeenLastCalledWith("/cloud/ssh-keys/3/private-key", { private_key: PEM, passphrase: "pp" }, expect.anything());
  expect(screen.getByLabelText(/Passphrase of the key/)).toHaveAttribute("type", "password");
});

test("Cloud & SSH keys shows which keys have their private half; removing it asks first", async () => {
  const keys = [{ id: 3, name: "ha-key", key_type: "ssh-ed25519", bits: 256, fingerprint: "SHA256:ha", add_to_gateways: true, has_private_key: true, private_by: "admin@example.com" },
    { id: 4, name: "laptop", key_type: "ssh-rsa", bits: 4096, fingerprint: "SHA256:lp", add_to_gateways: false, has_private_key: false }];
  api.get.mockImplementation((url) => ok(url === "/cloud/ssh-keys" ? keys : []));
  api.delete.mockImplementation(() => ok({}, "private key removed"));
  render(<MemoryRouter><CloudPage /></MemoryRouter>);
  const row = (await screen.findByText("ha-key")).closest("tr");                          // eslint-disable-line testing-library/no-node-access
  expect(row).toHaveTextContent("stored");
  expect(row).toHaveTextContent("by admin@example.com");
  expect(screen.getByRole("button", { name: "Add the private key of laptop" })).toBeInTheDocument();
  fireEvent.click(within(row).getByRole("button", { name: "Remove the private key of ha-key" }));
  expect(api.delete).not.toHaveBeenCalled();
  expect(screen.getByText(/Remove the stored private key of ha-key\?/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Add the private key of laptop" }));
  expect(await screen.findByRole("form", { name: "Private key of laptop" })).toBeInTheDocument();
});

test("the update card offers the one-step setup for a machine with a stored creation key", async () => {
  const n = { id: 7, name: NODE.name, status: "online", version: "9.13.0", needs_update: true, can_update: false, group: "Cloud", healthy_peers: ["x"], last_healthy: false,
    why_not: "SSH access is not set up yet - press 'Set up with the creation key' (key “ha-key”)", creation_key: { id: 3, name: "ha-key" } };
  let d = { latest_version: "9.14.0", nodes: [n], job: null, running: false };
  api.get.mockImplementation(() => ok(d));
  api.post.mockImplementation(() => { d = { ...d, nodes: [{ ...n, can_update: true, why_not: null, creation_key: null }] }; return ok({ ok: true }, "signed in to 140.238.1.9 as opc with “ha-key”"); });
  render(<GatewayUpdates />);
  expect(await screen.findByRole("checkbox", { name: `Update ${NODE.name}` })).toBeDisabled();
  fireEvent.click(screen.getByRole("button", { name: `Set up ${NODE.name} with the creation key` }));
  expect(await screen.findByRole("status")).toHaveTextContent("signed in to 140.238.1.9 as opc");
  expect(api.post).toHaveBeenCalledWith("/waf/admin/nodes/7/access/creation-key", {}, expect.anything());
  await waitFor(() => expect(screen.getByRole("checkbox", { name: `Update ${NODE.name}` })).toBeEnabled());
  expect(screen.queryByRole("button", { name: /with the creation key/ })).toBeNull();
});
