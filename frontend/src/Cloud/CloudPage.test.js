/**
 * Cloud & SSH keys (v9.0): empty states that explain what to do, add / test / delete an Oracle
 * Cloud account (key by paste or file, Save / Cancel, in-page confirm), launch defaults from live
 * dropdowns, SSH keys (add from a .pub file, toggle "add to new gateway machines", delete).
 */
import React from "react";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

import CloudPage from "./CloudPage";
import api from "../api/api";

jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), patch: jest.fn(), put: jest.fn(), delete: jest.fn() },
}));

const ok = (data, message = "ok") => Promise.resolve({ data: { status: "success", data, message } });
const fail = (status, detail) => Promise.reject({ response: { status, data: { detail } } });
const ACCOUNT = { id: 4, name: "prod-oci", region: "ap-mumbai-1", tenancy_ocid: "ocid1.tenancy.oc1..aaaatenancy", user_ocid: "ocid1.user.oc1..aaaauser",
  fingerprint: "11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00", compartment_ocid: "ocid1.compartment.oc1..aaaacomp", key_hint: "RSA 2048 · fingerprint …dd:ee:ff:00",
  defaults: {}, last_test_ok: true, last_test_at: "2026-11-01T10:00:00Z", last_test_detail: { user: "glx", availability_domains: ["AD-1"] }, in_use: { jobs: 0, load_balancers: 0 } };
const KEY = { id: 9, name: "ops laptop", key_type: "ssh-ed25519", bits: 256, fingerprint: "SHA256:abc", comment: "ops@bank", add_to_gateways: true };

const page = () => render(<MemoryRouter><CloudPage /></MemoryRouter>);
let state;
beforeEach(() => {
  jest.clearAllMocks();
  state = { accounts: [], keys: [] };
  api.get.mockImplementation((url) => {
    if (url === "/cloud/accounts") return ok(state.accounts);
    if (url === "/cloud/ssh-keys") return ok(state.keys);
    if (url.endsWith("/availability-domains")) return ok([{ name: "Uocm:AP-MUMBAI-1-AD-1" }]);
    if (url.endsWith("/subnets")) return ok([{ id: "ocid1.subnet.oc1..pub", name: "waf", cidr: "10.0.1.0/24", vcn: "prod", public: true }]);
    if (url.endsWith("/shapes")) return ok([{ shape: "VM.Standard.E4.Flex", flexible: true, ocpus_min: 1, ocpus_max: 64, memory_min_gb: 1, memory_max_gb: 1024 }]);
    if (url.endsWith("/images")) return ok({ families: [
      { os: "Oracle Linux", version: "9", label: "Oracle Linux 9", source: "platform", supported: true,
        images: [{ id: "ocid1.image.oc1..ol9", name: "Oracle-Linux-9.4", subscribed: true, source: "platform" }] },
      { os: "Canonical Ubuntu", version: "24.04", label: "Ubuntu 24.04", source: "platform", supported: true,
        images: [{ id: "ocid1.image.oc1..ub24", name: "Canonical-Ubuntu-24.04", subscribed: true, source: "platform" }] }],
      images: [], note: null });
    return ok([]);
  });
});

test("empty states say exactly how to create an OCI API key and an SSH key — no sample values", async () => {
  page();
  expect(await screen.findByText(/No Oracle Cloud account/)).toBeInTheDocument();
  expect(screen.getByText(/User → API keys → Add API key/)).toBeInTheDocument();
  expect(screen.getByText(/manage network-load-balancers/)).toBeInTheDocument();
  expect(screen.getByText(/No SSH key/)).toBeInTheDocument();
  expect(screen.getByText("ssh-keygen -t ed25519")).toBeInTheDocument();
  expect(screen.queryByRole("table")).not.toBeInTheDocument();
});

test("add an account: paste the key, Save posts every field; Cancel closes without saving", async () => {
  api.post.mockReturnValue(ok({ ...ACCOUNT }, "Oracle Cloud account saved — run Test to check it"));
  page();
  await screen.findByText(/No Oracle Cloud account/);
  fireEvent.click(screen.getByRole("button", { name: /Add account/ }));
  const form = screen.getByRole("form", { name: "Oracle Cloud account" });
  fireEvent.click(within(form).getByRole("button", { name: "Cancel" }));
  expect(screen.queryByRole("form", { name: "Oracle Cloud account" })).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /Add account/ }));
  const f = screen.getByRole("form", { name: "Oracle Cloud account" });
  expect(within(f).getByRole("button", { name: "Save" })).toBeDisabled();               // no key yet
  fireEvent.change(within(f).getByLabelText("Name in RADIS"), { target: { value: "prod-oci" } });
  fireEvent.change(within(f).getByLabelText("Region identifier"), { target: { value: "ap-mumbai-1" } });
  fireEvent.change(within(f).getByLabelText("Tenancy OCID"), { target: { value: ACCOUNT.tenancy_ocid } });
  fireEvent.change(within(f).getByLabelText("User OCID"), { target: { value: ACCOUNT.user_ocid } });
  fireEvent.change(within(f).getByLabelText("Key fingerprint"), { target: { value: ACCOUNT.fingerprint } });
  fireEvent.change(within(f).getByLabelText("Private key (PEM)"), { target: { value: "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----" } });
  fireEvent.click(within(f).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/cloud/accounts", {
    name: "prod-oci", region: "ap-mumbai-1", tenancy_ocid: ACCOUNT.tenancy_ocid, user_ocid: ACCOUNT.user_ocid, fingerprint: ACCOUNT.fingerprint,
    compartment_ocid: null, private_key: "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----", passphrase: null }, expect.anything()));
  expect(await screen.findByText("Oracle Cloud account saved — run Test to check it")).toBeInTheDocument();
});

test("a rejected key shows the server's exact reason in the form", async () => {
  api.post.mockImplementation(() => fail(400, "the private key's fingerprint is aa:bb, but you entered 11:22 — this key belongs to a different API key"));
  page();
  await screen.findByText(/No Oracle Cloud account/);
  fireEvent.click(screen.getByRole("button", { name: /Add account/ }));
  const f = screen.getByRole("form", { name: "Oracle Cloud account" });
  ["Name in RADIS", "Region identifier", "Tenancy OCID", "User OCID", "Key fingerprint"].forEach((l) =>
    fireEvent.change(within(f).getByLabelText(l), { target: { value: "x" } }));
  fireEvent.change(within(f).getByLabelText("Private key (PEM)"), { target: { value: "pem" } });
  fireEvent.click(within(f).getByRole("button", { name: "Save" }));
  expect(await within(f).findByRole("alert")).toHaveTextContent("belongs to a different API key");
});

test("account row: Test shows the result, Defaults load live lists, Delete asks in the page", async () => {
  state.accounts = [{ ...ACCOUNT, last_test_ok: null, last_test_at: null }];
  api.post.mockReturnValue(ok({ ...ACCOUNT, ok: false, last_test_ok: false, last_test_error: "OCI 401 NotAuthenticated: bad key" }));
  page();
  expect(await screen.findByText("prod-oci")).toBeInTheDocument();
  expect(screen.getByText("not tested")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: /Defaults/ })).toBeDisabled();
  expect(screen.queryByText(/BEGIN/)).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /Test/ }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/cloud/accounts/4/test", {}, expect.anything()));
  expect(await screen.findByText(/prod-oci: OCI 401 NotAuthenticated/)).toBeInTheDocument();

  state.accounts = [ACCOUNT];
  api.patch.mockReturnValue(ok(ACCOUNT, "cloud account saved"));
  fireEvent.click(screen.getByRole("button", { name: /Test/ }));
  const btn = await screen.findByRole("button", { name: /Defaults/ });
  await waitFor(() => expect(btn).not.toBeDisabled());
  fireEvent.click(btn);
  const f = screen.getByRole("form", { name: "Launch defaults prod-oci" });
  await within(f).findByRole("option", { name: "Uocm:AP-MUMBAI-1-AD-1" });
  fireEvent.change(within(f).getByLabelText("Availability domain"), { target: { value: "Uocm:AP-MUMBAI-1-AD-1" } });
  await within(f).findByRole("option", { name: "VM.Standard.E4.Flex (flexible)" });
  fireEvent.change(within(f).getByLabelText("Shape"), { target: { value: "VM.Standard.E4.Flex" } });
  await within(f).findByRole("option", { name: "Oracle-Linux-9.4" });
  fireEvent.change(within(f).getByLabelText("Image version"), { target: { value: "ocid1.image.oc1..ol9" } });
  fireEvent.change(within(f).getByLabelText(/OCPUs/), { target: { value: "2" } });
  fireEvent.change(within(f).getByLabelText("Subnet for the gateways"), { target: { value: "ocid1.subnet.oc1..pub" } });
  fireEvent.click(within(f).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.patch).toHaveBeenCalledWith("/cloud/accounts/4", { defaults: {
    availability_domain: "Uocm:AP-MUMBAI-1-AD-1", subnet_id: "ocid1.subnet.oc1..pub", shape: "VM.Standard.E4.Flex", ocpus: 2,
    image_id: "ocid1.image.oc1..ol9", assign_public_ip: true } }, expect.anything()));

  api.delete.mockReturnValue(ok({ id: 4 }));
  fireEvent.click(await screen.findByRole("button", { name: /Delete/ }));
  const dlg = screen.getByRole("alertdialog");
  expect(dlg).toHaveTextContent("Delete the Oracle Cloud account prod-oci");
  expect(api.delete).not.toHaveBeenCalled();
  fireEvent.click(within(dlg).getByRole("button", { name: "Delete" }));
  await waitFor(() => expect(api.delete).toHaveBeenCalledWith("/cloud/accounts/4", expect.anything()));
});

test("SSH keys: add from a .pub file, toggle new-machine flag, delete with confirm", async () => {
  state.keys = [KEY];
  api.post.mockReturnValue(ok({ ...KEY, id: 10 }, "SSH key added"));
  api.patch.mockReturnValue(ok({ ...KEY, add_to_gateways: false }));
  api.delete.mockReturnValue(ok({ id: 9 }));
  page();
  expect(await screen.findByText("SHA256:abc")).toBeInTheDocument();
  fireEvent.click(screen.getByLabelText("add ops laptop to new gateway machines"));
  await waitFor(() => expect(api.patch).toHaveBeenCalledWith("/cloud/ssh-keys/9", { add_to_gateways: false }, expect.anything()));
  fireEvent.click(screen.getByRole("button", { name: /Add key/ }));
  const f = screen.getByRole("form", { name: "Add SSH key" });
  fireEvent.change(within(f).getByLabelText("Name"), { target: { value: "admin" } });
  const file = new File(["ssh-ed25519 AAAAC3Nza admin@pc\n"], "id_ed25519.pub", { type: "text/plain" });
  fireEvent.change(within(f).getByLabelText("Public key (one line) file"), { target: { files: [file] } });
  await waitFor(() => expect(within(f).getByLabelText("Public key (one line)")).toHaveValue("ssh-ed25519 AAAAC3Nza admin@pc\n"));
  fireEvent.click(within(f).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/cloud/ssh-keys",
    { name: "admin", public_key: "ssh-ed25519 AAAAC3Nza admin@pc\n", add_to_gateways: true }, expect.anything()));
  const del = screen.getAllByRole("button", { name: /Delete/ });
  fireEvent.click(del[del.length - 1]);
  expect(screen.getByRole("alertdialog")).toHaveTextContent("Machines created earlier keep it");
  fireEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Delete" }));
  await waitFor(() => expect(api.delete).toHaveBeenCalledWith("/cloud/ssh-keys/9", expect.anything()));
});

test("non-admins are told the page is admin only", async () => {
  api.get.mockImplementation(() => fail(403, "only an admin can manage cloud accounts"));
  page();
  expect(await screen.findByText("Only an admin can manage cloud accounts and SSH keys.")).toBeInTheDocument();
});
