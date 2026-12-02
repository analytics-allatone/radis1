/**
 * v9.7.2 - Linode node template: choices come from the account, the SSH key from the account or a file,
 * the NodeBalancer is created by RADIS unless an existing one is chosen.
 */
import React, { useState } from "react";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";

import { TemplateFields, templateBody } from "./WafFrontDoor";
import { linodeDefaults } from "./LinodeTemplate";
import api from "../api/api";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), put: jest.fn() } }));

const KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ9nB1yQwq8kq0e7fJ6mV1mUu9m2m9Yh0Wm0b6z1cQeX ops@bank";
const OPTS = { provider: "linode", supported: true, errors: {},
  regions: [{ id: "in-maa", label: "Chennai, IN", metadata: true, nodebalancers: true, ok: true }, { id: "us-old", label: "Dallas, TX", metadata: false, nodebalancers: false, ok: true }],
  types: [{ id: "g6-standard-2", label: "Linode 4GB", vcpus: 2, memory_mb: 4096, monthly: 24 }, { id: "g6-standard-4", label: "Linode 8GB", vcpus: 4, memory_mb: 8192, monthly: 48 }],
  images: [{ id: "linode/rocky9", label: "Rocky Linux 9", public: true }, { id: "linode/ubuntu24.04", label: "Ubuntu 24.04 LTS", public: true }],
  firewalls: [{ id: "9911", label: "waf-fw", enabled: true }],
  nodebalancers: [{ id: "5501", label: "waf-nb", region: "in-maa", ipv4: "172.105.50.9", configs: [{ id: "71", port: 80, protocol: "tcp" }, { id: "72", port: 443, protocol: "tcp" }, { id: "73", port: 8443, protocol: "tcp" }] },
    { id: "5502", label: "other", region: "ap-west", ipv4: "172.105.60.1", configs: [] }],
  ssh_keys: [{ label: "ops", ssh_key: KEY }] };
const FIELDS = [{ key: "region", required: true, help: "x" }, { key: "type", required: true, help: "x" }, { key: "image", required: true, help: "x" }];

function Form({ account = 7, initial = {}, seen }) {
  const [t, setT] = useState(initial);
  seen.t = t;
  return <TemplateFields fields={FIELDS} template={t} onChange={setT} provider="linode" accountId={account} idPrefix="ln" label="Linode node template" />;
}

beforeEach(() => { jest.clearAllMocks(); api.get.mockResolvedValue({ data: { data: OPTS } }); });

test("the lists are read from the account and sensible choices are made for an empty template", async () => {
  const seen = {};
  render(<Form seen={seen} />);
  expect(screen.getByRole("status")).toHaveTextContent("Reading regions, plans, images");
  await screen.findByLabelText("Region *");
  expect(api.get).toHaveBeenCalledWith("/waf/frontdoor/cloud-options", expect.objectContaining({ params: { account_id: 7 } }));
  await waitFor(() => expect(seen.t).toMatchObject({ region: "in-maa", type: "g6-standard-2", image: "linode/ubuntu24.04", create_nodebalancer: true }));
  expect(screen.getByRole("option", { name: "Dallas, TX (us-old) - no Metadata service" })).toBeDisabled();
  expect(screen.getByRole("option", { name: "Linode 4GB - 2 vCPU, 4 GB, $24 a month" })).toBeInTheDocument();
  expect(screen.getByRole("radio", { name: /RADIS creates it/ })).toBeChecked();
  expect(screen.getByText(/passes the visitor's address to the nodes/)).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Cloud Firewall"), { target: { value: "9911" } });
  expect(templateBody(seen.t)).toMatchObject({ region: "in-maa", firewall_id: "9911", create_nodebalancer: true });
});

test("an existing NodeBalancer of the region fills its port 80 / 443 configs by itself", async () => {
  const seen = {};
  render(<Form seen={seen} />);
  await screen.findByLabelText("Region *");
  fireEvent.click(screen.getByRole("radio", { name: /Use one of this account/ }));
  await waitFor(() => expect(seen.t).toMatchObject({ nodebalancer_id: "5501", config_ids: "71,72", create_nodebalancer: false }));
  expect(screen.getByLabelText("Its ports")).toHaveValue("80 (tcp), 443 (tcp)");
  expect(screen.queryByRole("option", { name: /other/ })).not.toBeInTheDocument();          // another region's NodeBalancer is not offered
  expect(templateBody(seen.t).config_ids).toEqual(["71", "72"]);
  fireEvent.click(screen.getByRole("radio", { name: "None" }));
  await waitFor(() => expect(seen.t).toMatchObject({ nodebalancer_id: "", create_nodebalancer: false }));
});

test("the SSH key comes from the account's keys or from a .pub file; a private key is refused", async () => {
  const seen = {};
  render(<Form seen={seen} />);
  await screen.findByLabelText("Region *");
  fireEvent.change(screen.getByLabelText("A key of this Linode account"), { target: { value: KEY } });
  await waitFor(() => expect(seen.t.ssh_public_key).toBe(KEY));
  fireEvent.click(screen.getByRole("button", { name: "Remove the key" }));
  await waitFor(() => expect(seen.t.ssh_public_key).toBe(""));
  const file = (name, text) => new File([text], name, { type: "text/plain" });
  const input = screen.getByLabelText("Or a public key file from this computer");
  fireEvent.change(input, { target: { files: [file("id_ed25519", "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n")] } });
  expect(await screen.findByText(/That is a private key/)).toBeInTheDocument();
  expect(seen.t.ssh_public_key).toBe("");
  fireEvent.change(input, { target: { files: [file("notes.txt", "hello")] } });
  expect(await screen.findByText(/does not hold an OpenSSH public key/)).toBeInTheDocument();
  fireEvent.change(input, { target: { files: [file("id_ed25519.pub", KEY + "\n")] } });
  expect(await screen.findByText("Key read from id_ed25519.pub.")).toBeInTheDocument();
  expect(seen.t.ssh_public_key).toBe(KEY);
});

test("when the account's lists cannot be read the plain inputs are shown with the reason; other clouds are unchanged", async () => {
  api.get.mockRejectedValueOnce({ response: { data: { detail: "Unauthorized" } } });
  const seen = {};
  const a = render(<Form seen={seen} />);
  expect(await screen.findByText(/could not be read \(Unauthorized\)/)).toBeInTheDocument();
  expect(screen.getByLabelText("region *")).toBeInTheDocument();
  a.unmount();
  api.get.mockClear();
  render(<TemplateFields fields={[{ key: "region", required: true, help: "AWS region" }]} template={{}} onChange={() => {}} provider="aws" accountId={3} />);
  expect(screen.getByLabelText("region *")).toBeInTheDocument();
  expect(api.get).not.toHaveBeenCalled();
  expect(linodeDefaults({ region: "ap-west", nodebalancer_id: "5502" }, OPTS)).toMatchObject({ region: "ap-west", nodebalancer_id: "5502" });   // a saved template is kept
});
