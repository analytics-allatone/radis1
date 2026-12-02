/**
 * v9.5 WAF group → Front door & clouds: the five front doors, the AWS template from the server's field
 * list, Save / Cancel, Add node and Add LB node confirmed in the page, the LB installer command.
 *   CI=true npm test -- --watchAll=false src/Waf/WafFrontDoor
 */
import React from "react";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";

import api from "../api/api";
import WafFrontDoor, { frontDoorBody } from "./WafFrontDoor";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), put: jest.fn(), post: jest.fn() } }));
const ok = (data, message = "ok") => Promise.resolve({ data: { status: "success", message, data } });

const BASE = {
  group: { id: 3, name: "edge", mode: "active_active" }, front_door: null, effective: "none",
  labels: { cloud_lb: "Cloud load balancer", lb_pair: "RADIS LB pair (nginx, virtual IP)", dns: "DNS only (automatic failover)", vip: "Virtual IP on the WAF nodes (keepalived)", none: "Not managed" },
  front_doors: ["cloud_lb", "lb_pair", "dns", "vip", "none"],
  cloud: { provider: null, account_id: null, template: {}, control_url: null },
  fields: { aws: [{ key: "region", required: true, help: "AWS region" }, { key: "security_group_ids", required: true, help: "sg" }, { key: "assign_public_ip", required: false, help: "" }],
    azure: [], gcp: [] },
  provider_labels: { aws: "AWS", azure: "Azure", gcp: "Google Cloud", oci: "Oracle Cloud" },
  accounts: [{ id: 7, name: "prod-aws", provider: "aws" }, { id: 8, name: "az", provider: "azure" }],
  dns_providers: [{ id: 2, name: "cf", kind: "cloudflare" }], dns_provider_id: null,
  dns_failover: { enabled: true, ttl: 60, fail_checks: 2, ok_checks: 2 }, dns_state: null,
  lb_pair: { settings: { vip: null, router_id: 52, interface: null } }, oci_nlb: null, jobs: [],
};

beforeEach(() => {
  jest.resetAllMocks();
  api.get.mockImplementation(() => ok(BASE));
  api.put.mockImplementation(() => ok({ front_door: "cloud_lb" }, "saved"));
});

test("body: lists split, booleans kept, dns / lb parts only for their door", () => {
  const b = frontDoorBody({ front_door: "dns", provider: "aws", account_id: "7", control_url: " https://g ", template: { security_group_ids: "sg-1, sg-2", assign_public_ip: true, region: "ap-south-1" },
    dns_provider_id: "2", dns: { enabled: true, ttl: "30", fail_checks: "3", ok_checks: "1" }, lb: { vip: "", router_id: 52, interface: "" } });
  expect(b.cloud).toEqual({ provider: "aws", account_id: 7, control_url: "https://g", template: { security_group_ids: ["sg-1", "sg-2"], assign_public_ip: true, region: "ap-south-1" } });
  expect(b.dns_failover).toEqual({ enabled: true, ttl: 30, fail_checks: 3, ok_checks: 1 }) ;
  expect(b.lb_pair).toBeUndefined();
});

test("choose AWS: account list filtered, template fields from the server, Save sends them, Cancel resets", async () => {
  render(<WafFrontDoor groupId={3} />);
  fireEvent.click(await screen.findByRole("radio", { name: /Cloud load balancer/ }));
  fireEvent.change(screen.getByLabelText("Cloud"), { target: { value: "aws" } });
  const acct = screen.getByLabelText("AWS account");
  expect(within(acct).getAllByRole("option").map((o) => o.textContent)).toEqual(["— pick (Cloud monitoring → Accounts) —", "prod-aws"]);
  fireEvent.change(acct, { target: { value: "7" } });
  fireEvent.change(screen.getByLabelText("region *"), { target: { value: "ap-south-1" } });
  fireEvent.change(screen.getByLabelText("security group ids *"), { target: { value: "sg-1" } });
  fireEvent.click(screen.getByLabelText("assign public ip"));
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.put).toHaveBeenCalledWith("/waf/frontdoor/groups/3", expect.objectContaining({
    front_door: "cloud_lb", cloud: expect.objectContaining({ provider: "aws", account_id: 7, template: { region: "ap-south-1", security_group_ids: ["sg-1"], assign_public_ip: true } }) }), expect.anything()));
  fireEvent.click(screen.getByRole("radio", { name: /DNS only/ }));
  fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(screen.getByRole("radio", { name: /Not managed/ })).toHaveAttribute("aria-checked", "true");
});

test("saved AWS cloud: Add node asks first; LB pair: Add LB node shows the installer", async () => {
  api.get.mockImplementation(() => ok({ ...BASE, front_door: "lb_pair", effective: "lb_pair",
    cloud: { provider: "aws", account_id: 7, template: { region: "ap-south-1", security_group_ids: ["sg-1"], assign_public_ip: false }, control_url: "https://g" },
    lb_pair: { settings: { vip: "10.0.0.100", router_id: 60, interface: null }, lb_nodes: [], upstreams: [{ id: 1, name: "edge-01", ip: "10.0.0.5", serving: true, why: "serving" }], proxy_protocol: null } }));
  api.post.mockImplementation((url) => (url.endsWith("/lb-nodes") ? ok({ gateway: "edge-lb1", command: "curl -fsSL 'https://g/api/v1/waf-cloud/bootstrap.sh?code=gbc_x' | sudo WAF_HA_AUTH_PASS='<VRRP password>' bash", vip: "10.0.0.100", expires_hours: 24 }, "LB node edge-lb1 registered")
    : ok({ jobs: [{ id: 9, gateway_name: "edge-02" }] }, "1 AWS node job(s) started")));
  render(<WafFrontDoor groupId={3} />);
  fireEvent.click(await screen.findByRole("button", { name: /Add node/ }));
  const box = screen.getByRole("alertdialog");
  expect(box).toHaveTextContent("AWS bills them until they are removed");
  expect(api.post).not.toHaveBeenCalled();
  fireEvent.click(within(box).getByRole("button", { name: "Create" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/frontdoor/groups/3/nodes", { count: 1, confirm: true }, expect.anything()));
  expect(screen.getByText(/edge-01 · 10\.0\.0\.5:8080/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /Add LB node/ }));
  expect(await screen.findByText(/WAF_HA_AUTH_PASS/)).toBeInTheDocument();
  expect(screen.getByText(/bash, as root/)).toBeInTheDocument();
});
