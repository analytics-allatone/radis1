import React from "react";
import { render, screen, fireEvent, within } from "@testing-library/react";
import "@testing-library/jest-dom";

import api from "../api/api";
import SiteGateways, { SiteGatewaysCell } from "./WafSiteGateways";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), put: jest.fn() } }));

const n = (id, name, status, live) => ({ id, name, status, live, address: `172.105.1.${id}` });
const G1 = { id: 1, name: "Mumbai", mode: "active_active", all_sites: false, front_door: "dns", front_door_label: "DNS only (automatic failover)", node_count: 2,
  dns_failover: { active: true, why_not: null, ttl: 60, provider: { id: 3, name: "cf-main", kind: "cloudflare", label: "Cloudflare" } } };
const G2 = { id: 2, name: "Chennai", mode: "active_passive", all_sites: true, front_door: "vip", front_door_label: "Virtual IP on the WAF nodes (keepalived)", node_count: 2,
  dns_failover: { active: false, why_not: "the group's front door is 'Virtual IP', which does its own failover", ttl: 60, provider: null } };
const DATA = { groups: [G1, G2], ungrouped_nodes: [], providers: [],
  sites: { 5: { site_id: 5, hostname: "shop.example.in", node_count: 2, live_count: 1, dns_failover: true, ungrouped_nodes: [],
    groups: [{ ...G1, nodes: [n(1, "gw-mum-1", "online", true), n(2, "gw-mum-2", "offline", false)] }] } } };
const SITE = { id: 5, hostname: "shop.example.in" };

beforeEach(() => jest.clearAllMocks());

test("the cell names the groups and nodes of a site and says when DNS fails over", () => {
  const open = jest.fn();
  render(<SiteGatewaysCell info={DATA.sites[5]} hostname="shop.example.in" onOpen={open} />);
  const cell = screen.getByRole("button", { name: "Gateways of shop.example.in" });
  expect(cell).toHaveTextContent("Mumbai");
  expect(cell).toHaveTextContent("1 of 2 live");
  expect(within(cell).getByText("gw-mum-1")).toHaveClass("wo-ok");
  expect(within(cell).getByText("gw-mum-2")).toHaveClass("wo-bad");
  expect(within(cell).getByText("DNS failover")).toBeInTheDocument();
  fireEvent.click(cell);
  expect(open).toHaveBeenCalled();
});

test("a site on no gateway says so", () => {
  render(<SiteGatewaysCell info={{ groups: [], ungrouped_nodes: [], dns_failover: false }} hostname="x" onOpen={() => {}} />);
  expect(screen.getByText("no gateway")).toHaveClass("wo-bad");
});

test("attaching a second group is saved only with Save; the panel says what serves the site afterwards", async () => {
  const saved = jest.fn(() => Promise.resolve());
  api.put.mockResolvedValue({ data: { message: "shop.example.in: +Chennai - gateways follow with their next sync (about 10 s)" } });
  render(<SiteGateways site={SITE} data={DATA} canWrite onClose={() => {}} onSaved={saved} />);
  const boxes = screen.getAllByRole("checkbox");
  expect(boxes.map((b) => b.checked)).toEqual([true, false]);
  expect(screen.getByText(/DNS failover through Cloudflare "cf-main", TTL 60 s/)).toBeInTheDocument();
  expect(screen.getByText(/No DNS failover: the group's front door is 'Virtual IP'/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
  expect(screen.getByText(/2 gateway node\(s\) will serve shop.example.in, and its DNS records follow the healthy ones/)).toBeInTheDocument();
  fireEvent.click(boxes[1]);
  expect(screen.getByText(/4 gateway node\(s\) will serve/)).toBeInTheDocument();
  expect(api.put).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  expect(await screen.findByRole("status")).toHaveTextContent("+Chennai");
  expect(api.put).toHaveBeenCalledWith("/waf/sites/5/gateways", { group_ids: [1, 2], acknowledged: false }, expect.anything());
  expect(saved).toHaveBeenCalled();
});

test("leaving a site on no gateway needs the tick box; a refusal is shown", async () => {
  api.put.mockRejectedValue({ response: { data: { detail: "only an admin can change which gateways serve a site" } } });
  render(<SiteGateways site={SITE} data={DATA} canWrite onClose={() => {}} onSaved={() => Promise.resolve()} />);
  fireEvent.click(screen.getAllByRole("checkbox")[0]);
  expect(screen.getByText(/This leaves shop.example.in on no gateway/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
  fireEvent.click(screen.getByRole("checkbox", { name: /This leaves shop.example.in on no gateway/ }));
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("only an admin");
  expect(api.put).toHaveBeenCalledWith("/waf/sites/5/gateways", { group_ids: [], acknowledged: true }, expect.anything());
});
