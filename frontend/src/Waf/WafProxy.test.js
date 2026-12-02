/* eslint-disable no-template-curly-in-string -- redirect targets use ${n} capture placeholders on purpose */
/** WAF → Proxy records and Redirect rules (v8.7). */
import React from "react";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";

import WafProxyTab from "./WafProxy";
import WafRedirectsTab, { describeMatch } from "./WafRedirects";
import api from "../api/api";

jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), patch: jest.fn(), put: jest.fn(), delete: jest.fn(), defaults: { baseURL: "/api/v1" } },
}));

const HOSTS = { records: [
  { id: 1, name: "affiliate.vipcars.com", record_type: "A", content: "141.147.89.137", origin: "http://141.147.89.137:80", origin_scheme: "http",
    proxied: true, ttl: "auto", tags: ["prod"], site_id: 7, dns_status: "ok", dns_answer: ["203.0.113.10"] },
  { id: 2, name: "crons.vipcars.com", record_type: "A", content: "143.47.236.94", origin: "http://143.47.236.94:80", origin_scheme: "http",
    proxied: false, ttl: "auto", tags: [], site_id: null, dns_status: "dns_only", dns_answer: ["143.47.236.94"] },
  { id: 3, name: "manage.vipcars.com", record_type: "A", content: "141.147.89.137", origin: "http://141.147.89.137:80", origin_scheme: "http",
    proxied: true, ttl: "300", tags: [], site_id: 8, dns_status: "bypass", dns_answer: ["141.147.89.137"] },
], gateway_addresses: ["203.0.113.10"], tags: ["prod"] };

const RULES = [
  { id: 1, name: "WWW to root", site: "all proxied hosts", site_id: null, match_type: "wildcard", request_url: "*://www.vipcars.com/*",
    target_url: "https://vipcars.com/${2}", status_code: 301, preserve_query: true, status: "deployed", enabled: true, conditions: [] },
  { id: 2, name: "Old blog", site: "vipcars.com", site_id: 7, match_type: "expression", joiner: "and",
    conditions: [{ field: "path", op: "starts_with", value: "/blog" }, { field: "country", op: "in", value: ["IN", "SG"] }],
    target_url: "https://blog.vipcars.com/", status_code: 302, preserve_query: false, status: "draft", enabled: true },
];

beforeEach(() => {
  jest.clearAllMocks();
  api.get.mockImplementation((url) => Promise.resolve({ data: { data: url === "/waf/hosts" ? HOSTS : url === "/waf/redirects" ? RULES
    : url === "/waf/redirects/templates" ? [{ key: "https", title: "Redirect from HTTP to HTTPS", description: "x", rule: { name: "HTTP to HTTPS", match_type: "expression", conditions: [{ field: "scheme", op: "eq", value: "http" }], target_url: "https://vipcars.com/", status_code: 301, preserve_query: true } }] : [] } }));
});

describe("Proxy tab", () => {
  test("lists records with proxy status and a bypass warning", async () => {
    render(<WafProxyTab />);
    expect(await screen.findByText("affiliate.vipcars.com")).toBeInTheDocument();
    expect(screen.getByRole("switch", { name: /affiliate.vipcars.com is proxied/ })).toHaveAttribute("aria-checked", "true");
    expect(screen.getByRole("switch", { name: /crons.vipcars.com is DNS only/ })).toHaveAttribute("aria-checked", "false");
    expect(screen.getByText(/1 proxied host still resolves to the origin/)).toBeInTheDocument();
    expect(screen.getByRole("img", { name: /traffic bypasses the WAF/ })).toBeInTheDocument();
  });

  test("the orange cloud toggles proxying through the API", async () => {
    render(<WafProxyTab />);
    api.patch.mockResolvedValue({ data: { message: "crons.vipcars.com: now proxied through the WAF" } });
    fireEvent.click(await screen.findByRole("switch", { name: /crons.vipcars.com is DNS only/ }));
    await waitFor(() => expect(api.patch).toHaveBeenCalledWith("/waf/hosts/2", { proxied: true }, expect.anything()));
    expect(await screen.findByRole("status")).toHaveTextContent(/now proxied/);
  });

  test("search and filter narrow the table; Add record posts the form", async () => {
    render(<WafProxyTab />);
    await screen.findByText("affiliate.vipcars.com");
    fireEvent.change(screen.getByRole("searchbox", { name: "Search records" }), { target: { value: "crons" } });
    expect(screen.queryByText("affiliate.vipcars.com")).toBeNull();
    fireEvent.change(screen.getByRole("searchbox", { name: "Search records" }), { target: { value: "" } });
    fireEvent.click(screen.getByRole("button", { name: "DNS only" }));
    expect(screen.queryByText("manage.vipcars.com")).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: /Add record/ }));
    const form = screen.getByRole("form", { name: "Add record" });
    fireEvent.change(within(form).getByLabelText(/Name/), { target: { value: "chat.vipcars.com" } });
    fireEvent.change(within(form).getByLabelText(/Content/), { target: { value: "132.145.79.24" } });
    api.post.mockResolvedValue({ data: { message: "chat.vipcars.com added and protected" } });
    fireEvent.click(within(form).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/hosts",
      expect.objectContaining({ name: "chat.vipcars.com", values: [{ record_type: "A", content: "132.145.79.24" }], proxied: true }), expect.anything()));
  });

  test("each record explains its state: gateway, origin, the A record to set, HTTPS", async () => {
    api.get.mockImplementation((url) => Promise.resolve({ data: { data: url === "/waf/hosts" ? { ...HOSTS, public_ips: ["203.0.113.10"],
      gateways: [{ id: 1, name: "gw-dmz", status: "online", public_ips: ["203.0.113.10"], in_sync: true }],
      records: [{ ...HOSTS.records[2], values: [{ record_type: "A", content: "141.147.89.137" }, { record_type: "A", content: "141.147.89.138" }],
        origins: ["http://141.147.89.137:80", "http://141.147.89.138:80"],
        state: { code: "served", served: true, headline: "Proxied — served by gateway gw-dmz, origin http://141.147.89.137:80",
          dns: { status: "bypass", text: "DNS still points at the origin — at your DNS provider set A manage.vipcars.com → 203.0.113.10" },
          https: { on: false, text: "No certificate covers manage.vipcars.com" }, actions: ["Point DNS at the gateway: A manage.vipcars.com → 203.0.113.10"] } }] }
      : [] } }));
    render(<WafProxyTab />);
    expect(await screen.findByText(/served by gateway gw-dmz, origin http:\/\/141.147.89.137:80/)).toBeInTheDocument();
    expect(screen.getAllByText(/set A manage.vipcars.com → 203.0.113.10/).length).toBeGreaterThan(0);
    expect(screen.getByText(/No certificate covers manage.vipcars.com/)).toBeInTheDocument();
    expect(screen.getByText("141.147.89.138")).toBeInTheDocument();                 // second origin listed
    fireEvent.click(screen.getByRole("button", { name: /Needs action \(1\)/ }));
    expect(screen.getByText("manage.vipcars.com")).toBeInTheDocument();
    // the guide names the gateway address to use
    fireEvent.click(screen.getByText(/How to put a domain behind the WAF/));
    expect(screen.getAllByText("203.0.113.10").length).toBeGreaterThan(0);
  });

  test("export downloads through the API (with the login token), not window.open", async () => {
    const open = jest.spyOn(window, "open").mockImplementation(() => null);
    global.URL.createObjectURL = jest.fn(() => "blob:x"); global.URL.revokeObjectURL = jest.fn();
    render(<WafProxyTab />);
    await screen.findByText("affiliate.vipcars.com");
    api.get.mockResolvedValueOnce({ data: "name,type,content\n" });
    fireEvent.click(screen.getByRole("button", { name: /Export CSV/ }));
    await waitFor(() => expect(api.get).toHaveBeenCalledWith("/waf/hosts/export", expect.objectContaining({ params: { fmt: "csv" }, responseType: "text" })));
    expect(open).not.toHaveBeenCalled();
    open.mockRestore();
  });

  test("edit sends all origins as values and the pinned certificate", async () => {
    render(<WafProxyTab />);
    await screen.findByText("affiliate.vipcars.com");
    api.get.mockImplementation((url) => Promise.resolve({ data: { data: url === "/waf/hosts/1/certificates"
      ? { current: null, pinned_id: null, tls: true, candidates: [{ id: 9, name: "wild", domains: ["*.vipcars.com"], usable: true, days_left: 80 }] }
      : url === "/waf/hosts" ? HOSTS : [] } }));
    fireEvent.click(screen.getAllByRole("button", { name: "Edit" })[0]);
    const form = screen.getByRole("form", { name: "Edit affiliate.vipcars.com" });
    const more = within(form).getByPlaceholderText("10.0.0.6, 2001:db8::11");
    fireEvent.change(more, { target: { value: "141.147.89.140" } });
    fireEvent.keyDown(more, { key: "Enter" });
    await within(form).findByRole("option", { name: /wild/ });
    fireEvent.change(within(form).getByLabelText("HTTPS certificate"), { target: { value: "9" } });
    api.patch.mockResolvedValue({ data: { message: "record updated" } });
    fireEvent.click(within(form).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(api.patch).toHaveBeenCalledWith("/waf/hosts/1", expect.objectContaining({
      values: [{ record_type: "A", content: "141.147.89.137" }, { record_type: "A", content: "141.147.89.140" }], cert_id: 9 }), expect.anything()));
  });

  test("import sends the zone for files without $ORIGIN and shows per-name actions", async () => {
    render(<WafProxyTab />);
    await screen.findByText("affiliate.vipcars.com");
    fireEvent.click(screen.getByRole("button", { name: /Import/ }));
    const dlg = screen.getByRole("dialog", { name: "Import records" });
    fireEvent.change(within(dlg).getByLabelText("Zone or CSV text"), { target: { value: "@ 300 IN A 10.0.0.1" } });
    fireEvent.change(within(dlg).getByLabelText(/Zone \(for @/), { target: { value: "vipcars.com" } });
    api.post.mockResolvedValue({ data: { data: { preview: [{ name: "vipcars.com", action: "add", proxied: false, values: [{ type: "A", content: "10.0.0.1" }] }],
      errors: [], adds: 1, updates: 0, counts: { add: 1, update: 0 } } } });
    fireEvent.click(within(dlg).getByRole("button", { name: "Preview" }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/hosts/import", expect.objectContaining({ zone: "vipcars.com", apply: false }), expect.anything()));
    expect(await within(dlg).findByText("A 10.0.0.1")).toBeInTheDocument();
    expect(within(dlg).getByRole("button", { name: "Import 1" })).toBeEnabled();
  });

  test("delete asks first, then calls the API", async () => {
    render(<WafProxyTab />);
    await screen.findByText("affiliate.vipcars.com");
    fireEvent.click(screen.getAllByRole("button", { name: "Delete" })[1]);
    const dlg = screen.getByRole("dialog", { name: /Delete crons.vipcars.com/ });
    api.delete.mockResolvedValue({ data: { message: "crons.vipcars.com removed" } });
    fireEvent.click(within(dlg).getByRole("button", { name: "Delete" }));
    await waitFor(() => expect(api.delete).toHaveBeenCalledWith("/waf/hosts/2", expect.anything()));
  });
});

describe("Redirect rules", () => {
  test("describeMatch summarises each match type", () => {
    expect(describeMatch(RULES[0])).toBe("*://www.vipcars.com/*");
    expect(describeMatch(RULES[1])).toBe("URI path starts with /blog AND Country (ISO code) is in list IN, SG");
    expect(describeMatch({ match_type: "all" })).toBe("all incoming requests");
  });

  test("lists rules with status and deploys a draft", async () => {
    render(<WafRedirectsTab sites={[{ id: 7, hostname: "vipcars.com" }]} />);
    expect(await screen.findByText("WWW to root")).toBeInTheDocument();
    expect(screen.getAllByText("deployed").length).toBeGreaterThan(0);
    api.post.mockResolvedValue({ data: { message: "'Old blog' deployed" } });
    fireEvent.click(screen.getByRole("button", { name: "Deploy" }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/redirects/2/deploy", null, expect.anything()));
  });

  test("editor: template, wildcard rule, Save as Draft and Deploy send the right requests", async () => {
    render(<WafRedirectsTab sites={[{ id: 7, hostname: "vipcars.com" }]} />);
    fireEvent.click(await screen.findByRole("button", { name: /Create rule/ }));
    const ed = await screen.findByRole("dialog", { name: "Create redirect rule" });
    fireEvent.click(await within(ed).findByRole("button", { name: "Create from template" }));
    expect(within(ed).getByLabelText(/Rule name/)).toHaveValue("HTTP to HTTPS");

    fireEvent.click(within(ed).getByLabelText(/Wildcard pattern/));
    fireEvent.change(within(ed).getByLabelText(/Rule name/), { target: { value: "Docs move" } });
    fireEvent.change(within(ed).getByLabelText("Request URL"), { target: { value: "https://vipcars.com/docs/*" } });
    fireEvent.change(within(ed).getByLabelText("Target URL"), { target: { value: "https://help.vipcars.com/${1}" } });
    fireEvent.change(within(ed).getByLabelText("Status code"), { target: { value: "308" } });
    expect(within(ed).getByLabelText(/Preserve query string/)).toBeChecked();   // from the template

    api.post.mockResolvedValue({ data: { message: "saved", data: { status: "draft" } } });
    fireEvent.click(within(ed).getByRole("button", { name: "Save as Draft" }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/redirects", expect.objectContaining({
      name: "Docs move", match_type: "wildcard", request_url: "https://vipcars.com/docs/*", target_url: "https://help.vipcars.com/${1}",
      status_code: 308, preserve_query: true, deploy: false }), expect.anything()));
  });

  test("editor: expression conditions with AND/OR, and the in-editor tester sends the draft", async () => {
    render(<WafRedirectsTab sites={[]} />);
    fireEvent.click(await screen.findByRole("button", { name: /Create rule/ }));
    const ed = await screen.findByRole("dialog", { name: "Create redirect rule" });
    fireEvent.click(within(ed).getByLabelText(/Custom filter expression/));
    fireEvent.change(within(ed).getByLabelText("Field 1"), { target: { value: "ip" } });
    fireEvent.change(within(ed).getByLabelText("Operator 1"), { target: { value: "in" } });
    fireEvent.change(within(ed).getByLabelText("Value 1"), { target: { value: "10.0.0.0/8, 192.168.0.0/16" } });
    fireEvent.click(within(ed).getByRole("button", { name: /Add condition/ }));
    fireEvent.change(within(ed).getByLabelText("Join"), { target: { value: "or" } });
    fireEvent.change(within(ed).getByLabelText("Target URL"), { target: { value: "/intranet" } });
    fireEvent.change(within(ed).getByLabelText(/Rule name/), { target: { value: "Intranet" } });

    api.post.mockResolvedValue({ data: { message: "→ 301 /intranet", data: { matched: true, name: "(this rule)" } } });
    fireEvent.change(within(ed).getByLabelText("URL to test"), { target: { value: "https://vipcars.com/x" } });
    fireEvent.click(within(ed).getByRole("button", { name: "Test" }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/redirects/test", expect.objectContaining({
      url: "https://vipcars.com/x", include_drafts: true,
      draft: expect.objectContaining({ match_type: "expression", joiner: "or",
        conditions: expect.arrayContaining([{ field: "ip", op: "in", value: ["10.0.0.0/8", "192.168.0.0/16"] }]) }) }), expect.anything()));
    expect(await within(ed).findByRole("status")).toHaveTextContent("→ 301 /intranet");
  });
});

describe("certificate coverage (overview TLS column)", () => {
  // eslint-disable-next-line global-require
  const { certCovers } = require("./WafPage");
  test("wildcards cover one label only", () => {
    expect(certCovers(["*.vipcars.com"], "shop.vipcars.com")).toBe(true);
    expect(certCovers(["*.vipcars.com"], "vipcars.com")).toBe(false);
    expect(certCovers(["*.vipcars.com"], "a.b.vipcars.com")).toBe(false);
    expect(certCovers(["vipcars.com"], "VIPCARS.com")).toBe(true);
  });
});
