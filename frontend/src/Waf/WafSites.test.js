/**
 * v9.0 sites:
 *  - the Live column shows the deployment the server computed; clicking it opens the per-gateway panel
 *  - the overview warns when a gateway is offline / stalled (since when, sites not live, fix)
 *  - a protected site can be edited: Save / Cancel, a preview of what changes, a guard against closing
 *    with unsaved changes, deploy progress after saving
 *  - the Certificate field (Automatic / a candidate / Request a new certificate) in create and edit
 *  - an unbound library certificate can be attached to a site from the Certificates tab
 */
import React from "react";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";

import WafPage from "./WafPage";
import WafCertsTab from "./WafCerts";
import { siteDiff, initialForm } from "./WafSiteEditor";
import api from "../api/api";

jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), patch: jest.fn(), put: jest.fn(), delete: jest.fn() },
}));
jest.mock("recharts", () => {
  const Box = ({ children }) => <div>{children}</div>;
  return { ResponsiveContainer: Box, AreaChart: Box, Area: () => null, XAxis: () => null,
    YAxis: () => null, Tooltip: () => null, CartesianGrid: () => null, Legend: () => null };
});

const SITE = { id: 1, name: "Allatone", hostname: "allatone.tech", upstream: "10.0.0.5:8080", mode: "monitor", tls: true,
  owner: "IT", notes: "", events: 0, blocked: 0,
  origin: { managed_by: "site", servers: ["http://10.0.0.5:8080"], detail: null },
  deployment: { status: "partial", label: "Partial 1/2", served: 1, total: 2, reason: "allatone-waf: offline" } };
const ROUTED = { ...SITE, id: 2, name: "Shop", hostname: "shop.allatone.tech",
  origin: { managed_by: "routing", servers: ["http://10.0.0.7:80", "http://10.0.0.8:80"], detail: "the default pool was changed under Routing" },
  deployment: { status: "live", label: "Live 2/2", served: 2, total: 2, reason: "served by a, b over HTTPS" } };
const ALERTS = [{ gateway_id: 4, gateway: "allatone-waf", group: null, problem: "offline", since: "2026-11-01T19:12:00+00:00",
  last_error: "RADIS unreachable: timed out", diagnosis: null, sites_not_live: ["allatone.tech"],
  fix: "re-apply the gateway firewall rules (sudo bash waf-firewall.sh apply)" }];
const DEP = {
  site_id: 1, hostname: "allatone.tech", summary: SITE.deployment, checked_at: "2026-11-02T10:00:00+00:00", banner: ALERTS,
  gateways: [
    { gateway_id: 3, gateway: "dmz-1", state: "live_https", label: "Live (HTTPS)", reason: "dmz-1 serves this site over HTTPS",
      online: true, since: "2026-11-02T09:00:00+00:00", last_seen: "2026-11-02T10:00:00+00:00", fix: null, never_connected: false },
    { gateway_id: 4, gateway: "allatone-waf", state: "offline_missing", label: "Offline — site missing",
      reason: "allatone-waf has not contacted RADIS since 1 Nov 19:12 UTC — it still serves its previous configuration, which does not include this site.",
      online: false, since: "2026-11-01T19:12:00+00:00", last_seen: "2026-11-01T19:12:00+00:00",
      fix: "re-apply the gateway firewall rules", never_connected: false },
    { gateway_id: 5, gateway: "eu-1", state: "not_assigned", label: "Not assigned", reason: "other group", online: true, never_connected: false },
  ],
};
const CANDS = {
  hostname: "allatone.tech", automatic: null, automatic_note: "none — request or upload one",
  candidates: [
    { id: 9, name: "self-signed allatone.tech", domains: ["allatone.tech"], days_left: 364, issuer: "self", action: "attach",
      note: "in the library, unbound — it will be attached to this site", usable: true },
    { id: 11, name: "wild", domains: ["*.tech"], days_left: 20, action: "refused", note: "it is the live certificate of x.tech", usable: true },
  ],
};

function mockGets(extra = {}) {
  api.get.mockImplementation((url, cfg) => {
    const table = {
      "/waf/overview": { kpis: { sites: 2, enforcing: 0, events: 0, blocked: 0, block_rate_pct: 0 },
        sites: [SITE, ROUTED], timeline: [], by_kind: [], by_country: [], top_ips: [], gateway_alerts: ALERTS },
      "/waf/certificates": [],
      "/waf/events": { total: 0, events: [] },
      "/waf/sites/1/deployment": cfg?.params?.since
        ? { ...DEP, deploy: { done: true, ok: true, live_on: 1, total: 1, message: "Live on 1 of 1 gateway" } } : DEP,
      "/waf/sites/cert-candidates": CANDS,
      "/waf/gateways": [],
      "/waf/config-warnings": { sites: [], gateways: [] },
      ...extra,
    };
    const v = typeof table[url] === "function" ? table[url](cfg) : table[url];
    return Promise.resolve({ data: { data: v ?? [] } });
  });
}

beforeEach(() => {
  jest.clearAllMocks();
  mockGets();
});

describe("site diff", () => {
  test("only changed fields, normalised, with readable lines", () => {
    const o = initialForm(SITE);
    const d = { ...o, hostname: " New.Allatone.Tech ", owner: "IT", tls: false, cert: "9" };
    const r = siteDiff(o, d, (v) => (v === "auto" ? "Automatic" : `#${v}`));
    expect(r.body).toEqual({ hostname: "new.allatone.tech", tls: false, certificate_id: 9 });
    expect(r.lines).toEqual(["Hostname: allatone.tech → new.allatone.tech", "TLS at the WAF: on → off",
      "Certificate: Automatic → #9"]);
    expect(siteDiff(o, { ...o, cert: "auto" }).count).toBe(0);
    expect(siteDiff({ ...o, cert: "9" }, { ...o, cert: "auto" }).body).toEqual({ certificate_id: 0 });
  });
});

describe("Live column, deployment panel and gateway banner", () => {
  test("the pill shows the server's label and opens the per-gateway panel", async () => {
    render(<WafPage />);
    const pill = await screen.findByRole("button", { name: /Deployment of allatone.tech: Partial 1\/2/ });
    expect(screen.getByRole("button", { name: /Deployment of shop.allatone.tech: Live 2\/2/ })).toHaveClass("wo-ok");
    expect(pill).toHaveClass("wo-warn");
    fireEvent.click(pill);
    const panel = await screen.findByRole("dialog", { name: /Deployment — allatone.tech/ });
    expect(await within(panel).findByText("dmz-1")).toBeInTheDocument();
    expect(within(panel).getByText(/does not include this site/)).toBeInTheDocument();
    expect(within(panel).getAllByText(/re-apply the gateway firewall rules/).length).toBeGreaterThan(0);
    expect(within(panel).getByText(/Not assigned to this site.*eu-1/)).toBeInTheDocument();
    expect(within(panel).getAllByRole("button", { name: "Logs" }).length).toBeGreaterThan(0);
    fireEvent.click(within(panel).getAllByRole("button", { name: "Gateways" })[0]);
    await waitFor(() => expect(screen.queryByRole("dialog", { name: /Deployment —/ })).toBeNull());
    expect(screen.getByRole("tab", { name: /Gateways/ })).toHaveAttribute("aria-selected", "true");
  });

  test("an offline gateway is announced on the overview with since, sites and fix", async () => {
    render(<WafPage />);
    await screen.findByText(/Gateway offline: allatone-waf/);
    const box = screen.getAllByRole("alert").find((x) => /Gateway offline: allatone-waf/.test(x.textContent));
    expect(within(box).getByText(/Not live there: allatone.tech/)).toBeInTheDocument();
    expect(within(box).getByText(/waf-firewall.sh apply/)).toBeInTheDocument();
    expect(box.textContent).toMatch(/RADIS unreachable: timed out/);
  });
});

describe("site editor", () => {
  async function openEdit(name = "Edit allatone.tech") {
    render(<WafPage />);
    fireEvent.click(await screen.findByRole("button", { name }));
    return screen.findByRole("dialog", { name: /Edit / });
  }

  test("shows what will change; Cancel discards; Save sends only the changes and follows the deployment", async () => {
    const dlg = await openEdit();
    const save = within(dlg).getByRole("button", { name: "Save" });
    expect(save).toBeDisabled();
    fireEvent.change(within(dlg).getByLabelText("Hostname"), { target: { value: "www.allatone.tech" } });
    fireEvent.change(within(dlg).getByLabelText(/Owner/), { target: { value: "Web team" } });
    expect(within(dlg).getByText("Hostname: allatone.tech → www.allatone.tech")).toBeInTheDocument();
    expect(within(dlg).getByText("Owner: IT → Web team")).toBeInTheDocument();
    expect(within(dlg).getByText(/Renaming changes the name the gateways serve/)).toBeInTheDocument();
    fireEvent.click(within(dlg).getByRole("button", { name: "Cancel" }));
    expect(within(dlg).getByLabelText("Hostname").value).toBe("allatone.tech");
    expect(within(dlg).getByText("No unsaved changes")).toBeInTheDocument();

    fireEvent.change(within(dlg).getByLabelText("Hostname"), { target: { value: "www.allatone.tech" } });
    api.patch.mockResolvedValue({ data: { message: "www.allatone.tech: 1 change(s) saved", data: {
      ...SITE, hostname: "www.allatone.tech", messages: ["its proxy record was renamed"], warnings: ["no certificate covers www.allatone.tech"],
      deploy_since: "2026-11-02T10:00:00+00:00" } } });
    fireEvent.click(within(dlg).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(api.patch).toHaveBeenCalledWith("/waf/sites/1", { hostname: "www.allatone.tech" }, expect.anything()));
    expect(await within(dlg).findByText(/no certificate covers www.allatone.tech/)).toBeInTheDocument();
    await waitFor(() => expect(api.get).toHaveBeenCalledWith("/waf/sites/1/deployment",
      expect.objectContaining({ params: { since: "2026-11-02T10:00:00+00:00" } })));
    expect(await within(dlg).findByText("Live on 1 of 1 gateway")).toBeInTheDocument();
  });

  test("closing with unsaved changes asks in the page", async () => {
    const dlg = await openEdit();
    fireEvent.change(within(dlg).getByLabelText(/Owner/), { target: { value: "Ops" } });
    fireEvent.click(within(dlg).getByRole("button", { name: "Close" }));
    expect(within(dlg).getByText(/1 unsaved change — save before closing\?/)).toBeInTheDocument();
    fireEvent.click(within(dlg).getByRole("button", { name: /Discard & close/ }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: /Edit / })).toBeNull());
    expect(api.patch).not.toHaveBeenCalled();
  });

  test("certificate change in the editor binds the chosen certificate", async () => {
    const dlg = await openEdit();
    const sel = await within(dlg).findByLabelText("Certificate");
    await waitFor(() => expect(within(sel).getByRole("option", { name: /self-signed allatone.tech/ })).toBeInTheDocument());
    expect(within(sel).getByRole("option", { name: /Automatic — none — request or upload one/ })).toBeInTheDocument();
    expect(within(sel).getByRole("option", { name: /wild/ })).toBeDisabled();
    expect(within(dlg).getByText(/wild: it is the live certificate of x.tech/)).toBeInTheDocument();
    fireEvent.change(sel, { target: { value: "9" } });
    expect(within(dlg).getByText("Certificate: Automatic → 'self-signed allatone.tech'")).toBeInTheDocument();
    api.patch.mockResolvedValue({ data: { message: "saved", data: { ...SITE, messages: [], warnings: [], deploy_since: null } } });
    fireEvent.click(within(dlg).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(api.patch).toHaveBeenCalledWith("/waf/sites/1", { certificate_id: 9 }, expect.anything()));
  });

  test("an origin owned by Routing is read-only and points to Routing", async () => {
    const dlg = await openEdit("Edit shop.allatone.tech");
    const up = within(dlg).getByLabelText(/Origin/);
    expect(up).toHaveAttribute("readonly");
    expect(up.value).toBe("http://10.0.0.7:80, http://10.0.0.8:80");
    expect(within(dlg).getByText(/Routing owns this origin/)).toBeInTheDocument();
    expect(within(dlg).getByRole("button", { name: "Edit under Routing" })).toBeInTheDocument();
  });

  test("Policy no longer edits site fields; it opens the editor", async () => {
    api.get.mockImplementation((url) => {
      const rules = { site: SITE, rules: { managed: [], traffic: [], custom: [] } };
      const map = { "/waf/sites/1/rules": rules, "/waf/overview": { kpis: {}, sites: [SITE], timeline: [], gateway_alerts: [] },
        "/waf/events": { total: 0, events: [] }, "/waf/sites/cert-candidates": CANDS };
      return Promise.resolve({ data: { data: map[url] ?? [] } });
    });
    render(<WafPage />);
    fireEvent.click(await screen.findByRole("button", { name: "Policy" }));
    const pol = await screen.findByRole("dialog", { name: /Policy for/ });
    expect(within(pol).queryByLabelText(/Origin \/ upstream/)).toBeNull();
    fireEvent.click(await within(pol).findByRole("button", { name: "Edit site settings…" }));
    expect(await screen.findByRole("dialog", { name: "Edit allatone.tech" })).toBeInTheDocument();
  });
});

describe("protect a new site", () => {
  async function openCreate() {
    render(<WafPage />);
    fireEvent.click(await screen.findByRole("button", { name: /Protect a site/ }));
    const dlg = await screen.findByRole("dialog", { name: "Protect a site" });
    fireEvent.change(within(dlg).getByLabelText("Application name"), { target: { value: "Allatone" } });
    fireEvent.change(within(dlg).getByLabelText("Hostname"), { target: { value: "Allatone.tech" } });
    fireEvent.change(within(dlg).getByLabelText(/Origin/), { target: { value: "10.0.0.5:8080" } });
    return dlg;
  }

  test("a chosen certificate is sent with the new site", async () => {
    const dlg = await openCreate();
    const sel = within(dlg).getByLabelText("Certificate");
    await waitFor(() => expect(api.get).toHaveBeenCalledWith("/waf/sites/cert-candidates",
      expect.objectContaining({ params: { hostname: "allatone.tech" } })));
    await waitFor(() => expect(within(sel).getByRole("option", { name: /self-signed allatone.tech/ })).toBeInTheDocument());
    fireEvent.change(sel, { target: { value: "9" } });
    api.post.mockResolvedValue({ data: { message: "site onboarded", data: { ...SITE, id: 7, messages: [], warnings: [],
      deploy_since: "2026-11-02T10:00:00+00:00" } } });
    fireEvent.click(within(dlg).getByRole("button", { name: "Save & protect" }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/waf/sites", expect.objectContaining({
      name: "Allatone", hostname: "allatone.tech", upstream: "10.0.0.5:8080", tls: true, certificate_id: 9 }), expect.anything()));
    expect(await within(dlg).findByText(/The site is saved/)).toBeInTheDocument();
  });

  test("Request a new certificate opens the certificate flow pre-filled after saving", async () => {
    const dlg = await openCreate();
    const sel = within(dlg).getByLabelText("Certificate");
    await waitFor(() => expect(within(sel).getByRole("option", { name: /self-signed/ })).toBeInTheDocument());
    expect(within(dlg).getByText(/No certificate covers allatone.tech yet/)).toBeInTheDocument();
    fireEvent.change(sel, { target: { value: "request" } });
    api.post.mockResolvedValue({ data: { message: "site onboarded", data: { ...SITE, id: 7, hostname: "allatone.tech",
      messages: [], warnings: [], deploy_since: null } } });
    fireEvent.click(within(dlg).getByRole("button", { name: "Save & protect" }));
    await waitFor(() => expect(api.post).toHaveBeenCalled());
    expect(api.post.mock.calls[0][1].certificate_id).toBeUndefined();
    const cert = await screen.findByRole("dialog", { name: "Add certificate" });
    expect(within(cert).getByLabelText(/Domain names/).value).toBe("allatone.tech");
    expect(within(cert).getByLabelText("Protected site").value).toBe("7");
  });
});

describe("Certificates tab", () => {
  const SITES = [{ id: 2, name: "Allatone", hostname: "allatone.tech", tls: true }, { id: 3, name: "Other", hostname: "other.in", tls: true }];
  const CERT = { id: 9, site_id: null, site: null, name: "self-signed allatone.tech", source: "self-signed", status: "active",
    domains: ["allatone.tech"], has_key: true, days_left: 300, not_after: "2027-11-02T00:00:00+00:00", issuer: "self" };

  test("an unbound certificate can be attached to a site it covers (Save / Cancel)", async () => {
    api.get.mockResolvedValue({ data: { data: [CERT] } });
    render(<WafCertsTab sites={SITES} />);
    fireEvent.click(await screen.findByRole("button", { name: "Attach to site" }));
    const dlg = await screen.findByRole("dialog", { name: "Attach certificate to a site" });
    const sel = within(dlg).getByLabelText("Protected site");
    expect(within(sel).getAllByRole("option").map((o) => o.textContent)).toEqual(["Allatone — allatone.tech"]);
    fireEvent.click(within(dlg).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: /Attach certificate/ })).toBeNull());
    fireEvent.click(screen.getByRole("button", { name: "Attach to site" }));
    api.patch.mockResolvedValue({ data: { message: "certificate 'self-signed allatone.tech' is now active for allatone.tech" } });
    fireEvent.click(within(await screen.findByRole("dialog", { name: /Attach certificate/ })).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(api.patch).toHaveBeenCalledWith("/waf/sites/2", { certificate_id: 9 }, expect.anything()));
    expect(await screen.findByText(/is now active for allatone.tech/)).toBeInTheDocument();
  });

  test("a bound certificate has no attach button and delete asks first", async () => {
    api.get.mockResolvedValue({ data: { data: [{ ...CERT, site_id: 2, site: "allatone.tech" }] } });
    render(<WafCertsTab sites={SITES} />);
    fireEvent.click(await screen.findByRole("button", { name: "Delete" }));
    expect(screen.queryByRole("button", { name: "Attach to site" })).toBeNull();
    expect(api.delete).not.toHaveBeenCalled();
    api.delete.mockResolvedValue({ data: { message: "certificate deleted" } });
    fireEvent.click(screen.getByRole("button", { name: /Confirm delete allatone.tech/ }));
    await waitFor(() => expect(api.delete).toHaveBeenCalledWith("/waf/certificates/9", expect.anything()));
  });
});
