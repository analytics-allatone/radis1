/**
 * Events allowlist (v9.3): the tab, the entry drawer, "Allowlist…" from an
 * Events row, and the pure helpers. The API is mocked with the shapes
 * /api/v1/events/allowlist/* returns; every figure on screen must be one the
 * server sent.
 */
import React from "react";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

import api from "../../api/api";
import AllowlistTab from "./AllowlistTab";
import AllowlistDrawer from "./AllowlistDrawer";
import EventsPage from "../EventsPage";
import {
  fromForm, toForm, problems, lineProblem, textProblems, matcherChips, scopeText, sparkPoints, expiryText,
} from "./allowlistFormat";

jest.mock("../../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), patch: jest.fn(), delete: jest.fn() },
  logout: jest.fn(),
}));

const SHA = "ab".repeat(32);
const SIGMA = "SIGMA_f208d6d8-d83a-4c2c-960d-877c37da84e5";

const OPTIONS = {
  agents: [{ name: "primary01", group: "DB servers", site: null }, { name: "ARYANFOOD", group: null, site: "Mumbai" }],
  groups: ["DB servers"],
  sites: ["Mumbai"],
  catalog: [
    { key: "rule", label: "Detection rule", help: "rule help" },
    { key: "process", label: "Process name", help: "" },
    { key: "image", label: "Image path (glob)", help: "" },
    { key: "sha256", label: "SHA-256", help: "" },
    { key: "user", label: "User", help: "" },
    { key: "dst_ip", label: "Destination IP / CIDR", help: "" },
  ],
  raw_ops: ["eq", "contains", "exists"],
  role_can_write: true,
};

const ENTRY = {
  id: 7, name: "WebLogic JVM", reason: "app tier", owner: "dba@corp", kind: "allowlist", action: "mute", enabled: true,
  expires_at: null, scope: "agents", scope_agents: ["primary01"], scope_groups: [], scope_sites: [],
  matchers: { rule: [SIGMA], image: ["C:\\Oracle\\**\\java.exe"], sha256: [SHA] },
  state: "active", hits_total: 1234, hits_24h: 321, hits_7d: 900, last_hit_at: "2026-11-06T08:00:00Z",
  spark_24h: Array.from({ length: 24 }, (_, i) => (i === 23 ? 40 : i)), line: "name=WebLogic JVM; …",
};

function listResponse(entries = [ENTRY]) {
  return {
    data: {
      data: {
        entries,
        counts: { active: entries.length, disabled: 0, expired: 0, total: entries.length },
        runtime: { events_dropped: 12, events_muted: 34, detections_dropped: 5, detections_muted: 6 },
      },
    },
  };
}

function routeGet(map) {
  api.get.mockImplementation((url, config) => {
    const fn = map[url];
    if (fn) return Promise.resolve(typeof fn === "function" ? fn(config) : fn);
    return Promise.reject(new Error(`unexpected GET ${url}`));
  });
}

beforeEach(() => {
  jest.clearAllMocks();
});

/* ── helpers ───────────────────────────────────────────────────────── */
describe("allowlistFormat", () => {
  test("form round trip keeps every matcher and only the chosen scope", () => {
    const f = toForm({ ...ENTRY, scope_groups: ["x"], matchers: { ...ENTRY.matchers, severity_max: 3, cmdline: { op: "regex", value: "-X\\d" },
      raw: [{ field: "network_direction", op: "in", value: ["a", "b"] }, { field: "p", op: "exists" }] } });
    const b = fromForm(f);
    expect(b.matchers).toEqual({ rule: [SIGMA], image: ["C:\\Oracle\\**\\java.exe"], sha256: [SHA], severity_max: 3,
      cmdline: { op: "regex", value: "-X\\d" }, raw: [{ field: "network_direction", op: "in", value: ["a", "b"] }, { field: "p", op: "exists" }] });
    expect(b.scope_agents).toEqual(["primary01"]);
    expect(b.scope_groups).toEqual([]);
  });

  test("problems name each bad field and refuse an entry that is too broad", () => {
    const p = problems({ name: "", reason: "", scope: "agents", scope_agents: [], matchers: { sha256: ["xyz"], dst_ip: ["10.0.0.300"], dst_port: ["70000"] } });
    expect(Object.keys(p).sort()).toEqual(["dst_ip", "dst_port", "name", "reason", "scope", "sha256"]);
    expect(problems({ name: "a", reason: "abc", scope: "all", matchers: { category: ["process"] } }).matchers).toMatch(/whole class/);
    expect(problems({ name: "a", reason: "abc", scope: "all", matchers: {} }).matchers).toMatch(/at least one matcher/);
    expect(problems({ name: "a", reason: "abc", scope: "all", kind: "rule_disable", matchers: { rule: ["R"], process: ["x"] } }).matchers).toMatch(/rule only/);
    expect(problems({ name: "a", reason: "abc", scope: "all", matchers: { dst_ip: ["10.0.0.0/8", "2001:db8::/32"], dst_port: ["1521", "8000-8100"] } })).toEqual({});
  });

  test("import lines are checked like the server does", () => {
    expect(lineProblem("# a comment")).toBeNull();
    expect(lineProblem("name=a; reason=abc; process=java.exe")).toBeNull();
    expect(lineProblem("name=a; reason=abc; process=java.exe; colour=blue")).toMatch(/unknown key/);
    expect(lineProblem("name=a; reason=abc; action=ignore; process=x")).toMatch(/drop or mute/);
    expect(lineProblem("reason=abc; process=x")).toMatch(/name=/);
    expect(lineProblem("name=a; process=x")).toMatch(/reason=/);
    expect(lineProblem("name=a; reason=abc")).toMatch(/at least one matcher/);
    expect(lineProblem("name=a\\; b; reason=abc; sha256=" + SHA)).toBeNull();
    expect(textProblems("name=a; reason=abc; process=x\nbad line").map((x) => x.no)).toEqual([2]);
  });

  test("chips, scope, sparkline and expiry text", () => {
    const chips = matcherChips(ENTRY.matchers);
    expect(chips.map((c) => c.label)).toEqual(["rule", "path", "sha256"]);
    expect(chips[2].text).toBe(`${SHA.slice(0, 12)}…`);
    expect(scopeText(ENTRY)).toBe("Agent primary01");
    expect(scopeText({ scope: "groups", scope_groups: ["a", "b"] })).toBe("2 groups");
    expect(scopeText({ scope: "all" })).toBe("All agents");
    expect(sparkPoints([0, 5, 10]).split(" ")).toHaveLength(3);
    const now = Date.parse("2026-11-06T00:00:00Z");
    expect(expiryText("2026-11-16T00:00:00Z", now)).toBe("Expires in 10 days");
    expect(expiryText("2026-11-01T00:00:00Z", now)).toMatch(/^Expired/);
    expect(expiryText(null)).toBe("No expiry");
  });
});

/* ── the tab ───────────────────────────────────────────────────────── */
describe("AllowlistTab", () => {
  test("lists entries with the server's counters and filters through the URL", async () => {
    routeGet({ "/events/allowlist": listResponse(), "/events/allowlist/options": { data: { data: OPTIONS } } });
    render(<MemoryRouter><AllowlistTab /></MemoryRouter>);
    const row = await screen.findByRole("row", { name: /WebLogic JVM/ });
    expect(within(row).getByText("321")).toBeInTheDocument();
    expect(within(row).getByText(/900 in 7 d · 1,234 total/)).toBeInTheDocument();
    expect(within(row).getByText("Agent primary01")).toBeInTheDocument();
    expect(within(row).getByRole("img", { name: /hits in the last 24 hours/ })).toBeInTheDocument();
    expect(screen.getByTestId("alw-runtime")).toHaveTextContent("12 events dropped, 34 muted");

    fireEvent.change(screen.getByLabelText("Action"), { target: { value: "drop" } });
    await waitFor(() => expect(api.get).toHaveBeenLastCalledWith("/events/allowlist", expect.objectContaining({ params: { action: "drop" } })));
    fireEvent.change(await screen.findByLabelText("Applies to agent"), { target: { value: "primary01" } });
    await waitFor(() => expect(api.get).toHaveBeenLastCalledWith("/events/allowlist", expect.objectContaining({ params: { action: "drop", agent: "primary01" } })));
  });

  test("delete asks in the page first, then calls the API", async () => {
    routeGet({ "/events/allowlist": listResponse(), "/events/allowlist/options": { data: { data: OPTIONS } } });
    api.delete.mockResolvedValue({ data: { message: "“WebLogic JVM” deleted" } });
    render(<MemoryRouter><AllowlistTab /></MemoryRouter>);
    fireEvent.click(await screen.findByRole("button", { name: "Delete WebLogic JVM" }));
    const dialog = screen.getByRole("alertdialog", { name: "Confirm" });
    expect(api.delete).not.toHaveBeenCalled();
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Delete WebLogic JVM" }));
    fireEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Delete" }));
    await waitFor(() => expect(api.delete).toHaveBeenCalledWith("/events/allowlist/7", expect.anything()));
    expect(await screen.findByText("“WebLogic JVM” deleted")).toBeInTheDocument();
  });

  test("enable / disable is one PATCH", async () => {
    routeGet({ "/events/allowlist": listResponse(), "/events/allowlist/options": { data: { data: OPTIONS } } });
    api.patch.mockResolvedValue({ data: { message: "“WebLogic JVM” disabled" } });
    render(<MemoryRouter><AllowlistTab /></MemoryRouter>);
    fireEvent.click(await screen.findByRole("checkbox", { name: "Disable WebLogic JVM" }));
    await waitFor(() => expect(api.patch).toHaveBeenCalledWith("/events/allowlist/7", { enabled: false }, expect.anything()));
  });

  test("a viewer reads but cannot change anything", async () => {
    routeGet({ "/events/allowlist": listResponse(), "/events/allowlist/options": { data: { data: { ...OPTIONS, role_can_write: false } } } });
    render(<MemoryRouter><AllowlistTab /></MemoryRouter>);
    await screen.findByText("WebLogic JVM");
    expect(await screen.findByText(/Your role can view the allowlist/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /New entry/ })).toBeDisabled();
    expect(screen.queryByRole("button", { name: "Delete WebLogic JVM" })).not.toBeInTheDocument();
    expect(screen.getByRole("checkbox", { name: "Disable WebLogic JVM" })).toBeDisabled();
  });

  test("empty state says how to start, without any made-up entry", async () => {
    routeGet({ "/events/allowlist": listResponse([]), "/events/allowlist/options": { data: { data: OPTIONS } } });
    render(<MemoryRouter><AllowlistTab /></MemoryRouter>);
    expect(await screen.findByText("No allowlist entry yet.")).toBeInTheDocument();
    expect(screen.getByText(/choose/)).toHaveTextContent("Allowlist…");
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
  });

  test("import / export: lines checked live, plan from the server, removal confirmed in the page", async () => {
    routeGet({
      "/events/allowlist": listResponse(),
      "/events/allowlist/options": { data: { data: OPTIONS } },
      "/events/allowlist/export": { data: { data: { text: "name=WebLogic JVM; reason=app tier; process=java.exe\n", count: 1 } } },
    });
    api.post.mockImplementation((url, body) => Promise.resolve({ data: { data: {
      create: ["Oracle"], update: [], unchanged: 0, delete: body.mode === "sync" ? ["WebLogic JVM"] : [], errors: [], mode: body.mode,
    }, message: "1 created, 0 updated, 1 deleted" } }));
    render(<MemoryRouter><AllowlistTab /></MemoryRouter>);
    fireEvent.click(await screen.findByRole("button", { name: /Import \/ export/ }));
    const area = await screen.findByRole("textbox", { name: /one per line/ });
    await waitFor(() => expect(area.value).toMatch(/WebLogic JVM/));
    fireEvent.change(area, { target: { value: "name=Oracle; reason=listener; process=tnslsnr.exe\nnot a line" } });
    expect(screen.getByTestId("alw-text-count")).toHaveTextContent("2 entries, 1 invalid");
    expect(screen.getByRole("button", { name: /Check/ })).toBeDisabled();
    fireEvent.change(area, { target: { value: "name=Oracle; reason=listener; process=tnslsnr.exe" } });
    fireEvent.click(screen.getByLabelText(/Replace the whole list/));
    fireEvent.click(screen.getByRole("button", { name: /Check/ }));
    expect(await screen.findByTestId("alw-plan")).toHaveTextContent("1 new · 0 changed · 0 unchanged · 1 removed");
    expect(api.post).toHaveBeenLastCalledWith("/events/allowlist/import", { text: "name=Oracle; reason=listener; process=tnslsnr.exe", mode: "sync", dry_run: true }, expect.anything());
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    const dialog = screen.getByRole("alertdialog");
    expect(dialog).toHaveTextContent("WebLogic JVM");
    expect(api.post).toHaveBeenCalledTimes(1);
    fireEvent.click(within(dialog).getByRole("button", { name: "Remove and save" }));
    await waitFor(() => expect(api.post).toHaveBeenLastCalledWith("/events/allowlist/import", expect.objectContaining({ dry_run: false, mode: "sync" }), expect.anything()));
  });
});

/* ── the drawer ────────────────────────────────────────────────────── */
describe("AllowlistDrawer", () => {
  test("Save is refused until name, reason and a narrow enough matcher are given", async () => {
    render(<AllowlistDrawer mode="new" initial={{}} options={OPTIONS} onClose={jest.fn()} onSaved={jest.fn()} />);
    fireEvent.click(screen.getByRole("button", { name: /^Save$/ }));
    expect(await screen.findByText("Give the entry a name.")).toBeInTheDocument();
    expect(screen.getByText("Say why this activity is known-good.")).toBeInTheDocument();
    expect(screen.getByText(/Add at least one matcher/)).toBeInTheDocument();
    expect(api.post).not.toHaveBeenCalled();
  });

  test("a new entry is sent exactly as edited; Cancel sends nothing", async () => {
    const onSaved = jest.fn();
    const onClose = jest.fn();
    api.post.mockResolvedValue({ data: { data: { id: 9, action: "drop" }, message: "“sppsvc” saved" } });
    render(<AllowlistDrawer mode="new" initial={{}} options={OPTIONS} onClose={onClose} onSaved={onSaved} />);
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "sppsvc" } });
    fireEvent.change(screen.getByLabelText(/Reason/), { target: { value: "Windows licensing service" } });
    fireEvent.change(screen.getByLabelText("Image path (glob)"), { target: { value: "C:\\Windows\\System32\\sppsvc.exe" } });
    fireEvent.change(screen.getByLabelText("SHA-256"), { target: { value: SHA } });
    fireEvent.click(screen.getByLabelText(/^Drop/));
    fireEvent.click(screen.getByLabelText("Agent groups"));
    fireEvent.click(screen.getByLabelText("DB servers"));
    fireEvent.click(screen.getByRole("button", { name: "30 days" }));
    fireEvent.click(screen.getByRole("button", { name: /^Save$/ }));
    await waitFor(() => expect(api.post).toHaveBeenCalled());
    const [url, body] = api.post.mock.calls[0];
    expect(url).toBe("/events/allowlist");
    expect(body).toMatchObject({ name: "sppsvc", reason: "Windows licensing service", action: "drop", scope: "groups",
      scope_groups: ["DB servers"], scope_agents: [], matchers: { image: ["C:\\Windows\\System32\\sppsvc.exe"], sha256: [SHA] } });
    expect(body.expires_at).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    await waitFor(() => expect(onSaved).toHaveBeenCalledWith({ id: 9, action: "drop" }, "“sppsvc” saved"));
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(onClose).toHaveBeenCalled();
  });

  test("preview shows the server's counts and says when they are stale", async () => {
    api.post.mockResolvedValue({ data: { data: { events: { "24h": 1520, "7d": 9812 }, scanned: 50000, capped: false, applies_to: "events",
      agents_in_scope: 1, detections: null, rule_found: null } } });
    render(<AllowlistDrawer mode="edit" initial={ENTRY} options={OPTIONS} onClose={jest.fn()} onSaved={jest.fn()} />);
    fireEvent.click(screen.getByRole("button", { name: /^Preview$/ }));
    expect(await screen.findByTestId("alw-p24")).toHaveTextContent((1520).toLocaleString());
    expect(screen.getByTestId("alw-p7")).toHaveTextContent((9812).toLocaleString());
    expect(api.post).toHaveBeenCalledWith("/events/allowlist/preview", expect.objectContaining({ matchers: ENTRY.matchers }), expect.anything());
    fireEvent.change(screen.getByLabelText("SHA-256"), { target: { value: "cd".repeat(32) } });
    expect(screen.getByText(/changed since this count/)).toBeInTheDocument();
  });

  test("editing an existing entry is a PUT", async () => {
    api.put.mockResolvedValue({ data: { data: ENTRY, message: "saved" } });
    render(<AllowlistDrawer mode="edit" initial={ENTRY} options={OPTIONS} onClose={jest.fn()} onSaved={jest.fn()} />);
    fireEvent.change(screen.getByLabelText(/Reason/), { target: { value: "app tier, checked again" } });
    fireEvent.click(screen.getByRole("button", { name: /Save changes/ }));
    await waitFor(() => expect(api.put).toHaveBeenCalledWith("/events/allowlist/7", expect.objectContaining({ reason: "app tier, checked again" }), expect.anything()));
  });
});

/* ── "Allowlist…" from an Events row ──────────────────────────────── */
describe("create from an event", () => {
  const ALERT = { id: 501, rule_id: SIGMA, detail: "Process Launched Without Image Name", category: "process", severity: 3,
    severity_label: "medium", agent_name: "primary01", agent_ip: "10.0.0.5", entity: "java.exe", event_count: 44,
    first_seen: "2026-11-06T07:00:00Z", last_seen: "2026-11-06T07:05:00Z", technique: null, muted: false };
  const DRAFT = {
    draft: { name: "Process Launched Without Image Name — java.exe on primary01", reason: "", owner: "", kind: "allowlist", action: "mute",
      enabled: true, expires_at: null, scope: "agents", scope_agents: ["primary01"], scope_groups: [], scope_sites: [],
      matchers: { rule: [SIGMA], image: ["C:\\Oracle\\Middleware\\jdk\\bin\\java.exe"], sha256: [SHA] } },
    suggestions: { user: ["CORP\\svc_weblogic"], process: ["java.exe"] },
    alert: ALERT,
    rule: { kind: "sigma", id: "f208d6d8", title: "Process Launched Without Image Name", severity: 3, falsepositives: ["Rare legitimate software."] },
    event: { process_name: "java.exe", process_executable: "C:\\Oracle\\Middleware\\jdk\\bin\\java.exe", process_sha256: SHA, process_user: "CORP\\svc_weblogic" },
    agent_group: "DB servers", agent_site: null,
  };

  function mockPage() {
    api.get.mockImplementation((url, config) => {
      if (url === "/get-alerts") {
        const p = (config && config.params) || {};
        if (p.page_size === 1) return Promise.resolve({ data: { data: { total: 0, page: 1, page_size: 1, alerts: [] } } });
        return Promise.resolve({ data: { data: { total: 1, page: 1, page_size: 50, alerts: [ALERT] } } });
      }
      if (url === "/events/allowlist/draft") return Promise.resolve({ data: { data: DRAFT } });
      if (url === "/events/allowlist/options") return Promise.resolve({ data: { data: OPTIONS } });
      if (url === "/agents" || url.startsWith("/agent")) return Promise.resolve({ data: { data: [] } });
      return Promise.resolve({ data: { data: [] } });
    });
    api.post.mockImplementation((url) => {
      if (url === "/events/allowlist/preview") {
        return Promise.resolve({ data: { data: { events: { "24h": 1520, "7d": 9877 }, scanned: 60000, capped: false, applies_to: "detections",
          agents_in_scope: 1, detections: { "24h": { alerts: 310, occurrences: 1520 }, "7d": { alerts: 2000, occurrences: 9877 }, exact: false },
          rule_found: { sigma: [{ id: "f208d6d8", title: "Process Launched Without Image Name", severity: 3 }], engine: [] } } } });
      }
      return Promise.resolve({ data: { data: { id: 11, action: "mute" }, message: "“x” saved" } });
    });
  }

  test("the row menu pre-fills rule + path + hash + agent, counts before Save, then saves", async () => {
    mockPage();
    render(<MemoryRouter initialEntries={["/app/events"]}><EventsPage /></MemoryRouter>);
    fireEvent.click(await screen.findByRole("button", { name: `Actions for ${ALERT.detail}` }));
    fireEvent.click(screen.getByRole("menuitem", { name: /Allowlist…/ }));
    const dialog = await screen.findByRole("dialog", { name: "Allowlist this activity" });
    expect(api.get).toHaveBeenCalledWith("/events/allowlist/draft", expect.objectContaining({ params: { alert_id: 501 } }));
    expect(within(dialog).getByLabelText("Image path (glob)")).toHaveValue("C:\\Oracle\\Middleware\\jdk\\bin\\java.exe");
    expect(within(dialog).getByLabelText("SHA-256")).toHaveValue(SHA);
    expect(within(dialog).getByLabelText("Detection rule")).toHaveValue(SIGMA);
    expect(within(dialog).getByLabelText(/Only this agent \(primary01\)/)).toBeChecked();
    // the count runs on its own: it is the point of the dialog
    expect(await within(dialog).findByTestId("alw-p24")).toHaveTextContent((1520).toLocaleString());
    expect(within(dialog).getByTestId("alw-p7")).toHaveTextContent((9877).toLocaleString());
    // "on all agents" vs "only this agent"
    fireEvent.click(within(dialog).getByLabelText("All agents"));
    fireEvent.click(within(dialog).getByRole("button", { name: /user CORP\\svc_weblogic/ }));
    expect(within(dialog).getByLabelText("User")).toHaveValue("CORP\\svc_weblogic");
    fireEvent.change(within(dialog).getByLabelText(/Reason/), { target: { value: "WebLogic JVMs on the app tier" } });
    fireEvent.click(within(dialog).getByRole("button", { name: /^Save$/ }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/events/allowlist", expect.objectContaining({
      scope: "all", scope_agents: [], reason: "WebLogic JVMs on the app tier",
      matchers: { rule: [SIGMA], image: ["C:\\Oracle\\Middleware\\jdk\\bin\\java.exe"], sha256: [SHA], user: ["CORP\\svc_weblogic"] },
    }), expect.anything()));
    expect(await screen.findByText(/now muted/)).toBeInTheDocument();
  });

  test("Disable this rule on… offers the rule only, scoped to this agent", async () => {
    mockPage();
    render(<MemoryRouter initialEntries={["/app/events"]}><EventsPage /></MemoryRouter>);
    fireEvent.click(await screen.findByRole("button", { name: `Actions for ${ALERT.detail}` }));
    fireEvent.click(screen.getByRole("menuitem", { name: /Disable this rule on/ }));
    const dialog = await screen.findByRole("dialog", { name: "Disable this rule on…" });
    expect(within(dialog).getByLabelText("Detection rule")).toHaveValue(SIGMA);
    expect(within(dialog).queryByLabelText("Image path (glob)")).not.toBeInTheDocument();
    expect(within(dialog).queryByLabelText("Add a matcher")).not.toBeInTheDocument();
    expect(within(dialog).getByLabelText("Name")).toHaveValue("Disable “Process Launched Without Image Name” on primary01");
  });

  test("the title opens the drill-down with the event behind the detection", async () => {
    mockPage();
    render(<MemoryRouter initialEntries={["/app/events"]}><EventsPage /></MemoryRouter>);
    fireEvent.click(await screen.findByRole("button", { name: ALERT.detail }));
    const dialog = await screen.findByRole("dialog", { name: ALERT.detail });
    expect(await within(dialog).findByText("Rare legitimate software.")).toBeInTheDocument();
    expect(within(dialog).getByText("C:\\Oracle\\Middleware\\jdk\\bin\\java.exe")).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole("button", { name: /Allowlist…/ }));
    expect(await screen.findByRole("dialog", { name: "Allowlist this activity" })).toBeInTheDocument();
  });

  test("Show muted asks the server for them and the URL keeps it", async () => {
    mockPage();
    render(<MemoryRouter initialEntries={["/app/events"]}><EventsPage /></MemoryRouter>);
    await screen.findByRole("button", { name: `Actions for ${ALERT.detail}` });
    fireEvent.click(screen.getByLabelText("Show muted"));
    await waitFor(() => {
      const calls = api.get.mock.calls.filter(([u, c]) => u === "/get-alerts" && c.params.page_size !== 1);
      expect(calls[calls.length - 1][1].params.show_muted).toBe(true);
    });
  });

  test("the Allowlist tab lives in the URL", async () => {
    mockPage();
    api.get.mockImplementation((url) => {
      if (url === "/events/allowlist") return Promise.resolve(listResponse());
      if (url === "/events/allowlist/options") return Promise.resolve({ data: { data: OPTIONS } });
      return Promise.resolve({ data: { data: { total: 0, page: 1, page_size: 50, alerts: [] } } });
    });
    render(<MemoryRouter initialEntries={["/app/events?tab=allowlist"]}><EventsPage /></MemoryRouter>);
    expect(await screen.findByText("WebLogic JVM")).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Allowlist" })).toHaveAttribute("aria-selected", "true");
    expect(api.get.mock.calls.some(([u]) => u === "/get-alerts")).toBe(false);
  });
});
