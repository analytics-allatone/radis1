import {
  availableActions, buildMessageParams, classifyEntry, connectorHealth, fmtBytes, isDirty, parseEntries, policyBody,
  relTime, scoreTone, setupHint, splitList, trendPoints, verdictTone,
} from "./emailHelpers";
import { toBody, toDraft } from "./EmailConnectors";
import { rolePerms } from "./EmailPage";

test("classifyEntry recognises addresses, domains and IPs like the backend", () => {
  expect(classifyEntry("Billing@Fake-Vendor.COM")).toEqual({ kind: "address", value: "billing@fake-vendor.com" });
  expect(classifyEntry("@fake-vendor.com")).toEqual({ kind: "domain", value: "fake-vendor.com" });
  expect(classifyEntry("*.fake-vendor.com")).toEqual({ kind: "domain", value: "fake-vendor.com" });
  expect(classifyEntry("<a@b.co.in>")).toEqual({ kind: "address", value: "a@b.co.in" });
  expect(classifyEntry("185.234.219.12")).toEqual({ kind: "ip", value: "185.234.219.12" });
  expect(classifyEntry("185.234.219.0/24")).toEqual({ kind: "ip", value: "185.234.219.0/24" });
  expect(classifyEntry("2001:db8::1")).toEqual({ kind: "ip", value: "2001:db8::1" });
  expect(classifyEntry("300.1.1.1")).toBeNull();
  expect(classifyEntry("10.0.0.0/33")).toBeNull();
  expect(classifyEntry("bogus@@x")).toBeNull();
  expect(classifyEntry("not a domain")).toBeNull();
  expect(classifyEntry("")).toBeNull();
});

test("parseEntries splits pasted text, de-duplicates and reports invalid tokens", () => {
  const { valid, invalid } = parseEntries("a@x.com, x.com; a@x.com\n10.0.0.0/8  nope@@ x.com");
  expect(valid).toEqual([
    { kind: "address", value: "a@x.com" }, { kind: "domain", value: "x.com" }, { kind: "ip", value: "10.0.0.0/8" },
  ]);
  expect(invalid).toEqual(["nope@@"]);
  expect(parseEntries("")).toEqual({ valid: [], invalid: [] });
});

test("isDirty compares deeply and ignores key order", () => {
  expect(isDirty({ a: 1, b: { c: [1, 2] } }, { b: { c: [1, 2] }, a: 1 })).toBe(false);
  expect(isDirty({ a: 1 }, { a: 2 })).toBe(true);
  expect(isDirty({ a: [1, 2] }, { a: [2, 1] })).toBe(true);
});

test("buildMessageParams drops empty filters and trims", () => {
  expect(buildMessageParams({ verdict: "phish", sender: "  x@y ", recipient: "", connector_id: null, hours: "168" }, 2, 25))
    .toEqual({ page: 2, page_size: 25, verdict: "phish", sender: "x@y", hours: "168" });
});

test("tones, formatting and relative time", () => {
  expect(verdictTone("phish")).toBe("cs-badge-danger");
  expect(verdictTone("spam")).toBe("cs-badge-warning");
  expect(verdictTone("clean")).toBe("cs-badge-success");
  expect(verdictTone("bulk")).toBe("");
  expect(scoreTone(85)).toBe("danger");
  expect(scoreTone(45)).toBe("warning");
  expect(scoreTone(5)).toBe("ok");
  expect(fmtBytes(512)).toBe("512 B");
  expect(fmtBytes(48213)).toBe("47.1 KB");
  expect(fmtBytes(null)).toBe("—");
  const now = Date.parse("2026-10-29T10:00:00Z");
  expect(relTime("2026-10-29T09:59:30Z", now)).toBe("30s ago");
  expect(relTime("2026-10-29T09:00:00Z", now)).toBe("1 h ago");
  expect(relTime(null, now)).toBe("never");
  expect(splitList("a@x.com, b@x.com\n c@x.com")).toEqual(["a@x.com", "b@x.com", "c@x.com"]);
});

test("trendPoints adds threat and junk series", () => {
  const p = trendPoints([{ t: "2026-10-29T10:00:00Z", clean: 5, phish: 2, malware: 1, spam: 3, bulk: 4, suspicious: 0 }], "hour");
  expect(p[0].threats).toBe(3);
  expect(p[0].junk).toBe(7);
  expect(typeof p[0].label).toBe("string");
});

test("connector health and setup hints", () => {
  expect(connectorHealth({ enabled: true, status: "ok" }).label).toBe("Healthy");
  expect(connectorHealth({ enabled: true, status: "error" }).tone).toBe("cs-badge-danger");
  expect(connectorHealth({ enabled: false, status: "ok" }).label).toBe("Disabled");
  expect(connectorHealth({ enabled: true, status: "never", kind: "mailserver" }).label).toBe("Waiting for logs");
  expect(setupHint({ connectors: 0, org_domains: [] })).toMatch(/No mail source connected/);
  expect(setupHint({ connectors: 1, org_domains: [] })).toMatch(/domains/);
  expect(setupHint({ connectors: 1, org_domains: ["x.com"] })).toBeNull();
});

test("availableActions follows the quarantine state", () => {
  expect(availableActions({ quarantine_state: "quarantined" })).toEqual(["release", "release_allow", "delete"]);
  expect(availableActions({ quarantine_state: "none", connector_kind: "m365" })).toEqual(["quarantine", "junk", "delete"]);
  expect(availableActions({ quarantine_state: "none", connector_kind: "mailserver", queue_id: null })).toEqual([]);
});

test("policyBody clamps scores and parses the domain list", () => {
  const b = policyBody({ rules: { phish: { min_score: 150, action: "quarantine" }, spam: { min_score: -3, action: "junk" } },
    org_domains_text: "Example.com\nexample.in", options: { block_action: "delete" } });
  expect(b.rules.phish.min_score).toBe(100);
  expect(b.rules.spam.min_score).toBe(0);
  expect(b.org_domains).toEqual(["example.com", "example.in"]);
  expect(b.options).toEqual({ block_action: "delete" });
});

test("connector draft round-trip never sends blank secrets", () => {
  const c = { id: 1, name: "EXO", kind: "m365", enabled: true, poll_seconds: 300,
    config: { tenant_id: "t", client_id: "c", mailboxes: ["a@x.com", "b@x.com"] }, secrets: { client_secret: true } };
  const d = toDraft(c);
  expect(d.config.mailboxes).toBe("a@x.com\nb@x.com");
  const body = toBody(d);
  expect(body.secrets).toEqual({});
  expect(body.config.mailboxes).toEqual(["a@x.com", "b@x.com"]);
  expect(body.config.quarantine_folder).toBeUndefined();
  expect(isDirty(toBody(d), toBody(toDraft(c)))).toBe(false);
  expect(toBody({ ...d, secrets: { client_secret: "new" } }).secrets).toEqual({ client_secret: "new" });
});

test("role permissions", () => {
  expect(rolePerms("analyst")).toEqual({ canAct: true, canAdmin: false });
  expect(rolePerms("admin")).toEqual({ canAct: true, canAdmin: true });
  expect(rolePerms("view_only")).toEqual({ canAct: false, canAdmin: false });
});
