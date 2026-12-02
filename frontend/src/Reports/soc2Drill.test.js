import { drillFor, drillSummary } from "./soc2Drill";

const view = {
  heading: "CC6 — Access control",
  total: 120,
  breakdowns: [
    { title: "Failed logins by user", items: [{ label: "root", count: 9 }] },
    { title: "Failed logins by source IP", items: [{ label: "203.0.113.9", count: 7 }] },
    { title: "Failure reasons", items: [{ label: "bad password", count: 9 }] },
    { title: "Auth methods", items: [{ label: "password", count: 100 }] },
    { title: "Most active users", items: [{ label: "naresh", count: 80 }] },
    { title: "Severity distribution", items: [{ label: "high", count: 2 }] },
  ],
  tables: [{ title: "Privileged access (sudo)", columns: [{ key: "user", label: "User" }], rows: [{ user: "naresh" }] }],
  events: { title: "High-severity auth events", items: [
    { severity: "high", message: "root — login (failure): bad password from 203.0.113.9", timestamp: "Nov 4, 10:00" },
    { severity: "high", message: "naresh — sudo (success)", timestamp: "Nov 4, 10:05" },
  ] },
  charts: [{ title: "Authentications per bucket (hourly)", series: [{ key: "fail", data: [{ value: 1 }] }] }],
};

test("failed field drills into the failure breakdowns and failure events only", () => {
  const d = drillFor({ label: "Failed auths", value: 7.5, count: "9" }, view);
  expect(d.breakdowns.map((b) => b.title)).toEqual(["Failed logins by user", "Failed logins by source IP", "Failure reasons", "Most active users"]);
  expect(d.events).toHaveLength(1);
  expect(d.share).toBe(8);
  expect(d.chart.title).toMatch(/Authentications/);
  expect(d.empty).toBe(false);
});

test("privileged field shows the sudo table; high severity shows every event", () => {
  expect(drillFor({ label: "Privileged actions", count: "1" }, view).tables.map((t) => t.title)).toEqual(["Privileged access (sudo)"]);
  const hs = drillFor({ label: "High severity", count: "2" }, view);
  expect(hs.events).toHaveLength(2);
  expect(hs.breakdowns.map((b) => b.title)).toEqual(["Severity distribution"]);
});

test("no related evidence is reported as empty, and the summary is plain text", () => {
  const d = drillFor({ label: "Successful auths", count: "100", value: 83 }, { heading: "X", breakdowns: [], tables: [], events: { items: [] }, charts: [] });
  expect(d.empty).toBe(true);
  expect(drillSummary(drillFor({ label: "Failed auths", value: 7.5, count: "9" }, view))).toContain("Failed logins by user:\n  root — 9");
});
