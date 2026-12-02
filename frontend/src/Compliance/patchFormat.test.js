import { patchState, filterPatchRows, sortPatchRows, trendSeries, filterControls, fleetCsv, scoreTone, fmtScore } from "./patchFormat";

const inv = (o = {}) => ({ os_family: "windows", pending_total: 3, pending_security: 1, pending_critical: 0, reboot_pending: false, reboot_days: null, build: { status: "unknown" }, errors: {}, ...o });

test("patchState names the worst thing first and never invents a verdict", () => {
  expect(patchState(null).label).toBe("no inventory");
  expect(patchState(inv({ pending_total: null, pending_security: null, errors: { pending: "HRESULT 0x80240438" } }))).toMatchObject({ tone: "warning", label: "unknown" });
  expect(patchState(inv({ pending_security: 0, pending_total: 2 }))).toMatchObject({ tone: "success", label: "up to date" });
  expect(patchState(inv({ pending_critical: 2, pending_security: 3, reboot_pending: true, reboot_days: 9 }))).toMatchObject({ tone: "danger", label: "2 critical · 3 security · reboot pending 9 d" });
  expect(patchState(inv({ pending_security: 0, build: { status: "behind", behind_by: 118 } })).label).toBe("build behind by 118");
});

test("fleet rows filter and sort by urgency", () => {
  const rows = [
    { agent_name: "b", host_name: "hb", inventory: inv({ pending_security: 0 }), overdue_security: 0 },
    { agent_name: "a", host_name: "ha", inventory: inv({ pending_critical: 1 }), overdue_security: 1 },
    { agent_name: "c", host_name: "hc", inventory: null, overdue_security: null },
    { agent_name: "d", host_name: "hd", inventory: inv({ os_family: "linux", pending_security: 0, reboot_pending: true, reboot_days: 8 }), overdue_security: 0 },
  ];
  expect(sortPatchRows(rows).map((r) => r.agent_name)).toEqual(["a", "d", "b", "c"]);
  expect(filterPatchRows(rows, { state: "security" }).map((r) => r.agent_name)).toEqual(["a"]);
  expect(filterPatchRows(rows, { state: "overdue" }).map((r) => r.agent_name)).toEqual(["a"]);
  expect(filterPatchRows(rows, { state: "reboot" }).map((r) => r.agent_name)).toEqual(["d"]);
  expect(filterPatchRows(rows, { state: "none" }).map((r) => r.agent_name)).toEqual(["c"]);
  expect(filterPatchRows(rows, { os: "linux" }).map((r) => r.agent_name)).toEqual(["d"]);
  expect(filterPatchRows(rows, { q: "HB" }).map((r) => r.agent_name)).toEqual(["b"]);
  const csv = fleetCsv(rows);
  expect(csv.split("\n")[0]).toMatch(/^agent,host,os/);
  expect(csv.split("\n")).toHaveLength(5);
});

test("trend series pivots one line per agent with gaps as null", () => {
  const rows = [{ agent_name: "a", day: "2026-11-01", score: 80 }, { agent_name: "a", day: "2026-11-02", score: 90 }, { agent_name: "b", day: "2026-11-02", score: 50 }];
  const t = trendSeries(rows);
  expect(t.names).toEqual(["a", "b"]);
  expect(t.data).toEqual([{ day: "2026-11-01", a: 80, b: null }, { day: "2026-11-02", a: 90, b: 50 }]);
});

test("controls sort failed first and filter by result, category and text", () => {
  const rs = [{ id: "WIN-PW-01", title: "len", reference: "CIS 1.1.4", category: "Password policy", result: "pass", evidence: "14" },
    { id: "WIN-FW-01", title: "fw", reference: "CIS 9.1.1", category: "Network", result: "fail", evidence: "Public=OFF" },
    { id: "WIN-AUD-01", title: "audit", reference: "CIS 17.1.1", category: "Audit policy", result: "unknown", evidence: "unknown — auditpol" }];
  expect(filterControls(rs, {}).map((c) => c.id)).toEqual(["WIN-FW-01", "WIN-AUD-01", "WIN-PW-01"]);
  expect(filterControls(rs, { result: "unknown" }).map((c) => c.id)).toEqual(["WIN-AUD-01"]);
  expect(filterControls(rs, { category: "Network" }).map((c) => c.id)).toEqual(["WIN-FW-01"]);
  expect(filterControls(rs, { q: "public" }).map((c) => c.id)).toEqual(["WIN-FW-01"]);
  expect([scoreTone(95), scoreTone(70), scoreTone(10), scoreTone(null)]).toEqual(["success", "warning", "danger", "muted"]);
  expect([fmtScore(76.9), fmtScore(null)]).toEqual(["77%", "—"]);
});
