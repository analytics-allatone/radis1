import {
  pct, relativeTime, toneOf, severityTone, sortControls, familyRows, deviationDelta, groupDeviations, cadenceLabel,
} from "./complianceFormat";

describe("complianceFormat", () => {
  test("pct formats to one decimal and handles null", () => {
    expect(pct(84.21)).toBe("84.2%");
    expect(pct(100)).toBe("100%");
    expect(pct(null)).toBe("—");
  });

  test("relativeTime reads past and future", () => {
    const now = Date.parse("2026-10-22T12:00:00Z");
    expect(relativeTime("2026-10-22T11:00:00Z", now)).toBe("1 hour ago");
    expect(relativeTime("2026-10-24T12:00:00Z", now)).toBe("in 2 days");
    expect(relativeTime(null, now)).toBe("never");
  });

  test("tone maps verdicts, levels and change types", () => {
    expect(toneOf("pass")).toBe("success");
    expect(toneOf("N-1")).toBe("warning");
    expect(toneOf("eos")).toBe("danger");
    expect(toneOf("NEW")).toBe("danger");
    expect(toneOf("CLOSED")).toBe("success");
    expect(severityTone("critical")).toBe("danger");
    expect(severityTone("low")).toBe("muted");
  });

  test("sortControls puts failing + critical first", () => {
    const out = sortControls([
      { control_id: "b", verdict: "pass", severity: "critical" },
      { control_id: "a", verdict: "fail", severity: "medium" },
      { control_id: "c", verdict: "fail", severity: "critical" },
    ]).map((c) => c.control_id);
    expect(out).toEqual(["c", "a", "b"]);
  });

  test("familyRows fills every level", () => {
    const [r] = familyRows([{ family: "Ubuntu", N: 2, total: 3, "N-1": 1 }]);
    expect(r).toMatchObject({ family: "Ubuntu", N: 2, "N-1": 1, older: 0, eos: 0, unknown: 0, total: 3 });
  });

  test("deviation delta and grouping", () => {
    expect(deviationDelta({ NEW: 2, CLOSED: 1 })).toEqual({ new: 2, closed: 1, reopened: 0, unchanged: 0 });
    const g = groupDeviations([{ change: "NEW" }, { change: "CLOSED" }, { change: "weird" }]);
    expect(g.NEW).toHaveLength(1);
    expect(g.UNCHANGED).toHaveLength(1);
  });

  test("cadence label", () => {
    expect(cadenceLabel({ cadence: "weekly", cron: "0 8 * * 1" })).toBe("Weekly · 0 8 * * 1");
    expect(cadenceLabel({ cadence: "daily" })).toBe("Daily");
  });
});
