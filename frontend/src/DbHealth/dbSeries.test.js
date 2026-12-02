import { fmtMetric, seriesStats, toRows, widgetPlan } from "./dbSeries";

describe("fmtMetric", () => {
  it("formats bytes, percents, seconds and plain numbers", () => {
    expect(fmtMetric(45097156608, "bytes")).toBe("42.0 GB");
    expect(fmtMetric(97.432, "%")).toBe("97.4%");
    expect(fmtMetric(0.8, "s")).toBe("0.80 s");
    expect(fmtMetric(150, "s")).toBe("2.5 min");
    expect(fmtMetric(1234, "")).toBe("1,234");
    expect(fmtMetric(null, "bytes")).toBe("—");
  });
});

describe("seriesStats", () => {
  it("ignores nulls and reports change over the range", () => {
    const s = seriesStats([100, null, 120, 150]);
    expect(s.min).toBe(100);
    expect(s.max).toBe(150);
    expect(s.last).toBe(150);
    expect(s.change).toBe(50);
    expect(s.n).toBe(3);
  });
  it("returns null for an empty series", () => {
    expect(seriesStats([])).toBeNull();
    expect(seriesStats([null, null])).toBeNull();
  });
});

describe("toRows", () => {
  const buckets = ["2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z", "2026-01-03T00:00:00Z"];
  it("maps buckets to rows", () => {
    expect(toRows(buckets, [1, 2, 3])).toEqual([
      { t: buckets[0], v: 1 }, { t: buckets[1], v: 2 }, { t: buckets[2], v: 3 },
    ]);
  });
  it("extends a dashed forecast past the last point from the trend", () => {
    const rows = toRows(buckets, [10, 20, 30], 10, 2);
    expect(rows).toHaveLength(5);
    expect(rows[2].f).toBe(30);           // forecast starts where the data ends
    expect(rows[3].f).toBe(40);
    expect(rows[4].f).toBe(50);
    expect(rows[4].v).toBeNull();         // no real value in the future
    expect(new Date(rows[4].t) - new Date(rows[2].t)).toBe(2 * 86400000);
  });
});

describe("widgetPlan", () => {
  const meta = { size: { label: "Storage used", unit: "bytes" }, sessions: { label: "Sessions", unit: "" },
                 cache: { label: "Cache", unit: "%" }, availability: { label: "Healthy", unit: "%" }, cpu: { label: "CPU", unit: "%" } };
  const series = { cpu: [1], availability: [100], sessions: [5], size: [9], cache: [98] };
  it("puts the forecast primary first spanning two columns and availability last", () => {
    const plan = widgetPlan(series, meta, { key: "size" });
    expect(plan[0]).toMatchObject({ key: "size", span: 2, label: "Storage used" });
    expect(plan[plan.length - 1].key).toBe("availability");
    expect(plan.map((w) => w.key)).toEqual(["size", "sessions", "cache", "cpu", "availability"]);
  });
  it("falls back to a sensible primary when there is no forecast", () => {
    expect(widgetPlan({ heap: [1], threads: [2] }, { heap: {}, threads: {} }, null)[0].key).toBe("heap");
  });
});
