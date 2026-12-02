import { fmtBytes, fmtMoney, fmtMetric, toneOf, minuteLabel, clockIso, minuteOf, dayOf, chartRows, layoutFlowNodes, rel } from "./cloudmonFormat";

test("formats bytes, money and metrics", () => {
  expect(fmtBytes(1536)).toBe("1.5 KB");
  expect(fmtBytes(1.2e12)).toBe("1.1 TB");
  expect(fmtMoney(482000, "INR")).toBe("₹4.82 L");
  expect(fmtMoney(1234.5, "INR")).toBe("₹1,235");
  expect(fmtMoney(12.5, "USD")).toBe("$12.5");
  expect(fmtMetric(91.2, "%")).toBe("91%");
  expect(fmtMetric(5.25, "%")).toBe("5.3%");
  expect(fmtMetric(540, "s")).toBe("9.0 min");
  expect(fmtMetric(420, "ms")).toBe("420 ms");
  expect(fmtMetric(null, "%")).toBe("—");
});

test("tones follow the status words", () => {
  expect(toneOf("connected")).toBe("success");
  expect(toneOf("throttled")).toBe("warning");
  expect(toneOf("replica lag")).toBe("danger");
  expect(toneOf("whatever")).toBe("muted");
});

test("clock helpers round-trip a minute of the day", () => {
  expect(minuteLabel(1000)).toBe("16:40");
  const iso = clockIso("2026-11-05", 1000);
  expect(minuteOf(iso)).toBe(1000);
  expect(dayOf(iso)).toBe("2026-11-05");
  expect(rel(new Date(Date.now() - 120000).toISOString())).toBe("2 min ago");
});

test("chart rows align series and continue the forecast", () => {
  const rows = chartRows(["2026-11-05T00:00:00Z", "2026-11-05T01:00:00Z"], { cpu: [10, 20] }, { cpu: { buckets: ["2026-11-05T02:00:00Z"], values: [30] } });
  expect(rows).toHaveLength(3);
  expect(rows[1]).toEqual({ t: "2026-11-05T01:00:00Z", cpu: 20, cpu__f: 20 });
  expect(rows[2].cpu__f).toBe(30);
});

test("flow layout puts the internet left, rejected in the middle and sinks right", () => {
  const nodes = [{ id: "internet" }, { id: "rejected" }, { id: "svc:erp" }, { id: "res:db" }];
  const edges = [{ source: "internet", target: "rejected" }, { source: "internet", target: "svc:erp" }, { source: "svc:erp", target: "res:db" }];
  const { pos, width } = layoutFlowNodes(nodes, edges);
  expect(pos.internet.x).toBeLessThan(pos.rejected.x);
  expect(pos["svc:erp"].x).toBeLessThan(pos["res:db"].x);
  expect(width).toBe(960);
});
