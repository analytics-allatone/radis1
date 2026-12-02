import { addPanel, removePanel, duplicatePanel, applyLayout, newPanel, variableValues, buildQueryBody, thresholdColor, reduceSeries, seriesToRows, heatmapCells, fmtValue, shiftRange, lastMs, drillLink } from "./dashboardModel";

test("panels are added at the lowest free row, removed and duplicated with their geometry", () => {
  let doc = { panels: [], layout: [] };
  const a = newPanel("stat"); const b = newPanel("timeseries");
  doc = addPanel(doc, a, { w: 3, h: 3 });
  doc = addPanel(doc, b);
  expect(doc.layout).toEqual([{ i: a.id, x: 0, y: 0, w: 3, h: 3 }, { i: b.id, x: 0, y: 3, w: 6, h: 6 }]);
  doc = duplicatePanel(doc, b.id);
  expect(doc.panels).toHaveLength(3);
  expect(doc.panels[2].title).toBe("New panel (copy)");
  expect(doc.layout[2]).toMatchObject({ y: 9, w: 6, h: 6 });
  doc = removePanel(doc, a.id);
  expect(doc.panels.map((p) => p.id)).not.toContain(a.id);
  expect(doc.layout.map((l) => l.i)).not.toContain(a.id);
  doc = applyLayout(doc, [{ i: b.id, x: 4, y: 1, w: 8, h: 7 }]);
  expect(doc.layout.find((l) => l.i === b.id)).toEqual({ i: b.id, x: 4, y: 1, w: 8, h: 7 });
});

test("variables resolve into the query body", () => {
  const vars = variableValues([{ name: "account", current: "3" }, { name: "region", current: "" }], { region: "ap-south-1" });
  expect(vars).toEqual({ account: "3", region: "ap-south-1" });
  const body = buildQueryBody([{ id: "p1", type: "timeseries", query: { source: "cloud", metric: "cpu_percent" } }, { id: "t", type: "text" }], { last: "24h" }, vars);
  expect(body.last).toBe("24h");
  expect(body.queries).toEqual([{ source: "cloud", metric: "cpu_percent", ref: "p1" }]);
  expect(buildQueryBody([], { from: "2026-01-01T00:00:00Z", to: "2026-01-02T00:00:00Z" }, {}).range).toEqual({ from: "2026-01-01T00:00:00Z", to: "2026-01-02T00:00:00Z" });
});

test("thresholds, reducers and formatting", () => {
  const th = [{ value: 60, color: "warning" }, { value: 80, color: "danger" }];
  expect(thresholdColor(50, th)).toBe("var(--accent)");
  expect(thresholdColor(65, th)).toBe("var(--warning)");
  expect(thresholdColor(99, th)).toBe("var(--danger)");
  const pts = [["t1", 1], ["t2", null], ["t3", 5]];
  expect(reduceSeries(pts, "last")).toBe(5);
  expect(reduceSeries(pts, "avg")).toBe(3);
  expect(reduceSeries(pts, "sum")).toBe(6);
  expect(reduceSeries([], "max")).toBeNull();
  expect(fmtValue(1536, "bytes")).toBe("1.5 KB");
  expect(fmtValue(91.26, "%", 1)).toBe("91.3%");
  expect(fmtValue(482000, "currency")).toBe("4.82 L");
  expect(seriesToRows([{ name: "a", points: [["2026-01-01T00:00:00Z", 1]] }, { name: "b", points: [["2026-01-01T00:00:00Z", 2], ["2026-01-01T01:00:00Z", 3]] }]))
    .toEqual([{ t: "2026-01-01T00:00:00Z", a: 1, b: 2 }, { t: "2026-01-01T01:00:00Z", b: 3 }]);
  expect(heatmapCells([["2026-01-05T10:00:00Z", 2], ["2026-01-05T10:20:00Z", 4]])).toHaveLength(1);
});

test("time range shifting and drill-down links", () => {
  expect(lastMs("6h")).toBe(6 * 3600e3);
  const r = shiftRange({ last: "1h" }, "back");
  expect(new Date(r.to) - new Date(r.from)).toBe(3600e3);
  const out = shiftRange({ from: "2026-01-01T00:00:00Z", to: "2026-01-01T01:00:00Z" }, "out");
  expect(new Date(out.to) - new Date(out.from)).toBe(2 * 3600e3);
  expect(drillLink({ resource: "erp-app-01" })).toContain("/app/cloud-monitoring?tab=inventory");
  expect(drillLink({ agent: "web-01" })).toContain("/app/agents");
  expect(drillLink({}, "waf")).toBeNull();
});
