import {
  circleRadius, deriveHops, engineLink, flattenPlan, fmtDelta, fmtMs, fmtRate, layoutMap, parseComponentId, sparkPath,
} from "./apmFormat";

describe("formatting", () => {
  test("fmtMs", () => {
    expect(fmtMs(null)).toBe("—");
    expect(fmtMs(undefined)).toBe("—");
    expect(fmtMs(0)).toBe("0 ms");
    expect(fmtMs(0.42)).toBe("0.4 ms");
    expect(fmtMs(12.4)).toBe("12 ms");
    expect(fmtMs(1210)).toBe("1.21 s");
    expect(fmtMs(15000)).toBe("15.0 s");
  });

  test("fmtRate switches to per-minute for slow traffic", () => {
    expect(fmtRate(0.5)).toBe("30.0 /min");
    expect(fmtRate(473)).toBe("473 rps");
    expect(fmtRate(2.5, "q/s")).toBe("2.5 q/s");
    expect(fmtRate(null)).toBe("—");
  });

  test("fmtDelta tone depends on which direction is worse", () => {
    expect(fmtDelta(500, 400)).toEqual({ text: "▲ 100 ms vs previous", tone: "bad" });
    expect(fmtDelta(0.8, 0.9, { worseWhen: "down", kind: "ratio" })).toEqual({ text: "▼ 0.10 vs previous", tone: "bad" });
    expect(fmtDelta(2, 1, { kind: "pt" }).tone).toBe("bad");
    expect(fmtDelta(10, 20, { worseWhen: "none", kind: "pct" })).toEqual({ text: "▼ 50 % vs previous", tone: "flat" });
    expect(fmtDelta(1, null).tone).toBe("flat");
  });
});

describe("circleRadius", () => {
  test("circle AREA is proportional to time", () => {
    const max = 4000;
    const a = circleRadius(1000, max);
    const b = circleRadius(4000, max);
    expect(b).toBe(70);
    expect((b * b) / (a * a)).toBeCloseTo(4, 6);       // 4× the time → 4× the area
  });
  test("empty or tiny hops keep a visible minimum", () => {
    expect(circleRadius(0, 100)).toBe(16);
    expect(circleRadius(null, 100)).toBe(16);
    expect(circleRadius(1, 100000)).toBe(16);
    expect(circleRadius(50, 0)).toBe(16);
  });
});

const ms = (h, k) => h.hops.find((x) => x.key === k).ms;
const st = (h, k) => h.hops.find((x) => x.key === k).state;

describe("deriveHops", () => {
  test("gateway + web + app + DB joined on request_id", () => {
    const h = deriveHops({
      gateway: { rt_ms: 3012, urt_ms: 3002, uct_ms: 1, verdict: "pass" },
      web: { rt_ms: 3000, urt_ms: 2900 },
      db: { est_ms: 254.5 },
    });
    expect(ms(h, "waf")).toBe(10);
    expect(ms(h, "net")).toBe(2);          // 1 ms connect + (3002 − 1 − 3000) transfer
    expect(ms(h, "web")).toBe(100);
    expect(ms(h, "db")).toBe(254.5);
    expect(ms(h, "app")).toBe(2645.5);
    expect(h.total).toBe(3012);            // the hops add up to what the client saw at the edge
    expect(h.stage).toBe("done");
    expect(h.hops.every((x) => x.state === "done")).toBe(true);
  });

  test("blocked at the WAF: later hops are not reached", () => {
    const h = deriveHops({ status: 403, gateway: { rt_ms: 6, urt_ms: null, verdict: "block" } });
    expect(h.stage).toBe("blocked");
    expect(st(h, "waf")).toBe("blocked");
    expect(ms(h, "waf")).toBe(6);
    expect(["web", "app", "db"].map((k) => st(h, k))).toEqual(["pending", "pending", "pending"]);
    expect(h.total).toBe(6);
  });

  test("Apache without upstream time: DB time comes out of the web tier, app skipped", () => {
    const h = deriveHops({ web: { rt_ms: 692, urt_ms: null }, db: { est_ms: 326 } });
    expect(ms(h, "web")).toBe(366);
    expect(ms(h, "db")).toBe(326);
    expect(st(h, "app")).toBe("skipped");
    expect(st(h, "waf")).toBe("skipped");  // not routed through the gateway
    expect(st(h, "net")).toBe("skipped");
  });

  test("DB time is capped at the upstream time", () => {
    const h = deriveHops({ web: { rt_ms: 120, urt_ms: 100 }, db: { est_ms: 900 } });
    expect(ms(h, "db")).toBe(100);
    expect(ms(h, "app")).toBe(0);
  });

  test("no DB attributed → DB hop skipped", () => {
    const h = deriveHops({ web: { rt_ms: 23, urt_ms: 20 } });
    expect(st(h, "db")).toBe("skipped");
    expect(ms(h, "app")).toBe(20);
  });

  test("gateway only: origin time shown on the web hop", () => {
    const h = deriveHops({ gateway: { rt_ms: 212, urt_ms: 202, uct_ms: 1, verdict: "pass" } });
    expect(ms(h, "web")).toBe(201);
    expect(st(h, "app")).toBe("unknown");
  });

  test("statement in flight: the database hop is active", () => {
    const h = deriveHops({ live: true, db: { est_ms: 1500, agent_name: "db1", service_name: "core" } });
    expect(h.stage).toBe("db");
    expect(st(h, "db")).toBe("active");
    expect(ms(h, "db")).toBe(1500);
    expect(st(h, "web")).toBe("unknown");
  });
});

describe("flattenPlan", () => {
  test("highlights the step with the highest own cost", () => {
    const { rows, hotId } = flattenPlan({ op: "Limit", cost: 96, children: [
      { op: "Sort", cost: 94, children: [
        { op: "Hash Join", cost: 61, children: [
          { op: "Index Scan", object: "orders", cost: 42, children: [] },
          { op: "Hash", cost: 9, children: [{ op: "Seq Scan", object: "customers", cost: 6, children: [] }] },
        ] },
      ] },
    ] });
    expect(rows.map((r) => r.depth)).toEqual([0, 1, 2, 3, 3, 4]);
    expect(rows[hotId].op).toBe("Index Scan");   // self 42 beats Sort's 33
  });
  test("falls back to the obvious full scan when there are no costs", () => {
    const { rows, hotId } = flattenPlan({ op: "SORT", children: [{ op: "COLLSCAN", object: "attachments", children: [] }] });
    expect(rows[hotId].op).toBe("COLLSCAN");
  });
});

describe("misc helpers", () => {
  test("sparkPath", () => {
    expect(sparkPath([1])).toBeNull();
    const p = sparkPath([0, 10, null, 5], 100, 20);
    expect(p.line.startsWith("M0.0,18.0")).toBe(true);
    expect(p.area.endsWith("Z")).toBe(true);
  });
  test("layoutMap puts tiers in columns left to right", () => {
    const { pos, height } = layoutMap([
      { id: "clients", kind: "clients" }, { id: "w", kind: "waf" }, { id: "a", kind: "web" },
      { id: "b", kind: "web" }, { id: "d", kind: "db" },
    ]);
    expect(pos.clients.x).toBeLessThan(pos.w.x);
    expect(pos.w.x).toBeLessThan(pos.a.x);
    expect(pos.a.x).toBe(pos.b.x);
    expect(pos.a.y).not.toBe(pos.b.y);
    expect(pos.d.x).toBe(930);
    expect(height).toBeGreaterThanOrEqual(300);
  });
  test("links and ids", () => {
    expect(engineLink("a 1", "postgresql", "core")).toBe("/app/db-health?agent=a+1&engine=postgresql&service=core");
    expect(parseComponentId("db|ag|oracle|ERP|PDB1")).toEqual({ tier: "db", agent: "ag", engine: "oracle", service: "ERP|PDB1" });
    expect(parseComponentId("web|ag|nginx")).toEqual({ tier: "web", agent: "ag", server: "nginx" });
  });
});

describe("v9.7.1 - a request recorded by WebLogic's own access log", () => {
  const { deriveHops } = require("./apmFormat");
  const hop = (d, k) => d.hops.find((h) => h.key === k);
  test("its time is the app server's time; no web server is on the path", () => {
    const d = deriveHops({ web: { server: "weblogic", site: "wls_forms", rt_ms: 400 }, db: { est_ms: 133 },
      hops: { web: { state: "absent", reason: "recorded by the WebLogic server" }, app: { state: "measured", by: "WebLogic access log: time-taken" } } });
    expect(hop(d, "app").ms).toBe(267);
    expect(hop(d, "db").ms).toBe(133);
    expect(hop(d, "web")).toMatchObject({ ms: 0, state: "skipped" });
    expect(d.total).toBe(400);
  });
  test("without time-taken the app server is 'not timed' with the restart advice, the web server is not blamed", () => {
    const d = deriveHops({ web: { server: "weblogic", site: "wls_forms", rt_ms: null }, db: { est_ms: 133 },
      hops: { web: { state: "absent", reason: "recorded by the WebLogic server" },
        app: { state: "untimed", reason: "restart this server", fix: "setup-ref-weblogic", fix_label: "Restart the WebLogic server" } } });
    expect(hop(d, "web")).toMatchObject({ state: "skipped", fix: null });
    expect(hop(d, "app")).toMatchObject({ state: "untimed", fix: { anchor: "setup-ref-weblogic", label: "Restart the WebLogic server" } });
    expect(d.timed).toBe(false);
  });
});
