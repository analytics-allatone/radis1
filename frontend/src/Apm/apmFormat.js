/**
 * APM pure helpers — formatting, hop derivation, circle sizing, plan flattening,
 * service-map layout. No React, no API: everything here is unit-tested.
 */

export const HOP_KEYS = ["browser", "net", "waf", "web", "app", "db"];
export const HOP_LABEL = {
  browser: "Browser", net: "Network", waf: "WAF gateway", web: "Web server", app: "App server", db: "Database",
};
/** colour family of each hop (CSS var --apm-<tier>) */
export const HOP_TIER = { browser: "net", net: "net", waf: "waf", web: "web", app: "app", db: "db" };

const num = (v) => (typeof v === "number" && Number.isFinite(v) ? v : null);

/** 12 → "12 ms", 1210 → "1.21 s", 15000 → "15.0 s", null → "—". */
export function fmtMs(ms) {
  const v = num(ms);
  if (v === null) return "—";
  if (v >= 10000) return `${(v / 1000).toFixed(1)} s`;
  if (v >= 1000) return `${(v / 1000).toFixed(2)} s`;
  if (v > 0 && v < 1) return `${v.toFixed(1)} ms`;
  return `${Math.round(v)} ms`;
}

export function fmtPct(v, digits = 1) {
  const x = num(v);
  return x === null ? "—" : `${x.toFixed(digits)} %`;
}

export function fmtNum(v, digits = 0) {
  const x = num(v);
  if (x === null) return "—";
  return x.toLocaleString("en-IN", { maximumFractionDigits: digits, minimumFractionDigits: 0 });
}

/** requests/s → "473 rps", small rates → "/min". */
export function fmtRate(v, unit = "rps") {
  const x = num(v);
  if (x === null) return "—";
  if (x > 0 && x < 1) return `${(x * 60).toFixed(1)} /min`;
  return `${fmtNum(x, x < 10 ? 2 : 0)} ${unit}`;
}

export function fmtTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "—" : d.toLocaleTimeString("en-IN", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export function fmtWhen(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "—" : d.toLocaleString("en-IN", { dateStyle: "medium", timeStyle: "short" });
}

/**
 * KPI change vs the previous window. `worseWhen` = "up" (latency, errors), "down" (Apdex) or "none".
 * Returns {text, tone} where tone is "bad" | "good" | "flat".
 */
export function fmtDelta(cur, prev, { worseWhen = "up", kind = "ms", digits = 1 } = {}) {
  const c = num(cur);
  const p = num(prev);
  if (c === null || p === null) return { text: "no previous window", tone: "flat" };
  const d = c - p;
  if (Math.abs(d) < 1e-9) return { text: "no change", tone: "flat" };
  const arrow = d > 0 ? "▲" : "▼";
  let txt;
  if (kind === "ms") txt = fmtMs(Math.abs(d));
  else if (kind === "pt") txt = `${Math.abs(d).toFixed(digits)} pt`;
  else if (kind === "ratio") txt = Math.abs(d).toFixed(2);
  else if (kind === "pct") txt = p ? `${Math.abs((100 * d) / p).toFixed(0)} %` : "";
  else txt = Math.abs(d).toFixed(digits);
  if (worseWhen === "none") return { text: `${arrow} ${txt} vs previous`, tone: "flat" };
  const worse = worseWhen === "up" ? d > 0 : d < 0;
  return { text: `${arrow} ${txt} vs previous`, tone: worse ? "bad" : "good" };
}

/** health → badge class of the design system */
export function healthBadge(h) {
  return h === "crit" ? "cs-badge-danger" : h === "warn" ? "cs-badge-warning" : h === "ok" ? "cs-badge-success" : "";
}
export function healthLabel(h) {
  return h === "crit" ? "critical" : h === "warn" ? "degraded" : h === "ok" ? "healthy" : "unknown";
}
export function statusTone(st) {
  if (!st) return "";
  if (st >= 500) return "cs-badge-danger";
  if (st >= 400) return "cs-badge-warning";
  return "cs-badge-success";
}

/**
 * Circle radius whose AREA is proportional to time: r = maxR·√(ms / maxMs),
 * floored at minR so an empty hop stays visible and clickable.
 */
export function circleRadius(ms, maxMs, minR = 16, maxR = 70) {
  const v = num(ms);
  const m = num(maxMs);
  if (v === null || m === null || v <= 0 || m <= 0) return minR;
  return Math.max(minR, maxR * Math.sqrt(Math.min(v, m) / m));
}

/**
 * One request (as /apm/requests or /apm/request return it) → its hops.
 *
 *   WAF       = gateway request_time − upstream_response_time (TLS, inspection, client transfer)
 *   Network   = gateway → web connect time + transfer between the gateway and the web server
 *   Web       = web request_time − upstream_response_time (all of it when there is no upstream)
 *   App       = upstream_response_time − DB time (or the app server's own access-log time)
 *   Database  = DB time attributed to the request (time window), never more than upstream
 *
 * States: done | active (in flight) | blocked | pending (not reached) | skipped (not on the path)
 * | untimed (reached — it is in that tier's log — but its time was not recorded) | unknown.
 *
 * The server's `hops` annotation (per hop: measured / untimed / absent / pending, reason, fix)
 * decides the state when present, so every tier of the path is shown with either its time or
 * the reason it has none. `timed` is false when the request's own duration was not logged —
 * the total is then not a number to show (never "0 ms").
 */
export function deriveHops(req) {
  const g = req?.gateway || null;
  const w = req?.web || null;
  const d = req?.db || null;
  const P = req?.hops || {};
  const ms = { browser: 0, net: 0, waf: 0, web: 0, app: 0, db: 0 };
  const state = { browser: "done", net: "done", waf: "done", web: "done", app: "done", db: "done" };
  const notes = {};
  const fixes = {};
  const by = {};
  let stage = "done";
  const annotate = () => {
    Object.entries(P).forEach(([k, a]) => {
      if (!a || !(k in state)) return;
      if (a.reason) notes[k] = a.reason;
      if (a.fix) fixes[k] = { anchor: a.fix, label: a.fix_label || "How to enable" };
      if (a.by) by[k] = a.by;
    });
  };

  if (req?.live) {
    ms.db = num(d?.est_ms) || 0;
    ["browser", "net", "waf", "web", "app"].forEach((k) => { state[k] = "unknown"; });
    state.db = "active";
    notes.app = d?.agent_name ? `client of ${d.service_name || "the database"}` : undefined;
    stage = "db";
    annotate();
    return finish(ms, state, notes, stage, fixes, by, true);
  }

  const blocked = g?.verdict === "block";
  const gRt = num(g?.rt_ms);
  const gUrt = num(g?.urt_ms);
  const gUct = num(g?.uct_ms);
  const wRt = num(w?.rt_ms);
  const wUrt = num(w?.urt_ms);
  const appOwn = num(req?.app?.measured_ms);

  if (g) {
    ms.waf = gUrt === null ? (gRt || 0) : Math.max((gRt || 0) - gUrt, 0);
    ms.net = gUct || 0;
    if (gUrt !== null && wRt !== null) ms.net += Math.max(gUrt - (gUct || 0) - wRt, 0);
  } else {
    state.net = P.net ? "untimed" : "skipped";
    state.waf = "skipped";
    notes.waf = "not routed through a RADIS WAF gateway";
  }

  if (blocked) {
    state.waf = "blocked";
    state.web = state.app = state.db = "pending";
    ms.web = ms.app = ms.db = 0;
    annotate();
    return finish(ms, state, notes, "blocked", fixes, by, true);
  }

  const origin = wRt !== null ? wRt : (gUrt !== null ? Math.max(gUrt - (gUct || 0), 0) : null);
  const wls = w?.server === "weblogic";      // v9.7.1: WebLogic's own access log - its time is the app server's time
  const up = wRt !== null ? (wls ? wRt : (wUrt !== null ? wUrt : appOwn)) : null;
  const dbEst = num(d?.est_ms) || 0;
  let timed = true;
  if (origin === null) {
    // the web server's log has no request time (and no gateway in front): the request reached it,
    // its duration is unknown; the database time attributed to it is still real
    timed = false;
    state.web = w ? (wls ? "skipped" : "untimed") : "unknown";
    state.app = w ? "untimed" : "unknown";
    if (appOwn !== null) { ms.app = Math.max(appOwn - dbEst, 0); state.app = "done"; }
    ms.db = dbEst;
    state.db = dbEst > 0 ? "done" : "unknown";
  } else if (up !== null) {
    ms.db = Math.min(dbEst, up);
    ms.app = Math.max(up - ms.db, 0);
    ms.web = Math.max(wRt - up, 0);
  } else {
    ms.db = Math.min(dbEst, origin);
    ms.web = Math.max(origin - ms.db, 0);
    ms.app = 0;
    if (w) {
      state.app = "skipped";
      notes.app = "no upstream time in the log (static file, or Apache: web and app are one)";
    } else {
      state.app = "unknown";
      notes.web = "origin time seen by the gateway (no web-server log line for this request)";
    }
  }
  if (state.db === "done" && ms.db <= 0) {
    state.db = "skipped";
    notes.db = "no database time attributed";
  }
  // the server's view of each tier wins: reached-but-not-timed, or not on the path
  Object.entries(P).forEach(([k, a]) => {
    if (!a || !(k in state) || state[k] === "blocked") return;
    if (a.state === "untimed" && ms[k] <= 0) state[k] = "untimed";
    else if (a.state === "absent" && ms[k] <= 0) state[k] = "skipped";
    else if (a.state === "pending") state[k] = "pending";
  });
  annotate();
  return finish(ms, state, notes, stage, fixes, by, timed);
}

function finish(ms, state, notes, stage, fixes = {}, by = {}, timed = true) {
  const hops = HOP_KEYS.map((k) => ({
    key: k, label: HOP_LABEL[k], tier: HOP_TIER[k], ms: Math.round(ms[k] * 10) / 10, state: state[k], note: notes[k],
    fix: fixes[k] || null, by: by[k] || null,
  }));
  const sum = Math.round(hops.reduce((a, h) => a + h.ms, 0) * 10) / 10;
  return { hops, total: timed ? sum : null, measuredMs: sum, stage, timed };
}

/** what a hop's time cell says */
export function hopMsText(h) {
  if (!h) return "—";
  if (h.state === "untimed") return "not timed";
  if (h.state === "pending" || h.state === "unknown") return "—";
  if (h.state === "skipped") return "n/a";
  return fmtMs(h.ms);
}

/** the request's total: "timing not logged" instead of a fake 0 ms */
export function totalText(d) {
  if (!d) return "—";
  if (d.timed) return fmtMs(d.total);
  return d.measuredMs > 0 ? `timing not logged (≥ ${fmtMs(d.measuredMs)} measured)` : "timing not logged";
}

/** the setup-guide link for a hop's fix: switches the APM page to the Setup tab at that anchor */
export function setupHref(anchor) {
  return `/app/apm?tab=setup&setup=${encodeURIComponent(anchor || "")}`;
}

export const STAGE_LABEL = { done: "completed", blocked: "blocked by WAF", db: "in database" };

/**
 * Plan tree → table rows (depth-first) and the costliest step:
 * the node with the highest self cost (its cost minus its children's), else the
 * most rows, else an obvious full scan.
 */
export function flattenPlan(tree) {
  const rows = [];
  const walk = (n, depth) => {
    if (!n) return;
    const id = rows.length;
    const kids = n.children || [];
    const childCost = kids.reduce((a, c) => a + (num(c.cost) || 0), 0);
    const self = num(n.cost) === null ? null : Math.max(num(n.cost) - childCost, 0);
    rows.push({ id, depth, op: n.op, object: n.object, rows: num(n.rows), cost: num(n.cost), selfCost: self,
      details: n.details || [] });
    kids.forEach((c) => walk(c, depth + 1));
  };
  walk(tree, 0);
  let hotId = -1;
  const withCost = rows.filter((r) => r.selfCost !== null && r.selfCost > 0);
  if (withCost.length) {
    hotId = withCost.reduce((a, b) => (b.selfCost > a.selfCost ? b : a)).id;
  } else {
    const withRows = rows.filter((r) => r.rows !== null && r.rows > 0);
    if (withRows.length > 1) hotId = withRows.reduce((a, b) => (b.rows > a.rows ? b : a)).id;
    else {
      const scan = rows.find((r) => /COLLSCAN|Full table scan|TABLE ACCESS FULL|Seq Scan/i.test(r.op || ""));
      if (scan) hotId = scan.id;
    }
  }
  const maxSelf = Math.max(0, ...rows.map((r) => r.selfCost || 0));
  return { rows, hotId, maxSelf };
}

/** values → SVG path data for a sparkline (null-safe); null when there is nothing to draw. */
export function sparkPath(values, w = 200, h = 36) {
  const pts = (values || []).map((v, i) => [i, num(v)]).filter((p) => p[1] !== null);
  if (pts.length < 2) return null;
  const n = (values || []).length - 1 || 1;
  const max = Math.max(...pts.map((p) => p[1]));
  const min = Math.min(0, ...pts.map((p) => p[1]));
  const span = max - min || 1;
  const xy = pts.map(([i, v]) => [(i / n) * w, h - 2 - ((v - min) / span) * (h - 6)]);
  const line = `M${xy.map((p) => `${p[0].toFixed(1)},${p[1].toFixed(1)}`).join("L")}`;
  const area = `${line}L${xy[xy.length - 1][0].toFixed(1)},${h}L${xy[0][0].toFixed(1)},${h}Z`;
  return { line, area, last: xy[xy.length - 1] };
}

const MAP_COL = { clients: 0, waf: 1, web: 2, app: 3, db: 4 };

/** Layered left-to-right layout for the service map: one column per tier. */
export function layoutMap(nodes, width = 1000) {
  const cols = {};
  (nodes || []).forEach((n) => {
    const c = MAP_COL[n.kind] ?? 3;
    (cols[c] = cols[c] || []).push(n);
  });
  const maxRows = Math.max(1, ...Object.values(cols).map((l) => l.length));
  const height = Math.max(300, maxRows * 110 + 40);
  const pos = {};
  Object.entries(cols).forEach(([c, list]) => {
    const x = 70 + (Number(c) * (width - 140)) / 4;
    list.forEach((n, i) => { pos[n.id] = { x, y: ((i + 1) * height) / (list.length + 1) }; });
  });
  return { pos, height };
}

/** link to the existing engine pages (DB Health handles databases, web and app servers) */
export function engineLink(agent, engine, service) {
  const p = new URLSearchParams();
  if (agent) p.set("agent", agent);
  if (engine) p.set("engine", engine);
  if (service) p.set("service", service);
  return `/app/db-health?${p.toString()}`;
}

/** "db|agent|engine|svc" → parts (service names may contain "|") */
export function parseComponentId(id) {
  const [tier, agent, a, ...rest] = String(id || "").split("|");
  if (tier === "db") return { tier, agent, engine: a, service: rest.join("|") };
  return { tier, agent, server: a };
}

/** same as src/apm/setup.py anchor(): ("web", agent, log path) → "setup-web-<agent>-<path>" */
export function setupAnchor(...parts) {
  return `setup-${parts.join("-").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 120)}`;
}

/** v9.8.0 - the time range of one point of a chart: {from, to} as ISO strings. `buckets` are the ISO starts of
 *  the chart's points; the range of point i ends where the next one begins (the last one gets the usual width). */
export function bucketRange(buckets, i, stepSeconds) {
  const b = (buckets || []).map((x) => new Date(x).getTime()).filter((x) => !Number.isNaN(x));
  if (i < 0 || i >= b.length) return null;
  let step = (stepSeconds || 0) * 1000;
  if (!step) {
    const gaps = b.slice(1).map((x, k) => x - b[k]).filter((x) => x > 0);
    step = gaps.length ? Math.min(...gaps) : 300000;
  }
  return { from: new Date(b[i]).toISOString(), to: new Date(b[i] + step).toISOString() };
}

/** "19 Nov, 12:40 - 12:45" for a from / to pair. */
export function rangeLabel(from, to) {
  const a = new Date(from), z = new Date(to);
  if (Number.isNaN(a.getTime()) || Number.isNaN(z.getTime())) return "";
  const t = (d) => d.toLocaleTimeString("en-IN", { hour: "2-digit", minute: "2-digit" });
  const day = a.toLocaleDateString("en-IN", { day: "2-digit", month: "short" });
  return `${day}, ${t(a)} - ${t(z)}`;
}
