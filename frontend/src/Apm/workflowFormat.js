/**
 * APM process workflow (v9.4) — pure helpers for ApmWorkflow.js (graph collapsing, layout,
 * labels, scopes). Unit-tested in ApmWorkflow.test.js.
 */

export const ROLE_LABEL = {
  web: "Web server", app: "App server / JVM", forms: "Forms & Reports", listener: "DB listener", db: "Database",
  other: "Process", host: "Address", session: "DB session",
};
export const COLUMN_TITLES = ["Callers", "Web tier", "Application", "Databases / peers", "DB services", "DB sessions", "Server processes"];
export const GROUP_AT = 4;          // siblings of the same name collapse into one node from this many
export const MAX_SESSION_NODES = 24;

/** "ports:80,443" for a service of the picker (ports when it listens, else its name). */
export function scopeOf(service) {
  if (!service) return "";
  if (service.ports && service.ports.length) return `ports:${service.ports.slice(0, 20).join(",")}`;
  return `names:${service.name}`;
}

export function scopeText(scope) {
  if (!scope) return "every application listener";
  const [k, v] = String(scope).split(":");
  if (k === "ports") return `listening on ${v.split(",").map((p) => `:${p}`).join(" ")}`;
  if (k === "names") return `process ${v.replace(/,/g, ", ")}`;
  if (k === "pids") return `pid ${v.replace(/,/g, ", ")}`;
  return scope;
}

export function fmtMb(v) {
  if (v === null || v === undefined) return "—";
  return v >= 1024 ? `${(v / 1024).toFixed(1)} GB` : `${Math.round(v)} MB`;
}

export function fmtPct(v) {
  return v === null || v === undefined ? "—" : `${Number(v).toFixed(1)} %`;
}

export function fmtAge(iso, now = Date.now()) {
  if (!iso) return "—";
  const s = Math.max(0, (now - new Date(iso).getTime()) / 1000);
  if (s < 90) return `${Math.round(s)} s`;
  if (s < 5400) return `${Math.round(s / 60)} min`;
  if (s < 172800) return `${(s / 3600).toFixed(1)} h`;
  return `${Math.round(s / 86400)} d`;
}

export function edgeText(e) {
  const parts = [];
  if (e.kind === "child") return "child process";
  if (e.kind === "server") return "served by";
  if (e.kind === "session") return "session";
  parts.push(`${e.protocol || "tcp"}/${e.port ?? "?"}${e.port_label ? ` ${e.port_label}` : ""}`);
  parts.push(`${e.count} conn${e.count === 1 ? "" : "s"}`);
  if (e.sessions && e.sessions.length) parts.push(`${e.sessions.length} session${e.sessions.length === 1 ? "" : "s"}`);
  if (e.latency_p95_ms !== null && e.latency_p95_ms !== undefined) parts.push(`p95 ${Math.round(e.latency_p95_ms)} ms`);
  return parts.join(" · ");
}

/**
 * What the graph draws (the list view keeps everything):
 *  - pre-fork workers / backends: children of one parent with the same name become one group node
 *    (`members` = their ids) from GROUP_AT of them on; their edges move to the group (merged by
 *    from / to / kind / port, counts and sessions summed); a dotted `child` edge links parent and child;
 *  - DB sessions: only those behind this workflow's connections (`attached`); none when there are more
 *    than MAX_SESSION_NODES (`hiddenSessions`); the others stay on their DB node (`otherSessions`);
 *  - the OS processes serving the drawn sessions (PostgreSQL backends, Oracle server processes) — grouped
 *    per agent and name from GROUP_AT on — and left out when their sessions are not drawn.
 */
export function collapseGraph(graph, groupAt = GROUP_AT, maxSessions = MAX_SESSION_NODES) {
  const nodes = (graph?.nodes || []).map((n) => ({ ...n }));
  const edges = graph?.edges || [];
  const byId = Object.fromEntries(nodes.map((n) => [n.id, n]));
  const sessions = nodes.filter((n) => n.kind === "session");
  const attached = sessions.filter((n) => n.data?.attached !== false);
  const hideSessions = attached.length > maxSessions;
  const drop = new Set(sessions.filter((n) => hideSessions || n.data?.attached === false).map((n) => n.id));
  // processes that only serve sessions (their only edges are `server` edges)
  const other = new Set();
  edges.forEach((e) => { if (e.kind !== "server" && e.kind !== "child" && e.kind !== "session") { other.add(e.from); other.add(e.to); } });
  const servers = {};
  edges.forEach((e) => {
    if (e.kind === "server" && byId[e.to] && !other.has(e.to)) (servers[e.to] = servers[e.to] || []).push(e.from);
  });
  Object.entries(servers).forEach(([pid, sids]) => { if (sids.every((sid) => drop.has(sid))) drop.add(pid); });
  const alias = {};
  const groups = [];
  const addGroup = (gid, ids, sub) => {
    const first = byId[ids[0]];
    ids.forEach((i) => { alias[i] = gid; });
    groups.push({ id: gid, kind: "group", agent: first.agent, role: first.role, parent: sub ? null : first.parent,
      label: `${ids.length} × ${first.data?.name || first.label}`, sub: sub || `children of pid ${byId[first.parent]?.data?.pid ?? "?"}`,
      members: ids, data: { name: first.data?.name, count: ids.length,
        cpu_percent: ids.reduce((a, i) => a + (byId[i].data?.cpu_percent || 0), 0),
        memory_rss_mb: ids.reduce((a, i) => a + (byId[i].data?.memory_rss_mb || 0), 0),
        connections: ids.reduce((a, i) => a + (byId[i].data?.connections || 0), 0) } });
  };
  const sibs = {};
  nodes.forEach((n) => {
    if (n.kind === "process" && !drop.has(n.id) && n.parent && byId[n.parent] && !servers[n.id]) {
      const k = `${n.parent}|${n.data?.name || n.label}`;
      (sibs[k] = sibs[k] || []).push(n.id);
    }
  });
  Object.entries(sibs).forEach(([k, ids]) => { if (ids.length >= groupAt) addGroup(`g|${k}`, ids); });
  const srv = {};
  Object.keys(servers).filter((id) => !drop.has(id)).forEach((id) => {
    const k = `${byId[id].agent}|${byId[id].data?.name || byId[id].label}`;
    (srv[k] = srv[k] || []).push(id);
  });
  Object.entries(srv).forEach(([k, ids]) => { if (ids.length >= groupAt) addGroup(`g|srv|${k}`, ids, "serving the DB sessions"); });
  const out = nodes.filter((n) => !drop.has(n.id) && !alias[n.id]).concat(groups);
  const keep = new Set(out.map((n) => n.id));
  const merged = {};
  edges.forEach((e) => {
    const from = alias[e.from] || e.from;
    const to = alias[e.to] || e.to;
    if (!keep.has(from) || !keep.has(to) || from === to) return;
    const k = `${from}>${to}|${e.kind}|${e.port ?? ""}`;
    if (merged[k]) {
      merged[k].count += e.count || 0;
      merged[k].sessions = Array.from(new Set([...(merged[k].sessions || []), ...(e.sessions || [])]));
      merged[k].members = [...merged[k].members, e.id];
    } else {
      merged[k] = { ...e, id: k, from, to, sessions: [...(e.sessions || [])], members: [e.id] };
    }
  });
  out.forEach((n) => {
    if ((n.kind === "process" || n.kind === "group") && n.parent && keep.has(n.parent)) {
      const k = `${n.parent}>${n.id}|child|`;
      merged[k] = { id: k, from: n.parent, to: n.id, kind: "child", count: n.kind === "group" ? n.members.length : 1, sessions: [], members: [] };
    }
  });
  return { nodes: out, edges: Object.values(merged), hiddenSessions: hideSessions ? attached.length : 0,
    otherSessions: sessions.length - attached.length };
}

/** Column of a node: callers left, then web, application, DB processes / peers / addresses, DB services, sessions,
 * and the OS processes serving those sessions (PostgreSQL backends, Oracle server processes). */
export function columnOf(n, edges) {
  if (n.kind === "session") return 5;
  if (n.kind === "db") return 4;
  const live = edges.filter((e) => e.kind !== "child");
  if ((n.kind === "process" || n.kind === "group") && live.some((e) => e.kind === "server" && e.to === n.id)) return 6;
  const callsIn = live.some((e) => e.to === n.id);
  const callsOut = live.some((e) => e.from === n.id);
  if (n.kind === "host") return callsIn ? 3 : 0;
  const role = n.role || "other";
  if (role === "web") return 1;
  if (role === "db" || role === "listener") return 3;
  if (callsOut && !callsIn && ["peer", "match"].includes(n.data?.why)) return 0;
  if (role === "other" && n.data?.why === "peer" && callsIn && !callsOut) return 3;
  return 2;
}

/** {pos: {id: {x, y}}, width, height, columns: [{col, x, title}]} — only the columns in use get a slot. */
export function layoutWorkflow(nodes, edges, minWidth = 960) {
  const cols = {};
  nodes.forEach((n) => { const c = columnOf(n, edges); (cols[c] = cols[c] || []).push(n); });
  const used = Object.keys(cols).map(Number).sort((a, b) => a - b);
  const width = Math.max(minWidth, used.length * 200);
  const rows = Math.max(1, ...Object.values(cols).map((l) => l.length));
  const height = Math.max(260, rows * 74 + 70);
  const pos = {};
  const columns = [];
  used.forEach((c, i) => {
    const x = used.length === 1 ? width / 2 : 100 + (i * (width - 200)) / (used.length - 1);
    columns.push({ col: c, x, title: COLUMN_TITLES[c] });
    const list = cols[c].sort((a, b) => String(a.agent || "").localeCompare(String(b.agent || "")) || String(a.label).localeCompare(String(b.label)));
    list.forEach((n, j) => { pos[n.id] = { x, y: 60 + ((j + 0.5) * (height - 70)) / list.length, slot: i }; });
  });
  return { pos, width, height, columns };
}

/** The DB-kill requests for a set of session node ids: one per (inspector agent, engine, service). */
export function killGroups(sessionIds, nodesById) {
  const g = {};
  (sessionIds || []).forEach((sid) => {
    const n = nodesById[sid];
    if (!n) return;
    const d = n.data || {};
    const k = `${d.inspector_agent}|${d.engine}|${d.service_name}`;
    (g[k] = g[k] || { agent_name: d.inspector_agent, engine: d.engine, service_name: d.service_name, session_ids: [] })
      .session_ids.push(String(d.session_id));
  });
  return Object.values(g);
}

/** "who" of a node for confirms and lists. */
export function nodeName(n) {
  if (!n) return "?";
  if (n.kind === "process") return `${n.data?.name || n.label} (pid ${n.data?.pid}) on ${n.agent}`;
  if (n.kind === "session") return `session ${n.data?.session_id} (${n.data?.user_name || "?"}) on ${n.data?.service_name}`;
  if (n.kind === "db") return `${n.data?.engine} ${n.data?.service_name}`;
  return n.label;
}

/**
 * SVG path of an edge between two laid-out nodes, shortened by the node radii. An edge that skips
 * columns bends (quadratic curve) so it does not run under the nodes of the columns in between.
 * Returns {d, lx, ly} (the label point).
 */
export function edgePath(A, B, ra, rb) {
  const span = Math.abs((B.slot ?? 0) - (A.slot ?? 0));
  const mx = (A.x + B.x) / 2;
  const my = (A.y + B.y) / 2;
  const bend = span > 1 ? 34 * (span - 1) : 0;
  const cx = mx;
  const cy = my - bend;
  const ux1 = cx - A.x; const uy1 = cy - A.y; const l1 = Math.hypot(ux1, uy1) || 1;
  const ux2 = B.x - cx; const uy2 = B.y - cy; const l2 = Math.hypot(ux2, uy2) || 1;
  const x1 = A.x + (ux1 / l1) * ra; const y1 = A.y + (uy1 / l1) * ra;
  const x2 = B.x - (ux2 / l2) * rb; const y2 = B.y - (uy2 / l2) * rb;
  if (!bend) return { d: `M${x1},${y1}L${x2},${y2}`, lx: (x1 + x2) / 2, ly: (y1 + y2) / 2 - 5 };
  return { d: `M${x1},${y1}Q${cx},${cy} ${x2},${y2}`, lx: 0.25 * x1 + 0.5 * cx + 0.25 * x2, ly: 0.25 * y1 + 0.5 * cy + 0.25 * y2 - 5 };
}
