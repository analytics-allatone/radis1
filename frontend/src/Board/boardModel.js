/**
 * Pure model for the widget board — no React.
 *
 * A board is {version, widgets: [{i, type, x, y, w, h, settings}], settings}.
 * Placement is "zero gravity": widgets stay exactly where they were dropped
 * (react-grid-layout with compactType=null). Nothing floats up to fill gaps.
 */

export const BOARD_VERSION = 1;
export const COLS = 12;
export const ROW_HEIGHT = 56;

/** Widget catalogue: id -> how it is shown and sized. Components live in widgets/. */
export const WIDGET_TYPES = {
  kpi_agents: { title: "Agents", group: "Fleet", w: 3, h: 2, minW: 2, minH: 2 },
  kpi_alerts: { title: "Alerts (24 h)", group: "Security", w: 3, h: 2, minW: 2, minH: 2 },
  kpi_compliance: { title: "Controls passing", group: "Compliance", w: 3, h: 2, minW: 2, minH: 2 },
  kpi_patch: { title: "Patch N-1", group: "Compliance", w: 3, h: 2, minW: 2, minH: 2 },
  xdr_map: { title: "Live connection map", group: "Security", w: 8, h: 6, minW: 5, minH: 4 },
  events_timeline: { title: "Events per hour", group: "Security", w: 8, h: 5, minW: 4, minH: 4 },
  alerts_severity: { title: "Alerts by severity", group: "Security", w: 4, h: 5, minW: 3, minH: 4 },
  alerts_feed: { title: "Latest alerts", group: "Security", w: 6, h: 6, minW: 4, minH: 4 },
  top_rules: { title: "Top firing rules", group: "Security", w: 6, h: 5, minW: 3, minH: 3 },
  agents_table: { title: "Agent fleet", group: "Fleet", w: 6, h: 6, minW: 4, minH: 4 },
  agents_os: { title: "Agents by OS", group: "Fleet", w: 3, h: 4, minW: 3, minH: 3 },
  capacity_heat: { title: "Capacity hot spots", group: "Fleet", w: 6, h: 5, minW: 4, minH: 3 },
  compliance_verdicts: { title: "Compliance verdicts", group: "Compliance", w: 4, h: 4, minW: 3, minH: 3 },
  deviations_open: { title: "Open deviations", group: "Compliance", w: 4, h: 4, minW: 3, minH: 3 },
  onboarding: { title: "Getting started", group: "Help", w: 4, h: 6, minW: 3, minH: 4 },
  note: { title: "Note", group: "Help", w: 4, h: 3, minW: 2, minH: 2 },
  clock: { title: "Clock", group: "Help", w: 3, h: 2, minW: 2, minH: 2 },
};

export function widgetMeta(type) {
  return WIDGET_TYPES[type] || { title: type, group: "Other", w: 4, h: 3, minW: 2, minH: 2 };
}

export function newId(type) {
  return `${type}-${Math.random().toString(36).slice(2, 8)}`;
}

/** The board a new user sees. */
export function defaultBoard() {
  const place = (type, x, y, w, h, settings) => ({ i: newId(type), type, x, y, w, h, settings: settings || {} });
  return {
    version: BOARD_VERSION,
    settings: { hours: 24 },
    widgets: [
      place("kpi_agents", 0, 0, 3, 2),
      place("kpi_alerts", 3, 0, 3, 2),
      place("kpi_compliance", 6, 0, 3, 2),
      place("kpi_patch", 9, 0, 3, 2),
      place("xdr_map", 0, 2, 8, 6),
      place("alerts_severity", 8, 2, 4, 6),
      place("events_timeline", 0, 8, 8, 5),
      place("alerts_feed", 8, 8, 4, 5),
      place("capacity_heat", 0, 13, 6, 5),
      place("onboarding", 6, 13, 4, 6),
      place("agents_table", 0, 18, 6, 6),
    ],
  };
}

/** Lowest free row below everything — where "Add widget" drops a new one. */
export function nextFreeY(widgets) {
  return (widgets || []).reduce((m, w) => Math.max(m, (w.y || 0) + (w.h || 1)), 0);
}

export function addWidget(board, type, settings) {
  const m = widgetMeta(type);
  const w = Math.min(m.w, COLS);
  return {
    ...board,
    widgets: [...board.widgets, { i: newId(type), type, x: 0, y: nextFreeY(board.widgets), w, h: m.h, settings: settings || {} }],
  };
}

export function removeWidget(board, id) {
  return { ...board, widgets: board.widgets.filter((w) => w.i !== id) };
}

export function updateWidgetSettings(board, id, patch) {
  return { ...board, widgets: board.widgets.map((w) => (w.i === id ? { ...w, settings: { ...(w.settings || {}), ...patch } } : w)) };
}

/** Merge geometry from react-grid-layout back into the board. */
export function applyLayout(board, layout) {
  const byId = Object.fromEntries((layout || []).map((l) => [l.i, l]));
  return {
    ...board,
    widgets: board.widgets.map((w) => {
      const l = byId[w.i];
      return l ? { ...w, x: l.x, y: l.y, w: l.w, h: l.h } : w;
    }),
  };
}

/** react-grid-layout items for the board. */
export function toLayout(board) {
  return board.widgets.map((w) => {
    const m = widgetMeta(w.type);
    return { i: w.i, x: w.x, y: w.y, w: w.w, h: w.h, minW: m.minW, minH: m.minH };
  });
}

/** Accept a stored board only if it looks like one; otherwise fall back. */
export function sanitizeBoard(raw) {
  if (!raw || typeof raw !== "object" || !Array.isArray(raw.widgets)) return null;
  const widgets = raw.widgets
    .filter((w) => w && typeof w.i === "string" && typeof w.type === "string" && WIDGET_TYPES[w.type])
    .map((w) => ({
      i: w.i,
      type: w.type,
      x: clampInt(w.x, 0, COLS - 1),
      y: clampInt(w.y, 0, 10000),
      w: clampInt(w.w, 1, COLS),
      h: clampInt(w.h, 1, 60),
      settings: w.settings && typeof w.settings === "object" ? w.settings : {},
    }));
  if (!widgets.length) return null;
  return { version: BOARD_VERSION, settings: raw.settings && typeof raw.settings === "object" ? raw.settings : {}, widgets };
}

function clampInt(v, lo, hi) {
  const n = Number.isFinite(Number(v)) ? Math.round(Number(v)) : lo;
  return Math.max(lo, Math.min(hi, n));
}

export function groupedCatalogue() {
  const groups = {};
  Object.entries(WIDGET_TYPES).forEach(([type, m]) => {
    (groups[m.group] = groups[m.group] || []).push({ type, ...m });
  });
  return groups;
}

export const SEVERITY_NAMES = { 1: "info", 2: "low", 3: "medium", 4: "high", 5: "critical" };
