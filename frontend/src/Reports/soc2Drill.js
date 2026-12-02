/**
 * SOC2 report — drill-down for one "Key activity" field (v9.0.1).
 *
 * A key-activity bar ("Failed auths", "Anomalous changes", "High severity",
 * "CPU — peak" …) is a count; the evidence behind it is already in the domain's
 * view model: its breakdown lists, evidence tables, notable events and charts.
 * `drillFor(bar, view)` picks the parts that explain THIS field, so clicking a
 * bar opens the reasons for that number instead of the whole domain.
 *
 * Only data the report already loaded is used — nothing is invented: a field
 * with no related evidence says so.
 */

// keyword rules, first match wins: which breakdowns / tables / events belong to a field
const RULES = [
  {
    test: /not recorded/i,
    about:
      "Events whose outcome the agent did not report (neither success nor failure). They count towards the total but not towards the success / failure shares.",
    breakdowns: [/severity/i],
    tables: [],
    events: null,
  },
  {
    test: /fail/i,
    about: "Attempts that failed: who, from where and why.",
    breakdowns: [/fail/i, /reason/i, /status/i, /source ip/i, /user/i, /severity/i],
    tables: [/fail/i, /denied/i, /anomal/i],
    events: /fail|denied|refused|error/i,
    chart: /fail|event|connection|auth/i,
  },
  {
    test: /privileg/i,
    about: "Elevated actions (sudo / run as administrator) in the window.",
    breakdowns: [/user/i, /method/i, /session/i],
    tables: [/privileg/i, /sudo/i],
    events: /sudo|privileg|elevat|admin/i,
  },
  {
    test: /anomal/i,
    about: "Activity the agent flagged as unusual, with the indicators that matched.",
    breakdowns: [/ioc/i, /mitre/i, /severity/i, /director/i, /process/i, /dest/i, /device/i],
    tables: [/anomal/i, /flagged/i, /integrity/i, /external/i, /transfer/i],
    events: /anomal|ioc|unusual|suspicious/i,
    chart: /anomal|event|connection/i,
  },
  {
    test: /high severity/i,
    about: "Events rated high or critical, with the techniques they map to.",
    breakdowns: [/severity/i, /mitre/i, /ioc/i],
    tables: [/anomal/i, /flagged/i],
    events: "all",
    chart: /high|event/i,
  },
  {
    test: /cpu|memory|resource/i,
    about: "Which programs used the most CPU in the window.",
    breakdowns: [/process/i, /executable/i, /user/i],
    tables: [/cpu/i, /resource/i],
    events: /cpu|memory/i,
    chart: /cpu|memory|resource/i,
  },
  {
    test: /success/i,
    about: "Completed activity: who and what accounted for it.",
    breakdowns: [/active/i, /method/i, /session/i, /action/i, /top /i, /protocol/i, /direction/i, /vendor/i],
    tables: [],
    events: null,
    chart: /success|event|auth|connection/i,
  },
];

const FALLBACK = {
  about: "The evidence the report holds for this domain.",
  breakdowns: [/./],
  tables: [/./],
  events: "all",
};

const pick = (list, patterns, max) => {
  const out = [];
  for (const re of patterns) {
    for (const item of list) {
      if (out.length >= max) return out;
      if (!out.includes(item) && re.test(item.title || "")) out.push(item);
    }
  }
  return out;
};

/**
 * @param bar  {label, value, count, colorOverride} — one key-activity row
 * @param view the domain's section view (see soc2Transform)
 * @returns {label, count, share, about, breakdowns, tables, events, chart, empty}
 */
export function drillFor(bar, view) {
  const v = view || {};
  const label = String(bar?.label || "");
  const rule = RULES.find((r) => r.test.test(label)) || FALLBACK;
  const breakdowns = pick(v.breakdowns || [], rule.breakdowns || [], 4);
  const tables = pick(v.tables || [], rule.tables || [], 2);
  const allEvents = (v.events && v.events.items) || [];
  let events = [];
  if (rule.events === "all") events = allEvents;
  else if (rule.events instanceof RegExp) events = allEvents.filter((e) => rule.events.test(`${e.message || ""} ${e.messageFull || ""}`));
  const chart = rule.chart
    ? (v.charts || []).find((c) => rule.chart.test(c.title || "") && (c.series || []).some((s) => (s.data || []).length > 0)) || null
    : null;
  const share = Number.isFinite(Number(bar?.value)) ? Math.round(Number(bar.value)) : null;
  return {
    label,
    count: bar?.count ?? null,
    share,
    about: rule.about,
    domain: v.heading || "",
    total: v.total ?? null,
    breakdowns,
    tables,
    events,
    chart,
    empty: !breakdowns.length && !tables.length && !events.length && !chart,
  };
}

/** Plain-text summary of a drill-down (Copy button): field, count, share, top rows. */
export function drillSummary(d) {
  const lines = [`${d.domain ? `${d.domain} — ` : ""}${d.label}: ${d.count ?? "—"}${d.share != null ? ` (${d.share}%)` : ""}`];
  d.breakdowns.forEach((b) => {
    lines.push(`${b.title}:`);
    (b.items || []).slice(0, 5).forEach((i) => lines.push(`  ${i.label} — ${i.count}`));
  });
  if (d.events.length) {
    lines.push("Events:");
    d.events.slice(0, 5).forEach((e) => lines.push(`  [${e.severity || "?"}] ${e.timestamp || ""} ${e.message || ""}`.trimEnd()));
  }
  return lines.join("\n");
}
