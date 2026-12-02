/**
 * Helpers for the Scheduled reports editor (Administration → Policies).
 * Pure functions so they can be unit-tested without rendering.
 */
import api from "../api/api";

export const WEEKDAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];

const COMMON_ZONES = [
  "Asia/Kolkata", "UTC", "Asia/Dubai", "Asia/Singapore", "Asia/Tokyo", "Europe/London",
  "Europe/Berlin", "America/New_York", "America/Chicago", "America/Los_Angeles", "Australia/Sydney",
];

/** Common zones first, then every zone the browser knows (when it can list them). */
export function timeZones() {
  let all = [];
  try {
    if (typeof Intl.supportedValuesOf === "function") all = Intl.supportedValuesOf("timeZone");
  } catch (e) { all = []; }
  const rest = all.filter((z) => !COMMON_ZONES.includes(z));
  return [...COMMON_ZONES, ...rest];
}

export function emptyDraft() {
  return {
    id: null, name: "", report_type: "rbi", cadence: "weekly", run_time: "08:00",
    timezone: "Asia/Kolkata", day_of_week: 0, day_of_month: 1, recipientsText: "",
    channel_ids: [], sender_account_id: "", enabled: true, filters: {},
  };
}

/** v9.6.6: what a cloud cost report covers, from the schedule's filters: {account: "" | id, services: [names], by}. */
export function costFilters(f) {
  const x = f && typeof f === "object" ? f : {};
  const sv = Array.isArray(x.services) ? x.services : String(x.services || "").split(",");
  return { account: x.account ? String(x.account) : "", services: sv.map((v) => String(v).trim()).filter(Boolean), by: x.by || "service" };
}

/** "TCIL_CLOUD · Database" for a schedule row (accounts: [{id, name}]); "" for other report types. */
export function describeCostScope(s, accounts = []) {
  if (s?.report_type !== "cloud_cost") return "";
  const f = costFilters(s.filters);
  const a = f.account ? (accounts.find((x) => String(x.id) === f.account)?.name || `account #${f.account}`) : "All cloud accounts";
  return `${a} · ${f.services.length ? f.services.join(", ") : "all services"}${f.by !== "service" ? ` · by ${f.by.replace("tag:", "tag ")}` : ""}`;
}

export function draftFromSchedule(s) {
  return {
    id: s.id, name: s.name || "", report_type: s.report_type || "rbi", cadence: s.cadence || "daily",
    run_time: s.run_time || "07:00", timezone: s.timezone || "Asia/Kolkata",
    day_of_week: s.day_of_week ?? 0, day_of_month: s.day_of_month ?? 1,
    recipientsText: (s.recipients || []).join(", "), channel_ids: s.channel_ids || [],
    sender_account_id: s.sender_account_id ?? "", enabled: s.enabled !== false,
    filters: s.filters && typeof s.filters === "object" ? s.filters : {},
  };
}

export function parseRecipients(text) {
  return String(text || "").split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean);
}

const EMAIL = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;

/** {field: message} for everything that would be rejected; empty object = valid. */
export function validateDraft(d) {
  const e = {};
  if (!String(d.name || "").trim()) e.name = "Give the schedule a name.";
  if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(d.run_time || "")) e.run_time = "Use HH:MM (24-hour).";
  const bad = parseRecipients(d.recipientsText).filter((r) => !EMAIL.test(r));
  if (bad.length) e.recipients = `Not an email address: ${bad.join(", ")}`;
  if (!parseRecipients(d.recipientsText).length && !(d.channel_ids || []).length) {
    e.recipients = e.recipients || "Add at least one email recipient or channel.";
  }
  if (d.cadence === "monthly" && !(Number(d.day_of_month) >= 1 && Number(d.day_of_month) <= 28)) {
    e.day_of_month = "Pick a day from 1 to 28.";
  }
  return e;
}

export function toPayload(d, channels = []) {
  const byId = Object.fromEntries((channels || []).map((c) => [c.id, c]));
  const kinds = new Set();
  if (parseRecipients(d.recipientsText).length) kinds.add("email");
  (d.channel_ids || []).forEach((id) => { const k = byId[id]?.kind; if (k) kinds.add(k); });
  return {
    name: String(d.name).trim(), report_type: d.report_type, cadence: d.cadence, run_time: d.run_time,
    timezone: d.timezone,
    day_of_week: d.cadence === "weekly" ? Number(d.day_of_week) : null,
    day_of_month: d.cadence === "monthly" ? Number(d.day_of_month) : null,
    format: "pdf", recipients: parseRecipients(d.recipientsText), channel_ids: (d.channel_ids || []).map(Number),
    channels: [...kinds], sender_account_id: d.sender_account_id === "" || d.sender_account_id == null ? null : Number(d.sender_account_id),
    enabled: Boolean(d.enabled),
    // v9.6.6: filters are sent back for every report type (they used to be dropped on edit)
    filters: d.report_type === "cloud_cost"
      ? (() => { const f = costFilters(d.filters); return { account: f.account ? Number(f.account) : null, services: f.services, by: f.by }; })()
      : (d.filters && Object.keys(d.filters).length ? d.filters : null),
  };
}

export function describeSchedule(s) {
  const at = `at ${s.run_time || "07:00"} (${s.timezone || "UTC"})`;
  if (s.cadence === "weekly") return `Weekly on ${WEEKDAYS[(s.day_of_week ?? 0) % 7]} ${at}`;
  if (s.cadence === "monthly") return `Monthly on day ${s.day_of_month || 1} ${at}`;
  return `Daily ${at}`;
}

export function statusBadge(status) {
  if (status === "ok") return "cs-badge-success";
  if (status === "partial") return "cs-badge-warning";
  if (status === "failed") return "cs-badge-danger";
  return "";
}

export function fmtWhen(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

/** Download a file from an authenticated API path. */
export async function downloadFile(path, fallbackName, params) {
  const res = await api.get(path, { params, responseType: "blob", skipGlobalLoader: true });
  const cd = res.headers?.["content-disposition"] || "";
  const m = /filename="?([^";]+)"?/.exec(cd);
  const url = window.URL.createObjectURL(new Blob([res.data], { type: res.headers?.["content-type"] || "application/pdf" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = (m && m[1]) || fallbackName;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.URL.revokeObjectURL(url);
}
