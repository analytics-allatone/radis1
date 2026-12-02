/**
 * The user's display time zone, and the one way the console prints a time.
 *
 * The zone is a per-user preference: chosen on the Overview header or in
 * Settings → Profile, stored on the account (PUT /me {timezone}) so it follows
 * the user to any browser, and cached in localStorage so the first paint is
 * already right. With nothing chosen, the browser's own zone is used.
 *
 * Every timestamp the API returns is UTC. Some arrive with an offset
 * ("…Z", "…+00:00"), some without one ("2026-10-30T11:21:55"); a string with
 * no offset is read as UTC — `new Date()` would read it as browser-local time
 * and shift every row by the browser's offset.
 */
import { useSyncExternalStore } from "react";

export const TZ_STORAGE_KEY = "gl-timezone";
export const DEFAULT_LOCALE = "en-IN";

/** Zones offered first in the picker — the ones customers actually run in. */
export const COMMON_ZONES = [
  "Asia/Kolkata",
  "UTC",
  "Asia/Dubai",
  "Asia/Singapore",
  "Asia/Tokyo",
  "Europe/London",
  "Europe/Berlin",
  "America/New_York",
  "America/Chicago",
  "America/Los_Angeles",
  "Australia/Sydney",
];

export function isValidTimeZone(tz) {
  if (!tz || typeof tz !== "string") return false;
  try {
    new Intl.DateTimeFormat("en-US", { timeZone: tz });
    return true;
  } catch {
    return false;
  }
}

export function browserTimeZone() {
  try {
    const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
    return isValidTimeZone(tz) ? tz : "UTC";
  } catch {
    return "UTC";
  }
}

function readStored() {
  try {
    const v = window.localStorage.getItem(TZ_STORAGE_KEY);
    return isValidTimeZone(v) ? v : null;
  } catch {
    return null;
  }
}

let explicit = typeof window !== "undefined" ? readStored() : null;
const listeners = new Set();

/** The zone in force: the user's choice, else the browser's. */
export function getTimeZone() {
  return explicit || browserTimeZone();
}

/** True when the user has chosen a zone (rather than following the browser). */
export function hasExplicitTimeZone() {
  return !!explicit;
}

/**
 * Switch the display zone for the whole console. `null`/"" goes back to the
 * browser's zone. Returns the zone now in force. Does not talk to the API —
 * callers that change the preference also PUT /me (see saveTimeZone).
 */
export function setTimeZone(tz) {
  const next = tz && isValidTimeZone(tz) ? tz : null;
  explicit = next;
  try {
    if (next) window.localStorage.setItem(TZ_STORAGE_KEY, next);
    else window.localStorage.removeItem(TZ_STORAGE_KEY);
  } catch {
    /* private mode — the in-memory value still applies */
  }
  listeners.forEach((fn) => fn());
  return getTimeZone();
}

export function subscribeTimeZone(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

/** React: the zone in force, re-rendering when it changes. */
export function useTimeZone() {
  return useSyncExternalStore(subscribeTimeZone, getTimeZone, getTimeZone);
}

/** Every IANA zone the browser knows, the common ones first. */
export function listTimeZones() {
  let all = [];
  try {
    if (typeof Intl.supportedValuesOf === "function") all = Intl.supportedValuesOf("timeZone");
  } catch {
    all = [];
  }
  const seen = new Set();
  const out = [];
  [...COMMON_ZONES, browserTimeZone(), ...all].forEach((z) => {
    if (!seen.has(z) && isValidTimeZone(z)) {
      seen.add(z);
      out.push(z);
    }
  });
  return out;
}

const NAIVE_ISO = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?$/;

/** Date | epoch ms | ISO string → Date (invalid input → null). Offset-less ISO is UTC. */
export function toDate(value) {
  if (value === null || value === undefined || value === "") return null;
  if (value instanceof Date) return Number.isNaN(value.getTime()) ? null : value;
  if (typeof value === "number") {
    const d = new Date(value);
    return Number.isNaN(d.getTime()) ? null : d;
  }
  const s = String(value).trim();
  const d = new Date(NAIVE_ISO.test(s) ? `${s.replace(" ", "T")}Z` : s);
  return Number.isNaN(d.getTime()) ? null : d;
}

/** "IST", "GMT+5:30", "UTC" — the short name of `tz` at that instant. */
export function zoneAbbr(tz = getTimeZone(), at = new Date()) {
  try {
    const part = new Intl.DateTimeFormat(DEFAULT_LOCALE, { timeZone: tz, timeZoneName: "short" })
      .formatToParts(at)
      .find((p) => p.type === "timeZoneName");
    return part ? part.value : tz;
  } catch {
    return tz;
  }
}

/** "UTC+05:30" — the numeric offset of `tz` at that instant. */
export function zoneOffset(tz = getTimeZone(), at = new Date()) {
  try {
    const part = new Intl.DateTimeFormat("en-US", { timeZone: tz, timeZoneName: "longOffset" })
      .formatToParts(at)
      .find((p) => p.type === "timeZoneName");
    const v = part ? part.value.replace("GMT", "UTC") : "UTC";
    return v === "UTC" ? "UTC+00:00" : v;
  } catch {
    return "";
  }
}

/** "Asia/Kolkata (UTC+05:30)" — how a zone is named in pickers. */
export function zoneLabel(tz) {
  const off = zoneOffset(tz);
  return off ? `${tz} (${off})` : tz;
}

/**
 * Format a timestamp in the user's zone.
 *
 * mode: "datetime" (default) "30 Oct 2026, 16:51:55 IST"
 *       "date"               "30 Oct 2026"
 *       "time"               "16:51:55 IST"
 *       "short"              "30 Oct, 16:51 IST"  (no year, no seconds)
 * Options: tz (override the zone), seconds (default true), zone (append the
 * zone name, default true for everything but "date"), fallback (for
 * empty/invalid input, default "—").
 */
export function formatDateTime(value, opts = {}) {
  const { mode = "datetime", tz = getTimeZone(), fallback = "—" } = opts;
  const d = toDate(value);
  if (!d) return fallback;
  const showZone = opts.zone ?? mode !== "date";
  const seconds = opts.seconds ?? (mode === "datetime" || mode === "time");

  const fmt = { timeZone: tz, hourCycle: "h23" };
  if (mode !== "time") {
    fmt.day = "2-digit";
    fmt.month = "short";
    if (mode !== "short") fmt.year = "numeric";
  }
  if (mode !== "date") {
    fmt.hour = "2-digit";
    fmt.minute = "2-digit";
    if (seconds) fmt.second = "2-digit";
  }
  let text;
  try {
    text = new Intl.DateTimeFormat(DEFAULT_LOCALE, fmt).format(d);
  } catch {
    text = d.toISOString();
  }
  return showZone ? `${text} ${zoneAbbr(tz, d)}` : text;
}

export const formatDate = (v, o = {}) => formatDateTime(v, { ...o, mode: "date" });
export const formatTime = (v, o = {}) => formatDateTime(v, { ...o, mode: "time" });

/** "5 min ago" style, for a "last seen" column; absolute time in the title. */
export function formatAgo(value, now = Date.now()) {
  const d = toDate(value);
  if (!d) return "—";
  const s = Math.round((now - d.getTime()) / 1000);
  if (s < 0) return "just now";
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}

/** "HH:MM" bucket label for charts, in the user's zone. */
export function formatChartTime(value, tz = getTimeZone()) {
  const d = toDate(value);
  if (!d) return "";
  return new Intl.DateTimeFormat(DEFAULT_LOCALE, { timeZone: tz, hour: "2-digit", minute: "2-digit", hourCycle: "h23" }).format(d);
}
