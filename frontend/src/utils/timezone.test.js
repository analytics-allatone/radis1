import {
  formatDateTime, formatChartTime, getTimeZone, setTimeZone, toDate, zoneAbbr, zoneLabel, isValidTimeZone,
  listTimeZones, hasExplicitTimeZone,
} from "./timezone";

afterEach(() => setTimeZone(null));

test("offset-less API timestamps are UTC", () => {
  expect(toDate("2026-10-30T11:21:55").toISOString()).toBe("2026-10-30T11:21:55.000Z");
  expect(toDate("2026-10-30 11:21:55.123").toISOString()).toBe("2026-10-30T11:21:55.123Z");
  expect(toDate("2026-10-30T11:21:55+00:00").toISOString()).toBe("2026-10-30T11:21:55.000Z");
  expect(toDate("nonsense")).toBeNull();
  expect(toDate(null)).toBeNull();
});

test("times are printed in the chosen zone with the zone named", () => {
  setTimeZone("Asia/Kolkata");
  expect(getTimeZone()).toBe("Asia/Kolkata");
  expect(hasExplicitTimeZone()).toBe(true);
  const s = formatDateTime("2026-10-30T11:21:55Z");
  expect(s).toMatch(/30 Oct 2026/);
  expect(s).toMatch(/16:51:55/);
  expect(s).toMatch(/IST|GMT\+5:30/);
  expect(formatDateTime("2026-10-30T11:21:55Z", { mode: "time", zone: false })).toBe("16:51:55");
  expect(formatChartTime("2026-10-30T11:00:00Z")).toBe("16:30");

  setTimeZone("UTC");
  expect(formatDateTime("2026-10-30T11:21:55Z", { mode: "time" })).toMatch(/^11:21:55 UTC$/);
  expect(formatDateTime(null)).toBe("—");
});

test("zone names and validation", () => {
  expect(isValidTimeZone("Asia/Kolkata")).toBe(true);
  expect(isValidTimeZone("Mars/Base")).toBe(false);
  expect(zoneLabel("Asia/Kolkata")).toBe("Asia/Kolkata (UTC+05:30)");
  expect(zoneAbbr("UTC")).toBe("UTC");
  expect(listTimeZones()[0]).toBe("Asia/Kolkata");
  setTimeZone("Not/AZone");
  expect(hasExplicitTimeZone()).toBe(false);
});
