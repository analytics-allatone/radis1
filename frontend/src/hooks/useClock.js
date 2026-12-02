/**
 * useClock — the console's shared time "clock": `?at=<ISO or epoch ms>` in the URL.
 *
 * When `at` is set, every drill-down of the page (Cloud network flows, Identity events, …) shows the
 * window that ENDS at that instant instead of now, so an analyst can follow one moment across pages
 * by keeping the same `at` in the address. Without `at`, the clock is "now" (live).
 *
 *   const { at, atDate, setAt, clearAt, live, label, param } = useClock();
 *   api.get(`/identity/ad/events?hours=24${param}`)      // param = "" or "&at=2026-11-05T16:40:00.000Z"
 *
 * `at` is kept in the URL (useUrlFilters: a history entry per change, shareable, survives reload) and
 * is never namespaced, so the same key works on every page. `setAt` accepts a Date, an ISO string or
 * epoch milliseconds; invalid values are treated as live.
 */
import { useCallback, useMemo } from "react";

import useUrlFilters from "./useUrlFilters";

export function parseAt(raw) {
  if (raw == null || raw === "") return null;
  const s = String(raw).trim();
  const n = /^\d{10,13}$/.test(s) ? Number(s.length <= 10 ? s * 1000 : s) : Date.parse(s.replace(/ (\d{2}:\d{2})$/, "+$1"));
  return Number.isNaN(n) ? null : new Date(n);
}

export default function useClock() {
  const [f, setF] = useUrlFilters({ at: "" });
  const atDate = useMemo(() => parseAt(f.at), [f.at]);
  const at = atDate ? atDate.toISOString() : "";
  const setAt = useCallback((v) => {
    const d = v instanceof Date ? v : parseAt(v);
    setF({ at: d ? d.toISOString() : "" });
  }, [setF]);
  const clearAt = useCallback(() => setF({ at: "" }), [setF]);
  return {
    at, atDate, setAt, clearAt, live: !atDate,
    label: atDate ? atDate.toLocaleString() : "now",
    param: at ? `&at=${encodeURIComponent(at)}` : "",
  };
}
