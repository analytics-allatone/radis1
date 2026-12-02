import React from "react";

import { SPREADS, ZONES } from "./phishApi";

/* v9.23.0 - How the e-mails go out, shared by the campaign wizard and the programme form: spread them over a
   period, keep to a sending window, skip weekends. `v` holds spread_minutes, window_start, window_end,
   weekdays_only and timezone; `set(key, value)` changes one. */
const HOURS = Array.from({ length: 24 }, (_, i) => i);
const hh = (h) => `${String(h).padStart(2, "0")}:00`;

export default function ScheduleFields({ v, set }) {
  const windowed = v.window_start !== null && v.window_start !== undefined;
  const planned = !!v.spread_minutes || windowed || v.weekdays_only;
  const zones = ZONES.includes(v.timezone) ? ZONES : [v.timezone, ...ZONES];
  return (
    <>
      <div className="ph-sched">
        <div className="ph-field"><label htmlFor="sf-spread">Spread the e-mails</label>
          <select id="sf-spread" className="ph-select" value={v.spread_minutes || 0} onChange={(e) => set("spread_minutes", Number(e.target.value))}>
            {SPREADS.map(([m, l]) => <option key={m} value={m}>{l}</option>)}</select>
          <div className="hint">Spreading looks more real and keeps colleagues from warning each other.</div></div>
        <div className="ph-field"><label htmlFor="sf-window">Sending hours</label>
          <select id="sf-window" className="ph-select" value={windowed ? "window" : "any"}
            onChange={(e) => { if (e.target.value === "any") { set("window_start", null); set("window_end", null); } else { set("window_start", 9); set("window_end", 17); } }}>
            <option value="any">Any time of day</option><option value="window">Only between…</option></select>
          {windowed && <div className="ph-row" style={{ gap: 6, marginTop: 6 }}>
            <select className="ph-select" aria-label="From hour" style={{ width: "auto" }} value={v.window_start} onChange={(e) => set("window_start", Number(e.target.value))}>
              {HOURS.filter((h) => h < v.window_end).map((h) => <option key={h} value={h}>{hh(h)}</option>)}</select>
            <span>to</span>
            <select className="ph-select" aria-label="Until hour" style={{ width: "auto" }} value={v.window_end} onChange={(e) => set("window_end", Number(e.target.value))}>
              {[...HOURS.slice(1), 24].filter((h) => h > v.window_start).map((h) => <option key={h} value={h}>{hh(h)}</option>)}</select></div>}
        </div>
        <div className="ph-field"><label htmlFor="sf-zone">Time zone of those hours</label>
          <select id="sf-zone" className="ph-select" value={v.timezone || "UTC"} onChange={(e) => set("timezone", e.target.value)}>
            {zones.map((z) => <option key={z} value={z}>{z}</option>)}</select></div>
      </div>
      <div className="ph-field"><label style={{ display: "flex", gap: 8, alignItems: "center" }}>
        <input type="checkbox" checked={!!v.weekdays_only} onChange={(e) => set("weekdays_only", e.target.checked)} /> Monday to Friday only</label>
        {planned && <div className="hint">Time outside the sending hours{v.weekdays_only ? " and weekends" : ""} does not count towards the spread: an e-mail that falls there waits for the next allowed hour.</div>}</div>
    </>
  );
}
