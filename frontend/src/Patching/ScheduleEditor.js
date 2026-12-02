/* Schedule editor (v9.3): daily / weekly (weekdays), window start HH:MM in an IANA time zone and its length,
   with the next windows computed by the server (DST-aware). A controlled form: the parent owns Save / Cancel. */
import React, { useEffect, useState } from "react";

import { WEEKDAYS, MONTHS, EMPTY_MONTHLY, scheduleBody, listTimezones, previewSchedule, validateSchedule, errText } from "./patchJobs";

const FALLBACK_ZONES = ["UTC", "Asia/Kolkata", "Asia/Dubai", "Asia/Singapore", "Europe/London", "Europe/Berlin", "America/New_York", "America/Chicago", "America/Los_Angeles", "Australia/Sydney"];

export default function ScheduleEditor({ value, onChange, showName = true, idPrefix = "ps" }) {
  const [zones, setZones] = useState(null);
  const [preview, setPreview] = useState(null);
  const [perr, setPerr] = useState(null);
  const errs = validateSchedule(value);
  const set = (k, v) => onChange({ ...value, [k]: v });
  const toggleDay = (d) => set("weekdays", (value.weekdays || []).includes(d) ? value.weekdays.filter((x) => x !== d) : [...(value.weekdays || []), d].sort());

  useEffect(() => {
    let alive = true;
    listTimezones().then((z) => { if (alive) setZones(z && z.length ? z : FALLBACK_ZONES); }).catch(() => { if (alive) setZones(FALLBACK_ZONES); });
    return () => { alive = false; };
  }, []);

  const m = value.monthly || EMPTY_MONTHLY;
  const setM = (k, v) => set("monthly", { ...m, [k]: v });
  const toggleMonth = (n) => setM("months", (m.months || []).includes(n) ? m.months.filter((x) => x !== n) : [...(m.months || []), n].sort((a, b) => a - b));
  const key = JSON.stringify([value.frequency, value.weekdays, value.window_start, value.window_minutes, value.timezone, value.frequency === "monthly" ? value.monthly : null]);
  useEffect(() => {
    const e = validateSchedule({ ...value, name: "x" });
    if (Object.keys(e).length) { setPreview(null); return undefined; }
    let alive = true;
    const t = setTimeout(() => {
      const sb = scheduleBody(value);
      previewSchedule({ frequency: sb.frequency, weekdays: sb.weekdays, monthly: sb.monthly, window_start: sb.window_start,
        window_minutes: sb.window_minutes, timezone: sb.timezone, count: 4 })
        .then((d) => { if (alive) { setPreview(d); setPerr(null); } })
        .catch((x) => { if (alive) { setPreview(null); setPerr(errText(x)); } });
    }, 300);
    return () => { alive = false; clearTimeout(t); };
  }, [key]); // eslint-disable-line react-hooks/exhaustive-deps

  const zoneList = zones || FALLBACK_ZONES;
  return (
    <div className="pj-form" role="group" aria-label="Schedule">
      {showName && (
        <div className="pj-field"><label htmlFor={`${idPrefix}-name`}>Schedule name</label>
          <input id={`${idPrefix}-name`} value={value.name || ""} onChange={(e) => set("name", e.target.value)} placeholder="Web servers - Sunday night" maxLength={200} />
          {errs.name && <span className="pj-field-err">{errs.name}</span>}
        </div>
      )}
      <div className="pj-radios" role="radiogroup" aria-label="Frequency">
        {[["daily", "Daily"], ["weekly", "Weekly"], ["monthly", "Monthly"]].map(([k, l]) => (
          <label key={k} className={`pj-radio ${value.frequency === k ? "is-on" : ""}`}>
            <input type="radio" name={`${idPrefix}-freq`} checked={value.frequency === k}
              onChange={() => onChange({ ...value, frequency: k, monthly: k === "monthly" ? (value.monthly || EMPTY_MONTHLY) : value.monthly })} /> {l}
          </label>))}
      </div>
      {value.frequency === "monthly" && (
        <div className="pj-monthly" role="group" aria-label="Day of the month">
          <div className="pj-radios" role="radiogroup" aria-label="Monthly rule">
            {[["nth_weekday", "A weekday of the month (2nd Tuesday)"], ["last_weekday", "The last weekday (last Sunday)"], ["day", "A day of the month"]].map(([k, l]) => (
              <label key={k} className={`pj-radio ${m.type === k ? "is-on" : ""}`}>
                <input type="radio" name={`${idPrefix}-mtype`} checked={m.type === k} onChange={() => setM("type", k)} /> {l}
              </label>))}
          </div>
          <div className="pj-grid">
            {m.type === "nth_weekday" && (
              <div className="pj-field"><label htmlFor={`${idPrefix}-nth`}>Which</label>
                <select id={`${idPrefix}-nth`} value={m.nth || 2} onChange={(e) => setM("nth", Number(e.target.value))}>
                  {[[1, "1st"], [2, "2nd"], [3, "3rd"], [4, "4th"]].map(([n, l]) => <option key={n} value={n}>{l}</option>)}</select></div>)}
            {m.type !== "day" && (
              <div className="pj-field"><label htmlFor={`${idPrefix}-mwd`}>Weekday</label>
                <select id={`${idPrefix}-mwd`} value={m.weekday ?? 1} onChange={(e) => setM("weekday", Number(e.target.value))}>
                  {WEEKDAYS.map((d, i) => <option key={d} value={i}>{d}</option>)}</select></div>)}
            {m.type === "nth_weekday" && (
              <div className="pj-field"><label htmlFor={`${idPrefix}-off`}>Plus days after it</label>
                <input id={`${idPrefix}-off`} type="number" min="0" max="27" value={m.offset_days ?? 0} onChange={(e) => setM("offset_days", e.target.value)} /></div>)}
            {m.type === "day" && (
              <div className="pj-field"><label htmlFor={`${idPrefix}-mday`}>Day (31 = the last day of a shorter month)</label>
                <input id={`${idPrefix}-mday`} type="number" min="1" max="31" value={m.day ?? 1} onChange={(e) => setM("day", e.target.value)} /></div>)}
          </div>
          {errs.monthly && <span className="pj-field-err">{errs.monthly}</span>}
          <div className="pj-radios" role="group" aria-label="Only in these months">
            {MONTHS.map((mn, i) => (
              <label key={mn} className={`pj-radio ${(m.months || []).includes(i + 1) ? "is-on" : ""}`}>
                <input type="checkbox" checked={(m.months || []).includes(i + 1)} onChange={() => toggleMonth(i + 1)} /> {mn}
              </label>))}
          </div>
          <p className="pj-hint">No month ticked = every month. Microsoft releases on the 2nd Tuesday: "2nd Tue plus 4 days" patches on the Saturday after it.
            Oracle releases quarterly: tick Jan, Apr, Jul and Oct.</p>
        </div>
      )}
      {value.frequency === "weekly" && (
        <div>
          <div className="pj-radios" role="group" aria-label="Weekdays">
            {WEEKDAYS.map((d, i) => (
              <label key={d} className={`pj-radio ${(value.weekdays || []).includes(i) ? "is-on" : ""}`}>
                <input type="checkbox" checked={(value.weekdays || []).includes(i)} onChange={() => toggleDay(i)} /> {d}
              </label>))}
          </div>
          {errs.weekdays && <span className="pj-field-err">{errs.weekdays}</span>}
        </div>
      )}
      <div className="pj-grid">
        <div className="pj-field"><label htmlFor={`${idPrefix}-start`}>Window starts (local time)</label>
          <input id={`${idPrefix}-start`} type="time" value={value.window_start || ""} onChange={(e) => set("window_start", e.target.value)} />
          {errs.window_start && <span className="pj-field-err">{errs.window_start}</span>}
        </div>
        <div className="pj-field"><label htmlFor={`${idPrefix}-len`}>Window length (minutes)</label>
          <input id={`${idPrefix}-len`} type="number" min="15" max="1440" step="15" value={value.window_minutes} onChange={(e) => set("window_minutes", e.target.value)} />
          {errs.window_minutes && <span className="pj-field-err">{errs.window_minutes}</span>}
        </div>
        <div className="pj-field"><label htmlFor={`${idPrefix}-tz`}>Time zone</label>
          <select id={`${idPrefix}-tz`} value={value.timezone} onChange={(e) => set("timezone", e.target.value)}>
            {!zoneList.includes(value.timezone) && <option value={value.timezone}>{value.timezone}</option>}
            {zoneList.map((z) => <option key={z} value={z}>{z}</option>)}
          </select>
        </div>
      </div>
      <p className="pj-hint">Agents that have not started by the end of the window are skipped and wait for the next one; a window missed while the server
        was down is skipped, never run late. Times follow daylight saving in the chosen zone.</p>
      {perr && <div className="cp-error" role="alert">{perr}</div>}
      {preview && (
        <div aria-label="Next windows">
          <span className="pj-hint">{preview.description} - next windows:</span>
          <ul className="pj-windows">{(preview.windows || []).map((w) => <li key={w.start}>{w.local} <span className="cp-cell-sub">({new Date(w.start).toLocaleString()} your time)</span>
            {w.blackout && <span className="pj-pill pj-pill-warning"> skipped: blackout {w.blackout}</span>}</li>)}</ul>
        </div>)}
      <div className="pj-order" role="group" aria-label="Order">
        <label className="pj-check"><input type="checkbox" checked={!!value.use_rings} onChange={(e) => set("use_rings", e.target.checked)} /> Patch in rings: Test, then Pilot, then Production</label>
        {value.use_rings && (<>
          <div className="pj-grid">
            <div className="pj-field"><label htmlFor={`${idPrefix}-gap`}>Days between the rings</label>
              <input id={`${idPrefix}-gap`} type="number" min="0" max="30" value={value.ring_gap_days ?? 0} onChange={(e) => set("ring_gap_days", e.target.value)} />
              {errs.ring_gap_days && <span className="pj-field-err">{errs.ring_gap_days}</span>}</div>
          </div>
          <p className="pj-hint">A ring starts only when the ring before it has finished with no failed machine and at least one patched machine; otherwise the
            remaining rings are not started and the schedule says why. 0 days = one ring after the other inside the same window. Which machine is in which
            ring is set under Rings; a machine without a ring is Production.</p>
        </>)}
        <label className="pj-check"><input type="checkbox" checked={value.ha_order !== false} onChange={(e) => set("ha_order", e.target.checked)} /> Machines of the same HA set one at a time</label>
        <p className="pj-hint">The next machine of a set starts only after the one before is patched and connected again. If one fails, the others of its set are left as they are.</p>
      </div>
    </div>
  );
}
