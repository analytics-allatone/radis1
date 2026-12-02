import React, { useMemo, useState } from "react";
import { LuGlobe } from "react-icons/lu";

import api from "../../api/api";
import { refreshMe } from "../../hooks/useMe";
import {
  browserTimeZone,
  getTimeZone,
  hasExplicitTimeZone,
  listTimeZones,
  setTimeZone,
  useTimeZone,
  zoneLabel,
} from "../../utils/timezone";
import "./TimeZoneSelect.css";

/**
 * Save a zone as the user's preference: applied at once, then stored on the
 * account. "" means "follow this browser". Resolves to an error message or null.
 */
export async function saveTimeZone(tz) {
  const previous = hasExplicitTimeZone() ? getTimeZone() : null;
  setTimeZone(tz || null);
  try {
    await api.put("/me", { timezone: tz || "" }, { skipGlobalLoader: true });
    refreshMe();
    return null;
  } catch (e) {
    setTimeZone(previous);
    return e?.response?.data?.detail || e.message || "Could not save the time zone";
  }
}

/**
 * The time-zone picker: Overview header (compact) and Settings → Profile.
 * Every timestamp printed through utils/timezone follows the choice at once.
 */
export default function TimeZoneSelect({ compact = false, id = "gl-tz", onSaved }) {
  const tz = useTimeZone();
  const zones = useMemo(() => listTimeZones(), []);
  const [state, setState] = useState({ busy: false, error: null });
  const browser = browserTimeZone();

  const change = async (e) => {
    const v = e.target.value;
    setState({ busy: true, error: null });
    const error = await saveTimeZone(v === "__browser__" ? "" : v);
    setState({ busy: false, error });
    if (!error && onSaved) onSaved(getTimeZone());
  };

  const value = hasExplicitTimeZone() ? tz : "__browser__";

  return (
    <span className={`tz-select ${compact ? "tz-compact" : ""}`}>
      <label htmlFor={id} className="tz-label">
        <LuGlobe aria-hidden="true" />
        <span>{compact ? "Time zone" : "Display time zone"}</span>
      </label>
      <select id={id} value={value} onChange={change} disabled={state.busy}
        aria-describedby={state.error ? `${id}-err` : undefined}>
        <option value="__browser__">Browser ({zoneLabel(browser)})</option>
        {zones.map((z) => (
          <option key={z} value={z}>{zoneLabel(z)}</option>
        ))}
      </select>
      {state.error && <span id={`${id}-err`} className="tz-error" role="alert">{state.error}</span>}
    </span>
  );
}
