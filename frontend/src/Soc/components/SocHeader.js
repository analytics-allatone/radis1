import React, { useEffect, useState } from "react";
import { LuRadar, LuRefreshCw, LuPause, LuPlay } from "react-icons/lu";

import { WINDOWS, clockLabel } from "../socFormat";
import BackButton from "../../components/PageHeader/BackButton";
import { formatDateTime } from "../../utils/timezone";

/** Sticky top bar: brand, time window, live state, UTC-ish clock, exit. */
export default function SocHeader({ hours, onHours, paused, onPause, onRefresh, loading, updatedAt, user }) {
  const [now, setNow] = useState(new Date());
  useEffect(() => {
    const t = setInterval(() => setNow(new Date()), 1000);
    return () => clearInterval(t);
  }, []);

  return (
    <header className="soc-header">
      <div className="soc-brand">
        <span className="soc-brand-mark" aria-hidden="true"><LuRadar /></span>
        <div className="soc-brand-text">
          <strong>RADIS</strong>
          <span>SOC Command Center</span>
        </div>
      </div>

      <div className="soc-header-mid" role="group" aria-label="Time window">
        {WINDOWS.map((w) => (
          <button key={w.hours} type="button"
            className={`soc-chip ${hours === w.hours ? "is-active" : ""}`}
            onClick={() => onHours(w.hours)} aria-pressed={hours === w.hours}>
            {w.label}
          </button>
        ))}
      </div>

      <div className="soc-header-right">
        <span className={`soc-live ${paused ? "is-paused" : ""}`}>
          <i aria-hidden="true" /> {paused ? "PAUSED" : "LIVE"}
          {updatedAt && <em>· {formatDateTime(updatedAt, { mode: "time", zone: false })}</em>}
        </span>
        <button type="button" className="soc-icon-btn" onClick={onPause}
          aria-label={paused ? "Resume live updates" : "Pause live updates"}>
          {paused ? <LuPlay /> : <LuPause />}
        </button>
        <button type="button" className={`soc-icon-btn ${loading ? "is-spinning" : ""}`}
          onClick={onRefresh} disabled={loading} aria-label="Refresh now">
          <LuRefreshCw />
        </button>
        <span className="soc-clock" aria-label="Time in your display time zone">{clockLabel(now)}</span>
        {user && <span className="soc-user" title={user.email}>{(user.name || user.email || "?").slice(0, 1).toUpperCase()}</span>}
        <BackButton variant="ghost" className="soc-exit" />
      </div>
    </header>
  );
}
