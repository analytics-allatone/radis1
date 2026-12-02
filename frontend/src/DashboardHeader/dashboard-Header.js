import React, { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import OrgSwitcher from "../Access/OrgSwitcher";   // v9.3 organizations
import { LuBell, LuUserRound, LuChevronDown } from "react-icons/lu";

import "./dashboard-Header.css";
import api, { logout } from "../api/api";
import ThemeToggle from "../theme/ThemeToggle";
import useMe, { roleLabel } from "../hooks/useMe";
import { formatDateTime } from "../utils/timezone";

const POLL_MS = 60_000;
export const SEV_TONE = { 5: "red", 4: "red", 3: "orange" };

/**
 * High-severity detections of the last 24 hours, from GET /get-alerts — the
 * same data the Events page shows. The bell used to carry a fixed "3" and
 * three made-up notifications.
 */
export function useRecentHighAlerts() {
  const [state, setState] = useState({ total: null, items: [], error: null });

  const load = useCallback(async () => {
    const to = new Date();
    const from = new Date(to.getTime() - 24 * 3600 * 1000);
    try {
      const r = await api.get("/get-alerts", {
        params: { severity_min: 4, from_dt: from.toISOString(), to_dt: to.toISOString(), page: 1, page_size: 5 },
        skipGlobalLoader: true,
      });
      const d = r.data?.data || {};
      setState({ total: Number(d.total) || 0, items: d.alerts || [], error: null });
    } catch (e) {
      setState((s) => ({ ...s, error: e?.response?.data?.detail || e.message }));
    }
  }, []);

  useEffect(() => {
    load();
    const t = setInterval(load, POLL_MS);
    return () => clearInterval(t);
  }, [load]);

  return [state, load];
}

const DashboardHeader = ({ onMenuToggle, sidebarOpen }) => {
  const [isProfileOpen, setIsProfileOpen] = useState(false);
  const [isNotificationOpen, setIsNotificationOpen] = useState(false);
  const me = useMe();
  const [alerts, reloadAlerts] = useRecentHighAlerts();
  const notifRef = useRef(null);
  const profileRef = useRef(null);

  const toggleNotification = () => {
    setIsNotificationOpen((prev) => {
      if (!prev) reloadAlerts();
      return !prev;
    });
    setIsProfileOpen(false);
  };

  // close the menus on an outside click or Esc
  useEffect(() => {
    if (!isNotificationOpen && !isProfileOpen) return undefined;
    const onDown = (e) => {
      if (notifRef.current && !notifRef.current.contains(e.target)) setIsNotificationOpen(false);
      if (profileRef.current && !profileRef.current.contains(e.target)) setIsProfileOpen(false);
    };
    const onKey = (e) => {
      if (e.key === "Escape") {
        setIsNotificationOpen(false);
        setIsProfileOpen(false);
      }
    };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [isNotificationOpen, isProfileOpen]);

  const closeMenus = () => {
    setIsNotificationOpen(false);
    setIsProfileOpen(false);
  };

  return (
    <header className="dashboard-header">
      <div className="header-left">
        {!sidebarOpen && (
          <button type="button" className="header-sidebar-toggle" onClick={onMenuToggle} aria-label="Open sidebar">
            ☰
          </button>
        )}
        <div className="header-page-info">
          <h1 className="phi-wordmark">RADIS</h1>
        </div>
      </div>

      <div className="header-right">
        {/* v9.3: super admins pick the organization they work in */}
        <OrgSwitcher />

        {/* THEME — follows the OS until someone chooses otherwise. */}
        <ThemeToggle />

        {/* NOTIFICATIONS — real high-severity detections, last 24 h */}
        <div className="notification-wrapper" ref={notifRef}>
          <button
            type="button"
            className="notification-btn"
            onClick={toggleNotification}
            aria-label={alerts.total ? `${alerts.total} high-severity detections in the last 24 hours` : "Notifications"}
            aria-expanded={isNotificationOpen}
            aria-haspopup="true"
          >
            <LuBell aria-hidden="true" />
            {alerts.total > 0 && (
              <span className="notification-badge">{alerts.total > 99 ? "99+" : alerts.total}</span>
            )}
          </button>

          {isNotificationOpen && (
            <div className="notification-dropdown" role="menu">
              <div className="notification-header">High-severity detections · 24 h</div>
              {alerts.error && <div className="notification-item">Could not load: {String(alerts.error)}</div>}
              {!alerts.error && alerts.total === 0 && (
                <div className="notification-item">No high or critical detections in the last 24 hours.</div>
              )}
              {alerts.items.map((a) => (
                <Link key={a.id} role="menuitem" className="notification-item notification-link"
                  to={`/app/events?sev=${a.severity}&mode=exact&range=24h`} onClick={closeMenus}>
                  <span className={`notification-dot ${SEV_TONE[a.severity] || "purple"}`} aria-hidden="true" />
                  <span className="notification-text">
                    <span className="notification-title">{a.rule_id} · {a.agent_name || a.entity || "—"}</span>
                    <span className="notification-time">{formatDateTime(a.last_seen, { mode: "short" })}</span>
                  </span>
                </Link>
              ))}
              <Link role="menuitem" className="notification-all" to="/app/events" onClick={closeMenus}>
                Open Events
              </Link>
            </div>
          )}
        </div>

        {/* PROFILE */}
        <div
          className="profile-section"
          ref={profileRef}
          onMouseEnter={() => {
            setIsProfileOpen(true);
            setIsNotificationOpen(false);
          }}
          onMouseLeave={() => setIsProfileOpen(false)}
        >
          <button className="profile-btn" type="button" aria-haspopup="true" aria-expanded={isProfileOpen}
            onClick={() => setIsProfileOpen((o) => !o)}>
            <span className="avatar"><LuUserRound aria-hidden="true" /></span>
            <span className="profile-user-info">
              <span className="user-name">{me?.name || me?.email || "Signed in"}</span>
              <span className="user-role">{me?.role_name || roleLabel(me?.role)}</span>
            </span>
            <span className="profile-arrow"><LuChevronDown aria-hidden="true" /></span>
          </button>

          {isProfileOpen && (
            <div className="profile-dropdown" role="menu">
              <Link role="menuitem" className="profile-item" to="/app/settings#profile" onClick={closeMenus}>
                My profile &amp; time zone
              </Link>
              <Link role="menuitem" className="profile-item" to="/app/settings" onClick={closeMenus}>
                Settings
              </Link>
              <hr />
              <button type="button" role="menuitem" className="profile-item logout" onClick={logout}>
                Logout
              </button>
            </div>
          )}
        </div>
      </div>
    </header>
  );
};

export default DashboardHeader;
