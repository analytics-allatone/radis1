import React from "react";
import { LuLayoutDashboard, LuShieldAlert, LuGlobe, LuRouter } from "react-icons/lu";

export const SECTIONS = [
  { id: "soc-overview", label: "Overview", icon: LuLayoutDashboard },
  { id: "soc-threats", label: "Threats", icon: LuShieldAlert },
  { id: "soc-network", label: "Network", icon: LuGlobe },
  { id: "soc-devices", label: "Devices", icon: LuRouter },
];

/**
 * Sticky icon rail on desktop; the same items render as a fixed bottom
 * navigation bar on small screens (pure CSS swap — one source of truth).
 */
export default function SocRail({ active, onJump }) {
  return (
    <nav className="soc-rail" aria-label="Sections">
      {SECTIONS.map(({ id, label, icon: Icon }) => (
        <button key={id} type="button"
          className={`soc-rail-item ${active === id ? "is-active" : ""}`}
          onClick={() => onJump(id)} aria-current={active === id ? "true" : undefined}>
          <Icon aria-hidden="true" />
          <span>{label}</span>
        </button>
      ))}
    </nav>
  );
}
