import React from "react";

import BlockingDashboard from "../Response/BlockingDashboard";

/**
 * XDR → Blocking: the platform-wide Blocking dashboard (v8.9) — every blocked item
 * (IPs, countries, paths, categories, software, AI providers, email senders) with who /
 * when / why, where it is enforced (gateways, sites, agents), attempts, unblock + undo.
 * Same component as WAF → Blocking; `onDrill` opens the XDR IP drill-down.
 */
export default function BlockingTab({ onDrill }) {
  return <BlockingDashboard onDrill={(ip) => onDrill && onDrill({ type: "ip", ip })} embedded />;
}
