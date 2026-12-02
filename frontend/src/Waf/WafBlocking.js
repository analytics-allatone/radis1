import React from "react";

import BlockingDashboard from "../Response/BlockingDashboard";

/** WAF → Blocking: the platform-wide Blocking dashboard (same component as XDR → Blocking). */
export default function WafBlockingTab({ onDrill }) {
  return <BlockingDashboard onDrill={onDrill} embedded />;
}
