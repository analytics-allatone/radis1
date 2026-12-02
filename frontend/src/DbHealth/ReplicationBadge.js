import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { LuArrowLeftRight } from "react-icons/lu";

import api from "../api/api";

const TONE = { crit: "bad", warn: "warn", unknown: "warn", ok: "ok" };

/** Dashboard / Agents header badge: DR pairs and their worst state (links to the Replication page). */
export default function ReplicationBadge() {
  const [s, setS] = useState(null);
  useEffect(() => {
    let on = true;
    api.get("/db/replication/summary", { skipGlobalLoader: true }).then((r) => { if (on) setS(r.data?.data); }).catch(() => {});
    return () => { on = false; };
  }, []);
  if (!s) return null;
  const tone = TONE[s.worst] || "ok";
  const text = !s.pairs ? "DR replication: no pair" : s.worst === "ok" ? `DR replication: ${s.pairs} pair${s.pairs > 1 ? "s" : ""} healthy`
    : `DR replication: ${s.crit ? `${s.crit} broken / lagging` : ""}${s.crit && s.warn ? ", " : ""}${s.warn ? `${s.warn} warning` : ""}${(s.crit || s.warn) && s.unknown ? ", " : ""}${s.unknown ? `${s.unknown} without data` : ""}`;
  return (
    <Link to="/app/db-replication" className={`rt-health rt-health-${tone}`} style={{ textDecoration: "none", display: "inline-flex", alignItems: "center", gap: 6 }}
      title="Primary / DR replication pairs" data-testid="replication-badge">
      <LuArrowLeftRight aria-hidden="true" /> {text}
    </Link>
  );
}
