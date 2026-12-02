import React from "react";
import { useNavigate, useSearchParams } from "react-router-dom";

import DbTrends from "./DbTrends";
import "./DbHealthPage.css";

/** /app/db-trends?agent=…&engine=…&service=… — the long-horizon page on its own. */
export default function DbTrendsPage() {
  const navigate = useNavigate();
  const [sp] = useSearchParams();
  const agent = (sp.get("agent") || "").trim();
  const engine = (sp.get("engine") || "").trim();
  const service = (sp.get("service") || "").trim();
  const back = `/app/db-health?agent=${encodeURIComponent(agent)}&engine=${encodeURIComponent(engine)}&service=${encodeURIComponent(service)}`;

  if (!agent || !engine) {
    return <div className="dbh-page"><div className="dbh-status dbh-status--error">This page needs an agent, an engine and a service in its address.</div></div>;
  }
  return (
    <div className="dbh-page">
      <button type="button" className="dbh-back phi-btn phi-btn--sm phi-btn--secondary"
        onClick={() => navigate(back)}>← Component health</button>
      <DbTrends agent={agent} engine={engine} service={service} />
    </div>
  );
}
