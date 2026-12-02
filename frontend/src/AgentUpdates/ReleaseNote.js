/* Installation page (v9.1): the current agent release per OS, and that installed agents are upgraded from Agents. */
import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";

import api from "../api/api";
import { osLabel } from "./upgrade";
import "./AgentUpdates.css";

export default function ReleaseNote() {
  const [cur, setCur] = useState(null);
  useEffect(() => {
    // best effort: the install page must not depend on this call (older servers, mocked clients)
    Promise.resolve().then(() => api.get("/agent-releases/latest", { skipGlobalLoader: true })).then((r) => setCur(r?.data?.data || {})).catch(() => setCur({}));
  }, []);
  if (!cur) return null;
  const list = Object.entries(cur).filter(([, r]) => r);
  return (
    <p className="au-release-note" data-testid="release-note">
      {list.length
        ? <>Current agent release: {list.map(([o, r]) => `${osLabel(o)} ${r.version}`).join(" · ")}. </>
        : <>No agent release registered on the server yet. </>}
      Already-installed agents do not need this page: upgrade them from <Link to="/app/agents">Agents</Link> (per agent or all outdated),
      <Link to="/app/groups"> Groups</Link> (per group) or <Link to="/app/agent-updates">Administration → Agent updates</Link>.
    </p>
  );
}
