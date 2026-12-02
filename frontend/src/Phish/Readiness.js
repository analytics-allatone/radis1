import React, { useCallback, useEffect, useState } from "react";

import { readiness as loadReadiness } from "./phishApi";

/* v9.22.0 - The setup checklist. A campaign cannot be sent until four things are set; this says which are still
   missing, in words, and takes the user to the place where each is set. `reload` re-reads it after a save;
   `here` is the tab the checklist is shown on, so it offers no button to the page the user is already on. */
const WHERE = { settings: "Open Settings", audiences: "Open Audiences", alerts: "Open Alerts" };

export default function Readiness({ onGo, reload = 0, onlyWhenMissing = false, here = null }) {
  const [d, setD] = useState(null);
  const load = useCallback(() => loadReadiness().then(setD).catch(() => setD(null)), []);
  useEffect(() => { load(); }, [load, reload]);
  if (!d || !Array.isArray(d.checks)) return null;
  if (onlyWhenMissing && d.ready && !d.warning) return null;
  const missing = d.checks.filter((c) => !c.ok).length;
  return (
    <div className="cs-card ph-ready" data-testid="phish-readiness">
      <h2>Before you can send <small>{d.ready ? "everything is set" : `${missing} of ${d.checks.length} still to do`}</small></h2>
      <ol className="ph-ready-list">
        {d.checks.map((c) => (
          <li key={c.key} className={c.ok ? "ok" : "todo"}>
            <span className={`ph-b ${c.ok ? "ok" : "medium"}`}>{c.ok ? "Done" : "To do"}</span>
            <div className="ph-ready-body">
              <b>{c.title}</b> <span className="cs-sub">{c.state}</span>
              {!c.ok && <p className="ph-ready-fix">{c.fix}</p>}
            </div>
            {!c.ok && (c.where === "alerts"
              ? <a className="cs-btn ra-btn-sm" href="/app/messages">{WHERE.alerts}</a>
              : onGo && c.where !== here && <button type="button" className="cs-btn ra-btn-sm" onClick={() => onGo(c.where)}>{WHERE[c.where]}</button>)}
          </li>))}
      </ol>
      {d.warning && <div className="cs-msg cs-msg-warn" role="status">{d.warning}</div>}
    </div>
  );
}
