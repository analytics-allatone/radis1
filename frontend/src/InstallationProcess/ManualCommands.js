/* Uninstall / manual upgrade commands for the chosen server address (v9.3), shell-labelled like the install
   command. GET /agents/install/manual-commands?server=... — the uninstall one-liners are UNINSTALL.md's (they
   read the server from the machine's own .env and fall back to this address); the upgrade replaces the agent
   binary with the release marked current, for agents older than 9.1.1 (newer ones upgrade with one click). */
import React, { useEffect, useState } from "react";

import api from "../api/api";
import { err } from "../Cloud/CloudPage";
import CommandCards from "./CommandCards";

export default function ManualCommands({ server, os }) {
  const [open, setOpen] = useState(false);
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    if (!open) return undefined;
    let alive = true;
    setError(null);
    const params = server ? { server } : {};
    api.get("/agents/install/manual-commands", { params, skipGlobalLoader: true })
      .then((r) => { if (alive) setData(r?.data?.data || null); })
      .catch((e) => { if (alive) { setData(null); setError(err(e)); } });
    return () => { alive = false; };
  }, [open, server]);

  return (
    <details className="ic-manual" data-testid="manual-commands" onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary>Uninstall or upgrade an agent by hand</summary>
      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      {open && !data && !error && <p className="cs-sub">Loading...</p>}
      {data && (
        <>
          {(data.warnings || []).map((w, i) => <div key={i} className="cs-msg cs-msg-warn" role="note">{w}</div>)}
          <CommandCards testId="uninstall-cards" title="Uninstall" os={os} cards={data.uninstall} macNote={data.mac_note}
            hint="Run on the machine. Then remove the agent on the Agents page so its broker account is deleted." />
          <CommandCards testId="upgrade-cards" title="Upgrade by hand" os={os} cards={data.upgrade} macNote={data.mac_note}
            hint={`Downloads the current release from ${data.server_url}.`} />
        </>
      )}
    </details>
  );
}
