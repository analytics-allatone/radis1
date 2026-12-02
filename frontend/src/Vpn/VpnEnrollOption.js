/* "Enroll through VPN" (v9.1.x) — one element on the Installation page. Shown only when the remote-access
   server (Administration → VPN → Remote access) is configured: a checkbox, then a button that asks the API for
   an install command bundling a per-agent VPN profile (GET /vpn/server/enroll-command). The agent then reaches
   RADIS through the tunnel (SERVER_IP = the server's tunnel address) instead of the public ports. */
import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";

import api from "../api/api";
import { err } from "../Cloud/CloudPage";
import CommandCards from "../InstallationProcess/CommandCards";   // v9.3: shell-labelled cards, OS tabs
import "./Vpn.css";

const Q = { skipGlobalLoader: true };

export default function VpnEnrollOption({ os, agentName, groupName, agentNameOk = true, serverAddress = "" }) {
  const [server, setServer] = useState(null);
  const [on, setOn] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [result, setResult] = useState(null);

  useEffect(() => {
    let alive = true;
    (async () => {
      try { const r = await api.get("/vpn/server", Q); if (alive) setServer(r?.data?.data?.server || null); }
      catch (e) { if (alive) setServer(null); }
    })();
    return () => { alive = false; };
  }, []);
  useEffect(() => { setResult(null); }, [os, agentName, groupName, serverAddress]);

  if (!server || !server.configured || os === "mac") return null;
  const running = server.state === "running";
  const generate = async () => {
    setBusy(true); setError(null); setResult(null);
    try {
      const params = new URLSearchParams({ os, agent_name: agentName.trim() });
      if ((groupName || "").trim()) params.append("group_name", groupName.trim());
      if (serverAddress) params.append("server", serverAddress);   // v9.3: download from the address picked above
      const r = await api.get(`/vpn/server/enroll-command?${params.toString()}`, Q);
      setResult(r.data?.data);
    } catch (e) { setError(err(e)); } finally { setBusy(false); }
  };

  return (
    <div className="form-section vp-enroll" data-testid="vpn-enroll-option">
      <label className="form-label">
        <span className="label-title">Enroll through VPN (optional)</span>
        <span className="label-hint">The agent gets its own {server.protocol_label} profile and talks to RADIS through the remote-access tunnel ({server.public_endpoint}:{server.port}/udp)
          instead of the public console / MQTT ports.</span>
      </label>
      <label className="wo-check"><input type="checkbox" checked={on} onChange={(e) => { setOn(e.target.checked); setResult(null); }} disabled={!running} />
        Enroll {agentName ? <b>{agentName}</b> : "this agent"} through the VPN{!running ? " — the remote-access server is not running" : ""}</label>
      {!running && <p className="cs-sub">Start it under <Link to="/app/vpn?tab=remote">Administration → VPN → Remote access</Link>.</p>}
      {on && running && (
        <>
          <button type="button" className="btn btn-primary" onClick={generate} disabled={busy || !agentName || !agentName.trim() || !agentNameOk}>
            {busy ? "Generating…" : "Generate VPN install command"}</button>
          {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
          {result && (
            <div className="form-section command-section vp-enroll-result" role="region" aria-label="VPN installation command">
              <label className="form-label"><span className="label-title">VPN installation command</span>
                <span className="label-hint">Use this one instead of the command above — it carries its own one-time token and profile.</span></label>
              {result.commands
                ? <CommandCards testId="vpn-cards" os={os} cards={result.commands} />
                : <div className="command-box"><code className="command-text">{result.installation_command}</code></div>}
              <ul className="vp-enroll-notes">{(result.notes || []).map((n, i) => <li key={i}>{n}</li>)}</ul>
            </div>)}
        </>)}
    </div>
  );
}
