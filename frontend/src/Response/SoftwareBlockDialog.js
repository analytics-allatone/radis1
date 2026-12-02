import React, { useCallback, useEffect, useMemo, useState } from "react";
import { LuX, LuShieldBan, LuTriangleAlert } from "react-icons/lu";

import api from "../api/api";
import BlockOptions, { DEFAULT_BLOCK, blockValid } from "./BlockOptions";
import "./BlockOptions.css";
import "./SoftwareBlockDialog.css";

const isWindowsPath = (p) => /^[A-Za-z]:[\\/]/.test(p || "") || (p || "").includes("\\");

/**
 * SoftwareBlockDialog — "Block software" from any process card / row.
 *
 * Identity: sha256 (survives renames) and/or path, or just the file name; "match
 * every program with this file name" (default on) also catches self-updating /
 * per-user installs such as Chrome. What to block:
 * its network access (all, only the IP / country it was seen with) in a
 * direction, and/or running it. Shows the impact (agents that ran it) and the
 * safety check before Apply; system-critical programs need an admin override
 * with the program name typed in.
 */
export default function SoftwareBlockDialog({ initial = {}, onClose, onDone }) {
  const [name, setName] = useState(initial.name || "");
  const [sha256, setSha] = useState(initial.sha256 || "");
  const [path, setPath] = useState(initial.path || "");
  const [blockNet, setBlockNet] = useState(true);
  const [netTarget, setNetTarget] = useState(initial.remote_ip ? "ip" : "all");
  const [blockRun, setBlockRun] = useState(false);
  const [byName, setByName] = useState(true);
  const [matchName, setMatchName] = useState(true);
  const [execBit, setExecBit] = useState(false);
  // v9.3: `initial.scope` (+ scope_groups / scope_agents) presets "this agent | its group | all agents"
  const [opts, setOpts] = useState({ ...DEFAULT_BLOCK, direction: "outbound",
    ...(initial.scope ? { scope: initial.scope, scope_groups: initial.scope_groups || [], scope_agents: initial.scope_agents || [] }
      : initial.agent_name ? { scope: "agents", scope_agents: [initial.agent_name] } : {}) });
  const [reason, setReason] = useState("");
  const [expires, setExpires] = useState("");
  const [override, setOverride] = useState(false);
  const [confirm, setConfirm] = useState("");
  const [preview, setPreview] = useState(null);
  const [role, setRole] = useState(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);

  useEffect(() => {
    api.get("/me", { skipGlobalLoader: true }).then((r) => setRole(r.data?.data?.role || "view_only"))
      .catch(() => setRole("view_only"));
  }, []);
  // only a name + agent (e.g. from a country's process list): fetch the identity the agent reported
  useEffect(() => {
    if (initial.path || initial.sha256 || !initial.agent_name || !initial.name) return;
    api.get("/xdr/process", { params: { agent_name: initial.agent_name, process_name: initial.name, hours: 168 }, skipGlobalLoader: true })
      .then((r) => {
        const x = r.data?.data;
        if (x?.paths?.[0]) setPath((cur) => cur || x.paths[0]);
        if (x?.sha256?.[0]) setSha((cur) => cur || x.sha256[0]);
      }).catch(() => { /* the user can still type the path */ });
  }, [initial.path, initial.sha256, initial.agent_name, initial.name]);
  useEffect(() => {
    const onKey = (e) => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const nameOnly = !sha256 && !path && !!name.trim();
  const ident = useMemo(() => ({ name: name.trim() || undefined, sha256: sha256 || undefined, path: path || undefined,
    match_name: matchName || nameOnly,
    scope: opts.scope, scope_groups: opts.scope_groups, scope_agents: opts.scope_agents }), [name, sha256, path, opts, matchName, nameOnly]);

  const runPreview = useCallback(async () => {
    if (!ident.sha256 && !ident.path && !ident.name) { setPreview(null); return; }
    if (!blockValid(opts)) return;
    try {
      const r = await api.post("/response/software/preview", ident, { skipGlobalLoader: true });
      setPreview(r.data?.data); setErr(null);
    } catch (e) { setPreview(null); setErr(e?.response?.data?.detail || e.message); }
  }, [ident, opts]);
  useEffect(() => { const t = setTimeout(runPreview, 350); return () => clearTimeout(t); }, [runPreview]);

  const safety = preview?.safety || { agent: false, critical: [] };
  const isAdmin = ["super_admin", "admin"].includes(role);
  const canAct = ["super_admin", "admin", "analyst"].includes(role);
  const progName = preview?.name || name;
  const winPath = isWindowsPath(path);
  const needConfirm = safety.critical.length > 0;
  const ready = canAct && (sha256 || path || name.trim()) && (blockNet || blockRun) && blockValid(opts) && !safety.agent
    && (!needConfirm || (override && confirm.trim().toLowerCase() === (progName || "").toLowerCase()))
    && !(blockNet && netTarget === "ip" && !initial.remote_ip) && !(blockNet && netTarget === "country" && !initial.country);

  const apply = async () => {
    setBusy(true); setErr(null);
    try {
      const body = {
        ...ident, block_network: blockNet, net_direction: opts.direction,
        net_target: netTarget === "all" ? "all" : netTarget === "ip" ? "ips" : "country",
        net_ips: netTarget === "ip" ? [initial.remote_ip] : undefined,
        net_country: netTarget === "country" ? initial.country : undefined,
        block_run: blockRun, block_by_name: byName, remove_exec_bit: execBit, match_name: matchName || nameOnly,
        allow_critical: needConfirm && override, confirm: needConfirm ? confirm : undefined,
        reason: reason || undefined, expires_hours: expires ? Number(expires) : undefined,
      };
      const r = await api.post("/response/software/block", body, { skipGlobalLoader: true });
      onDone?.(r.data?.message, r.data?.data);
      onClose();
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
    finally { setBusy(false); }
  };

  return (
    <div className="sbd-scrim" onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="sbd" role="dialog" aria-modal="true" aria-label="Block software">
        <header className="sbd-head">
          <h2><LuShieldBan aria-hidden="true" /> Block software</h2>
          <button type="button" className="ipd-close" onClick={onClose} aria-label="Close"><LuX aria-hidden="true" /></button>
        </header>

        <section className="sbd-sec">
          <h3>Program</h3>
          <div className="sbd-grid">
            <div className="cs-field"><label htmlFor="sbd-name">Name</label>
              <input id="sbd-name" value={name} onChange={(e) => setName(e.target.value)} placeholder="chrome.exe" /></div>
            <div className="cs-field sbd-wide"><label htmlFor="sbd-path">Path</label>
              <input id="sbd-path" value={path} onChange={(e) => setPath(e.target.value)} placeholder="C:\Program Files\…\app.exe or /usr/bin/app" /></div>
            <div className="cs-field sbd-wide"><label htmlFor="sbd-sha">SHA-256 (preferred — survives renames)</label>
              <input id="sbd-sha" value={sha256} onChange={(e) => setSha(e.target.value.trim())} placeholder="64 hex characters" spellCheck={false} /></div>
          </div>
          <label className="sbd-check"><input type="checkbox" checked={matchName || nameOnly} disabled={nameOnly}
            onChange={(e) => setMatchName(e.target.checked)} />
            <span><b>Match every program named {progName || "…"}</b> — in any folder and any version. Needed for programs
              that update themselves or install per user (Chrome, Edge, Teams, Zoom): their SHA-256 changes with every
              update and the path differs between machines.</span></label>
          <span className="bo-hint">{matchName || nameOnly
            ? "Agents match by file name, and also by SHA-256 / exact path when given. A name alone (chrome.exe) is enough."
            : "Agents match a running program only by SHA-256 or by its exact path — another version or install folder is not matched."}</span>
        </section>

        <section className="sbd-sec">
          <h3>What to block</h3>
          <label className="sbd-check"><input type="checkbox" checked={blockNet} onChange={(e) => setBlockNet(e.target.checked)} />
            <span><b>Its network access</b></span></label>
          {blockNet && (
            <div className="sbd-indent">
              <div className="bo-seg" role="radiogroup" aria-label="Network target">
                {[["all", "All traffic"], ["ip", initial.remote_ip ? `Only ${initial.remote_ip}` : "Only one IP"],
                  ["country", initial.country ? `Only ${initial.country}` : "Only one country"]].map(([id, label]) => (
                  <label key={id} className={`bo-seg-opt ${netTarget === id ? "on" : ""}`}
                    title={(id === "ip" && !initial.remote_ip) || (id === "country" && !initial.country) ? "Open this from an IP or country drill-down" : ""}>
                    <input type="radio" name="sbd-target" checked={netTarget === id} onChange={() => setNetTarget(id)}
                      disabled={(id === "ip" && !initial.remote_ip) || (id === "country" && !initial.country)} />
                    {label}
                  </label>
                ))}
              </div>
              <p className="sbd-note">
                <b>Windows:</b> Windows Firewall rules for this program (<code>program=…</code>), inbound/outbound as chosen below —
                for every folder it runs from. They only work while Windows Firewall is <b>on</b>; to stop a program completely,
                also choose <i>Running it</i>.<br />
                <b>Linux:</b> there is no per-program firewall. {netTarget === "all"
                  ? "“All traffic” terminates the program within about a second of it opening a network connection (short connections may complete)."
                  : "“Only this IP / country” drops those addresses for every program on the agent while the rule is active."}
              </p>
            </div>
          )}
          <label className="sbd-check"><input type="checkbox" checked={blockRun} onChange={(e) => setBlockRun(e.target.checked)} />
            <span><b>Running it</b> — running instances are terminated and new starts are killed (SHA-256 / path watcher)</span></label>
          {blockRun && (
            <div className="sbd-indent">
              {(winPath || !path) && (
                <label className="sbd-check"><input type="checkbox" checked={byName} onChange={(e) => setByName(e.target.checked)} />
                  <span>Windows: also stop it by file name before it starts (Image File Execution Options) — this blocks
                    <b> every</b> program called {progName || "that name"}, wherever it is</span></label>
              )}
              {(!winPath || !path) && (
                <label className="sbd-check"><input type="checkbox" checked={execBit} onChange={(e) => setExecBit(e.target.checked)} />
                  <span>Linux: also remove the execute permission of the file (restored on unblock)</span></label>
              )}
            </div>
          )}
        </section>

        <section className="sbd-sec">
          <h3>Where</h3>
          <BlockOptions value={opts} onChange={setOpts} allowNone={false} showDirection={blockNet}
            directionLabelText="Network direction" idPrefix="sbd" />
          <div className="sbd-grid">
            <div className="cs-field"><label htmlFor="sbd-reason">Reason (optional)</label>
              <input id="sbd-reason" value={reason} onChange={(e) => setReason(e.target.value)} placeholder="ticket, finding…" /></div>
            <div className="cs-field"><label htmlFor="sbd-exp">Expires</label>
              <select id="sbd-exp" value={expires} onChange={(e) => setExpires(e.target.value)}>
                <option value="">Never</option><option value="1">in 1 hour</option><option value="24">in 24 hours</option>
                <option value="168">in 7 days</option><option value="720">in 30 days</option>
              </select></div>
          </div>
        </section>

        <section className="sbd-sec" aria-live="polite">
          <h3>Impact</h3>
          {!sha256 && !path && !name.trim() && <div className="ipd-empty">Enter the program name (chrome.exe), its SHA-256 or its path to see where it runs.</div>}
          {preview && (
            <>
              <div className="sbd-impact">
                <b>{preview.impact.agents_seen}</b> agent(s) ran it or used the network with it in the last 24 h;
                {" "}<b>{preview.impact.running_in_scope}</b> of them are in the chosen scope
                ({preview.impact.agents_in_scope} agent(s) in scope).
              </div>
              {preview.impact.agents.slice(0, 6).map((a) => (
                <div key={a.agent_name} className="ipd-row">
                  <span className={`ipd-chip ${a.in_scope ? "ipd-chip-bad" : ""}`}>{a.in_scope ? "in scope" : "outside"}</span>
                  <span className="ipd-row-main">{a.agent_name} · {a.paths[0] || "path unknown"}</span>
                  <span className="ipd-sub">{a.process_events} start(s) · {a.connections} conn.</span>
                </div>
              ))}
              {preview.existing?.length > 0 && <div className="bo-hint">Already blocked by rule {preview.existing.map((x) => `#${x.id} (${x.summary})`).join(", ")}.</div>}
            </>
          )}
          {safety.agent && <div className="ipd-err">This is the RADIS-Agent — it cannot be blocked.</div>}
          {needConfirm && (
            <div className="sbd-warn">
              <LuTriangleAlert aria-hidden="true" />
              <div>
                <b>Refused by the safety check:</b>
                <ul>{safety.critical.map((c) => <li key={c}>{c}</li>)}</ul>
                {isAdmin ? (
                  <>
                    <label className="sbd-check"><input type="checkbox" checked={override} onChange={(e) => setOverride(e.target.checked)} />
                      <span>I understand — override the safety check</span></label>
                    {override && (
                      <div className="cs-field"><label htmlFor="sbd-confirm">Type <code>{progName}</code> to confirm</label>
                        <input id="sbd-confirm" value={confirm} onChange={(e) => setConfirm(e.target.value)} autoComplete="off" /></div>
                    )}
                  </>
                ) : <span className="bo-hint">Only an admin can override it.</span>}
              </div>
            </div>
          )}
        </section>

        {err && <div className="ipd-err" role="alert">{String(err)}</div>}
        {role && !canAct && <div className="ipd-err">Read-only access — an admin or analyst can block software.</div>}
        <footer className="bo-actions">
          <span className="bo-hint">Pushed to the agents in scope at once; offline agents apply it when they reconnect.</span>
          <button type="button" className="cs-btn" onClick={onClose}>Cancel</button>
          <button type="button" className="cs-btn cs-btn-danger" disabled={!ready || busy} onClick={apply}>
            <LuShieldBan aria-hidden="true" /> {busy ? "Applying…" : "Apply block"}
          </button>
        </footer>
      </div>
    </div>
  );
}
