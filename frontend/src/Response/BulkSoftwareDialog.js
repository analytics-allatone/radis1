import React, { useCallback, useEffect, useState } from "react";
import { LuX, LuShieldBan } from "react-icons/lu";

import api from "../api/api";
import BlockOptions, { DEFAULT_BLOCK, blockValid, EXPIRY_OPTIONS } from "./BlockOptions";
import { ListTextArea } from "../Waf/ListEditor";
import "./BlockOptions.css";
import "./SoftwareBlockDialog.css";

/**
 * BulkSoftwareDialog (v9.1) — block MANY programs in one request
 * (POST /response/software-blocks/bulk): paste or import a list of program names
 * (anydesk.exe — matched in any folder and version), full paths and SHA-256 hashes,
 * one per line; every rule gets the same options (network access / running it,
 * direction, scope, reason, expiry). The answer is shown per entry: created,
 * already blocked, or refused (the RADIS-Agent and system-critical programs
 * are never blocked in bulk — block those one by one with the admin confirmation).
 */
export default function BulkSoftwareDialog({ onClose, onDone }) {
  const [text, setText] = useState("");
  const [parsed, setParsed] = useState(null);
  const [blockNet, setBlockNet] = useState(true);
  const [blockRun, setBlockRun] = useState(false);
  const [byName, setByName] = useState(true);
  const [execBit, setExecBit] = useState(false);
  const [opts, setOpts] = useState({ ...DEFAULT_BLOCK, direction: "outbound" });
  const [reason, setReason] = useState("");
  const [expires, setExpires] = useState("");
  const [role, setRole] = useState(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  const [result, setResult] = useState(null);

  useEffect(() => {
    api.get("/me", { skipGlobalLoader: true }).then((r) => setRole(r.data?.data?.role || "view_only"))
      .catch(() => setRole("view_only"));
  }, []);
  useEffect(() => {
    const onKey = (e) => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  const onParsed = useCallback((p) => setParsed(p), []);

  const canAct = ["super_admin", "admin", "analyst"].includes(role);
  const n = parsed?.values?.length || 0;
  const ready = canAct && n > 0 && !parsed?.stats?.invalid && (blockNet || blockRun) && blockValid(opts) && !busy;

  const apply = async () => {
    setBusy(true); setErr(null);
    try {
      const body = {
        entries: parsed.values, block_network: blockNet, net_direction: opts.direction, net_target: "all",
        block_run: blockRun, block_by_name: byName, remove_exec_bit: execBit, match_name: true,
        scope: opts.scope, scope_groups: opts.scope_groups, scope_agents: opts.scope_agents,
        reason: reason || undefined, expires_hours: expires ? Number(expires) : undefined, skip_invalid: true,
      };
      const r = await api.post("/response/software-blocks/bulk", body, { skipGlobalLoader: true });
      setResult({ message: r.data?.message, ...(r.data?.data || {}) });
      onDone?.(r.data?.message, r.data?.data);
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
    finally { setBusy(false); }
  };

  return (
    <div className="sbd-scrim" onClick={(e) => { if (e.target === e.currentTarget && !busy) onClose(); }}>
      <div className="sbd" role="dialog" aria-modal="true" aria-label="Block software in bulk">
        <header className="sbd-head">
          <h2><LuShieldBan aria-hidden="true" /> Block software — many at once</h2>
          <button type="button" className="ipd-close" onClick={onClose} aria-label="Close"><LuX aria-hidden="true" /></button>
        </header>

        {result ? (
          <section className="sbd-sec" aria-live="polite">
            <h3>Result</h3>
            <div className="sbd-impact"><b>{result.created}</b> rule{result.created === 1 ? "" : "s"} created
              {result.endpoint_agents != null && <> · sent to <b>{result.endpoint_agents}</b> agent(s)</>}
              {result.expires_at && <> · expire {new Date(result.expires_at).toLocaleString()}</>}</div>
            <ul className="sbd-results">
              {(result.results || []).map((x, i) => (
                <li key={i} className={`sbd-result ${x.ok ? "ok" : x.duplicate ? "dup" : "bad"}`}>
                  <code>{x.entry}</code>
                  <span>{x.ok ? `blocked — rule #${x.id}${x.summary ? ` (${x.summary})` : ""}` : x.error}</span>
                </li>
              ))}
            </ul>
            <footer className="bo-actions">
              <button type="button" className="cs-btn cs-btn-primary" onClick={onClose}>Close</button>
            </footer>
          </section>
        ) : (
          <>
            <section className="sbd-sec">
              <h3>Programs</h3>
              <ListTextArea kind="program" label="One program per line" text={text} onText={setText} onParsed={onParsed} rows={8} disabled={busy}
                exportName="programs.txt"
                hint="A file name (anydesk.exe) matches every program of that name in any folder and any version; a full path or a SHA-256 matches exactly that file. Paste from Excel or import a .txt / .csv (first column)." />
            </section>

            <section className="sbd-sec">
              <h3>What to block</h3>
              <label className="sbd-check"><input type="checkbox" checked={blockNet} onChange={(e) => setBlockNet(e.target.checked)} />
                <span><b>Their network access</b> — all traffic, in the direction chosen below</span></label>
              <label className="sbd-check"><input type="checkbox" checked={blockRun} onChange={(e) => setBlockRun(e.target.checked)} />
                <span><b>Running them</b> — running instances are terminated and new starts are killed</span></label>
              {blockRun && (
                <div className="sbd-indent">
                  <label className="sbd-check"><input type="checkbox" checked={byName} onChange={(e) => setByName(e.target.checked)} />
                    <span>Windows: also stop them by file name before they start (Image File Execution Options)</span></label>
                  <label className="sbd-check"><input type="checkbox" checked={execBit} onChange={(e) => setExecBit(e.target.checked)} />
                    <span>Linux: also remove the execute permission of the file (restored on unblock)</span></label>
                </div>
              )}
              <p className="sbd-note">The RADIS-Agent and system-critical programs (svchost.exe, explorer.exe, bash …) are never blocked
                here — they are reported as refused; block one of them on its own with the admin confirmation if you really mean it.</p>
            </section>

            <section className="sbd-sec">
              <h3>Where</h3>
              <BlockOptions value={opts} onChange={setOpts} allowNone={false} showDirection={blockNet}
                directionLabelText="Network direction" idPrefix="bsd" disabled={busy} />
              <div className="sbd-grid">
                <div className="cs-field"><label htmlFor="bsd-reason">Reason (optional)</label>
                  <input id="bsd-reason" value={reason} onChange={(e) => setReason(e.target.value)} placeholder="ticket, finding…" /></div>
                <div className="cs-field"><label htmlFor="bsd-exp">Expires</label>
                  <select id="bsd-exp" value={expires} onChange={(e) => setExpires(e.target.value)}>
                    {EXPIRY_OPTIONS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
                  </select></div>
              </div>
            </section>

            {err && <div className="ipd-err" role="alert">{String(err)}</div>}
            {role && !canAct && <div className="ipd-err">Read-only access — an admin or analyst can block software.</div>}
            <footer className="bo-actions">
              <span className="bo-hint">{parsed?.stats?.invalid ? "Fix or remove the invalid lines first." : "One request, one audit entry; pushed to the agents in scope at once."}</span>
              <button type="button" className="cs-btn" onClick={onClose} disabled={busy}>Cancel</button>
              <button type="button" className="cs-btn cs-btn-danger" disabled={!ready} onClick={apply}>
                <LuShieldBan aria-hidden="true" /> {busy ? "Applying…" : `Block ${n || ""} program${n === 1 ? "" : "s"}`}
              </button>
            </footer>
          </>
        )}
      </div>
    </div>
  );
}
