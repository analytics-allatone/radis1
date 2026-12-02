import React, { useCallback, useEffect, useState } from "react";

import { Dialog, Msg } from "./bits";
import { errText, machines, pushMachine, scanMachine, STATE_LABEL, when } from "./eppApi";

/* v9.20.0 - Machines: what each agent reports about its protection; send the policy again; scan a folder now. */
const TONE = { protect: "ok", audit: "medium", off: "n", out_of_date: "high", not_reported: "high" };

export default function Machines({ canEdit }) {
  const [d, setD] = useState(null);
  const [msg, setMsg] = useState(null);
  const [q, setQ] = useState("");
  const [busy, setBusy] = useState("");
  const [scan, setScan] = useState(null);
  const load = useCallback(() => machines().then((x) => setD(x.machines)).catch((e) => setMsg({ err: errText(e) })), []);
  useEffect(() => { load(); }, [load]);
  if (!d) return <div className="epp-pane"><Msg m={msg} />{!msg && <div className="cs-sub" role="status">Loading…</div>}</div>;
  const count = (s) => d.filter((m) => m.state === s).length;
  const list = d.filter((m) => !q || m.agent_name.toLowerCase().includes(q.toLowerCase()) || (m.policy_name || "").toLowerCase().includes(q.toLowerCase()));
  const push = async (name) => { setBusy(name); try { const r = await pushMachine(name); setMsg(r.data.delivered ? { ok: `${name}: ${r.message}` } : { err: `${name}: ${r.message}` }); load(); } catch (e) { setMsg({ err: errText(e) }); } setBusy(""); };
  const runScan = async () => {
    setScan({ ...scan, busy: true, res: null, err: null });
    try { const r = await scanMachine(scan.agent, { path: scan.path, quarantine: scan.quarantine }); setScan((s) => ({ ...s, busy: false, res: r.data, text: r.message })); }
    catch (e) { setScan((s) => ({ ...s, busy: false, err: errText(e) })); }
  };
  return (
    <div className="epp-pane">
      <Msg m={msg} />
      <div className="epp-kpis">
        <div className="epp-kpi"><div className="k">Protected</div><div className="v">{count("protect")}</div><div className="s">policy up to date, Protect mode</div></div>
        <div className="epp-kpi"><div className="k">Audit mode</div><div className="v">{count("audit")}</div><div className="s">report only</div></div>
        <div className="epp-kpi"><div className="k">Need attention</div><div className="v">{count("out_of_date") + count("not_reported")}</div><div className="s">old policy, offline or agent before 9.20</div></div>
        <div className="epp-kpi"><div className="k">Off</div><div className="v">{count("off")}</div><div className="s">their policy is switched off</div></div>
      </div>
      <div className="cs-card">
        <div className="epp-row"><input type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Find a machine or policy" aria-label="Find a machine" style={{ flex: "1 1 220px" }} />
          <button type="button" className="cs-btn" onClick={load}>Refresh</button></div>
        {list.length === 0 ? <div className="cs-empty">No machine.</div> : (
          <div className="cs-table-wrap"><table className="cs-table">
            <thead><tr><th>Machine</th><th>Agent</th><th>Policy</th><th>State</th><th>Engines</th><th>Files checked</th><th>Open</th>{canEdit && <th />}</tr></thead>
            <tbody>{list.map((m) => (
              <tr key={m.agent_name}><td><b>{m.agent_name}</b><div className="cs-sub">{m.os || "—"}{m.active ? "" : " · inactive"}</div></td><td>{m.agent_version || "—"}</td>
                <td>{m.policy_name || "—"}</td>
                <td><span className={`epp-b ${TONE[m.state] || "n"}`}>{STATE_LABEL[m.state] || m.state}</span>{m.last_error && <div className="cs-sub">{m.last_error}</div>}{m.applied_at && <div className="cs-sub">applied {when(m.applied_at)}</div>}</td>
                <td>{m.pattern_rules == null ? <span className="cs-sub">not reported</span> : <>{m.pattern_rules} pattern · {m.yara_available ? `${m.yara_rules} YARA` : "no YARA in this agent"} · {m.hashes} hashes
                  {m.rule_errors.length > 0 && <div className="epp-b critical" title={m.rule_errors.join("\n")}>{m.rule_errors.length} rule error{m.rule_errors.length === 1 ? "" : "s"}</div>}</>}</td>
                <td>{m.scanned == null ? "—" : Number(m.scanned).toLocaleString("en-IN")}</td><td>{m.open || <span className="cs-sub">0</span>}</td>
                {canEdit && <td><span className="epp-row"><button type="button" className="cs-btn ra-btn-sm" disabled={busy === m.agent_name} onClick={() => push(m.agent_name)} aria-label={`Send the policy to ${m.agent_name}`}>{busy === m.agent_name ? "Sending…" : "Send policy"}</button>
                  <button type="button" className="cs-btn ra-btn-sm" disabled={m.state === "off"} onClick={() => setScan({ agent: m.agent_name, path: (m.os || "").toLowerCase().includes("win") ? "C:\\Users" : "/home", quarantine: false })} aria-label={`Scan on ${m.agent_name}`}>Scan…</button></span></td>}</tr>))}</tbody>
          </table></div>)}
      </div>
      {scan && <Dialog title={`Scan on ${scan.agent}`} onClose={() => setScan(null)}>
        <label className="epp-field">Folder or file on the machine<input type="text" value={scan.path} onChange={(e) => setScan({ ...scan, path: e.target.value })} aria-label="Path to scan" /></label>
        <label className="as-toggle"><input type="checkbox" checked={scan.quarantine} onChange={(e) => setScan({ ...scan, quarantine: e.target.checked })} /> Quarantine what the hash / pattern / YARA rules find (otherwise only report)</label>
        <div className="cs-sub">At most 2,000 files and 90 seconds per scan.</div>
        {scan.busy && <div className="epp-info" role="status">Scanning…</div>}
        {scan.err && <div className="cs-msg cs-msg-err" role="alert">{scan.err}</div>}
        {scan.res && (scan.res.ok ? <div className="cs-msg cs-msg-ok" role="status" data-testid="scan-result">{scan.text}{scan.res.truncated ? " (stopped at the limit; scan a smaller folder for the rest)" : ""}.
          {(scan.res.detections || []).slice(0, 10).map((x, i) => <div key={i} className="epp-mono">{x.file_path}: {x.rule_name} ({x.action})</div>)}
          {(scan.res.detections || []).length > 0 && <div>They are in Detections now.</div>}</div>
          : <div className="cs-msg cs-msg-err" role="alert">{scan.res.error}</div>)}
        <div className="epp-row"><button type="button" className="cs-btn cs-btn-primary" disabled={scan.busy || !scan.path.trim()} onClick={runScan}>Scan now</button><button type="button" className="cs-btn" onClick={() => setScan(null)}>Close</button></div>
      </Dialog>}
    </div>);
}
