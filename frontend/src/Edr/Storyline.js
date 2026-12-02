import React, { useCallback, useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import { LuShieldBan } from "react-icons/lu";

import QuarantineButton from "./QuarantineButton";
import { errText, SEV, storyline, when } from "./edrApi";
import "./Edr.css";
import "../Console/Console.css";

/* v9.19.0 - Storyline: one picture of an alert - the process behind it, its tree, what it did, and the response. */
function Proc({ p, root, agent, onMsg }) {
  if (!p) return null;
  return (
    <div className={`edr-node${root ? " root" : ""}`}>
      <div className="nm">{p.name || "?"} <span className="cs-sub">pid {p.pid}{p.user ? ` · ${p.user}` : ""}{p.severity ? ` · ${p.severity}` : ""}{p.technique ? ` · ${p.technique}` : ""}</span></div>
      {p.command_line && <div className="cl">{p.command_line}</div>}
      {p.sha256 && <div className="cs-sub edr-mono">{p.sha256}</div>}
      {root && p.executable && agent && <div className="edr-actions" style={{ marginTop: 6 }}><QuarantineButton agentName={agent} path={p.executable} sha256={p.sha256} size="sm" onMsg={onMsg} /></div>}
    </div>);
}

export default function Storyline() {
  const { id } = useParams();
  const [d, setD] = useState(null);
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState("");
  const load = useCallback(() => storyline(id).then((x) => { setD(x); setErr(""); }).catch((e) => setErr(errText(e))), [id]);
  useEffect(() => { load(); }, [load]);

  if (err) return <div className="cs-page"><div className="cs-msg cs-msg-err" role="alert">{err}</div></div>;
  if (!d) return <div className="cs-page"><div className="cs-sub" role="status">Loading…</div></div>;
  const a = d.alert;
  return (
    <div className="cs-page edr-story">
      {d.isolation?.isolated && <div className="edr-actions"><span className="edr-iso-badge on"><LuShieldBan aria-hidden="true" /> machine isolated</span></div>}
      {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}

      <div className="cs-card">
        <h1>{a.rule_id}</h1>
        <p className="cs-lede">{a.detail || a.entity}</p>
        <div className="cs-table-wrap"><table className="saas-kv"><tbody>
          <tr><th scope="row">Severity</th><td>{SEV[a.severity] || a.severity}</td></tr>
          <tr><th scope="row">Machine</th><td>{a.agent_name || "—"}</td></tr>
          <tr><th scope="row">Entity</th><td>{a.entity || "—"}</td></tr>
          <tr><th scope="row">Technique</th><td>{a.technique || "—"}</td></tr>
          <tr><th scope="row">Seen</th><td>{when(a.first_seen)} → {when(a.last_seen)} · {a.event_count} event(s)</td></tr>
        </tbody></table></div>
      </div>

      <div className="cs-card">
        <h2>Process tree</h2>
        {!d.matched.found_process && <div className="cs-empty">No matching process was found in the stored telemetry for this alert{d.matched.pid ? ` (pid ${d.matched.pid})` : ""}. The process may have exited before its next poll.</div>}
        {d.matched.found_process && (
          <div className="edr-tree">
            {d.tree.parents.map((p, i) => <div key={p.id || i} style={{ marginLeft: i * 12 }}><Proc p={p} /></div>)}
            <div style={{ marginLeft: d.tree.parents.length * 12 }}><Proc p={d.tree.process} root agent={a.agent_name} onMsg={(m) => { setMsg(m); load(); }} /></div>
            {d.tree.children.length > 0 && <div className="edr-indent">{d.tree.children.map((k) => <Proc key={k.id} p={k} />)}</div>}
          </div>)}
      </div>

      <div className="cs-card">
        <h2>Timeline</h2>
        <ul className="edr-tl">{d.timeline.map((e, i) => (
          <li key={i}><span className={`k ${e.kind}`}>{e.kind}</span><span className="tt">{when(e.ts)}</span><span className="tx">{e.text}</span></li>))}</ul>
      </div>

      <div className="cs-grid">
        <div className="cs-card"><h2>Network <small>around the alert</small></h2>
          {d.network.length === 0 ? <div className="cs-empty">No connection recorded.</div> : (
            <div className="cs-table-wrap"><table className="cs-table"><thead><tr><th>When</th><th>Dir</th><th>Destination</th><th>DNS</th><th>IOC</th></tr></thead>
              <tbody>{d.network.slice(0, 50).map((n) => <tr key={n.id}><td>{when(n.ts)}</td><td>{n.direction}</td><td className="edr-mono">{n.dst_ip}{n.dst_port ? `:${n.dst_port}` : ""}</td><td>{n.dns_query || "—"}</td><td>{n.ioc_match || "—"}</td></tr>)}</tbody></table></div>)}
        </div>
        <div className="cs-card"><h2>Files <small>on this machine in the window</small></h2>
          {d.files.length === 0 ? <div className="cs-empty">No file activity recorded.</div> : (
            <div className="cs-table-wrap"><table className="cs-table"><thead><tr><th>When</th><th>Action</th><th>Path</th><th /></tr></thead>
              <tbody>{d.files.slice(0, 50).map((f) => <tr key={f.id}><td>{when(f.ts)}</td><td>{f.action}</td><td className="edr-mono">{f.path}</td>
                <td>{f.path && a.agent_name && <QuarantineButton agentName={a.agent_name} path={f.path} sha256={f.sha256} fromAlertId={a.id} onMsg={(m) => { setMsg(m); load(); }} />}</td></tr>)}</tbody></table></div>)}
        </div>
      </div>

      <div className="cs-card"><h2>Response taken</h2>
        {d.responses.length === 0 && d.quarantined.length === 0 ? <div className="cs-empty">No response action on this machine around the alert.</div> : (
          <ul className="as-res">
            {d.responses.map((r, i) => <li key={i} className={r.result === "ok" ? "ok" : ""}>{when(r.ts)} · {r.kind}: {r.summary || r.label} (by {r.actor || "system"})</li>)}
            {d.quarantined.map((q, i) => <li key={`q${i}`}>quarantined {q.file_name} ({q.status})</li>)}
          </ul>)}
      </div>
    </div>);
}
