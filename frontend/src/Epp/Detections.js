import React, { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";

import Drawer from "../components/Drawer/Drawer";
import { Dialog, Did, Engine, Msg, Sev, Status } from "./bits";
import { detection, detections, errText, mitigate, STATUS_LABEL, updateDetections, when } from "./eppApi";

/* v9.20.0 - Detections: the findings, their handling (status, owner, note) and Mitigate. */
const FILTERS = [["open", "Open"], ["new", "New"], ["investigating", "Investigating"], ["resolved", "Resolved"], ["false_positive", "False positive"], ["", "All"]];
const ACTIONS = [
  ["kill", "Kill the process", (l) => l.some((d) => d.action !== "killed" && (d.process_pid || d.file_path)), "Stops the process of the detection, or every process running the file.", true],
  ["quarantine", "Quarantine the file", (l) => l.some((d) => d.file_path && d.action !== "quarantined"), "Moves the file into the agent's vault. It can be restored from Blocking → Containment.", true],
  ["blocklist", "Add the hash to the blocklist", (l) => l.some((d) => d.file_sha256), "Every machine reports this file from now on (and quarantines it in Protect mode).", false],
  ["isolate", "Isolate the machine", () => true, "Cuts the machine off the network except RADIS. It releases itself after the time below.", false],
  ["resolve", "Mark as resolved", () => true, "Closes the detection. It stays in the history.", true],
];

export function MitigateDialog({ list, onClose, onDone }) {
  const usable = Object.fromEntries(ACTIONS.map(([k, , can]) => [k, can(list)]));
  const [on, setOn] = useState(() => Object.fromEntries(ACTIONS.map(([k, , , , def]) => [k, usable[k] && (def || (k === "isolate" && list.some((d) => d.engine === "ransomware")))])));
  const [reason, setReason] = useState("");
  const [minutes, setMinutes] = useState(240);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [res, setRes] = useState(null);
  const one = list.length === 1 ? list[0] : null;
  const go = async () => {
    const actions = ACTIONS.map(([k]) => k).filter((k) => on[k]);
    if (!actions.length) { setErr("Tick at least one action."); return; }
    setBusy(true); setErr("");
    try { const r = await mitigate({ ids: list.map((d) => d.id), actions, reason: reason || null, isolate_minutes: Number(minutes) }); setRes(r); }
    catch (e) { setErr(errText(e)); }
    setBusy(false);
  };
  return (
    <Dialog title={one ? "Mitigate" : `Mitigate ${list.length} detections`} onClose={() => (res ? onDone(res.message) : onClose())}>
      {one ? <div><b>{one.rule_name}</b> on <b>{one.agent_name}</b><div className="epp-mono cs-sub">{one.file_path}</div></div>
        : <div className="cs-sub">{list.map((d) => `#${d.id} ${d.agent_name}`).join(" · ")}</div>}
      {!res && <>
        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          {ACTIONS.map(([k, label, , hint]) => (
            <label key={k} className={`epp-opt${usable[k] ? "" : " off"}${on[k] ? " on" : ""}`}>
              <input type="checkbox" checked={!!on[k]} disabled={!usable[k]} onChange={(e) => setOn({ ...on, [k]: e.target.checked })} aria-label={label} />
              <div><b>{label}</b><span>{usable[k] ? hint : "Not possible for this detection."}</span></div></label>))}
        </div>
        {on.isolate && <label className="epp-field">Release the machine by itself after
          <select value={minutes} onChange={(e) => setMinutes(e.target.value)} aria-label="Release after"><option value={60}>1 hour</option><option value={240}>4 hours</option><option value={1440}>24 hours</option></select></label>}
        <label className="epp-field">Reason (kept in the audit trail)<input type="text" value={reason} maxLength={500} onChange={(e) => setReason(e.target.value)} aria-label="Reason" /></label>
        {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
        <div className="epp-row"><button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={go}>{busy ? "Working…" : "Apply the ticked actions"}</button>
          <button type="button" className="cs-btn" onClick={onClose}>Cancel</button></div>
      </>}
      {res && <>
        <div className="cs-table-wrap"><table className="cs-table" style={{ minWidth: 0 }} data-testid="mitigate-result"><tbody>
          {res.data.results.map((r) => <tr key={r.id}><td><b>{r.agent_name}</b><div className="cs-sub">#{r.id}</div></td>
            <td>{r.results.map((x) => <div key={x.action}><span className={`epp-b ${x.ok ? "ok" : "critical"}`}>{x.ok ? "done" : "failed"}</span> {x.text}</div>)}</td></tr>)}
        </tbody></table></div>
        <div className="epp-row"><button type="button" className="cs-btn cs-btn-primary" onClick={() => onDone(res.message)}>Close</button></div>
      </>}
    </Dialog>);
}

export function DetectionDrawer({ id, canEdit, onClose, onChanged }) {
  const navigate = useNavigate();
  const [d, setD] = useState(null);
  const [err, setErr] = useState("");
  const [note, setNote] = useState("");
  const [mit, setMit] = useState(false);
  const [saved, setSaved] = useState("");
  const load = useCallback(() => detection(id).then((x) => { setD(x); setNote(x.note || ""); setErr(""); }).catch((e) => setErr(errText(e))), [id]);
  useEffect(() => { load(); }, [load]);
  const patch = async (body, text) => {
    try { await updateDetections({ ids: [id], ...body }); setSaved(text); await load(); onChanged && onChanged(); } catch (e) { setErr(errText(e)); }
  };
  return (
    <Drawer onClose={onClose} title={d ? d.rule_name : "Detection"} subtitle={d ? `#${d.id} · ${when(d.timestamp)} · ${d.agent_name}` : ""} width="wide">
      <div className="epp-drawer">
        {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
        {!d && !err && <div className="cs-sub" role="status">Loading…</div>}
        {d && <>
          <div className="epp-row"><Sev s={d.severity} /><Engine e={d.engine} /><Did a={d.action} /><Status s={d.status} /></div>
          {canEdit && <div className="epp-row">
            <button type="button" className="cs-btn cs-btn-primary" onClick={() => setMit(true)}>Mitigate</button>
            <select value={d.status} onChange={(e) => patch({ status: e.target.value }, "Status saved.")} aria-label="Status">{Object.entries(STATUS_LABEL).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select>
            {d.owner ? <button type="button" className="cs-btn" onClick={() => patch({ owner: "" }, "Owner cleared.")}>Release ({d.owner})</button>
              : <button type="button" className="cs-btn" onClick={() => patch({ owner: "me" }, "Assigned to you.")}>Assign to me</button>}
          </div>}
          {saved && <div className="cs-msg cs-msg-ok" role="status">{saved}</div>}
          <dl className="epp-kv">
            <dt>File</dt><dd className="epp-mono">{d.file_path || "—"}</dd>
            <dt>SHA-256</dt><dd className="epp-mono">{d.file_sha256 || "—"}{d.on_blocklist && <> <span className="epp-b critical">on the blocklist</span></>}</dd>
            <dt>Process</dt><dd>{d.process_name || (d.process_pid ? `pid ${d.process_pid}` : "—")}</dd>
            <dt>Score</dt><dd>{d.score ?? "—"}</dd>
            <dt>Seen on</dt><dd>{d.seen_on?.length ? d.seen_on.map((s) => `${s.agent_name} (${s.count})`).join(", ") : "this machine only"}</dd>
            <dt>Owner</dt><dd>{d.owner || "unassigned"}</dd>
            {d.handled_by && <><dt>Closed by</dt><dd>{d.handled_by} · {when(d.handled_at)}</dd></>}
          </dl>
          <div className="cs-card"><h2>Evidence</h2>{d.detail ? <ul className="epp-ev epp-mono">{d.detail.split(/\s*[|;]\s+/).filter(Boolean).slice(0, 14).map((l, i) => <li key={i}>{l}</li>)}</ul> : <div className="cs-sub">—</div>}</div>
          <div className="cs-card"><h2>What happened</h2>
            <ul className="epp-tl">
              <li className="bad"><time>{when(d.timestamp)}</time>{d.rule_name}</li>
              {d.responses.map((r, i) => <li key={i} className={r.result === "ok" ? "good" : ""}><time>{when(r.ts)}</time>{r.kind}: {r.summary} <span className="cs-sub">({r.actor || "system"})</span></li>)}
              {d.responses.length === 0 && d.action !== "detected" && <li className="good"><time>{when(d.timestamp)}</time>The agent acted by its policy: {d.action}</li>}
            </ul></div>
          <label className="epp-field">Analyst note
            <textarea value={note} onChange={(e) => setNote(e.target.value)} maxLength={4000} readOnly={!canEdit} style={{ minHeight: 80 }} aria-label="Analyst note" /></label>
          <div className="epp-row">
            {canEdit && <button type="button" className="cs-btn" disabled={note === (d.note || "")} onClick={() => patch({ note }, "Note saved.")}>Save note</button>}
            {canEdit && note !== (d.note || "") && <button type="button" className="cs-btn" onClick={() => setNote(d.note || "")}>Cancel</button>}
            <button type="button" className="cs-btn" onClick={() => navigate(`/app/xdr/hunt`)}>Open Threat hunting</button>
          </div>
        </>}
      </div>
      {mit && d && <MitigateDialog list={[d]} onClose={() => setMit(false)} onDone={(m) => { setMit(false); setSaved(m); load(); onChanged && onChanged(); }} />}
    </Drawer>);
}

export default function Detections({ canEdit, openId, onOpen }) {
  const [f, setF] = useState({ status: "open", severity: "", engine: "", q: "" });
  const [qText, setQText] = useState("");
  const [d, setD] = useState(null);
  const [sel, setSel] = useState(() => new Set());
  const [msg, setMsg] = useState(null);
  const [mit, setMit] = useState(null);
  const load = useCallback(() => detections({ ...Object.fromEntries(Object.entries(f).filter(([, v]) => v)), limit: 200 })
    .then((x) => setD(x)).catch((e) => setMsg({ err: errText(e) })), [f]);
  useEffect(() => { load(); }, [load]);
  const list = d?.detections || [];
  const picked = list.filter((x) => sel.has(x.id));
  const toggle = (id, on) => { const n = new Set(sel); on ? n.add(id) : n.delete(id); setSel(n); };
  const bulk = async (body, text) => {
    try { const r = await updateDetections({ ids: [...sel], ...body }); setMsg({ ok: text || r.message }); setSel(new Set()); load(); } catch (e) { setMsg({ err: errText(e) }); }
  };
  return (
    <div className="epp-pane">
      <Msg m={msg} />
      <div className="cs-card">
        <div className="epp-row">
          <div className="epp-seg" role="group" aria-label="Status">{FILTERS.map(([k, l]) => <button key={k} type="button" aria-pressed={f.status === k} onClick={() => { setF({ ...f, status: k }); setSel(new Set()); }}>{l}</button>)}</div>
          <select value={f.severity} onChange={(e) => setF({ ...f, severity: e.target.value })} aria-label="Severity"><option value="">Any severity</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option></select>
          <select value={f.engine} onChange={(e) => setF({ ...f, engine: e.target.value })} aria-label="Engine"><option value="">Any engine</option><option value="ransomware">Ransomware</option><option value="hash">Hash blocklist</option><option value="pattern">Pattern rule</option><option value="yara">YARA rule</option><option value="heuristic">Heuristics</option></select>
          <form onSubmit={(e) => { e.preventDefault(); setF({ ...f, q: qText.trim() }); }} style={{ flex: "1 1 220px", display: "flex", gap: 6 }}>
            <input type="search" value={qText} onChange={(e) => setQText(e.target.value)} placeholder="Search file, rule, machine, hash" aria-label="Search" style={{ flex: 1, minWidth: 0 }} />
            <button type="submit" className="cs-btn">Search</button></form>
        </div>
        {sel.size > 0 && canEdit && (
          <div className="epp-row epp-info" data-testid="bulk-bar"><b>{sel.size} selected</b>
            <button type="button" className="cs-btn cs-btn-primary ra-btn-sm" onClick={() => setMit(picked)}>Mitigate selected</button>
            <button type="button" className="cs-btn ra-btn-sm" onClick={() => bulk({ owner: "me" }, `${sel.size} detection(s) assigned to you.`)}>Assign to me</button>
            <button type="button" className="cs-btn ra-btn-sm" onClick={() => bulk({ status: "false_positive" }, `${sel.size} marked as false positive. Add an exclusion so they are not reported again.`)}>Mark false positive</button>
            <button type="button" className="cs-btn ra-btn-sm" onClick={() => setSel(new Set())}>Clear</button></div>)}
        {!d ? <div className="cs-sub" role="status">Loading…</div> : list.length === 0 ? <div className="cs-empty">Nothing matches these filters.</div> : (
          <div className="cs-table-wrap"><table className="cs-table">
            <thead><tr>{canEdit && <th style={{ width: 34 }}><input type="checkbox" aria-label="Select all" checked={list.every((x) => sel.has(x.id))}
              onChange={(e) => setSel(e.target.checked ? new Set(list.map((x) => x.id)) : new Set())} /></th>}
              <th>Detection</th><th>Machine</th><th>Engine</th><th>What the agent did</th><th>Status</th><th>Owner</th>{canEdit && <th />}</tr></thead>
            <tbody>{list.map((x) => (
              <tr key={x.id} className="click" onClick={() => onOpen(x.id)}>
                {canEdit && <td onClick={(e) => e.stopPropagation()}><input type="checkbox" checked={sel.has(x.id)} onChange={(e) => toggle(x.id, e.target.checked)} aria-label={`Select detection ${x.id}`} /></td>}
                <td><Sev s={x.severity} /> <b>{x.rule_name}</b><div className="epp-mono cs-sub">{x.file_path}</div><div className="cs-sub">#{x.id} · {when(x.timestamp)}</div></td>
                <td><b>{x.agent_name}</b></td><td><Engine e={x.engine} /></td><td><Did a={x.action} /></td><td><Status s={x.status} /></td>
                <td>{x.owner || <span className="cs-sub">unassigned</span>}</td>
                {canEdit && <td onClick={(e) => e.stopPropagation()}><button type="button" className="cs-btn cs-btn-primary ra-btn-sm" onClick={() => setMit([x])} aria-label={`Mitigate detection ${x.id}`}>Mitigate</button></td>}
              </tr>))}</tbody>
          </table></div>)}
        {d && d.count > list.length && <div className="cs-sub">{list.length} of {d.count} shown. Narrow the filters to see the rest.</div>}
      </div>
      {mit && <MitigateDialog list={mit} onClose={() => setMit(null)} onDone={(m) => { setMit(null); setMsg({ ok: m }); setSel(new Set()); load(); }} />}
      {openId && <DetectionDrawer id={openId} canEdit={canEdit} onClose={() => onOpen(null)} onChanged={load} />}
    </div>);
}
