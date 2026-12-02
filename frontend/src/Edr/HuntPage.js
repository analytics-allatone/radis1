import React, { useCallback, useEffect, useMemo, useState } from "react";
import { LuPlay, LuPlus, LuSave, LuTrash2, LuX } from "react-icons/lu";

import QuarantineButton from "./QuarantineButton";
import { deleteHunt, errText, huntCatalog, runHunt, saveHunt, when } from "./edrApi";
import "./Edr.css";
import "../Console/Console.css";

/* v9.19.0 - Threat hunting: query the endpoint telemetry the agents already send. Every condition is a field + an
   operator from a fixed list, so nothing typed becomes a database query. */
const NO_VALUE = new Set(["set", "unset", "true", "false"]);
const newCond = (src) => ({ field: src.fields[0]?.name || "", op: src.fields[0]?.ops[0]?.op || "eq", value: "" });

function Row({ src, cond, onChange, onRemove }) {
  const field = src.fields.find((f) => f.name === cond.field) || src.fields[0];
  return (
    <div className="edr-cond">
      <select className="f" value={cond.field} aria-label="Field"
        onChange={(e) => { const f = src.fields.find((x) => x.name === e.target.value); onChange({ field: e.target.value, op: f.ops[0].op, value: "" }); }}>
        {src.fields.map((f) => <option key={f.name} value={f.name}>{f.label}</option>)}
      </select>
      <select className="o" value={cond.op} aria-label="Operator" onChange={(e) => onChange({ ...cond, op: e.target.value })}>
        {field.ops.map((o) => <option key={o.op} value={o.op}>{o.label}</option>)}
      </select>
      {!NO_VALUE.has(cond.op)
        ? <input className="v" value={cond.value} aria-label="Value" placeholder={cond.op === "in" ? "a, b, c" : "value"} onChange={(e) => onChange({ ...cond, value: e.target.value })} />
        : <span className="v cs-sub" />}
      <button type="button" aria-label="Remove condition" onClick={onRemove}><LuX aria-hidden="true" /></button>
    </div>);
}

export default function HuntPage() {
  const [cat, setCat] = useState(null);
  const [err, setErr] = useState("");
  const [sourceId, setSourceId] = useState("process");
  const [conds, setConds] = useState([]);
  const [match, setMatch] = useState("all");
  const [hours, setHours] = useState(24);
  const [agent, setAgent] = useState("");
  const [res, setRes] = useState(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState(null);
  const load = useCallback(() => huntCatalog().then((d) => { setCat(d); setErr(""); }).catch((e) => setErr(errText(e))), []);
  useEffect(() => { load(); }, [load]);
  const src = useMemo(() => cat?.sources.find((s) => s.id === sourceId), [cat, sourceId]);
  useEffect(() => { if (src && conds.length === 0) setConds([newCond(src)]); /* seed one row */ }, [src]); // eslint-disable-line

  if (err && !cat) return <div className="cs-page"><div className="cs-msg cs-msg-err" role="alert">{err}</div></div>;
  if (!cat) return <div className="cs-page"><div className="cs-sub" role="status">Loading…</div></div>;

  const pickSource = (id) => { setSourceId(id); const s = cat.sources.find((x) => x.id === id); setConds([newCond(s)]); setRes(null); };
  const run = async () => {
    setBusy(true); setMsg(null);
    try {
      const body = { source: sourceId, match, hours: Number(hours), agent: agent || null,
        conditions: conds.filter((c) => NO_VALUE.has(c.op) || String(c.value).trim() !== "") };
      setRes(await runHunt(body));
    } catch (e) { setMsg({ err: errText(e) }); setRes(null); }
    setBusy(false);
  };
  const loadSaved = (q) => { setSourceId(q.source); setMatch(q.match); setConds(q.conditions.length ? q.conditions : [newCond(cat.sources.find((s) => s.id === q.source))]); setRes(null); };
  const removeSaved = async (id) => { try { await deleteHunt(id); load(); } catch (e) { setMsg({ err: errText(e) }); } };

  return (
    <div className="cs-page edr-hunt">
      <header className="cs-head"><div><h1>Threat hunting</h1>
        <p className="cs-lede">Search the processes, connections, files, USB devices and sign-ins your agents report. Pick a source and add conditions.</p></div></header>

      {cat.saved.length > 0 && (
        <div className="cs-card"><h2>Saved hunts</h2>
          <div className="edr-saved">{cat.saved.map((q) => (
            <span key={q.id} className="edr-chip"><button type="button" onClick={() => loadSaved(q)} title={q.description || ""}>{q.name}</button>
              <button type="button" aria-label={`Delete ${q.name}`} onClick={() => removeSaved(q.id)}><LuTrash2 aria-hidden="true" /></button></span>))}
          </div></div>)}

      <div className="cs-card">
        <div className="as-tabs" role="tablist" aria-label="What to search">
          {cat.sources.map((s) => <button key={s.id} type="button" role="tab" aria-selected={sourceId === s.id} className={`as-tab${sourceId === s.id ? " on" : ""}`} onClick={() => pickSource(s.id)}>{s.label}</button>)}
        </div>
        <div className="edr-conds">
          {conds.map((c, i) => <Row key={i} src={src} cond={c} onChange={(n) => setConds(conds.map((x, j) => (j === i ? n : x)))} onRemove={() => setConds(conds.filter((_, j) => j !== i))} />)}
          <div className="edr-actions">
            <button type="button" className="cs-btn" onClick={() => setConds([...conds, newCond(src)])}><LuPlus aria-hidden="true" /> Add condition</button>
            {conds.length > 1 && <label className="cs-sub">match
              <select value={match} onChange={(e) => setMatch(e.target.value)} aria-label="Match" style={{ marginLeft: 6 }}><option value="all">all</option><option value="any">any</option></select></label>}
          </div>
        </div>
        <div className="edr-actions" style={{ marginTop: "var(--s3)" }}>
          <label className="cs-sub">Window <select value={hours} onChange={(e) => setHours(e.target.value)} aria-label="Window" style={{ marginLeft: 6 }}>
            {[1, 6, 24, 168, 720].map((h) => <option key={h} value={h}>{h < 24 ? `${h} h` : `${h / 24} d`}</option>)}</select></label>
          <label className="cs-sub">Machine <input type="text" value={agent} placeholder="all machines" onChange={(e) => setAgent(e.target.value)} aria-label="Machine" style={{ marginLeft: 6, minHeight: 32 }} /></label>
          <button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={run}><LuPlay aria-hidden="true" /> {busy ? "Running…" : "Run hunt"}</button>
          <SaveInline sourceId={sourceId} match={match} conds={conds} onSaved={load} onErr={(t) => setMsg({ err: t })} />
        </div>
        {msg?.err && <div className="cs-msg cs-msg-err" role="alert">{msg.err}</div>}
      </div>

      {res && (
        <div className="cs-card">
          <h2>Results <small>{res.returned} shown of {res.count} match{res.count === 1 ? "" : "es"}{res.truncated ? " (more exist - narrow the hunt)" : ""}</small></h2>
          {res.rows.length === 0 ? <div className="cs-empty">Nothing matched in this window.</div> : (
            <div className="cs-table-wrap"><table className="cs-table">
              <thead><tr>{res.columns.map((c) => <th key={c}>{c.replace(/_/g, " ")}</th>)}{sourceId === "file" && <th />}</tr></thead>
              <tbody>{res.rows.map((r) => (
                <tr key={r.id}>
                  {res.columns.map((c) => <td key={c} className={c.includes("sha") || c.includes("command") || c.includes("path") ? "edr-mono" : ""}>{c === "timestamp" ? when(r[c]) : String(r[c] ?? "—")}</td>)}
                  {sourceId === "file" && <td>{r.file_path && r.agent_name && <QuarantineButton agentName={r.agent_name} path={r.file_path} sha256={r.file_sha256} onMsg={() => {}} />}</td>}
                </tr>))}
              </tbody></table></div>)}
        </div>)}
    </div>);
}

function SaveInline({ sourceId, match, conds, onSaved, onErr }) {
  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const save = async () => {
    if (!name.trim()) return;
    setBusy(true);
    try { await saveHunt({ name: name.trim(), source: sourceId, match, conditions: conds.filter((c) => NO_VALUE.has(c.op) || String(c.value).trim() !== "") }); setOpen(false); setName(""); onSaved(); }
    catch (e) { onErr(errText(e)); }
    setBusy(false);
  };
  if (!open) return <button type="button" className="cs-btn" onClick={() => setOpen(true)}><LuSave aria-hidden="true" /> Save hunt</button>;
  return (
    <span className="edr-actions">
      <input type="text" value={name} placeholder="name this hunt" aria-label="Hunt name" onChange={(e) => setName(e.target.value)} style={{ minHeight: 32, minWidth: 0 }} onKeyDown={(e) => { if (e.key === "Enter") save(); }} />
      <button type="button" className="cs-btn cs-btn-primary" disabled={busy || !name.trim()} onClick={save}>Save</button>
      <button type="button" className="cs-btn" onClick={() => setOpen(false)}>Cancel</button>
    </span>);
}
