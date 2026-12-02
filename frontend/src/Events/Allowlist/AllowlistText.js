/*
 * The whole allowlist as text (v9.3) — like the list editor's "Edit as text":
 * one entry per line (key=value; key=value), import a .txt, export, every line
 * checked as it is typed, then "Check" asks the server for the exact plan
 * (created / changed / unchanged / removed, with the bad lines) and Save
 * applies it. "Replace the whole list" removes entries that are not in the
 * text — that asks for confirmation in the page first.
 */
import React, { useEffect, useMemo, useRef, useState } from "react";
import { LuUpload, LuDownload, LuListChecks } from "react-icons/lu";

import api from "../../api/api";
import { exportText } from "../../Waf/ListEditor";
import { Q, errText, textProblems, countLines } from "./allowlistFormat";
import "../../Waf/ListEditor.css";

export default function AllowlistText({ canWrite, onCancel, onSaved }) {
  const [text, setText] = useState("");
  const [original, setOriginal] = useState(null);
  const [mode, setMode] = useState("merge");
  const [plan, setPlan] = useState(null);
  const [planFor, setPlanFor] = useState(null);
  const [busy, setBusy] = useState("load");
  const [error, setError] = useState(null);
  const [confirm, setConfirm] = useState(false);
  const fileRef = useRef(null);
  const taRef = useRef(null);

  useEffect(() => {
    let live = true;
    api.get("/events/allowlist/export", Q)
      .then((r) => { if (live) { const t = (r.data && r.data.data && r.data.data.text) || ""; setText(t); setOriginal(t); } })
      .catch((e) => live && setError(errText(e)))
      .finally(() => live && setBusy(null));
    return () => { live = false; };
  }, []);

  const bad = useMemo(() => textProblems(text), [text]);
  const n = useMemo(() => countLines(text), [text]);
  const planKey = `${mode}\n${text}`;
  const planFresh = plan && planFor === planKey;

  const check = async () => {
    setBusy("check"); setError(null);
    try {
      const r = await api.post("/events/allowlist/import", { text, mode, dry_run: true }, Q);
      setPlan(r.data && r.data.data); setPlanFor(planKey);
    } catch (e) { setError(errText(e)); } finally { setBusy(null); }
  };
  const apply = async () => {
    setBusy("save"); setError(null); setConfirm(false);
    try {
      const r = await api.post("/events/allowlist/import", { text, mode, dry_run: false }, Q);
      onSaved && onSaved(r.data && r.data.message);
    } catch (e) {
      const d = e && e.response && e.response.data && e.response.data.detail;
      if (d && d.errors) setPlan((p) => ({ ...(p || {}), errors: d.errors }));
      setError(errText(e));
    } finally { setBusy(null); }
  };
  const save = () => {
    if (planFresh && plan.delete && plan.delete.length) { setConfirm(true); return; }
    apply();
  };
  const pick = (e) => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    const r = new FileReader();
    r.onload = () => setText((t) => (t && !/\n$/.test(t) ? `${t}\n${r.result}` : `${t || ""}${r.result}`));
    r.readAsText(file);
    e.target.value = "";
  };
  const jump = (no) => {
    const ta = taRef.current;
    if (!ta) return;
    const ls = text.split("\n");
    const start = ls.slice(0, no - 1).reduce((a, l) => a + l.length + 1, 0);
    ta.focus();
    ta.setSelectionRange(start, start + (ls[no - 1] || "").length);
  };

  return (
    <section className="alw-text cs-card" aria-label="Allowlist as text">
      <div className="lt-head">
        <span className="le-label">The allowlist as text</span>
        <span className={`lt-count ${bad.length ? "lt-count-bad" : ""}`} aria-live="polite" data-testid="alw-text-count">
          {n} entr{n === 1 ? "y" : "ies"}{bad.length ? `, ${bad.length} invalid` : ""}
        </span>
        <div className="lt-tools">
          <button type="button" className="cs-btn" disabled={!canWrite} onClick={() => fileRef.current && fileRef.current.click()} title="Append the lines of a .txt file">
            <LuUpload aria-hidden="true" /> Import file</button>
          <input ref={fileRef} type="file" accept=".txt,text/plain" className="lt-file" aria-label="Allowlist import file" onChange={pick} />
          <button type="button" className="cs-btn" disabled={!text.trim()} onClick={() => exportText(text.replace(/\n$/, "").split("\n"), "events-allowlist.txt")}>
            <LuDownload aria-hidden="true" /> Export</button>
        </div>
      </div>
      <p className="cs-sub">
        One entry per line: <code>name=…; reason=…; action=mute|drop; scope=all|agents:a,b|groups:g|sites:s; rule=…; image=…; sha256=…; expires=YYYY-MM-DD</code>.
        Lists are comma-separated; a literal “;” is written <code>\;</code>; lines starting with # are comments. Entries are matched by name.
      </p>
      {busy === "load" ? <p className="cs-sub">Loading…</p> : (
        <textarea ref={taRef} className="alw-input alw-mono alw-textarea" rows={12} value={text} wrap="off" spellCheck={false}
          aria-label="Allowlist entries, one per line" disabled={!canWrite}
          onChange={(e) => { setText(e.target.value); setConfirm(false); }} />
      )}
      {bad.length > 0 && (
        <div className="lt-problems" role="region" aria-label="Problems in the text">
          <div className="lt-problems-head"><b>{bad.length} invalid line{bad.length === 1 ? "" : "s"}</b></div>
          <ul className="lt-problem-list">
            {bad.slice(0, 100).map((p) => (
              <li key={p.no} className="lt-problem lt-problem-bad">
                <button type="button" className="lt-jump" onClick={() => jump(p.no)}>line {p.no}</button> <span>— {p.error}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
      <div className="alw-row alw-wrap">
        <label className="alw-radio"><input type="radio" name="alw-mode" checked={mode === "merge"} onChange={() => setMode("merge")} disabled={!canWrite} /> Add and update (keep entries not in the text)</label>
        <label className="alw-radio"><input type="radio" name="alw-mode" checked={mode === "sync"} onChange={() => setMode("sync")} disabled={!canWrite} /> Replace the whole list (remove entries not in the text)</label>
      </div>
      {error && <div className="cs-msg cs-msg-err alw-pre" role="alert">{error}</div>}
      {planFresh && (
        <div className="cs-card alw-plan" role="status" data-testid="alw-plan">
          <b>{plan.create.length} new · {plan.update.length} changed · {plan.unchanged} unchanged{plan.delete.length ? ` · ${plan.delete.length} removed` : ""}</b>
          {plan.create.length > 0 && <p className="cs-sub">New: {plan.create.join(", ")}</p>}
          {plan.update.length > 0 && <p className="cs-sub">Changed: {plan.update.join(", ")}</p>}
          {plan.delete.length > 0 && <p className="cs-sub alw-danger-text">Removed: {plan.delete.join(", ")}</p>}
          {plan.errors.length > 0 && (
            <ul className="lt-problem-list">
              {plan.errors.map((x) => <li key={x.line} className="lt-problem lt-problem-bad"><button type="button" className="lt-jump" onClick={() => jump(x.line)}>line {x.line}</button> — {x.error}</li>)}
            </ul>
          )}
        </div>
      )}
      {confirm && (
        <div className="wv-confirm alw-confirm" role="alertdialog" aria-label="Confirm">
          <span>Remove {plan.delete.length} entr{plan.delete.length === 1 ? "y" : "ies"} that {plan.delete.length === 1 ? "is" : "are"} not in the text ({plan.delete.slice(0, 5).join(", ")}{plan.delete.length > 5 ? "…" : ""})? Their counters go with them.</span>
          <button type="button" className="cs-btn cs-btn-danger" onClick={apply}>Remove and save</button>
          <button type="button" className="cs-btn" onClick={() => setConfirm(false)}>Cancel</button>
        </div>
      )}
      <div className="alw-actions">
        <span className="cs-sub">{text === original ? "No change." : planFresh ? "Checked — Save applies exactly this plan." : "Not saved yet — Check shows what Save will do."}</span>
        <button type="button" className="cs-btn" onClick={onCancel}>Cancel</button>
        <button type="button" className="cs-btn" onClick={check} disabled={!canWrite || busy || bad.length > 0}>
          <LuListChecks aria-hidden="true" /> {busy === "check" ? "Checking…" : "Check"}</button>
        <button type="button" className="cs-btn cs-btn-primary" onClick={save}
          disabled={!canWrite || !!busy || bad.length > 0 || !planFresh || (plan && plan.errors.length > 0)}>
          {busy === "save" ? "Saving…" : "Save"}</button>
      </div>
    </section>
  );
}
