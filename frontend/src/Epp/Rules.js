import React, { useCallback, useEffect, useState } from "react";

import { Dialog, Msg, Sev } from "./bits";
import { addHashes, createRule, deleteHash, deleteRule, errText, hashes, importYara, rules, saveRule, testRule, when } from "./eppApi";

/* v9.20.0 - Rules & blocklist: pattern rules (every agent), YARA rules (agents with YARA), the hash blocklist. */
const SEVS = [[3, "medium"], [4, "high"], [5, "critical"]];
const NEW = { pattern: '{ "strings": [ {"text": ""} ],\n  "condition": "any", "nocase": true }', yara: 'rule My_Rule {\n  strings:\n    $a = "text to find"\n  condition:\n    $a\n}' };

function RuleDialog({ rule, canEdit, onClose, onSaved }) {
  const [f, setF] = useState(rule ? { name: rule.name, kind: rule.kind, severity: rule.severity, body: rule.body, enabled: rule.enabled } : { name: "", kind: "pattern", severity: 4, body: NEW.pattern, enabled: true });
  const [sample, setSample] = useState("");
  const [fileName, setFileName] = useState("");
  const [t, setT] = useState(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const ro = !canEdit || (rule && rule.builtin);
  const test = async () => { setErr(""); try { setT(await testRule({ kind: f.kind, body: f.body, sample, file_name: fileName })); } catch (e) { setErr(errText(e)); } };
  const save = async () => {
    setBusy(true); setErr("");
    try { const r = rule ? await saveRule(rule.id, f) : await createRule(f); onSaved(r.message); } catch (e) { setErr(errText(e)); }
    setBusy(false);
  };
  return (
    <Dialog title={rule ? rule.name : "Add a rule"} onClose={onClose} wide>
      <div className="epp-row">
        <label className="epp-field">Name<input type="text" value={f.name} maxLength={200} disabled={ro} onChange={(e) => setF({ ...f, name: e.target.value })} aria-label="Rule name" /></label>
        <label className="epp-field" style={{ flex: "0 1 160px" }}>Kind<select value={f.kind} disabled={!!rule} onChange={(e) => { setF({ ...f, kind: e.target.value, body: NEW[e.target.value] }); setT(null); }} aria-label="Kind">
          <option value="pattern">Pattern rule</option><option value="yara">YARA rule</option></select></label>
        <label className="epp-field" style={{ flex: "0 1 140px" }}>Severity<select value={f.severity} disabled={!canEdit} onChange={(e) => setF({ ...f, severity: Number(e.target.value) })} aria-label="Severity">
          {SEVS.map(([n, l]) => <option key={n} value={n}>{l[0].toUpperCase() + l.slice(1)}</option>)}</select></label>
      </div>
      <label className="epp-field">Rule{rule?.builtin && " (built-in: its text cannot be changed; you can switch it off or change its severity)"}
        <textarea value={f.body} readOnly={ro} onChange={(e) => { setF({ ...f, body: e.target.value }); setT(null); }} aria-label="Rule text" spellCheck={false} /></label>
      {f.kind === "pattern" && <div className="cs-sub">strings: <span className="epp-mono">{'{"text": …}'}</span>, <span className="epp-mono">{'{"hex": "4d5a90"}'}</span> or <span className="epp-mono">{'{"regex": …}'}</span> · condition: "any", "all" or a number · optional "nocase" and "extensions": [".ps1"]</div>}
      <div className="epp-row">
        <label className="epp-field">Try it on a sample (paste text)<textarea value={sample} onChange={(e) => setSample(e.target.value)} style={{ minHeight: 64 }} aria-label="Sample" spellCheck={false} /></label>
        <label className="epp-field" style={{ flex: "0 1 180px" }}>Sample's file name (optional)<input type="text" value={fileName} placeholder="invoice.ps1" onChange={(e) => setFileName(e.target.value)} aria-label="Sample file name" /></label>
      </div>
      {t && (t.valid === false ? <div className="cs-msg cs-msg-err" role="alert" data-testid="rule-test">Not valid: {t.error}</div>
        : <div className={`cs-msg ${t.matched ? "cs-msg-ok" : ""}`} role="status" data-testid="rule-test" style={t.matched ? undefined : { background: "var(--sunken)" }}>
            The rule is valid. {t.matched == null ? t.note : t.matched ? <>It <b>matches</b> the sample{t.strings_total ? ` (${t.strings_found} of ${t.strings_total} strings found)` : ""}.</>
              : <>It does <b>not</b> match the sample{t.strings_total ? ` (${t.strings_found} of ${t.strings_total} strings found)` : ""}.{t.note ? ` ${t.note}` : ""}</>}</div>)}
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      <div className="epp-row"><button type="button" className="cs-btn" onClick={test}>Check and test</button>
        <span className="epp-push epp-row"><button type="button" className="cs-btn" onClick={onClose}>{canEdit ? "Cancel" : "Close"}</button>
          {canEdit && <button type="button" className="cs-btn cs-btn-primary" disabled={busy || !f.name.trim()} onClick={save}>{busy ? "Saving…" : "Save"}</button>}</span></div>
    </Dialog>);
}

function ImportDialog({ onClose, onDone }) {
  const [text, setText] = useState("");
  const [name, setName] = useState("rules.yar");
  const [pre, setPre] = useState(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const read = (file) => { if (!file) return; setName(file.name); const r = new FileReader(); r.onload = () => { setText(String(r.result || "")); setPre(null); }; r.readAsText(file); };
  const run = async (dry) => {
    setBusy(true); setErr("");
    try { const r = await importYara({ text, file_name: name, dry_run: dry }); if (dry) setPre(r.data); else onDone(r.message); } catch (e) { setErr(errText(e)); }
    setBusy(false);
  };
  return (
    <Dialog title="Import a YARA file" onClose={onClose} wide>
      <p className="cs-sub" style={{ margin: 0 }}>Every rule is checked on its own. Valid rules are imported switched <b>off</b>, so you can enable them one by one.</p>
      <div className="epp-row"><input type="file" accept=".yar,.yara,.txt" onChange={(e) => read(e.target.files?.[0])} aria-label="YARA file" /></div>
      <label className="epp-field">or paste the rules<textarea value={text} onChange={(e) => { setText(e.target.value); setPre(null); }} aria-label="YARA text" spellCheck={false} /></label>
      {pre && <div className="epp-info" data-testid="import-preview"><b>{pre.valid.length}</b> rule{pre.valid.length === 1 ? "" : "s"} can be imported{pre.existing.length ? `, ${pre.existing.length} exist already` : ""}{pre.errors.length ? `, ${pre.errors.length} with errors` : ""}.
        {pre.checked_by === "agents" && " YARA is not installed on the RADIS server, so the syntax is checked by the agents when they receive the rules."}
        {pre.errors.slice(0, 8).map((e) => <div key={e.name} className="epp-mono">{e.name}: {e.error}</div>)}</div>}
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      <div className="epp-row">{!pre ? <button type="button" className="cs-btn cs-btn-primary" disabled={busy || !text.trim()} onClick={() => run(true)}>Check the file</button>
        : <button type="button" className="cs-btn cs-btn-primary" disabled={busy || pre.valid.length === 0} onClick={() => run(false)}>Import {pre.valid.length} rule{pre.valid.length === 1 ? "" : "s"}</button>}
        <button type="button" className="cs-btn" onClick={onClose}>Cancel</button></div>
    </Dialog>);
}

export default function Rules() {
  const [tab, setTab] = useState("rules");
  const [r, setR] = useState(null);
  const [h, setH] = useState(null);
  const [msg, setMsg] = useState(null);
  const [dlg, setDlg] = useState(null);
  const [hashText, setHashText] = useState("");
  const [confirm, setConfirm] = useState(null);
  const load = useCallback(() => Promise.all([rules(), hashes()]).then(([a, b]) => { setR(a); setH(b); }).catch((e) => setMsg({ err: errText(e) })), []);
  useEffect(() => { load(); }, [load]);
  if (!r || !h) return <div className="epp-pane"><Msg m={msg} />{!msg && <div className="cs-sub" role="status">Loading…</div>}</div>;
  const can = r.can_edit;
  const act = async (fn, okText) => { try { const x = await fn(); setMsg({ ok: okText || x.message }); setConfirm(null); load(); } catch (e) { setMsg({ err: errText(e) }); } };
  const addH = () => act(async () => { const x = await addHashes({ hashes: hashText.split(/\r?\n/).map((l) => l.trim()).filter(Boolean) }); setHashText(""); return x; });
  return (
    <div className="epp-pane">
      <Msg m={msg} />
      <div className="cs-card">
        <div className="epp-row"><div className="as-tabs" role="tablist" aria-label="Rules or blocklist" style={{ flex: 1 }}>
          <button type="button" role="tab" aria-selected={tab === "rules"} className={`as-tab${tab === "rules" ? " on" : ""}`} onClick={() => setTab("rules")}>Rules ({r.rules.length})</button>
          <button type="button" role="tab" aria-selected={tab === "hashes"} className={`as-tab${tab === "hashes" ? " on" : ""}`} onClick={() => setTab("hashes")}>Hash blocklist ({h.hashes.length})</button></div>
          {can && tab === "rules" && <><button type="button" className="cs-btn" onClick={() => setDlg({ kind: "import" })}>Import YARA file</button>
            <button type="button" className="cs-btn cs-btn-primary" onClick={() => setDlg({ kind: "rule", rule: null })}>Add a rule</button></>}</div>
        {tab === "rules" && <>
          <div className="cs-table-wrap"><table className="cs-table">
            <thead><tr><th>Rule</th><th>Kind</th><th>Severity</th><th>Hits · 30 d</th><th>False positives</th><th>On</th><th /></tr></thead>
            <tbody>{r.rules.map((x) => (
              <tr key={x.id}><td><b>{x.name}</b><div className="cs-sub">{x.source}{x.created_by && !x.builtin ? ` · ${x.created_by}` : ""}</div></td>
                <td><span className="epp-b a">{x.kind === "yara" ? "YARA" : "Pattern"}</span></td><td><Sev s={{ 5: "critical", 4: "high", 3: "medium", 2: "low", 1: "info" }[x.severity]} /></td>
                <td>{x.hits}</td><td>{x.false_positives ? <span className={`epp-b ${x.false_positives * 2 > x.hits ? "critical" : "medium"}`}>{x.false_positives} of {x.hits}</span> : <span className="cs-sub">none</span>}</td>
                <td><input type="checkbox" className="epp-sw" checked={x.enabled} disabled={!can} aria-label={`Enable ${x.name}`}
                  onChange={(e) => act(() => saveRule(x.id, { name: x.name, kind: x.kind, severity: x.severity, body: x.body, enabled: e.target.checked }), `${x.name} switched ${e.target.checked ? "on" : "off"}.`)} /></td>
                <td><span className="epp-row"><button type="button" className="cs-btn ra-btn-sm" onClick={() => setDlg({ kind: "rule", rule: x })} aria-label={`Open ${x.name}`}>Open</button>
                  {can && !x.builtin && (confirm === `r${x.id}`
                    ? <><button type="button" className="cs-btn cs-btn-danger ra-btn-sm" onClick={() => act(() => deleteRule(x.id))}>Apply delete</button><button type="button" className="cs-btn ra-btn-sm" onClick={() => setConfirm(null)}>Cancel</button></>
                    : <button type="button" className="cs-btn ra-btn-sm" onClick={() => setConfirm(`r${x.id}`)} aria-label={`Delete ${x.name}`}>Delete</button>)}</span></td></tr>))}</tbody>
          </table></div>
          <p className="cs-sub" style={{ margin: 0 }}>RADIS ships a few starter rules, not a commercial signature feed. Add your own rules or import YARA rules from a source you trust.
            {!r.yara_on_server && " YARA is not installed on the RADIS server: YARA rules are checked by the agents when they receive them."}</p></>}
        {tab === "hashes" && <>
          {h.hashes.length === 0 ? <div className="cs-empty">No hash on your blocklist yet.</div> : (
            <div className="cs-table-wrap"><table className="cs-table">
              <thead><tr><th>SHA-256</th><th>Name</th><th>Added</th><th>From</th><th /></tr></thead>
              <tbody>{h.hashes.map((x) => (
                <tr key={x.id}><td className="epp-mono">{x.sha256}</td><td>{x.name || "—"}</td><td>{when(x.added_at)}<div className="cs-sub">{x.added_by}</div></td><td><span className="epp-b n">{x.source}</span></td>
                  <td>{can && (confirm === `h${x.id}`
                    ? <span className="epp-row"><button type="button" className="cs-btn cs-btn-danger ra-btn-sm" onClick={() => act(() => deleteHash(x.id))}>Apply remove</button><button type="button" className="cs-btn ra-btn-sm" onClick={() => setConfirm(null)}>Cancel</button></span>
                    : <button type="button" className="cs-btn ra-btn-sm" onClick={() => setConfirm(`h${x.id}`)} aria-label={`Remove ${x.sha256}`}>Remove</button>)}</td></tr>))}</tbody>
            </table></div>)}
          <div className="cs-sub">{h.from_feeds > 0 ? `${h.from_feeds} malicious file hash${h.from_feeds === 1 ? "" : "es"} of your threat-intelligence feeds are sent to the agents as well.` : "No malicious file hash comes from the threat-intelligence feeds at the moment."}</div>
          {can && <><label className="epp-field">Add hashes: one SHA-256 per line; "hash,name" is accepted
            <textarea className="epp-mono" value={hashText} onChange={(e) => setHashText(e.target.value)} style={{ minHeight: 80, border: "1px solid var(--border-strong)", borderRadius: 8, padding: 8, background: "var(--surface)", color: "var(--text)" }} aria-label="Hashes to add" spellCheck={false} /></label>
            <div className="epp-row"><button type="button" className="cs-btn cs-btn-primary" disabled={!hashText.trim()} onClick={addH}>Add to the blocklist</button>
              {hashText && <button type="button" className="cs-btn" onClick={() => setHashText("")}>Cancel</button>}</div></>}
        </>}
      </div>
      {dlg?.kind === "rule" && <RuleDialog rule={dlg.rule} canEdit={can} onClose={() => setDlg(null)} onSaved={(m) => { setDlg(null); setMsg({ ok: m }); load(); }} />}
      {dlg?.kind === "import" && <ImportDialog onClose={() => setDlg(null)} onDone={(m) => { setDlg(null); setMsg({ ok: m }); load(); }} />}
    </div>);
}
