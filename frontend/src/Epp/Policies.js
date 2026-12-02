import React, { useCallback, useEffect, useMemo, useState } from "react";

import { Dialog, Msg } from "./bits";
import { auditPreview, createPolicy, deletePolicy, errText, MODE_LABEL, policies, policyVersions, restoreVersion, savePolicy, when } from "./eppApi";

/* v9.20.0 - Policies: what the agents of a group check and may do by themselves. Off / Audit (report only) / Protect.
   Nothing is sent before Save; a change that lets the agents act asks first. */
const MODE_HINT = { off: "Nothing is scanned, nothing is done.", audit: "Everything is watched and reported. Nothing is ever stopped, moved or isolated.", protect: "The agents act as set below." };
const RANK = { detect: 0, kill: 1, kill_isolate: 2 };
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const body = (p) => ({ name: p.name, description: p.description || null, mode: p.mode, settings: p.settings, group_ids: p.group_ids });

function Num({ value, onChange, min, max, label, disabled }) {
  return <input type="number" value={value} min={min} max={max} disabled={disabled} aria-label={label} style={{ width: 84 }}
    onChange={(e) => onChange(e.target.value === "" ? "" : Number(e.target.value))} />;
}

export default function Policies({ onMsg }) {
  const [d, setD] = useState(null);
  const [cur, setCur] = useState(null);          // id of the policy shown
  const [draft, setDraft] = useState(null);
  const [tab, setTab] = useState("scan");
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState(false);
  const [dlg, setDlg] = useState(null);          // {kind: "confirm" | "new" | "history" | "delete", ...}
  const load = useCallback((pick) => policies().then((x) => { setD(x); const id = pick ?? cur ?? x.policies[0]?.id; setCur(id); setDraft(null); return x; })
    .catch((e) => setMsg({ err: errText(e) })), [cur]);
  useEffect(() => { load(); }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const saved = useMemo(() => d?.policies.find((p) => p.id === cur) || null, [d, cur]);
  if (!d || !saved) return <div className="epp-pane"><Msg m={msg} />{!msg && <div className="cs-sub" role="status">Loading…</div>}</div>;
  const p = draft || saved, dirty = !!draft && !same(body(draft), body(saved)), can = d.can_edit;
  const set = (sect, k, v) => setDraft({ ...p, settings: { ...p.settings, [sect]: { ...p.settings[sect], [k]: v } } });
  const top = (k, v) => setDraft({ ...p, [k]: v });
  const s = p.settings, audit = p.mode === "audit", off = p.mode === "off";
  const lock = !can || off;

  const doSave = async () => {
    setBusy(true); setMsg(null);
    try { const r = await savePolicy(saved.id, body(p)); setDlg(null); await load(saved.id); setMsg({ ok: r.message }); onMsg && onMsg(); }
    catch (e) { setDlg(null); setMsg({ err: errText(e) }); }
    setBusy(false);
  };
  const stronger = () => p.mode === "protect" && (saved.mode !== "protect"
    || (s.ransomware.enabled && RANK[s.ransomware.action] > (saved.settings.ransomware.enabled ? RANK[saved.settings.ransomware.action] : 0))
    || (s.scan.enabled && s.scan.action === "quarantine" && !(saved.settings.scan.enabled && saved.settings.scan.action === "quarantine")));
  const save = async () => {
    if (!stronger()) return doSave();
    let pre = null;
    try { pre = await auditPreview(saved.id); } catch { /* the confirm still shows without the numbers */ }
    setDlg({ kind: "confirm", pre });
  };
  const groupsFree = d.groups.filter((g) => p.group_ids.includes(g.id) || !d.policies.some((o) => o.id !== p.id && o.group_ids.includes(g.id)));

  const panes = {
    scan: <>
      <div className="epp-set"><input type="checkbox" className="epp-sw" checked={s.scan.enabled} disabled={lock} onChange={(e) => set("scan", "enabled", e.target.checked)} aria-label="Check files as they are created or changed" />
        <div><b>Check files as they are created or changed</b><p>Against the hash blocklist, pattern rules and YARA rules.</p></div></div>
      <div className="epp-set"><div><b>When a rule matches</b><p>{audit ? "In Audit mode every finding is only reported." : "Quarantine moves the file into the agent's vault; it can be restored from Blocking → Containment."}</p></div>
        <select value={audit ? "detect" : s.scan.action} disabled={lock || audit || !s.scan.enabled} onChange={(e) => set("scan", "action", e.target.value)} aria-label="When a rule matches">
          <option value="detect">Report only</option><option value="quarantine">Quarantine the file</option></select></div>
      <div className="epp-set"><div><b>Largest file to check</b><p>Bigger files are skipped.</p></div>
        <span className="epp-row"><Num value={s.scan.max_mb} min={1} max={512} disabled={lock} label="Largest file in MB" onChange={(v) => set("scan", "max_mb", v)} /> MB</span></div>
      <div className="epp-set"><input type="checkbox" className="epp-sw" checked={s.heuristic.enabled} disabled={lock} onChange={(e) => set("heuristic", "enabled", e.target.checked)} aria-label="Static heuristics" />
        <div><b>Static heuristics (advisory)</b><p>A score with its reasons: packers, injection APIs, encoded scripts, double extensions. It is not a trained ML model and never quarantines by itself.</p></div>
        <span className="epp-row">from score <Num value={s.heuristic.threshold} min={10} max={100} disabled={lock || !s.heuristic.enabled} label="Heuristic threshold" onChange={(v) => set("heuristic", "threshold", v)} /></span></div></>,
    ransom: <>
      <div className="epp-set"><input type="checkbox" className="epp-sw" checked={s.ransomware.enabled} disabled={lock} onChange={(e) => set("ransomware", "enabled", e.target.checked)} aria-label="Watch for ransomware behaviour" />
        <div><b>Watch for ransomware behaviour</b><p>Many files renamed to one unusual extension, files that no longer match their type, ransom notes in several folders, shadow copies deleted.</p></div></div>
      <div className="epp-set"><div><b>When it is seen</b><p>{audit ? "In Audit mode it is only reported." : "Only a process that holds the affected files open is killed. The agent, the operating system and critical programs are never killed."}</p></div>
        <select value={audit ? "detect" : s.ransomware.action} disabled={lock || audit || !s.ransomware.enabled} onChange={(e) => set("ransomware", "action", e.target.value)} aria-label="When ransomware behaviour is seen">
          <option value="detect">Report only</option><option value="kill">Kill the process</option><option value="kill_isolate">Kill and isolate the machine</option></select></div>
      <div className="epp-set"><div><b>Sensitivity</b><p>How many files within how many seconds.</p></div>
        <span className="epp-row"><Num value={s.ransomware.files} min={5} max={5000} disabled={lock} label="Files" onChange={(v) => set("ransomware", "files", v)} /> files in
          <Num value={s.ransomware.seconds} min={5} max={600} disabled={lock} label="Seconds" onChange={(v) => set("ransomware", "seconds", v)} /> s</span></div>
      <div className="epp-set"><input type="checkbox" className="epp-sw" checked={s.ransomware.canaries} disabled={lock || !s.ransomware.enabled} onChange={(e) => set("ransomware", "canaries", e.target.checked)} aria-label="Guard files" />
        <div><b>Guard files</b><p>A hidden file <span className="epp-mono">.radis-guard.docx</span> in each user's Documents folder. Any change to it is the strongest ransomware signal. It adds one file to user folders.</p></div></div>
      {s.ransomware.action === "kill_isolate" && !audit && <div className="epp-set"><div><b>Release an isolated machine by itself after</b><p>So a wrong isolation heals on its own.</p></div>
        <select value={s.ransomware.isolate_minutes} disabled={lock} onChange={(e) => set("ransomware", "isolate_minutes", Number(e.target.value))} aria-label="Release after">
          <option value={60}>1 hour</option><option value={240}>4 hours</option><option value={1440}>24 hours</option></select></div>}</>,
    scope: <>
      <div className="epp-set"><div><b>Name</b></div><input type="text" value={p.name} maxLength={120} disabled={!can || saved.is_default} onChange={(e) => top("name", e.target.value)} aria-label="Policy name" /></div>
      {saved.is_default
        ? <div className="epp-set"><div><b>Applies to</b><p>Every machine whose group has no policy of its own.</p></div></div>
        : <div className="epp-set"><div><b>Applies to these groups</b><p>A group can be in one policy. Groups are made under Groups.</p>
            <div className="epp-row" style={{ marginTop: 8 }}>{groupsFree.length === 0 && <span className="cs-sub">No free group.</span>}
              {groupsFree.map((g) => <label key={g.id} className="as-toggle"><input type="checkbox" disabled={!can} checked={p.group_ids.includes(g.id)}
                onChange={(e) => top("group_ids", e.target.checked ? [...p.group_ids, g.id].sort((a, b) => a - b) : p.group_ids.filter((x) => x !== g.id))} />{g.name} <span className="cs-sub">({g.machines})</span></label>)}</div></div></div>}
      <div className="epp-set"><div><b>Version history</b><p>Every saved version is kept with who changed what. Any version can be put back.</p></div>
        <button type="button" className="cs-btn ra-btn-sm" onClick={async () => { try { setDlg({ kind: "history", versions: (await policyVersions(saved.id)).versions }); } catch (e) { setMsg({ err: errText(e) }); } }}>Show versions</button></div>
      {!saved.is_default && can && <div className="epp-set"><div><b>Delete this policy</b><p>Its machines use the Default policy afterwards.</p></div>
        <button type="button" className="cs-btn cs-btn-danger ra-btn-sm" onClick={() => setDlg({ kind: "delete" })}>Delete…</button></div>}</>,
  };

  return (
    <div className="epp-pane">
      <Msg m={msg} />
      <div className="epp-row"><span className="cs-sub">A policy says what the agents check and what they may do by themselves. Each group of machines can have one; the rest use Default.</span>
        {can && <button type="button" className="cs-btn epp-push" onClick={() => setDlg({ kind: "new", name: "", from: saved.id, groups: [] })}>New policy</button>}</div>
      <div className="epp-pols">{d.policies.map((x) => (
        <button key={x.id} type="button" className="epp-pol" aria-pressed={x.id === cur} onClick={() => { if (!dirty) { setCur(x.id); setDraft(null); setMsg(null); } else setMsg({ err: "Save or cancel your changes first." }); }}>
          <div className="epp-row"><b style={{ fontSize: 15 }}>{x.name}</b><span className={`epp-b ${x.mode === "protect" ? "ok" : x.mode === "audit" ? "medium" : "n"} epp-push`}>{MODE_LABEL[x.mode]}</span></div>
          <span className="cs-sub">{x.is_default ? "Every machine without another policy" : (x.group_ids.map((g) => d.groups.find((y) => y.id === g)?.name).filter(Boolean).join(", ") || "no group yet")}</span>
          <span className="cs-sub"><b style={{ color: "var(--text)" }}>{x.machines}</b> machine{x.machines === 1 ? "" : "s"} · version {x.version}</span></button>))}</div>
      <div className="cs-card">
        <div className="epp-row"><h2>{p.name}</h2>
          <span className="epp-push epp-row"><span className="cs-sub">Mode</span>
            <div className="epp-seg" role="group" aria-label="Mode">{["off", "audit", "protect"].map((m) => <button key={m} type="button" aria-pressed={p.mode === m} disabled={!can} onClick={() => top("mode", m)}>{MODE_LABEL[m]}</button>)}</div></span></div>
        <div className="cs-sub" data-testid="mode-hint">{MODE_HINT[p.mode]}</div>
        <div className="as-tabs" role="tablist" aria-label="Policy sections">{[["scan", "File scanning"], ["ransom", "Ransomware"], ["scope", "Machines & history"]].map(([k, l]) =>
          <button key={k} type="button" role="tab" aria-selected={tab === k} className={`as-tab${tab === k ? " on" : ""}`} onClick={() => setTab(k)}>{l}</button>)}</div>
        <div>{panes[tab]}</div>
      </div>
      {can && <div className="epp-bar"><span className="cs-sub">{dirty ? "You have changes that are not saved. Nothing is sent to the agents until you save." : `Version ${saved.version} · saved${saved.updated_by ? ` by ${saved.updated_by}` : ""} · ${saved.machines} machine${saved.machines === 1 ? "" : "s"}`}</span>
        <span className="epp-push epp-row"><button type="button" className="cs-btn" disabled={!dirty || busy} onClick={() => { setDraft(null); setMsg(null); }}>Cancel</button>
          <button type="button" className="cs-btn cs-btn-primary" disabled={!dirty || busy} onClick={save}>{busy ? "Saving…" : "Save and send to agents"}</button></span></div>}

      {dlg?.kind === "confirm" && <Dialog title="Let the agents act by themselves?" onClose={() => setDlg(null)}>
        <div className="epp-warn">With this policy the agents on <b>{saved.machines} machine{saved.machines === 1 ? "" : "s"}</b> {s.scan.enabled && s.scan.action === "quarantine" ? "quarantine files" : "report files"} and
          {" "}{!s.ransomware.enabled ? "do not watch for ransomware" : { detect: "only report ransomware behaviour", kill: "kill the suspected process", kill_isolate: "kill the suspected process and isolate the machine" }[s.ransomware.action]}, without asking anyone.</div>
        {dlg.pre && <p className="cs-sub" style={{ margin: 0 }}>In the last {dlg.pre.days} days this policy only reported <b>{dlg.pre.would_have_acted}</b> detection{dlg.pre.would_have_acted === 1 ? "" : "s"} it would have acted on
          {dlg.pre.would_have_acted ? <>; <b>{dlg.pre.false_positives}</b> of them {dlg.pre.false_positives === 1 ? "was" : "were"} marked as false positive</> : null}.
          {saved.mode === "off" && " It was switched off, so there is no history yet: consider Audit mode first."}</p>}
        <div className="epp-row"><button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={doSave}>Yes, save and send</button><button type="button" className="cs-btn" onClick={() => setDlg(null)}>Cancel</button></div>
      </Dialog>}
      {dlg?.kind === "history" && <Dialog title={`Versions of "${saved.name}"`} onClose={() => setDlg(null)}>
        <div className="cs-table-wrap"><table className="cs-table" style={{ minWidth: 0 }}><tbody>{dlg.versions.map((v, i) => (
          <tr key={v.version}><td><b>v{v.version}</b></td><td>{when(v.changed_at)}<div className="cs-sub">{v.changed_by}</div></td><td>{v.summary}<div className="cs-sub">mode {MODE_LABEL[v.mode]}</div></td>
            <td>{i === 0 ? <span className="epp-b ok">current</span> : can && <button type="button" className="cs-btn ra-btn-sm" disabled={busy} aria-label={`Put version ${v.version} back`}
              onClick={async () => { setBusy(true); try { const r = await restoreVersion(saved.id, v.version); setDlg(null); await load(saved.id); setMsg({ ok: r.message }); } catch (e) { setDlg(null); setMsg({ err: errText(e) }); } setBusy(false); }}>Put back</button>}</td></tr>))}</tbody></table></div>
        <div className="epp-row"><button type="button" className="cs-btn" onClick={() => setDlg(null)}>Close</button></div></Dialog>}
      {dlg?.kind === "delete" && <Dialog title={`Delete "${saved.name}"?`} onClose={() => setDlg(null)}>
        <div className="epp-warn">Its {saved.machines} machine{saved.machines === 1 ? "" : "s"} will use the Default policy (mode {MODE_LABEL[d.policies.find((x) => x.is_default)?.mode]}). Exclusions of this policy are removed.</div>
        <div className="epp-row"><button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={async () => { setBusy(true); try { const r = await deletePolicy(saved.id); setDlg(null); setCur(null); const x = await policies(); setD(x); setCur(x.policies[0].id); setDraft(null); setMsg({ ok: r.message }); } catch (e) { setDlg(null); setMsg({ err: errText(e) }); } setBusy(false); }}>Delete the policy</button>
          <button type="button" className="cs-btn" onClick={() => setDlg(null)}>Cancel</button></div></Dialog>}
      {dlg?.kind === "new" && <Dialog title="New policy" onClose={() => setDlg(null)}>
        <label className="epp-field">Name<input type="text" value={dlg.name} maxLength={120} onChange={(e) => setDlg({ ...dlg, name: e.target.value })} aria-label="New policy name" /></label>
        <label className="epp-field">Start from the settings of<select value={dlg.from} onChange={(e) => setDlg({ ...dlg, from: Number(e.target.value) })} aria-label="Start from">{d.policies.map((x) => <option key={x.id} value={x.id}>{x.name}</option>)}</select></label>
        <div className="epp-field">Applies to these groups
          <div className="epp-row">{d.groups.filter((g) => !d.policies.some((o) => o.group_ids.includes(g.id))).map((g) => <label key={g.id} className="as-toggle"><input type="checkbox" checked={dlg.groups.includes(g.id)}
            onChange={(e) => setDlg({ ...dlg, groups: e.target.checked ? [...dlg.groups, g.id] : dlg.groups.filter((x) => x !== g.id) })} />{g.name} ({g.machines})</label>)}
            {d.groups.filter((g) => !d.policies.some((o) => o.group_ids.includes(g.id))).length === 0 && <span className="cs-sub">Every group already has a policy, or there is no group yet (create one under Groups).</span>}</div></div>
        <p className="cs-sub" style={{ margin: 0 }}>A new policy starts in Audit mode: it reports and does nothing else.</p>
        {dlg.err && <div className="cs-msg cs-msg-err" role="alert">{dlg.err}</div>}
        <div className="epp-row"><button type="button" className="cs-btn cs-btn-primary" disabled={busy || !dlg.name.trim()} onClick={async () => {
          setBusy(true);
          try { const src = d.policies.find((x) => x.id === dlg.from); const r = await createPolicy({ name: dlg.name.trim(), mode: "audit", settings: src.settings, group_ids: dlg.groups }); setDlg(null); await load(r.data.id); setMsg({ ok: r.message }); }
          catch (e) { setDlg({ ...dlg, err: errText(e) }); }
          setBusy(false); }}>Create</button><button type="button" className="cs-btn" onClick={() => setDlg(null)}>Cancel</button></div></Dialog>}
    </div>);
}
