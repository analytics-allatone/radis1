import React, { useCallback, useEffect, useRef, useState } from "react";

import { Dialog, Msg } from "./bits";
import {
  audience as loadAudience, audiences as loadAudiences, createAudience, deleteAudience, directories as loadDirectories,
  errText, fmtWhen, syncAudience, uploadRecipients,
} from "./phishApi";

/* v9.21.0 - Audiences: reusable lists of your own people. Every import refuses external addresses. */
export default function Audiences({ canEdit }) {
  const [rows, setRows] = useState(null);
  const [msg, setMsg] = useState(null);
  const [creating, setCreating] = useState(false);
  const [open, setOpen] = useState(null);         // opened audience detail
  const [ask, setAsk] = useState(null);           // the audience about to be deleted
  const [syncing, setSyncing] = useState(0);
  const sync = (a) => {
    setSyncing(a.id); setMsg(null);
    syncAudience(a.id).then((r) => { setMsg({ ok: r.message }); load(); }).catch((e) => { setMsg({ err: errText(e) }); load(); }).finally(() => setSyncing(0));
  };

  const load = useCallback(() => loadAudiences().then((d) => setRows(d.audiences || [])).catch((e) => setMsg({ err: errText(e) })), []);
  useEffect(() => { load(); }, [load]);

  if (open) return <AudienceDetail id={open} canEdit={canEdit} onBack={() => { setOpen(null); load(); }} />;
  return (
    <div className="ph-pane">
      <div className="ph-row"><h2 style={{ margin: 0 }}>Audiences</h2>
        {canEdit && <button type="button" className="cs-btn cs-btn-primary ph-push" onClick={() => setCreating(true)}>＋ New audience</button>}</div>
      <p className="ph-lede cs-sub">A list of your own people, built from an Excel/CSV upload or kept in step with your Microsoft 365 directory. An address outside your verified domains is rejected on import, so an audience can never hold an outsider.</p>
      <Msg m={msg} />
      {rows === null ? <div className="cs-sub" role="status">Loading…</div>
        : rows.length === 0 ? <div className="cs-empty">No audience yet.</div>
          : <div className="ph-list">{rows.map((a) => (
            <div className="ph-lrow" key={a.id}>
              <div className="ic" aria-hidden="true">{a.source === "entra" ? "🔄" : a.source === "domain" ? "🌐" : a.source === "group" ? "👥" : "📊"}</div>
              <div className="meta"><h3>{a.name} {a.source === "entra" && <span className="ph-b a">Microsoft 365</span>}</h3>
                {a.source === "entra"
                  ? <><p>{a.directory_filter ? `Department ${a.directory_filter}` : "Everyone in the directory"} · {a.auto_sync ? "synced every day" : "synced by hand"}</p>
                    {a.last_sync_at ? (a.last_sync_ok ? <p>Last sync {fmtWhen(a.last_sync_at)}: {a.last_sync_note}</p>
                      : <div className="ph-err-line" role="alert">The last sync failed ({fmtWhen(a.last_sync_at)}): {a.last_sync_note}</div>)
                      : <p>Not synced yet — press Sync now to bring the people in.</p>}</>
                  : <p>{a.source}{a.domain ? ` · ${a.domain}` : ""}{a.note ? ` · ${a.note}` : ""}</p>}</div>
              <div className="nums"><div><b>{a.count}</b><span>People</span></div></div>
              <div style={{ display: "flex", gap: 7 }}>
                <button type="button" className="cs-btn ra-btn-sm" onClick={() => setOpen(a.id)}>Open</button>
                {canEdit && a.source === "entra" && <button type="button" className="cs-btn ra-btn-sm" disabled={syncing === a.id} onClick={() => sync(a)}>{syncing === a.id ? "Syncing…" : "Sync now"}</button>}
                {canEdit && <button type="button" className="cs-btn cs-btn-danger ra-btn-sm" onClick={() => setAsk(a)}>Delete</button>}
              </div>
            </div>))}</div>}
      {creating && <CreateAudience onClose={() => setCreating(false)} onDone={(r) => {
        setCreating(false); load();
        if (r?.data?.source === "entra") sync(r.data); else setMsg({ ok: "Audience created — open it to import people." });
      }} />}
      {ask && (
        <Dialog title={`Delete “${ask.name}”?`} onClose={() => setAsk(null)}>
          <p>The list of {ask.count} {ask.count === 1 ? "person" : "people"} is removed. Campaigns that were already sent keep their results.</p>
          <div className="ph-acts"><button type="button" className="cs-btn" onClick={() => setAsk(null)}>Cancel</button>
            <button type="button" className="cs-btn cs-btn-danger" onClick={() => { const a = ask; setAsk(null);
              deleteAudience(a.id).then(() => { setMsg({ ok: "Audience deleted." }); load(); }).catch((e) => setMsg({ err: errText(e) })); }}>Delete audience</button></div>
        </Dialog>)}
    </div>
  );
}

function CreateAudience({ onClose, onDone }) {
  const [name, setName] = useState("");
  const [source, setSource] = useState("upload");
  const [domain, setDomain] = useState("");
  const [dirs, setDirs] = useState(null);         // v9.24.0: the Entra ID connectors
  const [dir, setDir] = useState("");
  const [dept, setDept] = useState("");
  const [auto, setAuto] = useState(true);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  useEffect(() => { loadDirectories().then((d) => { const l = d.directories || []; setDirs(l); if (l.length === 1) setDir(l[0].id); }).catch(() => setDirs([])); }, []);
  const save = () => {
    if (!name.trim()) { setErr("Give the audience a name."); return; }
    if (source === "entra" && !dir) { setErr("Choose the directory to follow."); return; }
    setBusy(true); setErr(null);
    createAudience({ name: name.trim(), source, domain: source === "domain" ? domain.trim() : null,
      ...(source === "entra" ? { entra_connector_id: Number(dir), directory_filter: dept.trim() || null, auto_sync: auto } : {}) })
      .then(onDone).catch((e) => setErr(errText(e))).finally(() => setBusy(false));
  };
  return (
    <Dialog title="New audience" onClose={onClose}>
      <div className="ph-field"><label>Name</label><input className="ph-input" value={name} onChange={(e) => setName(e.target.value)} placeholder="All staff" autoFocus /></div>
      <div className="ph-field"><label>Source</label>
        <select className="ph-select" value={source} onChange={(e) => setSource(e.target.value)}>
          <option value="upload">Upload a list (Excel / CSV)</option>
          <option value="entra">Microsoft 365 directory (kept in step)</option>
          <option value="domain">Internal domain</option>
          <option value="group">Agent group</option></select></div>
      {source === "entra" && (dirs === null ? <div className="cs-sub" role="status">Loading directories…</div>
        : dirs.length === 0 ? <div className="ph-note">No Entra ID connector yet. Add one under Identity &gt; Entra ID first; its app registration needs the application permission <span className="ph-mono">User.Read.All</span>.</div> : (
          <>
            <div className="ph-field"><label htmlFor="au-dir">Directory</label>
              <select id="au-dir" className="ph-select" value={dir} onChange={(e) => setDir(e.target.value)}>
                <option value="">Choose…</option>{dirs.map((x) => <option key={x.id} value={x.id}>{x.name}{x.tenant_domain ? ` · ${x.tenant_domain}` : ""}</option>)}</select></div>
            <div className="ph-field"><label htmlFor="au-dept">Only this department (optional)</label>
              <input id="au-dept" className="ph-input" value={dept} onChange={(e) => setDept(e.target.value)} placeholder="Finance" />
              <div className="hint">Empty = everyone. Disabled accounts, guests, accounts without a mailbox and addresses outside your verified domains are always left out.</div></div>
            <label className="ph-switch"><input type="checkbox" checked={auto} onChange={(e) => setAuto(e.target.checked)} />
              <span>Sync every day<small>People who join are added and people who leave are removed, so a campaign never goes to someone who left.</small></span></label>
          </>))}
      {err && <div className="cs-msg cs-msg-err" role="alert" style={{ marginTop: 10 }}>{err}</div>}
      {source === "domain" && <div className="ph-field"><label>Domain</label><input className="ph-input" value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="acme-corp.com" />
        <div className="hint">Must be one of your verified domains (Settings).</div></div>}
      <div className="ph-acts"><button type="button" className="cs-btn" onClick={onClose}>Cancel</button>
        <button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={save}>{busy ? "Saving…" : source === "entra" ? "Create and sync" : "Create"}</button></div>
    </Dialog>
  );
}

function AudienceDetail({ id, canEdit, onBack }) {
  const [a, setA] = useState(null);
  const [msg, setMsg] = useState(null);
  const [over, setOver] = useState(false);
  const fileRef = useRef(null);
  const load = useCallback(() => loadAudience(id).then(setA).catch((e) => setMsg({ err: errText(e) })), [id]);
  useEffect(() => { load(); }, [load]);

  const [syncing, setSyncing] = useState(false);
  const syncNow = () => {
    setSyncing(true); setMsg(null);
    syncAudience(id).then((r) => setMsg({ ok: r.message })).catch((e) => setMsg({ err: errText(e) })).finally(() => { setSyncing(false); load(); });
  };

  const downloadTemplate = () => {       // v9.22.0: the same columns the importer reads, with two example rows
    const dom = a?.domain || "yourcompany.com";
    const csv = ["Email,First name,Last name,Department,Manager",
      `priya.sharma@${dom},Priya,Sharma,Finance,anil.verma@${dom}`,
      `rahul.mehta@${dom},Rahul,Mehta,Sales,sunita.rao@${dom}`].join("\r\n") + "\r\n";
    const url = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" }));
    const link = document.createElement("a");
    link.href = url; link.download = "radis-phishing-audience-template.csv";
    document.body.appendChild(link); link.click(); link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const upload = (file) => {
    if (!file) return;
    setMsg({ ok: `Importing ${file.name}…` });
    uploadRecipients(id, file).then((r) => {
      const d = r.data;
      setMsg({ ok: `Added ${d.added}. ${d.rejected?.length ? `${d.rejected.length} external address(es) refused.` : "No external addresses."}${d.duplicates ? ` ${d.duplicates} duplicate(s) skipped.` : ""}` });
      load();
    }).catch((e) => setMsg({ err: errText(e) }));
  };

  return (
    <div className="ph-pane">
      <div className="ph-row"><button type="button" className="cs-btn ra-btn-sm" onClick={onBack}>‹ Audiences</button>
        <h2 style={{ margin: 0 }}>{a?.name || "Audience"}</h2>{a && <span className="ph-b a">{a.count} people</span>}</div>
      <Msg m={msg} />
      {a?.source === "entra" && (
        <div className="cs-card"><div className="ph-sync">
          <div style={{ flex: "1 1 320px", minWidth: 0 }}><b>This audience follows your Microsoft 365 directory</b>
            <div className="cs-sub">{a.directory_filter ? `Department ${a.directory_filter}. ` : "Everyone in the directory. "}{a.auto_sync ? "Synced every day. " : "Synced by hand. "}
              People are not added by hand here — they would be removed at the next sync.</div>
            {a.last_sync_at && (a.last_sync_ok ? <div className="cs-sub">Last sync {fmtWhen(a.last_sync_at)}: {a.last_sync_note}</div>
              : <div className="ph-err-line" role="alert">The last sync failed ({fmtWhen(a.last_sync_at)}): {a.last_sync_note}</div>)}</div>
          {canEdit && <button type="button" className="cs-btn" disabled={syncing} onClick={syncNow}>{syncing ? "Syncing…" : "Sync now"}</button>}
        </div></div>)}
      {canEdit && a && a.source !== "entra" && (
        <div className={`ph-drop${over ? " over" : ""}`}
          onClick={() => fileRef.current?.click()}
          onDragOver={(e) => { e.preventDefault(); setOver(true); }}
          onDragLeave={() => setOver(false)}
          onDrop={(e) => { e.preventDefault(); setOver(false); upload(e.dataTransfer.files?.[0]); }}>
          ⬆ Drop an Excel / CSV here or click to browse
          <div className="cs-sub" style={{ marginTop: 6 }}>Columns: email, first name, last name, department, manager. External addresses are refused.</div>
          <input ref={fileRef} type="file" accept=".csv,.xlsx,.xlsm" hidden onChange={(e) => upload(e.target.files?.[0])} />
        </div>)}
      {canEdit && a && a.source !== "entra" && <div className="ph-row" style={{ gap: 9, flexWrap: "wrap" }}>
        <button type="button" className="cs-btn ra-btn-sm" onClick={downloadTemplate}>Download the list template (CSV)</button>
        <span className="cs-sub">Opens in Excel. Keep the first row, replace the example rows with your staff, save, then upload it here. Only Email is required.</span>
      </div>}
      {a && <div className="cs-card"><h2>Recipients {a.departments?.length ? <small style={{ color: "var(--muted)", fontWeight: 400 }}>· {a.departments.join(", ")}</small> : null}</h2>
        {(a.recipients || []).length === 0 ? <div className="cs-empty">{a.source === "entra" ? "Nobody yet — press Sync now." : "No one imported yet."}</div> : (
          <div className="cs-table-wrap"><table className="cs-table" style={{ minWidth: 520 }}>
            <thead><tr><th>Email</th><th>Name</th><th>Department</th><th>Manager</th></tr></thead>
            <tbody>{a.recipients.map((r, i) => (
              <tr key={r.email + i}><td>{r.email}</td><td>{[r.first_name, r.last_name].filter(Boolean).join(" ") || "—"}</td>
                <td>{r.department || "—"}</td><td>{r.manager || "—"}</td></tr>))}</tbody>
          </table></div>)}
        {a.count > (a.recipients || []).length && <div className="cs-sub" style={{ marginTop: 8 }}>Showing the first {(a.recipients || []).length} of {a.count}.</div>}
      </div>}
    </div>
  );
}
