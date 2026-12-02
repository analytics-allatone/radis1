import React, { useCallback, useEffect, useMemo, useState } from "react";
import { LuX } from "react-icons/lu";

import api from "../api/api";
import { ACTIONS, ACTION_LABEL, VERDICTS, VERDICT_LABEL, fmtWhen, isDirty, parseEntries, policyBody, verdictTone } from "./emailHelpers";

const errText = (e) => {
  const d = e?.response?.data?.detail;
  if (Array.isArray(d)) return d.map((x) => x.msg).join("; ");
  return d || e?.message || "request failed";
};

function Unsaved({ dirty }) {
  return dirty ? <span className="em-unsaved" role="status">● Unsaved changes</span> : null;
}

/* ── thresholds → actions, org domains ────────────────────────────────── */

function toModel(p) {
  return { rules: JSON.parse(JSON.stringify(p.rules || {})), org_domains_text: (p.org_domains || []).join("\n"),
    options: { ...(p.options || {}) } };
}

export function PolicyEditor({ perms }) {
  const [saved, setSaved] = useState(null);
  const [draft, setDraft] = useState(null);
  const [msg, setMsg] = useState(null);
  const [saving, setSaving] = useState(false);

  const load = useCallback(async () => {
    try {
      const r = await api.get("/email/policy", { skipGlobalLoader: true });
      const m = toModel(r.data?.data || {});
      setSaved({ ...m, meta: r.data?.data });
      setDraft(m);
    } catch (e) { setMsg({ ok: false, text: errText(e) }); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const dirty = useMemo(() => !!(saved && draft) && isDirty(policyBody(draft), policyBody(saved)), [saved, draft]);
  if (!draft) return <div className="cs-card"><span className="cs-sub">Loading policy…</span></div>;

  const ro = !perms?.canAct;
  const setRule = (v, k, val) => setDraft({ ...draft, rules: { ...draft.rules, [v]: { ...draft.rules[v], [k]: val } } });
  const setOpt = (k, val) => setDraft({ ...draft, options: { ...draft.options, [k]: val } });

  const save = async (e) => {
    e.preventDefault();
    setSaving(true);
    try {
      const r = await api.put("/email/policy", policyBody(draft), { skipGlobalLoader: true });
      const m = toModel(r.data?.data || {});
      setSaved({ ...m, meta: r.data?.data });
      setDraft(m);
      setMsg({ ok: true, text: "Policy saved — applies to the next message from every connector." });
    } catch (ex) { setMsg({ ok: false, text: errText(ex) }); } finally { setSaving(false); }
  };
  const cancel = () => { setDraft(toModel(saved.meta)); setMsg(null); };

  return (
    <form className="cs-card em-editor" onSubmit={save} aria-label="Email policy">
      <div className="cs-row">
        <h2>Policy</h2>
        <Unsaved dirty={dirty} />
      </div>
      <p className="cs-lede">Each verdict takes its action when the message scores at least the minimum; below it the
        message is delivered. Applies to Microsoft 365, Gmail and the Postfix policy server alike.</p>

      <div className="cs-field">
        <label htmlFor="em-orgdomains">Our domains (one per line) — used to detect spoofing and lookalike domains</label>
        <textarea id="em-orgdomains" rows={3} className="em-textarea" value={draft.org_domains_text} readOnly={ro}
          placeholder={"example.com\nexample.in"}
          onChange={(e) => setDraft({ ...draft, org_domains_text: e.target.value })} />
      </div>

      <table className="cs-table em-compact">
        <thead><tr><th>Verdict</th><th>Minimum score</th><th>Action</th></tr></thead>
        <tbody>
          {VERDICTS.filter((v) => v !== "clean").map((v) => (
            <tr key={v}>
              <th scope="row"><span className={`cs-badge ${verdictTone(v)}`}>{VERDICT_LABEL[v]}</span></th>
              <td><input type="number" min={0} max={100} className="em-num" aria-label={`Minimum score for ${VERDICT_LABEL[v]}`}
                value={draft.rules[v]?.min_score ?? 0} disabled={ro}
                onChange={(e) => setRule(v, "min_score", e.target.value === "" ? "" : Number(e.target.value))} /></td>
              <td><select aria-label={`Action for ${VERDICT_LABEL[v]}`} value={draft.rules[v]?.action || "deliver"} disabled={ro}
                onChange={(e) => setRule(v, "action", e.target.value)}>
                {ACTIONS.map((a) => <option key={a} value={a}>{ACTION_LABEL[a]}</option>)}
              </select></td>
            </tr>
          ))}
        </tbody>
      </table>

      <div className="wf-form-grid">
        <div className="cs-field"><label htmlFor="em-blockaction">Block-listed senders (Microsoft 365 / Gmail)</label>
          <select id="em-blockaction" value={draft.options.block_action || "quarantine"} disabled={ro}
            onChange={(e) => setOpt("block_action", e.target.value)}>
            {ACTIONS.filter((a) => a !== "deliver").map((a) => <option key={a} value={a}>{ACTION_LABEL[a]}</option>)}
          </select>
          <span className="cs-sub">The Postfix policy server always rejects block-listed senders.</span></div>
        <div className="cs-field"><label htmlFor="em-alertmin">Raise a SOC alert from score</label>
          <input id="em-alertmin" type="number" min={0} max={100} value={draft.options.alert_min_score ?? 50} disabled={ro}
            onChange={(e) => setOpt("alert_min_score", Number(e.target.value))} />
          <span className="cs-sub">Malware always alerts.</span></div>
        <div className="cs-field"><label htmlFor="em-reject">Postfix: reject outright from score</label>
          <input id="em-reject" type="number" min={0} max={100} value={draft.options.policy_reject_score ?? 90} disabled={ro}
            onChange={(e) => setOpt("policy_reject_score", Number(e.target.value))} />
          <span className="cs-sub">Phishing, malware or spam at or above this get REJECT instead of HOLD.</span></div>
      </div>

      {msg && <div className={`cs-msg ${msg.ok ? "cs-msg-ok" : "cs-msg-err"}`} role="status">{msg.text}</div>}
      {!ro && (
        <div className="em-actions">
          <button type="submit" className="cs-btn cs-btn-primary" disabled={!dirty || saving}>{saving ? "Saving…" : "Save policy"}</button>
          <button type="button" className="cs-btn" disabled={!dirty || saving} onClick={cancel}>Cancel</button>
          {saved?.meta?.updated_by && <span className="cs-sub">last saved by {saved.meta.updated_by} · {fmtWhen(saved.meta.updated_at)}</span>}
        </div>
      )}
    </form>
  );
}

/* ── allow / block lists ─────────────────────────────────────────────── */

function EntryRow({ e, ro, checked, onCheck, onSaved, onRemove }) {
  const [edit, setEdit] = useState(null);
  const [err, setErr] = useState(null);
  const startEdit = () => setEdit({ note: e.note || "", expires: e.expires_at ? e.expires_at.slice(0, 10) : "" });
  const dirty = edit && (edit.note !== (e.note || "") || edit.expires !== (e.expires_at ? e.expires_at.slice(0, 10) : ""));
  const save = async () => {
    try {
      const body = { note: edit.note };
      if (edit.expires) body.expires_at = `${edit.expires}T23:59:59Z`; else body.clear_expiry = true;
      await api.patch(`/email/lists/${e.id}`, body, { skipGlobalLoader: true });
      setEdit(null); setErr(null); onSaved();
    } catch (ex) { setErr(errText(ex)); }
  };
  return (
    <tr className={e.expired ? "em-expired" : ""}>
      {!ro && <td><input type="checkbox" aria-label={`Select ${e.value}`} checked={checked} onChange={onCheck} /></td>}
      <td className="wf-mono em-wrap">{e.value}</td>
      <td><span className="cs-badge">{e.kind}</span></td>
      <td>
        {edit ? (
          <div className="em-inline-edit">
            <input aria-label={`Note for ${e.value}`} value={edit.note} onChange={(ev) => setEdit({ ...edit, note: ev.target.value })} />
            <input type="date" aria-label={`Expiry for ${e.value}`} value={edit.expires} onChange={(ev) => setEdit({ ...edit, expires: ev.target.value })} />
            <button type="button" className="cs-btn cs-btn-primary" disabled={!dirty} onClick={save}>Save</button>
            <button type="button" className="cs-btn" onClick={() => { setEdit(null); setErr(null); }}>Cancel</button>
            {dirty && <span className="em-unsaved">●</span>}
            {err && <span className="cs-msg cs-msg-err">{err}</span>}
          </div>
        ) : (
          <>{e.note || <span className="cs-sub">—</span>}</>
        )}
      </td>
      <td className="cs-sub em-nowrap">{e.expires_at ? (e.expired ? `expired ${fmtWhen(e.expires_at)}` : fmtWhen(e.expires_at)) : "never"}</td>
      <td className="cs-sub">{e.hits}</td>
      <td className="cs-sub">{e.created_by || "—"}</td>
      {!ro && (
        <td className="em-nowrap">
          {!edit && <button type="button" className="cs-btn" onClick={startEdit} aria-label={`Edit ${e.value}`}>Edit</button>}
          <button type="button" className="cs-btn cs-btn-danger em-icon-btn" onClick={() => onRemove(e)} aria-label={`Remove ${e.value}`} title="Remove">
            <LuX aria-hidden="true" /></button>
        </td>
      )}
    </tr>
  );
}

export function ListsEditor({ perms }) {
  const [listType, setListType] = useState("block");
  const [entries, setEntries] = useState([]);
  const [text, setText] = useState("");
  const [removed, setRemoved] = useState(() => new Set());
  const [note, setNote] = useState("");
  const [expiry, setExpiry] = useState("");
  const [filter, setFilter] = useState("");
  const [selected, setSelected] = useState(() => new Set());
  const [msg, setMsg] = useState(null);
  const [saving, setSaving] = useState(false);
  const ro = !perms?.canAct;

  const load = useCallback(async () => {
    try {
      const r = await api.get("/email/lists", { params: { list_type: listType }, skipGlobalLoader: true });
      setEntries(r.data?.data || []);
    } catch (e) { setMsg({ ok: false, text: errText(e) }); }
  }, [listType]);
  useEffect(() => { load(); setSelected(new Set()); }, [load]);

  const parsed = useMemo(() => parseEntries(text), [text]);
  const staged = parsed.valid.filter((c) => !removed.has(`${c.kind}:${c.value}`));
  const existing = new Set(entries.map((e) => `${e.kind}:${e.value}`));
  const dirty = !!text.trim() || !!note || !!expiry;

  const cancel = () => { setText(""); setRemoved(new Set()); setNote(""); setExpiry(""); setMsg(null); };
  const save = async (ev) => {
    ev.preventDefault();
    const fresh = staged.filter((c) => !existing.has(`${c.kind}:${c.value}`));
    if (!fresh.length) { setMsg({ ok: false, text: "Nothing new to add." }); return; }
    setSaving(true);
    try {
      const body = { list_type: listType, entries: fresh.map((c) => c.value), note: note || null };
      if (expiry) body.expires_days = Number(expiry);
      const r = await api.post("/email/lists", body, { skipGlobalLoader: true });
      const d = r.data?.data || {};
      const other = d.on_other_list || [];
      cancel();
      setMsg({ ok: true, text: `${r.data?.message}${other.length ? ` — also on the ${listType === "allow" ? "block" : "allow"} list: ${other.join(", ")} (the most specific entry wins; block wins a tie)` : ""}` });
      load();
    } catch (e) { setMsg({ ok: false, text: errText(e) }); } finally { setSaving(false); }
  };

  const remove = async (e) => {
    if (!window.confirm(`Remove ${e.value} from the ${listType} list?`)) return;
    try {
      await api.delete(`/email/lists/${e.id}`, { skipGlobalLoader: true });
      setMsg({ ok: true, text: `${e.value} removed.` });
      load();
    } catch (ex) { setMsg({ ok: false, text: errText(ex) }); }
  };
  const removeSelected = async () => {
    if (!selected.size || !window.confirm(`Remove ${selected.size} entr${selected.size === 1 ? "y" : "ies"}?`)) return;
    try {
      const r = await api.post("/email/lists/delete", { ids: [...selected] }, { skipGlobalLoader: true });
      setMsg({ ok: true, text: r.data?.message });
      setSelected(new Set());
      load();
    } catch (ex) { setMsg({ ok: false, text: errText(ex) }); }
  };

  const shown = entries.filter((e) => !filter || e.value.includes(filter.toLowerCase()) || (e.note || "").toLowerCase().includes(filter.toLowerCase()));

  return (
    <div className="cs-card em-editor" aria-label="Allow and block lists">
      <div className="cs-row">
        <h2>Allow &amp; block lists</h2>
        <div className="em-seg" role="group" aria-label="Which list">
          {["block", "allow"].map((t) => (
            <button key={t} type="button" aria-pressed={listType === t} className={`wf-mode ${listType === t ? `active ${t === "block" ? "wf-mode-off" : "wf-mode-enforce"}` : ""}`}
              onClick={() => { if (dirty && !window.confirm("Discard the entries you have not saved?")) return; cancel(); setListType(t); }}>
              {t === "block" ? "Block list" : "Allow list"}
            </button>
          ))}
        </div>
      </div>
      <p className="cs-lede">{listType === "block"
        ? "Senders, domains and IPs / CIDRs that are always treated as unwanted, by every connector."
        : "Trusted senders: skip spam/phish actions (malware is still quarantined). Domains include their subdomains."}</p>

      {!ro && (
        <form onSubmit={save} className="em-addform" aria-label={`Add to the ${listType} list`}>
          <div className="cs-row"><strong>Add entries</strong><Unsaved dirty={dirty} /></div>
          <div className="cs-field">
            <label htmlFor="em-list-paste">Paste addresses, domains or IPs — separated by commas, spaces or new lines</label>
            <textarea id="em-list-paste" rows={3} className="em-textarea" value={text}
              placeholder={"billing@fake-vendor.com, fake-vendor.com\n185.234.219.0/24"}
              onChange={(e) => { setText(e.target.value); setRemoved(new Set()); }} />
          </div>
          {(staged.length > 0 || parsed.invalid.length > 0) && (
            <div className="em-chips" aria-label="Entries to add">
              {staged.map((c) => {
                const key = `${c.kind}:${c.value}`;
                const dup = existing.has(key);
                return (
                  <span key={key} className={`em-chip ${dup ? "em-chip-dup" : ""}`} title={dup ? "already on this list" : c.kind}>
                    <span className="em-chip-kind">{c.kind}</span> {c.value}{dup ? " (already listed)" : ""}
                    <button type="button" className="em-chip-x" aria-label={`Remove ${c.value} from the entries to add`}
                      onClick={() => setRemoved(new Set([...removed, key]))}><LuX aria-hidden="true" /></button>
                  </span>
                );
              })}
              {parsed.invalid.map((t) => <span key={`bad-${t}`} className="em-chip em-chip-bad" title="not an address, domain or IP">{t} — invalid, skipped</span>)}
            </div>
          )}
          <div className="wf-form-grid">
            <div className="cs-field"><label htmlFor="em-list-note">Note (optional)</label>
              <input id="em-list-note" value={note} onChange={(e) => setNote(e.target.value)} placeholder="why, ticket number…" /></div>
            <div className="cs-field"><label htmlFor="em-list-exp">Expires</label>
              <select id="em-list-exp" value={expiry} onChange={(e) => setExpiry(e.target.value)}>
                <option value="">Never</option><option value="1">In 1 day</option><option value="7">In 7 days</option>
                <option value="30">In 30 days</option><option value="90">In 90 days</option>
              </select></div>
          </div>
          <div className="em-actions">
            <button type="submit" className="cs-btn cs-btn-primary" disabled={saving || !staged.some((c) => !existing.has(`${c.kind}:${c.value}`))}>
              {saving ? "Saving…" : `Save ${staged.filter((c) => !existing.has(`${c.kind}:${c.value}`)).length || ""} to ${listType} list`}</button>
            <button type="button" className="cs-btn" disabled={!dirty || saving} onClick={cancel}>Cancel</button>
          </div>
        </form>
      )}
      {msg && <div className={`cs-msg ${msg.ok ? "cs-msg-ok" : "cs-msg-err"}`} role="status">{msg.text}</div>}

      <div className="cs-row">
        <input className="em-filter-input" aria-label="Filter entries" placeholder="Filter…" value={filter} onChange={(e) => setFilter(e.target.value)} />
        {!ro && <button type="button" className="cs-btn cs-btn-danger" disabled={!selected.size} onClick={removeSelected}>Remove selected ({selected.size})</button>}
      </div>
      {shown.length === 0 ? (
        <div className="cs-empty">{entries.length ? "No entries match the filter." : `The ${listType} list is empty.`}</div>
      ) : (
        <div className="cs-table-wrap">
          <table className="cs-table em-compact">
            <thead><tr>
              {!ro && <th><input type="checkbox" aria-label="Select all entries" checked={shown.every((e) => selected.has(e.id))}
                onChange={() => setSelected(shown.every((e) => selected.has(e.id)) ? new Set() : new Set(shown.map((e) => e.id)))} /></th>}
              <th>Entry</th><th>Type</th><th>Note</th><th>Expires</th><th>Hits</th><th>Added by</th>{!ro && <th aria-label="actions" />}
            </tr></thead>
            <tbody>
              {shown.map((e) => (
                <EntryRow key={e.id} e={e} ro={ro} checked={selected.has(e.id)}
                  onCheck={() => { const n = new Set(selected); if (n.has(e.id)) n.delete(e.id); else n.add(e.id); setSelected(n); }}
                  onSaved={load} onRemove={remove} />
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

export default function EmailPolicy({ perms }) {
  return (
    <div className="em-stack">
      <PolicyEditor perms={perms} />
      <ListsEditor perms={perms} />
    </div>
  );
}
