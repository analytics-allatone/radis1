/* Search any indicator (every source's view + related events + Block / Allow), manual indicators,
   and — with allowOnly — the allow list. */
import React, { useCallback, useEffect, useState } from "react";
import { LuSearch, LuBan, LuListChecks, LuPlus, LuTrash2, LuGlobe } from "react-icons/lu";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import { Q, err, when, Verdict, Confirm } from "./common";
import { HitsTable } from "./OverviewTab";

const SOURCE_LABEL = { gti: "Google Threat Intelligence", gsb: "Google Safe Browsing", manual: "Manual" };

export function IndicatorDrawer({ type, value, onClose, onChange }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(null);
  const [note, setNote] = useState("");
  const [confirm, setConfirm] = useState(null);
  const load = useCallback(async (lookup) => {
    try {
      const r = await api.get(`/threat/verdict?value=${encodeURIComponent(value)}${type ? `&type=${type}` : ""}${lookup ? "&lookup=1" : ""}`, Q);
      setData(r.data?.data || null); setError(null);
    } catch (e) { setError(err(e)); }
  }, [type, value]);
  useEffect(() => { load(false); }, [load]);
  const act = async (what) => {
    setBusy(what); setError(null);
    try {
      const r = what === "block" ? await api.post("/threat/block", { type: data.type, value: data.value, note: note || undefined }, Q)
        : await api.post("/threat/allowlist", { type: data.type, value: data.value, note: note || undefined }, Q);
      onChange(r.data?.message); await load(false);
    } catch (e) { setError(err(e)); } finally { setBusy(null); setConfirm(null); }
  };
  const lookup = async () => { setBusy("lookup"); await load(true); setBusy(null); };
  return (
    <Drawer className="wo-drawer th-drawer" title={value} subtitle={data ? `${data.type} · ${data.verdict}` : type || ""} onClose={onClose} width="xl">
      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      {!data ? <p className="cs-sub">Loading…</p> : (
        <div className="th-ind">
          <div className="cs-row th-wrap">
            <Verdict v={data.verdict} score={data.score} />
            {data.allow_listed && <span className="cs-badge cs-badge-success">allow-listed</span>}
            {data.source && <span className="cs-sub">worst view: {SOURCE_LABEL[data.source] || data.source}</span>}
            {data.malware_family && <span className="cs-tag">{data.malware_family}</span>}
            {(data.categories || []).map((c) => <span key={c} className="cs-tag cs-tag-muted">{c}</span>)}
          </div>
          {data.lookup?.errors?.length > 0 && <div className="cs-msg cs-msg-err" role="alert">{data.lookup.errors.join("; ")}</div>}

          <h3>Every source's view</h3>
          {data.views.length ? (
            <ul className="th-views">
              {data.views.map((v) => (
                <li key={`${v.source}-${v.id}`}>
                  <div className="cs-row th-between"><b>{SOURCE_LABEL[v.source] || v.source}{v.cached ? " (cached lookup)" : ""}</b><Verdict v={v.verdict} score={v.score} /></div>
                  <span className="cs-sub">
                    {v.matched && v.matched !== data.value ? `matched ${v.matched_type} ${v.matched} · ` : ""}
                    {v.malware_family ? `${v.malware_family} · ` : ""}{(v.categories || []).join(", ")}
                    {v.first_seen ? ` · first seen ${when(v.first_seen)}` : ""}{v.last_seen ? ` · last ${when(v.last_seen)}` : ""}
                    {v.expires_at ? ` · expires ${when(v.expires_at)}` : ""}{v.note ? ` · note: ${v.note}` : ""}{v.error ? ` · error: ${v.error}` : ""}
                  </span>
                  {v.raw?.gti_assessment && <span className="cs-sub">Google TI: {v.raw.gti_assessment.verdict} / {v.raw.gti_assessment.severity}{v.raw.gti_assessment.description ? ` — ${v.raw.gti_assessment.description}` : ""}</span>}
                  {v.raw?.last_analysis_stats && <span className="cs-sub">engines: {v.raw.last_analysis_stats.malicious} malicious, {v.raw.last_analysis_stats.suspicious} suspicious, {v.raw.last_analysis_stats.harmless} harmless</span>}
                  {v.raw?.as_owner && <span className="cs-sub">{v.raw.as_owner}{v.raw.country ? ` · ${v.raw.country}` : ""}</span>}
                </li>
              ))}
            </ul>
          ) : (
            <p className="cs-empty">No source knows this indicator{data.lookup ? "" : " — Look up now asks Google Threat Intelligence / Safe Browsing (within the quota) and caches the answer"}.</p>
          )}
          {data.verdict === "unknown" && !data.allow_listed && (
            <button type="button" className="cs-btn" onClick={lookup} disabled={busy === "lookup"}><LuGlobe aria-hidden="true" /> {busy === "lookup" ? "Looking up…" : "Look up now"}</button>
          )}

          <h3>Related events</h3>
          {data.hits?.length ? <HitsTable items={data.hits} compact /> : <p className="cs-sub">No event has matched this indicator yet.</p>}
          {data.blocks?.length > 0 && (
            <>
              <h3>Automatic blocks</h3>
              <ul className="th-list">{data.blocks.map((b) => (
                <li key={b.id}><span>{b.target}{b.active ? "" : " (released)"}{b.kept_by_admin ? " · kept by admin" : ""} <span className="cs-sub">{b.reason}</span></span><span className="cs-sub">{when(b.created_at)}</span></li>))}</ul>
            </>
          )}

          <div className="cs-field"><label htmlFor="th-note">Note (optional)</label><input id="th-note" value={note} onChange={(e) => setNote(e.target.value)} maxLength={2000} /></div>
          {confirm ? <Confirm text={confirm === "block" ? `Block ${data.value} on every scope of the automatic-blocking policy?` : `Allow ${data.value} and lift its blocks?`}
            action={confirm === "block" ? "Block" : "Allow"} danger={confirm === "block"} onYes={() => act(confirm)} onNo={() => setConfirm(null)} /> : (
            <div className="wo-actions">
              <button type="button" className="cs-btn cs-btn-danger" onClick={() => setConfirm("block")} disabled={!!busy || data.allow_listed}><LuBan aria-hidden="true" /> Block</button>
              <button type="button" className="cs-btn" onClick={() => setConfirm("allow")} disabled={!!busy || data.allow_listed}><LuListChecks aria-hidden="true" /> Allow</button>
            </div>
          )}
        </div>
      )}
    </Drawer>
  );
}

function ManualIndicator({ onSaved, onClose }) {
  const [f, setF] = useState({ value: "", verdict: "malicious", note: "", expires_hours: "", block_now: false });
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const set = (k) => (e) => setF({ ...f, [k]: e.target.type === "checkbox" ? e.target.checked : e.target.value });
  const save = async (e) => {
    e.preventDefault(); setBusy(true); setError(null);
    try {
      const r = await api.post("/threat/indicators", { value: f.value.trim(), verdict: f.verdict, note: f.note || undefined,
        expires_hours: f.expires_hours ? Number(f.expires_hours) : undefined, block_now: f.block_now }, Q);
      onSaved(r.data?.message);
    } catch (x) { setError(err(x)); setBusy(false); }
  };
  return (
    <Drawer className="wo-drawer" label="Add indicator" onClose={onClose} closeOnScrim={false} width="wide">
      <form className="wo-form" onSubmit={save} aria-label="Manual indicator">
        <h2>Add an indicator</h2>
        <p className="wo-hint">An IP, CIDR range, domain, URL, sha256 or md5 you know to be bad (or good). Manual indicators never expire unless you say so and override nothing — the allow list does.</p>
        {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
        <div className="cs-field"><label htmlFor="th-mi-value">Indicator</label><input id="th-mi-value" required value={f.value} onChange={set("value")} className="wo-mono" placeholder="203.0.113.7 · evil.example · https://… · sha256" /></div>
        <div className="wo-grid2">
          <div className="cs-field"><label htmlFor="th-mi-verdict">Verdict</label>
            <select id="th-mi-verdict" value={f.verdict} onChange={set("verdict")}><option value="malicious">malicious</option><option value="suspicious">suspicious</option><option value="clean">clean</option></select></div>
          <div className="cs-field"><label htmlFor="th-mi-exp">Expires after (hours, empty = never)</label><input id="th-mi-exp" type="number" min={1} value={f.expires_hours} onChange={set("expires_hours")} /></div>
        </div>
        <div className="cs-field"><label htmlFor="th-mi-note">Note</label><input id="th-mi-note" value={f.note} onChange={set("note")} maxLength={2000} placeholder="IR case, ticket, why" /></div>
        <label className="wo-check"><input type="checkbox" checked={f.block_now} onChange={set("block_now")} /> Block it now on the automatic-blocking policy's scopes (even in dry run)</label>
        <div className="wo-actions">
          <button type="submit" className="cs-btn cs-btn-primary" disabled={busy || !f.value.trim()}>Save</button>
          <button type="button" className="cs-btn" onClick={onClose}>Cancel</button>
        </div>
      </form>
    </Drawer>
  );
}

function AllowList({ onChange }) {
  const [rows, setRows] = useState(null);
  const [error, setError] = useState(null);
  const [adding, setAdding] = useState(false);
  const [f, setF] = useState({ value: "", note: "" });
  const [confirm, setConfirm] = useState(null);
  const load = useCallback(async () => {
    try { const r = await api.get("/threat/allowlist", Q); setRows(r.data?.data || []); setError(null); } catch (e) { setError(err(e)); }
  }, []);
  useEffect(() => { load(); }, [load]);
  const add = async (e) => {
    e.preventDefault();
    try { const r = await api.post("/threat/allowlist", { value: f.value.trim(), note: f.note || undefined }, Q); setAdding(false); setF({ value: "", note: "" }); onChange(r.data?.message); load(); }
    catch (x) { setError(err(x)); }
  };
  const del = async (id) => {
    try { const r = await api.delete(`/threat/allowlist/${id}`, Q); setConfirm(null); onChange(r.data?.message); load(); } catch (x) { setError(err(x)); }
  };
  return (
    <section className="cs-card">
      <div className="cs-row th-between">
        <h2>Allow list</h2>
        <button type="button" className="cs-btn cs-btn-primary" onClick={() => setAdding(true)}><LuPlus aria-hidden="true" /> Add</button>
      </div>
      <p className="cs-sub">Never flagged or blocked whatever the feeds say: an IP, a CIDR range (covers its IPs), a domain (and its subdomains), a URL or a hash. Adding one lifts its automatic blocks.</p>
      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      {adding && (
        <form className="wo-form th-inline-form" onSubmit={add} aria-label="Allow-list entry">
          <div className="cs-field"><label htmlFor="th-al-value">Indicator</label><input id="th-al-value" required value={f.value} onChange={(e) => setF({ ...f, value: e.target.value })} className="wo-mono" /></div>
          <div className="cs-field"><label htmlFor="th-al-note">Why</label><input id="th-al-note" value={f.note} onChange={(e) => setF({ ...f, note: e.target.value })} /></div>
          <div className="wo-actions"><button type="submit" className="cs-btn cs-btn-primary">Save</button><button type="button" className="cs-btn" onClick={() => setAdding(false)}>Cancel</button></div>
        </form>
      )}
      {rows && rows.length === 0 && <p className="cs-empty">The allow list is empty. Add an indicator here (or from the search drawer's Allow button) when a feed flags something that is yours.</p>}
      {rows && rows.length > 0 && (
        <div className="cs-table-wrap"><table className="cs-table">
          <thead><tr><th>Type</th><th>Value</th><th>Why</th><th>Added</th><th /></tr></thead>
          <tbody>{rows.map((a) => (
            <tr key={a.id}><td>{a.type}</td><td><code className="th-mono">{a.value}</code></td><td className="cs-sub">{a.note || "—"}</td>
              <td className="cs-sub">{a.created_by} · {when(a.created_at)}</td>
              <td>{confirm === a.id ? <Confirm text="Remove from the allow list?" action="Remove" onYes={() => del(a.id)} onNo={() => setConfirm(null)} />
                : <button type="button" className="cs-btn" onClick={() => setConfirm(a.id)} aria-label={`Remove ${a.value}`}><LuTrash2 aria-hidden="true" /></button>}</td></tr>))}</tbody>
        </table></div>
      )}
    </section>
  );
}

export default function SearchTab({ q, setQ, onChange, allowOnly }) {
  const [text, setText] = useState(q || "");
  const [res, setRes] = useState(null);
  const [error, setError] = useState(null);
  const [open, setOpen] = useState(null);
  const [adding, setAdding] = useState(false);
  const search = useCallback(async (term) => {
    if (!term || term.trim().length < 2) { setRes(null); return; }
    try { const r = await api.get(`/threat/search?q=${encodeURIComponent(term.trim())}`, Q); setRes(r.data?.data || null); setError(null); }
    catch (e) { setError(err(e)); }
  }, []);
  useEffect(() => { search(q); }, [q, search]);
  if (allowOnly) return <AllowList onChange={onChange} />;
  const submit = (e) => { e.preventDefault(); setQ(text.trim()); };
  return (
    <div className="th-grid">
      <section className="cs-card">
        <div className="cs-row th-between">
          <h2>Search an indicator</h2>
          <button type="button" className="cs-btn" onClick={() => setAdding(true)}><LuPlus aria-hidden="true" /> Add indicator</button>
        </div>
        <form className="wf-urlform" onSubmit={submit} role="search" aria-label="Indicator search">
          <input value={text} onChange={(e) => setText(e.target.value)} placeholder="IP, CIDR, domain, URL, sha256 / md5, malware family…" aria-label="Indicator" />
          <button type="submit" className="cs-btn cs-btn-primary"><LuSearch aria-hidden="true" /> Search</button>
        </form>
        {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
        {res?.exact && (
          <button type="button" className="th-exact" onClick={() => setOpen({ type: res.exact.type, value: res.exact.value })}>
            <code className="th-mono">{res.exact.value}</code> <Verdict v={res.exact.verdict} score={res.exact.score} />
            <span className="cs-sub">{res.exact.allow_listed ? "allow-listed" : res.exact.sources.length ? `known to ${res.exact.sources.join(", ")}` : "unknown to every source — open to look it up"}
              {res.exact.hits?.length ? ` · ${res.exact.hits.length} related event(s)` : ""}</span>
          </button>
        )}
        {res && res.results.length === 0 && !res.exact && <p className="cs-empty">Nothing in the threat database contains “{res.q}”.</p>}
        {res && res.results.length > 0 && (
          <div className="cs-table-wrap"><table className="cs-table">
            <thead><tr><th>Indicator</th><th>Verdict</th><th>Source</th><th>Family / categories</th><th>Last seen</th></tr></thead>
            <tbody>{res.results.map((r) => (
              <tr key={r.id} className="th-row-link" onClick={() => setOpen({ type: r.type, value: r.value })}>
                <td><code className="th-mono">{r.value}</code> <span className="cs-sub">{r.type}</span></td>
                <td><Verdict v={r.verdict} score={r.score} /></td><td>{SOURCE_LABEL[r.source] || r.source}</td>
                <td className="cs-sub">{[r.malware_family, ...(r.categories || [])].filter(Boolean).join(", ")}</td><td className="cs-sub">{when(r.last_seen)}</td></tr>))}</tbody>
          </table></div>
        )}
        {!res && <p className="cs-sub">Type an indicator to see every source's verdict, the events it matched and block or allow it. A value nobody knows can be looked up live.</p>}
      </section>
      {open && <IndicatorDrawer type={open.type} value={open.value} onClose={() => setOpen(null)} onChange={(m) => { onChange(m); search(q); }} />}
      {adding && <ManualIndicator onSaved={(m) => { setAdding(false); onChange(m); search(q); }} onClose={() => setAdding(false)} />}
    </div>
  );
}
