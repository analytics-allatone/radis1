/* Sources: GTI / Safe Browsing keys (encrypted; Test does a real lookup), free feeds on/off + schedule. */
import React, { useState } from "react";
import { LuPlus, LuPlugZap, LuPlay, LuTrash2, LuPencil } from "react-icons/lu";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import { Q, err, when, Confirm } from "./common";

const KIND_LABEL = { gti: "Google Threat Intelligence", safe_browsing: "Google Safe Browsing", feed: "Public feed" };

function KeyEditor({ kind, source, onSaved, onClose }) {
  const edit = !!source;
  const [f, setF] = useState({ name: source?.name || "", api_key: "", rate_per_minute: source?.config?.rate_per_minute ?? (kind === "gti" ? 4 : 60),
    rate_per_day: source?.config?.rate_per_day ?? (kind === "gti" ? 500 : 10000), ioc_stream: !!source?.config?.ioc_stream,
    schedule_minutes: source?.schedule_minutes || 60 });
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const set = (k) => (e) => setF({ ...f, [k]: e.target.type === "checkbox" ? e.target.checked : e.target.value });
  const save = async (e) => {
    e.preventDefault(); setBusy(true); setError(null);
    const body = { name: f.name.trim() || undefined, rate_per_minute: Number(f.rate_per_minute), rate_per_day: Number(f.rate_per_day),
      schedule_minutes: Number(f.schedule_minutes) };
    if (kind === "gti") body.ioc_stream = f.ioc_stream;
    if (f.api_key.trim()) body.api_key = f.api_key.trim();
    try {
      const r = edit ? await api.patch(`/threat/sources/${source.id}`, body, Q) : await api.post("/threat/sources", { kind, ...body }, Q);
      onSaved(r.data?.message);
    } catch (x) { setError(err(x)); setBusy(false); }
  };
  const label = KIND_LABEL[kind];
  return (
    <Drawer className="wo-drawer" label={`${edit ? "Edit" : "Add"} ${label}`} onClose={onClose} closeOnScrim={false} width="wide">
      <form className="wo-form" onSubmit={save} aria-label={`${label} key`}>
        <h2>{edit ? `Edit ${label}` : `Add ${label}`}</h2>
        <p className="wo-hint">
          {kind === "gti"
            ? "The API key of your Google Threat Intelligence (VirusTotal v3) account — in the GTI console: your profile → API key. A GTI-enabled key returns the Google TI score; a plain VirusTotal key still works with the engine vote (fewer lookups per day). The key is stored encrypted and never shown again."
            : "An API key from a Google Cloud project with the Safe Browsing API enabled (APIs & Services → Credentials). Lookups of URLs and domains against Google's malware / phishing / unwanted-software lists. Stored encrypted, never shown again."}
        </p>
        {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
        <div className="cs-field"><label htmlFor="th-key">{edit ? "API key — leave empty to keep the stored key" : "API key"}</label>
          <input id="th-key" type="password" autoComplete="new-password" value={f.api_key} onChange={set("api_key")} required={!edit} className="wo-mono" /></div>
        <div className="cs-field"><label htmlFor="th-name">Name in RADIS</label>
          <input id="th-name" maxLength={120} value={f.name} onChange={set("name")} placeholder={label} /></div>
        <div className="wo-grid2">
          <div className="cs-field"><label htmlFor="th-rpm">Lookups per minute</label><input id="th-rpm" type="number" min={0} value={f.rate_per_minute} onChange={set("rate_per_minute")} /></div>
          <div className="cs-field"><label htmlFor="th-rpd">Lookups per day</label><input id="th-rpd" type="number" min={0} value={f.rate_per_day} onChange={set("rate_per_day")} /></div>
        </div>
        <span className="wo-hint">Set these to your plan's quota; RADIS never exceeds them and backs off on HTTP 429. Unknown indicators wait in a queue (up to 2000) until a slot is free.</span>
        {kind === "gti" && (<>
          <label className="wo-check"><input type="checkbox" checked={f.ioc_stream} onChange={set("ioc_stream")} /> Also poll the IoC Stream (Livehunt / subscription notifications) for continuous updates</label>
          <div className="cs-field"><label htmlFor="th-sched">IoC Stream poll every (minutes)</label><input id="th-sched" type="number" min={5} max={1440} value={f.schedule_minutes} onChange={set("schedule_minutes")} /></div>
        </>)}
        <div className="wo-actions">
          <button type="submit" className="cs-btn cs-btn-primary" disabled={busy || (!edit && !f.api_key.trim())}>Save</button>
          <button type="button" className="cs-btn" onClick={onClose}>Cancel</button>
        </div>
      </form>
    </Drawer>
  );
}

function FeedEditor({ feed, source, onSaved, onClose }) {
  const edit = !!source;
  const [f, setF] = useState({ auth_key: "", schedule_minutes: source?.schedule_minutes || 60, enabled: source ? source.enabled : true, url: source?.url || "" });
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const set = (k) => (e) => setF({ ...f, [k]: e.target.type === "checkbox" ? e.target.checked : e.target.value });
  const save = async (e) => {
    e.preventDefault(); setBusy(true); setError(null);
    const body = { schedule_minutes: Number(f.schedule_minutes), enabled: f.enabled, url: f.url.trim() || undefined };
    if (f.auth_key.trim()) body.auth_key = f.auth_key.trim();
    try {
      const r = edit ? await api.patch(`/threat/sources/${source.id}`, { ...body, url: f.url.trim() }, Q)
        : await api.post("/threat/sources", { kind: "feed", source_id: feed.source_id, ...body }, Q);
      onSaved(r.data?.message);
    } catch (x) { setError(err(x)); setBusy(false); }
  };
  const meta = feed || source?.catalog || {};
  const name = feed?.name || source?.name;
  return (
    <Drawer className="wo-drawer" label={`${edit ? "Edit" : "Add"} ${name}`} onClose={onClose} closeOnScrim={false} width="wide">
      <form className="wo-form" onSubmit={save} aria-label="Feed settings">
        <h2>{name}</h2>
        <p className="wo-hint">Indicator types: {(meta.types || []).join(", ")} · rows expire {meta.ttl_hours} h after their last download.
          {feed?.url || source?.url ? <> Downloaded from <code className="th-mono">{source?.url || feed?.url}</code>.</> : null}</p>
        {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
        <label className="wo-check"><input type="checkbox" checked={f.enabled} onChange={set("enabled")} /> Enabled</label>
        <div className="cs-field"><label htmlFor="th-fsched">Download every (minutes)</label>
          <input id="th-fsched" type="number" min={5} max={1440} value={f.schedule_minutes} onChange={set("schedule_minutes")} /></div>
        {(meta.needs_auth_key || meta.auth === "abusech") && (
          <div className="cs-field"><label htmlFor="th-authkey">{edit && source?.has_credentials ? "abuse.ch Auth-Key — leave empty to keep it" : "abuse.ch Auth-Key (optional)"}</label>
            <input id="th-authkey" type="password" autoComplete="new-password" value={f.auth_key} onChange={set("auth_key")} className="wo-mono" />
            <span className="wo-hint">A free key from https://auth.abuse.ch; sent as the Auth-Key header. Needed when the download answers 401 / 403.</span></div>
        )}
        <div className="cs-field"><label htmlFor="th-furl">Download URL (leave empty for the default)</label>
          <input id="th-furl" value={f.url} onChange={set("url")} placeholder={feed?.url || ""} className="wo-mono" /></div>
        <div className="wo-actions">
          <button type="submit" className="cs-btn cs-btn-primary" disabled={busy}>Save</button>
          <button type="button" className="cs-btn" onClick={onClose}>Cancel</button>
        </div>
      </form>
    </Drawer>
  );
}

function SourceRow({ s, onChange }) {
  const [busy, setBusy] = useState(null);
  const [result, setResult] = useState(null);
  const [confirm, setConfirm] = useState(false);
  const [edit, setEdit] = useState(false);
  const act = async (what) => {
    setBusy(what); setResult(null);
    try {
      const r = await api.post(`/threat/sources/${s.id}/${what}`, {}, Q);
      setResult({ ok: r.data?.data?.ok !== false, text: r.data?.message });
      onChange(r.data?.message);
    } catch (x) { setResult({ ok: false, text: err(x) }); } finally { setBusy(null); }
  };
  const toggle = async () => {
    try { const r = await api.patch(`/threat/sources/${s.id}`, { enabled: !s.enabled }, Q); onChange(r.data?.message); } catch (x) { setResult({ ok: false, text: err(x) }); }
  };
  const del = async () => {
    try { const r = await api.delete(`/threat/sources/${s.id}`, Q); onChange(r.data?.message); } catch (x) { setResult({ ok: false, text: err(x) }); setConfirm(false); }
  };
  const state = !s.enabled ? "off" : s.last_error ? "error" : s.last_ok || s.last_test_ok ? "ok" : "pending";
  const stateLabel = { off: "Off", error: "Failing", ok: "Healthy", pending: "Not run yet" }[state];
  const badge = { off: "", error: "cs-badge-danger", ok: "cs-badge-success", pending: "cs-badge-warning" }[state];
  return (
    <li className="th-source" data-source={s.source_id}>
      <div className="th-source-main">
        <div className="cs-row th-between">
          <strong>{s.name}</strong>
          <span className={`cs-badge ${badge}`}>{stateLabel}</span>
        </div>
        <span className="cs-sub">{KIND_LABEL[s.kind]}{s.credential_hint ? ` · key ${s.credential_hint}` : s.has_credentials ? " · key set" : ""}
          {s.kind === "feed" ? ` · every ${s.schedule_minutes} min` : s.kind === "gti" && s.config?.ioc_stream ? ` · IoC Stream every ${s.schedule_minutes} min` : ""}
          {s.quota ? ` · quota ${s.quota.used_minute}/${s.quota.per_minute} per min, ${s.quota.used_day}/${s.quota.per_day} per day${s.quota.backoff_seconds ? ` (backing off ${s.quota.backoff_seconds} s)` : ""}` : ""}</span>
        <span className="cs-sub">
          {s.kind === "feed" || s.config?.ioc_stream ? <>{s.indicators_count.toLocaleString()} indicators · last download {when(s.last_ok)}</> : <>lookups on demand · last test {when(s.last_test_at)}{s.last_test_ok === false ? " (failed)" : ""}</>}
        </span>
        {s.last_error && <span className="th-err">{s.last_error}</span>}
        {result && <span className={result.ok ? "th-ok" : "th-err"} role="status">{result.text}</span>}
      </div>
      <div className="th-source-actions">
        <button type="button" className="cs-btn" onClick={() => act("test")} disabled={!!busy}><LuPlugZap aria-hidden="true" /> {busy === "test" ? "Testing…" : "Test"}</button>
        {(s.kind === "feed" || s.config?.ioc_stream) && <button type="button" className="cs-btn" onClick={() => act("run")} disabled={!!busy}><LuPlay aria-hidden="true" /> {busy === "run" ? "Running…" : "Run now"}</button>}
        <button type="button" className="cs-btn" onClick={toggle}>{s.enabled ? "Disable" : "Enable"}</button>
        <button type="button" className="cs-btn" onClick={() => setEdit(true)} aria-label={`Edit ${s.name}`}><LuPencil aria-hidden="true" /></button>
        {confirm ? <Confirm text={`Remove ${s.name} and its indicators?`} action="Remove" onYes={del} onNo={() => setConfirm(false)} />
          : <button type="button" className="cs-btn cs-btn-danger" onClick={() => setConfirm(true)} aria-label={`Remove ${s.name}`}><LuTrash2 aria-hidden="true" /></button>}
      </div>
      {edit && (s.kind === "feed"
        ? <FeedEditor source={s} onSaved={(m) => { setEdit(false); onChange(m); }} onClose={() => setEdit(false)} />
        : <KeyEditor kind={s.kind} source={s} onSaved={(m) => { setEdit(false); onChange(m); }} onClose={() => setEdit(false)} />)}
    </li>
  );
}

export default function SourcesTab({ data, onChange }) {
  const [adding, setAdding] = useState(null);         // "gti" | "safe_browsing" | feed object
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  if (!data) return <p className="cs-sub">Loading…</p>;
  const sources = data.sources || [];
  const has = (id) => sources.some((s) => s.source_id === id);
  const missing = (data.catalog || []).filter((c) => !c.configured);
  const addAll = async () => {
    setBusy(true); setError(null);
    try { const r = await api.post("/threat/sources/feeds", {}, Q); onChange(r.data?.message); } catch (x) { setError(err(x)); } finally { setBusy(false); }
  };
  return (
    <div className="th-grid">
      <section className="cs-card">
        <h2>Google</h2>
        <p className="cs-sub">Lookups of what the feeds do not know (every new public IP, domain, URL and file hash seen in events goes to a bounded queue, within your quota) and the IoC Stream for continuous updates.</p>
        {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
        <ul className="th-sources">
          {sources.filter((s) => s.kind !== "feed").map((s) => <SourceRow key={s.id} s={s} onChange={onChange} />)}
        </ul>
        <div className="cs-row th-wrap">
          {!has("gti") && <button type="button" className="cs-btn cs-btn-primary" onClick={() => setAdding("gti")}><LuPlus aria-hidden="true" /> Add Google Threat Intelligence key</button>}
          {!has("gsb") && <button type="button" className="cs-btn cs-btn-primary" onClick={() => setAdding("safe_browsing")}><LuPlus aria-hidden="true" /> Add Safe Browsing key</button>}
        </div>
        {!has("gti") && !has("gsb") && <p className="cs-empty">No Google key yet — without one, only the public feeds are used and unknown indicators are not looked up.</p>}
      </section>

      <section className="cs-card">
        <div className="cs-row th-between">
          <h2>Free public feeds</h2>
          {missing.length > 0 && <button type="button" className="cs-btn cs-btn-primary" onClick={addAll} disabled={busy}><LuPlus aria-hidden="true" /> Add all {missing.length} feeds</button>}
        </div>
        <ul className="th-sources">
          {sources.filter((s) => s.kind === "feed").map((s) => <SourceRow key={s.id} s={s} onChange={onChange} />)}
        </ul>
        {missing.length > 0 && (
          <>
            <h3 className="cs-sub">Available</h3>
            <ul className="th-catalog">
              {missing.map((c) => (
                <li key={c.source_id}><span><b>{c.name}</b> <span className="cs-sub">{c.types.join(", ")}{c.needs_auth_key ? " · optional Auth-Key" : ""}</span></span>
                  <button type="button" className="cs-btn" onClick={() => setAdding(c)}><LuPlus aria-hidden="true" /> Add</button></li>))}
            </ul>
          </>
        )}
        {!sources.some((s) => s.kind === "feed") && <p className="cs-empty">No feed yet. Feeds are free and need no account (abuse.ch takes an optional Auth-Key); add them all or pick the ones you want.</p>}
      </section>

      {(adding === "gti" || adding === "safe_browsing") && <KeyEditor kind={adding} onSaved={(m) => { setAdding(null); onChange(m); }} onClose={() => setAdding(null)} />}
      {adding && typeof adding === "object" && <FeedEditor feed={adding} onSaved={(m) => { setAdding(null); onChange(m); }} onClose={() => setAdding(null)} />}
    </div>
  );
}
