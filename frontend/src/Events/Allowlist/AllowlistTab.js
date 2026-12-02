/*
 * Events → Allowlist (v9.3): the known-good activity that no longer floods
 * Events and alerts.
 *
 * A table of entries with filters kept in the URL (aq / aact / astate), the
 * hits of each (24 h sparkline, total, last hit — batched on the server, so a
 * fresh hit can take a few seconds to show), enable / disable, edit in the
 * drawer, delete with an in-page confirmation, and the whole list as text
 * (import / export). Admins and analysts change it; every other role reads.
 * Everything comes from /api/v1/events/allowlist.
 */
import React, { useCallback, useEffect, useState } from "react";
import { LuPlus, LuPencil, LuTrash2, LuFileText, LuRefreshCw, LuBan } from "react-icons/lu";

import api from "../../api/api";
import useUrlFilters from "../../hooks/useUrlFilters";
import AllowlistDrawer from "./AllowlistDrawer";
import AllowlistText from "./AllowlistText";
import {
  Q, errText, STATES, matcherChips, scopeText, sparkPoints, fmt, when, expiryText,
} from "./allowlistFormat";
import "../../Console/Console.css";
import "./Allowlist.css";

function Spark({ values }) {
  if (!values || !values.length) return null;
  const total = values.reduce((a, b) => a + b, 0);
  return (
    <svg className="alw-spark" width="72" height="18" viewBox="0 0 72 18" role="img" aria-label={`${fmt(total)} hits in the last 24 hours, by hour`}>
      <polyline points={sparkPoints(values)} fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinejoin="round" />
    </svg>
  );
}

function Confirm({ text, action, onYes, onNo }) {
  return (
    <div className="alw-confirm" role="alertdialog" aria-label="Confirm">
      <span>{text}</span>
      <button type="button" className="cs-btn cs-btn-danger" onClick={onYes}>{action}</button>
      <button type="button" className="cs-btn" onClick={onNo}>Cancel</button>
    </div>
  );
}

export default function AllowlistTab({ openEntry, onOpenHandled }) {
  const [f, setF] = useUrlFilters({ aq: "", aact: "", astate: "", aagent: "" });
  const [q, setQ] = useState(f.aq);
  const [data, setData] = useState(null);
  const [options, setOptions] = useState(null);
  const [error, setError] = useState(null);
  const [flash, setFlash] = useState(null);
  const [loading, setLoading] = useState(false);
  const [drawer, setDrawer] = useState(null);       // {mode, entry}
  const [asText, setAsText] = useState(false);
  const [confirm, setConfirm] = useState(null);
  const [busy, setBusy] = useState(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const params = {};
      if (f.aq) params.q = f.aq;
      if (f.aact) params.action = f.aact;
      if (f.astate) params.state = f.astate;
      if (f.aagent) params.agent = f.aagent;
      const r = await api.get("/events/allowlist", { ...Q, params });
      setData(r.data && r.data.data);
      setError(null);
    } catch (e) {
      setError(errText(e));
    } finally {
      setLoading(false);
    }
  }, [f.aq, f.aact, f.astate, f.aagent]);

  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    api.get("/events/allowlist/options", Q).then((r) => setOptions(r.data && r.data.data)).catch((e) => setError(errText(e)));
  }, []);
  useEffect(() => {
    if (!flash) return undefined;
    const t = setTimeout(() => setFlash(null), 6000);
    return () => clearTimeout(t);
  }, [flash]);
  // a link from elsewhere (an Events row's "muted by" badge) opens that entry
  useEffect(() => {
    if (!openEntry || !data) return;
    const e = data.entries.find((x) => x.id === openEntry);
    if (e) setDrawer({ mode: "edit", entry: e });
    if (onOpenHandled) onOpenHandled();
  }, [openEntry, data, onOpenHandled]);

  const canWrite = !!(options && options.role_can_write);
  const entries = (data && data.entries) || [];
  const counts = (data && data.counts) || {};
  const rt = (data && data.runtime) || {};
  const filtered = !!(f.aq || f.aact || f.astate || f.aagent);

  const toggle = async (e) => {
    setBusy(e.id); setError(null);
    try {
      const r = await api.patch(`/events/allowlist/${e.id}`, { enabled: !e.enabled }, Q);
      setFlash(r.data && r.data.message); load();
    } catch (x) { setError(errText(x)); } finally { setBusy(null); }
  };
  const del = async (e) => {
    setBusy(e.id); setError(null);
    try {
      const r = await api.delete(`/events/allowlist/${e.id}`, Q);
      setConfirm(null); setFlash(r.data && r.data.message); load();
    } catch (x) { setError(errText(x)); } finally { setBusy(null); }
  };
  const saved = (_entry, message) => { setDrawer(null); setFlash(message || "Saved"); load(); };

  return (
    <div className="alw-tab">
      <div className="alw-toolbar">
        <form className="alw-filters" role="search" onSubmit={(e) => { e.preventDefault(); setF({ aq: q.trim() }); }}>
          <input type="search" className="alw-input" aria-label="Search the allowlist" placeholder="Name, reason, owner, path, hash, rule…"
            value={q} onChange={(e) => setQ(e.target.value)} />
          <select className="alw-input" aria-label="Action" value={f.aact} onChange={(e) => setF({ aact: e.target.value })}>
            <option value="">Drop and mute</option>
            <option value="mute">Mute</option>
            <option value="drop">Drop</option>
          </select>
          <select className="alw-input" aria-label="State" value={f.astate} onChange={(e) => setF({ astate: e.target.value })}>
            {STATES.map((s) => <option key={s.id} value={s.id}>{s.label}{s.id && counts[s.id] != null ? ` (${counts[s.id]})` : ""}</option>)}
          </select>
          <select className="alw-input" aria-label="Applies to agent" value={f.aagent} onChange={(e) => setF({ aagent: e.target.value })}>
            <option value="">Any agent</option>
            {((options && options.agents) || []).map((a) => <option key={a.name} value={a.name}>{a.name}</option>)}
          </select>
          <button type="submit" className="cs-btn">Apply</button>
          {filtered && <button type="button" className="cs-btn" onClick={() => { setQ(""); setF({ aq: "", aact: "", astate: "", aagent: "" }); }}>Clear</button>}
        </form>
        <div className="alw-toolbar-actions">
          <button type="button" className="cs-btn" onClick={load} disabled={loading} aria-label="Refresh"><LuRefreshCw aria-hidden="true" /></button>
          <button type="button" className="cs-btn" onClick={() => setAsText((v) => !v)} aria-pressed={asText}><LuFileText aria-hidden="true" /> Import / export</button>
          <button type="button" className="cs-btn" disabled={!canWrite} onClick={() => setDrawer({ mode: "rule", entry: { kind: "rule_disable", action: "mute", matchers: { rule: [] }, scope: "agents" } })}
            title="Stop one detection rule on some agents or groups"><LuBan aria-hidden="true" /> Disable a rule…</button>
          <button type="button" className="cs-btn cs-btn-primary" disabled={!canWrite} onClick={() => setDrawer({ mode: "new", entry: {} })}><LuPlus aria-hidden="true" /> New entry</button>
        </div>
      </div>

      {options && !canWrite && <p className="cs-sub alw-note">Your role can view the allowlist; an admin or analyst changes it.</p>}
      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      {flash && <div className="cs-msg cs-msg-ok" role="status">{flash}</div>}

      {asText && (
        <AllowlistText canWrite={canWrite} onCancel={() => setAsText(false)}
          onSaved={(m) => { setAsText(false); setFlash(m || "Saved"); load(); }} />
      )}

      {data && (
        <p className="cs-sub alw-runtime" data-testid="alw-runtime">
          {fmt(counts.active)} active · {fmt(counts.disabled)} disabled · {fmt(counts.expired)} expired.
          {" "}Since the server started: {fmt(rt.events_dropped)} events dropped, {fmt(rt.events_muted)} muted;
          {" "}{fmt(rt.detections_dropped)} detections dropped, {fmt(rt.detections_muted)} muted.
          {rt.reload_error ? ` Last reload failed (${rt.reload_error}) — the previous entries stay in force.` : ""}
          {rt.flush_error ? ` Counter write failed (${rt.flush_error}) — retried every 10 s.` : ""}
        </p>
      )}

      {!data && !error && <p className="cs-sub">Loading…</p>}

      {data && entries.length === 0 && (
        <div className="cs-empty alw-empty">
          {filtered ? (
            <p>No entry matches these filters.</p>
          ) : (
            <>
              <p><b>No allowlist entry yet.</b></p>
              <p>Open a noisy row on the Detections tab and choose <b>Allowlist…</b> — it pre-fills the rule, the image path, the SHA-256 and the agent, and counts what it would have matched before you save. Or use <b>New entry</b> here.</p>
            </>
          )}
        </div>
      )}

      {entries.length > 0 && (
        <div className="cs-table-wrap">
          <table className="cs-table alw-table">
            <thead>
              <tr>
                <th scope="col">Entry</th>
                <th scope="col">Matches</th>
                <th scope="col">Applies to</th>
                <th scope="col">Hits</th>
                <th scope="col">State</th>
                <th scope="col"><span className="alw-sr">Actions</span></th>
              </tr>
            </thead>
            <tbody>
              {entries.map((e) => (
                <tr key={e.id} className={e.state !== "active" ? "alw-off" : ""}>
                  <td data-label="Entry">
                    <div className="alw-name">
                      <span className={`cs-badge ${e.action === "drop" ? "cs-badge-danger" : "cs-badge-warning"}`}>{e.action}</span>
                      {e.kind === "rule_disable" && <span className="cs-badge">rule off</span>}
                      <b>{e.name}</b>
                    </div>
                    <div className="cs-sub alw-reason">{e.reason}</div>
                    <div className="cs-sub">{e.owner ? `${e.owner} · ` : ""}{expiryText(e.expires_at)}</div>
                  </td>
                  <td data-label="Matches">
                    <ul className="alw-chips">
                      {matcherChips(e.matchers).map((c, i) => (
                        <li key={`${c.key}-${i}`} className="alw-chip" title={c.title}><span className="alw-chip-k">{c.label}</span> <span className="alw-mono">{c.text}</span></li>
                      ))}
                    </ul>
                  </td>
                  <td data-label="Applies to">{scopeText(e)}</td>
                  <td data-label="Hits">
                    <div className="alw-hits">
                      <Spark values={e.spark_24h} />
                      <span><b>{fmt(e.hits_24h)}</b> <span className="cs-sub">24 h</span></span>
                    </div>
                    <div className="cs-sub">{fmt(e.hits_7d)} in 7 d · {fmt(e.hits_total)} total{e.hits_pending ? ` (+${fmt(e.hits_pending)} being written)` : ""}</div>
                    <div className="cs-sub">last {when(e.last_hit_at)}</div>
                  </td>
                  <td data-label="State">
                    <label className="alw-switch">
                      <input type="checkbox" checked={e.enabled} disabled={!canWrite || busy === e.id} onChange={() => toggle(e)}
                        aria-label={`${e.enabled ? "Disable" : "Enable"} ${e.name}`} />
                      <span>{e.state === "expired" ? "Expired" : e.enabled ? "On" : "Off"}</span>
                    </label>
                  </td>
                  <td data-label="">
                    {confirm === e.id ? (
                      <Confirm text={`Delete “${e.name}”? What it suppressed starts showing (and alerting) again.`} action="Delete"
                        onYes={() => del(e)} onNo={() => setConfirm(null)} />
                    ) : (
                      <div className="alw-row-actions">
                        <button type="button" className="cs-btn" onClick={() => setDrawer({ mode: "edit", entry: e })} aria-label={`${canWrite ? "Edit" : "View"} ${e.name}`}>
                          <LuPencil aria-hidden="true" /></button>
                        {canWrite && (
                          <button type="button" className="cs-btn" onClick={() => setConfirm(e.id)} aria-label={`Delete ${e.name}`}><LuTrash2 aria-hidden="true" /></button>
                        )}
                      </div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {drawer && options && (
        <AllowlistDrawer mode={drawer.mode} initial={drawer.entry} options={options}
          onClose={() => setDrawer(null)} onSaved={saved} />
      )}
    </div>
  );
}
