/**
 * APM → Code profiling (v9.6.2): which functions an application spends its time in.
 *
 * Per agent, the Java / Python / Node.js / PHP / .NET applications it sees, each with:
 *   - Profile now: an on-demand profile for a chosen time (30 s … 1 h), admin only;
 *   - Always on: a low-rate sample (10 s of every minute by default), on or off per application;
 *   - the profiler the agent would use, or the exact command that installs it.
 * A profile (a session, or a time range of the always-on data) opens as a flame graph with the
 * heaviest functions and a timeline. The open profile lives in the address (psid / papp /
 * prange), so it can be shared and the Back button closes it.
 *
 * API: /apm/profiling/* (src/api/v1/apm_profiling_api.py). Changes go through explicit
 * Save / Start / Cancel buttons; confirmations are in the page.
 */
import React, { useCallback, useEffect, useMemo, useState } from "react";
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid } from "recharts";
import { LuFlame, LuPlay, LuSquare, LuTrash2, LuRefreshCw, LuSearch, LuArrowLeft, LuRadio, LuTriangleAlert, LuCircleCheck, LuInfo } from "react-icons/lu";

import api from "../api/api";
import { formatDateTime } from "../utils/timezone";
import FlameGraph, { fmtDur, pct } from "./ApmFlame";
import "./ApmProfiling.css";

export const DURATIONS = [[30, "30 seconds"], [60, "1 minute"], [300, "5 minutes"], [900, "15 minutes"], [1800, "30 minutes"], [3600, "1 hour"]];
export const RANGES = [[1, "Last hour"], [6, "Last 6 hours"], [24, "Last 24 hours"], [168, "Last 7 days"]];
const STATE_TONE = { running: "cs-badge-warning", starting: "cs-badge-warning", done: "cs-badge-success", failed: "cs-badge-danger",
  cancelled: "", lost: "cs-badge-danger" };
const ALWAYS_TONE = { ok: "cs-badge-success", waiting: "cs-badge-warning", error: "cs-badge-danger", offline: "cs-badge-danger", off: "" };
const ALWAYS_TEXT = { ok: "on — sampling", waiting: "on — waiting for the first sample", error: "on — error", offline: "on — agent not answering", off: "off" };
const errText = (e) => e?.response?.data?.detail || e?.message || String(e);
const when = (iso) => (iso ? formatDateTime(iso, { seconds: true }) : "—");
const opt = { skipGlobalLoader: true };

function Lang({ id, name }) {
  return <span className={`cs-badge pf-lang pf-lang-${id}`}>{name || id}</span>;
}

/* ── one application row with its two in-row forms ─────────────────────────── */
function TargetRow({ t, agent, isAdmin, onChanged, onOpen, onMessage }) {
  const [form, setForm] = useState(null);                 // "now" | "always" | null
  const [dur, setDur] = useState(60);
  const [hz, setHz] = useState("");
  const [al, setAl] = useState({ every_s: t.always?.every_s || 60, slice_s: t.always?.slice_s || 10 });
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  const on = !!t.always?.enabled;
  const ready = t.tool?.ready !== false;

  const start = async () => {
    setBusy(true); setErr(null);
    try {
      const body = { agent_name: agent, key: t.key, duration_s: Number(dur) };
      if (hz) body.hz = Number(hz);
      const s = (await api.post("/apm/profiling/sessions", body, opt)).data?.data;
      if (s.state === "failed") setErr(`${s.error}${s.hint ? ` — ${s.hint}` : ""}`);
      else { setForm(null); onMessage(`Profiling ${t.label} for ${DURATIONS.find(([d]) => d === Number(dur))?.[1] || `${dur} s`}.`); onOpen({ psid: s.id }); }
      onChanged();
    } catch (e) { setErr(errText(e)); }
    finally { setBusy(false); }
  };
  const saveAlways = async (enabled) => {
    setBusy(true); setErr(null);
    try {
      await api.put("/apm/profiling/always", { agent_name: agent, key: t.key, enabled, every_s: Number(al.every_s), slice_s: Number(al.slice_s) }, opt);
      setForm(null);
      onMessage(enabled ? `Always-on profiling of ${t.label} is on: ${al.slice_s} s every ${al.every_s} s.` : `Always-on profiling of ${t.label} is off.`);
      onChanged();
    } catch (e) { setErr(errText(e)); }
    finally { setBusy(false); }
  };

  return (
    <>
      <tr className={t.running ? "" : "pf-notrunning"}>
        <td><Lang id={t.language} name={t.language_name} /></td>
        <td className="pf-app">
          <strong>{t.label}</strong>
          <span className="cs-sub">{t.running ? `${t.processes} process${t.processes === 1 ? "" : "es"}${t.user ? ` · ${t.user}` : ""}${t.container ? " · container" : ""}` : "not running now"}</span>
        </td>
        <td className="pf-num">{t.running ? `${t.cpu_percent ?? 0}%` : "—"}</td>
        <td className="pf-num">{t.running ? `${Math.round(t.rss_mb ?? 0)} MB` : "—"}</td>
        <td>
          {ready ? <span className="pf-tool"><LuCircleCheck aria-hidden="true" className="pf-ok" /> {t.tool?.name}</span>
            : <span className="pf-tool pf-bad"><LuTriangleAlert aria-hidden="true" /> {t.tool?.name} missing</span>}
          {t.tool?.mode && <span className="cs-sub">{t.tool.mode}</span>}
        </td>
        <td>
          <span className={`cs-badge ${ALWAYS_TONE[t.always?.status || "off"]}`}>{ALWAYS_TEXT[t.always?.status || "off"]}</span>
          {on && <span className="cs-sub">{t.always.slice_s} s every {t.always.every_s} s</span>}
        </td>
        <td className="pf-actions">
          {t.session ? (
            <button type="button" className="cs-btn" onClick={() => onOpen({ psid: t.session.id })}><LuRadio aria-hidden="true" /> Running — open</button>
          ) : isAdmin && t.running && (
            <button type="button" className="cs-btn cs-btn-primary" disabled={!ready} title={ready ? undefined : "The profiler is not installed on that machine"}
              aria-expanded={form === "now"} onClick={() => { setErr(null); setForm(form === "now" ? null : "now"); }}><LuPlay aria-hidden="true" /> Profile now</button>
          )}
          {isAdmin && (
            <button type="button" className="cs-btn" aria-expanded={form === "always"} disabled={!ready && !on}
              onClick={() => { setErr(null); setForm(form === "always" ? null : "always"); }}>Always on…</button>
          )}
          <button type="button" className="cs-btn" onClick={() => onOpen({ papp: t.key })}><LuFlame aria-hidden="true" /> Stored profile</button>
        </td>
      </tr>
      {(!ready && t.tool?.hint) && (
        <tr className="pf-sub"><td colSpan={7}><div className="cs-msg wv-warn" role="note"><LuInfo aria-hidden="true" /> {t.tool.hint}</div></td></tr>
      )}
      {(ready && t.tool?.hint && form) && (
        <tr className="pf-sub"><td colSpan={7}><div className="cs-sub"><LuInfo aria-hidden="true" /> {t.tool.hint}</div></td></tr>
      )}
      {t.always?.error && on && (
        <tr className="pf-sub"><td colSpan={7}><div className="cs-msg cs-msg-err" role="note">Always on: {t.always.error}{t.always.hint ? ` — ${t.always.hint}` : ""}</div></td></tr>
      )}
      {form === "now" && (
        <tr className="pf-sub"><td colSpan={7}>
          <form className="pf-form" onSubmit={(e) => { e.preventDefault(); start(); }} aria-label={`Profile ${t.label} now`}>
            <label className="cs-field">Profile for
              <select value={dur} onChange={(e) => setDur(e.target.value)}>{DURATIONS.map(([d, l]) => <option key={d} value={d}>{l}</option>)}</select></label>
            <label className="cs-field">Samples per second
              <select value={hz} onChange={(e) => setHz(e.target.value)}>
                <option value="">Profiler default</option><option value="20">20 (lightest)</option><option value="50">50</option><option value="100">100</option><option value="200">200 (most detail)</option>
              </select></label>
            <span className="cs-sub pf-form-note">The application keeps running; nothing is installed or restarted. A partial flame graph is available while the profile runs.</span>
            <button type="submit" className="cs-btn cs-btn-primary" disabled={busy}><LuPlay aria-hidden="true" /> {busy ? "Starting…" : "Start"}</button>
            <button type="button" className="cs-btn" onClick={() => setForm(null)}>Cancel</button>
          </form>
          {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
        </td></tr>
      )}
      {form === "always" && (
        <tr className="pf-sub"><td colSpan={7}>
          <form className="pf-form" onSubmit={(e) => { e.preventDefault(); saveAlways(true); }} aria-label={`Always-on profiling of ${t.label}`}>
            <label className="cs-field">Sample for (seconds)
              <input type="number" min={2} max={60} value={al.slice_s} onChange={(e) => setAl({ ...al, slice_s: e.target.value })} /></label>
            <label className="cs-field">every (seconds)
              <input type="number" min={20} max={3600} value={al.every_s} onChange={(e) => setAl({ ...al, every_s: e.target.value })} /></label>
            <span className="cs-sub pf-form-note">A low sampling rate is used. The agent stores nothing: when this is switched off, or the server stops asking, it stops.</span>
            <button type="submit" className="cs-btn cs-btn-primary" disabled={busy}>{on ? "Save" : "Turn on"}</button>
            {on && <button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={() => saveAlways(false)}>Turn off</button>}
            <button type="button" className="cs-btn" onClick={() => setForm(null)}>Cancel</button>
          </form>
          {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
        </td></tr>
      )}
    </>
  );
}

/* ── the open profile: totals, timeline, flame graph, heaviest functions ───── */
export function ProfileView({ sid, agent, appKey, hours, isAdmin, onClose, onRange, onChanged }) {
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const [q, setQ] = useState("");
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const active = !!d?.session?.active;

  const load = useCallback(async () => {
    try {
      const params = sid ? { session_id: sid } : { agent, key: appKey, hours };
      setD((await api.get("/apm/profiling/flame", { params, ...opt })).data?.data);
      setErr(null);
    } catch (e) { setErr(errText(e)); }
  }, [sid, agent, appKey, hours]);
  useEffect(() => { setD(null); load(); }, [load]);
  useEffect(() => {
    if (!active) return undefined;
    const t = setInterval(load, 4000);
    return () => clearInterval(t);
  }, [active, load]);

  const cancel = async () => {
    setBusy(true);
    try { await api.post(`/apm/profiling/sessions/${sid}/cancel`, {}, opt); await load(); onChanged?.(); }
    catch (e) { setErr(errText(e)); }
    finally { setBusy(false); }
  };
  const remove = async () => {
    setBusy(true);
    try { await api.delete(`/apm/profiling/sessions/${sid}`, opt); onChanged?.(); onClose(); }
    catch (e) { setErr(errText(e)); setBusy(false); }
  };

  const s = d?.session;
  const tl = useMemo(() => (d?.timeline || []).map((p) => ({ ...p, label: formatDateTime(p.t, { seconds: true, zone: false, mode: "short" }) })), [d]);
  const top = useMemo(() => {
    const rows = d?.top || [];
    const f = q.trim().toLowerCase();
    return (f ? rows.filter((r) => r.name.toLowerCase().includes(f)) : rows).slice(0, 40);
  }, [d, q]);

  return (
    <div className="pf-view">
      <div className="pf-view-head">
        <button type="button" className="cs-btn" onClick={onClose}><LuArrowLeft aria-hidden="true" /> All applications</button>
        <div className="pf-view-id">
          <h2>{d ? <><Lang id={d.language} name={d.language} /> {d.label}</> : "Profile"}</h2>
          <span className="cs-sub">
            {d?.agent_name}{s ? ` · on-demand profile by ${s.requested_by || "—"}` : " · stored profiles"}
            {d?.range?.from ? ` · ${when(d.range.from)} – ${when(d.range.to)}` : ""}
          </span>
        </div>
        <div className="pf-view-actions">
          {!sid && (
            <select aria-label="Time range" value={hours} onChange={(e) => onRange(Number(e.target.value))}>
              {RANGES.map(([h, l]) => <option key={h} value={h}>{l}</option>)}
            </select>
          )}
          <button type="button" className="cs-btn" onClick={load}><LuRefreshCw aria-hidden="true" /> Refresh</button>
          {s && active && isAdmin && <button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={cancel}><LuSquare aria-hidden="true" /> Stop now</button>}
          {s && !active && isAdmin && !confirm && <button type="button" className="cs-btn" onClick={() => setConfirm(true)}><LuTrash2 aria-hidden="true" /> Delete</button>}
          {confirm && (
            <span className="pf-confirm" role="group" aria-label="Confirm delete">Delete this profile?
              <button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={remove}>Delete</button>
              <button type="button" className="cs-btn" onClick={() => setConfirm(false)}>Cancel</button></span>
          )}
        </div>
      </div>
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      {s && active && (
        <div className="cs-msg pf-running" role="status">
          <LuRadio aria-hidden="true" /> Profiling… {s.progress}% of {fmtDur(s.duration_s * 1000)} — {s.samples.toLocaleString("en-IN")} samples so far. The graph below fills in every few seconds.
          <span className="pf-progress" aria-hidden="true"><i style={{ width: `${s.progress}%` }} /></span>
        </div>
      )}
      {s && s.state === "failed" && <div className="cs-msg cs-msg-err" role="alert">The profile failed: {s.error}{s.hint ? ` — ${s.hint}` : ""}</div>}
      {s && !active && s.state !== "failed" && s.error && <div className="cs-msg wv-warn" role="note">{s.error}</div>}
      {!d && !err && <div className="cs-empty">Loading…</div>}
      {d && (
        <>
          <div className="apm-kpis">
            <div className="cs-card apm-kpi"><span className="apm-kpi-l">Thread time sampled</span><span className="apm-kpi-v">{fmtDur(d.thread_ms)}</span>
              <span className="apm-kpi-d">{d.samples.toLocaleString("en-IN")} samples in {d.slices} slice{d.slices === 1 ? "" : "s"}</span></div>
            <div className="cs-card apm-kpi"><span className="apm-kpi-l">Busy threads (average)</span><span className="apm-kpi-v">{d.busy != null ? d.busy.toFixed(2) : "—"}</span>
              <span className="apm-kpi-d">1.00 = one thread working all the time</span></div>
            <div className="cs-card apm-kpi"><span className="apm-kpi-l">Profiled for</span><span className="apm-kpi-v">{fmtDur(d.profiled_seconds * 1000)}</span>
              <span className="apm-kpi-d">{Object.keys(d.tools || {}).join(", ") || "—"}</span></div>
            <div className="cs-card apm-kpi"><span className="apm-kpi-l">Heaviest function</span><span className="apm-kpi-v pf-kpi-fn" title={d.top?.[0]?.name}>{d.top?.[0]?.name || "—"}</span>
              <span className="apm-kpi-d">{d.top?.[0] ? `${d.top[0].self_pct}% of the time in its own code` : ""}</span></div>
          </div>
          {(d.truncated || (d.notes || []).length > 0) && (
            <div className="cs-sub pf-notes">
              {d.truncated && <span>Very many distinct stacks: the lightest were summed into “(other stacks)”. </span>}
              {(d.notes || []).map((n) => <span key={n}>{n}. </span>)}
            </div>
          )}
          {d.slices === 0 ? (
            <div className="cs-empty">{sid ? (active ? "Waiting for the first slice from the agent (up to 30 seconds)…" : "This profile has no samples.")
              : "No stored profile in this range. Use Profile now, or switch Always on for this application."}</div>
          ) : (
            <>
              {tl.length > 1 && (
                <div className="cs-card pf-card">
                  <div className="pf-card-head"><h3>Activity over time</h3><span className="cs-sub">busy threads per slice</span></div>
                  <ResponsiveContainer width="100%" height={110}>
                    <BarChart data={tl} margin={{ top: 4, right: 8, bottom: 0, left: -18 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />
                      <XAxis dataKey="label" tick={{ fontSize: 11, fill: "var(--muted)" }} interval="preserveStartEnd" minTickGap={40} />
                      <YAxis tick={{ fontSize: 11, fill: "var(--muted)" }} />
                      <Tooltip contentStyle={{ fontSize: 12, background: "var(--surface)", border: "1px solid var(--border-strong)", borderRadius: 8, color: "var(--text)" }}
                        formatter={(v) => [Number(v).toFixed(2), "busy threads"]} cursor={{ fill: "var(--sunken)" }} />
                      <Bar isAnimationActive={false} dataKey="busy" fill="var(--accent)" />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              )}
              <div className="cs-card pf-card">
                <div className="pf-card-head"><h3><LuFlame aria-hidden="true" /> Flame graph</h3>
                  <label className="pf-search"><LuSearch aria-hidden="true" />
                    <input type="search" aria-label="Search functions" placeholder="Search a function, class or file" value={q} onChange={(e) => setQ(e.target.value)} /></label>
                </div>
                <FlameGraph tree={d.tree} search={q} />
              </div>
              <div className="cs-card pf-card" data-testid="pf-top">
                <div className="pf-card-head"><h3>Heaviest functions</h3>
                  <span className="cs-sub">self = time in the function's own code; total = including what it calls</span></div>
                <div className="pf-table-wrap">
                  <table className="cs-table pf-table">
                    <thead><tr><th>Function</th><th className="pf-num">Self</th><th className="pf-num">Self %</th><th className="pf-num">Total</th><th className="pf-num">Total %</th></tr></thead>
                    <tbody>
                      {top.map((r) => (
                        <tr key={r.name}>
                          <td><button type="button" className="ip-link pf-fn" title={`Highlight ${r.name} in the flame graph`} onClick={() => setQ(r.name)}>{r.name}</button>
                            <span className="pf-bar" aria-hidden="true"><i style={{ width: `${Math.min(100, r.self_pct)}%` }} /></span></td>
                          <td className="pf-num">{fmtDur(r.self_ms)}</td><td className="pf-num">{r.self_pct}%</td>
                          <td className="pf-num">{fmtDur(r.total_ms)}</td><td className="pf-num">{r.total_pct}%</td>
                        </tr>
                      ))}
                      {top.length === 0 && <tr><td colSpan={5}><div className="cs-empty">No function matches “{q}”.</div></td></tr>}
                    </tbody>
                  </table>
                </div>
              </div>
            </>
          )}
        </>
      )}
    </div>
  );
}

/* ── the tab ───────────────────────────────────────────────────────────────── */
export default function ApmProfiling({ agent, sid, appKey, range, isAdmin = false, onPatch }) {
  const [meta, setMeta] = useState(null);
  const [targets, setTargets] = useState(null);
  const [tErr, setTErr] = useState(null);
  const [loading, setLoading] = useState(false);
  const [sessions, setSessions] = useState([]);
  const [apps, setApps] = useState([]);
  const [msg, setMsg] = useState(null);
  const hours = RANGES.some(([h]) => h === Number(range)) ? Number(range) : 1;

  const loadMeta = useCallback(async () => {
    try { setMeta((await api.get("/apm/profiling/agents", opt)).data?.data); } catch (e) { setTErr(errText(e)); }
  }, []);
  const loadLists = useCallback(async () => {
    try {
      const [s, a] = await Promise.all([api.get("/apm/profiling/sessions", { params: { limit: 30, ...(agent ? { agent } : {}) }, ...opt }),
        api.get("/apm/profiling/applications", opt)]);
      setSessions(s.data?.data?.sessions || []); setApps(a.data?.data?.applications || []);
    } catch { /* the lists are secondary; the table shows its own error */ }
  }, [agent]);
  const loadTargets = useCallback(async () => {
    if (!agent) { setTargets(null); return; }
    setLoading(true);
    try { setTargets((await api.get("/apm/profiling/targets", { params: { agent }, ...opt })).data?.data); setTErr(null); }
    catch (e) { setTargets(null); setTErr(errText(e)); }
    finally { setLoading(false); }
  }, [agent]);
  useEffect(() => { loadMeta(); }, [loadMeta]);
  useEffect(() => { loadTargets(); loadLists(); }, [loadTargets, loadLists]);
  const anyActive = sessions.some((s) => s.active);
  useEffect(() => {
    if (!anyActive) return undefined;
    const t = setInterval(loadLists, 4000);
    return () => clearInterval(t);
  }, [anyActive, loadLists]);
  const changed = useCallback(() => { loadTargets(); loadLists(); loadMeta(); }, [loadTargets, loadLists, loadMeta]);

  const agents = meta?.agents || [];
  const cur = agents.find((a) => a.agent_name === agent);
  const open = (p) => onPatch({ psid: null, papp: null, ...p });

  if (sid || appKey) {
    const viewAgent = agent || apps.find((a) => a.key === appKey)?.agent_name || "";
    return <ProfileView sid={sid || null} agent={viewAgent} appKey={appKey} hours={hours} isAdmin={isAdmin}
      onClose={() => onPatch({ psid: null, papp: null })} onRange={(h) => onPatch({ prange: h })} onChanged={changed} />;
  }

  return (
    <div className="pf-page">
      <div className="cs-card pf-intro">
        <div className="pf-intro-text">
          <h2><LuFlame aria-hidden="true" /> Code-level profiling</h2>
          <p className="cs-lede">See which functions a Java, Python, Node.js, PHP or .NET application spends its time in — on demand for a chosen
            time, or all the time at a low rate. The agent samples the running process from outside with the runtime's own profiler: no code
            change, no restart. Needs agent 9.6.2.</p>
        </div>
        <label className="cs-field pf-agent">Agent
          <select value={agent || ""} onChange={(e) => onPatch({ agent: e.target.value || null })}>
            <option value="">Choose an agent…</option>
            {agents.map((a) => <option key={a.agent_name} value={a.agent_name}>{a.agent_name}{a.host_name && a.host_name !== a.agent_name ? ` (${a.host_name})` : ""}{a.online ? "" : " — offline"}{a.too_old ? ` — agent ${a.agent_version}` : ""}{a.always_on ? ` — ${a.always_on} always on` : ""}</option>)}
          </select></label>
      </div>
      {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
      {!isAdmin && <div className="cs-sub">Starting a profile or changing always-on profiling needs an administrator; you can open every stored profile.</div>}

      {agent && (
        <div className="cs-card pf-card">
          <div className="pf-card-head"><h3>Applications on {agent}</h3>
            <button type="button" className="cs-btn" onClick={loadTargets} disabled={loading}><LuRefreshCw aria-hidden="true" /> {loading ? "Asking the agent…" : "Refresh"}</button></div>
          {cur?.too_old && <div className="cs-msg wv-warn" role="note">This agent runs {cur.agent_version}. Code-level profiling needs agent 9.6.2: update it under Administration → Agent updates.</div>}
          {tErr && <div className="cs-msg cs-msg-err" role="alert">{tErr}</div>}
          {loading && !targets && <div className="cs-empty">Asking the agent which applications it sees…</div>}
          {targets && (targets.targets.length === 0 ? (
            <div className="cs-empty">The agent sees no Java, Python, Node.js, PHP or .NET application on this machine right now.</div>
          ) : (
            <div className="pf-table-wrap">
              <table className="cs-table pf-table pf-targets">
                <thead><tr><th>Language</th><th>Application</th><th className="pf-num">CPU</th><th className="pf-num">Memory</th><th>Profiler</th><th>Always on</th><th>Actions</th></tr></thead>
                <tbody>
                  {targets.targets.map((t) => <TargetRow key={t.key} t={t} agent={agent} isAdmin={isAdmin} onChanged={changed} onOpen={open} onMessage={setMsg} />)}
                </tbody>
              </table>
            </div>
          ))}
        </div>
      )}

      <div className="cs-card pf-card" data-testid="pf-sessions">
        <div className="pf-card-head"><h3>On-demand profiles</h3><span className="cs-sub">{agent ? `on ${agent}` : "all agents"} · kept {meta?.limits?.keep_session_days ?? 90} days</span></div>
        {sessions.length === 0 ? <div className="cs-empty">No on-demand profile yet. Choose an agent and press Profile now on an application.</div> : (
          <div className="pf-table-wrap">
            <table className="cs-table pf-table">
              <thead><tr><th>Started</th><th>Agent</th><th>Application</th><th>Length</th><th>State</th><th className="pf-num">Samples</th><th>By</th><th /></tr></thead>
              <tbody>
                {sessions.map((s) => (
                  <tr key={s.id}>
                    <td>{when(s.created_at)}</td><td>{s.agent_name}</td>
                    <td><Lang id={s.language} name={s.language} /> {s.label}</td>
                    <td>{fmtDur(s.duration_s * 1000)}</td>
                    <td><span className={`cs-badge ${STATE_TONE[s.state] || ""}`}>{s.state}{s.active ? ` ${s.progress}%` : ""}</span>
                      {s.state === "failed" && <span className="cs-sub pf-err" title={`${s.error || ""} ${s.hint || ""}`}>{s.error}</span>}</td>
                    <td className="pf-num">{s.samples.toLocaleString("en-IN")}</td><td>{s.requested_by || "—"}</td>
                    <td><button type="button" className="cs-btn" disabled={s.state === "failed" && !s.slices} onClick={() => open({ psid: s.id })}><LuFlame aria-hidden="true" /> Open</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="cs-card pf-card" data-testid="pf-apps">
        <div className="pf-card-head"><h3>Applications with stored profiles</h3><span className="cs-sub">always-on samples are kept {meta?.limits?.keep_always_days ?? 14} days</span></div>
        {apps.length === 0 ? <div className="cs-empty">Nothing stored yet.</div> : (
          <div className="pf-table-wrap">
            <table className="cs-table pf-table">
              <thead><tr><th>Agent</th><th>Application</th><th>First profile</th><th>Last profile</th><th className="pf-num">Slices</th><th className="pf-num">Samples</th><th /></tr></thead>
              <tbody>
                {apps.map((a) => (
                  <tr key={`${a.agent_name}|${a.key}`}>
                    <td>{a.agent_name}</td><td><Lang id={a.language} name={a.language_name} /> {a.label}</td>
                    <td>{when(a.from)}</td><td>{when(a.to)}</td><td className="pf-num">{a.slices.toLocaleString("en-IN")}</td><td className="pf-num">{a.samples.toLocaleString("en-IN")}</td>
                    <td><button type="button" className="cs-btn" onClick={() => onPatch({ agent: a.agent_name, papp: a.key, psid: null })}><LuFlame aria-hidden="true" /> Open</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

export { pct };
