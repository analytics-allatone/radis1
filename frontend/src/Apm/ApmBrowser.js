import React, { useCallback, useEffect, useState } from "react";

import api from "../api/api";
import { countryName } from "../Waf/ListEditor";
import { fmtMs, fmtNum } from "./apmFormat";
import MinuteLine from "./MinuteLine";

/* v9.14.0 - APM, Browser: the time a page takes in the visitor's browser, by phase, with a drill-down
   by page, browser and country; and where the script that measures it runs. */

const q = { skipGlobalLoader: true };
const errText = (e) => e?.response?.data?.detail || e?.response?.data?.message || e?.message || "the request failed";
const PHASE_CLASS = { redirect_ms: "p-redirect", dns_ms: "p-dns", connect_ms: "p-connect", wait_ms: "p-wait", download_ms: "p-download", dom_ms: "p-dom", load_ms: "p-load" };
const PHASE_SHORT = { redirect_ms: "Redirects", dns_ms: "DNS", connect_ms: "Connection", wait_ms: "Server", download_ms: "Download", dom_ms: "Building the page", load_ms: "Images, late scripts" };
const FILTER_LABEL = { site: "Site", path: "Page", browser: "Browser", country: "Country" };

export function PhaseBar({ phases, total, label }) {
  const list = Array.isArray(phases) ? phases : Object.entries(phases || {}).map(([key, v]) => ({ key, avg_ms: v || 0 }));
  const sum = list.reduce((a, p) => a + (p.avg_ms || 0), 0) || 1;
  return (
    <div className="apm-pb" role="img" aria-label={`${label}: ${list.filter((p) => p.avg_ms > 0).map((p) => `${PHASE_SHORT[p.key]} ${fmtMs(p.avg_ms)}`).join(", ")}${total ? `; whole load ${fmtMs(total)}` : ""}`}>
      {list.filter((p) => p.avg_ms > 0).map((p) => (
        <i key={p.key} className={PHASE_CLASS[p.key]} style={{ width: `${Math.max(0.6, (100 * p.avg_ms) / sum)}%` }} title={`${PHASE_SHORT[p.key]}: ${fmtMs(p.avg_ms)}`} />))}
    </div>);
}

function Breakdown({ title, rows, field, onPick, name = (v) => v, hint }) {
  if (!rows || rows.length === 0) return null;
  return (
    <div className="cs-card apm-br-card">
      <h3>{title}</h3>
      {hint && <p className="cs-sub">{hint}</p>}
      <div className="cs-table-wrap"><table className="cs-table">
        <thead><tr><th scope="col">{FILTER_LABEL[field]}</th><th scope="col" className="apm-num">Loads</th><th scope="col" className="apm-num">Average</th>
          <th scope="col" className="apm-num">p75</th><th scope="col" className="apm-num">Server</th><th scope="col" className="apm-num">In the browser</th><th scope="col" className="apm-num">Network</th></tr></thead>
        <tbody>{rows.map((r) => (
          <tr key={String(r[field])}>
            <th scope="row">{r[field] ? <button type="button" className="apm-link" onClick={() => onPick(field, r[field])} aria-label={`Only ${FILTER_LABEL[field].toLowerCase()} ${name(r[field])}`}>{name(r[field])}</button> : <span className="cs-sub">not known</span>}</th>
            <td className="apm-num">{fmtNum(r.loads)}</td><td className="apm-num">{fmtMs(r.avg_ms)}</td><td className="apm-num">{fmtMs(r.p75_ms)}</td>
            <td className="apm-num">{fmtMs(r.server_ms)}</td><td className="apm-num">{fmtMs(r.browser_ms)}</td><td className="apm-num">{fmtMs(r.network_ms)}</td>
          </tr>))}</tbody>
      </table></div>
    </div>);
}

/* v9.15 - the answer of "Check": every step of the chain with what was found and what to do. */
export function CheckResult({ c, onClose, onAgain, busy }) {
  const [path, setPath] = useState(c.path || "/");
  return (
    <div className="apm-br-check" role="group" aria-label={`Check of ${c.hostname}`} data-testid="apm-br-check">
      <div className="apm-br-check-head"><b>Check of {c.hostname}{c.path ? ` ${c.path}` : ""}</b>
        <button type="button" className="cs-btn" onClick={onClose}>Close</button></div>
      {c.error && <div className="cs-msg cs-msg-err" role="alert">{c.error}</div>}
      {c.verdict && <p className={`apm-br-finding ${c.ok ? "" : "apm-br-bad"}`}>{c.verdict}</p>}
      <ol className="apm-br-steps">{(c.steps || []).map((s, i) => (
        <li key={`${s.step}-${i}`} className={s.ok === false ? "bad" : s.ok ? "ok" : "na"}>
          <span className={`cs-badge ${s.ok === false ? "cs-badge-danger" : s.ok ? "cs-badge-success" : "cs-badge-neutral"}`}>{s.ok === false ? "problem" : s.ok ? "ok" : "not checked"}</span>
          <span className="apm-br-step-text">{s.text}{s.fix && <span className="apm-br-fix">What to do: {s.fix}</span>}</span>
        </li>))}</ol>
      {onAgain && (
        <div className="apm-br-add">
          <div className="cs-field"><label htmlFor="apm-br-check-path">Page to check (path)</label>
            <input id="apm-br-check-path" value={path} maxLength={300} disabled={busy} onChange={(e) => setPath(e.target.value)} placeholder="/login" /></div>
          <button type="button" className="cs-btn" disabled={busy || !path.startsWith("/")} onClick={() => onAgain(path)}>{busy ? "Checking..." : "Check this page"}</button>
        </div>)}
    </div>);
}

const ERR_KIND = { script: "Script error", promise: "Failed promise", resource: "File that did not load" };

/* v9.15 - errors the visitors' browsers reported. */
export function BrowserErrors({ e }) {
  const [open, setOpen] = useState(null);
  if (!e) return null;
  return (
    <div className="cs-card apm-br-card" data-testid="apm-br-errors">
      <h3>Errors in the browser</h3>
      {e.total === 0 ? <div className="cs-empty">No page reported an error in this window. The script reports a failing script, a promise nobody handled, and an image, script or style sheet that did not load.</div> : (<>
        <div className="apm-stats">
          <div className="apm-stat"><span>Errors</span><b>{fmtNum(e.total)}</b></div>
          <div className="apm-stat"><span>Script errors</span><b>{fmtNum(e.by_kind?.script || 0)}</b></div>
          <div className="apm-stat"><span>Failed promises</span><b>{fmtNum(e.by_kind?.promise || 0)}</b></div>
          <div className="apm-stat"><span>Files that did not load</span><b>{fmtNum(e.by_kind?.resource || 0)}</b></div>
        </div>
        {e.series?.length > 1 && <MinuteLine title="Errors" points={e.series} step={e.step_seconds} lines={[{ key: "errors", name: "Errors", color: "var(--danger)" }]} format={(v) => fmtNum(v)} />}
        <ul className="apm-br-errs">{e.groups.map((g, i) => (
          <li key={`${g.kind}-${g.message}-${g.src}-${g.line}`}>
            <div className="apm-br-err-head">
              <span className="cs-badge cs-badge-danger">{ERR_KIND[g.kind] || g.kind}</span>
              <b className="apm-br-err-msg">{g.message || "(no message)"}</b>
              <span className="apm-num">{fmtNum(g.count)} time(s)</span>
            </div>
            <div className="cs-sub apm-mono">{g.src ? `${g.src}${g.line ? `, line ${g.line}` : ""}` : "file not reported by the browser"}</div>
            <button type="button" className="cs-btn apm-br-more" aria-expanded={open === i} onClick={() => setOpen(open === i ? null : i)}>{open === i ? "Less" : "Who saw it"}</button>
            {open === i && (
              <div className="cs-sub">{fmtNum(g.visitors)} visitor address(es), {fmtNum(g.pages)} page(s), for example <span className="apm-mono">{g.example_page}</span>. Browsers: {(g.browsers || []).filter(Boolean).join(", ") || "not known"}.
                First {new Date(g.first).toLocaleString("en-IN")}, last {new Date(g.last).toLocaleString("en-IN")}.</div>)}
          </li>))}</ul>
        {e.by_path?.length > 0 && (
          <div className="cs-table-wrap"><table className="cs-table">
            <thead><tr><th scope="col">Page</th><th scope="col" className="apm-num">Errors</th></tr></thead>
            <tbody>{e.by_path.map((p) => <tr key={p.path}><th scope="row" className="apm-mono">{p.path}</th><td className="apm-num">{fmtNum(p.errors)}</td></tr>)}</tbody>
          </table></div>)}
        <p className="cs-sub">{e.note}</p>
      </>)}
    </div>);
}

export function BrowserSetup({ isAdmin, onChanged }) {
  const [s, setS] = useState(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState(null);
  const [name, setName] = useState("");
  const [del, setDel] = useState(null);
  const [copied, setCopied] = useState(null);
  const [check, setCheck] = useState(null);
  const [checking, setChecking] = useState(null);
  const runCheck = async (w, path = "/") => {
    setChecking(w.id); setCheck(null);
    try { const r = await api.get("/apm/browser/check", { params: { site_id: w.id, path }, ...q }); setCheck({ ...(r.data?.data || {}), hostname: w.hostname, id: w.id }); }
    catch (e) { setCheck({ hostname: w.hostname, id: w.id, path, error: errText(e), steps: [] }); }
    setChecking(null);
  };
  const load = useCallback(() => api.get("/apm/browser/setup", q).then((r) => setS(r.data?.data || null)).catch((e) => setMsg({ ok: false, text: errText(e) })), []);
  useEffect(() => { load(); }, [load]);
  const act = async (fn) => {
    setBusy(true); setMsg(null);
    try { const r = await fn(); setMsg({ ok: true, text: r.data?.message || "Done." }); setDel(null); await load(); if (onChanged) onChanged(); }
    catch (e) { setMsg({ ok: false, text: errText(e) }); }
    setBusy(false);
  };
  const copy = async (id, text) => { try { await navigator.clipboard.writeText(text); setCopied(id); setTimeout(() => setCopied(null), 1500); } catch (e) { setCopied(null); } };
  if (!s) return <div className="cs-sub" role="status">Loading where the script runs...</div>;
  const waf = s.waf_sites || [];
  const apps = s.sites || [];
  return (
    <div className="cs-card apm-br-card" data-testid="apm-br-setup">
      <h3>Where the browser script runs</h3>
      <p className="cs-sub">{s.what_is_sent}</p>
      {msg && <div className={`cs-msg ${msg.ok ? "cs-msg-ok" : "cs-msg-err"}`} role={msg.ok ? "status" : "alert"}>{msg.text}</div>}
      <h4 className="apm-section-title">Sites behind the WAF</h4>
      {waf.length === 0 ? <div className="cs-empty">No site is behind the WAF.</div> : (
        <div className="cs-table-wrap"><table className="cs-table">
          <thead><tr><th scope="col">Site</th><th scope="col">Script</th><th scope="col" className="apm-num">Page loads, 24 h</th><th scope="col"><span className="cs-sr">Action</span></th></tr></thead>
          <tbody>{waf.map((w) => (
            <tr key={w.id}>
              <th scope="row">{w.hostname}</th>
              <td><span className={`cs-badge ${w.enabled ? "cs-badge-success" : "cs-badge-neutral"}`}>{w.enabled ? "on" : "off"}</span></td>
              <td className="apm-num">{fmtNum(w.loads_24h)}</td>
              <td>{isAdmin && <button type="button" className="cs-btn" disabled={busy} aria-label={`${w.enabled ? "Switch off" : "Switch on"} the browser script for ${w.hostname}`}
                onClick={() => act(() => api.put(`/apm/browser/waf-sites/${w.id}`, { enabled: !w.enabled }, q))}>{w.enabled ? "Switch off" : "Switch on"}</button>}
                {" "}{isAdmin && <button type="button" className="cs-btn" disabled={checking === w.id} aria-label={`Check why ${w.hostname} sends or does not send browser times`}
                  onClick={() => runCheck(w)}>{checking === w.id ? "Checking..." : "Check"}</button>}</td>
            </tr>))}</tbody>
        </table></div>)}
      {check && <CheckResult c={check} busy={checking != null} onClose={() => setCheck(null)} onAgain={(p) => runCheck({ id: check.id, hostname: check.hostname }, p)} />}
      <p className="cs-sub">On: the gateways add one script tag to the site's HTML pages. No change to the application. The gateways must run 9.14.0 or later to forward the times
        (WAF, Gateways, Update gateways). "Check" fetches the site's page through each gateway and says which step of the chain is broken.</p>
      <h4 className="apm-section-title">Applications not behind the WAF</h4>
      {apps.length === 0 ? <div className="cs-empty">None registered.</div> : (
        <ul className="apm-wlcu">{apps.map((a) => (
          <li key={a.id}>
            <div><b>{a.name}</b> <span className="cs-sub">{fmtNum(a.loads_24h)} page load(s) in 24 h</span></div>
            <div className="cs-sub">Paste before &lt;/head&gt; of its pages:</div>
            <pre className="apm-br-snip" tabIndex={0}>{a.snippet}</pre>
            <div className="apm-wlc-btns">
              <button type="button" className="cs-btn" onClick={() => copy(a.id, a.snippet)}>{copied === a.id ? "Copied" : "Copy the line"}</button>
              {isAdmin && del !== a.id && <button type="button" className="cs-btn cs-btn-danger" disabled={busy} aria-label={`Remove ${a.name}`} onClick={() => setDel(a.id)}>Remove</button>}
            </div>
            {del === a.id && (
              <div className="apm-wlc-confirm" role="group" aria-label={`Remove ${a.name}`}>
                <span>Remove {a.name}? Times sent with its line are no longer accepted. What was received stays.</span>
                <button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={() => act(() => api.delete(`/apm/browser/sites/${a.id}`, q))}>Remove</button>
                <button type="button" className="cs-btn" disabled={busy} onClick={() => setDel(null)}>Cancel</button>
              </div>)}
          </li>))}</ul>)}
      {isAdmin && (
        <div className="apm-br-add">
          <div className="cs-field"><label htmlFor="apm-br-name">Host name of the application</label>
            <input id="apm-br-name" value={name} disabled={busy} maxLength={255} placeholder="erp.example.in" onChange={(e) => setName(e.target.value)} /></div>
          <button type="button" className="cs-btn cs-btn-primary" disabled={busy || !name.trim()}
            onClick={() => act(() => api.post("/apm/browser/sites", { name: name.trim() }, q)).then(() => setName(""))}>Make its script line</button>
        </div>)}
      <p className="cs-sub">{s.snippet_note}{!s.console_https ? ` This console is reached as ${s.console_url}, which is not https.` : ""}</p>
    </div>);
}

export default function ApmBrowser({ hours, site, tick, isAdmin = false }) {
  const [f, setF] = useState({});                // drill-down: {site, path, browser, country}
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const eff = { ...(site ? { site } : {}), ...f };
  const key = JSON.stringify(eff);
  const load = useCallback(() => {
    api.get("/apm/browser", { params: { hours, ...JSON.parse(key) }, ...q })
      .then((r) => { setD(r.data?.data || null); setErr(null); }).catch((e) => setErr(errText(e)));
  }, [hours, key]);
  useEffect(() => { load(); }, [load, tick]);
  const pick = (field, value) => setF((x) => ({ ...x, [field]: value }));
  const drop = (field) => setF((x) => { const n = { ...x }; delete n[field]; return n; });
  if (err) return <div className="cs-msg cs-msg-err" role="alert">{err}</div>;
  if (!d) return <div className="cs-sub" role="status">Loading the browser timings...</div>;
  const chips = Object.entries(f);
  return (
    <div className="apm-br" data-testid="apm-browser">
      {chips.length > 0 && (
        <div className="apm-br-chips" role="group" aria-label="Filters">
          {chips.map(([k, v]) => (
            <button key={k} type="button" className="apm-chip" onClick={() => drop(k)} aria-label={`Remove the filter ${FILTER_LABEL[k]} ${v}`}>
              {FILTER_LABEL[k]}: <b>{k === "country" ? countryName(v) : v}</b> <span aria-hidden="true">x</span></button>))}
          <button type="button" className="cs-btn" onClick={() => setF({})}>Show everything</button>
        </div>)}
      {d.loads === 0 ? (
        <div className="cs-empty">No page sent its browser times in this window{chips.length ? " for this filter" : ""}. Switch the script on below; the first numbers arrive with the next page a visitor opens. If the script is on and nothing arrives, press Check next to the site.</div>
      ) : (<>
        <div className="cs-card apm-br-card">
          <h3>Where a page load spends its time</h3>
          {d.finding && <p className="apm-br-finding">{d.finding}</p>}
          <div className="apm-stats">
            <div className="apm-stat"><span>Page loads</span><b>{fmtNum(d.loads)}</b></div>
            <div className="apm-stat"><span>Average</span><b>{fmtMs(d.avg_ms)}</b></div>
            <div className="apm-stat"><span>3 of 4 loads within</span><b>{fmtMs(d.p75_ms)}</b></div>
            <div className="apm-stat"><span>95 of 100 within</span><b>{fmtMs(d.p95_ms)}</b></div>
            <div className="apm-stat"><span>First byte</span><b>{fmtMs(d.ttfb_ms)}</b></div>
            <div className="apm-stat"><span>First content shown</span><b>{d.fcp_ms == null ? "-" : fmtMs(d.fcp_ms)}</b></div>
            <div className="apm-stat"><span>Main content shown (3 of 4)</span><b>{d.lcp_p75_ms == null ? "-" : fmtMs(d.lcp_p75_ms)}</b></div>
          </div>
          <PhaseBar phases={d.phases} total={d.avg_ms} label="Average page load by phase" />
          <div className="cs-table-wrap"><table className="cs-table apm-br-phases">
            <thead><tr><th scope="col">Phase</th><th scope="col" className="apm-num">Average</th><th scope="col" className="apm-num">Share</th><th scope="col">What it is</th></tr></thead>
            <tbody>{d.phases.map((p) => (
              <tr key={p.key}><th scope="row"><i className={`apm-br-dot ${PHASE_CLASS[p.key]}`} aria-hidden="true" />{p.label}</th>
                <td className="apm-num">{fmtMs(p.avg_ms)}</td><td className="apm-num">{p.pct} %</td><td className="cs-sub">{p.what}</td></tr>))}</tbody>
          </table></div>
          <p className="cs-sub">The phases follow each other; the first and main content times overlap them. "Waiting for the server" is the part the other APM pages break down further (WAF, web server, application, database).</p>
        </div>
        <div className="cs-card apm-br-card">
          <MinuteLine title="Average page load" points={d.series} step={d.step_seconds}
            lines={[{ key: "avg_ms", name: "Whole load", color: "var(--accent)" }, { key: "server_ms", name: "Waiting for the server", color: "var(--apm-db)" }, { key: "browser_ms", name: "In the browser", color: "var(--apm-app)" }]}
            format={(v) => fmtMs(v)} />
        </div>
        <Breakdown title="By page" rows={d.by_path} field="path" onPick={pick} hint="Click a page to see its browsers, countries and slowest loads." />
        <Breakdown title="By browser" rows={d.by_browser} field="browser" onPick={pick} />
        <Breakdown title="By country" rows={d.by_country} field="country" onPick={pick} name={(c) => `${countryName(c)} (${c})`} />
        {!eff.site && <Breakdown title="By site" rows={d.by_site} field="site" onPick={pick} />}
        <div className="cs-card apm-br-card">
          <h3>Slowest page loads</h3>
          <ul className="apm-br-slow">{d.slowest.map((s, i) => (
            <li key={`${s.at}-${i}`}>
              <div><b>{fmtMs(s.total_ms)}</b> <span className="apm-mono">{s.path}</span> <span className="cs-sub">{s.site} - {s.browser}, {s.device}{s.country ? ` - ${countryName(s.country)}` : ""} - {new Date(s.at).toLocaleString("en-IN")}</span></div>
              <PhaseBar phases={s.phases} total={s.total_ms} label={`Load of ${s.path}`} />
              <div className="cs-sub">{Object.entries(s.phases).filter(([, v]) => v > 0).sort((a, b) => b[1] - a[1]).slice(0, 3).map(([k, v]) => `${PHASE_SHORT[k]} ${fmtMs(v)}`).join(" - ")}</div>
            </li>))}</ul>
        </div>
      </>)}
      <BrowserErrors e={d.errors} />
      <BrowserSetup isAdmin={isAdmin} onChanged={load} />
    </div>);
}
