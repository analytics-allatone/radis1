import React, { useCallback, useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { LuImage, LuPlus, LuRadar, LuRefreshCw, LuShieldCheck, LuTriangleAlert } from "react-icons/lu";

import api from "../api/api";
import VaptBranding from "./VaptBranding";
import VaptScan from "./VaptScan";
import VaptTarget from "./VaptTarget";
import { Progress, SevCounts } from "./VaptBits";
import { AUTH_LABEL, errText, sevTone, when } from "./vapt";
import "../Console/Console.css";
import "../Waf/WafDrill.css";
import "./Vapt.css";

const TABS = [["targets", "Targets & scans", LuRadar], ["branding", "Report branding", LuImage]];

function AddTarget({ onAdded }) {
  const [url, setUrl] = useState("");
  const [label, setLabel] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  const submit = async (e) => {
    e.preventDefault();
    if (!url.trim()) { setErr("Enter the URL of the web application."); return; }
    setBusy(true); setErr("");
    try {
      const r = await api.post("/vapt/targets", { url: url.trim(), label: label.trim() || null }, { skipGlobalLoader: true });
      setUrl(""); setLabel("");
      onAdded(r.data?.data);
    } catch (ex) { setErr(errText(ex)); } finally { setBusy(false); }
  };

  return (
    <form className="cs-card vapt-add" onSubmit={submit} aria-label="Add a target">
      <h2>Add a web application</h2>
      <div className="vapt-add-row">
        <div className="cs-field vapt-grow">
          <label htmlFor="vapt-url">URL</label>
          <input id="vapt-url" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://app.allatone.in/"
            autoComplete="off" spellCheck={false} />
        </div>
        <div className="cs-field">
          <label htmlFor="vapt-label">Name (optional)</label>
          <input id="vapt-label" value={label} onChange={(e) => setLabel(e.target.value)} placeholder="Customer portal" />
        </div>
        <button type="submit" className="cs-btn cs-btn-primary" disabled={busy}><LuPlus aria-hidden="true" /> Add target</button>
      </div>
      <p className="cs-sub">Only applications you own or are authorised to test. Hostnames protected by this console's WAF are
        authorised at once; others are verified with a token file or DNS TXT record, or an admin records a written authorisation.</p>
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
    </form>
  );
}

function AuthBadge({ t }) {
  if (t.authorised) return <span className="cs-badge cs-badge-success" title={t.auth_reason}>{AUTH_LABEL[t.auth_method] || t.auth_method}</span>;
  return <span className="cs-badge cs-badge-warning" title={t.auth_reason}>{t.auth_method === "none" ? "Not authorised" : "Authorisation expired"}</span>;
}

export default function VaptPage() {
  const [params, setParams] = useSearchParams();
  const tab = TABS.some(([k]) => k === params.get("tab")) ? params.get("tab") : "targets";
  const scanId = params.get("scan") ? Number(params.get("scan")) : null;
  const setParam = (k, v) => setParams((p) => {
    const n = new URLSearchParams(p);
    if (v == null || v === "") n.delete(k); else n.set(k, v);
    return n;
  }, { replace: true });

  const [data, setData] = useState(null);
  const [err, setErr] = useState("");
  const [targetId, setTargetId] = useState(null);
  const [notice, setNotice] = useState("");
  const timer = useRef(null);

  const load = useCallback(() => {
    api.get("/vapt/overview", { skipGlobalLoader: true })
      .then((r) => { setData(r.data?.data); setErr(""); })
      .catch((e) => setErr(errText(e)));
  }, []);
  useEffect(() => { load(); }, [load]);

  // poll while something runs
  const running = data?.running || [];
  useEffect(() => {
    clearInterval(timer.current);
    if (running.length) timer.current = setInterval(load, 2500);
    return () => clearInterval(timer.current);
  }, [running.length, load]);

  const you = data?.you || {};
  const targets = data?.targets || [];
  const runningFor = (id) => running.find((s) => s.target_id === id);

  return (
    <div className="cs-page vapt-root">
      <div className="cs-head">
        <div>
          <h1><LuShieldCheck aria-hidden="true" /> VAPT · Web application assessment</h1>
          <p className="cs-lede">Automated, non-destructive baseline assessment of your own web applications with a branded report.</p>
        </div>
        <div className="cs-filters">
          <button type="button" className="cs-btn" onClick={load}><LuRefreshCw aria-hidden="true" /> Refresh</button>
        </div>
      </div>

      <div className="vapt-honest" role="note">
        <LuTriangleAlert aria-hidden="true" />
        <p><b>Automated baseline assessment — not a full manual penetration test.</b> Checks use GET, HEAD and OPTIONS only (no
          state-changing payloads, no brute force, no denial-of-service): TLS, HTTPS/HSTS, security headers, cookies, CORS,
          methods, version disclosure, exposed files, directory listing, mixed content, open redirect and reflected input with
          harmless markers. Business logic, authenticated areas and chained attacks need a manual test.</p>
      </div>

      <div className="vapt-tabs" role="tablist" aria-label="VAPT views">
        {TABS.map(([k, l, Icon]) => (
          <button type="button" role="tab" key={k} aria-selected={tab === k} className="vapt-tab" id={`vapt-tab-${k}`}
            aria-controls={`vapt-panel-${k}`} onClick={() => setParam("tab", k === "targets" ? null : k)}>
            <Icon aria-hidden="true" /> {l}
          </button>
        ))}
      </div>

      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      {notice && <div className="cs-msg cs-msg-ok" role="status">{notice}</div>}

      <div role="tabpanel" id={`vapt-panel-${tab}`} aria-labelledby={`vapt-tab-${tab}`} className="vapt-view">
        {tab === "branding" && data && (
          <VaptBranding branding={data.branding} isAdmin={you.is_admin} onSaved={() => { load(); }} />
        )}
        {tab === "targets" && (
          <>
            {you.can_scan && <AddTarget onAdded={(t) => { load(); setTargetId(t.id);
              setNotice(t.authorised ? `${t.hostname} is protected by this console's WAF and authorised.` : ""); }} />}

            {running.length > 0 && (
              <section className="cs-card" aria-label="Scans in progress">
                <h2>In progress</h2>
                {running.map((s) => (
                  <button type="button" key={s.id} className="vapt-running" onClick={() => setParam("scan", s.id)}>
                    <span className="vapt-running-host">{s.hostname} <span className="cs-sub">scan #{s.id}</span></span>
                    <Progress scan={s} />
                  </button>
                ))}
              </section>
            )}

            <section className="cs-card" aria-label="Targets">
              <h2>Targets</h2>
              {!data && !err && <div className="cs-empty">Loading…</div>}
              {data && targets.length === 0 && (
                <div className="cs-empty">No targets yet. {you.can_scan
                  ? "Add the URL of a web application above to start."
                  : "An analyst or admin adds targets; you can view their reports here."}</div>
              )}
              {targets.length > 0 && (
                <div className="cs-table-wrap">
                  <table className="cs-table vapt-targets">
                    <thead><tr><th>Application</th><th>Authorisation</th><th>Last scan</th><th>Findings</th><th /></tr></thead>
                    <tbody>
                      {targets.map((t) => {
                        const r = runningFor(t.id);
                        const ls = t.last_scan;
                        return (
                          <tr key={t.id}>
                            <td>
                              <button type="button" className="vapt-link" onClick={() => setTargetId(t.id)}>{t.label || t.hostname}</button>
                              <div className="cs-sub vapt-mono">{t.base_url}</div>
                            </td>
                            <td><AuthBadge t={t} /></td>
                            <td>
                              {r ? <Progress scan={r} /> : ls ? (
                                <>
                                  <span className={`cs-badge ${sevTone(ls.risk_rating)}`}>{ls.risk_rating} · {ls.risk_score}/100</span>
                                  <div className="cs-sub">{when(ls.finished_at)}{ls.partial ? " · partial" : ""}</div>
                                </>
                              ) : <span className="cs-sub">Never scanned</span>}
                            </td>
                            <td>{ls ? <SevCounts counts={ls.counts} compact /> : <span className="cs-sub">—</span>}</td>
                            <td className="vapt-actions">
                              {ls && <button type="button" className="cs-btn" onClick={() => setParam("scan", ls.id)}>Results</button>}
                              <button type="button" className="cs-btn" onClick={() => setTargetId(t.id)}>
                                {t.authorised ? "Scan / manage" : "Authorise"}
                              </button>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
              {data?.limits && (
                <p className="cs-sub">Limits: {data.limits.max_rps} requests/s and {data.limits.max_requests} requests per scan,
                  at most {Math.round(data.limits.max_scan_seconds / 60)} min per scan, {data.limits.max_concurrent} scan(s) at a
                  time, {data.limits.cooldown_seconds} s between scans of one target. Every scan is recorded in the activity log.</p>
              )}
            </section>
          </>
        )}
      </div>

      {targetId && (
        <VaptTarget id={targetId} you={you} onClose={() => setTargetId(null)} onChanged={load}
          onOpenScan={(id) => { setTargetId(null); setParam("scan", id); }} />
      )}
      {scanId && <VaptScan id={scanId} you={you} onClose={() => { setParam("scan", null); load(); }}
        onOpenScan={(id) => setParam("scan", id)} />}
    </div>
  );
}
