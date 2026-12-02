import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { LuArrowLeft, LuFileDown, LuFileText, LuGitCompare, LuSquare, LuX } from "react-icons/lu";

import api from "../api/api";
import VaptChecks, { CheckSnapshot } from "./VaptChecks";
import VaptReport from "./VaptReport";
import { Progress } from "./VaptBits";
import {
  ACTIVE, SEVERITIES, SEV_LABEL, STATUS_LABEL, countBy, duration, errText, filterFindings, sevTone, statusTone, when,
} from "./vapt";

const SNIP_LABEL = { nginx: "nginx", apache: "Apache httpd", iis: "IIS (web.config)" };

export function FindingPanel({ f, check, onClose }) {
  const snippetKeys = ["nginx", "apache", "iis", ...Object.keys(f.snippets || {})]
    .filter((k, i, all) => f.snippets?.[k] && all.indexOf(k) === i);
  const [snip, setSnip] = useState(snippetKeys[0] || null);
  useEffect(() => {
    const onKey = (e) => { if (e.key === "Escape") { e.stopPropagation(); onClose(); } };
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  }, [onClose]);
  const ev = f.evidence || {};
  return (
    <div className="wd-scrim vapt-top" onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="wd-panel vapt-panel" role="dialog" aria-label={`Finding: ${f.title}`}>
        <div className="wd-head wd-head-panel">
          <div className="wd-id">
            <div>
              <span className="wd-kicker">{f.owasp_name}</span>
              <strong>{f.title}</strong>
            </div>
          </div>
          <button type="button" className="wd-close" onClick={onClose} aria-label="Close finding"><LuX aria-hidden="true" /></button>
        </div>
        <div className="cs-row" style={{ justifyContent: "flex-start" }}>
          <span className={`cs-badge ${sevTone(f.severity)}`}>{SEV_LABEL[f.severity]}</span>
          <span className="cs-badge">{f.confidence === "tentative" ? "Tentative — verify manually" : "Confirmed by response"}</span>
          {f.change && <span className={`cs-badge ${f.change === "new" ? "cs-badge-warning" : ""}`}>
            {f.change === "new" ? "New since previous scan" : "Also in previous scan"}</span>}
        </div>
        <div className="cs-sub vapt-mono vapt-wrap">{f.location}</div>
        <section><h3 className="vapt-h3">Impact</h3><p className="vapt-p">{f.impact}</p></section>
        <section>
          <h3 className="vapt-h3">Evidence</h3>
          {ev.note && <p className="cs-sub vapt-wrap">{ev.note}</p>}
          {ev.request && <pre className="vapt-pre" aria-label="Request">{ev.request}</pre>}
          {ev.response && <pre className="vapt-pre" aria-label="Response">{ev.response}</pre>}
        </section>
        <section><h3 className="vapt-h3">Remediation</h3><p className="vapt-p">{f.remediation}</p>
          {snippetKeys.length > 0 && (
            <>
              <div className="vapt-seg" role="tablist" aria-label="Server">
                {snippetKeys.map((k) => (
                  <button type="button" role="tab" key={k} aria-selected={snip === k} onClick={() => setSnip(k)}>{SNIP_LABEL[k] || k}</button>
                ))}
              </div>
              {snip && <pre className="vapt-pre">{f.snippets[snip]}</pre>}
            </>
          )}
        </section>
        {check && <section><CheckSnapshot check={check} compact /></section>}
        {f.references?.length > 0 && (
          <section><h3 className="vapt-h3">References</h3>
            <ul className="vapt-refs">{f.references.map((r) => <li key={r}><a href={r} target="_blank" rel="noreferrer noopener">{r}</a></li>)}</ul>
          </section>
        )}
      </div>
    </div>
  );
}

function Compare({ scan, others, onOpenScan }) {
  const [withId, setWithId] = useState(scan.previous_scan_id ? String(scan.previous_scan_id) : (others[0] ? String(others[0].id) : ""));
  const [d, setD] = useState(null);
  const [err, setErr] = useState("");
  useEffect(() => {
    if (!withId) return;
    setErr("");
    api.get(`/vapt/scans/${scan.id}/compare`, { params: { with: withId }, skipGlobalLoader: true })
      .then((r) => setD(r.data?.data)).catch((e) => { setD(null); setErr(errText(e)); });
  }, [scan.id, withId]);
  if (!others.length) return <div className="cs-empty">No other finished scan of this target to compare with yet — run the scan again after fixing issues.</div>;
  const List = ({ items, empty }) => (items.length === 0 ? <p className="cs-sub">{empty}</p> : (
    <ul className="vapt-cmp">{items.map((f) => (
      <li key={f.key}><span className={`cs-badge ${sevTone(f.severity)}`}>{SEV_LABEL[f.severity]}</span> {f.title}</li>
    ))}</ul>
  ));
  return (
    <div className="vapt-compare">
      <div className="cs-field vapt-narrow">
        <label htmlFor="vapt-cmp">Compare scan #{scan.id} with</label>
        <select id="vapt-cmp" value={withId} onChange={(e) => setWithId(e.target.value)}>
          {others.map((o) => <option key={o.id} value={o.id}>#{o.id} · {when(o.finished_at)} · {o.risk_rating || STATUS_LABEL[o.status]}</option>)}
        </select>
      </div>
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      {d && (
        <div className="vapt-cmp-grid">
          <div className="cs-card"><h3 className="vapt-h3">New ({d.new.length})</h3><List items={d.new} empty="Nothing new." /></div>
          <div className="cs-card"><h3 className="vapt-h3">Fixed ({d.fixed.length})</h3><List items={d.fixed} empty="Nothing fixed." /></div>
          <div className="cs-card"><h3 className="vapt-h3">Unchanged ({d.unchanged.length})</h3><List items={d.unchanged} empty="—" /></div>
        </div>
      )}
      <button type="button" className="cs-btn" onClick={() => onOpenScan(Number(withId))}>Open scan #{withId}</button>
    </div>
  );
}

/** Full-screen results of one scan: live progress, severity filters, findings, compare, report, PDF. */
export default function VaptScan({ id, you, onClose, onOpenScan }) {
  const [s, setS] = useState(null);
  const [err, setErr] = useState("");
  const [sev, setSev] = useState(new Set());
  const [q, setQ] = useState("");
  const [open, setOpen] = useState(null);
  const [view, setView] = useState("findings");
  const [others, setOthers] = useState([]);
  const [report, setReport] = useState(false);
  const [busy, setBusy] = useState("");
  const [confirmCancel, setConfirmCancel] = useState(false);
  const timer = useRef(null);

  const load = useCallback(() => {
    api.get(`/vapt/scans/${id}`, { skipGlobalLoader: true })
      .then((r) => { setS(r.data?.data); setErr(""); }).catch((e) => setErr(errText(e)));
  }, [id]);
  useEffect(() => { setS(null); setSev(new Set()); setView("findings"); load(); }, [load]);
  const active = s && ACTIVE.includes(s.status);
  useEffect(() => {
    clearInterval(timer.current);
    if (active) timer.current = setInterval(load, 2000);
    return () => clearInterval(timer.current);
  }, [active, load]);
  useEffect(() => {
    if (!s?.target_id || active) return;
    api.get("/vapt/scans", { params: { target_id: s.target_id }, skipGlobalLoader: true })
      .then((r) => setOthers((r.data?.data || []).filter((o) => o.id !== s.id && o.status === "completed")))
      .catch(() => setOthers([]));
  }, [s?.target_id, s?.id, active]);
  useEffect(() => {
    const onKey = (e) => { if (e.key === "Escape" && !open && !report) onClose(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose, open, report]);

  const findings = useMemo(() => s?.findings || [], [s]);
  const shown = useMemo(() => filterFindings(findings, sev, q), [findings, sev, q]);
  const counts = useMemo(() => countBy(findings), [findings]);
  const toggle = (k) => setSev((cur) => { const n = new Set(cur); if (n.has(k)) n.delete(k); else n.add(k); return n; });

  const pdf = async () => {
    setBusy("pdf"); setErr("");
    try {
      const r = await api.get(`/vapt/scans/${id}/report.pdf`, { responseType: "blob", skipGlobalLoader: true });
      const url = URL.createObjectURL(new Blob([r.data], { type: "application/pdf" }));
      const a = document.createElement("a");
      a.href = url; a.download = `VAPT_${s.hostname}_scan${s.id}.pdf`;
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 5000);
    } catch (e) {
      let m = errText(e);
      if (e?.response?.data instanceof Blob) { try { m = JSON.parse(await e.response.data.text()).detail || m; } catch (x) { /* keep */ } }
      setErr(m);
    } finally { setBusy(""); }
  };

  const cancel = async () => {
    setBusy("cancel");
    try { await api.post(`/vapt/scans/${id}/cancel`, {}, { skipGlobalLoader: true }); setConfirmCancel(false); load(); }
    catch (e) { setErr(errText(e)); } finally { setBusy(""); }
  };

  return (
    <div className="wd-full vapt-full" role="dialog" aria-label={`Scan ${id}`}>
      <div className="wd-head">
        <div className="wd-id">
          <button type="button" className="wd-close" onClick={onClose} aria-label="Back to targets"><LuArrowLeft aria-hidden="true" /></button>
          <div>
            <span className="wd-kicker">VAPT scan #{id}{s ? ` · ${when(s.started_at || s.created_at)}` : ""}</span>
            <strong>{s ? s.hostname : "Loading…"}
              {s && <span className={`cs-badge ${statusTone(s.status)}`}>{STATUS_LABEL[s.status] || s.status}{s.partial ? " · partial" : ""}</span>}
            </strong>
          </div>
        </div>
        {s && !active && (
          <div className="wd-actions">
            <button type="button" className="cs-btn" onClick={() => setReport(true)}><LuFileText aria-hidden="true" /> View report</button>
            <button type="button" className="cs-btn cs-btn-primary" onClick={pdf} disabled={busy === "pdf"}>
              <LuFileDown aria-hidden="true" /> {busy === "pdf" ? "Preparing…" : "Download PDF"}</button>
          </div>
        )}
        {s && active && you.can_scan && (
          <div className="wd-actions">
            {!confirmCancel ? (
              <button type="button" className="cs-btn cs-btn-danger" onClick={() => setConfirmCancel(true)}><LuSquare aria-hidden="true" /> Stop scan</button>
            ) : (
              <span role="alertdialog" aria-label="Confirm stop" className="vapt-inline-confirm">Stop now? Findings so far are kept.
                <button type="button" className="cs-btn cs-btn-danger" onClick={cancel} disabled={busy === "cancel"}>Stop</button>
                <button type="button" className="cs-btn" onClick={() => setConfirmCancel(false)}>Keep running</button>
              </span>
            )}
          </div>
        )}
        <button type="button" className="wd-close" onClick={onClose} aria-label="Close"><LuX aria-hidden="true" /></button>
      </div>
      <div className="wd-body vapt-body">
        {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
        {s && active && (
          <section className="cs-card"><h2>Scanning {s.base_url}</h2><Progress scan={s} />
            <p className="cs-sub">Results appear when the scan finishes. You can close this view; the scan keeps running on the server.</p></section>
        )}
        {s && !active && (
          <>
            {s.error && <div className={`cs-msg ${s.status === "failed" ? "cs-msg-err" : "cs-msg-ok"}`}>{s.error}</div>}
            {s.status === "interrupted" && <div className="cs-msg cs-msg-err">{s.step}. Start the scan again.</div>}
            {s.summary?.stopped && <div className="cs-msg cs-msg-err">Stopped early: {s.summary.stopped}. Coverage is incomplete.</div>}
            <div className="vapt-kpis">
              <div className={`cs-card vapt-kpi vapt-risk ${sevTone(s.risk_rating)}`}>
                <span className="vapt-kpi-l">Risk score</span>
                <span className="vapt-kpi-v">{s.risk_score ?? 0}<small>/100</small></span>
                <span className="vapt-kpi-d">{s.risk_rating}</span>
              </div>
              {SEVERITIES.map((k) => (
                <button type="button" key={k} className={`cs-card vapt-kpi vapt-sev-${k}`} aria-pressed={sev.has(k)} onClick={() => toggle(k)}
                  title={`Show only ${SEV_LABEL[k]} findings`} aria-label={`Show only ${SEV_LABEL[k]} findings (${counts[k]})`}>
                  <span className="vapt-kpi-l">{SEV_LABEL[k]}</span>
                  <span className="vapt-kpi-v">{counts[k]}</span>
                </button>
              ))}
            </div>
            <p className="cs-sub">{s.base_url} · {duration(s.started_at, s.finished_at)} · {s.requests ?? "—"} requests ·
              started by {s.requested_by} · authorisation: {s.authorisation?.label || "—"}
              {s.summary?.vs_previous ? ` · vs scan #${s.summary.vs_previous.scan_id}: ${s.summary.vs_previous.new} new, ${s.summary.vs_previous.fixed} fixed` : ""}</p>

            <div className="vapt-tabs" role="tablist" aria-label="Scan views">
              <button type="button" role="tab" className="vapt-tab" aria-selected={view === "findings"} onClick={() => setView("findings")}>
                Findings ({findings.length})</button>
              <button type="button" role="tab" className="vapt-tab" aria-selected={view === "compare"} onClick={() => setView("compare")}>
                <LuGitCompare aria-hidden="true" /> Compare runs</button>
              <button type="button" role="tab" className="vapt-tab" aria-selected={view === "checks"} onClick={() => setView("checks")}>
                Test pages ({(s.checks || []).length})</button>
            </div>

            {view === "findings" && (
              <>
                <div className="cs-filters">
                  <input type="search" aria-label="Filter findings" placeholder="Filter by title, URL, OWASP…" value={q}
                    onChange={(e) => setQ(e.target.value)} />
                  {sev.size > 0 && <button type="button" className="cs-btn" onClick={() => setSev(new Set())}>All severities</button>}
                  <span className="cs-sub">{shown.length} of {findings.length}</span>
                </div>
                {findings.length === 0 ? <div className="cs-empty">No findings were recorded for this scan.</div> : (
                  <div className="cs-table-wrap">
                    <table className="cs-table vapt-findings">
                      <thead><tr><th>Severity</th><th>Finding</th><th>OWASP</th><th>Location</th><th>Change</th></tr></thead>
                      <tbody>
                        {shown.map((f) => (
                          <tr key={f.id} className="vapt-row" tabIndex={0} onClick={() => setOpen(f)}
                            onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); setOpen(f); } }}>
                            <td><span className={`cs-badge ${sevTone(f.severity)}`}>{SEV_LABEL[f.severity]}</span></td>
                            <td>{f.title}{f.confidence === "tentative" && <span className="cs-sub"> · verify manually</span>}</td>
                            <td title={f.owasp_name}>{f.owasp}</td>
                            <td className="vapt-mono vapt-ellipsis" title={f.location}>{f.location}</td>
                            <td>{f.change === "new" ? <span className="cs-badge cs-badge-warning">New</span>
                              : f.change === "unchanged" ? <span className="cs-sub">Unchanged</span> : <span className="cs-sub">—</span>}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </>
            )}
            {view === "compare" && <Compare scan={s} others={others} onOpenScan={onOpenScan} />}
            {view === "checks" && <VaptChecks checks={s.checks}
              onOpenFinding={(fid) => { const f = findings.find((x) => x.id === fid); if (f) setOpen(f); }} />}
          </>
        )}
      </div>
      {open && <FindingPanel f={open} check={(s?.checks || []).find((c) => c.check_id === String(open.check || "").split(".")[0])}
        onClose={() => setOpen(null)} />}
      {report && <VaptReport scanId={id} onClose={() => setReport(false)} onPdf={pdf} />}
    </div>
  );
}
