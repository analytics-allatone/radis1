import React, { useEffect, useState } from "react";
import { LuFileDown, LuPrinter, LuX } from "react-icons/lu";

import api from "../api/api";
import { CheckSnapshot, CheckStatus } from "./VaptChecks";
import { SEVERITIES, SEV_LABEL, errText, sevTone, when } from "./vapt";

/** Loads the uploaded logo (needs the bearer token, so not a plain <img src>) as an object URL. */
export function useLogoUrl(enabled, version) {
  const [url, setUrl] = useState(null);
  useEffect(() => {
    if (!enabled) { setUrl(null); return undefined; }
    let alive = true;
    let made = null;
    api.get("/vapt/branding/logo", { responseType: "blob", skipGlobalLoader: true })
      .then((r) => { if (alive) { made = URL.createObjectURL(r.data); setUrl(made); } })
      .catch(() => { if (alive) setUrl(null); });
    return () => { alive = false; if (made) URL.revokeObjectURL(made); };
  }, [enabled, version]);
  return url;
}

export function Wordmark({ name }) {
  return <span className="vapt-wordmark">{name || "allatone"}</span>;
}

/** The report document rendered as HTML (same content as the PDF), printable. */
export default function VaptReport({ scanId, onClose, onPdf }) {
  const [rep, setRep] = useState(null);
  const [err, setErr] = useState("");
  useEffect(() => {
    api.get(`/vapt/scans/${scanId}/report`, { skipGlobalLoader: true })
      .then((r) => setRep(r.data?.data)).catch((e) => setErr(errText(e)));
  }, [scanId]);
  useEffect(() => {
    const onKey = (e) => { if (e.key === "Escape") { e.stopPropagation(); onClose(); } };
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  }, [onClose]);
  const logo = useLogoUrl(Boolean(rep?.company?.has_logo), rep?.generated_at);

  const a = rep?.authorisation || {};
  const w = a.written || {};
  const s = rep?.scan || {};
  const tech = rep?.technical || {};
  const tls = tech.tls || {};
  const cert = tls.certificate || {};

  return (
    <div className="wd-full vapt-full vapt-report-wrap" role="dialog" aria-label="VAPT report">
      <div className="wd-head vapt-noprint">
        <div className="wd-id"><div><span className="wd-kicker">Report · scan #{scanId}</span><strong>{rep?.target?.hostname || "Loading…"}</strong></div></div>
        <div className="wd-actions">
          <button type="button" className="cs-btn" onClick={() => window.print()}><LuPrinter aria-hidden="true" /> Print</button>
          <button type="button" className="cs-btn cs-btn-primary" onClick={onPdf}><LuFileDown aria-hidden="true" /> Download PDF</button>
        </div>
        <button type="button" className="wd-close" onClick={onClose} aria-label="Close report"><LuX aria-hidden="true" /></button>
      </div>
      <div className="wd-body">
        {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
        {rep && (
          <article className="vapt-report">
            <header className="vapt-cover">
              <div className="vapt-cover-brand">{logo ? <img src={logo} alt={`${rep.company.name} logo`} /> : <Wordmark name={rep.company.name} />}</div>
              <h1>{rep.title}</h1>
              <p className="vapt-cover-sub">{rep.subtitle}</p>
              <dl className="vapt-dl">
                <dt>Target</dt><dd className="vapt-mono">{rep.target.url}</dd>
                <dt>Application</dt><dd>{rep.target.label || rep.target.hostname}</dd>
                <dt>Performed</dt><dd>{when(s.started_at)} – {when(s.finished_at)}</dd>
                <dt>Requested by</dt><dd>{s.requested_by || "—"}</dd>
                <dt>Authorisation</dt><dd>{a.label || "—"}</dd>
                <dt>Overall risk</dt><dd><span className={`cs-badge ${sevTone(rep.risk.rating)}`}>{rep.risk.rating}</span> {rep.risk.score}/100</dd>
                <dt>Prepared for / by</dt><dd>{rep.company.name}</dd>
              </dl>
              <p className="vapt-disclaimer">{rep.methodology.disclaimer}</p>
            </header>

            <section>
              <h2>1. Executive summary</h2>
              <div className="vapt-kpis static">
                <div className={`cs-card vapt-kpi vapt-risk ${sevTone(rep.risk.rating)}`}><span className="vapt-kpi-l">Risk score</span>
                  <span className="vapt-kpi-v">{rep.risk.score}<small>/100</small></span><span className="vapt-kpi-d">{rep.risk.rating}</span></div>
                {SEVERITIES.map((k) => (
                  <div key={k} className={`cs-card vapt-kpi vapt-sev-${k}`}><span className="vapt-kpi-l">{SEV_LABEL[k]}</span>
                    <span className="vapt-kpi-v">{rep.counts[k] || 0}</span></div>
                ))}
              </div>
              <p>{rep.executive_summary}</p>
              {rep.owasp.length > 0 && (
                <table className="cs-table vapt-rtable"><thead><tr><th>OWASP Top 10 (2021)</th><th>Findings (Low and above)</th></tr></thead>
                  <tbody>{rep.owasp.map((o) => <tr key={o.id}><td>{o.name}</td><td>{o.count}</td></tr>)}</tbody></table>
              )}
            </section>

            <section>
              <h2>2. Scope and authorisation</h2>
              <dl className="vapt-dl">
                <dt>Target URL</dt><dd className="vapt-mono">{rep.target.url}</dd>
                <dt>Resolved addresses</dt><dd>{(s.resolved_ips || []).join(", ") || "—"}</dd>
                <dt>Options</dt><dd>{s.options?.port_scan ? "TCP port check included" : "Web checks only (no port check)"}</dd>
                <dt>Requests sent</dt><dd>{s.requests ?? "—"}</dd>
                {s.stopped && <><dt>Stopped early</dt><dd>{s.stopped}</dd></>}
                <dt>Authorisation basis</dt><dd>{a.label || "—"}</dd>
                <dt>Detail</dt><dd>{a.detail || "—"}</dd>
                <dt>Confirmed</dt><dd>{when(a.verified_at)}</dd>
                {a.written && <>
                  <dt>Authorised by</dt><dd>{w.authoriser_name}</dd>
                  <dt>Reference</dt><dd>{w.reference}</dd>
                  <dt>Authorisation date</dt><dd>{w.authorised_on}</dd>
                  <dt>Valid until</dt><dd>{w.valid_until || "open-ended"}</dd>
                  <dt>Scope note</dt><dd>{w.scope_note || "—"}</dd>
                  <dt>Recorded by</dt><dd>{w.recorded_by}</dd>
                </>}
              </dl>
            </section>

            <section>
              <h2>3. Methodology</h2>
              <ul>{rep.methodology.steps.map((m) => <li key={m}>{m}</li>)}</ul>
              <table className="cs-table vapt-rtable"><thead><tr><th>Check</th><th>Status</th></tr></thead>
                <tbody>{rep.methodology.checks.map((c) => <tr key={c.id}><td>{c.label}</td><td>{c.status}</td></tr>)}</tbody></table>
              <h3>Severity rubric</h3>
              <table className="cs-table vapt-rtable"><tbody>{rep.methodology.rubric.map((r) => (
                <tr key={r.severity}><td><span className={`cs-badge ${sevTone(r.severity)}`}>{SEV_LABEL[r.severity]}</span></td><td>{r.meaning}</td></tr>
              ))}</tbody></table>
              <p className="cs-sub">{rep.methodology.risk_formula}</p>
            </section>

            {(rep.checks || []).length > 0 && (
              <section>
                <h2>4. Test pages — one page per check</h2>
                <p>Each check that ran has its own page: what it tests, the result, the target(s) probed and a snapshot of the
                  exact requests sent and responses seen (secrets redacted, long bodies truncated), plus a browser screenshot
                  where a picture adds evidence.</p>
                <table className="cs-table vapt-rtable"><thead><tr><th>#</th><th>Check</th><th>Result</th><th>Findings</th></tr></thead>
                  <tbody>{rep.checks.map((c, i) => (
                    <tr key={c.check_id}><td>T{String(i + 1).padStart(2, "0")}</td><td><a href={`#vapt-check-${c.check_id}`}>{c.label}</a></td>
                      <td><CheckStatus check={c} /></td><td>{c.finding_count}</td></tr>
                  ))}</tbody></table>
                {rep.checks.map((c, i) => (
                  <article key={c.check_id} id={`vapt-check-${c.check_id}`} className="vapt-rcheck">
                    <h3>T{String(i + 1).padStart(2, "0")} {c.label} <CheckStatus check={c} /></h3>
                    <h4>What it tests and why it matters</h4><p>{c.description}</p>
                    <h4>Result</h4><p>{c.reason}</p>
                    {c.findings?.length > 0 && <ul>{c.findings.map((f) => <li key={f.id}>{SEV_LABEL[f.severity]} — {f.title}</li>)}</ul>}
                    {c.targets?.length > 0 && <><h4>Target(s) probed</h4><p className="cs-sub vapt-wrap">{c.targets.join(", ")}</p></>}
                    <CheckSnapshot check={c} />
                  </article>
                ))}
              </section>
            )}

            <section>
              <h2>{(rep.checks || []).length > 0 ? "5. Findings" : "4. Findings"}</h2>
              {rep.findings.length === 0 && <p>No findings were recorded for this scan.</p>}
              {rep.findings.map((f, i) => (
                <div key={f.id} className={`vapt-rfinding vapt-sevbar-${f.severity}`}>
                  <h3>F{String(i + 1).padStart(2, "0")} {f.title} <span className={`cs-badge ${sevTone(f.severity)}`}>{SEV_LABEL[f.severity]}</span></h3>
                  <p className="cs-sub">{f.owasp_name} · <span className="vapt-mono vapt-wrap">{f.location}</span> ·{" "}
                    {f.confidence === "tentative" ? "tentative — verify manually" : "confirmed by response content"}
                    {f.change ? ` · ${f.change === "new" ? "new since previous scan" : "unchanged"}` : ""}</p>
                  <h4>Impact</h4><p>{f.impact}</p>
                  {(f.evidence?.request || f.evidence?.response) && <>
                    <h4>Evidence</h4>
                    {f.evidence.note && <p className="cs-sub">{f.evidence.note}</p>}
                    {f.evidence.request && <pre className="vapt-pre">{f.evidence.request}</pre>}
                    {f.evidence.response && <pre className="vapt-pre">{f.evidence.response}</pre>}
                  </>}
                  <h4>Remediation</h4><p>{f.remediation}</p>
                  {["nginx", "apache", "iis"].filter((k) => f.snippets?.[k]).map((k) => [k, f.snippets[k]]).map(([k, v]) => (
                    <div key={k}><span className="cs-sub">{k === "iis" ? "IIS (web.config)" : k === "apache" ? "Apache httpd" : "nginx"}</span><pre className="vapt-pre">{v}</pre></div>
                  ))}
                  {f.references?.length > 0 && <ul className="vapt-refs">{f.references.map((r) => <li key={r}><a href={r} target="_blank" rel="noreferrer noopener">{r}</a></li>)}</ul>}
                </div>
              ))}
            </section>

            <section>
              <h2>Appendix A. Technical details</h2>
              {tls.protocols && (
                <table className="cs-table vapt-rtable"><thead><tr><th>TLS protocol</th><th>Result</th></tr></thead>
                  <tbody>{Object.entries(tls.protocols).map(([k, v]) => <tr key={k}><td>{k}</td><td>{String(v).replace("_", " ")}</td></tr>)}</tbody></table>
              )}
              {cert.subject && (
                <dl className="vapt-dl">
                  <dt>Certificate subject</dt><dd>{cert.subject}</dd><dt>Issuer</dt><dd>{cert.issuer}</dd>
                  <dt>Valid</dt><dd>{cert.not_before} – {cert.not_after}</dd><dt>Key</dt><dd>{cert.key_type} {cert.key_bits} bits</dd>
                  <dt>Trusted chain</dt><dd>{tls.trusted ? "yes" : `no — ${tls.verify_error || ""}`}</dd>
                </dl>
              )}
              {tech.headers && (
                <table className="cs-table vapt-rtable"><thead><tr><th>Header</th><th>Value</th></tr></thead>
                  <tbody>{Object.entries(tech.headers).map(([k, v]) => <tr key={k}><td>{k}</td><td className="vapt-wrap">{v || "(absent)"}</td></tr>)}</tbody></table>
              )}
              {rep.fixed_since_previous?.length > 0 && <>
                <h3>Fixed since scan #{s.previous_scan_id}</h3>
                <ul>{rep.fixed_since_previous.map((x) => <li key={`${x.title}${x.location}`}>{SEV_LABEL[x.severity]} — {x.title}</li>)}</ul>
              </>}
              <p className="cs-sub">Generated {when(rep.generated_at)} by {rep.generated_by} with {rep.product}.</p>
            </section>
          </article>
        )}
      </div>
    </div>
  );
}
