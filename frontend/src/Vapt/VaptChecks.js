import React, { useEffect, useState } from "react";

import api from "../api/api";
import { SEV_LABEL, sevTone } from "./vapt";

export const CHECK_STATUS = {
  pass: ["Pass", "cs-badge-success"], finding: ["Finding", "cs-badge-danger"], info: ["Info", ""],
  not_applicable: ["Not applicable", ""], not_run: ["Not run", "cs-badge-warning"], error: ["Error", "cs-badge-danger"],
};

/** Loads a scan screenshot (needs the bearer token) as an object URL. */
export function Screenshot({ shot }) {
  const [url, setUrl] = useState(null);
  const [err, setErr] = useState("");
  useEffect(() => {
    let alive = true;
    let made = null;
    api.get(`/vapt/screenshots/${shot.id}`, { responseType: "blob", skipGlobalLoader: true })
      .then((r) => { if (alive) { made = URL.createObjectURL(r.data); setUrl(made); } })
      .catch(() => { if (alive) setErr("screenshot could not be loaded"); });
    return () => { alive = false; if (made) URL.revokeObjectURL(made); };
  }, [shot.id]);
  return (
    <figure className="vapt-shot">
      {url ? <img src={url} alt={shot.caption} width={shot.width || undefined} height={shot.height || undefined} />
        : <div className="cs-empty">{err || "Loading screenshot…"}</div>}
      <figcaption className="cs-sub">{shot.caption} · <span className="vapt-mono vapt-wrap">{shot.url}</span>
        {shot.note ? ` · ${shot.note}` : ""}</figcaption>
    </figure>
  );
}

/** The snapshot of one check: every captured exchange in monospace boxes, then its screenshots. */
export function CheckSnapshot({ check, compact }) {
  const probes = check.probes || [];
  const [showAll, setShowAll] = useState(!compact);
  const list = showAll ? probes : probes.slice(0, 3);
  return (
    <div className="vapt-snapshot">
      <h4 className="vapt-h3">Snapshot of the test · {check.requests} exchange(s) captured</h4>
      {probes.length === 0 && <p className="cs-sub">No request was sent for this check.</p>}
      {list.map((p, i) => (
        <div key={i} className="vapt-probe">
          {p.note && <div className="cs-sub vapt-wrap">{p.note}</div>}
          {p.request && <pre className="vapt-pre" aria-label="Request">{p.request}</pre>}
          {p.response && <pre className="vapt-pre" aria-label="Response">{p.response}</pre>}
        </div>
      ))}
      {!showAll && probes.length > 3 && (
        <button type="button" className="cs-btn" onClick={() => setShowAll(true)}>Show all {probes.length} exchanges</button>
      )}
      {(check.screenshots || []).map((sh) => <Screenshot key={sh.id} shot={sh} />)}
    </div>
  );
}

export function CheckStatus({ check }) {
  const [label, tone] = CHECK_STATUS[check.status] || [check.status, ""];
  return (
    <span className={`cs-badge ${tone}`}>
      {label}{check.worst_severity && check.status === "finding" ? ` · ${SEV_LABEL[check.worst_severity]}` : ""}
    </span>
  );
}

/** "Test pages" tab: one expandable section per check, like the pages of the PDF. */
export default function VaptChecks({ checks, onOpenFinding }) {
  const [openId, setOpenId] = useState(null);
  if (!checks || checks.length === 0) return <div className="cs-empty">No test pages were recorded for this scan (older scans have none; run it again).</div>;
  return (
    <div className="vapt-checks">
      <div className="cs-table-wrap">
        <table className="cs-table">
          <thead><tr><th>#</th><th>Check</th><th>Result</th><th>Findings</th><th>Exchanges</th><th>Pictures</th></tr></thead>
          <tbody>
            {checks.map((c, i) => (
              <tr key={c.check_id} className="vapt-row" tabIndex={0} aria-expanded={openId === c.check_id}
                onClick={() => setOpenId(openId === c.check_id ? null : c.check_id)}
                onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); setOpenId(openId === c.check_id ? null : c.check_id); } }}>
                <td>T{String(i + 1).padStart(2, "0")}</td>
                <td>{c.label}</td>
                <td><CheckStatus check={c} /></td>
                <td>{c.finding_count}</td>
                <td>{c.requests}</td>
                <td>{(c.screenshots || []).length || "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {checks.filter((c) => c.check_id === openId).map((c) => (
        <section key={c.check_id} className="cs-card vapt-checkpage" aria-label={`Test page: ${c.label}`}>
          <h2>{c.label} <CheckStatus check={c} /></h2>
          <h4 className="vapt-h3">What it tests and why it matters</h4>
          <p className="vapt-p">{c.description}</p>
          <h4 className="vapt-h3">Result</h4>
          <p className="vapt-p">{c.reason}</p>
          {c.findings?.length > 0 && (
            <ul className="vapt-cmp">{c.findings.map((f) => (
              <li key={f.id}><span className={`cs-badge ${sevTone(f.severity)}`}>{SEV_LABEL[f.severity]}</span>{" "}
                <button type="button" className="vapt-link" onClick={() => onOpenFinding?.(f.id)}>{f.title}</button></li>
            ))}</ul>
          )}
          {c.targets?.length > 0 && <>
            <h4 className="vapt-h3">Target(s) probed</h4>
            <p className="cs-sub vapt-wrap">{c.targets.join(", ")}</p>
          </>}
          <CheckSnapshot check={c} />
        </section>
      ))}
    </div>
  );
}
