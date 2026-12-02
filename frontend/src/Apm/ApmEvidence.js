import React, { useEffect, useState } from "react";
import { LuCopy, LuFileWarning } from "react-icons/lu";

import api from "../api/api";
import { fmtMs, fmtTime } from "./apmFormat";

const base = (p) => String(p || "").split(/[\\/]/).pop();

/** Split a raw line around the rule id so it can be highlighted. */
export function highlight(line, ruleId) {
  const text = String(line || "");
  if (!ruleId || !text.includes(ruleId)) return [text];
  const out = [];
  text.split(ruleId).forEach((part, i, arr) => {
    out.push(part);
    if (i < arr.length - 1) out.push(<mark key={i}>{ruleId}</mark>);
  });
  return out;
}

async function copy(text) {
  try { await navigator.clipboard.writeText(text); return true; } catch { return false; }
}

/**
 * "Why this component took N ms / was DENIED": the reason derived from the data,
 * then the raw log lines correlated with the request (source, time, line).
 */
export default function EvidencePanel({ requestId, reqKey, component, hopMs, denied, onWafEvent, onWafCategory }) {
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const [copied, setCopied] = useState(null);
  const id = requestId || reqKey;
  useEffect(() => {
    let alive = true;
    setD(null); setErr(null);
    api.get(`/apm/requests/${encodeURIComponent(id)}/evidence`, { params: { component }, skipGlobalLoader: true })
      .then((r) => { if (alive) setD(r.data?.data?.components?.[component] || null); })
      .catch((e) => { if (alive) setErr(e?.response?.data?.detail || e.message); });
    return () => { alive = false; };
  }, [id, component]);

  const doCopy = async (key, text) => { if (await copy(text)) { setCopied(key); setTimeout(() => setCopied(null), 1500); } };
  const lines = d?.lines || [];
  const title = denied ? "Why this component DENIED the request" : `Why this component took ${fmtMs(hopMs)}`;
  return (
    <section className="cs-card apm-evidence" aria-labelledby={`apm-ev-${component}`}>
      <h2 id={`apm-ev-${component}`}>{title} <small>log lines correlated by request id, else client · host · path ±2 s</small></h2>
      {err && <div className="cs-msg cs-msg-err">{String(err)}</div>}
      {!d && !err && <div className="cs-sub" role="status">Loading the logs…</div>}
      {d && (<>
        <p className={`apm-reason${denied ? " bad" : ""}`} data-testid="apm-reason">
          {d.reason || "No reason can be derived from the data recorded for this component."}
        </p>
        {d.waf && (
          <p className="cs-sub">
            Rule <mark>{d.waf.rule_id}</mark>
            {d.waf.category && onWafCategory && <> · <button type="button" className="apm-link"
              onClick={() => onWafCategory(d.waf.category)}>all {d.waf.category} events in the WAF</button></>}
            {d.waf.event_id && onWafEvent && <> · <button type="button" className="apm-link" onClick={onWafEvent}>WAF event #{d.waf.event_id}</button></>}
          </p>
        )}
        {lines.length > 0 ? (<>
          <div className="apm-ev-head">
            <span className="cs-sub">{lines.length} line{lines.length === 1 ? "" : "s"} · query values and SQL literals masked at the agent</span>
            <button type="button" className="apm-mini-btn" onClick={() => doCopy("all",
              lines.map((l) => `${l.source}\t${l.ts}\t${l.line}`).join("\n"))}>
              <LuCopy aria-hidden="true" /> {copied === "all" ? "Copied" : "Copy all"}</button>
          </div>
          <ol className="apm-ev-lines">
            {lines.map((l, i) => (
              <li key={l.id ?? i} className={l.rule_id ? "rule" : ""}>
                <div className="apm-ev-meta">
                  <span title={l.source}>{base(l.source)}</span><span>{fmtTime(l.ts)}</span>
                  {l.severity && <span className="cs-badge">{l.severity}</span>}
                  {l.rule_id && <span className="cs-badge cs-badge-danger">rule {l.rule_id}</span>}
                  <button type="button" className="apm-mini-btn" aria-label={`Copy line ${i + 1}`}
                    onClick={() => doCopy(i, l.line)}>{copied === i ? "Copied" : <LuCopy aria-hidden="true" />}</button>
                </div>
                <pre className="apm-ev-line">{highlight(l.line, l.rule_id)}</pre>
              </li>
            ))}
          </ol>
        </>) : (
          <div className="apm-ev-empty">
            <p className="cs-sub">{d.note}</p>
            {(d.missing || []).map((m) => (
              <div className="apm-hint" key={`${m.agent_name}-${m.path}`}>
                <b><LuFileWarning aria-hidden="true" /> {m.status === "not_found" ? "No log found" : `Cannot read ${m.path}`} on {m.agent_name}</b>
                <span className="cs-sub">{m.hint}</span>
                {m.looked_for?.length > 0 && <pre>{m.looked_for.join("\n")}</pre>}
              </div>
            ))}
          </div>
        )}
      </>)}
    </section>
  );
}
