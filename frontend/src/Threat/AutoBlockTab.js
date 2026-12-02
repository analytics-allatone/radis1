/* Automatic blocking: the policy (Save / Cancel) and what it blocked (keep / release). */
import React, { useCallback, useEffect, useState } from "react";
import { LuLockKeyhole, LuLockKeyholeOpen } from "react-icons/lu";

import api from "../api/api";
import { Q, err, when, Verdict, Confirm } from "./common";

const TYPES = ["ip", "cidr", "domain", "url", "sha256"];
const SOURCE_LABEL = { gti: "Google Threat Intelligence", gsb: "Google Safe Browsing", manual: "Manual" };

export default function AutoBlockTab({ sources, onChange }) {
  const [saved, setSaved] = useState(null);
  const [f, setF] = useState(null);
  const [blocks, setBlocks] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const [confirm, setConfirm] = useState(null);
  const [showReleased, setShowReleased] = useState(false);

  const load = useCallback(async () => {
    try {
      const [p, b] = await Promise.all([api.get("/threat/policy", Q), api.get(`/threat/blocks${showReleased ? "?include_released=1" : ""}`, Q)]);
      const pol = p.data?.data; setSaved(pol); setF({ ...pol, exceptions_text: (pol.exceptions || []).join("\n") });
      setBlocks(b.data?.data || []); setError(null);
    } catch (e) { setError(err(e)); }
  }, [showReleased]);
  useEffect(() => { load(); }, [load]);

  if (!f) return <p className="cs-sub">Loading…</p>;
  const set = (k) => (e) => setF({ ...f, [k]: e.target.type === "checkbox" ? e.target.checked : e.target.value });
  const toggleType = (t) => setF({ ...f, types: f.types.includes(t) ? f.types.filter((x) => x !== t) : [...f.types, t] });
  const toggleSource = (s) => setF({ ...f, sources: f.sources.includes(s) ? f.sources.filter((x) => x !== s) : [...f.sources, s] });
  const dirty = JSON.stringify({ ...f, exceptions: undefined, exceptions_text: undefined }) !== JSON.stringify({ ...saved, exceptions: undefined, exceptions_text: undefined })
    || f.exceptions_text.trim() !== (saved.exceptions || []).join("\n");
  const save = async (e) => {
    e.preventDefault(); setBusy(true); setError(null);
    const body = { enabled: f.enabled, dry_run: f.dry_run, block_malicious: f.block_malicious, block_suspicious: f.block_suspicious,
      min_score: Number(f.min_score), types: f.types, scope_waf: f.scope_waf, scope_endpoints: f.scope_endpoints, endpoint_direction: f.endpoint_direction,
      scope_email: f.scope_email, sources: f.sources, exceptions: f.exceptions_text.split(/[\s,;]+/).filter(Boolean), unblock_on_clean: f.unblock_on_clean,
      raise_alerts: f.raise_alerts };
    try { const r = await api.put("/threat/policy", body, Q); onChange(r.data?.message); await load(); } catch (x) { setError(err(x)); } finally { setBusy(false); }
  };
  const cancel = () => setF({ ...saved, exceptions_text: (saved.exceptions || []).join("\n") });
  const act = async (b, what) => {
    try { const r = await api.post(`/threat/blocks/${b.id}/${what}`, {}, Q); onChange(r.data?.message); setConfirm(null); load(); } catch (x) { setError(err(x)); setConfirm(null); }
  };
  const allSources = [...(sources?.sources || []).map((s) => s.source_id), "manual"];

  return (
    <div className="th-grid">
      <form className="cs-card wo-form" onSubmit={save} aria-label="Automatic blocking policy">
        <h2>Automatic blocking</h2>
        <p className="wo-hint">Threats in the database are blocked without anyone clicking: the indicator goes on the existing block lists (IP blocklist + WAF site deny lists, software block by sha256, email block list) with the reason, e.g. “Malicious per Google Threat Intelligence: Cobalt Strike, score 92”. Blocks are lifted when the indicator ages out of every source — unless you keep them. Start in dry run: you get THREAT-INTEL-MATCH alerts and a “would block” record for each hit.</p>
        {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
        <div className="th-two">
          <div className="th-col">
            <label className="wo-check"><input type="checkbox" checked={f.enabled} onChange={set("enabled")} /> <b>Enabled</b></label>
            <label className="wo-check"><input type="checkbox" checked={f.dry_run} onChange={set("dry_run")} /> Dry run — alert only, block nothing</label>
            <label className="wo-check"><input type="checkbox" checked={f.block_malicious} onChange={set("block_malicious")} /> Block <b>malicious</b> verdicts</label>
            <label className="wo-check"><input type="checkbox" checked={f.block_suspicious} onChange={set("block_suspicious")} /> Block <b>suspicious</b> verdicts</label>
            <div className="cs-field"><label htmlFor="th-minscore">Minimum score (0-100)</label><input id="th-minscore" type="number" min={0} max={100} value={f.min_score} onChange={set("min_score")} /></div>
            <fieldset className="th-fieldset"><legend>Indicator types</legend>
              {TYPES.map((t) => <label key={t} className="wo-check"><input type="checkbox" checked={f.types.includes(t)} onChange={() => toggleType(t)} /> {t}</label>)}
            </fieldset>
            <fieldset className="th-fieldset"><legend>Only these sources (none ticked = every source)</legend>
              {allSources.map((s) => <label key={s} className="wo-check"><input type="checkbox" checked={f.sources.includes(s)} onChange={() => toggleSource(s)} /> {SOURCE_LABEL[s] || sources?.sources?.find((x) => x.source_id === s)?.name || s}</label>)}
            </fieldset>
          </div>
          <div className="th-col">
            <fieldset className="th-fieldset"><legend>Where</legend>
              <label className="wo-check"><input type="checkbox" checked={f.scope_waf} onChange={set("scope_waf")} /> WAF gateways (global blocklist + every site's deny list) — IPs / ranges</label>
              <label className="wo-check"><input type="checkbox" checked={f.scope_endpoints} onChange={set("scope_endpoints")} /> Endpoint agents — IPs / ranges and software by sha256</label>
              <div className="cs-field"><label htmlFor="th-dir">Endpoint direction</label>
                <select id="th-dir" value={f.endpoint_direction} onChange={set("endpoint_direction")} disabled={!f.scope_endpoints}>
                  <option value="both">inbound + outbound</option><option value="outbound">outbound only</option><option value="inbound">inbound only</option></select></div>
              <label className="wo-check"><input type="checkbox" checked={f.scope_email} onChange={set("scope_email")} /> Email block list — sender domains and IPs (domains / URLs can only be blocked here; endpoints block by IP)</label>
            </fieldset>
            <div className="cs-field"><label htmlFor="th-exc">Exceptions — never blocked (one per line: IP, CIDR, domain, hash)</label>
              <textarea id="th-exc" rows={4} value={f.exceptions_text} onChange={set("exceptions_text")} className="th-area wo-mono" /></div>
            <label className="wo-check"><input type="checkbox" checked={f.unblock_on_clean} onChange={set("unblock_on_clean")} /> Unblock when the indicator expires from every source (kept blocks stay)</label>
            <label className="wo-check"><input type="checkbox" checked={f.raise_alerts} onChange={set("raise_alerts")} /> Raise THREAT-INTEL-MATCH / THREAT-INTEL-BLOCK alerts</label>
          </div>
        </div>
        <div className="wo-actions">
          <button type="submit" className="cs-btn cs-btn-primary" disabled={busy || !dirty}>Save</button>
          <button type="button" className="cs-btn" onClick={cancel} disabled={!dirty}>Cancel</button>
          <span className="cs-sub">{saved.updated_by ? `last changed by ${saved.updated_by} ${when(saved.updated_at)}` : "never changed"}</span>
        </div>
      </form>

      <section className="cs-card">
        <div className="cs-row th-between">
          <h2>Blocked by threat intelligence</h2>
          <label className="wo-check cs-sub"><input type="checkbox" checked={showReleased} onChange={(e) => setShowReleased(e.target.checked)} /> show released</label>
        </div>
        {blocks && blocks.length === 0 && (
          <p className="cs-empty">{saved.enabled ? saved.dry_run ? "Dry run is on: matches are alerted, not blocked. Turn dry run off to block." : "Nothing blocked yet — the first match of a blockable indicator appears here and on the Blocking dashboard."
            : "Automatic blocking is off. Enable it above (dry run first) to block known threats as they are seen."}</p>
        )}
        {blocks && blocks.length > 0 && (
          <div className="cs-table-wrap"><table className="cs-table">
            <thead><tr><th>Indicator</th><th>Verdict</th><th>Where</th><th>Reason</th><th>Since</th><th /></tr></thead>
            <tbody>{blocks.map((b) => (
              <tr key={b.id} className={b.active ? "" : "wo-row-dim"}>
                <td><code className="th-mono">{b.indicator_value}</code> <span className="cs-sub">{b.indicator_type}</span></td>
                <td><Verdict v={b.verdict} score={b.score} /></td>
                <td>{b.target}{b.kept_by_admin ? <span className="cs-badge cs-badge-warning th-kept">kept</span> : null}{!b.active ? <span className="cs-sub"> released {when(b.released_at)}</span> : null}</td>
                <td className="cs-sub">{b.reason}{b.release_reason ? ` — ${b.release_reason}` : ""}</td>
                <td className="cs-sub">{when(b.created_at)}</td>
                <td>{b.active && (confirm === b.id ? <Confirm text={`Release ${b.indicator_value} from ${b.target}?`} action="Release" onYes={() => act(b, "release")} onNo={() => setConfirm(null)} /> : (
                  <span className="cs-row">
                    <button type="button" className="cs-btn" onClick={() => act(b, "keep")} title={b.kept_by_admin ? "Make automatic again" : "Keep even when the indicator expires"}>
                      {b.kept_by_admin ? <LuLockKeyholeOpen aria-hidden="true" /> : <LuLockKeyhole aria-hidden="true" />} {b.kept_by_admin ? "Unkeep" : "Keep"}</button>
                    <button type="button" className="cs-btn" onClick={() => setConfirm(b.id)}>Release</button>
                  </span>))}</td>
              </tr>))}</tbody>
          </table></div>
        )}
      </section>
    </div>
  );
}
