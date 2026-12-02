/* Vulnerabilities (v9.3) — host and CVE drill-downs (shared Drawer), the findings table with accept-risk /
   reopen (analyst+, reason + expiry, Save / Cancel) and the host's site editor (admin, Save / Cancel). */
import React, { useCallback, useEffect, useState } from "react";
import { LuRadar, LuExternalLink } from "react-icons/lu";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import { Conf, Counts, Kev, Q, SOURCE_LABEL, Sev, ago, day, errText, n, pct, when } from "./vuln";

function AcceptForm({ count, onSave, onCancel, busy }) {
  const [reason, setReason] = useState("");
  const def = new Date(Date.now() + 30 * 86400000).toISOString().slice(0, 10);
  const max = new Date(Date.now() + 365 * 86400000).toISOString().slice(0, 10);
  const min = new Date(Date.now() + 86400000).toISOString().slice(0, 10);
  const [until, setUntil] = useState(def);
  const ok = reason.trim().length >= 5 && until >= min && until <= max;
  return (
    <form className="vu-form" aria-label="Accept risk" onSubmit={(e) => { e.preventDefault(); if (ok) onSave(reason.trim(), until); }}>
      <b>Accept the risk of {count} finding(s)</b>
      <div className="cs-field"><label htmlFor="vu-acc-reason">Reason (compensating control, business decision…)</label>
        <textarea id="vu-acc-reason" rows={3} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={1000} /></div>
      <div className="cs-field"><label htmlFor="vu-acc-until">Accepted until</label>
        <input id="vu-acc-until" type="date" value={until} min={min} max={max} onChange={(e) => setUntil(e.target.value)} /></div>
      <p className="cs-sub">Accepted findings leave the open counts, keep being matched and return to open on that date. Recorded in the activity log.</p>
      <div className="vu-form-actions">
        <button type="submit" className="cs-btn cs-btn-primary" disabled={!ok || busy}>Save</button>
        <button type="button" className="cs-btn" onClick={onCancel} disabled={busy}>Cancel</button>
      </div>
    </form>
  );
}

export function FindingsTable({ rows, canAct, onChanged, showHost, openCve, openHost, setMsg }) {
  const [sel, setSel] = useState([]);
  const [mode, setMode] = useState(null);           // "accept" | "reopen"
  const [busy, setBusy] = useState(false);
  const toggle = (id) => setSel((s) => (s.includes(id) ? s.filter((x) => x !== id) : [...s, id]));
  const selRows = rows.filter((r) => sel.includes(r.id));
  const openSel = selRows.filter((r) => r.state === "open").map((r) => r.id);
  const accSel = selRows.filter((r) => r.state === "accepted").map((r) => r.id);
  const accept = async (reason, until) => {
    setBusy(true);
    try {
      const r = await api.post("/vuln/findings/accept", { ids: openSel, reason, until: `${until}T23:59:59Z` }, Q);
      setMsg({ ok: r.data?.message }); setSel([]); setMode(null); onChanged();
    } catch (e) { setMsg({ err: errText(e) }); } finally { setBusy(false); }
  };
  const reopen = async () => {
    setBusy(true);
    try {
      const r = await api.post("/vuln/findings/reopen", { ids: accSel }, Q);
      setMsg({ ok: r.data?.message }); setSel([]); setMode(null); onChanged();
    } catch (e) { setMsg({ err: errText(e) }); } finally { setBusy(false); }
  };
  if (!rows.length) return <p className="cs-sub">No finding.</p>;
  return (
    <div className="vu-section">
      {canAct && (
        <div className="vu-row">
          <button type="button" className="cs-btn" disabled={!openSel.length || busy} onClick={() => setMode("accept")}>Accept risk ({openSel.length})</button>
          <button type="button" className="cs-btn" disabled={!accSel.length || busy} onClick={() => setMode("reopen")}>Reopen ({accSel.length})</button>
        </div>)}
      {mode === "accept" && <AcceptForm count={openSel.length} busy={busy} onSave={accept} onCancel={() => setMode(null)} />}
      {mode === "reopen" && (
        <div className="vu-form" role="group" aria-label="Reopen">
          <span>Withdraw the acceptance of {accSel.length} finding(s)? They count as open again.</span>
          <div className="vu-form-actions">
            <button type="button" className="cs-btn cs-btn-primary" onClick={reopen} disabled={busy}>Reopen</button>
            <button type="button" className="cs-btn" onClick={() => setMode(null)} disabled={busy}>Cancel</button>
          </div>
        </div>)}
      <div className="cs-table-wrap">
        <table className="cs-table vu-table vu-findings">
          <thead><tr>{canAct && <th aria-label="Select" />}<th>{showHost ? "Host" : "Vulnerability"}</th><th>Product · installed → fixed</th><th>Source · state</th></tr></thead>
          <tbody>{rows.map((r) => (
            <tr key={r.id} className={sel.includes(r.id) ? "vu-sel" : ""}>
              {canAct && <td><input type="checkbox" aria-label={`Select ${r.cve} ${r.product}${showHost ? ` on ${r.host || r.agent_name}` : ""}`}
                checked={sel.includes(r.id)} disabled={r.state === "fixed"} onChange={() => toggle(r.id)} /></td>}
              <td>
                {showHost
                  ? <><button type="button" className="vu-link" onClick={() => openHost(r.agent_name)}>{r.host || r.agent_name}</button>
                    <div className="cs-sub">{[r.site, r.group].filter(Boolean).join(" · ")}</div></>
                  : <span className="vu-nowrap"><button type="button" className="vu-link vu-mono" onClick={() => openCve(r.cve)}>{r.cve}</button>{r.kev && <Kev due={r.kev_due} />}</span>}
                <div><Sev s={r.severity} /> {r.cvss != null && <span className="cs-sub">CVSS {r.cvss}{r.epss != null ? ` · EPSS ${pct(r.epss)}` : ""}</span>}</div>
              </td>
              <td className="vu-wrap">{r.product}
                <div className="vu-mono">{r.installed_version || "—"} → {r.fixed_version || <span className="vu-muted">no fix yet</span>}</div>
                {r.fix_ref && <div className="cs-sub">{r.fix_ref}</div>}</td>
              <td title={r.how || ""}><span className="vu-nowrap">{(r.sources || [r.source]).map((x) => SOURCE_LABEL[x] || x).join(", ")} <Conf c={r.confidence} /></span>
                <div className="cs-sub">{r.state === "accepted"
                  ? <span title={`${r.accepted_reason || ""} — ${r.accepted_by || ""}`}>accepted until {day(r.accepted_until)} by {r.accepted_by}: {r.accepted_reason}</span>
                  : r.state === "fixed" ? <span>fixed {day(r.fixed_at)}</span> : <span>open since {day(r.first_seen)}</span>}</div></td>
            </tr>))}</tbody>
        </table>
      </div>
    </div>
  );
}

function SiteEditor({ agent, site, onSaved, setMsg }) {
  const [edit, setEdit] = useState(false);
  const [v, setV] = useState(site || "");
  const [busy, setBusy] = useState(false);
  useEffect(() => { setV(site || ""); }, [site]);
  const save = async () => {
    setBusy(true);
    try {
      await api.put(`/vuln/hosts/${encodeURIComponent(agent)}/site`, { site: v.trim() || null }, Q);
      setMsg({ ok: v.trim() ? `Site set to ${v.trim()}` : "Site cleared" }); setEdit(false); onSaved();
    } catch (e) { setMsg({ err: errText(e) }); } finally { setBusy(false); }
  };
  if (!edit) return <span>{site || <span className="vu-muted">no site</span>} <button type="button" className="cs-btn" onClick={() => setEdit(true)}>Edit</button></span>;
  return (
    <form className="vu-row" onSubmit={(e) => { e.preventDefault(); save(); }}>
      <input aria-label="Site" value={v} onChange={(e) => setV(e.target.value)} maxLength={128} placeholder="e.g. Mumbai DC" />
      <button type="submit" className="cs-btn cs-btn-primary" disabled={busy}>Save</button>
      <button type="button" className="cs-btn" onClick={() => { setV(site || ""); setEdit(false); }} disabled={busy}>Cancel</button>
    </form>
  );
}

function MatchSummary({ s }) {
  if (!s) return <p className="cs-sub">Not matched yet — matching runs within a minute of an inventory arriving.</p>;
  const label = { vendor: "Vendor advisories", osv: "OSV.dev", msrc: "MSRC", nvd: "NVD", os: "OS" };
  return (
    <ul className="vu-sources">
      {Object.entries(s.sources || {}).map(([k, v]) => (
        <li key={k}><span className={`vu-dot ${v.error ? "bad" : v.skipped ? "warn" : "ok"}`} /><b>{label[k] || k}</b>
          <span className="cs-sub">{v.error ? v.error : v.skipped ? v.skipped
            : [v.findings != null && `${v.findings} finding(s)`, v.queries != null && `${v.queries} package queries (${v.ecosystem})`,
              v.advisories != null && `${v.advisories} advisory CVEs read`, v.months != null && `${v.months} MSRC month(s)`,
              v.mapped != null && `${v.mapped} of ${v.programs} programs mapped to a CPE`, v.not_fetched && `not fetched yet: ${v.not_fetched.join(", ")}`,
              v.not_affected_after_check ? `${v.not_affected_after_check} OSV answer(s) dropped after the version re-check` : null].filter(Boolean).join(" · ")}</span></li>))}
      <li className="cs-sub">Matched {when(s.at)}{s.complete === false ? " — incomplete, retried within 30 min" : ""}.</li>
    </ul>
  );
}

export function HostDrawer({ agent, onClose, canAct, canAdmin, openCve, onChanged }) {
  const [d, setD] = useState(null);
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState(null);
  const [state, setState] = useState("open");
  const [sw, setSw] = useState(null);
  const [busy, setBusy] = useState(false);
  const load = useCallback(() => {
    api.get(`/vuln/hosts/${encodeURIComponent(agent)}`, { ...Q, params: { state } })
      .then((r) => { setD(r.data?.data); setErr(""); }).catch((e) => setErr(errText(e)));
  }, [agent, state]);
  useEffect(() => { load(); }, [load]);
  const scan = async () => {
    setBusy(true); setMsg(null);
    try { const r = await api.post(`/vuln/hosts/${encodeURIComponent(agent)}/scan`, {}, Q); setMsg({ ok: `${r.data?.message} (${n(r.data?.data?.item_count)} items)` }); setTimeout(load, 5000); } catch (e) { setMsg({ err: errText(e) }); } finally { setBusy(false); }
  };
  const software = async () => {
    try { const r = await api.get(`/vuln/hosts/${encodeURIComponent(agent)}`, { ...Q, params: { software: true, state: "open" } }); setSw(r.data?.data); } catch (e) { setMsg({ err: errText(e) }); }
  };
  const h = d?.host; const inv = d?.inventory;
  return (
    <Drawer onClose={onClose} title={h ? h.host : agent} subtitle={h ? [h.os_name, h.group, h.site].filter(Boolean).join(" · ") : "Host"} width="xl"
      headerActions={canAct ? <button type="button" className="cs-btn" onClick={scan} disabled={busy}><LuRadar aria-hidden="true" /> {busy ? "Collecting…" : "Scan now"}</button> : null}>
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      {msg?.ok && <div className="cs-msg cs-msg-ok" role="status">{msg.ok}</div>}
      {msg?.err && <div className="cs-msg cs-msg-err" role="alert">{msg.err}</div>}
      {!d && !err && <div className="cs-empty">Loading…</div>}
      {d && (
        <div className="vu-section">
          <Counts c={d.counts} />
          <dl className="vu-dl">
            <dt>Agent</dt><dd className="vu-mono">{h.agent_name}</dd>
            <dt>Site</dt><dd>{canAdmin ? <SiteEditor agent={agent} site={h.site} setMsg={setMsg} onSaved={() => { load(); onChanged(); }} /> : (h.site || "no site")}</dd>
            <dt>Group</dt><dd>{h.group || "no group"}</dd>
            {inv ? (<>
              <dt>OS</dt><dd>{inv.os_name}{inv.os_build ? ` · build ${inv.os_build}` : ""}</dd>
              <dt>Inventory</dt><dd>{n(inv.item_count)} {inv.pkg_format === "windows" ? "programs" : `${inv.pkg_format} packages`}{inv.advisories ? ` · ${n(inv.advisories)} vendor advisory CVE(s)` : ""} · received {ago(inv.received_at)}</dd>
              {Object.keys(inv.errors || {}).length > 0 && <><dt>Collector</dt><dd>{Object.entries(inv.errors).map(([k, v]) => `${k}: ${v}`).join("; ")}</dd></>}
            </>) : (<><dt>Inventory</dt><dd>none yet — agent 9.3 sends it daily, or use Scan now</dd></>)}
          </dl>
          {inv && <><h3>Matching</h3><MatchSummary s={inv.match_summary} /></>}
          <h3>Findings</h3>
          <div className="vu-row" role="radiogroup" aria-label="Finding state">
            {[["open", "Open"], ["accepted", "Accepted"], ["fixed", "Fixed"], ["all", "All"]].map(([k, l]) => (
              <button key={k} type="button" role="radio" aria-checked={state === k} className={`cs-tag ${state === k ? "active" : ""}`} onClick={() => setState(k)}>{l}</button>))}
          </div>
          <FindingsTable rows={d.findings} canAct={canAct} openCve={openCve} setMsg={setMsg} onChanged={() => { load(); onChanged(); }} />
          {d.findings_total > d.findings.length && <p className="cs-sub">First {d.findings.length} of {d.findings_total}; export CSV for all.</p>}
          {inv && (
            <>
              <h3>Software</h3>
              {!sw ? <button type="button" className="cs-btn" onClick={software}>Show installed software</button> : (
                <div className="cs-table-wrap">
                  <table className="cs-table vu-table">
                    <thead><tr><th>Name</th><th>Version</th><th className="vu-hide-sm">Vendor</th>{inv.pkg_format === "windows" && <th>CPE (matching)</th>}</tr></thead>
                    <tbody>{(sw.software || []).slice(0, 500).map((s, i) => (
                      <tr key={`${s.name}-${i}`}><td className="vu-wrap">{s.name}{s.source ? <div className="cs-sub">source {s.source}</div> : null}</td>
                        <td className="vu-mono">{s.epoch && s.epoch !== "0" ? `${s.epoch}:` : ""}{s.version}{s.release ? `-${s.release}` : ""}</td>
                        <td className="vu-hide-sm vu-wrap">{s.vendor || "—"}</td>
                        {inv.pkg_format === "windows" && <td className="vu-mono">{s.cpe ? <>{s.cpe} <Conf c={s.confidence} /></> : <span className="vu-muted">not mapped — not matched</span>}</td>}
                      </tr>))}</tbody>
                  </table>
                  {sw.software_total > 500 && <p className="cs-sub">First 500 of {n(sw.software_total)}.</p>}
                </div>)}
            </>)}
        </div>)}
    </Drawer>
  );
}

export function CveDrawer({ cve, onClose, canAct, openHost, filterParams, onChanged }) {
  const [d, setD] = useState(null);
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState(null);
  const load = useCallback(() => {
    api.get(`/vuln/cves/${encodeURIComponent(cve)}`, { ...Q, params: filterParams })
      .then((r) => { setD(r.data?.data); setErr(""); }).catch((e) => setErr(errText(e)));
  }, [cve, filterParams]);
  useEffect(() => { load(); }, [load]);
  return (
    <Drawer onClose={onClose} title={cve} subtitle={d ? `${d.open_hosts} host(s) open` : "CVE"} width="xl">
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      {msg?.ok && <div className="cs-msg cs-msg-ok" role="status">{msg.ok}</div>}
      {msg?.err && <div className="cs-msg cs-msg-err" role="alert">{msg.err}</div>}
      {!d && !err && <div className="cs-empty">Loading…</div>}
      {d && (
        <div className="vu-section">
          {d.kev && <div className="vu-banner" role="note"><p><b>Known exploited</b> — in the CISA KEV catalog since {d.kev_added || "?"}{d.kev_due ? `, remediation due ${d.kev_due}` : ""}
            {d.kev_ransomware ? "; used in ransomware campaigns" : ""}. {d.kev_name}</p></div>}
          <p>{d.summary || <span className="vu-muted">No description cached yet (fetched from the NVD within the rate limit).</span>}</p>
          <dl className="vu-dl">
            <dt>CVSS</dt><dd>{d.cvss != null ? `${d.cvss} (v${d.cvss_version || "?"}, ${d.cvss_source || "?"})` : "not scored yet"}{d.cvss_vector && <div className="vu-mono">{d.cvss_vector}</div>}</dd>
            <dt>EPSS</dt><dd>{d.epss != null ? `${pct(d.epss)} probability of exploitation in 30 days · percentile ${pct(d.epss_percentile)} (${d.epss_date})` : "not scored"}</dd>
            <dt>Published</dt><dd>{day(d.published)}</dd>
            {d.cwe?.length > 0 && <><dt>Weakness</dt><dd>{d.cwe.join(", ")}</dd></>}
            {d.nvd_url && <><dt>NVD</dt><dd><a href={d.nvd_url} target="_blank" rel="noreferrer">{d.nvd_url} <LuExternalLink aria-hidden="true" /></a></dd></>}
          </dl>
          <h3>Affected hosts</h3>
          <FindingsTable rows={d.affected} canAct={canAct} showHost openHost={openHost} setMsg={setMsg} onChanged={() => { load(); onChanged(); }} />
        </div>)}
    </Drawer>
  );
}
