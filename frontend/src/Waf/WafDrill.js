import React, { useCallback, useEffect, useState } from "react";
import {
  AreaChart, Area, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid,
} from "recharts";
import {
  LuX, LuShieldBan, LuShieldCheck, LuCrosshair, LuGlobe, LuRoute, LuServer, LuBot, LuTag,
  LuCpu, LuFileWarning,
} from "react-icons/lu";

import { CountryLabel, countryText, isUnknownCountry, UNKNOWN_COUNTRY } from "./country";
import api from "../api/api";
import BlockOptions, { DEFAULT_BLOCK, blockBody } from "../Response/BlockOptions";
import { TraceButton } from "../Response/TraceDrawer";   // v9.1: trace an address → processes on agents
import "./WafDrill.css";
import Drawer from "../components/Drawer/Drawer";
import BackButton from "../components/PageHeader/BackButton";
import { formatDateTime } from "../utils/timezone";

export const KIND_LABEL = {
  sqli: "SQL injection", xss: "Cross-site scripting", rce: "Remote code execution",
  lfi: "File inclusion", protocol: "Protocol violations", bot: "Bad bots",
  scanner: "Vuln scanners", rate_limit: "Rate limit", geo_block: "Geo block",
  ip_acl: "IP ACL", custom: "Custom",
  ssrf: "SSRF", redirect: "Open redirect", reputation: "URL reputation",
};

const DIM_META = {
  kind: { icon: LuTag, label: "Attack category", target: "kind",
    verb: "Set to block", undo: "Set back to alert",
    hint: "Switches this managed protection to block on the chosen sites." },
  country: { icon: LuGlobe, label: "Source country", target: "country",
    verb: "Geo-block country", undo: "Release country",
    hint: "Adds the country to each site's geo block list and enables it." },
  site: { icon: LuServer, label: "Protected site", target: null },
  path: { icon: LuRoute, label: "Request path", target: "path",
    verb: "Block this path", undo: "Remove path rule",
    hint: "Creates a custom block rule for this exact path." },
  ip: { icon: LuCrosshair, label: "Source IP", target: "ip",
    verb: "Block IP", undo: "Unblock IP",
    hint: "Adds the address to the blocklist and every site's IP deny list." },
};

/** A WAF timestamp in the user's display time zone (zone named). */
export const when = (iso) => formatDateTime(iso, { seconds: false });
export const actionTone = (a) => (a === "block" ? "cs-badge-danger" : a === "challenge" ? "cs-badge-warning" : "");

/** POST /waf/block or /waf/unblock — shared by the drill-down and the event panel. */
export async function contain(block, target, value, site_id, reason, extra) {
  const r = await api.post(`/waf/${block ? "block" : "unblock"}`,
    { target, value, site_id: site_id ?? null, reason, ...(block && target === "ip" ? (extra || {}) : {}) },
    { skipGlobalLoader: true });
  return r.data;
}

function fmtBytes(n) {
  if (!n) return "0 B";
  const u = ["B", "KB", "MB", "GB"]; let v = Number(n); let i = 0;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i += 1; }
  return `${v >= 100 ? Math.round(v) : v.toFixed(1)} ${u[i]}`;
}

/** Processes on monitored endpoints that exchanged traffic with the attackers in this slice. */
export function EndpointActivity({ endpoint, onPivot, onBlockIp, busy, loading = false, error = null }) {
  const procs = endpoint?.processes || [];
  const files = endpoint?.files || [];
  if (loading || error || endpoint?.timed_out) {
    return (
      <div className="cs-card wd-endpoint" aria-busy={loading ? "true" : undefined}>
        <div className="cs-row">
          <h3><LuCpu aria-hidden="true" /> Endpoint activity</h3>
          <span className="cs-sub">processes on your servers that talked to these attackers · files changed right after</span>
        </div>
        {loading && <div className="cs-empty" role="status">Looking for this traffic on your endpoints…</div>}
        {error && <div className="cs-msg cs-msg-err" role="alert">Endpoint activity could not be loaded: {error}</div>}
        {!loading && !error && endpoint?.timed_out && (
          <div className="cs-empty" role="status">The endpoint search took longer than 20 seconds and was stopped - choose a shorter time range to see it.</div>)}
      </div>
    );
  }
  return (
    <div className="cs-card wd-endpoint">
      <div className="cs-row">
        <h3><LuCpu aria-hidden="true" /> Endpoint activity</h3>
        <span className="cs-sub">processes on your servers that talked to these attackers · files changed right after</span>
      </div>
      {procs.length === 0 ? (
        <div className="cs-empty">No monitored endpoint exchanged traffic with these source IPs — the WAF stopped
          them before the origin, or the origin server has no Sentinel agent.</div>
      ) : (
        <div className="wd-procs">
          {procs.map((p) => (
            <div key={`${p.agent_name}|${p.process_name}|${p.direction}`} className="wd-proc">
              <div className="wd-proc-head">
                <span className="wd-proc-name wd-mono">{p.process_name}</span>
                {p.pid && <span className="cs-sub">pid {p.pid}</span>}
                <span className="cs-badge">{p.direction || "—"}{p.port ? ` :${p.port}` : ""}</span>
                <span className="wd-proc-agent">on <b>{p.agent_name}</b>{p.user ? ` as ${p.user}` : ""}</span>
                <span className="wd-proc-n"><b>{p.attacker_ips}</b> attacker IP{p.attacker_ips === 1 ? "" : "s"} · {p.connections} conn · {fmtBytes(p.bytes_out)} out</span>
              </div>
              {p.command_line && <code className="wd-cmd">{p.command_line}</code>}
              <div className="wd-proc-meta cs-sub">
                {p.process_executable && <span className="wd-mono">{p.process_executable}</span>}
                {p.sha256 && <span className="wd-mono" title={p.sha256}>sha256 {p.sha256.slice(0, 16)}…</span>}
                <span>last {when(p.last_seen)}</span>
              </div>
              <div className="wd-chips">
                {p.sample_ips.map((ip) => (
                  <span key={ip} className="wd-chip">
                    <button type="button" className="ip-link wd-mono" title={`Drill into ${ip}`} onClick={() => onPivot("ip", ip)}>{ip}</button>
                    <button type="button" className="wd-chip-x" title={`Block ${ip}`} disabled={busy}
                      onClick={() => onBlockIp(ip)}><LuShieldBan aria-hidden="true" /></button>
                  </span>
                ))}
                {p.attacker_ips > p.sample_ips.length && <span className="cs-sub">+{p.attacker_ips - p.sample_ips.length} more</span>}
              </div>
            </div>
          ))}
        </div>
      )}
      {files.length > 0 && (
        <>
          <h4 className="wd-h4"><LuFileWarning aria-hidden="true" /> Files changed on these servers within 2 min of an attacker connection</h4>
          <div className="cs-table-wrap">
            <table className="cs-table wd-files">
              <thead><tr><th>When</th><th>Agent</th><th>Action</th><th>File</th><th>Owner</th><th>After connection from</th></tr></thead>
              <tbody>
                {files.map((f, i) => (
                  <tr key={`${f.path}-${i}`} className={f.severity === "high" || f.severity === "critical" ? "wd-file-hot" : ""}>
                    <td className="cs-sub">{when(f.timestamp)}</td>
                    <td>{f.agent_name}</td>
                    <td><span className={`cs-badge ${f.action === "created" ? "cs-badge-danger" : ""}`}>{f.action}</span></td>
                    <td className="wd-path wd-mono" title={f.path}>{f.path}</td>
                    <td className="cs-sub">{f.user || "—"}</td>
                    <td><button type="button" className="ip-link wd-mono" onClick={() => onPivot("ip", f.near_ip)}>{f.near_ip}</button>
                      {f.near_process && <span className="cs-sub"> via {f.near_process}</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}

function Bars({ title, rows, labelKey, onPick, dim, blockTarget, onBlock, blocked, reason }) {
  if (!rows?.length) return null;
  const max = Math.max(...rows.map((r) => r.count));
  return (
    <div className="cs-card wd-card">
      <h3>{title}</h3>
      <ul className="wd-bars">
        {rows.map((r) => {
          const v = String(r[labelKey]);
          const isBlocked = blocked ? blocked(r) : false;
          const isCountry = labelKey === "country";
          const unknown = isCountry && (r.unknown || isUnknownCountry(v));
          const shown = isCountry ? <CountryLabel code={unknown ? null : v} reason={reason} /> : (KIND_LABEL[v] || v);
          const text = isCountry ? countryText(unknown ? null : v) : v;
          return (
            <li key={v}>
              {onPick ? (
                <button type="button" className="ip-link wd-label" title={`Drill into ${text}`}
                  onClick={() => onPick(dim, unknown ? UNKNOWN_COUNTRY : v)}>{shown}</button>
              ) : <span className="wd-label" title={text}>{shown}</span>}
              <span className="wd-track"><i style={{ width: `${(100 * r.count) / max}%` }} /></span>
              <span className="wd-n">{r.count}</span>
              {blockTarget && !unknown && (
                isBlocked
                  ? <span className="cs-badge cs-badge-danger wd-pill">blocked</span>
                  : <button type="button" className="wd-mini-block" title={`Block ${v}`}
                      onClick={() => onBlock(blockTarget, v)}><LuShieldBan aria-hidden="true" /></button>
              )}
            </li>
          );
        })}
      </ul>
    </div>
  );
}

/**
 * WafDrill — full-screen click-through for any bar/row on the WAF overview.
 *   dim: kind | country | site | path | ip      value: the clicked thing
 * Shows who/where/what behind it, the per-site policy state, and one-click
 * containment (block on one site or on every site). Clicking inside the
 * drill pivots to another dimension; Esc closes.
 */
export default function WafDrill({ dim, value, siteId = null, hours = 168,
  onClose, onPivot, onDrillIp, onEvent, onChanged }) {
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState(false);
  const [scope, setScope] = useState(siteId ?? "all");
  const [ipOpts, setIpOpts] = useState(DEFAULT_BLOCK);    // v8.8: endpoint direction + scope for IP blocks

  // v9.5.5: the WAF figures load first; the endpoint pivot (processes / files on your agents) loads after them
  const [ep, setEp] = useState(null);
  const [epLoading, setEpLoading] = useState(false);
  const [epErr, setEpErr] = useState(null);
  const load = useCallback(() => {
    setErr(null);
    const params = { dim, value, hours };
    if (siteId != null) params.site_id = siteId;
    api.get("/waf/drilldown", { params, skipGlobalLoader: true })
      .then((r) => setD(r.data?.data))
      .catch((e) => setErr(e?.response?.data?.detail || e.message));
  }, [dim, value, hours, siteId]);
  const loadEndpoint = useCallback(() => {
    const params = { dim, value, hours };
    if (siteId != null) params.site_id = siteId;
    setEpLoading(true); setEpErr(null);
    api.get("/waf/drilldown/endpoint", { params, skipGlobalLoader: true })
      .then((r) => setEp(r.data?.data))
      .catch((e) => setEpErr(e?.response?.data?.detail || e.message))
      .finally(() => setEpLoading(false));
  }, [dim, value, hours, siteId]);
  useEffect(() => { setD(null); setEp(null); load(); loadEndpoint(); }, [load, loadEndpoint]);

  useEffect(() => {
    const onKey = (e) => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const meta = DIM_META[dim] || DIM_META.kind;
  const Icon = meta.icon;
  const unknownCountry = dim === "country" && isUnknownCountry(value);
  const title = dim === "kind" ? (KIND_LABEL[value] || value)
    : dim === "site" ? (d?.policy?.find((p) => String(p.site_id) === String(value))?.name || `Site ${value}`)
    : dim === "country" ? countryText(value)
    : value;

  const act = async (block, target = meta.target, v = value, site = scope === "all" ? null : Number(scope)) => {
    setBusy(true); setErr(null);
    try {
      const r = await contain(block, target, v, site, `WAF drill-down: ${meta.label} ${value}`, blockBody(ipOpts));
      setMsg(r?.message); setTimeout(() => setMsg(null), 3500);
      load(); onChanged?.();
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
    finally { setBusy(false); }
  };

  const k = d?.kpis;
  const policy = d?.policy || [];
  const blockingCount = policy.filter((p) => p.blocking).length;
  const allBlocking = policy.length > 0 && blockingCount === policy.length;
  const timeline = (d?.timeline || []).map((p) => ({
    ...p, label: formatDateTime(p.hour, { mode: "short", zone: false }),
  }));

  return (
    <div className="wd-full" role="dialog" aria-modal="true" aria-label={`${meta.label} ${title}`}>
      <div className="wd-head">
        <BackButton onBack={onClose} />
        <div className="wd-id">
          <Icon aria-hidden="true" />
          <div>
            <span className="wd-kicker">{meta.label}{siteId != null && d ? ` · ${d.policy.find((p) => p.site_id === siteId)?.hostname || ""}` : ""}</span>
            <strong className={dim === "ip" || dim === "path" ? "wd-mono" : ""}>{title}</strong>
          </div>
        </div>
        <div className="wd-actions">
          {unknownCountry && <span className="cs-sub wd-unknown-note" title={d?.unknown_country_reason || ""}>
            {d?.unknown_country_reason || "These events have no country."} Nothing to geo-block — block the source IPs instead.</span>}
          {meta.target && !unknownCountry && (
            <>
              <select aria-label="Apply to" className="wd-scope" value={scope}
                onChange={(e) => setScope(e.target.value)}>
                <option value="all">All protected sites</option>
                {policy.map((p) => <option key={p.site_id} value={p.site_id}>{p.hostname}</option>)}
              </select>
              {allBlocking || (dim === "ip" && d?.ip_blocked) ? (
                <button type="button" className="wd-btn wd-btn-ok" disabled={busy} onClick={() => act(false)}>
                  <LuShieldCheck aria-hidden="true" /> {meta.undo}
                </button>
              ) : (
                <button type="button" className="wd-btn wd-btn-danger" disabled={busy} onClick={() => act(true)}>
                  <LuShieldBan aria-hidden="true" /> {meta.verb}
                </button>
              )}
            </>
          )}
          {dim === "ip" && onDrillIp && (
            <button type="button" className="cs-btn" onClick={() => onDrillIp(value)}>
              <LuCrosshair aria-hidden="true" /> Full IP investigation
            </button>
          )}
          <button type="button" className="wd-close" onClick={onClose} aria-label="Close"><LuX aria-hidden="true" /></button>
        </div>
      </div>

      <div className="wd-body">
        {err && <div className="cs-msg cs-msg-err">{String(err)}</div>}
        {msg && <div className="cs-msg cs-msg-ok">{msg}</div>}
        {!d && !err && <div className="cs-empty">Loading…</div>}
        {d && (
          <>
            <div className="wd-kpis">
              <div className="cs-card wd-kpi"><b>{k.events.toLocaleString()}</b><span>events · {hours} h</span></div>
              <div className="cs-card wd-kpi"><b className="wd-danger">{k.blocked.toLocaleString()}</b><span>blocked ({k.block_rate_pct}%)</span></div>
              <div className="cs-card wd-kpi"><b>{k.unique_ips.toLocaleString()}</b><span>unique source IPs</span></div>
              <div className="cs-card wd-kpi"><b className="wd-small">{when(k.first_seen)}</b><span>first seen</span></div>
              <div className="cs-card wd-kpi"><b className="wd-small">{when(k.last_seen)}</b><span>last seen</span></div>
              {meta.target && (
                <div className={`cs-card wd-kpi ${allBlocking ? "wd-kpi-blocked" : blockingCount ? "wd-kpi-partial" : ""}`}>
                  <b>{blockingCount}/{policy.length}</b><span>sites blocking</span>
                </div>
              )}
            </div>

            {meta.target && (
              <div className="cs-card wd-policy">
                <div className="cs-row"><h3>Containment</h3><span className="cs-sub">{meta.hint}</span></div>
                <ul className="wd-sites">
                  {policy.map((p) => (
                    <li key={p.site_id}>
                      <span className={`wd-dot ${p.blocking ? "on" : ""}`} />
                      <span className="wd-site"><b>{p.name}</b> <span className="cs-sub">{p.hostname}</span></span>
                      <span className={`cs-badge ${p.mode === "enforce" ? "cs-badge-success" : p.mode === "monitor" ? "cs-badge-warning" : ""}`}>{p.mode}</span>
                      {p.rule && <span className="cs-sub">rule: {p.rule.enabled ? p.rule.action : "disabled"}</span>}
                      {p.blocking
                        ? <button type="button" className="cs-btn" disabled={busy}
                            onClick={() => act(false, meta.target, value, p.site_id)}>Release</button>
                        : <button type="button" className="cs-btn cs-btn-danger" disabled={busy}
                            onClick={() => act(true, meta.target, value, p.site_id)}>Block here</button>}
                    </li>
                  ))}
                  {policy.length === 0 && <li className="cs-sub">No protected sites yet.</li>}
                </ul>
                {dim === "ip" && (
                  <div className="wd-endpoint-opts">
                    <span className="cs-sub">Endpoint agents (applies to the next Block):</span>
                    <BlockOptions value={ipOpts} onChange={setIpOpts} disabled={busy} idPrefix="wd-ip" />
                  </div>
                )}
                {policy.some((p) => p.mode !== "enforce") && (
                  <p className="cs-sub">Sites in <b>monitor</b> mode log the block decision but keep serving the request — switch them to enforcing from the site policy.</p>
                )}
              </div>
            )}

            <EndpointActivity endpoint={ep || d.endpoint} loading={epLoading && !ep} error={epErr} onPivot={onPivot} busy={busy}
              onBlockIp={(ip) => act(true, "ip", ip, null)} />

            <div className="cs-card">
              <div className="cs-row"><h3>Timeline</h3><span className="cs-sub">events vs blocked, per hour</span></div>
              {timeline.length === 0 ? <div className="cs-empty">No events.</div> : (
                <ResponsiveContainer width="100%" height={160}>
                  <AreaChart data={timeline} margin={{ top: 6, right: 8, bottom: 0, left: -20 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
                    <XAxis dataKey="label" tick={{ fontSize: 10, fill: "var(--muted)" }} interval="preserveStartEnd" />
                    <YAxis tick={{ fontSize: 10, fill: "var(--muted)" }} allowDecimals={false} />
                    <Tooltip contentStyle={{ fontSize: 12, background: "var(--surface)", border: "1px solid var(--border-strong)", borderRadius: 8, color: "var(--text)" }} />
                    <Area type="monotone" dataKey="count" name="events" stroke="var(--warning)" fill="var(--warning-soft)" strokeWidth={2} />
                    <Area type="monotone" dataKey="blocked" name="blocked" stroke="var(--danger)" fill="var(--danger-soft)" strokeWidth={2} />
                  </AreaChart>
                </ResponsiveContainer>
              )}
            </div>

            <div className="wd-grid">
              {dim !== "ip" && (
                <Bars title="Top source IPs" rows={d.top_ips} labelKey="ip" dim="ip" onPick={onPivot}
                  blockTarget="ip" blocked={(r) => r.is_blocked}
                  onBlock={(t, v) => act(true, t, v, null)} />
              )}
              {dim !== "path" && (
                <Bars title="Requested paths" rows={d.top_paths} labelKey="path" dim="path" onPick={onPivot}
                  blockTarget="path" onBlock={(t, v) => act(true, t, v, scope === "all" ? null : Number(scope))} />
              )}
              {dim !== "country" && (
                <Bars title="Source countries" rows={d.top_countries} labelKey="country" dim="country" onPick={onPivot}
                  reason={d.unknown_country_reason} blockTarget="country" onBlock={(t, v) => act(true, t, v, scope === "all" ? null : Number(scope))} />
              )}
              {dim !== "kind" && (
                <Bars title="Attack categories" rows={d.top_kinds} labelKey="kind" dim="kind" onPick={onPivot} />
              )}
              {dim !== "site" && <Bars title="Targeted sites" rows={d.top_sites} labelKey="hostname" />}
              <Bars title="User agents" rows={d.top_agents} labelKey="user_agent" />
            </div>

            <div className="cs-card">
              <div className="cs-row"><h3>Matching events</h3><span className="cs-sub">latest {d.events.length} · click a row for the full request</span></div>
              <div className="cs-table-wrap">
                <table className="cs-table wd-events">
                  <thead><tr><th>When</th><th>Site</th><th>Category</th><th>Action</th><th>Source</th><th>Request</th></tr></thead>
                  <tbody>
                    {d.events.map((e) => (
                      <tr key={e.id} className="wd-row" onClick={() => onEvent?.(e)} title="Open event">
                        <td className="cs-sub">{when(e.timestamp)}</td>
                        <td>{e.hostname}</td>
                        <td>{KIND_LABEL[e.rule_kind] || e.rule_kind}</td>
                        <td><span className={`cs-badge ${actionTone(e.action)}`}>{e.action}</span></td>
                        <td><span className="wd-mono">{e.src_ip}</span> <span className="cs-sub"><CountryLabel code={e.src_country} compact /></span></td>
                        <td className="wd-path" title={e.path}><span className="cs-sub">{e.method}</span> {e.path}</td>
                      </tr>
                    ))}
                    {d.events.length === 0 && <tr><td colSpan={6}><div className="cs-empty">No events in this window.</div></td></tr>}
                  </tbody>
                </table>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
}

/**
 * WafEventPanel — one attack-log row in full: request, rule that fired,
 * the source's recent history, and the block options (IP / path / category).
 */
export function WafEventPanel({ event, onClose, onDrill, onDrillIp, onChanged }) {
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => {
    api.get(`/waf/events/${event.id}`, { skipGlobalLoader: true })
      .then((r) => setD(r.data?.data))
      .catch((e) => setErr(e?.response?.data?.detail || e.message));
  }, [event.id]);
  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    const onKey = (e) => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const e = d?.event || event;
  const act = async (block, target, value, site_id) => {
    setBusy(true); setErr(null);
    try {
      const r = await contain(block, target, value, site_id, `WAF event #${e.id}: ${e.rule_name || e.rule_kind}`);
      setMsg(r?.message); setTimeout(() => setMsg(null), 3500);
      load(); onChanged?.();
    } catch (ex) { setErr(ex?.response?.data?.detail || ex.message); }
    finally { setBusy(false); }
  };
  const ruleBlocks = d?.site_rule && d.site_rule.enabled && d.site_rule.action === "block";

  return (
    <Drawer className="wd-panel" label={`WAF event ${e.id}`} onClose={onClose}>
        <div className="wd-head wd-head-panel">
          <div className="wd-id">
            <LuBot aria-hidden="true" />
            <div>
              <span className="wd-kicker">WAF event #{e.id} · {when(e.timestamp)}</span>
              <strong>{KIND_LABEL[e.rule_kind] || e.rule_kind} <span className={`cs-badge ${actionTone(e.action)}`}>{e.action}</span></strong>
            </div>
          </div>
          <button type="button" className="wd-close" onClick={onClose} aria-label="Close"><LuX aria-hidden="true" /></button>
        </div>
        {err && <div className="cs-msg cs-msg-err">{String(err)}</div>}
        {msg && <div className="cs-msg cs-msg-ok">{msg}</div>}

        <dl className="wd-kv">
          <dt>Site</dt><dd>{e.hostname}</dd>
          <dt>Rule</dt><dd>{e.rule_name || "—"} {e.severity && <span className="cs-badge">{e.severity}</span>}</dd>
          <dt>Request</dt><dd className="wd-mono wd-wrap">{e.method} {e.path}</dd>
          <dt>Source</dt><dd><button type="button" className="ip-link wd-mono" onClick={() => onDrill("ip", e.src_ip)}>{e.src_ip}</button> <span className="cs-sub"><CountryLabel code={e.src_country} /></span> <TraceButton size="sm" ip={e.src_ip} title={`Trace ${e.src_ip}: the processes on agents that talked to it, WAF hits, firewall verdicts`} /></dd>
          <dt>User agent</dt><dd className="wd-wrap cs-sub">{e.user_agent || "—"}</dd>
          <dt>Response</dt><dd>{e.status_code ?? "—"}</dd>
          {e.detail && <><dt>Detail</dt><dd className="wd-wrap cs-sub">{typeof e.detail === "string" ? e.detail : JSON.stringify(e.detail)}</dd></>}
          {d && <><dt>This IP</dt><dd>{d.ip_events_30d} event(s) in 30 days{d.ip_blocked && <span className="cs-badge cs-badge-danger wd-pill">blocked</span>}</dd></>}
        </dl>

        <h4 className="wd-h4">Block options</h4>
        <div className="wd-opts">
          <div className="wd-opt">
            <div><b>Source IP {e.src_ip}</b><span className="cs-sub">Blocklist + IP deny on every site; perimeter rules from the IP investigation.</span></div>
            {d?.ip_blocked
              ? <button type="button" className="cs-btn" disabled={busy} onClick={() => act(false, "ip", e.src_ip, null)}><LuShieldCheck aria-hidden="true" /> Unblock</button>
              : <button type="button" className="wd-btn wd-btn-danger" disabled={busy} onClick={() => act(true, "ip", e.src_ip, null)}><LuShieldBan aria-hidden="true" /> Block IP</button>}
          </div>
          <div className="wd-opt">
            <div><b>Path {e.path}</b><span className="cs-sub">Custom block rule on {e.hostname}.</span></div>
            <button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={() => act(true, "path", e.path, e.site_id)}>Block path</button>
          </div>
          <div className="wd-opt">
            <div><b>Category {KIND_LABEL[e.rule_kind] || e.rule_kind}</b>
              <span className="cs-sub">{d?.site_rule ? `Currently ${d.site_rule.enabled ? d.site_rule.action : "disabled"} on ${e.hostname}.` : "Managed protection."}</span></div>
            {ruleBlocks
              ? <span className="cs-badge cs-badge-danger">blocking</span>
              : <button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={() => act(true, "kind", e.rule_kind, e.site_id)}>Set to block</button>}
          </div>
          {!isUnknownCountry(e.src_country) && (
            <div className="wd-opt">
              <div><b>Country {countryText(e.src_country)}</b><span className="cs-sub">Geo block on {e.hostname}.</span></div>
              <button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={() => act(true, "country", e.src_country, e.site_id)}>Geo-block</button>
            </div>
          )}
        </div>
        <div className="wd-links">
          <button type="button" className="cs-btn" onClick={() => onDrill("ip", e.src_ip)}>All events from this IP</button>
          <button type="button" className="cs-btn" onClick={() => onDrill("path", e.path)}>All events on this path</button>
          {onDrillIp && <button type="button" className="cs-btn" onClick={() => onDrillIp(e.src_ip)}><LuCrosshair aria-hidden="true" /> Investigate IP</button>}
        </div>

        <h4 className="wd-h4">Recent history from {e.src_ip}</h4>
        <ul className="wd-hist">
          {(d?.ip_history || []).map((h) => (
            <li key={h.id}>
              <span className="cs-sub">{when(h.timestamp)}</span>
              <span className={`cs-badge ${actionTone(h.action)}`}>{h.action}</span>
              <span className="wd-path" title={h.path}>{KIND_LABEL[h.rule_kind] || h.rule_kind} · {h.hostname} · {h.path}</span>
            </li>
          ))}
          {d && d.ip_history.length === 0 && <li className="cs-sub">No other events from this address in 30 days.</li>}
        </ul>
      </Drawer>
  );
}
