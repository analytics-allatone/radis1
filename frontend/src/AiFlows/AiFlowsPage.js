import React, { useCallback, useEffect, useMemo, useState } from "react";
import { LuRefreshCw, LuBrainCircuit, LuRadar, LuDatabase } from "react-icons/lu";

import api from "../api/api";
import Workstations from "./Workstations";
import SoftwareFlow from "./SoftwareFlow";
import "../Waf/WafPage.css";
import "../Waf/WafOps.css";
import "../Console/Console.css";
import "./AiFlowsPage.css";
import useUrlFilters from "../hooks/useUrlFilters";

const REFRESH_MS = 30_000;

const CAT_LABEL = {
  llm_api: "LLM API", ai_assistant: "AI assistant", vector_db: "Vector DB",
  local_runtime: "Local runtime", ml_platform: "ML platform",
};

function fmtBytes(n) {
  if (n == null) return "—";
  const u = ["B", "KB", "MB", "GB", "TB"]; let v = Number(n); let i = 0;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i += 1; }
  return `${v >= 100 ? Math.round(v) : v.toFixed(1)} ${u[i]}`;
}
function rel(iso) {
  if (!iso) return "—";
  const d = (Date.now() - new Date(iso).getTime()) / 1000;
  if (d < 90) return "just now";
  if (d < 3600) return `${Math.round(d / 60)} min ago`;
  if (d < 86400) return `${Math.round(d / 3600)} h ago`;
  return `${Math.round(d / 86400)} d ago`;
}

/**
 * AI & Data Flows — /app/flows
 *
 * Runtime observation in the Aurva style: which workloads talk to which AI
 * providers (sanctioned or shadow), a provider catalog with policy, and the
 * workload → data-store access map built from what the agents monitor.
 */
export default function AiFlowsPage() {
  // window and tab live in the address (reload / Back keep the view)
  const [urlView, setUrlView] = useUrlFilters({ hours: 24, tab: "overview" });
  const hours = urlView.hours;
  const setHours = (h) => setUrlView({ hours: h });
  const [ov, setOv] = useState(null);
  const [catalog, setCatalog] = useState([]);
  const [access, setAccess] = useState(null);
  const [err, setErr] = useState(null);
  const [msg, setMsg] = useState(null);
  const [scanning, setScanning] = useState(false);
  const tab = urlView.tab;
  const setTab = (t) => setUrlView({ tab: t });
  const [catDraft, setCatDraft] = useState({});     // provider id -> {sanctioned, policy}
  const [agents, setAgents] = useState([]);

  const load = useCallback(async () => {
    try {
      const [o, c, a] = await Promise.all([
        api.get("/aiflows/overview", { params: { hours }, skipGlobalLoader: true }),
        api.get("/aiflows/providers", { skipGlobalLoader: true }),
        api.get("/aiflows/data-access", { params: { hours }, skipGlobalLoader: true }),
      ]);
      setOv(o.data?.data); setCatalog(c.data?.data || []); setAccess(a.data?.data);
      setErr(null);
      api.get("/aiflows/workstations", { params: { hours: 1 }, skipGlobalLoader: true })
        .then((w) => setAgents((w.data?.data?.workstations || []).map((x) => x.agent_name))).catch(() => {});
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
  }, [hours]);

  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    const t = setInterval(load, REFRESH_MS);
    return () => clearInterval(t);
  }, [load]);

  const catalogByName = useMemo(
    () => Object.fromEntries(catalog.map((p) => [p.name, p])), [catalog]);

  const setPolicy = async (name, body) => {
    const p = catalogByName[name];
    if (!p) return;
    try {
      await api.patch(`/aiflows/providers/${p.id}`, body, { skipGlobalLoader: true });
      setMsg(`${name}: ${body.sanctioned === true ? "sanctioned" : body.sanctioned === false ? "unsanctioned" : `policy → ${body.policy}`}`);
      setTimeout(() => setMsg(null), 2500);
      load();
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
  };

  const catDirty = Object.keys(catDraft).length > 0;
  const saveCatalog = async () => {
    try {
      for (const [id, body] of Object.entries(catDraft)) {
        await api.patch(`/aiflows/providers/${id}`, body, { skipGlobalLoader: true });
      }
      setMsg(`${Object.keys(catDraft).length} provider polic${Object.keys(catDraft).length === 1 ? "y" : "ies"} saved — enforcing workstations receive them on their next check-in`);
      setTimeout(() => setMsg(null), 6000);
      setCatDraft({}); load();
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
  };
  const stage = (p, patch) => setCatDraft((d) => {
    const cur = { sanctioned: p.sanctioned, policy: p.policy, ...(d[p.id] || {}), ...patch };
    if (patch.sanctioned === true && cur.policy === "block") cur.policy = "allow";
    const same = cur.sanctioned === p.sanctioned && cur.policy === p.policy;
    const next = { ...d }; if (same) delete next[p.id]; else next[p.id] = cur; return next;
  });
  const view = (p) => ({ ...p, ...(catDraft[p.id] || {}) });

  const rescan = async () => {
    setScanning(true);
    try {
      const r = await api.post("/aiflows/scan", null, { params: { hours: 24 }, skipGlobalLoader: true });
      const d = r.data?.data || {};
      setMsg(`Re-scan: ${d.events_scanned} events checked, ${d.routes_touched} routes updated`);
      setTimeout(() => setMsg(null), 4000);
      load();
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
    finally { setScanning(false); }
  };

  // group data-access edges per workload
  const accessByAgent = useMemo(() => {
    if (!access) return [];
    const nodes = Object.fromEntries(access.nodes.map((n) => [n.id, n]));
    const grouped = {};
    access.edges.forEach((e) => {
      const a = nodes[e.source]?.label || e.source;
      grouped[a] = grouped[a] || [];
      grouped[a].push({ ...e, store: nodes[e.target] });
    });
    return Object.entries(grouped).sort(([x], [y]) => x.localeCompare(y));
  }, [access]);

  const k = ov?.kpis;
  const src = ov?.sources;
  const MATCH = { dns: "hostname from the agent", dns_correlated: "IP → hostname from the agent's DNS cache",
    ip: "IP the server resolved for the provider", ip_prefix: "catalog IP prefix", port: "local runtime port", process: "process name" };

  return (
    <div className="cs-page af-page">
      <div className="cs-head">
        <div>
          <h1><LuBrainCircuit aria-hidden="true" /> AI &amp; Data Flows</h1>
          <p className="cs-lede">Runtime observation from agent telemetry: every workload that reaches an
            AI provider — sanctioned or shadow — and which data stores each workload touches.
            New shadow routes also raise SOC alerts (rule <code>AI-SHADOW-ROUTE</code>).</p>
        </div>
        <div className="cs-filters">
          <select aria-label="Window" value={hours} onChange={(e) => setHours(Number(e.target.value))}>
            <option value={24}>Last 24 h</option>
            <option value={168}>Last 7 days</option>
            <option value={720}>Last 30 days</option>
          </select>
          <button type="button" className="cs-btn" onClick={load}>
            <LuRefreshCw aria-hidden="true" /> Refresh
          </button>
          <button type="button" className="cs-btn" onClick={rescan} disabled={scanning}
            title="Re-classify the stored network events against the current catalog">
            <LuRadar aria-hidden="true" /> {scanning ? "Scanning…" : "Re-scan traffic"}
          </button>
        </div>
      </div>

      {err && <div className="cs-msg cs-msg-err">AI flow feed error: {String(err)}</div>}
      {src && (
        <div className={`cs-msg ${src.provider_ips ? "" : "cs-msg-err"}`} role="status" style={src.provider_ips ? { background: "var(--sunken)" } : undefined}>
          {src.provider_ips
            ? <>Matching connections against <b>{src.provider_ips}</b> provider address{src.provider_ips === 1 ? "" : "es"} resolved {rel(src.resolved_at)}. </>
            : <>The API server has not resolved any provider domain{src.resolve_error ? ` (${src.resolve_error})` : ""} — connections can only be matched where agents report DNS-cache hostnames. Check the server's DNS. </>}
          In the last {hours} h, {src.agents_with_connections} agent{src.agents_with_connections === 1 ? "" : "s"} sent connection events and {src.agents_with_dns} sent DNS-cache hostnames
          {src.agents_with_connections === 0 ? " — no agent telemetry yet: check that agents are online." : "."}
        </div>
      )}
      {msg && <div className="cs-msg cs-msg-ok">{msg}</div>}

      <div className="wf-tabs" role="tablist" aria-label="AI & data flow views">
        {[["overview", "Overview"], ["workstations", "Workstations"], ["software", "Software flow"]].map(([v, l]) => (
          <button key={v} type="button" role="tab" aria-selected={tab === v} className={`wf-tab ${tab === v ? "active" : ""}`} onClick={() => setTab(v)}>{l}</button>))}
      </div>
      {tab === "workstations" && <Workstations catalog={catalog} hours={hours} />}
      {tab === "software" && <SoftwareFlow hours={hours} agents={agents} />}
      {tab === "overview" && (<>

      <div className="xdr-kpis">
        <div className="cs-card xdr-kpi"><span className="xdr-kpi-n">{k?.providers_seen ?? "—"}</span><span className="cs-sub">Providers seen</span></div>
        <div className="cs-card xdr-kpi"><span className="xdr-kpi-n">{k?.ai_workloads ?? "—"}</span><span className="cs-sub">AI workloads</span></div>
        <div className="cs-card xdr-kpi"><span className="xdr-kpi-n xdr-deny">{k?.shadow_workloads ?? "—"}</span><span className="cs-sub">Shadow workloads</span></div>
        <div className="cs-card xdr-kpi"><span className="xdr-kpi-n">{k?.routes ?? "—"}</span><span className="cs-sub">Routes in window</span></div>
        <div className="cs-card xdr-kpi"><span className="xdr-kpi-n xdr-out">{k?.new_routes ?? "—"}</span><span className="cs-sub">New routes</span></div>
        <div className="cs-card xdr-kpi"><span className="xdr-kpi-n xdr-in">{k ? `${k.sanctioned_providers}/${k.catalog_size}` : "—"}</span><span className="cs-sub">Sanctioned / catalog</span></div>
      </div>

      <div className="cs-card">
        <div className="cs-row"><h2>Shadow AI routes</h2>
          <span className="cs-sub">unsanctioned providers reached from inside — newest first</span></div>
        <div className="cs-table-wrap">
          <table className="cs-table">
            <thead><tr>
              <th>Workload</th><th>Provider</th><th>Destination</th><th>Hits</th>
              <th>Data out</th><th>First seen</th><th>Last seen</th><th aria-label="action" />
            </tr></thead>
            <tbody>
              {(ov?.shadow_routes || []).map((f) => (
                <tr key={f.id}>
                  <td>
                    <strong>{f.process_name}</strong>
                    <div className="cs-sub">{f.agent_name}{f.user_name ? ` · ${f.user_name}` : ""}</div>
                  </td>
                  <td>{f.provider_name}
                    <div className="cs-sub">{CAT_LABEL[f.category] || f.category}</div></td>
                  <td><span className="af-mono">{f.remote_host}</span>
                    {f.remote_port ? <span className="cs-sub">:{f.remote_port}</span> : null}
                    {f.matched_by && <div className="cs-sub" title={f.match_detail || ""}>matched by {MATCH[f.matched_by] || f.matched_by}</div>}</td>
                  <td>{Number(f.hits).toLocaleString()}</td>
                  <td>{fmtBytes(f.bytes_out)}</td>
                  <td>
                    {f.status === "new" && <span className="cs-badge cs-badge-danger">NEW</span>}{" "}
                    <span className="cs-sub">{rel(f.first_seen)}</span>
                  </td>
                  <td className="cs-sub">{rel(f.last_seen)}</td>
                  <td>
                    <button type="button" className="cs-btn"
                      title={`Mark ${f.provider_name} as sanctioned for the whole fleet`}
                      onClick={() => setPolicy(f.provider_name, { sanctioned: true })}>
                      Sanction
                    </button>
                  </td>
                </tr>
              ))}
              {(ov?.shadow_routes || []).length === 0 && (
                <tr><td colSpan={8}><div className="cs-empty">
                  No shadow AI in this window — every observed route goes to a sanctioned provider.
                </div></td></tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="cs-grid">
        <div className="cs-card">
          <div className="cs-row"><h2>Providers observed</h2><span className="cs-sub">last {hours} h</span></div>
          <ul className="af-providers">
            {(ov?.providers || []).map((p) => (
              <li key={p.provider}>
                <span className={`af-dot ${p.sanctioned ? "af-dot-ok" : "af-dot-shadow"}`} aria-hidden="true" />
                <span className="af-prov-name">
                  {p.provider}
                  <span className="cs-sub">{CAT_LABEL[p.category] || p.category} · {p.workloads} workload{p.workloads === 1 ? "" : "s"} · {p.hits.toLocaleString()} hits</span>
                </span>
                <span className={`cs-badge ${p.sanctioned ? "cs-badge-success" : "cs-badge-danger"}`}>
                  {p.sanctioned ? "sanctioned" : "shadow"}
                </span>
              </li>
            ))}
            {(ov?.providers || []).length === 0 && <li className="cs-sub">No AI traffic observed yet.</li>}
          </ul>
        </div>

        <div className="cs-card">
          <div className="cs-row"><h2><LuDatabase aria-hidden="true" /> Data access map</h2>
            <span className="cs-sub">workload → data store, from monitoring credentials and observed connections</span></div>
          <ul className="af-access">
            {accessByAgent.map(([agent, edges]) => (
              <li key={agent}>
                <strong className="af-agent">{agent}</strong>
                <span className="af-arrow" aria-hidden="true">→</span>
                <span className="af-stores">
                  {edges.map((e) => (
                    <span key={`${e.target}-${e.host}-${e.observed ? "o" : "c"}`}
                      className={`af-store ${e.active ? "" : "af-store-off"}`}
                      title={`${e.engine} · ${e.host}${e.port ? `:${e.port}` : ""}${e.observed
                        ? ` · observed ${e.hits} connection${e.hits === 1 ? "" : "s"} from ${(e.processes || []).join(", ") || "unknown"} · last ${rel(e.last_seen)}`
                        : " · monitoring credential"}`}>
                      <i className={`af-store-dot af-eng-${e.engine}`} aria-hidden="true" />
                      {e.store?.label || e.target}
                      <em>{e.engine}</em>
                    </span>
                  ))}
                </span>
              </li>
            ))}
            {accessByAgent.length === 0 && (
              <li className="cs-sub">No data-store connections observed in this window and no monitoring credentials — agents report
                connections to database ports (5432, 3306, 1521, 1433, 27017, 6379, …) automatically.</li>
            )}
          </ul>
        </div>
      </div>

      <div className="cs-card">
        <div className="cs-row"><h2>Provider catalog &amp; policy</h2>
          <div className="wf-modal-actions">
            <span className="cs-sub">{catDirty ? `${Object.keys(catDraft).length} unsaved change${Object.keys(catDraft).length === 1 ? "" : "s"}` : "matched by hostname (agent DNS cache) or by the provider IPs the server resolves"}</span>
            <button type="button" className="cs-btn" disabled={!catDirty} onClick={() => setCatDraft({})}>Cancel</button>
            <button type="button" className="cs-btn cs-btn-primary" disabled={!catDirty} onClick={saveCatalog}>Save &amp; apply</button>
          </div></div>
        <p className="cs-sub"><b>block</b> is enforced on every workstation set to <i>Enforce</i> (Workstations tab); <b>monitor</b> only records and alerts.</p>
        <div className="cs-table-wrap">
          <table className="cs-table">
            <thead><tr><th>Provider</th><th>Category</th><th>Domains</th><th>Sanctioned</th><th>Policy</th></tr></thead>
            <tbody>
              {catalog.map(view).map((p) => (
                <tr key={p.id} className={catDraft[p.id] ? "wf-rule-edited" : ""}>
                  <td><strong>{p.name}</strong>{p.vendor ? <div className="cs-sub">{p.vendor}</div> : null}</td>
                  <td>{CAT_LABEL[p.category] || p.category}</td>
                  <td className="af-domains" title={(p.domains || []).join(", ")}>
                    {(p.domains || []).slice(0, 2).join(", ")}{(p.domains || []).length > 2 ? ` +${p.domains.length - 2}` : ""}
                    <div className="cs-sub">{p.resolved_ips ? `${p.resolved_ips} IP${p.resolved_ips === 1 ? "" : "s"} resolved` : "no IP resolved"}</div>
                  </td>
                  <td>
                    <button type="button" role="switch" aria-checked={p.sanctioned}
                      className={`af-switch ${p.sanctioned ? "on" : ""}`}
                      title={p.sanctioned ? `Remove sanction from ${p.name}` : `Sanction ${p.name}`}
                      onClick={() => stage(p, { sanctioned: !p.sanctioned })}>
                      <span className="af-switch-knob" />
                    </button>
                  </td>
                  <td>
                    <select aria-label={`Policy for ${p.name}`} className="af-policy" value={p.policy}
                      onChange={(e) => stage(p, { policy: e.target.value })}>
                      <option value="allow">allow</option>
                      <option value="monitor">monitor</option>
                      <option value="block">block</option>
                    </select>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
      </>)}
    </div>
  );
}
