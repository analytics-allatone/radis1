/* Threat intelligence (v9.1) — /app/threat, under Protection.
     * Sources: Google Threat Intelligence and Google Safe Browsing keys (stored encrypted, Test does a real
       lookup), the free public feeds on a schedule.
     * Database: what the threat DB holds, search any indicator (every source's view, related events,
       Block / Allow), manual indicators, the allow list.
     * Automatic blocking: the policy (verdict, score, types, scopes, dry run, exceptions) and what it blocked.
     * Policies: custom rules (conditions → actions) with Save / Apply / Cancel and "Test against the last 24 h".
   Everything comes from /api/v1/threat/*; nothing here is sample data. */
import React, { useCallback, useEffect, useRef, useState } from "react";
import { LuShieldAlert, LuRefreshCw, LuDatabase, LuSearch, LuPlug, LuBan, LuListChecks, LuShieldCheck } from "react-icons/lu";

import api from "../api/api";
import useUrlFilters from "../hooks/useUrlFilters";
import "../Console/Console.css";
import "../Waf/WafPage.css";
import "../Waf/WafOps.css";
import "../Waf/WafOpsViews.css";
import "./Threat.css";
import { Q, err } from "./common";
import OverviewTab from "./OverviewTab";
import SourcesTab from "./SourcesTab";
import SearchTab from "./SearchTab";
import AutoBlockTab from "./AutoBlockTab";
import PoliciesTab from "./PoliciesTab";

const TABS = [
  { id: "overview", label: "Overview", icon: LuDatabase },
  { id: "sources", label: "Sources", icon: LuPlug },
  { id: "search", label: "Search", icon: LuSearch },
  { id: "autoblock", label: "Automatic blocking", icon: LuBan },
  { id: "policies", label: "Policies", icon: LuShieldCheck },
  { id: "allowlist", label: "Allow list", icon: LuListChecks },
];

export default function ThreatPage() {
  const [f, setF] = useUrlFilters({ tab: "overview", q: "", rule: 0, hours: 24 });
  const tab = TABS.some((t) => t.id === f.tab) ? f.tab : "overview";
  const [stats, setStats] = useState(null);
  const [sources, setSources] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);
  const [flash, setFlash] = useState(null);
  const tabRefs = useRef({});

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [s, src] = await Promise.all([api.get("/threat/stats", Q), api.get("/threat/sources", Q)]);
      setStats(s.data?.data || null);
      setSources(src.data?.data || null);
      setError(null);
    } catch (e) {
      setError(err(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    if (!flash) return undefined;
    const t = setTimeout(() => setFlash(null), 6000);
    return () => clearTimeout(t);
  }, [flash]);

  const goTab = (id) => setF({ tab: id });
  const onTabKey = (e) => {
    const i = TABS.findIndex((t) => t.id === tab);
    if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
      const n = TABS[(i + (e.key === "ArrowRight" ? 1 : TABS.length - 1)) % TABS.length].id;
      goTab(n); tabRefs.current[n]?.focus(); e.preventDefault();
    }
  };
  const notify = (msg) => { setFlash(msg); load(); };
  const nSources = sources?.sources?.length || 0;
  const bad = (stats?.by_verdict?.malicious || 0) + (stats?.by_verdict?.suspicious || 0);

  return (
    <div className="cs-page th-page">
      <header className="cs-head">
        <div>
          <h1><LuShieldAlert aria-hidden="true" /> Threat intelligence</h1>
          <p className="cs-lede">
            {stats ? `${stats.total.toLocaleString()} indicators (${bad.toLocaleString()} bad) from ${nSources} source${nSources === 1 ? "" : "s"} · ${stats.hits_24h?.blocked || 0} blocked and ${Object.values(stats.hits_24h || {}).reduce((a, b) => a + b, 0)} matches in the last 24 h`
              : "Google Threat Intelligence, Google Safe Browsing and public feeds, matched against every event — with automatic blocking and custom policies."}
          </p>
        </div>
        <div className="cs-row">
          <button type="button" className="cs-btn" onClick={load} disabled={loading}><LuRefreshCw aria-hidden="true" /> {loading ? "…" : "Refresh"}</button>
        </div>
      </header>

      <div className="wf-tabs th-tabs" role="tablist" aria-label="Threat intelligence views" onKeyDown={onTabKey}>
        {TABS.map(({ id, label, icon: Icon }) => (
          <button key={id} type="button" role="tab" id={`th-tab-${id}`} aria-controls={`th-panel-${id}`} aria-selected={tab === id}
            tabIndex={tab === id ? 0 : -1} ref={(el) => { tabRefs.current[id] = el; }}
            className={`wf-tab ${tab === id ? "active" : ""}`} onClick={() => goTab(id)}>
            <Icon aria-hidden="true" /> {label}
          </button>
        ))}
      </div>

      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      {flash && <div className="cs-msg cs-msg-ok" role="status">{flash}</div>}

      <div role="tabpanel" id={`th-panel-${tab}`} aria-labelledby={`th-tab-${tab}`}>
        {tab === "overview" && <OverviewTab stats={stats} sources={sources} hours={f.hours} setHours={(h) => setF({ hours: h })} goTab={goTab} />}
        {tab === "sources" && <SourcesTab data={sources} onChange={notify} />}
        {tab === "search" && <SearchTab q={f.q} setQ={(q) => setF({ q }, { replace: true })} onChange={notify} />}
        {tab === "autoblock" && <AutoBlockTab sources={sources} onChange={notify} />}
        {tab === "policies" && <PoliciesTab ruleId={f.rule} setRuleId={(r) => setF({ rule: r || 0 })} onChange={notify} />}
        {tab === "allowlist" && <SearchTab q={f.q} setQ={(q) => setF({ q }, { replace: true })} onChange={notify} allowOnly />}
      </div>
    </div>
  );
}
