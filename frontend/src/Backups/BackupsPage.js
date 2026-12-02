/* Administration → Backups (v9.3) - /app/backups, admin only.
   Backups of customer databases (through an agent), application-server folders and RADIS itself to OCI Object
   Storage, AWS S3, Azure Blob, Google Cloud Storage or S3-compatible buckets, on a schedule or with Backup now. Tabs
   History / Policies / Restore (v9.6.0) / Destinations; the tab, the history filters and the open run live in the URL
   (?tab=&policy=&run=&logs=&rp=&restore=). */
import React, { useCallback, useEffect, useState } from "react";
import { LuDatabaseBackup, LuPlus, LuTriangleAlert } from "react-icons/lu";

import api from "../api/api";
import useUrlFilters from "../hooks/useUrlFilters";
import { Q, err, when } from "./backup";
import DestinationsTab from "./DestinationsTab";
import PoliciesTab from "./PoliciesTab";
import HistoryTab from "./HistoryTab";
import RestoreTab from "./RestoreTab";
import "../Console/Console.css";
import "../Waf/WafPage.css";
import "../Waf/WafOps.css";
import "../Waf/WafOpsViews.css";
import "../AgentUpdates/AgentUpdates.css";
import "./Backups.css";

const TABS = [["history", "History"], ["policies", "Policies"], ["restore", "Restore"], ["destinations", "Destinations"]];

export default function BackupsPage() {
  const [view, setView] = useUrlFilters({ tab: "history", policy: 0, state: "", agent: "", run: 0, limit: 50, logs: 0, rp: 0, restore: 0 });
  const [catalog, setCatalog] = useState(null);
  const [overview, setOverview] = useState(null);
  const [destinations, setDestinations] = useState(null);
  const [policies, setPolicies] = useState(null);
  const [error, setError] = useState(null);       // the last action's error
  const [loadErr, setLoadErr] = useState(null);   // the page data could not be read
  const [msg, setMsg] = useState(null);
  const [addDest, setAddDest] = useState(false);
  const [newPolicy, setNewPolicy] = useState(false);
  const note = (m, e) => { setMsg(e ? null : m || null); setError(e || null); };
  const load = useCallback(async () => {
    try {
      const [c, o, d, p] = await Promise.all([api.get("/backups/catalog", Q), api.get("/backups/overview", Q), api.get("/backups/destinations", Q), api.get("/backups/policies", Q)]);
      setCatalog(c.data?.data); setOverview(o.data?.data); setDestinations(d.data?.data || []); setPolicies(p.data?.data || []);
      setLoadErr(null);
    } catch (e) { setLoadErr(e?.response?.status === 403 ? "Only an admin can manage backups." : err(e)); }
  }, []);
  useEffect(() => { load(); const t = setInterval(load, 30000); return () => clearInterval(t); }, [load]);
  const tab = TABS.some(([k]) => k === view.tab) ? view.tab : "history";
  const openHistory = (policyId, runId) => setView({ tab: "history", policy: policyId || 0, run: runId || 0, state: "", agent: "" });
  const openRestore = (policyId) => setView({ tab: "restore", rp: policyId || 0, restore: 0 });
  const frozen = (policies || []).filter((p) => p.protect?.frozen);
  const o = overview || {};
  const last = o.last_24h || {};
  return (
    <div className="cs-page bk-page">
      <header className="cs-head">
        <div><h1><LuDatabaseBackup aria-hidden="true" /> Backups</h1>
          <p className="cs-lede">Databases (through their agent), application-server folders and RADIS itself, uploaded to your Oracle Cloud, AWS, Azure,
            Google Cloud or S3-compatible bucket on a schedule or with Backup now. Agents upload with short-lived signed URLs - cloud keys never leave this server.
            Backups can be full or incremental, with log backups in between for a restore to any second. A restore builds a copy beside the original - it never overwrites it.</p></div>
        <div className="wo-actions">
          <button type="button" className="cs-btn" onClick={() => { setView({ tab: "destinations" }); setAddDest(true); }} disabled={destinations === null}><LuPlus aria-hidden="true" /> Add destination</button>
          <button type="button" className="cs-btn cs-btn-primary" onClick={() => { setView({ tab: "policies" }); setNewPolicy(true); }} disabled={!destinations?.length}><LuPlus aria-hidden="true" /> New policy</button>
        </div>
      </header>
      {loadErr && <div className="cs-msg cs-msg-err" role="alert">{loadErr}</div>}
      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
      {overview && (
        <div className="bk-kpis" aria-label="Backup overview">
          <div className="bk-kpi"><span>Destinations</span><b>{o.destinations}</b></div>
          <div className="bk-kpi"><span>Policies</span><b>{o.enabled_policies}</b><small>{o.policies - o.enabled_policies ? `${o.policies - o.enabled_policies} disabled` : "enabled"}</small></div>
          <div className="bk-kpi"><span>Last 24 h</span><b>{last.done || 0}</b><small>done{last.failed ? ` · ${last.failed} failed` : ""}</small></div>
          <div className="bk-kpi"><span>Running</span><b>{o.active_runs}</b><small>max {o.loop?.max_concurrent} at a time</small></div>
          <div className="bk-kpi"><span>Next run</span><b className="bk-kpi-small">{o.next_runs?.[0] ? when(o.next_runs[0].at) : "—"}</b><small>{o.next_runs?.[0]?.name || "no schedule"}</small></div>
        </div>)}
      {overview?.stale_policies?.length > 0 && (
        <div className="cs-msg cs-msg-warn" role="note"><LuTriangleAlert aria-hidden="true" /> Missed schedule: {overview.stale_policies.map((s) => `${s.name} (last success ${s.last_success_at ? when(s.last_success_at) : "never"})`).join(" · ")} - BACKUP-MISSED was raised.</div>)}
      {overview && !overview.self_backup?.pg_dump && policies?.some((p) => p.kind === "guardlynx") && (
        <div className="cs-msg cs-msg-warn" role="note">pg_dump is not installed in the RADIS container, so the self-backup cannot dump the database: rebuild the API image
          (Linux - bash as root: <code>docker compose build sentinel-api &amp;&amp; docker compose up -d</code>).</div>)}
      {frozen.length > 0 && (
        <div className="cs-msg cs-msg-err" role="alert"><LuTriangleAlert aria-hidden="true" /> Ransomware suspected on {frozen.map((p) => `${p.agent_name} (${p.name}, backup #${p.protect.run_id})`).join(" · ")}.
          Older backups are not being deleted. Check the machine, restore from a backup taken before the flagged one, then press Release on the policy.</div>)}
      <div className="wf-tabs" role="tablist" aria-label="Backup views">
        {TABS.map(([k, l]) => <button type="button" key={k} role="tab" aria-selected={tab === k} className={`wf-tab ${tab === k ? "active" : ""}`} onClick={() => setView({ tab: k })}>{l}</button>)}
      </div>
      {tab === "history" && <HistoryTab view={view} setView={setView} policies={policies} onMsg={note} reloadPolicies={load} />}
      {tab === "policies" && <PoliciesTab policies={policies} destinations={destinations || []} catalog={catalog} reload={load} onMsg={note}
        openHistory={openHistory} openRestore={openRestore} newOpen={newPolicy} setNewOpen={setNewPolicy} />}
      {tab === "restore" && <RestoreTab view={view} setView={setView} policies={policies} onMsg={note} />}
      {tab === "destinations" && <DestinationsTab destinations={destinations} catalog={catalog} reload={load} onMsg={note} addOpen={addDest} setAddOpen={setAddDest} />}
    </div>
  );
}
