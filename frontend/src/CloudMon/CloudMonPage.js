/* Cloud monitoring (v9.2) — /app/cloud-monitoring, sidebar → Monitoring.
     Oracle Cloud, AWS, Azure, Google Cloud and Linode: accounts (add / test / sync), inventory, resource & service
     drill-down (Usage, CPU & RAM, Logs, Events & cost), managed databases & services, network flows with a clock,
     security findings, cost (+ delta report), trends and audit events. Real data only — every empty state says what
     to enable. The tab, the open resource and the clock value live in the URL (?tab=&res=&at=). */
import React, { useCallback, useEffect, useState } from "react";
import { LuPlus, LuRefreshCw } from "react-icons/lu";

import api from "../api/api";
import useUrlFilters from "../hooks/useUrlFilters";
import useMe from "../hooks/useMe";
import "../Console/Console.css";
import "../Waf/WafPage.css";
import "../Waf/WafOps.css";
import "./CloudMon.css";
import { Q, errText } from "./CloudMonParts";
import { TABS } from "./cloudmonFormat";
import AccountsTab from "./AccountsTab";
import { InventoryTab, ResourceTab, ServicesTab, FindingsTab, EventsTab } from "./CloudMonViews";
import FlowsTab from "./FlowsTab";
import NetworkTab from "./NetworkTab";
import CostTab from "./CostTab";
import TrendsTab from "./TrendsTab";

export default function CloudMonPage() {
  const [view, setView] = useUrlFilters({ tab: "accounts", res: 0, at: "", window: 5, account: "", provider: "", type: "", region: "", q: "", network: "", group: "service", show: "all", fq: "" });
  const [accounts, setAccounts] = useState([]);
  const [err, setErr] = useState(null);
  const [addOpen, setAddOpen] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [msg, setMsg] = useState(null);
  const me = useMe();
  const role = me?.role || me?.data?.role;
  const canManage = ["super_admin", "admin"].includes(role);
  const canSync = ["super_admin", "admin", "analyst"].includes(role);
  const reload = useCallback(() => {
    api.get("/cloudmon/accounts", Q).then((r) => { setAccounts(r.data?.data || []); setErr(null); }).catch((e) => setErr(errText(e)));
  }, []);
  useEffect(() => { reload(); const t = setInterval(reload, 30000); return () => clearInterval(t); }, [reload]);
  const openResource = (id) => setView({ tab: "resource", res: id });
  const syncAll = async () => {
    setSyncing(true); setMsg(null);
    const failed = [];
    for (const a of accounts.filter((x) => x.enabled)) {
      try { const r = await api.post(`/cloudmon/accounts/${a.id}/sync`, {}, Q); if (!r.data?.data?.result?.ok) failed.push(`${a.name}: ${r.data?.data?.result?.error}`); } catch (e) { failed.push(`${a.name}: ${errText(e)}`); }
    }
    setMsg(failed.length ? { ok: false, text: failed.join(" · ") } : { ok: true, text: `synced ${accounts.length} account(s)` });
    setSyncing(false); reload();
  };
  const tab = TABS.some(([k]) => k === view.tab) ? view.tab : "accounts";
  return (
    <div className="cs-page cm-page">
      <div className="cs-head">
        <div><h1>Cloud monitoring</h1><p className="cs-lede">Oracle Cloud, AWS, Azure, Google Cloud and Linode — inventory, metrics, managed services, flows, findings, cost and trends from the providers' own APIs.</p></div>
        <div className="cm-head-actions">
          {canSync && accounts.length > 0 && <button type="button" className="cs-btn" onClick={syncAll} disabled={syncing}><LuRefreshCw aria-hidden="true" /> {syncing ? "Syncing…" : "Sync now"}</button>}
          {canManage && <button type="button" className="cs-btn cs-btn-primary" onClick={() => { setView({ tab: "accounts" }); setAddOpen(true); }}><LuPlus aria-hidden="true" /> Add account</button>}
        </div>
      </div>
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      {msg && <div className={`cs-msg ${msg.ok ? "cs-msg-ok" : "cs-msg-err"}`} role="status">{msg.text}</div>}
      <div className="wf-tabs" role="tablist" aria-label="Cloud monitoring views">
        {TABS.map(([k, l]) => <button type="button" key={k} role="tab" aria-selected={tab === k} className={`wf-tab ${tab === k ? "active" : ""}`} onClick={() => setView({ tab: k })}>{l}</button>)}
      </div>
      {tab === "accounts" && <AccountsTab accounts={accounts} reload={reload} canManage={canManage} addOpen={addOpen} setAddOpen={setAddOpen} />}
      {tab === "inventory" && <InventoryTab view={view} setView={setView} accounts={accounts} openResource={openResource} />}
      {tab === "resource" && <ResourceTab resourceId={view.res || null} setClock={(at) => setView({ at })} />}
      {tab === "services" && <ServicesTab accounts={accounts} openResource={openResource} />}
      {tab === "network" && <NetworkTab accounts={accounts} openResource={openResource} />}
      {tab === "flows" && <FlowsTab view={view} setView={setView} accounts={accounts} openResource={openResource} />}
      {tab === "findings" && <FindingsTab accounts={accounts} openResource={openResource} />}
      {tab === "cost" && <CostTab accounts={accounts} openResource={openResource} canManage={canManage} />}
      {tab === "trends" && <TrendsTab accounts={accounts} openResource={openResource} />}
      {tab === "events" && <EventsTab accounts={accounts} at={view.at || undefined} />}
    </div>
  );
}
