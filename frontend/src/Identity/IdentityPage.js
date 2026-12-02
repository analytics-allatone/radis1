/* Identity (v9.1.1) — /app/identity, under Monitoring.
   Active Directory (domain controllers' agents: Security log + directory snapshot), Linux (PAM) (Linux agents),
   Entra ID (Microsoft Graph connectors), the user drill-down and the PDF report. The domain, the tab, the time
   window and every filter live in the URL; the shared clock (?at=) drives every drill-down. Everything comes
   from /api/v1/identity/*; nothing here is sample data. */
import React, { useCallback, useEffect, useRef, useState } from "react";
import { LuFingerprint, LuServer, LuTerminal, LuCloud, LuUserSearch, LuFileText, LuRadar, LuFileDown, LuRefreshCw, LuX } from "react-icons/lu";

import api from "../api/api";
import useUrlFilters from "../hooks/useUrlFilters";
import useClock from "../hooks/useClock";
import useMe from "../hooks/useMe";
import { downloadFile } from "../Console/scheduleFormat";
import "../Console/Console.css";
import "../Waf/WafPage.css";
import "../Waf/WafOps.css";
import "../Waf/WafOpsViews.css";
import "./Identity.css";
import { Q, err, HoursPicker, Confirm } from "./common";
import AdTab from "./AdTab";
import PamTab from "./PamTab";
import EntraTab from "./EntraTab";
import UserDrilldown from "./UserDrilldown";
import ReportTab from "./ReportTab";

const TABS = [
  { id: "ad", label: "Active Directory", icon: LuServer },
  { id: "pam", label: "Linux (PAM)", icon: LuTerminal },
  { id: "entra", label: "Entra ID", icon: LuCloud },
  { id: "user", label: "User drill-down", icon: LuUserSearch },
  { id: "report", label: "Report", icon: LuFileText },
];
const DEFAULTS = { tab: "ad", domain: "", hours: 24, user: "", page: 1, category: "", q: "", computer: "", event_id: 0, service: "", source_ip: "", host: "", connector: 0, view: "", uhours: 168 };

export default function IdentityPage() {
  const [f, setF] = useUrlFilters(DEFAULTS);
  const clock = useClock();
  const me = useMe();
  const role = me?.role;
  const canAct = ["super_admin", "admin", "analyst"].includes(role);
  const canAdmin = ["super_admin", "admin"].includes(role);
  const tab = TABS.some((t) => t.id === f.tab) ? f.tab : "ad";
  const [summary, setSummary] = useState(null);
  const [ov, setOv] = useState({});
  const [error, setError] = useState(null);
  const [flash, setFlash] = useState(null);
  const [busy, setBusy] = useState(null);
  const [confirm, setConfirm] = useState(null);
  const tabRefs = useRef({});
  const hours = Number(f.hours) || 24;

  const loadSummary = useCallback(async () => {
    try { const r = await api.get("/identity/summary", Q); setSummary(r.data?.data || null); setError(null); } catch (e) { setError(err(e)); }
  }, []);
  const loadTab = useCallback(async () => {
    const dom = f.domain ? `&domain=${encodeURIComponent(f.domain)}` : "";
    try {
      if (tab === "ad") { const r = await api.get(`/identity/ad/overview?hours=${hours}${dom}${clock.param}`, Q); setOv((o) => ({ ...o, ad: r.data?.data })); }
      if (tab === "pam") { const r = await api.get(`/identity/pam/overview?hours=${hours}${f.host ? `&agent_name=${encodeURIComponent(f.host)}` : ""}${clock.param}`, Q); setOv((o) => ({ ...o, pam: r.data?.data })); }
      if (tab === "entra") { const r = await api.get(`/identity/entra/overview?hours=${hours}${f.connector ? `&connector_id=${f.connector}` : ""}${clock.param}`, Q); setOv((o) => ({ ...o, entra: r.data?.data })); }
      setError(null);
    } catch (e) { setError(err(e)); }
  }, [tab, hours, f.domain, f.host, f.connector, clock.param]);
  useEffect(() => { loadSummary(); }, [loadSummary]);
  useEffect(() => { loadTab(); }, [loadTab]);
  useEffect(() => {
    if (clock.at) return undefined;                                          // a frozen clock never auto-refreshes
    const t = setInterval(loadTab, 30000);
    return () => clearInterval(t);
  }, [loadTab, clock.at]);
  useEffect(() => {
    if (!flash) return undefined;
    const t = setTimeout(() => setFlash(null), 8000);
    return () => clearTimeout(t);
  }, [flash]);

  const goTab = (id) => setF({ tab: id, page: 1 });
  const onTabKey = (e) => {
    const i = TABS.findIndex((t) => t.id === tab);
    if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
      const nx = TABS[(i + (e.key === "ArrowRight" ? 1 : TABS.length - 1)) % TABS.length].id;
      goTab(nx); tabRefs.current[nx]?.focus(); e.preventDefault();
    }
  };
  const openUser = (name) => setF({ tab: "user", user: String(name || "").replace(/^CN=/i, "").split(",")[0] });
  const domains = summary?.domains || [];
  const curDomain = f.domain || (domains[0]?.domain && domains[0].domain !== "(unknown)" ? domains[0].domain : "");
  const scan = async () => {
    const kind = tab === "pam" ? "pam" : "ad";
    setBusy("scan");
    try {
      const r = await api.post("/identity/scan", { kind, domain: kind === "ad" && curDomain ? curDomain : undefined, agent_name: kind === "pam" && f.host ? f.host : undefined }, Q);
      const res = r.data?.data || [];
      setFlash(`${r.data?.message}${res.filter((x) => !x.ok).length ? " — " + res.filter((x) => !x.ok).map((x) => `${x.agent}: ${x.error}`).join("; ") : ""}`);
      setTimeout(() => { loadSummary(); loadTab(); }, 3000);
    } catch (e) { setError(err(e)); } finally { setBusy(null); }
  };
  const pdf = async () => {
    setBusy("pdf");
    try { await downloadFile("/identity/report.pdf", `guardlynx-identity-${f.domain || "all"}.pdf`, f.domain ? { domain: f.domain } : {}); } catch (e) { setError(err(e)); } finally { setBusy(null); }
  };
  const blockIp = (ip) => setConfirm({ text: `Block ${ip} everywhere RADIS enforces (global blocklist, WAF deny lists, endpoint agents)?`, action: "Block IP", run: async () => {
    setConfirm(null);
    try { const r = await api.post("/response/block", { ip, reason: `Identity: ${ip} (blocked from the Identity page)` }, Q); setFlash(r.data?.message || `${ip} blocked`); } catch (e) { setError(err(e)); }
  } });

  return (
    <div className="cs-page id-page">
      <header className="cs-head">
        <div>
          <h1><LuFingerprint aria-hidden="true" /> Identity</h1>
          <p className="cs-lede">Active Directory from the domain controllers' agents, Linux PAM from the Linux agents, Microsoft Entra ID through Graph — with the rules that watch them.
            {summary ? ` ${domains.length} domain(s) · ${summary.pam_hosts} Linux host(s) · ${summary.entra.length} Entra connector(s).` : ""}</p>
        </div>
        <div className="cs-row id-tools">
          {domains.length > 0 && (
            <select aria-label="Domain" value={curDomain} onChange={(e) => setF({ domain: e.target.value, page: 1 })}>
              {domains.filter((d) => d.domain !== "(unknown)").map((d) => <option key={d.domain} value={d.domain}>Domain: {d.domain}</option>)}
            </select>)}
          <HoursPicker hours={hours} setHours={(h) => setF({ hours: h, page: 1 })} />
          {clock.at && <span className="id-clock" title="The shared clock: every window ends at this instant"><b>at</b> {clock.label} <button type="button" className="wo-x" aria-label="Back to live" onClick={clock.clearAt}><LuX aria-hidden="true" /></button></span>}
          {canAct && (tab === "ad" || tab === "pam") && <button type="button" className="cs-btn" onClick={scan} disabled={busy === "scan"}><LuRadar aria-hidden="true" /> {busy === "scan" ? "Scanning…" : "Scan now"}</button>}
          <button type="button" className="cs-btn" onClick={pdf} disabled={busy === "pdf"}><LuFileDown aria-hidden="true" /> {busy === "pdf" ? "Preparing…" : "Report (PDF)"}</button>
          <button type="button" className="cs-btn" onClick={() => { loadSummary(); loadTab(); }} aria-label="Refresh"><LuRefreshCw aria-hidden="true" /></button>
        </div>
      </header>

      <div className="wf-tabs id-tabs" role="tablist" aria-label="Identity views" onKeyDown={onTabKey}>
        {TABS.map(({ id, label, icon: Icon }) => (
          <button key={id} type="button" role="tab" id={`id-tab-${id}`} aria-controls={`id-panel-${id}`} aria-selected={tab === id} tabIndex={tab === id ? 0 : -1}
            ref={(el) => { tabRefs.current[id] = el; }} className={`wf-tab ${tab === id ? "active" : ""}`} onClick={() => goTab(id)}>
            <Icon aria-hidden="true" /> {label}{id === "user" && f.user ? `: ${f.user}` : ""}
          </button>))}
      </div>

      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      {flash && <div className="cs-msg cs-msg-ok" role="status">{flash}</div>}
      {confirm && <Confirm text={confirm.text} action={confirm.action} onYes={confirm.run} onNo={() => setConfirm(null)} />}

      <div role="tabpanel" id={`id-panel-${tab}`} aria-labelledby={`id-tab-${tab}`} className="id-panel">
        {tab === "ad" && <AdTab ov={ov.ad} summary={summary} domain={curDomain} hours={hours} param={clock.param} f={f} setF={setF} openUser={openUser} onBlockIp={blockIp} />}
        {tab === "pam" && <PamTab ov={ov.pam} summary={summary} hours={hours} param={clock.param} f={f} setF={setF} openUser={openUser} onBlockIp={blockIp} />}
        {tab === "entra" && <EntraTab ov={ov.entra} hours={hours} param={clock.param} f={f} setF={setF} openUser={openUser} onChange={() => { loadSummary(); loadTab(); }} canAdmin={canAdmin} />}
        {tab === "user" && (f.user
          ? <UserDrilldown user={f.user} domain={curDomain} hours={Number(f.uhours) || 168} setHours={(h) => setF({ uhours: h })} param={clock.param} canAct={canAct} canAdmin={canAdmin} onBlockIp={blockIp} onDone={loadTab} />
          : <div className="cs-empty">Pick a user or computer from the Active Directory, Linux (PAM) or Entra ID tab (any name is a link), or search:
            <form className="id-usersearch" onSubmit={(e) => { e.preventDefault(); const v = e.target.elements.u.value.trim(); if (v) openUser(v); }}>
              <input name="u" aria-label="User or computer" placeholder="sAMAccountName, DOMAIN\\user or UPN" /><button type="submit" className="cs-btn cs-btn-primary">Open</button></form></div>)}
        {tab === "report" && <ReportTab domain={curDomain} />}
      </div>
    </div>
  );
}
