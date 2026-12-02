/* Vulnerabilities (v9.3) — /app/vulnerabilities, under Protection (replaces the VAPT menu entry; /app/vapt opens
   the Web scans tab). Fleet / site / group view of the vulnerabilities found from every agent's software inventory:
   Overview, Hosts, CVEs, Missing patches, Web scans (the existing VAPT page, unchanged). The tab, every filter and the
   open drill-down (host / CVE) live in the URL. Everything comes from /api/v1/vuln/*; nothing here is sample data. */
import React, { useCallback, useEffect, useMemo, useState } from "react";
import { LuShieldAlert, LuLayoutGrid, LuServer, LuBug, LuPackageCheck, LuGlobe, LuFileDown, LuCalendarClock, LuSettings2,
  LuRefreshCw, LuTriangleAlert, LuX } from "react-icons/lu";

import api from "../api/api";
import useUrlFilters from "../hooks/useUrlFilters";
import useMe from "../hooks/useMe";
import { downloadFile } from "../Console/scheduleFormat";
import VaptPage from "../Vapt/VaptPage";
import VulnOverview from "./VulnOverview";
import { CvesTab, HostsTab, PatchesTab } from "./VulnLists";
import { CveDrawer, HostDrawer } from "./VulnDrawers";
import { ScheduleDrawer, SettingsDrawer } from "./VulnSettings";
import { Q, SEV_LABEL, canAct as roleCanAct, canAdmin as roleCanAdmin, errText, filterParams, when } from "./vuln";
import "../Console/Console.css";
import "../Waf/WafPage.css";
import "./Vuln.css";

const TABS = [
  { id: "overview", label: "Overview", icon: LuLayoutGrid },
  { id: "hosts", label: "Hosts", icon: LuServer },
  { id: "cves", label: "CVEs", icon: LuBug },
  { id: "patches", label: "Missing patches", icon: LuPackageCheck },
  { id: "web", label: "Web scans", icon: LuGlobe },
];
const DEFAULTS = { view: "overview", site: "", group: "", os: "", severity: "", kev: false, product: "", state: "open", host: "", cve: "", q: "", sort: "risk", page: 1 };
const PAGE = 100;

export default function VulnPage() {
  const [f, setF, resetF] = useUrlFilters(DEFAULTS);
  const me = useMe();
  const canAct = roleCanAct(me?.role);
  const canAdmin = roleCanAdmin(me?.role);
  const tab = TABS.some((t) => t.id === f.view) ? f.view : "overview";
  const [opts, setOpts] = useState(null);
  const [data, setData] = useState({});
  const [status, setStatus] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(null);
  const [drawer, setDrawer] = useState(null);         // "settings" | "schedule"
  const [product, setProduct] = useState(f.product);
  useEffect(() => { setProduct(f.product); }, [f.product]);

  const params = useMemo(() => filterParams(f), [f]);
  const paramsKey = JSON.stringify(params);
  const loadMeta = useCallback(() => {
    api.get("/vuln/options", Q).then((r) => setOpts(r.data?.data)).catch(() => {});
    api.get("/vuln/sources", Q).then((r) => setStatus(r.data?.data)).catch(() => {});
  }, []);
  const load = useCallback(async () => {
    if (tab === "web") return;
    const p = JSON.parse(paramsKey);
    try {
      let r;
      if (tab === "overview") r = await api.get("/vuln/overview", { ...Q, params: p });
      if (tab === "hosts") r = await api.get("/vuln/hosts", { ...Q, params: p });
      if (tab === "cves") r = await api.get("/vuln/cves", { ...Q, params: { ...p, sort: f.sort, limit: PAGE, offset: (Math.max(1, Number(f.page) || 1) - 1) * PAGE } });
      if (tab === "patches") r = await api.get("/vuln/patches", { ...Q, params: p });
      setData((d) => ({ ...d, [tab]: r?.data?.data }));
      if (tab === "overview" && r?.data?.data?.sources) setStatus(r.data.data.sources);
      setError("");
    } catch (e) { setError(errText(e)); }
  }, [tab, paramsKey, f.sort, f.page]);
  useEffect(() => { loadMeta(); }, [loadMeta]);
  useEffect(() => { setData((d) => ({ ...d, [tab]: undefined })); load(); }, [load, tab]);
  const refresh = () => { loadMeta(); load(); };

  const scopeLabel = useMemo(() => {
    const parts = [];
    if (f.site) parts.push(f.site === "none" ? "hosts without a site" : `site ${f.site}`);
    if (f.group) parts.push(f.group === "none" ? "hosts without a group" : `group ${opts?.groups?.find((g) => g.id === f.group)?.label || f.group}`);
    if (f.os) parts.push(f.os);
    return parts.join(", ") || "whole fleet";
  }, [f.site, f.group, f.os, opts]);

  const exportCsv = async (kind) => {
    setBusy(kind);
    try { await downloadFile("/vuln/export.csv", `guardlynx-vulnerabilities-${kind}.csv`, { ...params, kind }); } catch (e) { setError(errText(e)); } finally { setBusy(null); }
  };
  const pdf = async () => {
    setBusy("pdf");
    try { await downloadFile("/vuln/report.pdf", "guardlynx-vulnerabilities.pdf", params); } catch (e) { setError(errText(e)); } finally { setBusy(null); }
  };
  const csvKind = { hosts: "hosts", cves: "cves", patches: "patches", overview: "findings" }[tab];
  const chips = [
    f.site && ["site", `Site: ${f.site === "none" ? "none" : f.site}`],
    f.group && ["group", `Group: ${f.group === "none" ? "none" : opts?.groups?.find((g) => g.id === f.group)?.label || f.group}`],
    f.os && ["os", `OS: ${f.os}`], f.severity && ["severity", `Severity: ${f.severity}`], f.kev && ["kev", "KEV only"],
    f.product && ["product", `Product: ${f.product}`], f.state !== "open" && ["state", `State: ${f.state}`], f.q && ["q", `Search: ${f.q}`],
  ].filter(Boolean);
  const unreachable = (status?.unreachable || []);

  return (
    <div className="cs-page vu-page">
      <header className="cs-head">
        <div>
          <h1><LuShieldAlert aria-hidden="true" /> Vulnerabilities</h1>
          <p className="cs-lede">Every agent's installed software and OS build matched against OSV.dev, the NVD, Microsoft's security updates and the
            vendors' own advisories, with CISA KEV and EPSS — for the whole fleet, a site or a group.</p>
        </div>
        {tab !== "web" && (
          <div className="vu-tools">
            {csvKind && <button type="button" className="cs-btn" onClick={() => exportCsv(csvKind)} disabled={!!busy}><LuFileDown aria-hidden="true" /> {busy === csvKind ? "Preparing…" : `CSV (${csvKind})`}</button>}
            <button type="button" className="cs-btn" onClick={pdf} disabled={!!busy}><LuFileDown aria-hidden="true" /> {busy === "pdf" ? "Preparing…" : "Report (PDF)"}</button>
            <button type="button" className="cs-btn" onClick={() => setDrawer("schedule")}><LuCalendarClock aria-hidden="true" /> Schedule…</button>
            <button type="button" className="cs-btn" onClick={() => setDrawer("settings")}><LuSettings2 aria-hidden="true" /> Sources & settings</button>
            <button type="button" className="cs-btn" onClick={refresh} aria-label="Refresh"><LuRefreshCw aria-hidden="true" /></button>
          </div>)}
      </header>

      <div className="wf-tabs vu-tabs" role="tablist" aria-label="Vulnerability views">
        {TABS.map(({ id, label, icon: Icon }) => (
          <button key={id} type="button" role="tab" id={`vu-tab-${id}`} aria-controls={`vu-panel-${id}`} aria-selected={tab === id}
            className={`wf-tab ${tab === id ? "active" : ""}`} onClick={() => setF({ view: id, page: 1 })}>
            <Icon aria-hidden="true" /> {label}
          </button>))}
      </div>

      {tab !== "web" && unreachable.length > 0 && (
        <div className="vu-banner" role="status">
          <LuTriangleAlert aria-hidden="true" />
          <p><b>Sources unreachable:</b> {unreachable.map((s) => `${s.label} since ${when(s.unreachable_since)}`).join("; ")}. Results are as of the
            last successful answer; the server needs outbound HTTPS to them (Sources & settings).</p>
        </div>)}

      {tab !== "web" && (
        <form className="vu-filters" aria-label="Filters" onSubmit={(e) => { e.preventDefault(); setF({ product: product.trim(), page: 1 }); }}>
          <div className="cs-field"><label htmlFor="vu-f-site">Site</label>
            <select id="vu-f-site" value={f.site} onChange={(e) => setF({ site: e.target.value, page: 1 })}>
              <option value="">All sites</option>{(opts?.sites || []).map((s) => <option key={s} value={s}>{s}</option>)}<option value="none">No site</option>
            </select></div>
          <div className="cs-field"><label htmlFor="vu-f-group">Group</label>
            <select id="vu-f-group" value={f.group} onChange={(e) => setF({ group: e.target.value, page: 1 })}>
              <option value="">All groups</option>{(opts?.groups || []).map((g) => <option key={g.id} value={g.id}>{g.label}</option>)}<option value="none">No group</option>
            </select></div>
          <div className="cs-field"><label htmlFor="vu-f-sev">Severity</label>
            <select id="vu-f-sev" value={f.severity} onChange={(e) => setF({ severity: e.target.value, page: 1 })}>
              <option value="">Any</option>{Object.entries(SEV_LABEL).map(([k, l]) => <option key={k} value={k}>{l}</option>)}
              <option value="critical,high">Critical + high</option>
            </select></div>
          <div className="cs-field"><label htmlFor="vu-f-os">OS</label>
            <select id="vu-f-os" value={f.os} onChange={(e) => setF({ os: e.target.value, page: 1 })}>
              <option value="">Any</option>{(opts?.os || []).map((o) => <option key={o} value={o}>{o}</option>)}
            </select></div>
          {tab !== "patches" && (
            <div className="cs-field"><label htmlFor="vu-f-state">State</label>
              <select id="vu-f-state" value={f.state} onChange={(e) => setF({ state: e.target.value, page: 1 })}>
                <option value="open">Open</option><option value="accepted">Accepted risk</option><option value="fixed">Fixed</option><option value="all">All</option>
              </select></div>)}
          <div className="cs-field vu-grow"><label htmlFor="vu-f-prod">{tab === "patches" ? "KB / package" : "Product"}</label>
            <input id="vu-f-prod" value={product} onChange={(e) => setProduct(e.target.value)} onBlur={() => product.trim() !== f.product && setF({ product: product.trim(), page: 1 })}
              placeholder={tab === "patches" ? "KB5070001 or openssl" : "openssl, Google Chrome…"} /></div>
          <label className="vu-check"><input type="checkbox" checked={!!f.kev} onChange={(e) => setF({ kev: e.target.checked, page: 1 })} /> KEV only</label>
        </form>)}
      {tab !== "web" && chips.length > 0 && (
        <div className="vu-chips" aria-label="Active filters">
          <span className="cs-sub">Showing {scopeLabel}:</span>
          {chips.map(([k, l]) => <span className="vu-chip" key={k}>{l}<button type="button" aria-label={`Remove filter ${l}`}
            onClick={() => setF({ [k]: DEFAULTS[k], page: 1 })}><LuX aria-hidden="true" /></button></span>)}
          <button type="button" className="cs-btn" onClick={() => resetF()}>Clear all</button>
        </div>)}

      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}

      <div role="tabpanel" id={`vu-panel-${tab}`} aria-labelledby={`vu-tab-${tab}`} className="vu-panel">
        {tab === "overview" && <VulnOverview data={data.overview} setF={(p) => setF({ ...p, page: 1 })} openHost={(a) => setF({ host: a })} openCve={(c) => setF({ cve: c })} />}
        {tab === "hosts" && <HostsTab data={data.hosts} openHost={(a) => setF({ host: a })} />}
        {tab === "cves" && <CvesTab data={data.cves} f={f} setF={setF} openCve={(c) => setF({ cve: c })} pageSize={PAGE} />}
        {tab === "patches" && <PatchesTab data={data.patches} openHost={(a) => setF({ host: a })} openCve={(c) => setF({ cve: c })} />}
        {tab === "web" && <div className="vu-web"><VaptPage /></div>}
      </div>

      {f.host && <HostDrawer agent={f.host} onClose={() => setF({ host: "" })} canAct={canAct} canAdmin={canAdmin}
        openCve={(c) => setF({ host: "", cve: c })} onChanged={() => { load(); loadMeta(); }} />}
      {f.cve && <CveDrawer cve={f.cve} onClose={() => setF({ cve: "" })} canAct={canAct} filterParams={params}
        openHost={(a) => setF({ cve: "", host: a })} onChanged={load} />}
      {drawer === "settings" && <SettingsDrawer onClose={() => setDrawer(null)} canAdmin={canAdmin} canAct={canAct} status={status} onSaved={loadMeta} />}
      {drawer === "schedule" && <ScheduleDrawer onClose={() => setDrawer(null)} filters={(({ site, group, os, severity, kev }) =>
        Object.fromEntries(Object.entries({ site, group, os, severity, kev: kev || undefined }).filter(([, v]) => v)))(f)} scopeLabel={scopeLabel} canAdmin={canAdmin} />}
    </div>
  );
}
