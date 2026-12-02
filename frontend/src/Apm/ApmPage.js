import React, { useCallback, useEffect, useMemo, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { LuActivity, LuCpu, LuFlame, LuGauge, LuGlobe, LuMonitorSmartphone, LuNetwork, LuRefreshCw, LuServer, LuTarget, LuWorkflow, LuWrench } from "react-icons/lu";

import api from "../api/api";
import IpDrillDown from "../Response/IpDrillDown";
import WafDrill, { WafEventPanel } from "../Waf/WafDrill";
import ApmComponentView from "./ApmComponentView";
import ApmOverview from "./ApmOverview";
import ApmRequestPage, { ApmHopPage } from "./ApmRequestPage";
import ApmRequests from "./ApmRequests";
import ApmServiceMap from "./ApmServiceMap";
import ApmSetup from "./ApmSetup";
import { RegionSelect } from "./ApmRegions";
import ApmSlo from "./ApmSlo";
import ApmWorkflow from "./ApmWorkflow";   // v9.4 process workflow
import ApmProfiling from "./ApmProfiling"; // v9.6.2 code-level profiling
import ApmWebLogic from "./ApmWebLogic";   // v9.7.0 WebLogic dashboard
import ApmBrowser from "./ApmBrowser";   // v9.14
import ApmGeo from "./ApmGeo";           // v9.14
import { useVisibleInterval } from "./ApmBits";
import useMe from "../hooks/useMe";
import "../Console/Console.css";
import "../Waf/WafDrill.css";
import "./Apm.css";

export const REFRESH_S = 30;
const RANGES = [[1, "1h"], [24, "24h"], [168, "7d"], [720, "30d"]];
const TABS = [
  ["overview", "Overview", LuGauge],
  ["requests", "Request flow", LuWorkflow],
  ["map", "Service map", LuNetwork],
  ["workflow", "Process workflow", LuCpu],
  ["profiling", "Code profiling", LuFlame],
  ["weblogic", "WebLogic", LuServer],
  ["browser", "Browser", LuMonitorSmartphone],      // v9.14 time spent in the visitor's browser
  ["geo", "Geography", LuGlobe],                    // v9.14 time and network breaks by country
  ["slo", "SLOs & business", LuTarget],
  ["setup", "Setup", LuWrench],
];
const REGION_RE = /^(g:[a-z_]{2,20}|c:[A-Za-z]{2})$/;

export default function ApmPage() {
  const navigate = useNavigate();
  const me = useMe();
  const isAdmin = ["super_admin", "admin"].includes(me?.role);
  const [params, setParams] = useSearchParams();
  const tab = TABS.some(([k]) => k === params.get("tab")) ? params.get("tab") : "overview";
  // the open request / hop / component live in the address, so the browser's Back button closes
  // them one level at a time and a link that leaves the page (engine page, WAF, Netmon) comes back to them
  const reqKey = params.get("req");
  const reqHop = params.get("hop") || null;
  const req = useMemo(() => (reqKey ? { key: reqKey, hop: reqHop } : null), [reqKey, reqHop]);
  const tileId = params.get("comp");
  const region = REGION_RE.test(params.get("region") || "") ? params.get("region") : "";
  const setupFocus = params.get("setup") || "";
  const patch = useCallback((changes, push = true) => setParams((p) => {
    const n = new URLSearchParams(p);
    Object.entries(changes).forEach(([k, v]) => { if (v === null || v === undefined || v === "") n.delete(k); else n.set(k, v); });
    return n;
  }, { replace: !push }), [setParams]);
  const setTab = (t) => patch({ tab: t, setup: null, q: null, status: null, from: null, to: null, order: null, ...(t !== "workflow" ? { wf: null, at: null, view: null } : {}),
    ...(t !== "profiling" ? { psid: null, papp: null, prange: null } : {}) }, false);
  // v9.16.1: a request opened FROM a component page lies above it (top=req); closing it comes back to the component
  const reqOnTop = params.get("top") === "req" && !!params.get("comp");
  const setReq = (r) => patch(r ? { req: r.key, hop: r.hop || null } : { req: null, hop: null, top: null }, !!r);
  const setTileId = (id) => patch(id ? { comp: id, top: null, ...(reqOnTop ? { req: null, hop: null } : {}) } : { comp: null, top: null, ...(reqOnTop ? { req: null, hop: null } : {}) }, !!id);
  const setRegion = (v) => patch({ region: v }, false);
  // v9.8.0: a click on a chart opens Request flow for that point's time range
  const openRange = (r, extra = {}) => { if (r) patch({ tab: "requests", from: r.from, to: r.to, q: null, status: null, order: null, ...extra }, true); };

  const [hours, setHours] = useState(24);
  const agent = params.get("agent") || "";
  const site = params.get("site") || "";
  const setAgent = (v) => patch({ agent: v }, false);
  const setSite = (v) => patch({ site: v }, false);
  const [filters, setFilters] = useState({ agents: [], sites: [], web_servers: [] });
  const [regions, setRegions] = useState(null);
  const [tick, setTick] = useState(0);
  const [countdown, setCountdown] = useState(REFRESH_S);

  // overlays, top-most last: request page → hop page → component view → WAF event / IP drawer
  const [wafEvent, setWafEvent] = useState(null);
  const [ipDrill, setIpDrill] = useState(null);
  const [wafDrill, setWafDrill] = useState(null);  // {dim, value}

  useEffect(() => {
    api.get("/apm/filters", { skipGlobalLoader: true })
      .then((r) => { if (r.data?.data) setFilters(r.data.data); }).catch(() => {});
  }, []);
  useEffect(() => {
    api.get("/apm/regions", { params: { hours, ...(agent ? { agent } : {}), ...(site ? { site } : {}) }, skipGlobalLoader: true })
      .then((r) => setRegions(r.data?.data || null)).catch(() => setRegions(null));
  }, [hours, agent, site, tick]);

  const refresh = useCallback(() => { setTick((t) => t + 1); setCountdown(REFRESH_S); }, []);
  // countdown + periodic refresh, paused while the browser tab is hidden
  useVisibleInterval(() => {
    setCountdown((c) => {
      if (c <= 1) { setTick((t) => t + 1); return REFRESH_S; }
      return c - 1;
    });
  }, 1000);

  // Esc closes one level at a time (the WAF event panel and IP drawer close themselves)
  useEffect(() => {
    const onKey = (e) => {
      if (e.key !== "Escape" || wafEvent || ipDrill || wafDrill) return;
      if (reqOnTop && req?.hop) patch({ hop: null }, false);
      else if (reqOnTop && req) patch({ req: null, hop: null, top: null }, false);
      else if (tileId) patch({ comp: null, top: null }, false);
      else if (req?.hop) patch({ hop: null }, false);
      else if (req) patch({ req: null, hop: null }, false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [tileId, req, reqOnTop, wafEvent, ipDrill, wafDrill, patch]);

  const openRequest = (key) => setReq({ key, hop: null });

  return (
    <div className="cs-page apm-root">
      <div className="cs-head">
        <div>
          <h1><LuActivity aria-hidden="true" /> APM · Application performance</h1>
          <p className="cs-lede">Where every request spends its time — WAF, web server, app server and database — from the access
            logs, the WAF gateway and the databases' own statement statistics.</p>
        </div>
        <div className="cs-filters">
          <select aria-label="Agent" value={agent} onChange={(e) => setAgent(e.target.value)}>
            <option value="">All agents</option>
            {filters.agents.map((a) => <option key={a} value={a}>{a}</option>)}
          </select>
          <select aria-label="Site" value={site} onChange={(e) => setSite(e.target.value)}>
            <option value="">All sites</option>
            {filters.sites.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
          <RegionSelect value={region} onChange={setRegion} regions={regions} />
          <div className="apm-seg" role="group" aria-label="Time range">
            {RANGES.map(([h, l]) => (
              <button type="button" key={h} aria-pressed={hours === h} onClick={() => setHours(h)}>{l}</button>
            ))}
          </div>
          <span className="apm-live" aria-live="off"><i />refresh {REFRESH_S}s · {countdown}</span>
          <button type="button" className="cs-btn" onClick={refresh}><LuRefreshCw aria-hidden="true" /> Refresh</button>
        </div>
      </div>

      <div className="apm-tabs" role="tablist" aria-label="APM views">
        {TABS.map(([k, l, Icon]) => (
          <button type="button" role="tab" key={k} id={`apm-tab-${k}`} aria-selected={tab === k} aria-controls={`apm-panel-${k}`}
            className="apm-tab" onClick={() => setTab(k)}><Icon aria-hidden="true" /> {l}</button>
        ))}
      </div>

      <div role="tabpanel" id={`apm-panel-${tab}`} aria-labelledby={`apm-tab-${tab}`}>
        {tab === "overview" && <ApmOverview hours={hours} agent={agent} site={site} region={region} regions={regions}
          onRegion={setRegion} tick={tick} onOpenTile={setTileId} onOpenRequest={openRequest} onRange={openRange}
          onTop10={() => patch({ tab: "requests", order: "top10", from: null, to: null }, true)} />}
        {tab === "requests" && <ApmRequests hours={hours} agent={agent} site={site} region={region} tick={tick}
          webServers={filters.web_servers} onOpen={openRequest} presetQ={params.get("q") || ""}
          presetStatus={params.get("status") || ""} from={params.get("from") || ""} to={params.get("to") || ""}
          presetOrder={params.get("order") || ""} onClearRange={() => patch({ from: null, to: null }, false)}
          key={`${params.get("from") || ""}-${params.get("order") || ""}`} />}
        {tab === "map" && <ApmServiceMap hours={hours} tick={tick} onOpenComponent={setTileId} />}
        {tab === "workflow" && <ApmWorkflow agent={agent} scope={params.get("wf") || ""} at={params.get("at") || ""}
          view={params.get("view") || ""} tick={tick} onPatch={(c) => patch(c, !!(c.agent || c.at))} />}
        {tab === "profiling" && <ApmProfiling agent={agent} sid={params.get("psid") || ""} appKey={params.get("papp") || ""}
          range={params.get("prange") || ""} isAdmin={isAdmin} onPatch={(c) => patch(c, !!(c.psid || c.papp))} />}
        {tab === "weblogic" && <ApmWebLogic hours={hours} agent={agent} tick={tick} onAgent={(a) => patch({ agent: a })} isAdmin={isAdmin}
          onOpenRequest={openRequest} onRange={(r, a) => openRange(r, { agent: a })} />}
        {tab === "browser" && <ApmBrowser hours={hours} site={site} tick={tick} isAdmin={isAdmin} />}
        {tab === "geo" && <ApmGeo hours={hours} tick={tick} />}
        {tab === "slo" && <ApmSlo hours={hours} sites={filters.sites} tick={tick}
          onRequests={(p) => patch({ tab: "requests", site: p.site || null, q: p.q || null, status: p.status || null })} />}
        {tab === "setup" && <ApmSetup agent={agent} focus={setupFocus} tick={tick} />}
      </div>

      {req && <ApmRequestPage reqKey={req.key} hop={req.hop} onClose={() => setReq(null)} layer={reqOnTop ? 4 : 1}
        onHop={(hop) => setReq({ key: req.key, hop })} />}
      {req?.hop && <ApmHopPage reqKey={req.key} hop={req.hop} onHop={(hop) => setReq({ key: req.key, hop })} layer={reqOnTop ? 5 : 2}
        onBack={() => setReq({ key: req.key, hop: null })} onCloseAll={() => setReq(null)}
        onOpenComponent={setTileId} onWafEvent={setWafEvent} onIp={setIpDrill}
        onWafCategory={(kind) => setWafDrill({ dim: "kind", value: kind })} />}
      {tileId && <ApmComponentView id={tileId} hours={hours} onClose={() => setTileId(null)}
        onOpenRequest={(key) => patch({ req: key, hop: null, top: "req" }, true)} />}
      {wafEvent && (
        <WafEventPanel event={wafEvent} onClose={() => setWafEvent(null)}
          onDrill={() => { setWafEvent(null); navigate("/app/waf"); }}
          onDrillIp={(ip) => { setWafEvent(null); setIpDrill(ip); }} />
      )}
      {wafDrill && (
        <WafDrill dim={wafDrill.dim} value={wafDrill.value} hours={168} onClose={() => setWafDrill(null)}
          onPivot={(dim, value) => setWafDrill({ dim, value })} onDrillIp={setIpDrill} onEvent={setWafEvent} />
      )}
      {ipDrill && <IpDrillDown ip={ipDrill} onClose={() => setIpDrill(null)} />}
    </div>
  );
}
