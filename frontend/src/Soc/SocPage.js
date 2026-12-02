import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";

import api from "../api/api";
import useUrlFilters from "../hooks/useUrlFilters";
import WorldMap from "../Xdr/WorldMap";
import SocHeader from "./components/SocHeader";
import SocRail, { SECTIONS } from "./components/SocRail";
import MetricCard from "./components/MetricCard";
import TrendChart from "./components/TrendChart";
import AlertsTable, { PAGE_SIZE } from "./components/AlertsTable";
import { Panel, SeverityDonut, TopRules, LiveFeed, SystemVitals } from "./components/SidePanels";

import { headlineMetrics } from "./socFormat";
import "./SocPage.css";

const REFRESH_MS = 15_000;

/** The analytical column, reused: fixed right rail on desktop, inline grid
    at the end of the stream on narrower screens (CSS decides which shows). */
function AnalysisPanels({ ov, xd, sl, netmon }) {
  return (
    <>
      <Panel title="Alerts by severity"><SeverityDonut bySeverity={ov?.alerts?.by_severity} /></Panel>
      <Panel title="Noisiest detections"><TopRules rules={ov?.alerts?.top_rules} /></Panel>
      <Panel title="Connection feed"><LiveFeed arcs={xd?.arcs} /></Panel>
      <Panel title="System vitals">
        <SystemVitals listener={sl?.listener} agents={ov?.agents} devices={netmon?.devices} />
      </Panel>
    </>
  );
}


/**
 * SOC Command Center — /app/soc
 *
 * Full-viewport, always-dark analyst view (rendered withLayout={false}):
 * sticky header, icon rail (bottom bar on mobile), main stream, right
 * analytical panel. All data comes from the live APIs; one fetch cycle
 * feeds every panel and repeats every 15 s unless paused.
 */
export default function SocPage() {
  // window, alert severity and alert page live in the address: reload, Back
  // and a shared link keep the view; clearing the severity clears it in place
  const [view, setView] = useUrlFilters({ hours: 24, sev: 0, page: 1 });
  const hours = view.hours;
  const [paused, setPaused] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [updatedAt, setUpdatedAt] = useState(null);
  const [data, setData] = useState({});
  const [me, setMe] = useState(null);

  // alerts table state (server-side severity filter + paging)
  const alertPage = Math.max(1, view.page);
  const severityMin = view.sev || null;
  const [alerts, setAlerts] = useState({ items: [], total: 0 });

  const [activeSection, setActiveSection] = useState(SECTIONS[0].id);
  const mainRef = useRef(null);

  const loadAlerts = useCallback(async (page = alertPage, sevMin = severityMin) => {
    const params = { page, page_size: PAGE_SIZE };
    if (sevMin) params.severity_min = sevMin;
    const r = await api.get("/get-alerts", { params, skipGlobalLoader: true });
    const d = r.data?.data || {};
    setAlerts({ items: d.alerts || [], total: d.total || 0 });
  }, [alertPage, severityMin]);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [ov, sl, xd, nm] = await Promise.all([
        api.get("/overview/summary", { params: { hours }, skipGlobalLoader: true }),
        api.get("/syslog/overview", { params: { hours }, skipGlobalLoader: true }),
        api.get("/xdr/connections", { params: { minutes: hours * 60 }, skipGlobalLoader: true }),
        api.get("/netmon/overview", { skipGlobalLoader: true }),
      ]);
      setData({ overview: ov.data?.data, syslog: sl.data?.data, xdr: xd.data?.data, netmon: nm.data?.data });
      await loadAlerts();
      setError(null);
      setUpdatedAt(new Date());
    } catch (e) {
      setError(e?.response?.data?.detail || e.message);
    } finally {
      setLoading(false);
    }
  }, [hours, loadAlerts]);

  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    if (paused) return undefined;
    const t = setInterval(load, REFRESH_MS);
    return () => clearInterval(t);
  }, [load, paused]);
  useEffect(() => {
    api.get("/me", { skipGlobalLoader: true }).then((r) => setMe(r.data?.data)).catch(() => {});
  }, []);

  // alerts controls refetch just the table, not the whole page
  const onSeverityMin = (v) => setView({ sev: v || 0, page: 1 });
  const onAlertPage = (p) => setView({ page: p });

  // section highlighting while the main stream scrolls
  useEffect(() => {
    const root = mainRef.current;
    if (!root || !("IntersectionObserver" in window)) return undefined;
    const obs = new IntersectionObserver((entries) => {
      entries.forEach((en) => { if (en.isIntersecting) setActiveSection(en.target.id); });
    }, { root, rootMargin: "-30% 0px -60% 0px" });
    SECTIONS.forEach((s) => { const el = document.getElementById(s.id); if (el) obs.observe(el); });
    return () => obs.disconnect();
  }, [data]);

  const jump = (id) => document.getElementById(id)?.scrollIntoView({ behavior: "smooth", block: "start" });

  const metrics = useMemo(() => headlineMetrics(data), [data]);
  const ov = data.overview;
  const sl = data.syslog;
  const xd = data.xdr;

  return (
    <div className="soc" data-soc-theme="obsidian">
      <SocHeader hours={hours} onHours={(h) => setView({ hours: h, page: 1 })}
                 paused={paused} onPause={() => setPaused((p) => !p)}
                 onRefresh={load} loading={loading} updatedAt={updatedAt} user={me} />

      <div className="soc-body">
        <SocRail active={activeSection} onJump={jump} />

        <main className="soc-main" ref={mainRef} tabIndex={-1}>
          {error && <div className="soc-error" role="alert">Data feed error: {String(error)}</div>}

          <section id="soc-overview" className="soc-section" aria-label="Overview">
            <div className="soc-metrics">
              {metrics.map((m, i) => <MetricCard key={m.id} metric={m} index={i} />)}
            </div>
            <Panel title="Activity — endpoints & firewalls"
                   action={<span className="soc-cell-sub">last {hours} h</span>}>
              <TrendChart eventTimeline={ov?.events?.timeline} fwTimeline={sl?.timeline} />
            </Panel>
          </section>

          <section id="soc-threats" className="soc-section" aria-label="Threats">
            <Panel title="Detections" action={<span className="soc-cell-sub">Sigma · live</span>}>
              <AlertsTable alerts={alerts.items} total={alerts.total} page={alertPage}
                           onPage={onAlertPage} severityMin={severityMin}
                           onSeverityMin={onSeverityMin} loading={loading} />
            </Panel>
          </section>

          <section id="soc-network" className="soc-section" aria-label="Network">
            <Panel title="Global connections"
                   action={xd?.totals && (
                     <span className="soc-cell-sub">
                       <b className="soc-text-ok">{xd.totals.inbound} in</b> · {xd.totals.outbound} out ·{" "}
                       <b className="soc-text-danger">{xd.totals.denied} denied</b>
                     </span>
                   )}>
              {xd?.arcs?.length
                ? <WorldMap arcs={xd.arcs} hq={xd.hq} compact maxArcs={80} />
                : <div className="soc-empty">No located connections yet — they appear as agents and firewalls report.</div>}
            </Panel>
          </section>

          <section id="soc-devices" className="soc-section" aria-label="Devices">
            <Panel title="Recent configuration changes">
              {data.netmon?.recent_config_changes?.length ? (
                <ul className="soc-feed">
                  {data.netmon.recent_config_changes.slice(0, 6).map((c) => (
                    <li key={c.config_id}>
                      <span className="soc-feed-dir soc-feed-outbound" aria-hidden="true">⚙</span>
                      <span className="soc-feed-main">
                        <span>{c.device}</span>
                        <span className="soc-cell-sub">{c.trigger}{c.taken_by ? ` · ${c.taken_by}` : ""}</span>
                      </span>
                      <span className="soc-cell-sub">{new Date(c.taken_at).toLocaleString("en-IN", { dateStyle: "medium", timeStyle: "short" })}</span>
                    </li>
                  ))}
                </ul>
              ) : <div className="soc-empty">No device configuration changes recorded.</div>}
            </Panel>
          </section>

          <div className="soc-side-inline" aria-label="Analysis">
            <AnalysisPanels ov={ov} xd={xd} sl={sl} netmon={data.netmon} />
          </div>
        </main>

        <aside className="soc-side" aria-label="Analysis">
          <AnalysisPanels ov={ov} xd={xd} sl={sl} netmon={data.netmon} />
        </aside>
      </div>
    </div>
  );
}
