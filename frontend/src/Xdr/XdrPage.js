import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useLocation, useNavigate, useParams } from "react-router-dom";
import { Sankey, Tooltip, ResponsiveContainer, Layer, Rectangle } from "recharts";
import { LuRefreshCw, LuRadar, LuMap, LuList, LuShieldBan, LuMail, LuMonitor } from "react-icons/lu";

import api from "../api/api";
import WorldMap from "./WorldMap";
import GeoMap, { GEO_VIEWS } from "./GeoMap";
import DrillHost from "./DrillHost";
import BlockingTab from "./BlockingTab";
import TrafficLists from "../Response/TrafficLists";   // v9.28.0
import DesktopsTab from "./DesktopsTab";   // v9.3
import { DesktopLink, PortList, SubnetLink } from "../Response/EntityLink";   // v9.3 port / subnet / desktop links
import { countryName } from "./CountryDrillDown";
import { EnfChip } from "../Response/Enforcement";
import { directionLabel } from "../Response/BlockOptions";
import EmailPage from "../Email/EmailPage";
import "../Console/Console.css";
import "../Waf/WafPage.css";
import "../Response/IpDrillDown.css";
import "../Response/BlockOptions.css";
import "./XdrPage.css";
import useUrlFilters from "../hooks/useUrlFilters";
import { formatDateTime } from "../utils/timezone";

export const XDR_TABS = [
  { id: "map", label: "Map", icon: LuMap },
  { id: "connections", label: "Connections", icon: LuList },
  { id: "desktops", label: "Desktops", icon: LuMonitor },
  { id: "blocking", label: "Blocking", icon: LuShieldBan },
  { id: "lists", label: "Traffic lists", icon: LuList },   // v9.28.0 URL / address lists
  { id: "email", label: "Email security", icon: LuMail },
];

/** "blocked out · 3 after block" — the XDR mark of a connection to/from a blocked address. */
export function blockedText(b) {
  if (!b) return "";
  const parts = [`blocked ${directionLabel(b.direction)}`];
  if (!b.applies) parts.push("other direction");
  if (b.attempts_after_block) parts.push(`${b.attempts_after_block} after block`);
  if (b.dropped) parts.push(`${b.dropped} dropped`);
  return parts.join(" · ");
}

const REFRESH_MS = 15_000;
const WINDOWS = [{ v: 15, label: "15 min" }, { v: 60, label: "1 h" }, { v: 360, label: "6 h" }, { v: 1440, label: "24 h" }];

function fmtBytes(n) {
  if (!n) return "0 B";
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i += 1; }
  return `${n.toFixed(n >= 10 || i === 0 ? 0 : 1)} ${u[i]}`;
}

/* custom Sankey node: label + private/public hue */
function FlowNode({ x, y, width, height, payload }) {
  const left = payload.side === "src";
  return (
    <Layer>
      <Rectangle x={x} y={y} width={width} height={height}
                 fill={payload.private ? "var(--accent)" : "#8b7cf6"} fillOpacity={0.85} radius={2} />
      <text x={left ? x + width + 6 : x - 6} y={y + height / 2} dy="0.35em"
            textAnchor={left ? "start" : "end"} className="xdr-sankey-label">
        {payload.name}
      </text>
    </Layer>
  );
}

export default function XdrPage() {
  const params = useParams();
  const navigate = useNavigate();
  const location = useLocation();
  // v9.3: /app/xdr/desktop/<agent> is the Desktops tab with that desktop open; ?tab=desktops works too
  const queryTab = new URLSearchParams(location.search).get("tab");
  const tab = params.agent ? "desktops" : XDR_TABS.some((t) => t.id === params.tab) ? params.tab
    : XDR_TABS.some((t) => t.id === queryTab) ? queryTab : "map";
  const tabRefs = useRef({});
  // window, direction, denied-only and CIDR prefix live in the address
  const [view, setView] = useUrlFilters({ minutes: 60, dir: "all", denied: false, prefix: 24 });
  const minutes = view.minutes;
  const setMinutes = (m) => setView({ minutes: m });
  const [conn, setConn] = useState(null);
  const [flows, setFlows] = useState(null);
  const dirFilter = view.dir;
  const setDirFilter = (d) => setView({ dir: d });
  const deniedOnly = view.denied;
  const setDeniedOnly = (v) => setView({ denied: v });
  const prefix = view.prefix;
  const setPrefix = (p) => setView({ prefix: p });
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(true);
  const [paused, setPaused] = useState(false);
  // map presentation: tile views with deep zoom, or the bundled offline globe
  const [mapView, setMapView] = useState(() => {
    try { return localStorage.getItem("xdr-map-view") || "Streets"; }
    catch { return "Streets"; }
  });
  const [tileNote, setTileNote] = useState(null);
  const [offlineAuto, setOfflineAuto] = useState(false);   // tiles failed: offline map, not remembered
  const [drill, setDrill] = useState(null);                 // DrillHost initial target
  const [pick, setPick] = useState(null);                   // clicked map marker
  const [q, setQ] = useState("");
  const [blockedOnly, setBlockedOnly] = useState(false);
  const pickMapView = (v) => {
    setMapView(v); setTileNote(null); setOfflineAuto(false);
    try { localStorage.setItem("xdr-map-view", v); } catch { /* private mode */ }
  };
  const openDrill = (t) => { setPick(null); setDrill({ ...t, _at: Date.now() }); };
  const goTab = (id) => navigate(id === "map" ? "/app/xdr" : `/app/xdr/${id}`);
  const openDesktop = (agent) => navigate(`/app/xdr/desktop/${encodeURIComponent(agent)}${location.search}`);
  const closeDesktop = () => navigate(`/app/xdr/desktops${location.search}`);
  const onTabKey = (e) => {
    const i = XDR_TABS.findIndex((t) => t.id === tab);
    let next = null;
    if (e.key === "ArrowRight") next = XDR_TABS[(i + 1) % XDR_TABS.length];
    if (e.key === "ArrowLeft") next = XDR_TABS[(i - 1 + XDR_TABS.length) % XDR_TABS.length];
    if (next) { e.preventDefault(); goTab(next.id); tabRefs.current[next.id]?.focus(); }
  };
  const shownView = offlineAuto ? "Offline" : mapView;

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [c, f] = await Promise.all([
        api.get("/xdr/connections", { params: { minutes }, skipGlobalLoader: true }),
        api.get("/xdr/flows", { params: { minutes, prefix }, skipGlobalLoader: true }),
      ]);
      setConn(c.data?.data || null);
      setFlows(f.data?.data || null);
      setError(null);
    } catch (e) {
      setError(e?.response?.data?.detail || e.message);
    } finally {
      setLoading(false);
    }
  }, [minutes, prefix]);

  const live = tab === "map" || tab === "connections";
  useEffect(() => {
    if (!live) return undefined;
    load();
    if (paused) return undefined;
    const t = setInterval(load, REFRESH_MS);
    return () => clearInterval(t);
  }, [load, paused, live]);

  const arcs = useMemo(() => (conn?.arcs || []).filter((a) =>
    (dirFilter === "all" || a.direction === dirFilter) && (!deniedOnly || a.denied > 0)
    && (!blockedOnly || a.blocked)), [conn, dirFilter, deniedOnly, blockedOnly]);
  const rows = useMemo(() => {
    const all = [...arcs, ...((conn?.blocked_unlocated || []).filter((a) =>
      (dirFilter === "all" || a.direction === dirFilter) && !deniedOnly))];
    const needle = q.trim().toLowerCase();
    return all.filter((a) => !needle || [a.remote_ip, a.country, a.city, a.local_name, a.detail]
      .some((x) => String(x || "").toLowerCase().includes(needle)))
      .sort((a, b) => (b.count || 0) - (a.count || 0));
  }, [arcs, conn, q, dirFilter, deniedOnly]);

  const sankey = useMemo(() => {
    if (!flows || !flows.nodes?.length || !flows.links?.length) return null;
    return { nodes: flows.nodes.map((n) => ({ ...n })), links: flows.links.map((l) => ({ ...l })) };
  }, [flows]);

  const t = conn?.totals;

  return (
    <div className="cs-page xdr-page">
      <header className="cs-head">
        <div>
          <h1><LuRadar aria-hidden="true" style={{ verticalAlign: "-3px" }} /> XDR</h1>
          <p className="cs-lede">
            {tab === "email" ? "Email security is part of XDR: phishing, malware, spoofing and spam next to the endpoint and network view."
              : tab === "desktops" ? "Every desktop and server with an agent: who is logged on, its addresses, alerts and risk. Open one for its processes, software, connections and logins — with Kill, Trace and Block."
              : tab === "lists" ? "URL lists and address lists: groups of destinations that are allowed or denied, on the agents and in Oracle Cloud."
              : tab === "blocking" ? "What the endpoints enforce: blocked addresses (inbound / outbound / both), blocked software, per-agent state."
                : <>Endpoint agents and firewall syslog merged: where traffic comes from, where it goes, what was denied and what is blocked.
                  {conn?.generated_at && <> Updated {formatDateTime(conn.generated_at, { mode: "time" })}.</>}</>}
          </p>
        </div>
        {live && (
          <div className="cs-filters">
            <select value={minutes} onChange={(e) => setMinutes(Number(e.target.value))} aria-label="Time window">
              {WINDOWS.map((w) => <option key={w.v} value={w.v}>{w.label}</option>)}
            </select>
            <select value={dirFilter} onChange={(e) => setDirFilter(e.target.value)} aria-label="Direction">
              <option value="all">In + out</option><option value="inbound">Incoming</option><option value="outbound">Outgoing</option>
            </select>
            <label className="xdr-check"><input type="checkbox" checked={deniedOnly} onChange={(e) => setDeniedOnly(e.target.checked)} /> Denied only</label>
            <label className="xdr-check"><input type="checkbox" checked={blockedOnly} onChange={(e) => setBlockedOnly(e.target.checked)} /> Blocked only</label>
            <button type="button" className="cs-btn" onClick={() => setPaused((p) => !p)}>{paused ? "Resume live" : "Pause"}</button>
            <button type="button" className="cs-btn" onClick={load} disabled={loading}><LuRefreshCw aria-hidden="true" /> {loading ? "…" : "Refresh"}</button>
          </div>
        )}
      </header>

      <div className="wf-tabs xdr-tabs" role="tablist" aria-label="XDR views" onKeyDown={onTabKey}>
        {XDR_TABS.map(({ id, label, icon: Icon }) => (
          <button key={id} type="button" role="tab" id={`xdr-tab-${id}`} aria-controls={`xdr-panel-${id}`}
            aria-selected={tab === id} tabIndex={tab === id ? 0 : -1} ref={(el) => { tabRefs.current[id] = el; }}
            className={`wf-tab ${tab === id ? "active" : ""}`} onClick={() => goTab(id)}>
            <Icon aria-hidden="true" /> {label}
          </button>
        ))}
      </div>

      {error && live && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}

      {live && (
        <div className="xdr-kpis">
          <div className="cs-card xdr-kpi"><span className="xdr-kpi-n xdr-in">{t ? t.inbound : "—"}</span><span className="cs-sub">incoming connections</span></div>
          <div className="cs-card xdr-kpi"><span className="xdr-kpi-n xdr-out">{t ? t.outbound : "—"}</span><span className="cs-sub">outgoing connections</span></div>
          <div className="cs-card xdr-kpi"><span className="xdr-kpi-n xdr-deny">{t ? t.denied : "—"}</span><span className="cs-sub">denied / dropped</span></div>
          <div className="cs-card xdr-kpi"><span className="xdr-kpi-n">{t ? t.remote_ips : "—"}</span><span className="cs-sub">remote endpoints{conn?.unlocated ? ` · ${conn.unlocated} unlocated` : ""}</span></div>
          <div className="cs-card xdr-kpi"><span className="xdr-kpi-n xdr-deny">{t ? (t.blocked_arcs || 0) : "—"}</span>
            <span className="cs-sub">to/from blocked IPs{t?.blocked_dropped ? ` · ${t.blocked_dropped} dropped by agents` : ""}</span></div>
        </div>
      )}

      {tab === "map" && (
      <div role="tabpanel" id="xdr-panel-map" aria-labelledby="xdr-tab-map">
      <div className="xdr-map-row">
        <section className="cs-card xdr-map-card" aria-label="Connection map">
          <div className="xdr-map-views" role="group" aria-label="Map view">
            {[...GEO_VIEWS, "Offline"].map((v) => (
              <button key={v} type="button"
                className={`xdr-map-view ${shownView === v ? "active" : ""}`}
                onClick={() => pickMapView(v)} aria-pressed={shownView === v}>
                {v}
              </button>
            ))}
          </div>
          {tileNote && (
            <div className="xdr-tile-note" role="status">
              {tileNote}
              <button type="button" className="ipd-link" onClick={() => setTileNote(null)} aria-label="Dismiss">✕</button>
            </div>
          )}
          {pick && (
            <div className="xdr-pick" role="dialog" aria-label="Drill into">
              <strong>{pick.remote_ip}</strong>
              <span className="cs-sub">{[pick.city, pick.country].filter(Boolean).join(", ")} · {pick.direction} · {pick.local_name}</span>
              {pick.blocked && <span className="enf enf-blocked">{blockedText(pick.blocked)}</span>}
              <div className="xdr-pick-actions">
                <button type="button" className="cs-btn" onClick={() => openDrill({ type: "ip", ip: pick.remote_ip })}>IP drill-down</button>
                {pick.country && <button type="button" className="cs-btn" onClick={() => openDrill({ type: "country", cc: pick.country })}>
                  Country {pick.country}</button>}
                {pick.source === "agent" && pick.detail && (
                  <button type="button" className="cs-btn" onClick={() => openDrill({ type: "process", agent_name: pick.local_name, process_name: pick.detail })}>
                    Process {pick.detail}</button>)}
                <button type="button" className="ipd-link" onClick={() => setPick(null)}>Close</button>
              </div>
            </div>
          )}
          {shownView === "Offline"
            ? <WorldMap arcs={arcs} hq={conn?.hq} onArcClick={setPick} />
            : <GeoMap arcs={arcs} hq={conn?.hq} view={shownView} onArcClick={setPick}
                onFallback={({ view: v, from, to }) => setTileNote(`${v}: ${from} tiles are not loading — switched to ${to}.`)}
                onTileTrouble={({ view: v }) => {
                  setOfflineAuto(true);
                  setTileNote(`${v} map tiles are not reachable from this browser (no internet or blocked by a proxy) — showing the offline map.`);
                }} />}
        </section>
        <section className="cs-card xdr-side">
          <div className="xdr-side-block">
          <h2>Remote endpoints</h2>
          {arcs?.length ? (
            <div className="xdr-side-table"><table className="cs-table">
              <thead><tr><th>IP</th><th>Dir</th><th>Hits</th><th>Denied</th></tr></thead>
              <tbody>
                {[...arcs].sort((a, b) => (b.count || 0) - (a.count || 0)).slice(0, 8).map((a) => (
                  <tr key={`${a.remote_ip}-${a.direction}`}>
                    <td>
                      <button type="button" className="ip-link" title={`Drill into ${a.remote_ip} — processes, files, block`}
                        onClick={() => openDrill({ type: "ip", ip: a.remote_ip })}>{a.remote_ip}</button>
                      <div className="cs-sub">{[a.city, a.country].filter(Boolean).join(", ") || "unlocated"}</div>
                      {a.blocked && <span className="enf enf-blocked" title={a.blocked.scope_label}>{blockedText(a.blocked)}</span>}
                    </td>
                    <td>{a.direction === "inbound" ? "→" : "←"}</td>
                    <td>{a.count}</td>
                    <td>{a.denied ? <span className="xdr-deny">{a.denied}</span> : "0"}</td>
                  </tr>
                ))}
              </tbody>
            </table></div>
          ) : <div className="cs-empty">No connections located yet.</div>}
          </div>
          <div className="xdr-side-block">
          <h2>Top countries</h2>
          {conn?.countries?.length ? (
            <div className="xdr-side-table"><table className="cs-table">
              <thead><tr><th>Country</th><th>In</th><th>Out</th><th>Denied</th></tr></thead>
              <tbody>
                {conn.countries.slice(0, 12).map((c) => (
                  <tr key={c.country}>
                    <td><button type="button" className="ipd-link" onClick={() => openDrill({ type: "country", cc: c.country })}
                      title={`Drill into ${countryName(c.country)}`}><strong>{c.country}</strong></button>
                      {c.blocked_ips ? <span className="enf enf-blocked">{c.blocked_ips} blocked</span> : null}</td>
                    <td>{c.inbound}</td><td>{c.outbound}</td>
                    <td>{c.denied ? <span className="xdr-deny">{c.denied}</span> : "0"}</td>
                  </tr>
                ))}
              </tbody>
            </table></div>
          ) : <div className="cs-empty">No located connections in this window.</div>}
          </div>
        </section>
      </div>

      <section className="cs-card" aria-label="CIDR flows">
        <div className="cs-row">
          <h2>Connection flow by subnet (CIDR)</h2>
          <label className="xdr-check">Private prefix /
            <select value={prefix} onChange={(e) => setPrefix(Number(e.target.value))} aria-label="CIDR prefix">
              {[16, 24, 28].map((p) => <option key={p} value={p}>{p}</option>)}
            </select>
          </label>
        </div>
        {sankey ? (
          <div className="xdr-sankey">
            <ResponsiveContainer width="100%" height={Math.max(300, sankey.nodes.length * 22)}>
              <Sankey data={sankey} node={<FlowNode />} nodePadding={18} nodeWidth={10}
                      margin={{ left: 10, right: 10, top: 10, bottom: 10 }}
                      link={{ stroke: "var(--accent)", strokeOpacity: 0.25 }}>
                <Tooltip formatter={(v) => [`${v} connections`, null]}
                         contentStyle={{ fontSize: 12, background: "var(--surface)", border: "1px solid var(--border)" }} />
              </Sankey>
            </ResponsiveContainer>
          </div>
        ) : <div className="cs-empty">No flows in this window.</div>}
        {flows?.table?.length ? (
          <div className="cs-table-wrap xdr-mt">
            <table className="cs-table">
              <thead><tr><th>Source subnet</th><th>Destination subnet</th><th>Connections</th><th>Denied</th><th>Bytes</th><th>Top ports</th></tr></thead>
              <tbody>
                {flows.table.slice(0, 15).map((l) => (
                  <tr key={`${l.source}>${l.target}`}>
                    <td><SubnetLink cidr={l.source} onPivot={openDrill} /></td><td><SubnetLink cidr={l.target} onPivot={openDrill} /></td>
                    <td>{l.count}</td>
                    <td>{l.denied ? <span className="xdr-deny">{l.denied}</span> : "0"}</td>
                    <td>{fmtBytes(l.bytes)}</td>
                    <td className="cs-sub"><PortList ports={l.ports} onPivot={openDrill} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
      </section>
      </div>
      )}

      {tab === "connections" && (
        <section className="cs-card" role="tabpanel" id="xdr-panel-connections" aria-labelledby="xdr-tab-connections">
          <div className="cs-row">
            <h2>Connections <span className="cs-sub">{rows.length} remote endpoint(s)</span></h2>
            <input type="search" className="xdr-search" placeholder="Filter IP, country, agent, process…" value={q}
              onChange={(e) => setQ(e.target.value)} aria-label="Filter connections" />
          </div>
          {rows.length === 0 ? <div className="cs-empty">No connections in this window. Endpoint agents (network collector) and firewall syslog feed this view.</div> : (
            <div className="cs-table-wrap">
              <table className="cs-table">
                <thead><tr><th>Remote IP</th><th>Country</th><th>Dir</th><th>Agent / firewall</th><th>Process / detail</th><th>Conns</th><th>Denied</th><th>Bytes</th><th>Ports</th><th>Blocked</th></tr></thead>
                <tbody>
                  {rows.slice(0, 400).map((a) => (
                    <tr key={`${a.remote_ip}-${a.direction}-${a.local_name}-${a.source}`} className={a.blocked ? "xdr-row-blocked" : ""}>
                      <td><button type="button" className="ip-link" onClick={() => openDrill({ type: "ip", ip: a.remote_ip })}>{a.remote_ip}</button></td>
                      <td>{a.country ? <button type="button" className="ipd-link" onClick={() => openDrill({ type: "country", cc: a.country })}>{a.country}</button>
                        : <span className="cs-sub">—</span>}{a.city ? <div className="cs-sub">{a.city}</div> : null}</td>
                      <td>{a.direction === "inbound" ? "in" : "out"}</td>
                      <td>{a.source === "agent" ? <DesktopLink agentName={a.local_name} onPivot={openDrill} /> : a.local_name}<div className="cs-sub">{a.source}</div></td>
                      <td>{a.source === "agent" && a.detail ? (
                        <button type="button" className="ipd-link" onClick={() => openDrill({ type: "process", agent_name: a.local_name, process_name: a.detail })}>{a.detail}</button>
                      ) : <span className="cs-sub">{a.detail || "—"}</span>}</td>
                      <td>{a.count}</td>
                      <td>{a.denied ? <span className="xdr-deny">{a.denied}</span> : "0"}</td>
                      <td>{fmtBytes(a.bytes)}</td>
                      <td className="cs-sub"><PortList ports={a.ports} ip={a.remote_ip} onPivot={openDrill} /></td>
                      <td>{a.blocked ? (
                        <div className="xdr-blk">
                          <span className="enf enf-blocked" title={a.blocked.scope_label}>{blockedText(a.blocked)}</span>
                          {a.blocked.enforcement && <EnfChip status={a.blocked.enforcement.status} title={a.blocked.enforcement.note} />}
                        </div>) : <span className="cs-sub">—</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <p className="cs-sub">“after block” counts connections the agent still reported after the block (attempts, or traffic before the
            agent enforced it); “dropped” counts what the agent's firewall dropped. Click an address, a port, a country, an agent or a process to drill down.</p>
        </section>
      )}

      {tab === "desktops" && (
        <div role="tabpanel" id="xdr-panel-desktops" aria-labelledby="xdr-tab-desktops">
          <DesktopsTab onOpen={openDesktop} />
        </div>
      )}

      {tab === "blocking" && (
        <div role="tabpanel" id="xdr-panel-blocking" aria-labelledby="xdr-tab-blocking">
          <BlockingTab onDrill={openDrill} />
        </div>
      )}

      {tab === "lists" && (
        <div role="tabpanel" id="xdr-panel-lists" aria-labelledby="xdr-tab-lists">
          <TrafficLists />
        </div>
      )}

      {tab === "email" && (
        <div role="tabpanel" id="xdr-panel-email" aria-labelledby="xdr-tab-email">
          <EmailPage embedded />
        </div>
      )}

      {drill && <DrillHost key={drill._at} initial={drill} minutes={minutes} onClose={() => setDrill(null)} />}
      {params.agent && <DrillHost key={`desktop-${params.agent}`} initial={{ type: "desktop", agent_name: params.agent }} onClose={closeDesktop} />}
    </div>
  );
}
