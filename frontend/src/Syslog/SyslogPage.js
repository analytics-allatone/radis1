import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  AreaChart, Area, XAxis, YAxis, Tooltip, Legend, ResponsiveContainer, CartesianGrid,
} from "recharts";
import { LuRefreshCw, LuPlus, LuX, LuCopy } from "react-icons/lu";

import api from "../api/api";
import { copyText } from "../utils/clipboard";
import EntityLink, { AddrLink } from "../Response/EntityLink";   // v9.1: src / dst → IP drill-down; v9.3: ports and subnets too
import "../Console/Console.css";
import "./SyslogPage.css";
import Drawer from "../components/Drawer/Drawer";
import useUrlFilters from "../hooks/useUrlFilters";
import { formatChartTime, formatDateTime } from "../utils/timezone";
import LogAnalytics from "./LogAnalytics";   // v9.38.0: Log Analytics tab

const REFRESH_MS = 30_000;

const COMMON_ZONES = ["Asia/Kolkata", "UTC", "Asia/Dubai", "Asia/Singapore", "Europe/London", "Europe/Berlin",
  "America/New_York", "America/Chicago", "America/Los_Angeles", "Australia/Sydney"];
function allZones() {
  try { return Intl.supportedValuesOf("timeZone"); } catch { return COMMON_ZONES; }
}

function rel(iso) {
  if (!iso) return "never";
  const d = (Date.now() - new Date(iso).getTime()) / 1000;
  if (d < 60) return "just now";
  if (d < 3600) return `${Math.round(d / 60)} min ago`;
  if (d < 86400) return `${Math.round(d / 3600)} h ago`;
  return `${Math.round(d / 86400)} d ago`;
}

function TopList({ title, rows, keyName, valueName = "count" }) {
  if (!rows?.length) return null;
  const max = Math.max(...rows.map((r) => r[valueName]));
  return (
    <div className="cs-card">
      <h2>{title}</h2>
      <ul className="sl-bars">
        {rows.slice(0, 8).map((r) => (
          <li key={String(r[keyName])}>
            <span className="sl-bar-label" title={String(r[keyName])}>{keyName === "ip" || keyName === "port"
              ? <EntityLink value={String(r[keyName])} kind={keyName} /> : String(r[keyName])}</span>
            <span className="sl-bar-track"><span className="sl-bar-fill" style={{ width: `${(100 * r[valueName]) / max}%` }} /></span>
            <span className="sl-bar-n">{r[valueName]}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

/* ── add / configure a firewall ──────────────────────────────────────────── */

function SourceDrawer({ vendors, editing, onClose, onSaved }) {
  const [form, setForm] = useState(editing || { name: "", vendor: "fortigate", ip: "", site: "", enabled: true });
  const [setup, setSetup] = useState(null);
  const [err, setErr] = useState(null);
  const [copied, setCopied] = useState(false);
  const [lines, setLines] = useState(null);
  const copy = async (text) => { setCopied(await copyText(text)); setTimeout(() => setCopied(false), 1600); };

  useEffect(() => {
    if (!editing?.id) return;
    api.get(`/syslog/sources/${editing.id}/lines`, { params: { limit: 15 }, skipGlobalLoader: true })
      .then((r) => setLines(r.data?.data || [])).catch(() => setLines([]));
  }, [editing]);

  useEffect(() => {
    api.get(`/syslog/setup/${form.vendor}`, { skipGlobalLoader: true })
      .then((r) => setSetup(r.data?.data)).catch(() => setSetup(null));
  }, [form.vendor]);

  const save = async (ev) => {
    ev.preventDefault();
    try {
      if (editing?.id) await api.put(`/syslog/sources/${editing.id}`, form, { skipGlobalLoader: true });
      else await api.post("/syslog/sources", form, { skipGlobalLoader: true });
      onSaved();
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
  };

  return (
    <Drawer className="sl-drawer" label="Firewall syslog source" onClose={onClose} closeOnScrim={false}>
      <div className="cs-row"><strong>{editing?.id ? `Configure ${editing.name}` : "Add a firewall"}</strong>
        <button type="button" className="cs-btn" onClick={onClose} aria-label="Close"><LuX aria-hidden="true" /></button></div>
      {err && <div className="cs-msg cs-msg-err">{err}</div>}
      <form onSubmit={save} className="sl-form">
        <div className="cs-field"><label htmlFor="sl-name">Name</label>
          <input id="sl-name" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} required /></div>
        <div className="cs-field"><label htmlFor="sl-vendor">Vendor</label>
          <select id="sl-vendor" value={form.vendor} onChange={(e) => setForm({ ...form, vendor: e.target.value })}>
            {vendors.map((v) => <option key={v.id} value={v.id}>{v.label}</option>)}
          </select></div>
        <div className="cs-field"><label htmlFor="sl-ip">Device IP (the address it sends syslog from)</label>
          <input id="sl-ip" value={form.ip} onChange={(e) => setForm({ ...form, ip: e.target.value })} required /></div>
        <div className="cs-field"><label htmlFor="sl-site">Site (optional)</label>
          <input id="sl-site" value={form.site || ""} onChange={(e) => setForm({ ...form, site: e.target.value })} /></div>
        <div className="sl-form-grid">
          <div className="cs-field"><label htmlFor="sl-lat">Latitude (for the map)</label>
            <input id="sl-lat" value={form.lat ?? ""} onChange={(e) => setForm({ ...form, lat: e.target.value ? Number(e.target.value) : null })} /></div>
          <div className="cs-field"><label htmlFor="sl-lng">Longitude</label>
            <input id="sl-lng" value={form.lng ?? ""} onChange={(e) => setForm({ ...form, lng: e.target.value ? Number(e.target.value) : null })} /></div>
        </div>
        <div className="cs-field"><label htmlFor="sl-tz">Device time zone</label>
          <input id="sl-tz" list="sl-tz-list" value={form.timezone || ""} placeholder="Infer from timestamps"
            onChange={(e) => setForm({ ...form, timezone: e.target.value || null })} />
          <datalist id="sl-tz-list">{allZones().map((z) => <option key={z} value={z} />)}</datalist>
          <span className="cs-sub">Classic syslog lines carry no zone. Set the zone the device clock uses (e.g. Asia/Kolkata), or leave empty to infer it.</span>
        </div>
        <label className="xdr-check" style={{ color: "var(--text)" }}>
          <input type="checkbox" checked={form.enabled !== false} onChange={(e) => setForm({ ...form, enabled: e.target.checked })} /> Accept events from this device
        </label>
        <button type="submit" className="cs-btn cs-btn-primary">{editing?.id ? "Save" : "Register device"}</button>
      </form>
      {setup && (
        <div className="sl-setup">
          <div className="cs-row"><strong>Point the device here</strong>
            <button type="button" className="cs-btn" onClick={() => copy(setup.config)}>
              <LuCopy aria-hidden="true" /> {copied ? "Copied" : "Copy"}</button></div>
          <p className="cs-sub">{setup.label} → {setup.host} (UDP {setup.udp_port} / TCP {setup.tcp_port})</p>
          {setup.note && <p className="cs-sub">{setup.note}</p>}
          <pre className="cs-pre sl-pre">{setup.config}</pre>
        </div>
      )}
      {editing?.id && (
        <div className="sl-setup" aria-label="Recent lines from this device">
          <strong>Recent lines from this device</strong>
          {lines === null ? <p className="cs-sub">Loading…</p> : lines.length === 0 ? <p className="cs-sub">Nothing stored from {editing.ip} yet.</p> : (
            <ul className="sl-lines">
              {lines.map((l, i) => (
                <li key={`${l.received_at}-${i}`}>
                  <span className="cs-badge">{l.event_type}{l.action ? ` · ${l.action}` : ""}</span>{" "}
                  <span className="cs-sub">{formatDateTime(l.timestamp)}</span>
                  <pre className="cs-pre sl-pre">{l.raw}</pre>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </Drawer>
  );
}

/* ── page ────────────────────────────────────────────────────────────────── */

export default function SyslogPage() {
  const [ov, setOv] = useState(null);
  const [sources, setSources] = useState([]);
  const [status, setStatus] = useState(null);
  const [events, setEvents] = useState(null);
  // window and event filters live in the address (reload / Back keep them)
  const [view, setView] = useUrlFilters({ hours: 24, type: "", action: "", tab: "overview" });
  const hours = view.hours;
  const setHours = (h) => setView({ hours: h });
  const tab = view.tab === "analytics" ? "analytics" : "overview";
  const setTab = (t) => setView({ tab: t });
  const evFilter = useMemo(() => ({ event_type: view.type, action: view.action }), [view.type, view.action]);
  const setEvFilter = (f) => setView({ type: f.event_type, action: f.action });
  const [drawer, setDrawer] = useState(null); // null | {} | source
  const [error, setError] = useState(null);

  const load = useCallback(async () => {
    try {
      const [o, s, st, ev] = await Promise.all([
        api.get("/syslog/overview", { params: { hours }, skipGlobalLoader: true }),
        api.get("/syslog/sources", { skipGlobalLoader: true }),
        api.get("/syslog/status", { skipGlobalLoader: true }),
        api.get("/syslog/events", { params: { hours, page_size: 25, ...Object.fromEntries(Object.entries(evFilter).filter(([, v]) => v)) }, skipGlobalLoader: true }),
      ]);
      setOv(o.data?.data); setSources(s.data?.data || []); setStatus(st.data?.data); setEvents(ev.data?.data);
      setError(null);
    } catch (e) { setError(e?.response?.data?.detail || e.message); }
  }, [hours, evFilter]);

  useEffect(() => { load(); const t = setInterval(load, REFRESH_MS); return () => clearInterval(t); }, [load]);

  const timeline = useMemo(() => (ov?.timeline || []).map((r) => ({
    ...r, t: formatChartTime(r.bucket),
  })), [ov]);
  const pending = sources.filter((s) => s.status === "pending");

  return (
    <div className="cs-page">
      <header className="cs-head">
        <div>
          <h1>Firewall logs</h1>
          <p className="cs-lede">
            Syslog from Cisco ASA/FTD, Palo Alto, FortiGate and others
            {status ? ` — devices send to UDP/TCP ${status.public_port ?? status.udp_port}; ${status.received} received, ${status.stored} stored${status.rejected ? `, ${status.rejected} refused by the database` : ""} since the server started.` : "."}
          </p>
        </div>
        <div className="cs-filters">
          <select value={hours} onChange={(e) => setHours(Number(e.target.value))} aria-label="Window">
            <option value={1}>1 h</option><option value={6}>6 h</option><option value={24}>24 h</option><option value={168}>7 d</option>
          </select>
          <button type="button" className="cs-btn" onClick={load}><LuRefreshCw aria-hidden="true" /> Refresh</button>
          <button type="button" className="cs-btn cs-btn-primary" onClick={() => setDrawer({})}><LuPlus aria-hidden="true" /> Add firewall</button>
        </div>
      </header>

      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      {pending.length > 0 && (
        <div className="cs-msg cs-msg-err" role="alert" style={{ background: "var(--warning-soft)", color: "var(--warning)" }}>
          {pending.length} unknown device{pending.length === 1 ? "" : "s"} sending syslog — review below and set the vendor so parsing improves.
        </div>
      )}

      {sources.some((s) => s.name?.startsWith("SAMPLE ")) && (
        <div className="cs-msg" role="note">
          Devices named "SAMPLE …" are demo content from an earlier version. Remove them in Settings → Sample data from earlier versions.
        </div>
      )}

      <div className="la-tabs" role="tablist">
        <button type="button" role="tab" aria-selected={tab === "overview"} className={`la-tab ${tab === "overview" ? "la-tab-on" : ""}`} onClick={() => setTab("overview")}>Overview</button>
        <button type="button" role="tab" aria-selected={tab === "analytics"} className={`la-tab ${tab === "analytics" ? "la-tab-on" : ""}`} onClick={() => setTab("analytics")}>Log Analytics</button>
      </div>

      {tab === "analytics" && <LogAnalytics hours={hours} />}

      {tab === "overview" && (<>
      <div className="xdr-kpis">
        <div className="cs-card xdr-kpi"><span className="xdr-kpi-n">{ov ? ov.total : "—"}</span><span className="cs-sub">events · {hours} h</span></div>
        <div className="cs-card xdr-kpi"><span className="xdr-kpi-n xdr-in">{ov?.by_action?.allow ?? 0}</span><span className="cs-sub">allowed</span></div>
        <div className="cs-card xdr-kpi"><span className="xdr-kpi-n xdr-deny">{(ov?.by_action?.deny ?? 0) + (ov?.by_action?.drop ?? 0) + (ov?.by_action?.reset ?? 0)}</span><span className="cs-sub">denied / dropped</span></div>
        <div className="cs-card xdr-kpi"><span className="xdr-kpi-n xdr-out">{ov?.by_type?.threat ?? 0}</span><span className="cs-sub">threat events</span></div>
        <div className="cs-card xdr-kpi"><span className="xdr-kpi-n">{ov ? `${ov.sources.active}/${ov.sources.total}` : "—"}</span><span className="cs-sub">devices active</span></div>
      </div>

      <section className="cs-card" aria-label="Traffic timeline">
        <h2>Allowed vs denied vs threats</h2>
        {timeline.length ? (
          <ResponsiveContainer width="100%" height={240}>
            <AreaChart data={timeline} margin={{ left: 0, right: 8, top: 8 }}>
              <CartesianGrid stroke="var(--border)" vertical={false} />
              <XAxis dataKey="t" tick={{ fontSize: 11, fill: "var(--muted)" }} minTickGap={28} />
              <YAxis tick={{ fontSize: 11, fill: "var(--muted)" }} width={40} allowDecimals={false} />
              <Tooltip contentStyle={{ fontSize: 12, background: "var(--surface)", border: "1px solid var(--border)" }} />
              <Legend wrapperStyle={{ fontSize: 11 }} />
              <Area type="monotone" dataKey="allowed" stackId="1" stroke="var(--success)" fill="var(--success)" fillOpacity={0.3} />
              <Area type="monotone" dataKey="denied" stackId="1" stroke="var(--danger)" fill="var(--danger)" fillOpacity={0.4} />
              <Area type="monotone" dataKey="threats" stroke="#8b7cf6" fill="#8b7cf6" fillOpacity={0.5} />
            </AreaChart>
          </ResponsiveContainer>
        ) : ov?.total ? (
          <div className="cs-empty">{ov.total} event{ov.total === 1 ? "" : "s"} received in this window, none of them traffic (allow/deny) or threats — see Recent events below (e.g. logins and system messages).</div>
        ) : <div className="cs-empty">No syslog received in this window.</div>}
      </section>

      <div className="cs-grid">
        <TopList title="Top blocked sources" rows={ov?.top_blocked_sources} keyName="ip" />
        <TopList title="Top blocked ports" rows={ov?.top_blocked_ports} keyName="port" />
        <TopList title="Top rules" rows={ov?.top_rules} keyName="rule" />
        <TopList title="Top applications" rows={ov?.top_apps} keyName="app" />
      </div>

      <section className="cs-card" aria-label="Devices">
        <h2>Devices</h2>
        {sources.length ? (
          <div className="cs-table-wrap">
            <table className="cs-table">
              <thead><tr><th>Device</th><th>Vendor</th><th>IP</th><th>Status</th><th>Events</th><th title="Lines in a known vendor format that could not be parsed">Parse errors</th><th title="Lines the database refused even after cleaning">Refused</th><th>Last seen</th><th /></tr></thead>
              <tbody>
                {sources.map((s) => (
                  <tr key={s.id}>
                    <td><strong>{s.name}</strong>{s.site && <div className="cs-sub">{s.site}</div>}</td>
                    <td className="cs-sub">{s.vendor}</td>
                    <td><code>{s.ip}</code></td>
                    <td><span className={`cs-badge ${s.status === "active" ? "cs-badge-success" : s.status === "pending" ? "cs-badge-warning" : ""}`}>{s.status === "pending" ? "pending approval" : s.status}</span>
                      {!s.enabled && <span className="cs-badge cs-badge-danger">disabled</span>}</td>
                    <td>{s.events_total}</td>
                    <td>{s.parse_errors ? <span className="xdr-deny">{s.parse_errors}</span> : "0"}</td>
                    <td>{s.rejected ? <span className="xdr-deny">{s.rejected}</span> : "0"}</td>
                    <td className="cs-sub">{rel(s.last_seen)}</td>
                    <td><button type="button" className="cs-btn" onClick={() => setDrawer(s)}>{s.status === "pending" ? "Review" : "Configure"}</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : <div className="cs-empty">No devices yet — add a firewall and paste the generated config into it.</div>}
      </section>

      <section className="cs-card" aria-label="Recent events">
        <div className="cs-row">
          <h2>Recent events</h2>
          <div className="cs-filters">
            <select value={evFilter.event_type} onChange={(e) => setEvFilter({ ...evFilter, event_type: e.target.value })} aria-label="Type">
              <option value="">All types</option>
              {["traffic", "deny", "threat", "vpn", "auth", "system", "raw"].map((t2) => <option key={t2} value={t2}>{t2}</option>)}
            </select>
            <select value={evFilter.action} onChange={(e) => setEvFilter({ ...evFilter, action: e.target.value })} aria-label="Action">
              <option value="">Any action</option>
              {["allow", "deny", "drop", "reset", "alert", "login", "config"].map((a) => <option key={a} value={a}>{a}</option>)}
            </select>
          </div>
        </div>
        {events?.items?.length ? (
          <div className="cs-table-wrap">
            <table className="cs-table">
              <thead><tr><th>Time</th><th>Device</th><th>Type</th><th>Flow</th><th>Rule / app</th><th>Detail</th></tr></thead>
              <tbody>
                {events.items.map((e) => (
                  <tr key={e.id}>
                    <td className="cs-sub">{formatDateTime(e.timestamp, { mode: "short" })}</td>
                    <td className="cs-sub">{e.device_name || e.source_ip}</td>
                    <td><span className={`cs-badge ${e.event_type === "threat" ? "cs-badge-danger" : e.action === "deny" || e.action === "drop" ? "cs-badge-warning" : e.action === "allow" ? "cs-badge-success" : ""}`}>{e.event_type}{e.action ? ` · ${e.action}` : ""}</span></td>
                    <td><code><AddrLink ip={e.src_ip} port={e.src_port} subnet /></code> → <code><AddrLink ip={e.dst_ip} port={e.dst_port} subnet /></code>
                      <div className="cs-sub">{e.direction}{e.protocol ? ` · ${e.protocol}` : ""}</div></td>
                    <td className="cs-sub">{e.rule || ""}{e.app ? ` · ${e.app}` : ""}</td>
                    <td className="cs-sub" style={{ maxWidth: 260, whiteSpace: "normal" }}>{e.threat || e.user_name || e.message_id || ""}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : <div className="cs-empty">No events match.</div>}
      </section>
      </>)}

      {drawer !== null && status && (
        <SourceDrawer vendors={status.vendors || []} editing={drawer.id ? drawer : null}
                      onClose={() => setDrawer(null)} onSaved={() => { setDrawer(null); load(); }} />
      )}
    </div>
  );
}
