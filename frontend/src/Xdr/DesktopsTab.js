import React, { useCallback, useEffect, useState } from "react";
import { LuDownload, LuRefreshCw } from "react-icons/lu";

import api from "../api/api";
import useUrlFilters from "../hooks/useUrlFilters";
import { when } from "../Response/Enforcement";
import { IpLink } from "../Response/EntityLink";
import { downloadFile } from "../Console/scheduleFormat";
import { RiskChip } from "./drillParts";
import "./XdrDrill.css";

export const DESKTOP_FILTERS = { q: "", online: "", os: "", group: "", risk: "", hours: 24 };

/**
 * DesktopsTab (v9.3) — XDR → Desktops: every agent with machine name,
 * logged-on users, OS, addresses, online, agent version, alerts and risk, last
 * seen and group. Search and filters live in the URL; CSV export downloads the
 * filtered list from the server. Clicking a machine opens the desktop
 * drill-down (`onOpen(agentName)`).
 */
export default function DesktopsTab({ onOpen }) {
  const [f, setF] = useUrlFilters(DESKTOP_FILTERS);
  const [q, setQ] = useState(f.q);
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => { setQ(f.q); }, [f.q]);
  useEffect(() => {
    if (q === f.q) return undefined;
    const t = setTimeout(() => setF({ q }, { replace: true }), 300);
    return () => clearTimeout(t);
  }, [q, f.q, setF]);

  const params = { q: f.q || undefined, online: f.online || undefined, os: f.os || undefined, group: f.group || undefined,
    risk: f.risk || undefined, hours: f.hours };
  const key = JSON.stringify(params);
  const load = useCallback(() => {
    setBusy(true);
    api.get("/xdr/desktops", { params: JSON.parse(key), skipGlobalLoader: true })
      .then((r) => { setD(r.data?.data); setErr(null); })
      .catch((e) => setErr(e?.response?.data?.detail || e.message))
      .finally(() => setBusy(false));
  }, [key]);
  useEffect(() => { load(); }, [load]);

  const exportCsv = async () => {
    try { await downloadFile("/xdr/desktops", "xdr-desktops.csv", { ...params, format: "csv" }); }
    catch (e) { setErr(e?.response?.data?.detail || e.message); }
  };

  const s = d?.summary;
  const rows = d?.desktops || [];
  const filtered = !!(f.q || f.online || f.os || f.group || f.risk);
  return (
    <section className="cs-card xdd-desktops" aria-label="Desktops">
      <div className="xdr-kpis">
        <div className="cs-card xdr-kpi"><span className="xdr-kpi-n">{s ? s.total : "—"}</span><span className="cs-sub">desktops / servers</span></div>
        <div className="cs-card xdr-kpi"><span className="xdr-kpi-n xdr-in">{s ? s.online : "—"}</span><span className="cs-sub">online</span></div>
        <div className="cs-card xdr-kpi"><span className="xdr-kpi-n xdr-deny">{s ? s.with_alerts : "—"}</span><span className="cs-sub">with alerts ({f.hours} h)</span></div>
        <div className="cs-card xdr-kpi"><span className="xdr-kpi-n xdr-deny">{s ? (s.by_risk.critical + s.by_risk.high) : "—"}</span><span className="cs-sub">high / critical risk</span></div>
      </div>
      <div className="cs-row xdd-filters">
        <h2>Desktops <span className="cs-sub">{rows.length}{s && filtered ? ` of ${s.total}` : ""}</span></h2>
        <div className="cs-filters">
          <input type="search" className="xdr-search" placeholder="Machine, agent, user, IP, OS…" value={q}
            onChange={(e) => setQ(e.target.value)} aria-label="Search desktops" />
          <select value={f.online} onChange={(e) => setF({ online: e.target.value })} aria-label="Online">
            <option value="">online + offline</option><option value="online">online</option><option value="offline">offline</option>
          </select>
          <select value={f.os} onChange={(e) => setF({ os: e.target.value })} aria-label="Operating system">
            <option value="">every OS</option>
            {(s?.os_families || ["windows", "linux"]).map((o) => <option key={o} value={o}>{o === "windows" ? "Windows" : "Linux"}</option>)}
          </select>
          <select value={f.group} onChange={(e) => setF({ group: e.target.value })} aria-label="Group">
            <option value="">every group</option>
            {(s?.groups || []).map((g) => <option key={g} value={g}>{g}</option>)}
          </select>
          <select value={f.risk} onChange={(e) => setF({ risk: e.target.value })} aria-label="Risk">
            <option value="">any risk</option>
            {["critical", "high", "medium", "low", "none"].map((r) => <option key={r} value={r}>{r}</option>)}
          </select>
          <select value={f.hours} onChange={(e) => setF({ hours: Number(e.target.value) })} aria-label="Window for users and alerts">
            {[[24, "24 h"], [168, "7 days"], [720, "30 days"]].map(([h, l]) => <option key={h} value={h}>{l}</option>)}
          </select>
          <button type="button" className="cs-btn" onClick={load} disabled={busy}><LuRefreshCw aria-hidden="true" /> {busy ? "…" : "Refresh"}</button>
          <button type="button" className="cs-btn" onClick={exportCsv} disabled={!rows.length}><LuDownload aria-hidden="true" /> CSV</button>
        </div>
      </div>
      {err && <div className="cs-msg cs-msg-err" role="alert">{String(err)}</div>}
      {d && rows.length === 0 && (
        <div className="cs-empty">{filtered ? "No desktop matches the filters." : "No agent is enrolled yet — Agents → Add agent installs one on a Windows or Linux machine (macOS is not supported)."}</div>
      )}
      {rows.length > 0 && (
        <div className="cs-table-wrap"><table className="cs-table xdd-table xdd-list">
          <thead><tr><th>Machine</th><th>Users</th><th>OS</th><th>Addresses</th><th>Status</th><th>Agent</th><th>Alerts</th><th>Risk</th><th>Last seen</th><th>Group</th></tr></thead>
          <tbody>{rows.map((r) => (
            <tr key={r.agent_name} className="xdd-click" onClick={() => onOpen(r.agent_name)}>
              <td><button type="button" className="ip-link xdd-machine" onClick={(e) => { e.stopPropagation(); onOpen(r.agent_name); }}
                title={`Open ${r.host_name || r.agent_name}: processes, software, network, logins, alerts`}>{r.host_name || r.agent_name}</button>
                {r.host_name && r.host_name !== r.agent_name && <div className="cs-sub">{r.agent_name}</div>}</td>
              <td className="cs-sub">{r.users.length ? r.users.join(", ") : "—"}</td>
              <td className="cs-sub">{[r.os, r.release].filter(Boolean).join(" ") || "—"}</td>
              <td onClick={(e) => e.stopPropagation()}>{r.ips.length ? r.ips.slice(0, 3).map((ip, i) => <React.Fragment key={ip}>{i ? ", " : ""}<IpLink ip={ip} /></React.Fragment>) : "—"}
                {r.ips.length > 3 && <span className="cs-sub"> +{r.ips.length - 3}</span>}</td>
              <td><span className={`ra-live ${r.online ? "ra-live-on" : "ra-live-off"}`}>{r.online ? "online" : (r.status || "offline").replace("_", " ")}</span></td>
              <td className="cs-sub">{r.agent_version || "—"}</td>
              <td>{r.alerts_24h ? <span className="xdr-deny">{r.alerts_24h}</span> : "0"}</td>
              <td><RiskChip risk={r.risk} /></td>
              <td className="cs-sub">{when(r.last_seen)}</td>
              <td className="cs-sub">{r.group || "—"}</td>
            </tr>
          ))}</tbody>
        </table></div>
      )}
      <p className="cs-sub">Users are the interactive / SSH logons the auth collector reported in the window. Risk comes from the alerts in the window:
        the highest severity decides it. Click a machine for its processes, installed software, connections, logins and alerts.</p>
    </section>
  );
}
