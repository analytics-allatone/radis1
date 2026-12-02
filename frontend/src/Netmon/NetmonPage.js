import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  AreaChart, Area, LineChart, Line, XAxis, YAxis, Tooltip, Legend, ResponsiveContainer, CartesianGrid,
} from "recharts";
import { LuRefreshCw, LuPlus, LuX, LuDownload, LuActivity } from "react-icons/lu";

import api from "../api/api";
import "../Console/Console.css";
import "./NetmonPage.css";
import Drawer from "../components/Drawer/Drawer";
import useUrlFilters from "../hooks/useUrlFilters";
import BackButton from "../components/PageHeader/BackButton";
import { formatChartTime, formatDateTime } from "../utils/timezone";

const VENDORS = [
  { id: "cisco_ios", label: "Cisco IOS / IOS-XE" }, { id: "cisco_nxos", label: "Cisco NX-OS" },
  { id: "juniper", label: "Juniper Junos" }, { id: "arista", label: "Arista EOS" },
  { id: "mikrotik", label: "MikroTik RouterOS" }, { id: "fortigate", label: "FortiGate" },
  { id: "generic", label: "Generic SNMP" },
];

function fmtBps(n) {
  if (n == null) return "—";
  const u = ["bps", "Kbps", "Mbps", "Gbps"];
  let i = 0;
  while (n >= 1000 && i < u.length - 1) { n /= 1000; i += 1; }
  return `${n.toFixed(n >= 10 || i === 0 ? 0 : 1)} ${u[i]}`;
}

function uptime(s) {
  if (!s) return "—";
  const d = Math.floor(s / 86400);
  return d >= 1 ? `${d} d` : `${Math.floor(s / 3600)} h`;
}

/* ── add/edit device drawer ──────────────────────────────────────────────── */

function DeviceDrawer({ editing, onClose, onSaved }) {
  const blank = { name: "", host: "", vendor: "cisco_ios", role: "edge", site: "", enabled: true,
                  snmp_version: "2c", snmp_port: 161, snmp_community: "", snmp_user: "", snmp_auth_key: "",
                  snmp_priv_key: "", snmp_auth_proto: "sha", snmp_priv_proto: "aes",
                  ssh_enabled: false, ssh_port: 22, ssh_user: "", ssh_password: "" };
  const [form, setForm] = useState(editing ? { ...blank, ...editing, snmp_community: "", ssh_password: "" } : blank);
  const [err, setErr] = useState(null);
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.type === "checkbox" ? e.target.checked : e.target.value });

  const save = async (ev) => {
    ev.preventDefault();
    try {
      const body = { ...form, snmp_port: Number(form.snmp_port) || 161, ssh_port: Number(form.ssh_port) || 22,
                     lat: form.lat ? Number(form.lat) : null, lng: form.lng ? Number(form.lng) : null };
      if (editing?.id) await api.put(`/netmon/devices/${editing.id}`, body, { skipGlobalLoader: true });
      else await api.post("/netmon/devices", body, { skipGlobalLoader: true });
      onSaved();
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
  };

  return (
    <Drawer className="sl-drawer" label="Network device" onClose={onClose} closeOnScrim={false}>
      <div className="cs-row"><strong>{editing?.id ? `Edit ${editing.name}` : "Add a router / switch"}</strong>
        <button type="button" className="cs-btn" onClick={onClose} aria-label="Close"><LuX aria-hidden="true" /></button></div>
      {err && <div className="cs-msg cs-msg-err">{err}</div>}
      <form className="sl-form" onSubmit={save}>
        <div className="sl-form-grid">
          <div className="cs-field"><label htmlFor="nm-name">Name</label><input id="nm-name" value={form.name} onChange={set("name")} required /></div>
          <div className="cs-field"><label htmlFor="nm-host">Host / IP</label><input id="nm-host" value={form.host} onChange={set("host")} required /></div>
        </div>
        <div className="sl-form-grid">
          <div className="cs-field"><label htmlFor="nm-vendor">Vendor</label>
            <select id="nm-vendor" value={form.vendor} onChange={set("vendor")}>{VENDORS.map((v) => <option key={v.id} value={v.id}>{v.label}</option>)}</select></div>
          <div className="cs-field"><label htmlFor="nm-role">Role</label>
            <select id="nm-role" value={form.role || "edge"} onChange={set("role")}>
              {["core", "edge", "access", "wan"].map((r) => <option key={r} value={r}>{r}</option>)}</select></div>
        </div>
        <fieldset className="nm-fieldset"><legend>SNMP (metrics)</legend>
          <div className="sl-form-grid">
            <div className="cs-field"><label htmlFor="nm-sv">Version</label>
              <select id="nm-sv" value={form.snmp_version} onChange={set("snmp_version")}><option value="2c">v2c</option><option value="3">v3</option></select></div>
            <div className="cs-field"><label htmlFor="nm-sp">Port</label><input id="nm-sp" value={form.snmp_port} onChange={set("snmp_port")} /></div>
          </div>
          {form.snmp_version === "2c" ? (
            <div className="cs-field"><label htmlFor="nm-comm">Community {editing?.snmp_community_set ? "(stored — leave blank to keep)" : ""}</label>
              <input id="nm-comm" type="password" value={form.snmp_community} onChange={set("snmp_community")} autoComplete="off" /></div>
          ) : (
            <>
              <div className="cs-field"><label htmlFor="nm-su">SNMPv3 user</label><input id="nm-su" value={form.snmp_user || ""} onChange={set("snmp_user")} /></div>
              <div className="sl-form-grid">
                <div className="cs-field"><label htmlFor="nm-ak">Auth key</label><input id="nm-ak" type="password" value={form.snmp_auth_key} onChange={set("snmp_auth_key")} autoComplete="off" /></div>
                <div className="cs-field"><label htmlFor="nm-pk">Priv key</label><input id="nm-pk" type="password" value={form.snmp_priv_key} onChange={set("snmp_priv_key")} autoComplete="off" /></div>
              </div>
            </>
          )}
        </fieldset>
        <fieldset className="nm-fieldset"><legend>SSH (configuration backup)</legend>
          <label className="xdr-check" style={{ color: "var(--text)" }}>
            <input type="checkbox" checked={form.ssh_enabled} onChange={set("ssh_enabled")} /> Back up running-config over SSH
          </label>
          {form.ssh_enabled && (
            <div className="sl-form-grid">
              <div className="cs-field"><label htmlFor="nm-shu">Username</label><input id="nm-shu" value={form.ssh_user || ""} onChange={set("ssh_user")} /></div>
              <div className="cs-field"><label htmlFor="nm-shp">Password {editing?.ssh_password_set ? "(stored)" : ""}</label>
                <input id="nm-shp" type="password" value={form.ssh_password} onChange={set("ssh_password")} autoComplete="off" /></div>
            </div>
          )}
        </fieldset>
        <button type="submit" className="cs-btn cs-btn-primary">{editing?.id ? "Save device" : "Add device"}</button>
      </form>
    </Drawer>
  );
}

/* ── device detail ───────────────────────────────────────────────────────── */

function DeviceDetail({ device, onBack, hours, setHours }) {
  const [metrics, setMetrics] = useState(null);
  const [configs, setConfigs] = useState([]);
  const [diff, setDiff] = useState(null);
  const [msg, setMsg] = useState(null);

  const load = useCallback(() => {
    api.get(`/netmon/devices/${device.id}/metrics`, { params: { hours }, skipGlobalLoader: true })
      .then((r) => setMetrics(r.data?.data)).catch(() => {});
    api.get(`/netmon/devices/${device.id}/configs`, { skipGlobalLoader: true })
      .then((r) => setConfigs(r.data?.data || [])).catch(() => {});
  }, [device.id, hours]);
  useEffect(() => { load(); }, [load]);

  const series = useMemo(() => (metrics?.series || []).map((m) => ({
    ...m, t: formatChartTime(m.timestamp),
  })), [metrics]);

  const showDiff = async (a, b) => {
    try {
      const r = await api.get(`/netmon/devices/${device.id}/config-diff`, { params: { a, b }, skipGlobalLoader: true });
      setDiff(r.data?.data);
    } catch (e) { setMsg(e?.response?.data?.detail || e.message); }
  };
  const act = async (path, okMsg) => {
    try { const r = await api.post(`/netmon/devices/${device.id}/${path}`, {}, { skipGlobalLoader: true }); setMsg(r.data?.message || okMsg); load(); }
    catch (e) { setMsg(e?.response?.data?.detail || e.message); }
  };

  return (
    <div className="cs-page">
      <header className="cs-head">
        <div>
          <BackButton onBack={onBack} label="All devices" />
          <h1 style={{ marginTop: "var(--s3)" }}>{device.name}</h1>
          <p className="cs-lede">{device.host} · {device.vendor} · {device.role || ""} {device.site ? `· ${device.site}` : ""}
            {device.sys_descr ? <> — {device.sys_descr.slice(0, 120)}</> : null}</p>
        </div>
        <div className="cs-filters">
          <select value={hours} onChange={(e) => setHours(Number(e.target.value))} aria-label="Window">
            <option value={6}>6 h</option><option value={24}>24 h</option><option value={168}>7 d</option>
          </select>
          <button type="button" className="cs-btn" onClick={() => act("poll", "Polled")}><LuActivity aria-hidden="true" /> Poll now</button>
          <button type="button" className="cs-btn" onClick={() => act("backup", "Backed up")} disabled={!device.ssh_enabled}>
            <LuDownload aria-hidden="true" /> Backup config</button>
        </div>
      </header>
      {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}

      <div className="cs-grid">
        <section className="cs-card">
          <h2>CPU & memory</h2>
          {series.length ? (
            <ResponsiveContainer width="100%" height={200}>
              <AreaChart data={series} margin={{ left: 0, right: 8, top: 8 }}>
                <CartesianGrid stroke="var(--border)" vertical={false} />
                <XAxis dataKey="t" tick={{ fontSize: 11, fill: "var(--muted)" }} minTickGap={28} />
                <YAxis domain={[0, 100]} tick={{ fontSize: 11, fill: "var(--muted)" }} width={34} />
                <Tooltip contentStyle={{ fontSize: 12, background: "var(--surface)", border: "1px solid var(--border)" }} />
                <Legend wrapperStyle={{ fontSize: 11 }} />
                <Area type="monotone" dataKey="cpu_percent" name="CPU %" stroke="var(--accent)" fill="var(--accent)" fillOpacity={0.25} />
                <Area type="monotone" dataKey="memory_percent" name="Memory %" stroke="#8b7cf6" fill="#8b7cf6" fillOpacity={0.2} />
              </AreaChart>
            </ResponsiveContainer>
          ) : <div className="cs-empty">No samples yet.</div>}
        </section>
        <section className="cs-card">
          <h2>Latency & interfaces up</h2>
          {series.length ? (
            <ResponsiveContainer width="100%" height={200}>
              <LineChart data={series} margin={{ left: 0, right: 8, top: 8 }}>
                <CartesianGrid stroke="var(--border)" vertical={false} />
                <XAxis dataKey="t" tick={{ fontSize: 11, fill: "var(--muted)" }} minTickGap={28} />
                <YAxis yAxisId="l" tick={{ fontSize: 11, fill: "var(--muted)" }} width={34} />
                <YAxis yAxisId="r" orientation="right" tick={{ fontSize: 11, fill: "var(--muted)" }} width={28} allowDecimals={false} />
                <Tooltip contentStyle={{ fontSize: 12, background: "var(--surface)", border: "1px solid var(--border)" }} />
                <Legend wrapperStyle={{ fontSize: 11 }} />
                <Line yAxisId="l" type="monotone" dataKey="latency_ms" name="SNMP latency (ms)" stroke="var(--warning)" dot={false} />
                <Line yAxisId="r" type="stepAfter" dataKey="if_down" name="Interfaces down" stroke="var(--danger)" dot={false} />
              </LineChart>
            </ResponsiveContainer>
          ) : <div className="cs-empty">No samples yet.</div>}
        </section>
      </div>

      <section className="cs-card">
        <h2>Interfaces (latest poll)</h2>
        {metrics?.interfaces?.length ? (
          <div className="cs-table-wrap">
            <table className="cs-table">
              <thead><tr><th>Interface</th><th>State</th><th>Speed</th><th>In</th><th>Out</th><th>Errors/s</th></tr></thead>
              <tbody>
                {metrics.interfaces.map((i) => (
                  <tr key={i.index}>
                    <td><strong>{i.name}</strong></td>
                    <td><span className={`cs-badge ${i.oper === "up" ? "cs-badge-success" : "cs-badge-danger"}`}>{i.oper}</span></td>
                    <td className="cs-sub">{fmtBps(i.speed_bps)}</td>
                    <td>{fmtBps(i.in_bps)}</td><td>{fmtBps(i.out_bps)}</td>
                    <td>{(i.in_errors_s || 0) + (i.out_errors_s || 0) > 0
                      ? <span className="xdr-deny">{((i.in_errors_s || 0) + (i.out_errors_s || 0)).toFixed(1)}</span> : "0"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : <div className="cs-empty">No interface data yet.</div>}
      </section>

      <section className="cs-card">
        <h2>Configuration snapshots</h2>
        {configs.length ? (
          <>
            <div className="cs-table-wrap">
              <table className="cs-table">
                <thead><tr><th>Taken</th><th>Size</th><th>Hash</th><th>Trigger</th><th /></tr></thead>
                <tbody>
                  {configs.map((c2, i) => (
                    <tr key={c2.id}>
                      <td>{formatDateTime(c2.taken_at, { seconds: false })}</td>
                      <td className="cs-sub">{c2.size_bytes} B</td>
                      <td><code>{c2.sha256.slice(0, 12)}</code></td>
                      <td className="cs-sub">{c2.trigger}{c2.taken_by ? ` · ${c2.taken_by}` : ""}</td>
                      <td>{i + 1 < configs.length &&
                        <button type="button" className="cs-btn" onClick={() => showDiff(configs[i + 1].id, c2.id)}>Diff vs previous</button>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {diff && (
              <div className="nm-diff">
                <div className="cs-row"><strong>+{diff.added} / −{diff.removed} lines</strong>
                  <button type="button" className="cs-btn" onClick={() => setDiff(null)}>Close diff</button></div>
                <pre className="cs-pre nm-diff-pre">{diff.diff.split("\n").map((l, i) => (
                  <span key={i} className={l.startsWith("+") ? "nm-add" : l.startsWith("-") ? "nm-del" : l.startsWith("@@") ? "nm-hunk" : ""}>{l + "\n"}</span>
                ))}</pre>
              </div>
            )}
          </>
        ) : <div className="cs-empty">{device.ssh_enabled ? "No snapshots yet — use “Backup config”." : "Enable SSH on this device to back up its configuration."}</div>}
      </section>
    </div>
  );
}

/* ── page ────────────────────────────────────────────────────────────────── */

export default function NetmonPage() {
  const [data, setData] = useState(null);
  // the open device and its window are in the address: Back returns to the
  // list, reload keeps the device open
  const [view, setView] = useUrlFilters({ device: 0, hours: 24 });
  const [drawer, setDrawer] = useState(null);
  const [error, setError] = useState(null);

  const load = useCallback(() => {
    api.get("/netmon/devices", { skipGlobalLoader: true })
      .then((r) => setData(r.data?.data)).catch((e) => setError(e?.response?.data?.detail || e.message));
  }, []);
  useEffect(() => { load(); const t = setInterval(load, 60_000); return () => clearInterval(t); }, [load]);

  const devices = data?.devices || [];
  const selected = view.device ? devices.find((d) => d.id === view.device) : null;
  const setSelected = (d) => setView({ device: d ? d.id : 0 });
  if (selected) {
    return <DeviceDetail device={selected} hours={view.hours} setHours={(h) => setView({ hours: h }, { replace: true })}
      onBack={() => { setView({ device: 0, hours: 24 }); load(); }} />;
  }
  return (
    <div className="cs-page">
      <header className="cs-head">
        <div>
          <h1>Network devices</h1>
          <p className="cs-lede">Routers and switches monitored over SNMP, with configuration backup and change diffs over SSH.
            {data && !data.snmp_available && " SNMP library missing on the server — polling is off."}</p>
        </div>
        <div className="cs-filters">
          <button type="button" className="cs-btn" onClick={load}><LuRefreshCw aria-hidden="true" /> Refresh</button>
          <button type="button" className="cs-btn cs-btn-primary" onClick={() => setDrawer({})}><LuPlus aria-hidden="true" /> Add device</button>
        </div>
      </header>
      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      {devices.length ? (
        <div className="cs-table-wrap">
          <table className="cs-table">
            <thead><tr><th>Device</th><th>Status</th><th>CPU</th><th>Memory</th><th>Latency</th><th>Interfaces</th><th>Uptime</th><th /></tr></thead>
            <tbody>
              {devices.map((d) => (
                <tr key={d.id}>
                  <td><strong>{d.name}</strong><div className="cs-sub">{d.host} · {d.vendor}{d.site ? ` · ${d.site}` : ""}</div></td>
                  <td><span className={`cs-badge ${d.status === "up" ? "cs-badge-success" : d.status === "degraded" ? "cs-badge-warning" : d.status === "down" ? "cs-badge-danger" : ""}`}>{d.status}</span>
                    {d.last_error && <div className="cs-sub">{d.last_error.slice(0, 60)}</div>}</td>
                  <td>{d.latest?.cpu_percent != null ? `${Math.round(d.latest.cpu_percent)}%` : "—"}</td>
                  <td>{d.latest?.memory_percent != null ? `${Math.round(d.latest.memory_percent)}%` : "—"}</td>
                  <td>{d.latest?.latency_ms != null ? `${d.latest.latency_ms} ms` : "—"}</td>
                  <td>{d.latest?.if_up != null ? <>{d.latest.if_up} up{d.latest.if_down ? <span className="xdr-deny"> · {d.latest.if_down} down</span> : null}</> : "—"}</td>
                  <td className="cs-sub">{uptime(d.uptime_seconds)}</td>
                  <td style={{ whiteSpace: "nowrap" }}>
                    <button type="button" className="cs-btn" onClick={() => setSelected(d)}>Open</button>{" "}
                    <button type="button" className="cs-btn" onClick={() => setDrawer(d)}>Edit</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : <div className="cs-empty">No devices yet — add a router or switch with its SNMP details.</div>}
      {drawer !== null && <DeviceDrawer editing={drawer.id ? drawer : null} onClose={() => setDrawer(null)}
                                        onSaved={() => { setDrawer(null); load(); }} />}
    </div>
  );
}
