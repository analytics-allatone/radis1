/* Remote access (v9.1.x) — the "Remote access" tab of /app/vpn: RADIS as the OpenVPN / WireGuard SERVER
   that branch offices, laptops, admins and agents connect into. Server card (state, listen, peers, ip_forward /
   NAT facts, port warning, last error + fix) with Configure / Start / Stop; profiles table (add, get the file ONCE
   — download + QR for WireGuard —, rename, revoke with in-page confirm, delete revoked); event log. Keys are never
   shown except inside that one hand-out. Selection / drawers are local; the tab itself is in the URL (?tab=remote). */
import React, { useCallback, useEffect, useRef, useState } from "react";
import { QRCodeSVG } from "qrcode.react";
import { LuServer, LuPlus, LuPencil, LuTrash2, LuPlay, LuSquare, LuDownload, LuQrCode, LuBan, LuSettings, LuUsers, LuCopy } from "react-icons/lu";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import { Confirm, err } from "../Cloud/CloudPage";
import { ago, bytes } from "./VpnPage";

const Q = { skipGlobalLoader: true };
const when = (iso) => (iso ? new Date(iso).toLocaleString() : "—");
const lines = (s) => String(s || "").split(/[\n,]/).map((x) => x.trim()).filter(Boolean);
const PROTOCOLS = [["openvpn", "OpenVPN (UDP 1194, .ovpn profiles — Windows/Linux/macOS clients, OpenVPN Connect)"],
  ["wireguard", "WireGuard (UDP 51820, .conf profiles + QR for the mobile apps)"]];
const DEFAULTS = { openvpn: { port: 1194, subnet: "10.88.0.0/24" }, wireguard: { port: 51820, subnet: "10.89.0.0/24" } };
const KINDS = [["user", "User — a laptop, phone or admin workstation"], ["site", "Site — a branch router / gateway"], ["agent", "Agent — an endpoint agent (normally created from the Installation page)"]];

export function ServerPill({ state, enabled }) {
  const cls = state === "running" ? "wo-ok" : state === "starting" ? "wo-warn" : state === "error" ? "wo-bad" : "";
  return <span className={`wo-pill ${cls}`}>{state === "stopped" && enabled ? "down" : state || "stopped"}</span>;
}

export function saveTextFile(name, text) {
  try {
    const blob = new Blob([text], { type: "text/plain" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
    return true;
  } catch (e) { return false; }
}

/* ── configuration drawer ─────────────────────────────────────────────── */
function ServerEditor({ server, onSaved, onClose }) {
  const [f, setF] = useState({ protocol: server.configured ? server.protocol : "wireguard", port: server.configured ? server.port : (server.published_port || 51820), subnet: server.subnet || "10.88.0.0/24",
    public_endpoint: server.public_endpoint || "", push_routes: (server.push_routes || []).join("\n"), dns: (server.dns || []).join(", "),
    full_access: !!server.full_access });
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const set = (k) => (e) => setF({ ...f, [k]: e.target.type === "checkbox" ? e.target.checked : e.target.value });
  const setProto = (e) => {
    const p = e.target.value;
    const d = DEFAULTS[p];
    const old = DEFAULTS[f.protocol];
    setF({ ...f, protocol: p, port: Number(f.port) === old.port ? d.port : f.port, subnet: f.subnet === old.subnet ? d.subnet : f.subnet });
  };
  const save = async (e) => {
    e.preventDefault(); setBusy(true); setError(null);
    const body = { protocol: f.protocol, port: Number(f.port), subnet: f.subnet.trim(), public_endpoint: f.public_endpoint.trim(),
      push_routes: lines(f.push_routes), dns: lines(f.dns), full_access: !!f.full_access };
    try { const r = await api.put("/vpn/server", body, Q); onSaved(r.data?.data, r.data?.message); }
    catch (x) { setError(err(x)); setBusy(false); }
  };
  return (
    <Drawer className="wo-drawer" label="Configure the remote-access server" onClose={onClose} closeOnScrim={false} width="xl">
      <form className="wo-form" onSubmit={save} aria-label="Remote-access server configuration">
        <h2><LuSettings aria-hidden="true" /> Remote-access server</h2>
        <p className="wo-hint">Remote machines connect <b>into</b> RADIS and reach the console (port 8000), the MQTT broker (1883/8883) and the syslog port (514)
          at the server's tunnel address. The CA / server keys are generated on the first Save and stored encrypted; they are never shown.</p>
        {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
        <div className="cs-field"><label htmlFor="rs-proto">Protocol</label>
          <select id="rs-proto" value={f.protocol} onChange={setProto}>{PROTOCOLS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select>
          <span className="wo-hint">Switching the protocol needs every active profile revoked first — clients of one protocol cannot use the other.</span></div>
        <div className="wo-grid2">
          <div className="cs-field"><label htmlFor="rs-ep">Public endpoint (IP or DNS name clients connect to)</label>
            <input id="rs-ep" required className="wo-mono" value={f.public_endpoint} onChange={set("public_endpoint")} placeholder="vpn.example.com or 203.0.113.9" /></div>
          <div className="cs-field"><label htmlFor="rs-port">UDP port</label>
            <input id="rs-port" type="number" min="1" max="65535" required value={f.port} onChange={set("port")} />
            <span className="wo-hint">Published by docker-compose as VPN_SERVER_PORT in .env (51820 when it is not set). To use another port, change it in .env on the RADIS server and run <code>bash update.sh --enable-vpn</code>.</span></div>
          <div className="cs-field"><label htmlFor="rs-subnet">Client subnet (CIDR, private; the server takes the first address)</label>
            <input id="rs-subnet" required className="wo-mono" value={f.subnet} onChange={set("subnet")} placeholder="10.88.0.0/24" /></div>
          <div className="cs-field"><label htmlFor="rs-dns">DNS servers pushed to clients (optional, comma-separated)</label>
            <input id="rs-dns" className="wo-mono" value={f.dns} onChange={set("dns")} placeholder="10.88.0.1" /></div>
        </div>
        <div className="cs-field"><label htmlFor="rs-routes">Extra networks routed through the tunnel (one per line, CIDR — optional)</label>
          <textarea id="rs-routes" rows={3} className="cl-mono-area" value={f.push_routes} onChange={set("push_routes")} placeholder={"172.18.0.0/16 (the Docker network)\n10.10.0.0/16"} spellCheck={false} />
          <span className="wo-hint">The client subnet itself is always routed. Without "full access" below, forwarding beyond RADIS's own ports is blocked anyway.</span></div>
        <label className="wo-check"><input type="checkbox" checked={!!f.full_access} onChange={set("full_access")} />
          Full access: let tunnel clients reach everything behind RADIS (the Docker network, pushed networks, other clients). Off = console, MQTT and syslog only.</label>
        <div className="wo-actions">
          <button type="submit" className="cs-btn cs-btn-primary" disabled={busy}>Save</button>
          <button type="button" className="cs-btn" onClick={onClose}>Cancel</button>
        </div>
      </form>
    </Drawer>
  );
}

/* ── add / rename profile ─────────────────────────────────────────────── */
function ProfileEditor({ profile, onSaved, onClose }) {
  const edit = !!profile;
  const [f, setF] = useState({ name: profile?.name || "", kind: profile?.kind || "user" });
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const save = async (e) => {
    e.preventDefault(); setBusy(true); setError(null);
    try {
      const r = edit ? await api.patch(`/vpn/server/profiles/${profile.id}`, { name: f.name.trim() }, Q)
        : await api.post("/vpn/server/profiles", { name: f.name.trim(), kind: f.kind }, Q);
      onSaved(r.data?.data, r.data?.message);
    } catch (x) { setError(err(x)); setBusy(false); }
  };
  return (
    <Drawer className="wo-drawer" label={edit ? `Rename ${profile.name}` : "Add profile"} onClose={onClose} closeOnScrim={false}>
      <form className="wo-form" onSubmit={save} aria-label={edit ? "Rename profile" : "Add profile"}>
        <h2><LuUsers aria-hidden="true" /> {edit ? `Rename ${profile.name}` : "Add a profile"}</h2>
        {!edit && <p className="wo-hint">A profile is one client: it gets a fixed tunnel address and its own key / certificate. The file can be handed out <b>once</b> — download it right after saving.</p>}
        {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
        <div className="cs-field"><label htmlFor="rp-name">Name</label>
          <input id="rp-name" required maxLength={120} value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="HQ laptop (Ravi), Branch Pune router …" /></div>
        {!edit && (
          <div className="cs-field"><label htmlFor="rp-kind">Kind</label>
            <select id="rp-kind" value={f.kind} onChange={(e) => setF({ ...f, kind: e.target.value })}>{KINDS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select></div>)}
        <div className="wo-actions">
          <button type="submit" className="cs-btn cs-btn-primary" disabled={busy}>{edit ? "Save" : "Add profile"}</button>
          <button type="button" className="cs-btn" onClick={onClose}>Cancel</button>
        </div>
      </form>
    </Drawer>
  );
}

/* ── the one-time hand-out (download + QR) ────────────────────────────── */
export function Handout({ profile, filename, text, onClose }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => { try { await navigator.clipboard.writeText(text); setCopied(true); } catch (e) { setCopied(false); } };
  return (
    <Drawer className="wo-drawer" label={`Profile ${profile.name}`} onClose={onClose} closeOnScrim={false} width="xl">
      <div className="wo-form" role="region" aria-label="Profile hand-out">
        <h2><LuDownload aria-hidden="true" /> {profile.name} — {filename}</h2>
        <div className="cs-msg cs-msg-err" role="alert">Shown <b>once</b>: the key inside this file has been erased from the server. Save it now; if it is lost, revoke the profile and add a new one.</div>
        <div className="wo-actions">
          <button type="button" className="cs-btn cs-btn-primary" onClick={() => saveTextFile(filename, text)}><LuDownload aria-hidden="true" /> Download {filename}</button>
          <button type="button" className="cs-btn" onClick={copy}><LuCopy aria-hidden="true" /> {copied ? "Copied" : "Copy text"}</button>
        </div>
        {profile.protocol === "wireguard" && (
          <div className="vp-qr" role="img" aria-label="WireGuard profile as a QR code">
            <QRCodeSVG value={text} size={256} level="M" includeMargin />
            <p className="cs-sub">WireGuard app (iOS / Android) → + → Create from QR code.</p>
          </div>)}
        <textarea className="cl-mono-area vp-handout" readOnly value={text} rows={12} aria-label="Profile text" spellCheck={false} />
        <p className="cs-sub">{profile.protocol === "openvpn"
          ? "Import the .ovpn in OpenVPN Connect (Windows / macOS / phones) or copy it to /etc/openvpn/client/guardlynx.conf and `systemctl enable --now openvpn-client@guardlynx` on Linux."
          : "Windows / macOS WireGuard app → Import tunnel from file; Linux: /etc/wireguard/guardlynx.conf and `systemctl enable --now wg-quick@guardlynx`."}</p>
        <div className="wo-actions"><button type="button" className="cs-btn" onClick={onClose}>Close</button></div>
      </div>
    </Drawer>
  );
}

/* ── server card ───────────────────────────────────────────────────────── */
function ServerCard({ server, sidecar, summary, onConfigure, onAct, busy }) {
  const st = server.last_status || {};
  const running = server.state === "running" || server.state === "starting";
  return (
    <section className={`cs-card vp-sidecar ${server.state === "running" ? "ok" : server.state === "error" ? "bad" : ""}`} aria-labelledby="rs-srv">
      <div className="cs-row">
        <h2 id="rs-srv"><LuServer aria-hidden="true" /> Remote-access server <ServerPill state={server.state} enabled={server.enabled} /></h2>
        <div className="wo-actions">
          <button type="button" className="cs-btn" onClick={onConfigure}><LuSettings aria-hidden="true" /> Configure</button>
          {running
            ? <button type="button" className="cs-btn cs-btn-danger" onClick={() => onAct("stop")} disabled={busy === "stop"}><LuSquare aria-hidden="true" /> Stop</button>
            : <button type="button" className="cs-btn cs-btn-primary" onClick={() => onAct("quick-start")} disabled={busy === "quick-start" || sidecar?.reachable === false}>
              <LuPlay aria-hidden="true" /> {busy === "quick-start" ? "Starting..." : "Start VPN server"}</button>}
        </div>
      </div>
      {!server.configured && (
        <div className="cs-empty cl-howto">
          <b>Not started yet.</b> <b>Start VPN server</b> sets it up and starts it in one step: WireGuard on UDP {server.published_port || 51820},
          clients in 10.88.0.0/24, reached at the address you opened this console with
          {typeof window !== "undefined" && window.location?.hostname ? <> (<span className="wo-mono">{window.location.hostname}</span>)</> : null}.
          It stays on: RADIS brings it back after a restart or an update until you press Stop.
          Use <b>Configure</b> first if you want OpenVPN, another port, another network or another public address.
          <p className="cs-sub">One thing RADIS cannot do for you: the cloud firewall. Allow UDP {server.published_port || 51820} to this server
            (Oracle Cloud: an ingress rule in the subnet's security list or the network security group).</p>
        </div>)}
      {server.configured && (
        <div className="vp-facts">
          <span><b>Protocol</b> {server.protocol_label} · udp/{server.port}</span>
          <span><b>Endpoint</b> <span className="wo-mono">{server.public_endpoint}:{server.port}</span></span>
          <span><b>Subnet</b> <span className="wo-mono">{server.subnet}</span> · server <span className="wo-mono">{server.server_ip}</span></span>
          <span><b>Access</b> {server.full_access ? "full (Docker network, pushed routes, clients)" : "console 8000, MQTT 1883/8883, syslog 514 only"}</span>
          <span><b>Routes</b> {(server.push_routes || []).join(", ") || "subnet only"}{server.dns?.length ? ` · DNS ${server.dns.join(", ")}` : ""}</span>
          <span><b>Peers</b> {summary?.connected ?? 0} connected of {summary?.profiles ?? 0}</span>
          <span><b>Since</b> {server.state_since ? `${when(server.state_since)} (${ago(server.state_since)} ago)` : "—"}</span>
          <span><b>Forwarding</b> {st.ip_forward === true ? "ip_forward on" : st.ip_forward === false ? "ip_forward OFF" : "—"}{st.firewall?.mqtt_forward?.ports?.length ? ` · MQTT → ${st.firewall.mqtt_forward.ip}` : st.firewall?.mqtt_forward ? " · MQTT local" : ""}{st.firewall_error ? " · firewall rules FAILED" : st.firewall ? ` · ${st.firewall.rules} rules` : ""}</span>
          <span><b>CA</b> {server.summary?.ca_fingerprint ? `${server.summary.ca_fingerprint.slice(0, 16)}… (until ${server.summary.ca_not_after?.slice(0, 10)})` : server.summary?.server_public_key ? `WireGuard key ${server.summary.server_key_fingerprint}` : "—"}</span>
        </div>)}
      {server.port_warning && <div className="cs-msg cs-msg-warn" role="note">{server.port_warning}</div>}
      {server.last_error && (
        <div className="cs-msg cs-msg-err vp-err" role="alert"><b>Last error:</b> {server.last_error}
          {server.last_fix && <div className="vp-fix"><b>What to do:</b> {server.last_fix}</div>}</div>)}
      {sidecar?.reachable === false && (
        <p className="cs-sub">The VPN container is not running, so the server cannot start. Every update starts it; for now run this once on the RADIS server
          (bash, in the RADIS folder): <code>bash update.sh --enable-vpn</code></p>)}
    </section>
  );
}

/* ── the tab ───────────────────────────────────────────────────────────── */
export default function RemoteAccessTab() {
  const [data, setData] = useState(null);
  const [events, setEvents] = useState(null);
  const [error, setError] = useState(null);
  const [msg, setMsg] = useState(null);
  const [drawer, setDrawer] = useState(null);
  const [confirm, setConfirm] = useState(null);
  const [busy, setBusy] = useState(null);
  const [handout, setHandout] = useState(null);
  const timer = useRef(null);

  const load = useCallback(async () => {
    try {
      const r = await api.get("/vpn/server", Q); setData(r.data?.data); setError((e) => (e && e.startsWith("Only an admin") ? e : null));
      const ev = await api.get("/vpn/server/events?limit=60", Q); setEvents(ev.data?.data || []);
    } catch (e) { setError(e?.response?.status === 403 ? "Only an admin can manage the remote-access VPN server." : err(e)); }
  }, []);
  useEffect(() => { load(); timer.current = setInterval(load, 10000); return () => clearInterval(timer.current); }, [load]);

  const server = data?.server;
  const profiles = data?.profiles || [];
  const done = (_saved, m) => { setDrawer(null); setMsg(m || "saved"); setError(null); load(); };
  const act = async (what) => {
    setBusy(what); setMsg(null); setError(null);
    try { const r = await api.post(`/vpn/server/${what}`, {}, Q); setMsg(r.data?.message); await load(); }
    catch (e) { setError(err(e)); } finally { setBusy(null); }
  };
  const getFile = async (p) => {
    setBusy(`dl:${p.id}`); setMsg(null); setError(null);
    try {
      const r = await api.get(`/vpn/server/profiles/${p.id}/download`, { ...Q, responseType: "text", transformResponse: [(d) => d] });
      const text = typeof r.data === "string" ? r.data : String(r.data);
      const filename = r.headers?.["x-profile-filename"] || p.filename;
      setHandout({ profile: p, filename, text });
      load();
    } catch (e) { setError(`${p.name}: ${err(e)}`); } finally { setBusy(null); }
  };
  const revoke = (p) => setConfirm({ text: `Revoke ${p.name}? Its certificate / key stops working at once (a connected client is disconnected) and cannot be restored.`,
    action: "Revoke", run: async () => {
      setConfirm(null);
      try { const r = await api.post(`/vpn/server/profiles/${p.id}/revoke`, {}, Q); setMsg(r.data?.message); setError(null); load(); } catch (e) { setError(err(e)); }
    } });
  const remove = (p) => setConfirm({ text: `Delete the revoked profile ${p.name} and its events?`, action: "Delete", run: async () => {
    setConfirm(null);
    try { await api.delete(`/vpn/server/profiles/${p.id}`, Q); setMsg(`${p.name} deleted`); setError(null); load(); } catch (e) { setError(err(e)); }
  } });

  return (
    <div className="vp-tab" role="tabpanel" id="vpn-panel-remote" aria-labelledby="vpn-tab-remote">
      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
      {confirm && <Confirm text={confirm.text} action={confirm.action} onYes={confirm.run} onNo={() => setConfirm(null)} />}

      {server && <ServerCard server={server} sidecar={data.sidecar} summary={data.summary} onConfigure={() => setDrawer({ kind: "configure" })} onAct={act} busy={busy} />}

      {server && (
        <section className="cs-card" aria-labelledby="rs-prof">
          <div className="cs-row">
            <h2 id="rs-prof"><LuUsers aria-hidden="true" /> Profiles</h2>
            <button type="button" className="cs-btn cs-btn-primary" onClick={() => setDrawer({ kind: "add" })} disabled={!server.configured}><LuPlus aria-hidden="true" /> Add profile</button>
          </div>
          {profiles.length === 0 && (
            <p className="cs-sub">{server.configured ? "No profile yet. Add one per laptop / phone / site, or generate an agent install command with \"Enroll through VPN\" on the Installation page."
              : "Start the VPN server first."}</p>)}
          {profiles.length > 0 && (
            <div className="cs-table-wrap">
              <table className="cs-table">
                <thead><tr><th>Profile</th><th>Tunnel address</th><th>Identity</th><th>Status</th><th>File</th><th aria-label="actions" /></tr></thead>
                <tbody>{profiles.map((p) => (
                  <tr key={p.id} className={p.revoked_at ? "vp-revoked" : ""}>
                    <td><b>{p.name}</b><div className="cs-sub">{p.kind}{p.agent_name ? ` · agent ${p.agent_name}` : ""} · {p.protocol_label} · by {p.created_by || "?"}</div></td>
                    <td className="wo-mono">{p.assigned_ip}</td>
                    <td className="wo-mono wo-wrap vp-ident">{p.cn ? `${p.cn} (serial ${p.cert_serial})` : p.public_key ? `${p.public_key.slice(0, 12)}…` : "—"}
                      {p.cert_not_after ? <div className="cs-sub">cert until {p.cert_not_after.slice(0, 10)}</div> : null}</td>
                    <td><span className={`wo-pill ${p.connected ? "wo-ok" : p.revoked_at ? "wo-bad" : ""}`}>{p.status}</span>
                      {p.connected && <div className="cs-sub">{p.endpoint || "?"} · in {bytes(p.rx_bytes)} · out {bytes(p.tx_bytes)}{p.handshake_age_s != null ? ` · handshake ${p.handshake_age_s}s ago` : ""}</div>}
                      {!p.connected && p.last_handshake && !p.revoked_at && <div className="cs-sub">last seen {ago(p.last_handshake)} ago from {p.endpoint || "?"}</div>}
                      {p.revoked_at && <div className="cs-sub">revoked {when(p.revoked_at)} by {p.revoked_by}</div>}</td>
                    <td>{p.downloadable ? <span className="cs-sub">not handed out yet</span> : p.downloaded_at ? <span className="cs-sub">handed out {when(p.downloaded_at)}<br />to {p.downloaded_by}</span> : <span className="cs-sub">—</span>}</td>
                    <td><div className="wo-actions">
                      {p.downloadable && <button type="button" className="cs-btn cs-btn-primary" onClick={() => getFile(p)} disabled={busy === `dl:${p.id}`}>
                        {p.protocol === "wireguard" ? <LuQrCode aria-hidden="true" /> : <LuDownload aria-hidden="true" />} Get file</button>}
                      {!p.revoked_at && <button type="button" className="cs-btn" onClick={() => setDrawer({ kind: "rename", profile: p })}><LuPencil aria-hidden="true" /> Rename</button>}
                      {!p.revoked_at && <button type="button" className="cs-btn cs-btn-danger" onClick={() => revoke(p)}><LuBan aria-hidden="true" /> Revoke</button>}
                      {p.revoked_at && <button type="button" className="cs-btn cs-btn-danger" onClick={() => remove(p)}><LuTrash2 aria-hidden="true" /> Delete</button>}
                    </div></td>
                  </tr>))}</tbody>
              </table>
            </div>)}
        </section>)}

      {server && (
        <section className="cs-card" aria-labelledby="rs-ev">
          <h2 id="rs-ev">Event log</h2>
          {events && events.length === 0 && <p className="cs-sub">No events yet.</p>}
          {events && events.length > 0 && (
            <ul className="cl-timeline vp-log">
              {events.map((e) => <li key={e.id} className={e.level === "error" ? "bad" : ""}><time dateTime={e.ts}>{when(e.ts)}</time>
                <span><b>{e.event}</b> {e.detail}{e.actor && e.actor !== "system" ? <span className="cs-sub"> · {e.actor}</span> : null}</span></li>)}
            </ul>)}
        </section>)}

      {drawer?.kind === "configure" && <ServerEditor server={server} onSaved={done} onClose={() => setDrawer(null)} />}
      {drawer?.kind === "add" && <ProfileEditor onSaved={async (p, m) => { done(p, m); if (p?.id && p.downloadable) await getFile(p); }} onClose={() => setDrawer(null)} />}
      {drawer?.kind === "rename" && <ProfileEditor profile={drawer.profile} onSaved={done} onClose={() => setDrawer(null)} />}
      {handout && <Handout profile={handout.profile} filename={handout.filename} text={handout.text} onClose={() => setHandout(null)} />}
    </div>
  );
}
