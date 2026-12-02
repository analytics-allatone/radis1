/* VPN (v9.1) — /app/vpn, admin only. Two tabs (?tab=site | remote):
   Site-to-site: the RADIS server joins the customer's VPN as a client (WireGuard / OpenVPN / IPsec IKEv2)
   through the sentinel-vpn sidecar so it reaches databases, servers and devices inside the LAN. Configuration by
   paste, file or fields; routes (LAN networks through the tunnel), optional DNS, auto-connect; Connect /
   Disconnect / Test; live status (up since, handshake age, bytes, endpoint, assigned IP, last error + fix)
   and the event log. Secrets are sent once and never shown again. The selected connection is in the URL.
   Remote access (v9.1.x, RemoteAccessTab.js): RADIS itself as the OpenVPN / WireGuard server. */
import React, { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { LuShieldCheck, LuPlus, LuPencil, LuTrash2, LuPlugZap, LuUnplug, LuRadar, LuRefreshCw, LuNetwork } from "react-icons/lu";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import useUrlFilters from "../hooks/useUrlFilters";
import { Confirm, PasteOrFile, err } from "../Cloud/CloudPage";
import "../Console/Console.css";
import "../Waf/WafOps.css";
import "../Waf/WafOpsViews.css";
import "../Cloud/Cloud.css";
import RemoteAccessTab from "./RemoteAccessTab";
import { ago, bytes } from "./format";
import "./Vpn.css";

export { ago, bytes };
const Q = { skipGlobalLoader: true };
const when = (iso) => (iso ? new Date(iso).toLocaleString() : "—");
const TABS = [["site", "Site-to-site"], ["remote", "Remote access"]];
const KINDS = [["wireguard", "WireGuard"], ["openvpn", "OpenVPN"], ["ipsec", "IPsec IKEv2"]];
const lines = (s) => String(s || "").split(/[\n,]/).map((x) => x.trim()).filter(Boolean);

export function StatePill({ state, desired }) {
  const cls = state === "connected" ? "wo-ok" : state === "connecting" ? "wo-warn" : state === "error" ? "wo-bad" : "";
  const label = state === "disconnected" && desired === "up" ? "down" : state || "unknown";
  return <span className={`wo-pill ${cls}`}>{label}</span>;
}

/* ── editor ──────────────────────────────────────────────────────────────── */
const EMPTY = { name: "", kind: "wireguard", config_text: "", username: "", password: "", routes: "", dns: "", auto_connect: true,
  wg_mode: "file", fields: { private_key: "", address: "", peer_public_key: "", preshared_key: "", endpoint: "", persistent_keepalive: "25", mtu: "",
    remote_gateway: "", auth: "psk", psk: "", local_id: "", remote_id: "", client_cert: "", client_key: "", ca_cert: "",
    ike_proposal: "", esp_proposal: "", local_ts: "", virtual_ip: true } };

function ConnectionEditor({ conn, onSaved, onClose }) {
  const edit = !!conn;
  const sum = conn?.config_summary || {};
  const [f, setF] = useState(edit ? { ...EMPTY, name: conn.name, kind: conn.kind, routes: (conn.routes || []).join("\n"), dns: (conn.dns || []).join(", "),
    auto_connect: conn.auto_connect, wg_mode: conn.kind === "wireguard" ? "fields" : "file",
    fields: { ...EMPTY.fields, address: sum.address || "", endpoint: sum.endpoint || "", persistent_keepalive: sum.keepalive ?? "25", mtu: sum.mtu || "",
      remote_gateway: conn.kind === "ipsec" ? (sum.endpoint || "").replace(/:500\/4500$/, "") : "", auth: sum.auth === "certificate" ? "cert" : "psk",
      local_id: sum.local_id || "", remote_id: sum.remote_id || "", ike_proposal: sum.ike || "", esp_proposal: sum.esp || "",
      local_ts: sum.local_ts && sum.local_ts !== "virtual IP" ? sum.local_ts : "", virtual_ip: sum.local_ts === "virtual IP" || !sum.local_ts },
    username: sum.username || "" } : EMPTY);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const set = (k) => (e) => setF({ ...f, [k]: typeof e === "string" ? e : e.target.type === "checkbox" ? e.target.checked : e.target.value });
  const setFld = (k) => (e) => setF({ ...f, fields: { ...f.fields, [k]: typeof e === "string" ? e : e.target.type === "checkbox" ? e.target.checked : e.target.value } });
  const wgFields = f.kind === "wireguard" && f.wg_mode === "fields";

  const save = async (e) => {
    e.preventDefault(); setBusy(true); setError(null);
    const body = { name: f.name.trim(), routes: lines(f.routes), dns: lines(f.dns), auto_connect: !!f.auto_connect };
    if (!edit) body.kind = f.kind;
    if (f.kind === "openvpn") {
      if (f.config_text.trim() || !edit) body.config_text = f.config_text;
      if (f.username.trim() || !edit) body.username = f.username.trim() || null;
      if (f.password) body.password = f.password;
    } else if (f.kind === "wireguard") {
      if (wgFields) {
        const fl = f.fields;
        body.fields = { private_key: fl.private_key, address: fl.address, peer_public_key: fl.peer_public_key, preshared_key: fl.preshared_key,
          endpoint: fl.endpoint, persistent_keepalive: fl.persistent_keepalive, mtu: fl.mtu };
        if (edit) Object.keys(body.fields).forEach((k) => { if (body.fields[k] === "" || body.fields[k] == null) delete body.fields[k]; });
      } else if (f.config_text.trim() || !edit) body.config_text = f.config_text;
    } else {
      const fl = f.fields;
      body.fields = { remote_gateway: fl.remote_gateway, auth: fl.auth, psk: fl.psk, local_id: fl.local_id, remote_id: fl.remote_id,
        client_cert: fl.client_cert, client_key: fl.client_key, ca_cert: fl.ca_cert, ike_proposal: fl.ike_proposal, esp_proposal: fl.esp_proposal,
        local_ts: fl.local_ts, virtual_ip: !!fl.virtual_ip };
      Object.keys(body.fields).forEach((k) => { if (body.fields[k] === "" || body.fields[k] == null) delete body.fields[k]; });
      if (!edit) body.fields.auth = fl.auth;
    }
    try {
      const r = edit ? await api.patch(`/vpn/connections/${conn.id}`, body, Q) : await api.post("/vpn/connections", body, Q);
      onSaved(r.data?.data, r.data?.message);
    } catch (x) { setError(err(x)); setBusy(false); }
  };

  return (
    <Drawer className="wo-drawer" label={edit ? `Edit ${conn.name}` : "Add VPN connection"} onClose={onClose} closeOnScrim={false} width="xl">
      <form className="wo-form" onSubmit={save} aria-label="VPN connection">
        <h2><LuNetwork aria-hidden="true" /> {edit ? `Edit ${conn.name}` : "Add a VPN connection"}</h2>
        <p className="wo-hint">RADIS connects as a <b>client</b> of your VPN gateway. Create a peer / client account for it on the gateway, export the
          configuration and paste it here. Keys and passwords are stored encrypted and never shown again{edit ? " — leave them empty to keep the stored ones" : ""}.</p>
        {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
        <div className="wo-grid2">
          <div className="cs-field"><label htmlFor="vc-name">Name</label>
            <input id="vc-name" required maxLength={120} value={f.name} onChange={set("name")} placeholder="HQ LAN, Branch DC …" /></div>
          <div className="cs-field"><label htmlFor="vc-kind">Type</label>
            <select id="vc-kind" value={f.kind} onChange={set("kind")} disabled={edit}>
              {KINDS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select></div>
        </div>

        {f.kind === "wireguard" && (
          <>
            <div className="vp-modes" role="radiogroup" aria-label="WireGuard configuration source">
              <button type="button" className="cs-btn" role="radio" aria-checked={f.wg_mode === "file"} onClick={() => setF({ ...f, wg_mode: "file" })}>wg-quick file</button>
              <button type="button" className="cs-btn" role="radio" aria-checked={f.wg_mode === "fields"} onClick={() => setF({ ...f, wg_mode: "fields" })}>Fields</button>
            </div>
            {!wgFields && (
              <PasteOrFile id="vc-wg" label={edit ? "wg-quick file — leave empty to keep the stored configuration" : "wg-quick file (.conf)"} value={f.config_text}
                onChange={set("config_text")} accept=".conf,.txt" rows={9}
                placeholder={"[Interface]\nPrivateKey = …\nAddress = 10.200.0.2/32\n\n[Peer]\nPublicKey = …\nEndpoint = vpn.example.com:51820\nAllowedIPs = 10.10.0.0/16\nPersistentKeepalive = 25"}
                hint="The peer's AllowedIPs become the routes unless you fill Routes below. PreUp/PostUp lines are not accepted." />)}
            {wgFields && (
              <div className="wo-grid2">
                <div className="cs-field"><label htmlFor="vc-pk">Private key{edit ? " (empty = keep)" : ""}</label>
                  <input id="vc-pk" type="password" autoComplete="new-password" className="wo-mono" value={f.fields.private_key} onChange={setFld("private_key")} /></div>
                <div className="cs-field"><label htmlFor="vc-addr">Address (tunnel IP of this server)</label>
                  <input id="vc-addr" className="wo-mono" value={f.fields.address} onChange={setFld("address")} placeholder="10.200.0.2/32" /></div>
                <div className="cs-field"><label htmlFor="vc-ppk">Peer public key</label>
                  <input id="vc-ppk" className="wo-mono" value={f.fields.peer_public_key} onChange={setFld("peer_public_key")} /></div>
                <div className="cs-field"><label htmlFor="vc-ep">Endpoint (host:port)</label>
                  <input id="vc-ep" className="wo-mono" value={f.fields.endpoint} onChange={setFld("endpoint")} placeholder="vpn.example.com:51820" /></div>
                <div className="cs-field"><label htmlFor="vc-psk">Preshared key (optional{edit ? ", empty = keep" : ""})</label>
                  <input id="vc-psk" type="password" autoComplete="new-password" className="wo-mono" value={f.fields.preshared_key} onChange={setFld("preshared_key")} /></div>
                <div className="cs-field"><label htmlFor="vc-ka">Persistent keepalive (s)</label>
                  <input id="vc-ka" type="number" min="0" max="3600" value={f.fields.persistent_keepalive} onChange={setFld("persistent_keepalive")} /></div>
                <div className="cs-field"><label htmlFor="vc-mtu">MTU (optional)</label>
                  <input id="vc-mtu" type="number" min="1280" max="9000" value={f.fields.mtu} onChange={setFld("mtu")} /></div>
              </div>)}
            {edit && sum.public_key && <p className="wo-hint">This server's WireGuard public key (configure it on the peer): <code className="wo-mono">{sum.public_key}</code></p>}
          </>)}

        {f.kind === "openvpn" && (
          <>
            <PasteOrFile id="vc-ovpn" label={edit ? "OpenVPN profile — leave empty to keep the stored one" : "OpenVPN profile (.ovpn)"} value={f.config_text}
              onChange={set("config_text")} accept=".ovpn,.conf,.txt" rows={9} placeholder={"client\nremote vpn.example.com 1194\n<ca>…</ca>\n<cert>…</cert>\n<key>…</key>"}
              hint="Certificates must be inline (<ca>, <cert>, <key>, <tls-crypt>) as pfSense / OPNsense / Access Server export them. Routes pushed by the server are ignored; only the Routes below go through the tunnel." />
            <div className="wo-grid2">
              <div className="cs-field"><label htmlFor="vc-user">VPN user name (profiles with auth-user-pass)</label>
                <input id="vc-user" autoComplete="off" value={f.username} onChange={set("username")} /></div>
              <div className="cs-field"><label htmlFor="vc-pass">Password{edit ? " (empty = keep)" : ""}</label>
                <input id="vc-pass" type="password" autoComplete="new-password" value={f.password} onChange={set("password")} /></div>
            </div>
          </>)}

        {f.kind === "ipsec" && (
          <>
            <div className="wo-grid2">
              <div className="cs-field"><label htmlFor="vc-gw">Remote gateway (IP or host name)</label>
                <input id="vc-gw" required className="wo-mono" value={f.fields.remote_gateway} onChange={setFld("remote_gateway")} /></div>
              <div className="cs-field"><label htmlFor="vc-auth">Authentication</label>
                <select id="vc-auth" value={f.fields.auth} onChange={setFld("auth")}><option value="psk">Pre-shared key</option><option value="cert">Certificate</option></select></div>
              <div className="cs-field"><label htmlFor="vc-lid">Local ID (what the gateway expects from this peer)</label>
                <input id="vc-lid" className="wo-mono" value={f.fields.local_id} onChange={setFld("local_id")} placeholder="guardlynx@example.com or an FQDN / IP" /></div>
              <div className="cs-field"><label htmlFor="vc-rid">Remote ID (empty = the gateway address)</label>
                <input id="vc-rid" className="wo-mono" value={f.fields.remote_id} onChange={setFld("remote_id")} /></div>
            </div>
            {f.fields.auth === "psk" && (
              <div className="cs-field"><label htmlFor="vc-ipsk">Pre-shared key{edit ? " (empty = keep)" : ""}</label>
                <input id="vc-ipsk" type="password" autoComplete="new-password" value={f.fields.psk} onChange={setFld("psk")} /></div>)}
            {f.fields.auth === "cert" && (
              <>
                <PasteOrFile id="vc-cert" label={`Client certificate (PEM)${edit ? " — empty = keep" : ""}`} value={f.fields.client_cert} onChange={setFld("client_cert")} accept=".pem,.crt,.cer" rows={4} />
                <PasteOrFile id="vc-key" label={`Client private key (PEM)${edit ? " — empty = keep" : ""}`} value={f.fields.client_key} onChange={setFld("client_key")} accept=".pem,.key" rows={4} />
                <PasteOrFile id="vc-ca" label={`CA certificate (PEM)${edit ? " — empty = keep" : ""}`} value={f.fields.ca_cert} onChange={setFld("ca_cert")} accept=".pem,.crt,.cer" rows={4} />
              </>)}
            <div className="wo-grid2">
              <div className="cs-field"><label htmlFor="vc-ike">IKE proposal (empty = aes256-sha256-modp2048, aes128-sha256-modp2048)</label>
                <input id="vc-ike" className="wo-mono" value={f.fields.ike_proposal} onChange={setFld("ike_proposal")} /></div>
              <div className="cs-field"><label htmlFor="vc-esp">ESP proposal (empty = aes256-sha256, aes128-sha256)</label>
                <input id="vc-esp" className="wo-mono" value={f.fields.esp_proposal} onChange={setFld("esp_proposal")} /></div>
            </div>
            <label className="wo-check"><input type="checkbox" checked={!!f.fields.virtual_ip} onChange={setFld("virtual_ip")} />
              Request a virtual IP from the gateway (leftsourceip=%config) — usual for a road-warrior style client</label>
            {!f.fields.virtual_ip && (
              <div className="cs-field"><label htmlFor="vc-lts">Local traffic selector (this side's network, e.g. the Docker subnet NATed by the gateway)</label>
                <input id="vc-lts" className="wo-mono" value={f.fields.local_ts} onChange={setFld("local_ts")} placeholder="10.200.0.0/24" /></div>)}
            <p className="wo-hint">Routes below are the <b>remote traffic selectors</b>: they must equal the networks configured for this peer on the gateway.</p>
          </>)}

        <div className="wo-grid2">
          <div className="cs-field"><label htmlFor="vc-routes">Routes — LAN networks sent through the tunnel (one per line, CIDR)</label>
            <textarea id="vc-routes" rows={3} className="cl-mono-area" value={f.routes} onChange={set("routes")} placeholder={"10.10.0.0/16\n192.168.50.0/24"} spellCheck={false} /></div>
          <div className="cs-field"><label htmlFor="vc-dns">DNS servers in the LAN (optional, comma-separated)</label>
            <input id="vc-dns" className="wo-mono" value={f.dns} onChange={set("dns")} placeholder="10.10.0.53" />
            <span className="wo-hint">Used by Test inside the sidecar; monitored hosts are best entered by IP address.</span></div>
        </div>
        <label className="wo-check"><input type="checkbox" checked={!!f.auto_connect} onChange={set("auto_connect")} />
          Auto-connect: bring the tunnel up now, after every restart, and alert (VPN-DOWN) when it stays down</label>
        <div className="wo-actions">
          <button type="submit" className="cs-btn cs-btn-primary" disabled={busy}>Save</button>
          <button type="button" className="cs-btn" onClick={onClose}>Cancel</button>
        </div>
      </form>
    </Drawer>
  );
}

/* ── sidecar card ───────────────────────────────────────────────────────── */
function SidecarCard({ sidecar, onCheck, checking }) {
  const h = sidecar?.health;
  const ok = sidecar?.reachable && !sidecar?.error;
  return (
    <section className={`cs-card vp-sidecar ${ok ? "ok" : sidecar?.reachable === false ? "bad" : ""}`} aria-labelledby="vp-sc">
      <div className="cs-row">
        <h2 id="vp-sc"><LuShieldCheck aria-hidden="true" /> VPN sidecar (sentinel-vpn)</h2>
        <button type="button" className="cs-btn" onClick={onCheck} disabled={checking}><LuRefreshCw aria-hidden="true" /> {checking ? "Checking…" : "Check now"}</button>
      </div>
      {sidecar?.reachable === false && (
        <div className="cs-msg cs-msg-err" role="alert">Not reachable: {sidecar.error}</div>)}
      {sidecar?.reachable && sidecar.error && <div className="cs-msg cs-msg-err" role="alert">{sidecar.error}</div>}
      {sidecar?.reachable && h && (
        <div className="vp-facts">
          <span><b>WireGuard</b> {h.kernel_wireguard ? "kernel module" : h.kernel_wireguard === false ? "userspace (wireguard-go) — slower; vpn/setup-vpn.sh installs the module" : "unknown"}</span>
          <span><b>Tools</b> {Object.entries(h.tools || {}).filter(([, v]) => v).map(([k]) => k).join(", ") || "none found"}</span>
          <span><b>/dev/net/tun</b> {h.tun === false ? "missing — modprobe tun on the host" : "present"}</span>
          <span><b>Active tunnels</b> {(h.active || []).length}</span>
          <span><b>Up for</b> {h.uptime_s != null ? ago(new Date(Date.now() - h.uptime_s * 1000).toISOString()) : "—"}</span>
        </div>)}
      {sidecar?.reachable == null && <p className="cs-sub">Not checked yet.</p>}
      {sidecar?.reachable === false && (
        <p className="cs-sub">On the RADIS server: <code>sudo bash vpn/setup-vpn.sh</code> (checks /dev/net/tun and the WireGuard module, writes
          VPN_CONTROL_TOKEN to .env) then <code>docker compose --profile vpn up -d --build</code>. The sidecar shares the API container's network, so run
          that command again whenever sentinel-api is re-created.</p>)}
    </section>
  );
}

/* ── detail of the selected connection ─────────────────────────────────── */
function Detail({ conn, onTested }) {
  const [events, setEvents] = useState(null);
  const [t, setT] = useState({ host: "", port: "" });
  const [testing, setTesting] = useState(false);
  const [result, setResult] = useState(null);
  const [terr, setTerr] = useState(null);
  const load = useCallback(async () => {
    try { const r = await api.get(`/vpn/connections/${conn.id}/events`, Q); setEvents(r.data?.data || []); } catch (e) { setEvents([]); }
  }, [conn.id]);
  useEffect(() => { load(); }, [load, conn.state, conn.last_test_at]);
  const runTest = async (e) => {
    e.preventDefault(); setTesting(true); setTerr(null); setResult(null);
    try {
      const r = await api.post(`/vpn/connections/${conn.id}/test`, { host: t.host.trim(), port: t.port ? Number(t.port) : null }, Q);
      setResult(r.data?.data); onTested(r.data?.message);
    } catch (x) { setTerr(err(x)); } finally { setTesting(false); }
  };
  const st = conn.last_status || {};
  return (
    <section className="cs-card" aria-labelledby="vp-det">
      <div className="cs-row"><h2 id="vp-det"><LuRadar aria-hidden="true" /> {conn.name} <StatePill state={conn.state} desired={conn.desired} /></h2>
        <span className="cs-sub">{conn.kind_label} · {conn.endpoint || conn.config_summary?.endpoint}</span></div>
      <div className="vp-facts">
        <span><b>Since</b> {conn.state_since ? `${when(conn.state_since)} (${ago(conn.state_since)} ago)` : "—"}</span>
        <span><b>Handshake</b> {st.handshake_age_s != null ? `${st.handshake_age_s}s ago` : st.since_text ? st.since_text : "—"}</span>
        <span><b>Traffic</b> in {bytes(st.rx_bytes)} · out {bytes(st.tx_bytes)}</span>
        <span><b>Tunnel address</b> {conn.assigned_ip || "—"}</span>
        <span><b>Routes</b> {(conn.routes || []).join(", ")}</span>
        <span><b>DNS</b> {(conn.dns || []).join(", ") || "—"}</span>
        <span><b>Auto-connect</b> {conn.auto_connect ? "on" : "off"} · wanted {conn.desired}</span>
        <span><b>Last connected</b> {conn.last_connected_at ? when(conn.last_connected_at) : "never"}</span>
      </div>
      {conn.last_error && (
        <div className="cs-msg cs-msg-err vp-err" role="alert"><b>Last error:</b> {conn.last_error}
          {conn.last_fix && <div className="vp-fix"><b>What to do:</b> {conn.last_fix}</div>}</div>)}

      <form className="vp-test" onSubmit={runTest} aria-label="Reachability test">
        <div className="cs-field"><label htmlFor="vp-th">Test: host inside the LAN</label>
          <input id="vp-th" required className="wo-mono" value={t.host} onChange={(e) => setT({ ...t, host: e.target.value })} placeholder="10.10.5.20" /></div>
        <div className="cs-field"><label htmlFor="vp-tp">TCP port (optional)</label>
          <input id="vp-tp" type="number" min="1" max="65535" value={t.port} onChange={(e) => setT({ ...t, port: e.target.value })} placeholder="1521" /></div>
        <button type="submit" className="cs-btn cs-btn-primary" disabled={testing || !t.host.trim()}><LuPlugZap aria-hidden="true" /> {testing ? "Testing…" : "Test"}</button>
      </form>
      {terr && <div className="cs-msg cs-msg-err" role="alert">{terr}</div>}
      {result && (
        <div className={`vp-result ${result.ok ? "ok" : "bad"}`} role="status">
          <div><b>{result.host}</b>{result.resolved && result.resolved !== result.host ? ` → ${result.resolved}` : ""} · via {result.via_interface || "?"}
            {result.via_tunnel ? " (tunnel)" : " (not the tunnel)"}</div>
          <div>Ping: {result.ping?.ok ? `${result.ping.received}/${result.ping.sent} replies, avg ${result.ping.avg_ms} ms` : `no reply${result.ping?.note ? ` (${result.ping.note})` : ""}`}</div>
          {result.tcp && <div>TCP {result.tcp.port}: {result.tcp.ok ? `open (${result.tcp.ms} ms)` : `closed — ${result.tcp.error}`}</div>}
          {result.traceroute && (
            <div>Traceroute: {result.traceroute.hops?.length ? result.traceroute.hops.map((h) => `${h.hop} ${h.ip || "*"}${h.ms != null ? ` ${h.ms}ms` : ""}`).join(" → ") : "no hops"}
              {result.traceroute.reached ? " (reached)" : " (not reached)"}</div>)}
          {result.note && <div className="cs-sub">{result.note}</div>}
        </div>)}
      {!result && conn.last_test && <p className="cs-sub">Last test {when(conn.last_test_at)}: {conn.last_test.target} — {conn.last_test.ok ? "reachable" : "not reachable"}</p>}

      <h3 className="vp-h3">Event log</h3>
      {events && events.length === 0 && <p className="cs-sub">No events yet.</p>}
      {events && events.length > 0 && (
        <ul className="cl-timeline vp-log">
          {events.map((e) => <li key={e.id} className={e.level === "error" ? "bad" : ""}><time dateTime={e.ts}>{when(e.ts)}</time>
            <span><b>{e.event}</b> {e.detail}{e.actor && e.actor !== "system" ? <span className="cs-sub"> · {e.actor}</span> : null}</span></li>)}
        </ul>)}
    </section>
  );
}

/* ── the page ────────────────────────────────────────────────────────────── */
export default function VpnPage() {
  const [f, setF] = useUrlFilters({ id: 0, tab: "site" });
  const tab = f.tab === "remote" ? "remote" : "site";
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [msg, setMsg] = useState(null);
  const [drawer, setDrawer] = useState(null);
  const [confirm, setConfirm] = useState(null);
  const [busy, setBusy] = useState(null);
  const [checking, setChecking] = useState(false);
  const timer = useRef(null);

  const load = useCallback(async () => {
    if (tab !== "site") return;
    try { const r = await api.get("/vpn/connections", Q); setData(r.data?.data); setError((e) => (e && e.startsWith("Only an admin") ? e : null)); }
    catch (e) { setError(e?.response?.status === 403 ? "Only an admin can manage VPN connections." : err(e)); }
  }, [tab]);
  useEffect(() => { load(); timer.current = setInterval(load, 10000); return () => clearInterval(timer.current); }, [load]);

  const conns = data?.connections || [];
  const selected = conns.find((c) => c.id === Number(f.id)) || null;
  const done = (saved, m) => { setDrawer(null); setMsg(m || "saved"); setError(null); if (saved?.id) setF({ id: saved.id }); load(); };
  const act = async (c, what) => {
    setBusy(`${c.id}:${what}`); setMsg(null); setError(null);
    try { const r = await api.post(`/vpn/connections/${c.id}/${what}`, {}, Q); setMsg(`${c.name}: ${r.data?.message}`); await load(); }
    catch (e) { setError(`${c.name}: ${err(e)}`); } finally { setBusy(null); }
  };
  const remove = (c) => setConfirm({ text: `Delete the VPN connection ${c.name}? The tunnel is disconnected and its stored keys are erased.`, run: async () => {
    setConfirm(null);
    try { await api.delete(`/vpn/connections/${c.id}`, Q); setMsg(`${c.name} deleted`); setError(null); if (Number(f.id) === c.id) setF({ id: 0 }); load(); }
    catch (e) { setError(err(e)); }
  } });
  const check = async () => {
    setChecking(true);
    try { const r = await api.post("/vpn/sidecar/check", {}, Q); setData((d) => ({ ...(d || {}), sidecar: r.data?.data })); } catch (e) { setError(err(e)); }
    finally { setChecking(false); }
  };

  const tabs = (
    <div className="vp-tabs" role="tablist" aria-label="VPN sections">
      {TABS.map(([id, label]) => (
        <button key={id} type="button" role="tab" id={`vpn-tab-${id}`} aria-controls={`vpn-panel-${id}`} aria-selected={tab === id}
          className={`vp-tab-btn ${tab === id ? "is-active" : ""}`} onClick={() => setF({ tab: id, id: 0 })}>{label}</button>))}
    </div>
  );
  if (tab === "remote") {
    return (
      <div className="cs-page cl-page vp-page">
        <header className="cs-head">
          <div><h1>VPN</h1>
            <p className="cs-lede">Remote access: RADIS as the VPN server. Branch offices, laptops, admins and endpoint agents connect <b>into</b> it over OpenVPN or
              WireGuard and reach the console, the MQTT broker and the syslog port through the tunnel instead of over public ports.</p></div>
          <Link className="cs-btn" to="/app/installation">Installation page</Link>
        </header>
        {tabs}
        <RemoteAccessTab />
      </div>
    );
  }

  return (
    <div className="cs-page cl-page vp-page">
      <header className="cs-head">
        <div><h1>VPN</h1>
          <p className="cs-lede">Site-to-site: connect the RADIS server to your network over your existing VPN (WireGuard, OpenVPN or IPsec IKEv2) so it can reach
            databases, servers and devices inside the LAN: database inspection from the server, SNMP network devices, syslog targets, APM endpoints.</p></div>
        <Link className="cs-btn" to="/app/integrations">Integrations</Link>
      </header>
      {tabs}
      <div role="tabpanel" id="vpn-panel-site" aria-labelledby="vpn-tab-site" className="vp-tab">
      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
      {confirm && <Confirm text={confirm.text} action="Delete" onYes={confirm.run} onNo={() => setConfirm(null)} />}

      {data && <SidecarCard sidecar={data.sidecar} onCheck={check} checking={checking} />}

      <section className="cs-card" aria-labelledby="vp-list">
        <div className="cs-row">
          <h2 id="vp-list"><LuNetwork aria-hidden="true" /> Connections</h2>
          <button type="button" className="cs-btn cs-btn-primary" onClick={() => setDrawer({ kind: "add" })} disabled={data === null}><LuPlus aria-hidden="true" /> Add connection</button>
        </div>
        {data && conns.length === 0 && (
          <div className="cs-empty cl-howto">
            <b>No VPN connection.</b> To let RADIS reach your LAN:
            <ol>
              <li>Start the sidecar on the RADIS server: <code>sudo bash vpn/setup-vpn.sh</code> (or <code>docker compose --profile vpn up -d --build</code>).</li>
              <li>On your VPN gateway create a client / peer for RADIS (WireGuard peer, OpenVPN client profile, or an IKEv2 peer with PSK or certificate)
                and allow it to reach the LAN networks you want monitored.</li>
              <li>Add connection: paste the exported configuration (or fill in the fields), list the LAN networks as routes, Save. Auto-connect brings it up.</li>
              <li>Test with a database or device address inside the LAN, then point credentials / devices at those LAN addresses.</li>
            </ol>
          </div>)}
        {data && conns.length > 0 && (
          <div className="cs-table-wrap">
            <table className="cs-table">
              <thead><tr><th>Connection</th><th>Endpoint</th><th>Routes</th><th>Status</th><th aria-label="actions" /></tr></thead>
              <tbody>{conns.map((c) => (
                <tr key={c.id} className={selected?.id === c.id ? "vp-selected" : ""}>
                  <td><button type="button" className="vp-link" onClick={() => setF({ id: c.id })} aria-current={selected?.id === c.id ? "true" : undefined}><b>{c.name}</b></button>
                    <div className="cs-sub">{c.kind_label}{!c.enabled ? " · disabled" : ""}{c.auto_connect ? " · auto" : ""}</div></td>
                  <td className="wo-mono wo-wrap">{c.endpoint || c.config_summary?.endpoint || "—"}<div className="cs-sub">{c.assigned_ip ? `tunnel ${c.assigned_ip}` : ""}</div></td>
                  <td className="wo-mono wo-wrap vp-routes">{(c.routes || []).join(", ")}</td>
                  <td><StatePill state={c.state} desired={c.desired} />
                    <div className="cs-sub">{c.state === "connected" ? `up ${ago(c.state_since)}${c.last_status?.handshake_age_s != null ? ` · handshake ${c.last_status.handshake_age_s}s ago` : ""}`
                      : c.state === "error" ? `since ${ago(c.state_since)} ago` : c.desired === "up" ? "wanted up" : "by request"}</div>
                    {c.state === "connected" && c.last_status && <div className="cs-sub">in {bytes(c.last_status.rx_bytes)} · out {bytes(c.last_status.tx_bytes)}</div>}
                    {c.last_error && c.state !== "connected" && <div className="cs-sub cl-danger wo-wrap">{c.last_error}</div>}</td>
                  <td><div className="wo-actions">
                    {c.state === "connected" || c.state === "connecting"
                      ? <button type="button" className="cs-btn" onClick={() => act(c, "disconnect")} disabled={busy === `${c.id}:disconnect`}><LuUnplug aria-hidden="true" /> Disconnect</button>
                      : <button type="button" className="cs-btn cs-btn-primary" onClick={() => act(c, "connect")} disabled={busy === `${c.id}:connect` || !c.enabled}><LuPlugZap aria-hidden="true" /> Connect</button>}
                    <button type="button" className="cs-btn" onClick={() => setF({ id: c.id })}><LuRadar aria-hidden="true" /> Test</button>
                    <button type="button" className="cs-btn" onClick={() => setDrawer({ kind: "edit", conn: c })}><LuPencil aria-hidden="true" /> Edit</button>
                    <button type="button" className="cs-btn cs-btn-danger" onClick={() => remove(c)}><LuTrash2 aria-hidden="true" /> Delete</button>
                  </div></td>
                </tr>))}</tbody>
            </table>
          </div>)}
      </section>

      {selected && <Detail conn={selected} onTested={(m) => { setMsg(m); load(); }} />}

      {drawer?.kind === "add" && <ConnectionEditor onSaved={done} onClose={() => setDrawer(null)} />}
      {drawer?.kind === "edit" && <ConnectionEditor conn={drawer.conn} onSaved={done} onClose={() => setDrawer(null)} />}
      </div>
    </div>
  );
}
