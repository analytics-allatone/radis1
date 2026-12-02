"""Remote-access VPN server manager (v9.1.x) — RADIS as the OpenVPN / WireGuard *server*.

Sits next to vpn/service.py (site-to-site, where RADIS is a client) and uses the same sidecar
(`Sidecar` client, `/server/*` endpoints of vpn/control.py). One row in vpn_server (id 1) holds
the configuration and the encrypted key material; vpn_profiles are the clients (agents, users,
sites). This module:

  * generates the material on first use (vpn/pki.py) and keeps it Fernet-encrypted;
  * builds the sidecar payload (server.conf + CRL + ccd entries, or the wg-quick server file with
    every active peer) and starts / stops the server; applies peer add / revoke live;
  * renders a profile exactly once (`take_download`): the client key is erased afterwards;
  * `refresh(db)` is called by the site-to-site manager loop every VPN_POLL_SECONDS: live peers →
    vpn_profiles (connected, handshake, bytes, endpoint), peer up/down events, restart with
    back-off when the admin wants the server up and the sidecar lost it.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import time
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import select

from core.settings import settings
from models.vpn_model import VpnProfiles, VpnServer, VpnServerEvents
from utils.crypto import decrypt, encrypt
from vpn import pki
from vpn.service import SIDECAR, Sidecar, SidecarError, probe

SERVER_ID = 1
_BACKOFF: dict = {"until": 0.0}
_LAST_PEERS: dict = {"at": 0.0}

PUBLIC_FIELDS = ("id", "enabled", "protocol", "port", "subnet", "server_ip", "public_endpoint", "push_routes", "dns", "full_access", "state",
                 "state_since", "last_error", "last_fix", "last_status", "summary", "created_by", "updated_by", "created_at", "updated_at")
PROFILE_FIELDS = ("id", "name", "kind", "protocol", "cn", "cert_serial", "cert_not_after", "public_key", "assigned_ip", "downloaded_at", "downloaded_by",
                  "agent_name", "created_by", "revoked_at", "revoked_by", "connected", "endpoint", "last_handshake", "connected_since", "rx_bytes",
                  "tx_bytes", "created_at", "updated_at")


def _now():
    return datetime.now(timezone.utc)


def _iso(d):
    return d.isoformat() if d else None


def sidecar() -> Sidecar:
    return Sidecar()


# ── public views (never a secret) ──────────────────────────────────────────

DEFAULT_PORT = 51820


def published_port() -> int:
    """The UDP port docker-compose publishes for the VPN server (v9.7.2: always published; VPN_SERVER_PORT in
    .env, 51820 when it is not set - the same default docker-compose.yml uses)."""
    return int(settings.vpn_server_port or DEFAULT_PORT)


def public_server(s: VpnServer) -> dict:
    out = {}
    for k in PUBLIC_FIELDS:
        v = getattr(s, k, None)
        out[k] = _iso(v) if isinstance(v, datetime) else v
    out["protocol_label"] = pki.PROTOCOL_LABELS.get(s.protocol, s.protocol)
    out["configured"] = bool(s.secrets_enc and s.public_endpoint)
    out["published_port"] = published_port()
    out["port_warning"] = None
    if out["configured"] and published_port() != s.port:        # nothing to compare before the server is set up
        out["port_warning"] = (f"docker-compose publishes UDP {published_port()} but the server is configured on {s.port}: set "
                               f"VPN_SERVER_PORT={s.port} in .env on the RADIS server and run `bash update.sh --enable-vpn`, "
                               f"or change the port here to {published_port()}")
    out["allow_ports"] = allow_ports()
    out["mqtt_forward"] = {"host": settings.mqtt_host, "ports": mqtt_ports()}
    return out


def public_profile(p: VpnProfiles) -> dict:
    out = {}
    for k in PROFILE_FIELDS:
        v = getattr(p, k, None)
        out[k] = _iso(v) if isinstance(v, datetime) else v
    out["protocol_label"] = pki.PROTOCOL_LABELS.get(p.protocol, p.protocol)
    out["downloadable"] = bool(p.secret_enc) and not p.revoked_at
    out["status"] = "revoked" if p.revoked_at else ("connected" if p.connected else ("never connected" if not p.last_handshake else "disconnected"))
    out["handshake_age_s"] = int((_now() - p.last_handshake).total_seconds()) if p.last_handshake else None
    out["filename"] = pki.profile_filename(p.protocol, p.name)
    return out


def allow_ports() -> list[int]:
    out = []
    for x in (settings.vpn_server_allow_ports or "").split(","):
        x = x.strip()
        if x.isdigit() and 1 <= int(x) <= 65535 and int(x) not in out:
            out.append(int(x))
    return out


def mqtt_ports() -> list[int]:
    ports = [int(settings.mqtt_port or 1883)]
    for p in (1883, 8883):
        if p not in ports:
            ports.append(p)
    return ports


# ── row + material ──────────────────────────────────────────────────────────

async def get_or_create(db) -> VpnServer:
    s = await db.get(VpnServer, SERVER_ID)
    if s is None:
        d = pki.DEFAULTS["openvpn"]
        s = VpnServer(id=SERVER_ID, enabled=False, protocol="openvpn", port=d["port"], subnet=d["subnet"],
                      server_ip=pki.server_address(pki.validate_subnet(d["subnet"])), push_routes=[], dns=[], full_access=False,
                      state="stopped", state_since=_now(), summary={})
        db.add(s)
        await db.flush()
    return s


def material(s: VpnServer) -> dict:
    try:
        return json.loads(decrypt(s.secrets_enc) or "{}") if s.secrets_enc else {}
    except RuntimeError:
        return {}


def ensure_material(s: VpnServer, protocol: str, actor: str) -> dict:
    """Generate what `protocol` needs when missing (CA + server cert + tls-crypt, or the server key pair).
    Both sets can coexist so switching protocols keeps the other one's clients valid."""
    m = material(s)
    changed = False
    if protocol == "openvpn" and not m.get("ca_cert"):
        ca_key, ca_cert = pki.new_ca()
        srv_key, srv_cert = pki.issue_cert(ca_key, ca_cert, "guardlynx-server", serial=2, server=True)
        m.update(ca_key=ca_key, ca_cert=ca_cert, server_key=srv_key, server_cert=srv_cert, tls_crypt=pki.tls_crypt_key(), next_serial=3)
        changed = True
    if protocol == "wireguard" and not m.get("wg_private"):
        priv, pub = pki.wg_keypair()
        m.update(wg_private=priv, wg_public=pub)
        changed = True
    if changed:
        s.secrets_enc = encrypt(json.dumps(m))
        summ = dict(s.summary or {})
        if m.get("ca_cert"):
            summ.update(ca_fingerprint=pki.cert_fingerprint(m["ca_cert"]), ca_not_after=_iso(pki.cert_not_after(m["ca_cert"])),
                        server_cert_not_after=_iso(pki.cert_not_after(m["server_cert"])))
        if m.get("wg_public"):
            summ.update(server_public_key=m["wg_public"], server_key_fingerprint=pki.key_fingerprint(m["wg_public"]))
        summ["generated_by"] = actor
        s.summary = summ
    return m


def _save_material(s: VpnServer, m: dict) -> None:
    s.secrets_enc = encrypt(json.dumps(m))


# ── events ──────────────────────────────────────────────────────────────────

async def add_event(db, event: str, detail: Optional[str] = None, level: str = "info", actor: str = "system", profile_id: Optional[int] = None) -> None:
    db.add(VpnServerEvents(event=event, detail=(detail or "")[:2000] or None, level=level, actor=actor, profile_id=profile_id))


def event_public(e: VpnServerEvents) -> dict:
    return {"id": e.id, "ts": _iso(e.ts), "level": e.level, "event": e.event, "detail": e.detail, "actor": e.actor, "profile_id": e.profile_id}


def _set_state(s: VpnServer, state: str, error: Optional[str] = None) -> bool:
    changed = s.state != state
    if changed:
        s.state = state
        s.state_since = _now()
    if error is not None or state in ("running", "stopped"):
        s.last_error = error
        s.last_fix = fix_for(error) if error else None
    return changed


def fix_for(error: Optional[str]) -> Optional[str]:
    if not error:
        return None
    from vpn.parsers import fix_for as _fix
    e = error.lower()
    if "address already in use" in e or "in use" in e or "bind" in e:
        return "another process listens on this UDP port inside the API namespace — pick another port (Configure) and publish it (VPN_SERVER_PORT)"
    if "ip_forward" in e:
        return "add the sysctl to sentinel-api with the compose override: `sudo bash vpn/setup-vpn.sh --server`"
    if "iptables" in e:
        return "the sidecar could not install its NAT/firewall rules — the host needs the iptables / nf_tables kernel modules (modprobe ip_tables iptable_nat)"
    return _fix(error)


# ── profiles ────────────────────────────────────────────────────────────────

async def active_profiles(db, protocol: Optional[str] = None) -> list[VpnProfiles]:
    q = select(VpnProfiles).where(VpnProfiles.revoked_at.is_(None))
    if protocol:
        q = q.where(VpnProfiles.protocol == protocol)
    return (await db.execute(q.order_by(VpnProfiles.id))).scalars().all()


async def create_profile(db, s: VpnServer, name: str, kind: str, actor: str, agent_name: Optional[str] = None,
                         enroll_token: Optional[str] = None) -> VpnProfiles:
    """A client of the server's current protocol with a fixed tunnel address and its own key material (kept
    encrypted until the one download). Applied live on the sidecar when the server is running."""
    if kind not in pki.KINDS:
        raise pki.PkiError("kind must be agent, user or site")
    name = (name or "").strip()
    if not name or len(name) > 120:
        raise pki.PkiError("name is required (max 120 characters)")
    if (await db.execute(select(VpnProfiles).where(VpnProfiles.name == name))).scalars().first():
        raise pki.PkiError(f"a profile named '{name}' already exists")
    subnet = pki.validate_subnet(s.subnet)
    used = [p.assigned_ip for p in (await db.execute(select(VpnProfiles).where(VpnProfiles.revoked_at.is_(None)))).scalars().all()]
    ip = pki.next_address(subnet, used)
    m = ensure_material(s, s.protocol, actor)
    p = VpnProfiles(name=name, kind=kind, protocol=s.protocol, assigned_ip=ip, created_by=actor, agent_name=agent_name,
                    enroll_token_hash=hashlib.sha256(enroll_token.encode()).hexdigest() if enroll_token else None)
    if s.protocol == "openvpn":
        serial = int(m.get("next_serial") or 3)
        base = pki.slug(name)
        cn = f"{base}-{serial}"
        key, cert = pki.issue_cert(m["ca_key"], m["ca_cert"], cn, serial=serial, server=False)
        m["next_serial"] = serial + 1
        _save_material(s, m)
        p.cn, p.cert_serial, p.cert_not_after = cn, serial, pki.cert_not_after(cert)
        p.secret_enc = encrypt(json.dumps({"cert": cert, "key": key}))
    else:
        priv, pub = pki.wg_keypair()
        psk = pki.wg_psk()
        p.public_key = pub
        store_psk(s, pub, psk)     # the server side of the PSK outlives the one download of the client file
        p.secret_enc = encrypt(json.dumps({"private_key": priv, "preshared_key": psk}))
    db.add(p)
    await db.flush()
    await add_event(db, "profile_added", f"{name} ({kind}, {pki.PROTOCOL_LABELS[s.protocol]}) → {ip}", actor=actor, profile_id=p.id)
    if s.state == "running" and SIDECAR.get("reachable"):
        body = {"action": "add", "name": p.name, "ip": p.assigned_ip}
        if s.protocol == "openvpn":
            body["cn"] = p.cn
        else:
            body.update(public_key=p.public_key, preshared_key=(material(s).get("psk") or {}).get(p.public_key))
        try:
            r = await sidecar()._call("POST", "/server/peer", body, timeout=20)
            if not r.get("ok"):
                await add_event(db, "error", f"peer {name} not applied live: {r.get('error')} — restart the server", "warn", actor, p.id)
        except SidecarError as e:
            await add_event(db, "error", f"peer {name} not applied live: {e}", "warn", actor, p.id)
        finally:
            body = None  # noqa: F841
    return p


def render_profile(s: VpnServer, p: VpnProfiles, secret: dict) -> tuple[str, str]:
    """(file name, text) of the client profile."""
    m = material(s)
    cfg = {"endpoint": s.public_endpoint, "port": s.port, "subnet": s.subnet, "push_routes": list(s.push_routes or []), "dns": list(s.dns or [])}
    if p.protocol == "openvpn":
        text = pki.render_client_ovpn({"ca_cert": m["ca_cert"], "tls_crypt": m["tls_crypt"]}, {"cert": secret["cert"], "key": secret["key"], "name": p.name}, cfg)
    else:
        text = pki.render_wg_client_conf({"wg_public": m["wg_public"]}, {"private_key": secret["private_key"], "preshared_key": secret.get("preshared_key"),
                                                                        "assigned_ip": p.assigned_ip}, cfg)
    return pki.profile_filename(p.protocol, p.name), text


async def take_download(db, s: VpnServer, p: VpnProfiles, actor: str) -> tuple[str, str]:
    """Render the profile ONCE and erase the client key. Raises PkiError when it was already taken / revoked."""
    if p.revoked_at:
        raise pki.PkiError("this profile is revoked")
    if not p.secret_enc:
        raise pki.PkiError(f"the profile was already downloaded on {_iso(p.downloaded_at)} by {p.downloaded_by or '?'} — keys leave the server once; "
                           "revoke it and add a new profile if it was lost")
    if not s.public_endpoint:
        raise pki.PkiError("set the public endpoint of the server first (Configure)")
    try:
        secret = json.loads(decrypt(p.secret_enc) or "{}")
    except RuntimeError as e:
        raise pki.PkiError(f"the stored key cannot be decrypted: {e}") from None
    fn, text = render_profile(s, p, secret)
    secret = None  # noqa: F841
    p.secret_enc = None
    p.downloaded_at = _now()
    p.downloaded_by = actor
    await add_event(db, "downloaded", f"{p.name}: profile {fn} handed out (keys erased from the server)", actor=actor, profile_id=p.id)
    return fn, text


async def revoke(db, s: VpnServer, p: VpnProfiles, actor: str) -> Optional[str]:
    """Revoke: CRL rebuilt (OpenVPN; the connected client is killed through the management socket) or the
    peer removed from the interface (WireGuard). Returns a note when the live apply failed."""
    if p.revoked_at:
        return "already revoked"
    p.revoked_at = _now()
    p.revoked_by = actor
    p.secret_enc = None
    p.connected = False
    drop_psk(s, p.public_key)
    note = None
    if s.state == "running" and SIDECAR.get("reachable"):
        body = {"action": "remove", "name": p.name}
        if p.protocol == "openvpn":
            body["cn"] = p.cn
            body["crl"] = await build_crl(db, s)
        else:
            body["public_key"] = p.public_key
        try:
            r = await sidecar()._call("POST", "/server/peer", body, timeout=20)
            if not r.get("ok"):
                note = f"not applied live: {r.get('error')} — restart the server"
        except SidecarError as e:
            note = f"not applied live: {e}"
    await add_event(db, "revoked", f"{p.name}" + (f" — {note}" if note else ""), "warn" if note else "info", actor, p.id)
    return note


async def build_crl(db, s: VpnServer) -> str:
    m = material(s)
    rows = (await db.execute(select(VpnProfiles).where(VpnProfiles.protocol == "openvpn", VpnProfiles.revoked_at.is_not(None)))).scalars().all()
    return pki.build_crl(m["ca_key"], m["ca_cert"], [(p.cert_serial, p.revoked_at) for p in rows if p.cert_serial])


# ── start / stop ────────────────────────────────────────────────────────────

async def payload(db, s: VpnServer) -> dict:
    m = material(s)
    if (s.protocol == "openvpn" and not m.get("ca_cert")) or (s.protocol == "wireguard" and not m.get("wg_private")):
        raise pki.PkiError("the server has no key material yet — Save the configuration first")
    cfg = {"port": s.port, "subnet": s.subnet, "push_routes": list(s.push_routes or []), "dns": list(s.dns or []), "iface": pki.SERVER_IFACE}
    profiles = await active_profiles(db, s.protocol)
    files: dict = {}
    peers = []
    if s.protocol == "openvpn":
        files["server.conf"] = pki.render_server_ovpn({"ca_cert": m["ca_cert"], "server_cert": m["server_cert"], "server_key": m["server_key"],
                                                       "tls_crypt": m["tls_crypt"]}, cfg)
        files["crl.pem"] = await build_crl(db, s)
        for p in profiles:
            files[f"ccd/{p.cn}"] = pki.render_ccd(p.assigned_ip, s.subnet)
            peers.append({"name": p.name, "cn": p.cn, "ip": p.assigned_ip})
    else:
        psks = m.get("psk") or {}
        wg_peers = [{"name": p.name, "public_key": p.public_key, "preshared_key": psks.get(p.public_key), "assigned_ip": p.assigned_ip} for p in profiles]
        peers = [{"name": p.name, "public_key": p.public_key, "ip": p.assigned_ip} for p in profiles]
        files[f"{pki.SERVER_IFACE}.conf"] = pki.render_wg_server_conf({"wg_private": m["wg_private"]}, cfg, wg_peers)
    return {"protocol": s.protocol, "port": s.port, "subnet": s.subnet, "server_ip": s.server_ip, "files": files, "full_access": bool(s.full_access),
            "allow_ports": allow_ports(), "mqtt_forward": {"host": settings.mqtt_host, "ports": mqtt_ports()}, "peers": peers, "push_routes": list(s.push_routes or [])}


async def start(db, s: VpnServer, actor: str = "system") -> tuple[bool, Optional[str]]:
    """Send everything to the sidecar and bring the server up. Never raises."""
    try:
        body = await payload(db, s)
    except pki.PkiError as e:
        _set_state(s, "error", str(e))
        await add_event(db, "error", str(e), "error", actor)
        return False, str(e)
    s.enabled = True
    _set_state(s, "starting")
    await add_event(db, "start", f"{pki.PROTOCOL_LABELS[s.protocol]} udp/{s.port} subnet {s.subnet}, {len(body['peers'])} peer(s), "
                               f"{'full access' if s.full_access else 'console/MQTT/syslog only'}", "info", actor)
    try:
        r = await sidecar()._call("POST", "/server/start", body, timeout=90)
    except SidecarError as e:
        _set_state(s, "error", str(e))
        await add_event(db, "error", str(e), "error", actor)
        _BACKOFF["until"] = time.monotonic() + 60
        return False, str(e)
    finally:
        body = None  # noqa: F841
    if not r.get("ok"):
        err = r.get("error") or "the sidecar could not start the server"
        _set_state(s, "error", err)
        await add_event(db, "error", err, "error", actor)
        _BACKOFF["until"] = time.monotonic() + 120
        return False, err
    st = r.get("status") or {}
    _apply_status(s, st)
    _set_state(s, "running" if st.get("state") in ("running", "starting", None) else st["state"], st.get("error") if st.get("state") == "error" else None)
    if st.get("firewall_error"):
        s.last_error, s.last_fix = st["firewall_error"], fix_for(st["firewall_error"])
        await add_event(db, "error", st["firewall_error"], "warn", actor)
    if st.get("ip_forward") is False and st.get("ip_forward_note"):
        s.last_error, s.last_fix = st["ip_forward_note"], fix_for(st["ip_forward_note"])
        await add_event(db, "error", st["ip_forward_note"], "warn", actor)
    await add_event(db, "running", f"listening on {st.get('listen') or 'udp/' + str(s.port)}; server address {s.server_ip}", "info", actor)
    _BACKOFF["until"] = 0.0
    return True, None


def store_psk(s: VpnServer, public_key: str, psk: str) -> None:
    m = material(s)
    m.setdefault("psk", {})[public_key] = psk
    _save_material(s, m)


def drop_psk(s: VpnServer, public_key: Optional[str]) -> None:
    if not public_key:
        return
    m = material(s)
    if (m.get("psk") or {}).pop(public_key, None) is not None:
        _save_material(s, m)


async def stop(db, s: VpnServer, actor: str = "system", keep_enabled: bool = False) -> tuple[bool, Optional[str]]:
    if not keep_enabled:
        s.enabled = False
    try:
        await sidecar()._call("POST", "/server/stop", {}, timeout=45)
    except SidecarError as e:
        _set_state(s, "stopped", None)
        s.last_status = None
        await add_event(db, "stop", f"{e} — marked stopped", "warn", actor)
        return True, str(e)
    _set_state(s, "stopped", None)
    s.last_status = None
    await add_event(db, "stop", "by request" if actor != "system" else "by the manager", "info", actor)
    return True, None


def _apply_status(s: VpnServer, st: dict) -> None:
    keep = {k: st.get(k) for k in ("listen", "since", "up_for_s", "ip_forward", "ip_forward_note", "firewall", "firewall_error", "peer_count",
                                   "connected", "updated", "assigned_ip") if st.get(k) is not None}
    s.last_status = keep or None


# ── refresh (from the manager loop) ─────────────────────────────────────────

async def refresh(db) -> int:
    """Pull /server/status, reconcile the row and every profile's live facts; restart with back-off when the
    admin wants it up. Returns the number of state changes. Called by vpn.service.tick()."""
    s = await db.get(VpnServer, SERVER_ID)
    if s is None:
        return 0
    if SIDECAR.get("checked_at") is None:
        await probe()
    changed = 0
    if not SIDECAR.get("reachable"):
        if s.state in ("running", "starting") and _set_state(s, "error", SIDECAR.get("error")):
            await add_event(db, "error", SIDECAR.get("error"), "error")
            changed += 1
        return changed
    try:
        st = await sidecar()._call("GET", "/server/status", timeout=10)
    except SidecarError as e:
        SIDECAR["error"] = str(e)
        return 0
    if not st.get("running"):
        if s.state in ("running", "starting"):
            reason = "the server is no longer present in the sidecar (container restarted?)"
            if _set_state(s, "error" if s.enabled else "stopped", reason if s.enabled else None):
                await add_event(db, "error" if s.enabled else "stop", reason, "warn")
                changed += 1
        profiles = await active_profiles(db)
        for p in profiles:
            if p.connected:
                p.connected = False
        if s.enabled and s.state != "starting" and time.monotonic() >= _BACKOFF["until"]:
            ok, _err = await start(db, s, "system")
            changed += 1
        return changed
    _apply_status(s, st)
    new = st.get("state") or "running"
    if _set_state(s, new, st.get("error") if new == "error" else None):
        changed += 1
        await add_event(db, "running" if new == "running" else "error", st.get("error") or f"state {new}", "info" if new == "running" else "error")
    # peers → profiles
    profiles = (await db.execute(select(VpnProfiles).where(VpnProfiles.protocol == s.protocol))).scalars().all()
    by_cn = {p.cn: p for p in profiles if p.cn}
    by_pk = {p.public_key: p for p in profiles if p.public_key}
    seen: set[int] = set()
    now = _now()
    for peer in st.get("peers") or []:
        p = by_cn.get(peer.get("cn")) if peer.get("cn") else by_pk.get(peer.get("public_key"))
        if p is None:
            continue
        seen.add(p.id)
        hs = peer.get("last_handshake")
        if hs:
            p.last_handshake = datetime.fromtimestamp(int(hs), tz=timezone.utc)
        if peer.get("connected_since"):
            cs = datetime.fromtimestamp(int(peer["connected_since"]), tz=timezone.utc)
            if p.connected_since != cs:
                p.connected_since = cs
        if peer.get("endpoint"):
            p.endpoint = str(peer["endpoint"])[:255]
        if peer.get("rx_bytes") is not None:
            p.rx_bytes, p.tx_bytes = int(peer.get("rx_bytes") or 0), int(peer.get("tx_bytes") or 0)
        live = bool(peer.get("connected_since")) or (peer.get("handshake_age_s") is not None and peer["handshake_age_s"] <= 180)
        if live and not p.connected:
            p.connected = True
            if not p.connected_since:
                p.connected_since = now
            await add_event(db, "peer_up", f"{p.name} from {p.endpoint or '?'} → {p.assigned_ip}", "info", profile_id=p.id)
            changed += 1
        elif not live and p.connected:
            p.connected = False
            await add_event(db, "peer_down", f"{p.name} ({p.endpoint or '?'}): " + ("no handshake for %ss" % peer.get("handshake_age_s") if peer.get("handshake_age_s") else "gone"),
                            "info", profile_id=p.id)
            changed += 1
    for p in profiles:
        if p.id not in seen and p.connected:
            p.connected = False
            await add_event(db, "peer_down", f"{p.name}: disconnected", "info", profile_id=p.id)
            changed += 1
    return changed


# ── agents enrolling through the VPN ───────────────────────────────────────

def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


async def profile_for_token(db, token: str, agent_name: str) -> Optional[VpnProfiles]:
    h = token_hash(token)
    return (await db.execute(select(VpnProfiles).where(VpnProfiles.enroll_token_hash == h, VpnProfiles.agent_name == agent_name,
                                                        VpnProfiles.revoked_at.is_(None)))).scalars().first()


def in_subnet(ip: str, subnet: str) -> bool:
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(subnet, strict=False)
    except ValueError:
        return False
