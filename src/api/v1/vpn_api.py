"""Site-to-site VPN connections (v9.1) — Administration → VPN connections (/app/vpn).

The RADIS server joins the customer's VPN as a client (WireGuard, OpenVPN or IPsec IKEv2)
through the sentinel-vpn sidecar container, so it reaches databases, servers and devices inside
the LAN. Secrets (keys, PSKs, certificates, whole profiles, user/password) are Fernet-encrypted
in vpn_connections.config_enc and never returned.

Console (JWT):
    GET    /vpn/status[?host=]                 every logged-in user: sidecar + connections (no secrets),
                                               and whether `host` sits inside a tunnel route and that tunnel's state
    GET    /vpn/connections                    admin: list + sidecar health
    POST   /vpn/connections                    admin: add (config by paste / file / fields, routes, DNS, auto-connect)
    GET    /vpn/connections/{id}
    PATCH  /vpn/connections/{id}               admin: edit (secrets only replaced when sent)
    DELETE /vpn/connections/{id}               admin: disconnects first
    POST   /vpn/connections/{id}/connect       admin
    POST   /vpn/connections/{id}/disconnect    admin
    POST   /vpn/connections/{id}/test          admin: ping / TCP connect / traceroute to host[:port] from the sidecar
    GET    /vpn/connections/{id}/events        event log
    POST   /vpn/sidecar/check                  admin: re-probe the sidecar now
"""
from __future__ import annotations

import json
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select, delete
from sqlalchemy.ext.asyncio import AsyncSession

from auth.jwt_auth import verify_token
from core.settings import settings
from db.db import get_async_db
from models.vpn_model import VpnConnections, VpnEvents
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit
from utils.crypto import decrypt, encrypt
from vpn import parsers as P
from vpn import service as S

vpn_router = APIRouter(prefix="/vpn")


def _admin(user: dict):
    if user.get("role") not in ("super_admin", "admin"):
        raise HTTPException(403, "only an admin can manage VPN connections")


def _who(user: dict) -> str:
    return user.get("email") or user.get("sub") or "console"


def _local_nets():
    extra = [x for x in (settings.vpn_local_cidrs or "").split(",") if x.strip()]
    return P.local_networks(extra)


class ConnectionIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    kind: str = Field(description="wireguard | openvpn | ipsec")
    config_text: Optional[str] = Field(None, max_length=400_000, description="wg-quick file or .ovpn profile (paste or file)")
    fields: Optional[dict] = Field(None, description="WireGuard fields (private_key, address, peer_public_key, endpoint, preshared_key, "
                                                     "persistent_keepalive, mtu) or IPsec fields (remote_gateway, auth, psk, local_id, remote_id, "
                                                     "client_cert, client_key, ca_cert, ike_proposal, esp_proposal, local_ts, virtual_ip, dpd_delay)")
    username: Optional[str] = Field(None, max_length=255, description="OpenVPN auth-user-pass")
    password: Optional[str] = Field(None, max_length=512)
    routes: list[str] = Field(default_factory=list, description="LAN networks sent through the tunnel (CIDR)")
    dns: list[str] = Field(default_factory=list)
    auto_connect: bool = True
    enabled: bool = True


class ConnectionPatch(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=120)
    config_text: Optional[str] = Field(None, max_length=400_000)
    fields: Optional[dict] = None
    username: Optional[str] = Field(None, max_length=255)
    password: Optional[str] = Field(None, max_length=512)
    routes: Optional[list[str]] = None
    dns: Optional[list[str]] = None
    auto_connect: Optional[bool] = None
    enabled: Optional[bool] = None


class TestIn(BaseModel):
    host: str = Field(min_length=1, max_length=253, description="IP or host name inside the LAN")
    port: Optional[int] = Field(None, ge=1, le=65535)
    traceroute: bool = True


async def _conn(db: AsyncSession, cid: int) -> VpnConnections:
    c = await db.get(VpnConnections, cid)
    if not c:
        raise HTTPException(404, "VPN connection not found")
    return c


async def _check_overlap(db: AsyncSession, routes: list[str], exclude: Optional[int]) -> None:
    others = (await db.execute(select(VpnConnections).where(VpnConnections.enabled.is_(True)))).scalars().all()
    for o in others:
        if o.id == exclude:
            continue
        hit = P.routes_overlap(routes, o.routes or [])
        if hit:
            raise HTTPException(409, f"route {hit[0]} overlaps {hit[1]} of connection '{o.name}' — a LAN network can go through one tunnel only")


def _secret_to_fields(kind: str, s: dict) -> dict:
    if kind == "wireguard":
        return {"private_key": s.get("private_key"), "address": ", ".join(s.get("address") or []), "peer_public_key": s.get("peer_public_key"),
                "preshared_key": s.get("preshared_key") or "", "endpoint": s.get("endpoint"), "persistent_keepalive": s.get("persistent_keepalive"),
                "mtu": s.get("mtu") or ""}
    if kind == "ipsec":
        return {"remote_gateway": s.get("remote_gateway"), "auth": s.get("auth"), "psk": s.get("psk") or "", "local_id": s.get("local_id") or "",
                "remote_id": s.get("remote_id"), "client_cert": s.get("client_cert"), "client_key": s.get("client_key"), "ca_cert": s.get("ca_cert"),
                "ike_proposal": s.get("ike"), "esp_proposal": s.get("esp"), "local_ts": s.get("local_ts") or "", "virtual_ip": s.get("virtual_ip", True),
                "dpd_delay": s.get("dpd_delay", 30), "mobike": s.get("mobike", False)}
    return {}


def _parse(kind: str, config_text, fields, username, password, routes) -> tuple[dict, dict, list]:
    try:
        return P.parse(kind, config_text=config_text, fields=fields, username=username, password=password, routes=routes)
    except P.ConfigError as e:
        raise HTTPException(400, str(e)) from None


def _routes(routes: list[str]) -> list[str]:
    try:
        return P.validate_routes(routes, _local_nets())
    except P.ConfigError as e:
        raise HTTPException(400, str(e)) from None


def _dns(dns: list[str]) -> list[str]:
    try:
        return P.validate_dns(dns)
    except P.ConfigError as e:
        raise HTTPException(400, str(e)) from None


# ── status for everyone ────────────────────────────────────────────────────

@vpn_router.get("/status")
async def vpn_status(host: Optional[str] = Query(None, max_length=253), db: AsyncSession = Depends(get_async_db),
                     user: dict = Depends(verify_token)):
    """Sidecar reachability (and its /health: tools, kernel WireGuard or userspace fallback) plus every
    connection's public state (name, kind, routes, state, since, handshake age, bytes, assigned IP,
    endpoint, last error + fix — never a key). With ?host=<ip>, data.host.tunnel says whether that
    address is inside a tunnel route and whether that tunnel is down, for pages that monitor a host
    behind the VPN (DB health banner). Any logged-in user."""
    return standard_success_response(data=await S.snapshot(db, host), message="VPN status")


# ── CRUD (admin) ────────────────────────────────────────────────────────────

@vpn_router.get("/connections")
async def list_connections(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Lists VPN connections with live state (refreshed from the sidecar when it is reachable) and the
    sidecar's health. Secrets are never included; config_summary carries only endpoint, tunnel address,
    key fingerprints, IDs and proposals. Admin only."""
    _admin(user)
    try:
        await S.refresh(db)
        await db.commit()
    except Exception as e:  # noqa: BLE001 — a failing refresh must not hide the list
        await db.rollback()
        S.SIDECAR.update(error=f"refresh failed: {type(e).__name__}: {e}")
    snap = await S.snapshot(db)
    return standard_success_response(data=snap, message="VPN connections")


@vpn_router.post("/connections", status_code=201)
async def add_connection(body: ConnectionIn, request: Request, db: AsyncSession = Depends(get_async_db),
                         user: dict = Depends(verify_token)):
    """Adds a connection. kind wireguard: a wg-quick file in config_text or the fields; openvpn: the
    .ovpn profile in config_text (inline <ca>/<cert>/<key>; username/password when it uses
    auth-user-pass); ipsec: the IKEv2 fields (remote gateway, PSK or client certificate + key + CA,
    IDs, proposals). routes = the LAN networks to send through the tunnel (default: the file's
    AllowedIPs / route lines); each is checked against the server's own networks (Docker bridge,
    loopback, 0.0.0.0/0 are refused with the reason) and against other connections (409 on overlap).
    Everything secret is stored Fernet-encrypted and never returned. With auto_connect the manager
    brings it up at once and after every restart. Admin only, audited. 400 names the exact problem."""
    _admin(user)
    name = body.name.strip()
    if (await db.execute(select(VpnConnections).where(VpnConnections.name == name))).scalars().first():
        raise HTTPException(409, "a VPN connection with this name already exists")
    if body.kind not in P.KINDS:
        raise HTTPException(400, "kind must be wireguard, openvpn or ipsec")
    secret, summary, route_in = _parse(body.kind, body.config_text, body.fields, body.username, body.password, body.routes)
    routes = _routes(route_in)
    await _check_overlap(db, routes, None)
    dns = _dns(body.dns) or (secret.get("dns") or [])
    c = VpnConnections(name=name, kind=body.kind, config_enc=encrypt(json.dumps(secret)), config_summary=summary, routes=routes, dns=dns,
                       auto_connect=body.auto_connect, enabled=body.enabled, desired="up" if body.auto_connect else "down",
                       state="disconnected", state_since=S._now(), created_by=_who(user), updated_by=_who(user))
    db.add(c)
    await db.flush()
    await S.add_event(db, c.id, "saved", f"created ({P.KIND_LABELS[body.kind]}, endpoint {summary.get('endpoint')}, routes {', '.join(routes)})",
                      actor=_who(user))
    await audit(db, request, action="vpn.connection.create", actor=user, target_type="vpn_connection", target_id=name,
                detail={"kind": body.kind, "endpoint": summary.get("endpoint"), "routes": routes, "auto_connect": body.auto_connect}, commit=False)
    await db.commit()
    await S.rebuild(db)
    msg = "VPN connection saved"
    if body.auto_connect and body.enabled:
        await db.refresh(c)
        ok, err = await S.connect(db, c, _who(user))
        await db.commit()
        msg = "VPN connection saved and connecting" if ok else f"VPN connection saved; connect failed: {err}"
    await db.refresh(c)
    return standard_success_response(data=S.public(c), message=msg)


@vpn_router.get("/connections/{cid}")
async def get_connection(cid: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """One connection (public fields, never the configuration) with its last 50 events. Admin only."""
    _admin(user)
    c = await _conn(db, cid)
    ev = (await db.execute(select(VpnEvents).where(VpnEvents.connection_id == cid).order_by(VpnEvents.ts.desc()).limit(50))).scalars().all()
    return standard_success_response(data={**S.public(c), "events": [_event(e) for e in ev]}, message="VPN connection")


def _event(e: VpnEvents) -> dict:
    return {"id": e.id, "ts": S._iso(e.ts), "level": e.level, "event": e.event, "detail": e.detail, "actor": e.actor}


@vpn_router.patch("/connections/{cid}")
async def patch_connection(cid: int, body: ConnectionPatch, request: Request, db: AsyncSession = Depends(get_async_db),
                           user: dict = Depends(verify_token)):
    """Edits a connection: name, routes, DNS, auto-connect, enabled, and the configuration when sent
    (config_text replaces the file; `fields` are merged over the stored ones for WireGuard / IPsec —
    an empty psk / private_key keeps the stored value; username/password update an OpenVPN profile's
    credentials). The whole configuration is re-validated. A connected tunnel keeps running on the
    old configuration until Disconnect + Connect (the response says so). Admin only, audited."""
    _admin(user)
    c = await _conn(db, cid)
    changed: list[str] = []
    if body.name is not None and body.name.strip() != c.name:
        if (await db.execute(select(VpnConnections).where(VpnConnections.name == body.name.strip(), VpnConnections.id != cid))).scalars().first():
            raise HTTPException(409, "a VPN connection with this name already exists")
        c.name = body.name.strip()
        changed.append("name")
    stored = json.loads(decrypt(c.config_enc) or "{}")
    config_changed = False
    secret, summary = stored, dict(c.config_summary or {})
    route_in = list(body.routes) if body.routes is not None else list(c.routes or [])
    if body.config_text and body.config_text.strip():
        if c.kind == "ipsec":
            raise HTTPException(400, "IPsec connections are edited through the fields, not a file")
        username = body.username if body.username is not None else stored.get("username")
        password = body.password if body.password else stored.get("password")
        secret, summary, file_routes = _parse(c.kind, body.config_text, None, username, password, route_in)
        if body.routes is None and not c.routes:
            route_in = file_routes
        config_changed = True
    elif body.fields is not None and c.kind in ("wireguard", "ipsec"):
        merged = _secret_to_fields(c.kind, stored)
        for k, v in body.fields.items():
            if v is None or (isinstance(v, str) and not v.strip() and k in ("psk", "private_key", "preshared_key", "client_cert", "client_key", "ca_cert")):
                continue   # blank secret = keep the stored one
            merged[k] = v
        secret, summary, _ = _parse(c.kind, None, merged, None, None, route_in)
        config_changed = True
    elif c.kind == "openvpn" and (body.username is not None or body.password):
        username = body.username if body.username is not None else stored.get("username")
        password = body.password if body.password else stored.get("password")
        secret, summary, _ = _parse(c.kind, stored.get("profile"), None, username, password, route_in)
        config_changed = True
    if config_changed:
        c.config_enc = encrypt(json.dumps(secret))
        c.config_summary = summary
        changed.append("config")
    if body.routes is not None or config_changed:
        routes = _routes(route_in)
        await _check_overlap(db, routes, cid)
        if routes != list(c.routes or []):
            c.routes = routes
            changed.append("routes")
    if body.dns is not None:
        c.dns = _dns(body.dns)
        changed.append("dns")
    if body.auto_connect is not None and body.auto_connect != c.auto_connect:
        c.auto_connect = body.auto_connect
        changed.append("auto_connect")
    if body.enabled is not None and body.enabled != c.enabled:
        c.enabled = body.enabled
        changed.append("enabled")
        if not c.enabled and c.state in ("connected", "connecting"):
            await S.disconnect(db, c, _who(user))
    c.updated_by = _who(user)
    note = ""
    if c.state in ("connected", "connecting") and set(changed) & {"config", "routes", "dns"}:
        note = " — the running tunnel still uses the previous settings: Disconnect, then Connect to apply"
    await S.add_event(db, c.id, "saved", f"changed: {', '.join(changed) or 'nothing'}{note}", actor=_who(user))
    await audit(db, request, action="vpn.connection.update", actor=user, target_type="vpn_connection", target_id=c.name,
                detail={"changed": changed, "routes": c.routes if "routes" in changed else None}, commit=False)
    await db.commit()
    await S.rebuild(db)
    await db.refresh(c)
    return standard_success_response(data=S.public(c), message="VPN connection saved" + note)


@vpn_router.delete("/connections/{cid}")
async def delete_connection(cid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Disconnects (if up) and deletes the connection, its encrypted configuration and its events.
    Admin only, audited."""
    _admin(user)
    c = await _conn(db, cid)
    if c.state in ("connected", "connecting"):
        await S.disconnect(db, c, _who(user))
    name = c.name
    await db.execute(delete(VpnEvents).where(VpnEvents.connection_id == cid))
    await db.delete(c)
    await audit(db, request, action="vpn.connection.delete", actor=user, target_type="vpn_connection", target_id=name, commit=False)
    await db.commit()
    await S.rebuild(db)
    return standard_success_response(data={"id": cid}, message=f"VPN connection {name} deleted")


# ── actions ─────────────────────────────────────────────────────────────────

@vpn_router.post("/connections/{cid}/connect")
async def connect_connection(cid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Sends the configuration to the sidecar and brings the tunnel up (desired = up; the manager keeps
    retrying with back-off if it drops). Returns the connection with its new state; a failure is a
    200 with state error, last_error and last_fix (what to change). 409 when the connection is
    disabled, 503 when the sidecar is unreachable. Admin only, audited."""
    _admin(user)
    c = await _conn(db, cid)
    if not c.enabled:
        raise HTTPException(409, "this connection is disabled — enable it first")
    await S.probe()
    if not S.SIDECAR["reachable"]:
        raise HTTPException(503, S.SIDECAR["error"] or "VPN sidecar unreachable")
    ok, err = await S.connect(db, c, _who(user))
    await audit(db, request, action="vpn.connection.connect", actor=user, target_type="vpn_connection", target_id=c.name,
                outcome="success" if ok else "failure", detail={"error": err}, commit=False)
    await db.commit()
    await db.refresh(c)
    return standard_success_response(data=S.public(c), message="tunnel up" if c.state == "connected" else
                                     ("connecting — the status updates in a few seconds" if ok else f"connect failed: {err}"))


@vpn_router.post("/connections/{cid}/disconnect")
async def disconnect_connection(cid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Brings the tunnel down and sets desired = down, so auto-connect does not bring it back until
    Connect is pressed again. Admin only, audited."""
    _admin(user)
    c = await _conn(db, cid)
    ok, note = await S.disconnect(db, c, _who(user))
    await audit(db, request, action="vpn.connection.disconnect", actor=user, target_type="vpn_connection", target_id=c.name,
                detail={"note": note}, commit=False)
    await db.commit()
    await db.refresh(c)
    return standard_success_response(data=S.public(c), message="tunnel down" + (f" ({note})" if note else ""))


@vpn_router.post("/connections/{cid}/test")
async def test_connection(cid: int, body: TestIn, request: Request, db: AsyncSession = Depends(get_async_db),
                          user: dict = Depends(verify_token)):
    """Reachability test from inside the sidecar (the API's network namespace): ping (3 probes, avg
    RTT), optional TCP connect to host:port, traceroute summary (12 hops max) and which interface the
    kernel would use for the host (via_tunnel). The host should be inside one of the connection's
    routes — the response says when it is not. The result is stored as last_test and logged as an
    event. Admin only, audited; 503 when the sidecar is unreachable."""
    _admin(user)
    c = await _conn(db, cid)
    await S.probe()
    if not S.SIDECAR["reachable"]:
        raise HTTPException(503, S.SIDECAR["error"] or "VPN sidecar unreachable")
    try:
        r = await S.sidecar().test(body.host.strip(), body.port, body.traceroute)
    except S.SidecarError as e:
        raise HTTPException(503, str(e)) from None
    inside = S.tunnel_for_sync(r.get("resolved") or body.host)
    r["in_route"] = bool(inside and inside["connection_id"] == c.id)
    r["note"] = None if r["in_route"] else (f"{body.host} is not inside this connection's routes ({', '.join(c.routes or [])}) — the test went "
                                             "through the server's normal network" if not inside else
                                             f"{body.host} belongs to connection '{inside['name']}', not this one")
    if c.state != "connected":
        r["note"] = (r["note"] + "; " if r["note"] else "") + f"the tunnel is {c.state}"
    c.last_test_at = S._now()
    c.last_test = {"target": f"{body.host}{':' + str(body.port) if body.port else ''}", "ok": r.get("ok"), "ping": r.get("ping"),
                   "tcp": r.get("tcp"), "via_tunnel": r.get("via_tunnel"), "hops": len((r.get("traceroute") or {}).get("hops") or [])}
    ping = r.get("ping") or {}
    tcp = r.get("tcp")
    summary = (f"{c.last_test['target']}: ping {'ok' if ping.get('ok') else 'no reply'}"
               + (f" {ping.get('avg_ms')} ms" if ping.get("avg_ms") is not None else "")
               + (f", tcp {'open' if tcp.get('ok') else 'closed: ' + str(tcp.get('error'))}" if tcp else "")
               + (f", via {r.get('via_interface')}" if r.get("via_interface") else ""))
    await S.add_event(db, c.id, "test", summary, "info" if r.get("ok") else "warn", _who(user))
    await audit(db, request, action="vpn.connection.test", actor=user, target_type="vpn_connection", target_id=c.name,
                outcome="success" if r.get("ok") else "failure", detail={"target": c.last_test["target"]}, commit=False)
    await db.commit()
    return standard_success_response(data=r, message=summary)


@vpn_router.get("/connections/{cid}/events")
async def connection_events(cid: int, limit: int = Query(100, ge=1, le=500), db: AsyncSession = Depends(get_async_db),
                            user: dict = Depends(verify_token)):
    """The connection's event log, newest first: connect / connected / disconnect / error /
    handshake_lost / test / saved / sidecar with level, detail and actor. Admin only."""
    _admin(user)
    await _conn(db, cid)
    ev = (await db.execute(select(VpnEvents).where(VpnEvents.connection_id == cid).order_by(VpnEvents.ts.desc()).limit(limit))).scalars().all()
    return standard_success_response(data=[_event(e) for e in ev], message="VPN events")


@vpn_router.post("/sidecar/check")
async def sidecar_check(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Probes the sidecar's /health now and returns it: reachable, tools found (wg, openvpn, ipsec),
    kernel WireGuard or userspace fallback, /dev/net/tun, token set, active tunnels — with the exact
    reason and command when it is not reachable. Admin only."""
    _admin(user)
    return standard_success_response(data=await S.probe(), message="sidecar checked")
