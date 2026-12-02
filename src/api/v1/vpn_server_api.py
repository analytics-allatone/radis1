"""Remote-access VPN server (v9.1.x) — Administration → VPN → Remote access (/app/vpn?tab=remote).

RADIS itself as the OpenVPN or WireGuard *server*: branch offices, laptops, admins and
endpoint agents on the internet connect in and reach the console (8000), the MQTT broker
(1883/8883, DNAT to the broker container) and the syslog port (514 → 5514) at the server's tunnel
address instead of over public ports. Key material (CA, server and client keys, tls-crypt,
preshared keys) is Fernet-encrypted in vpn_server.secrets_enc / vpn_profiles.secret_enc, never
returned — except inside the client profile, which can be downloaded exactly once.

Console (JWT, admin):
    GET    /vpn/server                       configuration + live status + profiles + sidecar
    PUT    /vpn/server                       save configuration (protocol, port, subnet, endpoint, pushed routes, DNS, full access)
    POST   /vpn/server/start | /stop
    GET    /vpn/server/profiles
    POST   /vpn/server/profiles              add (name, kind agent|user|site)
    GET    /vpn/server/profiles/{id}/download   the .ovpn / .conf — ONCE
    PATCH  /vpn/server/profiles/{id}         rename
    POST   /vpn/server/profiles/{id}/revoke  CRL / peer removal applied live
    DELETE /vpn/server/profiles/{id}         revoked profiles only
    GET    /vpn/server/events
    GET    /vpn/server/enroll-command        install command that enrolls an agent through the VPN (Installation page)
Installer (no login, token-gated, rate-limited):
    POST   /vpn/server/profile-by-token      {token, agent_name} → the agent's profile, once, before enrollment burns the token
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.v1.agent_enroll_api import mint_enrollment
from auth.jwt_auth import verify_token
from core.settings import settings
from db.db import get_async_db
from models.agent_enrollment_model import AgentEnrollments
from models.agent_model import Agents
from models.vpn_model import VpnProfiles, VpnServerEvents
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit
from utils.rate_limit import SlidingWindowLimiter, client_ip, enforce
from vpn import pki
from vpn import server as RS
from vpn import service as S

vpn_server_router = APIRouter(prefix="/vpn/server")
vpn_server_public_router = APIRouter(prefix="/vpn/server")
_profile_limiter = SlidingWindowLimiter(20, 300)

WIREGUARD_WINDOWS_MSI = "https://download.wireguard.com/windows-client/wireguard-amd64-0.5.3.msi"


def _admin(user: dict):
    if user.get("role") not in ("super_admin", "admin"):
        raise HTTPException(403, "only an admin can manage the remote-access VPN server")


def _who(user: dict) -> str:
    return user.get("email") or user.get("sub") or "console"


class ServerIn(BaseModel):
    protocol: str = Field(description="openvpn | wireguard")
    port: int = Field(ge=1, le=65535)
    subnet: str = Field(min_length=9, max_length=32, description="clients' network, e.g. 10.88.0.0/24; the server takes .1")
    public_endpoint: str = Field(min_length=1, max_length=253, description="public IP / DNS name remote machines connect to")
    push_routes: list[str] = Field(default_factory=list, description="extra networks routed through the tunnel (CIDR)")
    dns: list[str] = Field(default_factory=list)
    full_access: bool = False


class ProfileIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    kind: str = Field("user", description="agent | user | site")


class ProfilePatch(BaseModel):
    name: str = Field(min_length=1, max_length=120)


class ByToken(BaseModel):
    token: str = Field(min_length=20)
    agent_name: str = Field(min_length=1, max_length=128)


def _public_base(request: Request) -> str:
    """Same rule as main.py: PUBLIC_BASE_URL, else the reverse-proxy headers, else the request."""
    if settings.public_base_url:
        return settings.public_base_url.rstrip("/")
    proto = request.headers.get("x-forwarded-proto")
    host = request.headers.get("x-forwarded-host") or request.headers.get("host")
    if proto and host:
        return f"{proto}://{host}"
    return str(request.base_url).rstrip("/")


async def _snapshot(db: AsyncSession) -> dict:
    s = await RS.get_or_create(db)
    profiles = (await db.execute(select(VpnProfiles).order_by(VpnProfiles.revoked_at.is_not(None), VpnProfiles.name))).scalars().all()
    pub = [RS.public_profile(p) for p in profiles]
    if S.SIDECAR.get("checked_at") is None:
        await S.probe()
    return {"server": RS.public_server(s), "profiles": pub, "sidecar": dict(S.SIDECAR),
            "summary": {"profiles": sum(1 for p in pub if not p["revoked_at"]), "connected": sum(1 for p in pub if p["connected"]),
                        "revoked": sum(1 for p in pub if p["revoked_at"])},
            "generated_at": RS._iso(RS._now())}


# ── server ──────────────────────────────────────────────────────────────────

@vpn_server_router.get("")
async def get_server(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The remote-access server: configuration (protocol, UDP port, subnet, public endpoint, pushed routes,
    DNS, full access), live state from the sidecar (listening, peers, ip_forward, firewall), the CA /
    server-key fingerprints, every profile with its live facts (connected, endpoint, handshake, bytes),
    the sidecar health and a warning when the configured port is not the one docker-compose publishes.
    Never a key. Admin only."""
    _admin(user)
    try:
        await RS.refresh(db)
        await db.commit()
    except Exception as e:  # noqa: BLE001
        await db.rollback()
        S.SIDECAR.update(error=f"refresh failed: {type(e).__name__}: {e}")
    return standard_success_response(data=await _snapshot(db), message="remote-access VPN server")


@vpn_server_router.put("")
async def save_server(body: ServerIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Saves the configuration and generates the key material on first save (OpenVPN: CA + server
    certificate + tls-crypt key; WireGuard: server key pair). 400 names the problem (subnet not private /
    too small, port used by RADIS, default route pushed, endpoint with a port). Changing the protocol is
    refused (409) while active profiles of the old protocol exist — revoke them first. A running server
    keeps the old settings until Stop + Start (the response says so). Admin only, audited."""
    _admin(user)
    s = await RS.get_or_create(db)
    if body.protocol not in pki.PROTOCOLS:
        raise HTTPException(400, "protocol must be openvpn or wireguard")
    try:
        subnet = pki.validate_subnet(body.subnet)
        port = pki.validate_port(body.port)
        endpoint = pki.validate_endpoint(body.public_endpoint)
        routes = pki.validate_push_routes(body.push_routes, subnet)
        dns = pki.validate_dns(body.dns)
    except pki.PkiError as e:
        raise HTTPException(400, str(e)) from None
    changed = []
    if body.protocol != s.protocol:
        if await RS.active_profiles(db, s.protocol):
            raise HTTPException(409, f"active {pki.PROTOCOL_LABELS[s.protocol]} profiles exist — revoke them before switching the protocol")
        s.protocol = body.protocol
        changed.append("protocol")
    if str(subnet) != s.subnet:
        if await RS.active_profiles(db):
            raise HTTPException(409, "active profiles have addresses in the current subnet — revoke them before changing it")
        s.subnet, s.server_ip = str(subnet), pki.server_address(subnet)
        changed.append("subnet")
    s.server_ip = pki.server_address(subnet)
    for k, v in (("port", port), ("public_endpoint", endpoint), ("push_routes", routes), ("dns", dns), ("full_access", bool(body.full_access))):
        if getattr(s, k) != v:
            setattr(s, k, v)
            changed.append(k)
    RS.ensure_material(s, s.protocol, _who(user))
    s.updated_by = _who(user)
    if not s.created_by:
        s.created_by = _who(user)
    note = " — the running server still uses the previous settings: Stop, then Start to apply" if s.state in ("running", "starting") and changed else ""
    await RS.add_event(db, "saved", f"changed: {', '.join(changed) or 'nothing'}{note}", actor=_who(user))
    await audit(db, request, action="vpn.server.save", actor=user, target_type="vpn_server", target_id="remote-access",
                detail={"changed": changed, "protocol": s.protocol, "port": s.port, "subnet": s.subnet, "full_access": s.full_access}, commit=False)
    await db.commit()
    await db.refresh(s)
    return standard_success_response(data=RS.public_server(s), message="remote-access server saved" + note)


@vpn_server_router.post("/start")
async def start_server(request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Sends the server configuration, the CRL / peer list and the key material to the sidecar and brings the
    server up (enabled = true: the manager restarts it after a sidecar or API restart). A failure is a 200
    with state error, last_error and last_fix. 409 when not configured, 503 when the sidecar is unreachable.
    Admin only, audited."""
    _admin(user)
    s = await RS.get_or_create(db)
    if not s.secrets_enc or not s.public_endpoint:
        raise HTTPException(409, "configure the server first (protocol, port, subnet, public endpoint) and Save")
    await S.probe()
    if not S.SIDECAR["reachable"]:
        raise HTTPException(503, S.SIDECAR["error"] or "VPN sidecar unreachable")
    ok, err = await RS.start(db, s, _who(user))
    await audit(db, request, action="vpn.server.start", actor=user, target_type="vpn_server", target_id="remote-access",
                outcome="success" if ok else "failure", detail={"error": err}, commit=False)
    await db.commit()
    await db.refresh(s)
    return standard_success_response(data=RS.public_server(s), message="server running" if s.state == "running" else
                                     ("starting — the status updates in a few seconds" if ok else f"start failed: {err}"))


@vpn_server_router.post("/quick-start")
async def quick_start(request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """v9.7.2 - one button: when the server was never configured, saves it with defaults (WireGuard, the UDP
    port docker-compose publishes, client network 10.88.0.0/24, public endpoint = the host name or address this
    console is opened with - PUBLIC_BASE_URL when set) and starts it; when it is configured, just starts it.
    Started means enabled: RADIS brings it back after a restart or an update until Stop is pressed. The
    answer is the server as GET returns it, plus `defaults_applied` (the values that were chosen, to check).
    409 when the address in the browser is not one remote machines can use (localhost) - Configure it then;
    503 when the VPN container is not running. Admin only, audited (vpn.server.save / vpn.server.start)."""
    from urllib.parse import urlsplit
    _admin(user)
    s = await RS.get_or_create(db)
    applied = None
    if not s.secrets_enc or not s.public_endpoint:
        host = urlsplit(_public_base(request)).hostname or ""
        if not host or host in ("localhost", "127.0.0.1", "::1", "0.0.0.0") or host.endswith(".local"):
            raise HTTPException(409, f"the console is opened as '{host or 'unknown'}', which remote machines cannot reach: press Configure and "
                                     f"enter the server's public IP address or DNS name")
        await S.probe()
        if not S.SIDECAR["reachable"]:
            raise HTTPException(503, S.SIDECAR["error"] or "VPN container unreachable")
        applied = {"protocol": "wireguard", "port": RS.published_port(), "subnet": s.subnet or "10.88.0.0/24", "public_endpoint": host}
        await save_server(ServerIn(**applied), request, db, user)
    out = await start_server(request, db, user)
    if applied and isinstance(getattr(out, "data", None), dict):
        out.data["defaults_applied"] = applied
    return out


@vpn_server_router.post("/stop")
async def stop_server(request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Stops the server (every client is disconnected) and sets enabled = false so the manager does not bring
    it back until Start is pressed. Admin only, audited."""
    _admin(user)
    s = await RS.get_or_create(db)
    ok, note = await RS.stop(db, s, _who(user))
    await audit(db, request, action="vpn.server.stop", actor=user, target_type="vpn_server", target_id="remote-access", detail={"note": note}, commit=False)
    await db.commit()
    await db.refresh(s)
    return standard_success_response(data=RS.public_server(s), message="server stopped" + (f" ({note})" if note else ""))


# ── profiles ────────────────────────────────────────────────────────────────

async def _profile(db: AsyncSession, pid: int) -> VpnProfiles:
    p = await db.get(VpnProfiles, pid)
    if not p:
        raise HTTPException(404, "profile not found")
    return p


@vpn_server_router.get("/profiles")
async def list_profiles(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Every client profile (active first) with kind, protocol, tunnel address, certificate name / public key,
    whether it can still be downloaded, live state (connected, real endpoint, handshake age, bytes), who
    created / downloaded / revoked it. Admin only."""
    _admin(user)
    rows = (await db.execute(select(VpnProfiles).order_by(VpnProfiles.revoked_at.is_not(None), VpnProfiles.name))).scalars().all()
    return standard_success_response(data=[RS.public_profile(p) for p in rows], message="VPN profiles")


@vpn_server_router.post("/profiles", status_code=201)
async def add_profile(body: ProfileIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Adds a client of the server's current protocol: next free tunnel address, its own certificate (OpenVPN,
    serial from the CA) or key pair + preshared key (WireGuard). The key material stays encrypted on the
    server until the profile is downloaded once. Applied live when the server is running. 409 when the
    server is not configured or the name exists. Admin only, audited."""
    _admin(user)
    s = await RS.get_or_create(db)
    if not s.secrets_enc or not s.public_endpoint:
        raise HTTPException(409, "configure the server first (protocol, port, subnet, public endpoint) and Save")
    try:
        p = await RS.create_profile(db, s, body.name, body.kind, _who(user))
    except pki.PkiError as e:
        raise HTTPException(400, str(e)) from None
    await audit(db, request, action="vpn.profile.create", actor=user, target_type="vpn_profile", target_id=p.name,
                detail={"kind": p.kind, "protocol": p.protocol, "ip": p.assigned_ip}, commit=False)
    await db.commit()
    await db.refresh(p)
    return standard_success_response(data=RS.public_profile(p), message=f"profile {p.name} added — download it now; the file is handed out once")


@vpn_server_router.get("/profiles/{pid}/download")
async def download_profile(pid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The client profile as a file (`.ovpn` with inline ca/cert/key/tls-crypt, or a wg-quick `.conf`) —
    exactly once: the client key is erased from the server afterwards and a second call is a 410 that says
    who downloaded it and when. 409 before the public endpoint is set. Admin only, audited."""
    _admin(user)
    s = await RS.get_or_create(db)
    p = await _profile(db, pid)
    try:
        fn, text = await RS.take_download(db, s, p, _who(user))
    except pki.PkiError as e:
        code = 410 if "already downloaded" in str(e) or "revoked" in str(e) else 409
        raise HTTPException(code, str(e)) from None
    await audit(db, request, action="vpn.profile.download", actor=user, target_type="vpn_profile", target_id=p.name, detail={"file": fn}, commit=False)
    await db.commit()
    return PlainTextResponse(text, headers={"Content-Disposition": f'attachment; filename="{fn}"', "X-Profile-Filename": fn,
                                            "Cache-Control": "no-store"})


@vpn_server_router.patch("/profiles/{pid}")
async def rename_profile(pid: int, body: ProfilePatch, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Renames a profile (the certificate name / key and the address stay). 409 on a duplicate name. Admin
    only, audited."""
    _admin(user)
    p = await _profile(db, pid)
    name = body.name.strip()
    if name != p.name and (await db.execute(select(VpnProfiles).where(VpnProfiles.name == name))).scalars().first():
        raise HTTPException(409, f"a profile named '{name}' already exists")
    old, p.name = p.name, name
    await RS.add_event(db, "renamed", f"{old} → {name}", actor=_who(user), profile_id=p.id)
    await audit(db, request, action="vpn.profile.rename", actor=user, target_type="vpn_profile", target_id=name, detail={"from": old}, commit=False)
    await db.commit()
    await db.refresh(p)
    return standard_success_response(data=RS.public_profile(p), message="profile renamed")


@vpn_server_router.post("/profiles/{pid}/revoke")
async def revoke_profile(pid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Revokes the profile: OpenVPN → the CRL is rebuilt and pushed to the sidecar, a connected client is
    killed through the management socket; WireGuard → the peer is removed from the interface. The stored
    key is erased. The response notes when the live apply failed (restart the server). Admin only, audited."""
    _admin(user)
    s = await RS.get_or_create(db)
    p = await _profile(db, pid)
    note = await RS.revoke(db, s, p, _who(user))
    await audit(db, request, action="vpn.profile.revoke", actor=user, target_type="vpn_profile", target_id=p.name, detail={"note": note}, commit=False)
    await db.commit()
    await db.refresh(p)
    return standard_success_response(data=RS.public_profile(p), message=f"profile {p.name} revoked" + (f" ({note})" if note else ""))


@vpn_server_router.delete("/profiles/{pid}")
async def delete_profile(pid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Deletes a revoked profile and its events (409 while it is active — revoke first, so the CRL keeps its
    serial). Admin only, audited."""
    _admin(user)
    p = await _profile(db, pid)
    if not p.revoked_at:
        raise HTTPException(409, "revoke the profile first")
    name = p.name
    await db.execute(delete(VpnServerEvents).where(VpnServerEvents.profile_id == pid))
    await db.delete(p)
    await audit(db, request, action="vpn.profile.delete", actor=user, target_type="vpn_profile", target_id=name, commit=False)
    await db.commit()
    return standard_success_response(data={"id": pid}, message=f"profile {name} deleted")


@vpn_server_router.get("/events")
async def server_events(limit: int = Query(100, ge=1, le=500), db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The server's event log, newest first: saved / start / running / stop / error / profile_added /
    downloaded / revoked / renamed / peer_up / peer_down with level, detail, actor and profile id. Admin only."""
    _admin(user)
    ev = (await db.execute(select(VpnServerEvents).order_by(VpnServerEvents.ts.desc(), VpnServerEvents.id.desc()).limit(limit))).scalars().all()
    return standard_success_response(data=[RS.event_public(e) for e in ev], message="VPN server events")


# ── agents through the VPN ──────────────────────────────────────────────────

@vpn_server_router.get("/enroll-command")
async def enroll_command(os: str, agent_name: str, group_name: Optional[str] = None, request: Request = None,
                         server: Optional[str] = None,
                         db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Installation page → "Enroll through VPN": creates an agent profile (kind agent, bound to a one-time
    enrollment token) and returns the install command. Linux: `setup.sh --vpn` fetches the profile with the
    token, installs openvpn / wireguard-tools from the distro repository, enables
    openvpn-client@guardlynx / wg-quick@guardlynx and points SERVER_IP at the server's tunnel address.
    Windows: WireGuard is installed silently from the official MSI (URL in the response; copy it next to the
    script on a PC without internet) and the profile becomes a tunnel service; OpenVPN on Windows is not
    automated — the response says what to install first. 409 when the server is not running. Admin only,
    audited. v9.3: `server` = the address picked on the Installation page (the installer downloads from it
    before the tunnel is up; inside the tunnel the agent uses the server's tunnel address); `commands` holds
    the shell-labelled cards {id, os, shell, label, command, what} for Windows PowerShell / cmd.exe and
    Linux bash."""
    _admin(user)
    agent_name = (agent_name or "").strip()
    if not agent_name or len(agent_name) > 128 or not all(c.isalnum() or c in "-_." for c in agent_name):
        raise HTTPException(422, "agent_name may contain letters, digits, '-', '_' and '.' only")
    if os not in ("linux", "windows"):
        raise HTTPException(422, "os must be linux or windows")
    s = await RS.get_or_create(db)
    if not s.secrets_enc or not s.public_endpoint:
        raise HTTPException(409, "configure and start the remote-access server first (Administration → VPN → Remote access)")
    if s.state != "running":
        raise HTTPException(409, f"the remote-access server is {s.state} — start it before enrolling agents through it")
    existing = (await db.execute(select(Agents).where(Agents.agent_name == agent_name))).scalars().first()
    if existing and existing.mac_address:
        raise HTTPException(409, "Agent already installed with this name; choose another name")
    group_arg = group_name if group_name not in (None, "", "None") else ""
    token = await mint_enrollment(db, agent_name=agent_name, group_name=group_arg or None, created_by=user.get("email"))
    # an earlier, unused agent profile for the same name is replaced
    for old in (await db.execute(select(VpnProfiles).where(VpnProfiles.agent_name == agent_name, VpnProfiles.kind == "agent",
                                                           VpnProfiles.revoked_at.is_(None)))).scalars().all():
        if old.secret_enc:
            await RS.revoke(db, s, old, _who(user))
    base_name = f"agent-{agent_name}"
    name = base_name
    n = 2
    while (await db.execute(select(VpnProfiles).where(VpnProfiles.name == name))).scalars().first():
        name = f"{base_name}-{n}"
        n += 1
    try:
        p = await RS.create_profile(db, s, name, "agent", _who(user), agent_name=agent_name, enroll_token=token)
    except pki.PkiError as e:
        raise HTTPException(400, str(e)) from None
    from agent_install import commands as CMD   # v9.3: chosen server address + shell-labelled cards
    try:
        base = CMD.base_url_for(server, public_base_url=None, browser_origin=_public_base(request)) if server else _public_base(request)
        cards = CMD.vpn_install_cards(base, agent_name, token, group_arg, s.protocol)
    except ValueError as e:
        raise HTTPException(422, str(e)) from None
    by_id = {c["id"]: c["command"] for c in cards}
    cmd = by_id["vpn-linux-bash"] if os == "linux" else by_id["vpn-windows-powershell"]
    notes = [f"The agent gets tunnel address {p.assigned_ip} and talks to RADIS at {s.server_ip} (console {s.server_ip}:8000, "
             f"MQTT {s.server_ip}:{settings.mqtt_port}, syslog {s.server_ip}:514) through the {pki.PROTOCOL_LABELS[s.protocol]} tunnel to "
             f"{s.public_endpoint}:{s.port}/udp.",
             "The token and the profile are valid once; generate a new command if the install fails half-way."]
    if os == "windows" and s.protocol == "wireguard":
        notes.append(f"The script installs WireGuard silently from {WIREGUARD_WINDOWS_MSI} (official download). PC without internet: download that MSI "
                     "elsewhere, copy it to C:\\sentinel-agent\\wireguard-amd64.msi before running the command.")
    if os == "windows" and s.protocol == "openvpn":
        notes.append("OpenVPN on Windows is not automated: install OpenVPN community edition 2.6 (https://openvpn.net/community-downloads/) "
                     "or OpenVPN Connect first; the script then drops the profile into C:\\Program Files\\OpenVPN\\config-auto and starts the "
                     "OpenVPNService. With OpenVPN Connect, import C:\\sentinel-agent\\guardlynx.ovpn by hand.")
    await audit(db, request, action="agent.install_command", actor=user, target_type="agent", target_id=agent_name,
                detail={"os": os, "group": group_arg or None, "vpn": s.protocol, "profile": p.name}, commit=False)
    await db.commit()
    return standard_success_response(data={"installation_command": cmd, "commands": cards, "server_url": base, "protocol": s.protocol, "profile": RS.public_profile(p), "notes": notes,
                                           "server_ip": s.server_ip, "wireguard_msi": WIREGUARD_WINDOWS_MSI if os == "windows" else None},
                                     message=f"VPN installation command generated (token valid for {settings.enroll_token_ttl_minutes} minutes)")


@vpn_server_public_router.post("/profile-by-token")
async def profile_by_token(body: ByToken, request: Request, db: AsyncSession = Depends(get_async_db)):
    """Called by the installers (no login; rate-limited per IP) with the enrollment token from a VPN install
    command, *before* POST /agent-enroll burns it: returns the agent's profile text once (protocol, file
    name, the server's tunnel address, MQTT port) and erases the key on the server. 401 for a token that
    is unknown, used, expired, revoked, for another agent or without a VPN profile; 410 when the profile
    was already fetched."""
    enforce(_profile_limiter, client_ip(request))
    now = datetime.now(timezone.utc)
    row = (await db.execute(select(AgentEnrollments).where(AgentEnrollments.token_hash == RS.token_hash(body.token)))).scalars().first()
    if not row or row.revoked or row.used_at is not None or row.expires_at < now or row.agent_name != body.agent_name:
        _profile_limiter.hit(client_ip(request))
        await audit(db, request, action="vpn.profile.fetch", outcome="failure", target_type="agent", target_id=body.agent_name)
        raise HTTPException(401, "Invalid, expired or already used enrollment token")
    p = await RS.profile_for_token(db, body.token, body.agent_name)
    if p is None:
        _profile_limiter.hit(client_ip(request))
        raise HTTPException(401, "this enrollment token has no VPN profile — generate the command with 'Enroll through VPN'")
    s = await RS.get_or_create(db)
    try:
        fn, text = await RS.take_download(db, s, p, f"installer@{client_ip(request)}")
    except pki.PkiError as e:
        raise HTTPException(410, str(e)) from None
    await audit(db, request, action="vpn.profile.fetch", target_type="vpn_profile", target_id=p.name, detail={"agent": body.agent_name}, commit=False)
    await db.commit()
    return standard_success_response(data={"protocol": p.protocol, "filename": fn, "profile": text, "server_ip": s.server_ip,
                                           "assigned_ip": p.assigned_ip, "mqtt_port": settings.mqtt_port, "console_port": 8000},
                                     message="VPN profile")
