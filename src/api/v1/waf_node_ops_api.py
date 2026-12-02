"""WAF gateway node operations (v9.13.0): restart a node from the console, and read its containers
and logs over SSH.

    GET    /waf/admin/ssh-identity                      the console's SSH public key (never the private key)
    POST   /waf/admin/ssh-identity                      create it; replace it (super admin, acknowledged)
    GET    /waf/admin/nodes/{id}/access                 how the console reaches the host over SSH
    PUT    /waf/admin/nodes/{id}/access
    DELETE /waf/admin/nodes/{id}/access
    POST   /waf/admin/nodes/{id}/access/test            connect, store the host key, find podman / docker
    POST   /waf/admin/nodes/{id}/access/forget-host-key
    POST   /waf/admin/nodes/{id}/remote                 read-only: containers, a container's log, inspect, journalctl
    GET    /waf/admin/nodes/{id}/restart-plan           which route a restart would take and what to acknowledge
    POST   /waf/admin/nodes/{id}/restart                restart (acknowledged)
    GET    /waf/admin/restarts                          the restarts asked for, with how each ended
"""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from auth.jwt_auth import verify_token
from db.db import get_async_db
from models.waf_model import WafGateways
from models.waf_ops_model import WafNodeAccess, WafNodeRestarts
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit
from waf_engine import node_restart as NR
from waf_engine import node_ssh as SSH

waf_node_ops_router = APIRouter(prefix="/waf/admin")


def _admin(user: dict):
    if user.get("role") not in ("super_admin", "admin"):
        raise HTTPException(403, "only an admin can restart WAF gateways or read their hosts")


def _who(user: dict) -> str:
    return str(user.get("email") or user.get("sub") or user.get("username") or "unknown")[:255]


async def _node(db: AsyncSession, nid: int) -> WafGateways:
    g = await db.get(WafGateways, nid)
    if not g:
        raise HTTPException(404, "gateway not found")
    return g


async def _access(db: AsyncSession, nid: int) -> Optional[WafNodeAccess]:
    return (await db.execute(select(WafNodeAccess).where(WafNodeAccess.gateway_id == nid))).scalars().first()


def _access_out(a: Optional[WafNodeAccess]) -> Optional[dict]:
    if not a:
        return None
    return {"host": a.host, "port": a.port, "username": a.username, "use_sudo": a.use_sudo, "runtime": a.runtime,
            "container": a.container, "host_key_fingerprint": a.host_key_fp,
            "host_key_at": a.host_key_at.isoformat() if a.host_key_at else None,
            "last_test_at": a.last_test_at.isoformat() if a.last_test_at else None, "last_test_ok": a.last_test_ok,
            "last_test_error": a.last_test_error, "updated_by": a.updated_by, "ssh_key_id": a.ssh_key_id,
            "ready": bool(a.host_key and a.last_test_ok)}


async def _suggest_host(db: AsyncSession, g: WafGateways) -> Optional[str]:
    from models.cloud_model import WafCloudNodes
    cn = (await db.execute(select(WafCloudNodes).where(WafCloudNodes.gateway_id == g.id).order_by(WafCloudNodes.id.desc()))).scalars().first()
    for v in ((cn.public_ip if cn else None), *((g.public_ips or [])[:1]), (g.node or {}).get("host_ip"), g.remote_ip,
              (cn.private_ip if cn else None)):
        if v:
            return str(v)
    return None


async def _keys(db: AsyncSession, g: WafGateways) -> dict:
    """v9.15.1: the stored SSH keys the console could sign in with, and which of them were attached to this
    node's machine when RADIS created it. Never the keys themselves."""
    from models.cloud_model import SshKeys, WafCloudNodes
    cn = (await db.execute(select(WafCloudNodes).where(WafCloudNodes.gateway_id == g.id).order_by(WafCloudNodes.id.desc()))).scalars().first()
    rows = (await db.execute(select(SshKeys).order_by(SshKeys.name))).scalars().all()
    attached = set(cn.ssh_key_ids or []) if cn else set()
    if cn and cn.mode == "automatic":
        attached |= {k.id for k in rows if k.add_to_gateways}
    spec = (cn.provider_spec or {}) if cn else {}
    image = str(spec.get("image") or spec.get("image_name") or getattr(cn, "image_name", "") or "") if cn else ""
    keys = [{"id": k.id, "name": k.name, "fingerprint": k.fingerprint, "has_private_key": bool(k.private_enc), "attached": k.id in attached} for k in rows]
    usable = [k for k in keys if k["has_private_key"]]
    best = next((k for k in usable if k["attached"]), None)
    return {"keys": keys, "creation_key": best, "attached_without_private": [k["name"] for k in keys if k["attached"] and not k["has_private_key"]],
            "cloud": bool(cn), "suggested_user": SSH.default_user(getattr(cn, "provider", None), image) if cn else None}


# ── the console's key ────────────────────────────────────────────────────────
class IdentityIn(BaseModel):
    replace: bool = Field(False, description="make a new key pair; every host then needs the new public key")
    acknowledged: bool = False


@waf_node_ops_router.get("/ssh-identity")
async def ssh_identity(username: str = Query("guardlynx", max_length=32), db: AsyncSession = Depends(get_async_db),
                       user: dict = Depends(verify_token)):
    """The SSH public key the console signs in to gateway hosts with, its SHA256 fingerprint, and
    the lines an administrator runs once on a host to let it in (a user limited to the container
    tool and journalctl). `identity` is null until the key was created. The private key is stored
    encrypted and is never returned. Admin only."""
    _admin(user)
    row = await SSH.get_identity(db)
    return standard_success_response(data={"identity": SSH.identity_out(row), "library": SSH.HAVE_SSH,
                                           "setup": SSH.setup_lines(username, row.public_key) if row else None},
                                     message="console SSH key")


@waf_node_ops_router.post("/ssh-identity", status_code=201)
async def make_ssh_identity(body: IdentityIn, request: Request, db: AsyncSession = Depends(get_async_db),
                            user: dict = Depends(verify_token)):
    """Creates the console's SSH key pair (ed25519) when there is none. With replace=true a new pair
    replaces it: only a super admin, and only with acknowledged=true, because every host stops
    accepting the console until the new public key is put on it (400 without it). Raises 503 when
    the SSH library is not installed on the server."""
    _admin(user)
    cur = await SSH.get_identity(db)
    if cur and not body.replace:
        return standard_success_response(data={"identity": SSH.identity_out(cur)}, message="the console already has a key")
    if cur:
        if user.get("role") != "super_admin":
            raise HTTPException(403, "only a super admin can replace the console's SSH key")
        if not body.acknowledged:
            raise HTTPException(400, "acknowledge that every gateway host needs the new public key before the console can reach it again")
    try:
        k = SSH.generate_identity()
    except SSH.SshError as e:
        raise HTTPException(503, str(e))
    from models.waf_ops_model import WafSshIdentity
    from utils.crypto import encrypt
    row = WafSshIdentity(public_key=k["public_key"], fingerprint=k["fingerprint"], private_enc=encrypt(k["private"]), created_by=_who(user))
    db.add(row)
    if cur:
        await db.delete(cur)
        for a in (await db.execute(select(WafNodeAccess))).scalars().all():
            a.last_test_ok, a.last_test_error = False, "the console's key was replaced: put the new public key on the host and press Test"
    await audit(db, request, action="waf.ssh_identity.replace" if cur else "waf.ssh_identity.create", actor=user,
                target_type="waf_ssh_identity", target_id=k["fingerprint"], detail={"fingerprint": k["fingerprint"]}, commit=False)
    await db.commit()
    return standard_success_response(data={"identity": SSH.identity_out(row)}, message="console SSH key created")


# ── access to one host ───────────────────────────────────────────────────────
class AccessIn(BaseModel):
    host: str = Field(max_length=255)
    port: int = Field(22, ge=1, le=65535)
    username: str = Field("guardlynx", max_length=32)
    use_sudo: bool = True
    container: str = Field("sentinel-waf", max_length=128)
    ssh_key_id: Optional[int] = Field(None, description="v9.15.1: sign in with this stored SSH key (its private half must be stored); absent = the console's own key")


class AckIn(BaseModel):
    acknowledged: bool = False


@waf_node_ops_router.get("/nodes/{nid}/access")
async def get_access(nid: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """How the console reaches this gateway's host over SSH (host, port, user, container tool,
    the stored host key's fingerprint, the last Test), the console's public key, the setup lines
    for the host, a suggested address when nothing is stored, and the journal units offered.
    v9.15.1: `keys` = the stored SSH keys (name, fingerprint, whether the private half is stored,
    whether the key was attached to this node's machine at creation), `creation_key` = the one to
    use, `suggested_user` = the user that key belongs to on the machine. Admin only. Raises 404 for
    an unknown node."""
    _admin(user)
    g = await _node(db, nid)
    a = await _access(db, nid)
    ident = await SSH.get_identity(db)
    return standard_success_response(data={
        "node": {"id": g.id, "name": g.name}, "access": _access_out(a), "identity": SSH.identity_out(ident), **(await _keys(db, g)),
        "library": SSH.HAVE_SSH, "suggested_host": None if a else await _suggest_host(db, g),
        "setup": SSH.setup_lines(a.username if a else "guardlynx", ident.public_key, a.container if a else "sentinel-waf") if ident else None,
        "units": list(SSH.UNITS), "tail": {"min": SSH.TAIL_MIN, "max": SSH.TAIL_MAX, "default": SSH.TAIL_DEFAULT}}, message="access")


@waf_node_ops_router.put("/nodes/{nid}/access")
async def put_access(nid: int, body: AccessIn, request: Request, db: AsyncSession = Depends(get_async_db),
                     user: dict = Depends(verify_token)):
    """Stores how the console reaches the host. `ssh_key_id` (v9.15.1) signs in with a stored SSH key
    whose private half is stored - the key attached when the machine was created; without it the
    console's own key is used. Root is refused with the console's own key. Changing the host or
    the port forgets the stored host key, so Test must be pressed again. Creates the console's key
    when there is none yet. Admin only. Raises 400 for an invalid host, user or container name,
    404 for an unknown node."""
    _admin(user)
    g = await _node(db, nid)
    try:
        v = SSH.validate_access(body.host, body.port, body.username, body.container, allow_root=bool(body.ssh_key_id))
    except SSH.SshError as e:
        raise HTTPException(400, str(e))
    if body.ssh_key_id:
        from models.cloud_model import SshKeys
        k = await db.get(SshKeys, body.ssh_key_id)
        if k is None:
            raise HTTPException(400, "the chosen SSH key does not exist (Cloud & SSH keys)")
        if not k.private_enc:
            raise HTTPException(400, f"the private half of “{k.name}” is not stored: add it under Cloud & SSH keys first")
    else:
        try:
            await SSH.get_identity(db, create=True, actor=_who(user))
        except SSH.SshError as e:
            raise HTTPException(503, str(e))
    a = await _access(db, nid)
    if a is None:
        a = WafNodeAccess(gateway_id=nid, **v)
        db.add(a)
    else:
        if (a.host, a.port) != (v["host"], v["port"]):
            a.host_key = a.host_key_fp = a.host_key_at = None
        if ((a.host, a.port, a.username, a.container) != (v["host"], v["port"], v["username"], v["container"]) or a.use_sudo != body.use_sudo
                or (a.ssh_key_id or None) != (body.ssh_key_id or None)):
            a.last_test_ok, a.last_test_error, a.runtime = None, None, None
        a.host, a.port, a.username, a.container = v["host"], v["port"], v["username"], v["container"]
    a.use_sudo, a.updated_by, a.ssh_key_id = body.use_sudo, _who(user), body.ssh_key_id or None
    await audit(db, request, action="waf.gateway.access.update", actor=user, target_type="waf_gateway", target_id=g.name,
                detail={**v, "use_sudo": body.use_sudo, "ssh_key_id": body.ssh_key_id or None}, commit=False)
    await db.commit()
    return standard_success_response(data={"access": _access_out(a)}, message="saved - press Test")


@waf_node_ops_router.delete("/nodes/{nid}/access")
async def delete_access(nid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Removes the stored SSH access of the host (the console can no longer read its containers or
    restart it over SSH). The key on the host is not touched. Admin only."""
    _admin(user)
    g = await _node(db, nid)
    a = await _access(db, nid)
    if a:
        await db.delete(a)
        await audit(db, request, action="waf.gateway.access.delete", actor=user, target_type="waf_gateway", target_id=g.name, commit=False)
        await db.commit()
    return standard_success_response(data={"access": None}, message="SSH access removed")


async def _test(db: AsyncSession, a: WafNodeAccess, who: str) -> dict:
    ident = await SSH.identity_for(db, a) if a.ssh_key_id else await SSH.get_identity(db, create=True, actor=who)
    if ident is None:
        a.last_test_ok, a.last_test_error = False, SSH.no_key_reason(a)
        return {"ok": False, "error": SSH.no_key_reason(a), "code": "no_key"}
    try:
        return await SSH.test(db, a, ident)
    except SSH.SshError as e:
        text = str(e)
        if e.code == "denied" and a.ssh_key_id:            # the advice about the console's key does not apply
            text = (f"the host refused the key for user {a.username}. The key must be in that user's authorized_keys on the host - it is "
                    "when it was attached at creation and the user is the image's own (opc on Oracle Linux, ubuntu on Ubuntu, root on Linode). "
                    "Try the other user name.")
            a.last_test_error = text
        return {"ok": False, "error": text, "code": e.code}


class CreationKeyIn(BaseModel):
    username: Optional[str] = Field(None, max_length=32, description="default: the user of the machine's image")
    ssh_key_id: Optional[int] = None
    port: int = Field(22, ge=1, le=65535)


@waf_node_ops_router.post("/nodes/{nid}/access/creation-key")
async def access_from_creation_key(nid: int, body: CreationKeyIn, request: Request, db: AsyncSession = Depends(get_async_db),
                                   user: dict = Depends(verify_token)):
    """v9.15.1: sets SSH access to this node's host up in one step with the key that was attached when its
    machine was created (or `ssh_key_id`): host = the machine's address, user = the image's user (or
    `username`), then the same Test as the button - the host key is stored at this first contact. No
    line has to be run on the host. Returns the Test result and the access. Admin only, audited. Raises
    400 when no stored key with its private half fits, or no address of the node is known; 404."""
    _admin(user)
    g = await _node(db, nid)
    info = await _keys(db, g)
    key = next((k for k in info["keys"] if k["id"] == body.ssh_key_id), None) if body.ssh_key_id else info["creation_key"]
    if key is None or not key["has_private_key"]:
        missing = info["attached_without_private"]
        raise HTTPException(400, ("the private half of the key attached to this machine is not stored: add it under Cloud & SSH keys "
                                  f"({', '.join(missing)})") if missing else
                            "no stored SSH key with its private half belongs to this node: add the private key under Cloud & SSH keys, "
                            "or choose a key under Host logs > SSH access")
    host = await _suggest_host(db, g)
    if not host:
        raise HTTPException(400, "no address of this node is known: enter it under Host logs > SSH access")
    username = (body.username or info["suggested_user"] or "opc").strip()
    try:
        v = SSH.validate_access(host, body.port, username, "sentinel-waf", allow_root=True)
    except SSH.SshError as e:
        raise HTTPException(400, str(e))
    a = await _access(db, nid)
    if a is None:
        a = WafNodeAccess(gateway_id=nid, **v)
        db.add(a)
    else:
        if (a.host, a.port) != (v["host"], v["port"]):
            a.host_key = a.host_key_fp = a.host_key_at = None
        a.host, a.port, a.username, a.container = v["host"], v["port"], v["username"], v["container"]
        a.last_test_ok, a.last_test_error, a.runtime = None, None, None
    a.use_sudo, a.updated_by, a.ssh_key_id = username != "root", _who(user), key["id"]
    await db.flush()
    res = await _test(db, a, _who(user))
    await audit(db, request, action="waf.gateway.access.creation_key", actor=user, target_type="waf_gateway", target_id=g.name,
                outcome="success" if res.get("ok") else "failure", detail={"host": host, "username": username, "key": key["name"], "code": res.get("code")},
                commit=False)
    await db.commit()
    return standard_success_response(data={**res, "access": _access_out(a), "key": {"id": key["id"], "name": key["name"]}},
                                     message=f"signed in to {host} as {username} with “{key['name']}”" if res.get("ok") else "saved, but the test did not succeed")


@waf_node_ops_router.post("/nodes/{nid}/access/test")
async def test_access(nid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Connects to the host with the console's key. The first successful contact stores the host's
    key (shown as a fingerprint); later connections refuse a host whose key differs. Also finds
    whether podman or docker holds the gateway container and whether sudo works without a
    password. Returns {ok, note, runtime, host_key_fingerprint, host_key_first_seen,
    container_found}; a failed connection is returned as ok=false with the sentence in `error`,
    not as an HTTP error. Admin only. Raises 400 when no access is stored."""
    _admin(user)
    g = await _node(db, nid)
    a = await _access(db, nid)
    if not a:
        raise HTTPException(400, "store the host, port and user first")
    res = await _test(db, a, _who(user))
    await audit(db, request, action="waf.gateway.access.test", actor=user, target_type="waf_gateway", target_id=g.name,
                outcome="success" if res.get("ok") else "failure", detail={"host": a.host, "code": res.get("code")}, commit=False)
    await db.commit()
    return standard_success_response(data={**res, "access": _access_out(a)}, message="tested")


@waf_node_ops_router.post("/nodes/{nid}/access/forget-host-key")
async def forget_host_key(nid: int, body: AckIn, request: Request, db: AsyncSession = Depends(get_async_db),
                          user: dict = Depends(verify_token)):
    """Forgets the stored host key, so the next Test stores the key the host presents then. For a
    host that was reinstalled. Needs acknowledged=true (400 without it): if the host was not
    reinstalled, a changed key means something else answers at its address. Admin only."""
    _admin(user)
    g = await _node(db, nid)
    a = await _access(db, nid)
    if not a:
        raise HTTPException(400, "no SSH access is stored for this node")
    if not body.acknowledged:
        raise HTTPException(400, "acknowledge that the host was reinstalled or its SSH key was changed on purpose")
    old = a.host_key_fp
    a.host_key = a.host_key_fp = a.host_key_at = None
    a.last_test_ok, a.last_test_error = None, None
    await audit(db, request, action="waf.gateway.access.forget_host_key", actor=user, target_type="waf_gateway", target_id=g.name,
                detail={"fingerprint": old}, commit=False)
    await db.commit()
    return standard_success_response(data={"access": _access_out(a)}, message="host key forgotten - press Test")


# ── read-only actions on the host ────────────────────────────────────────────
class RemoteIn(BaseModel):
    action: str = Field(pattern="^(ps|logs|inspect|journal)$")
    container: Optional[str] = Field(None, max_length=128)
    unit: Optional[str] = Field(None, max_length=128)
    tail: Optional[int] = Field(None, description="lines from the end (10 to 2000, default 200)")


@waf_node_ops_router.post("/nodes/{nid}/remote")
async def remote(nid: int, body: RemoteIn, request: Request, db: AsyncSession = Depends(get_async_db),
                 user: dict = Depends(verify_token)):
    """Runs one read-only action on the gateway host over SSH and returns its output:
    `ps` (every container: name, image, status), `logs` {container, tail} (the container's
    output, with timestamps), `inspect` {container} (state, restarts, health, mounts,
    environment), `journal` {unit, tail} (journalctl of a systemd unit). No other command can be
    run. Values that look like secrets (TOKEN=, PASSWORD=, ...) are replaced by ***. Every call is
    in the audit log (who, node, action, container / unit - not the output). A failed connection
    or command is returned as ok=false with the sentence in `error`. Admin only. Raises 400 when
    SSH access is not set up or an argument is invalid."""
    _admin(user)
    g = await _node(db, nid)
    a = await _access(db, nid)
    ident = await SSH.identity_for(db, a) if a else None
    if not a or not ident:
        raise HTTPException(400, SSH.no_key_reason(a) if a else "SSH access to this host is not set up: store host and user, then press Test")
    try:
        cmd = SSH.build(body.action, a, container=body.container, unit=body.unit, tail=body.tail)
    except SSH.SshError as e:
        raise HTTPException(400, str(e))
    from utils.crypto import decrypt
    target = body.container or a.container if body.action in ("logs", "inspect") else body.unit if body.action == "journal" else None
    data = {"action": body.action, "target": target, "host": a.host, "runtime": a.runtime, "tail": SSH.clamp_tail(body.tail)
            if body.action in ("logs", "journal") else None}
    try:
        r = await SSH.run(a, decrypt(ident.private_enc), cmd)
        fail = SSH.command_failure(body.action, a, r)
        if fail:
            data.update(ok=False, error=fail)
        elif body.action == "ps":
            data.update(ok=True, containers=SSH.ps_rows(r["out"]))
        elif body.action == "inspect":
            data.update(ok=True, **SSH.inspect_view(r["out"]))
        else:
            text = SSH.redact(r["out"])
            data.update(ok=True, text=text, lines=text.count("\n") + (1 if text and not text.endswith("\n") else 0), truncated=r["truncated"])
    except SSH.SshError as e:
        data.update(ok=False, error=str(e), code=e.code)
    await audit(db, request, action="waf.gateway.remote", actor=user, target_type="waf_gateway", target_id=g.name,
                outcome="success" if data.get("ok") else "failure",
                detail={"action": body.action, "target": target, "host": a.host, "tail": data.get("tail")})
    return standard_success_response(data=data, message=body.action)


# ── restart ──────────────────────────────────────────────────────────────────
class RestartIn(BaseModel):
    acknowledged: bool = False
    action: str = Field("restart", pattern="^(restart|stop|start)$", description="v9.14: restart, stop or start")
    hard: bool = Field(False, description="v9.14: forced - no clean shutdown, requests in progress are cut")
    route: Optional[str] = Field(None, pattern="^(sync|cloud|ssh)$", description="absent = the route the plan chose")


@waf_node_ops_router.get("/nodes/{nid}/restart-plan")
async def restart_plan(nid: int, action: str = Query("restart", pattern="^(restart|stop|start)$"), hard: bool = False,
                       db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """What a restart of this node would do: its state, the three routes (sync = through the
    gateway's own connection, cloud = restart of its virtual machine, ssh = container restart from
    the console) each with `available` and the reason when not, the route chosen, whether it is
    the last healthy node of its group, the sentence to acknowledge, and the commands to run on
    the host itself. `chosen` is null when no route can reach the node. Nothing is changed.
    v9.14: `action` = restart | stop | start and `hard` (forced) - each route says whether it can
    do that (a cloud without a hard restart says so; stop and start are not possible through the
    gateway's own connection).
    Admin only. Raises 404 for an unknown node."""
    _admin(user)
    return standard_success_response(data=await NR.plan(db, await _node(db, nid), action, hard), message=f"{action} plan")


@waf_node_ops_router.post("/nodes/{nid}/restart", status_code=202)
async def restart(nid: int, body: RestartIn, request: Request, db: AsyncSession = Depends(get_async_db),
                  user: dict = Depends(verify_token)):
    """Restarts, stops or starts a gateway node (v9.14: `action`, and `hard` for a forced restart
    or stop). Restart and stop need acknowledged=true (400 without it); start does not. `route` picks sync, cloud
    or ssh; absent, the plan's choice is used. Written to the audit log as waf.gateway.restart
    with the route, who asked, the acknowledgement and whether it was the last healthy node of its
    group, and to WAF > Logs. The answer is the restart record; GET /waf/admin/restarts shows
    whether the node came back. Admin only. Raises 404 for an unknown node, 400 when the route
    cannot reach the node or the node is a stopped standby, 409 when the same action was sent to
    this node less than a minute ago (an earlier, different action that has not ended is marked
    superseded and does not block), 502 when the cloud or the host refused."""
    _admin(user)
    g = await _node(db, nid)
    if not body.acknowledged and body.action != "start":
        raise HTTPException(400, f"a {body.action} must be acknowledged: tick the box that says what it interrupts")
    p = await NR.plan(db, g, body.action, body.hard)
    if p["refuse"]:
        raise HTTPException(400, p["refuse"])
    route = body.route or p["chosen"]
    if not route:
        raise HTTPException(400, "no route can reach this node from the console: " + "; ".join(
            f"{r['route']}: {r['why_not']}" for r in p["routes"] if not r["available"]) + ". Use the host commands.")
    r = next(x for x in p["routes"] if x["route"] == route)
    if not r["available"]:
        raise HTTPException(400, f"this route cannot be used: {r['why_not']}")
    under = (await db.execute(select(WafNodeRestarts).where(WafNodeRestarts.gateway_id == nid, WafNodeRestarts.state == "sent")
                              .order_by(WafNodeRestarts.id.desc()))).scalars().first()
    if under and not NR.resolve(under, g):
        # v9.15: an earlier action that has not ended no longer blocks a different one (a stop after a restart
        # that never came back, a start after a stop). Only the SAME action sent in the last minute is refused,
        # so a double click does not send it twice.
        from datetime import datetime, timezone
        age = (datetime.now(timezone.utc) - under.requested_at).total_seconds()
        same = (under.action or "restart") == body.action and bool(under.hard) == bool(body.hard and body.action != "start")
        if same and age < 60:
            raise HTTPException(409, f"the same {body.action} of {g.name} was sent {int(age)} s ago by {under.actor}: "
                                     f"wait {int(60 - age)} s before sending it again")
        under.state = "superseded"
        under.error = f"replaced by a later {('hard ' if body.hard and body.action != 'start' else '') + body.action} before it ended"
    name = g.name
    try:
        row = await NR.execute(db, g, route, _who(user), p)
    except NR.RestartError as e:
        await db.rollback()
        await audit(db, request, action="waf.gateway.restart", actor=user, target_type="waf_gateway", target_id=name,
                    outcome="failure", detail={"route": route, "action": body.action, "hard": body.hard, "acknowledged": body.acknowledged, "error": str(e)[:500]})
        raise HTTPException(502, str(e))
    await audit(db, request, action="waf.gateway.restart", actor=user, target_type="waf_gateway", target_id=name,
                detail={"route": route, "action": body.action, "hard": body.hard, "acknowledged": body.acknowledged, "last_healthy": p["last_healthy"], "status_before": p["node"]["status"],
                        "provider": (row.detail or {}).get("provider")}, commit=False)
    await db.commit()
    return standard_success_response(data={"restart": NR.restart_out(row), "plan": p},
                                     message=f"{('hard ' if p['hard'] else '') + body.action} of {name} sent {NR.ROUTE_LABEL[route]}")


@waf_node_ops_router.get("/restarts")
async def restarts(node_id: Optional[int] = None, limit: int = Query(20, ge=1, le=100), db: AsyncSession = Depends(get_async_db),
                   user: dict = Depends(verify_token)):
    """The restarts asked for from the console, newest first: route, who, when, the node's state
    and last error before it (the outage cause), and the outcome - `back` with the seconds it
    took, `sent` while waiting, `not_back` when the node did not report a new start in time
    (4 minutes; 15 for a virtual-machine restart), or `failed`. Admin only."""
    _admin(user)
    q = select(WafNodeRestarts).order_by(WafNodeRestarts.id.desc()).limit(limit)
    if node_id is not None:
        q = q.where(WafNodeRestarts.gateway_id == node_id)
    rows = (await db.execute(q)).scalars().all()
    changed = False
    for r in rows:
        if r.state == "sent":
            changed = NR.resolve(r, await db.get(WafGateways, r.gateway_id)) or changed
    if changed:
        await db.commit()
    return standard_success_response(data=[NR.restart_out(r) for r in rows], message="restarts")


# ── update gateway nodes, the chosen ones, one after the other (v9.15.0) ─────
class UpdateIn(BaseModel):
    node_ids: list[int] = Field(min_length=1, max_length=50, description="in the order they are to be updated")
    acknowledged: bool = False
    allow_last: bool = Field(False, description="also update a node that is the only healthy one of its group")


@waf_node_ops_router.get("/gateway-updates")
async def gateway_updates(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """v9.15.0: what the update button needs: `latest_version` (the gateway package this server offers),
    every node with its version, `needs_update`, `can_update` and - when it cannot - `why_not` (SSH access
    not set up, already on the version, a stopped standby ...), its group, `healthy_peers` and
    `last_healthy`; `job` = the job that runs now or the last one, with each node's state (waiting,
    running, done, failed, skipped, not_started), message and the end of update-gateway.sh's output.
    Admin only."""
    from waf_engine import gateway_update as GU
    from models.waf_ops_model import WafGatewayUpdateJobs
    _admin(user)
    live = await GU.running(db)
    await db.commit()
    last = live or (await db.execute(select(WafGatewayUpdateJobs).order_by(WafGatewayUpdateJobs.id.desc()))).scalars().first()
    return standard_success_response(data={**(await GU.candidates(db)), "job": GU.job_out(last), "running": live is not None}, message="gateway updates")


@waf_node_ops_router.post("/gateway-updates", status_code=202)
async def gateway_updates_start(body: UpdateIn, request: Request, db: AsyncSession = Depends(get_async_db),
                                user: dict = Depends(verify_token)):
    """v9.15.0: updates the chosen gateway nodes to the server's gateway package, ONE AFTER THE OTHER in the
    order given. For each node the console starts update-gateway.sh on the host over SSH, waits until it
    ends and until the node reports the new version, and only then goes on. A node that fails stops the
    job: the nodes after it are not touched (update-gateway.sh rolls its own node back). Needs
    acknowledged=true (400 without it): each node restarts for 10 to 30 seconds. A node that is the only
    healthy one of its group is refused unless allow_last=true. Audited as waf.gateway.update. Admin only.
    Raises 400 when a chosen node cannot be updated (with the reason), 409 when a job is running."""
    from waf_engine import gateway_update as GU
    from models.waf_ops_model import WafGatewayUpdateJobs
    _admin(user)
    if not body.acknowledged:
        raise HTTPException(400, "an update must be acknowledged: each node restarts for 10 to 30 seconds while it is updated")
    if await GU.running(db):
        raise HTTPException(409, "a gateway update is running: wait until it ends, or stop it")
    c = await GU.candidates(db)
    if not c["latest_version"]:
        raise HTTPException(400, "this server has no gateway package to offer (its gateway folder is missing)")
    by = {n["id"]: n for n in c["nodes"]}
    ids = list(dict.fromkeys(body.node_ids))
    bad = [f"{by[i]['name']}: {by[i]['why_not']}" if i in by else f"node {i}: not found" for i in ids if i not in by or not by[i]["can_update"]]
    if bad:
        raise HTTPException(400, "cannot update - " + "; ".join(bad))
    last = [by[i]["name"] for i in ids if by[i]["last_healthy"]]
    if last and not body.allow_last:
        raise HTTPException(400, f"{', '.join(last)} is the only healthy node of its group: its sites are offline while it restarts. "
                                 "Allow that explicitly, or leave it out.")
    j = WafGatewayUpdateJobs(state="running", actor=_who(user), target_version=c["latest_version"], allow_last=body.allow_last,
                             nodes=[{"id": i, "name": by[i]["name"], "state": "waiting", "from": by[i]["version"], "to": None, "message": None}
                                    for i in ids])
    db.add(j)
    await db.flush()
    await audit(db, request, action="waf.gateway.update", actor=user, target_type="waf_gateway_update", target_id=j.id,
                detail={"nodes": [by[i]["name"] for i in ids], "to": c["latest_version"], "acknowledged": True, "allow_last": body.allow_last},
                commit=False)
    await db.commit()
    GU.start(j.id)
    return standard_success_response(data={"job": GU.job_out(j)}, message=f"updating {len(ids)} node(s) to {c['latest_version']}, one after the other")


@waf_node_ops_router.post("/gateway-updates/{job_id}/stop")
async def gateway_updates_stop(job_id: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """v9.15.0: stops a running update job AFTER the node that is being updated now: that node finishes (an
    update is never cut in the middle), the nodes after it are not started. Admin only. Raises 404 for an
    unknown job, 400 when it is not running."""
    from waf_engine import gateway_update as GU
    from models.waf_ops_model import WafGatewayUpdateJobs
    _admin(user)
    j = await db.get(WafGatewayUpdateJobs, job_id)
    if j is None:
        raise HTTPException(404, "no such update job")
    if j.state != "running" or not GU.alive(j):
        raise HTTPException(400, "this job is not running")
    j.stop_requested = True
    await audit(db, request, action="waf.gateway.update.stop", actor=user, target_type="waf_gateway_update", target_id=job_id, commit=False)
    await db.commit()
    return standard_success_response(data={"job": GU.job_out(j)}, message="the job stops after the node that is being updated now")
