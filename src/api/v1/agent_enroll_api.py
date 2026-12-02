"""
api/v1/agent_enroll_api.py — secure agent onboarding.

Before: anyone who could reach :8000 could download the binary, register any
agent name, and connect to the broker with the shared password baked into the
agent source.

Now:
  POST /api/v1/agent-enroll        (installer, unauthenticated, token-gated)
      body: {token, agent_name, host_facts?}
      → verifies a one-time enrollment token minted by an admin, creates the
        agent row + group, provisions a per-agent broker account, and returns
        the connection details the installer writes to .env.

  POST /api/v1/agent-enroll/revoke (admin) — revoke an unused token
  GET  /api/v1/agent-enroll/pending (admin) — list outstanding tokens
"""
from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from core.settings import settings
from db.db import get_async_db
from models.agent_enrollment_model import AgentEnrollments
from models.agent_model import Agents, AgentGroups
from auth.jwt_auth import verify_admin_token
from utils.audit import audit
from utils.rate_limit import SlidingWindowLimiter, client_ip, enforce
from utils import mqtt_dynsec
from schemas.v1.standard_schema import standard_success_response

agent_enroll_router = APIRouter()

_enroll_limiter = SlidingWindowLimiter(20, 300)


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


async def mint_enrollment(db: AsyncSession, *, agent_name: str, group_name: Optional[str],
                          created_by: Optional[str], mqtt_host: Optional[str] = None) -> str:
    """Create a one-time token. Returns the RAW token (only time it's visible).
    v9.3: `mqtt_host` = the server address picked on the Installation page; enrollment hands it to the
    agent as its broker host (SERVER_IP in the agent's .env). None keeps MQTT_PUBLIC_HOST / MQTT_HOST."""
    raw = secrets.token_urlsafe(32)
    row = AgentEnrollments(
        token_hash=_hash(raw),
        agent_name=agent_name,
        group_name=(group_name or None) if group_name not in (None, "", "None") else None,
        created_by=created_by,
        org_id=_working_org(),   # v9.3: the agent joins the organization the token was created in
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=settings.enroll_token_ttl_minutes),
        mqtt_host=mqtt_host or None,
    )
    db.add(row)
    await db.commit()
    return raw


def _working_org():
    """v9.3: organization of the console user creating the token (auth/rbac.py), None = Default."""
    from auth.rbac import current_principal
    p = current_principal()
    return (p.org_id or p.home_org_id) if p else None


class EnrollRequest(BaseModel):
    token: str = Field(..., min_length=20)
    agent_name: str = Field(..., min_length=1, max_length=128)
    host_facts: Optional[dict] = None   # hostname/os/ips, optional


class EnrollResponse(BaseModel):
    agent_name: str
    mqtt_host: str
    mqtt_port: int
    mqtt_tls: bool
    mqtt_user: str
    mqtt_pass: str
    events_topic: str
    command_topic: str
    response_topic: str
    # v9.26.0: the CA certificate the agent verifies the broker with (PEM) when mqtt_tls is true and this server
    # uses its own CA; the port without encryption, for agents that reach the broker through the VPN tunnel
    mqtt_ca: Optional[str] = None
    mqtt_plain_port: Optional[int] = None


@agent_enroll_router.post("/agent-enroll", response_model=standard_success_response[EnrollResponse])
async def enroll_agent(req: EnrollRequest, request: Request, db: AsyncSession = Depends(get_async_db)):
    """Called by the agent installer (no login; rate-limited per IP) with a one-time enrollment token: creates
    or updates the agent row and its group, applies any host facts, provisions a per-agent broker account,
    marks the token used, audits it and returns the MQTT host/port/TLS/credentials and topics. 401 for a bad token, 503 if the broker fails.
    v9.3: mqtt_host is the server address chosen on the Installation page when the command was generated
    (stored with the token), else MQTT_PUBLIC_HOST / MQTT_HOST.
    v9.26.0: when encrypted agent connections are on (AGENT_MQTT_TLS), mqtt_tls is true, mqtt_port is the TLS
    port and mqtt_ca is the CA certificate (PEM) the agent must verify the broker with; mqtt_plain_port is the
    port without encryption (used only by agents that connect through the VPN tunnel)."""
    enforce(_enroll_limiter, client_ip(request))

    row = (await db.execute(
        select(AgentEnrollments).where(AgentEnrollments.token_hash == _hash(req.token)))
    ).scalars().first()

    now = datetime.now(timezone.utc)
    if (not row or row.revoked or row.used_at is not None or row.expires_at < now
            or row.agent_name != req.agent_name):
        _enroll_limiter.hit(client_ip(request))
        await audit(db, request, action="agent.enroll", outcome="failure",
                    target_type="agent", target_id=req.agent_name)
        raise HTTPException(status_code=401, detail="Invalid, expired or already used enrollment token")

    # group
    group_id = None
    if row.group_name:
        g = (await db.execute(select(AgentGroups).where(AgentGroups.group_name == row.group_name))).scalars().first()
        if not g:
            g = AgentGroups(group_name=row.group_name, org_id=row.org_id)
            db.add(g)
            await db.flush()
        if row.org_id is None or (g.org_id or row.org_id) == row.org_id:   # v9.3: never join another organization's group
            group_id = g.id

    # agent row (reinstall of an existing name is allowed only through a fresh token)
    agent = (await db.execute(select(Agents).where(Agents.agent_name == req.agent_name))).scalars().first()
    if not agent:
        agent = Agents(agent_name=req.agent_name, org_id=row.org_id)   # v9.3 organization of the token
        db.add(agent)
    elif row.org_id is not None and agent.org_id is None:
        agent.org_id = row.org_id
    if group_id:
        agent.group_id = group_id
    agent.status = "enrolled"
    facts = req.host_facts or {}
    valid_cols = set(Agents.__table__.columns.keys())
    for k, v in facts.items():
        if k in valid_cols and k not in ("id", "agent_name", "group_id"):
            setattr(agent, k, v)

    # broker account
    try:
        creds = await mqtt_dynsec.provision_agent(req.agent_name)
    except Exception as e:
        await db.rollback()
        raise HTTPException(status_code=503, detail=f"Could not provision broker account: {e}")

    row.used_at = now
    row.used_from_ip = client_ip(request)
    await db.commit()
    from auth import rbac as _rbac
    _rbac.invalidate()   # v9.3: the new agent is visible to its organization right away
    await audit(db, request, action="agent.enroll", target_type="agent", target_id=req.agent_name,
                detail={"group": row.group_name, "created_by": row.created_by})

    from utils.mqtt_utils import events_topic, command_topic, response_topic
    from agents import transport as _transport
    adv = _transport.advertised()   # v9.26.0: the encrypted port and the CA certificate when agent TLS is on
    res = EnrollResponse(
        agent_name=req.agent_name,
        mqtt_host=row.mqtt_host or settings.advertised_mqtt_host,   # v9.3: the address picked at install time
        mqtt_port=adv["port"],
        mqtt_tls=adv["tls"],
        mqtt_ca=adv["ca"],
        mqtt_plain_port=adv["plain_port"],
        mqtt_user=creds["mqtt_user"],
        mqtt_pass=creds["mqtt_pass"],
        events_topic=events_topic(req.agent_name),
        command_topic=command_topic(req.agent_name),
        response_topic=response_topic(req.agent_name),
    )
    return standard_success_response(data=res, message="Agent enrolled")


class RevokeRequest(BaseModel):
    agent_name: str


@agent_enroll_router.post("/agent-enroll/revoke")
async def revoke_enrollment(req: RevokeRequest, request: Request, db: AsyncSession = Depends(get_async_db),
                            user: dict = Depends(verify_admin_token)):
    """Revokes every unused, not-yet-revoked enrollment token issued for the given agent name (admin only),
    writes an audit entry and returns how many were revoked."""
    rows = (await db.execute(select(AgentEnrollments).where(
        AgentEnrollments.agent_name == req.agent_name,
        AgentEnrollments.used_at.is_(None),
        AgentEnrollments.revoked.is_(False)))).scalars().all()
    for r in rows:
        r.revoked = True
    await db.commit()
    await audit(db, request, action="agent.enroll.revoke", actor=user, target_type="agent",
                target_id=req.agent_name, detail={"revoked": len(rows)})
    return standard_success_response(data={"revoked": len(rows)}, message="Enrollment tokens revoked")


@agent_enroll_router.get("/agent-enroll/pending")
async def pending_enrollments(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_admin_token)):
    """Lists outstanding enrollment tokens (admin only) — unused, not revoked and not yet expired — newest
    first, showing the agent name, group, who created it and when it expires; the token itself is never returned.
    v9.3: only tokens created in the caller's organization."""
    now = datetime.now(timezone.utc)
    from auth import rbac as _rbac
    _p = _rbac.current_principal()
    _q = select(AgentEnrollments).where(
        AgentEnrollments.used_at.is_(None),
        AgentEnrollments.revoked.is_(False),
        AgentEnrollments.expires_at > now)
    if _p is not None and _rbac.org_clause(_p, AgentEnrollments.org_id) is not None:   # v9.3: own organization's tokens
        _q = _q.where(_rbac.org_clause(_p, AgentEnrollments.org_id))
    rows = (await db.execute(_q.order_by(AgentEnrollments.created_at.desc()))).scalars().all()
    data = [{"agent_name": r.agent_name, "group_name": r.group_name, "created_by": r.created_by,
             "expires_at": r.expires_at.isoformat()} for r in rows]
    return standard_success_response(data=data, message="Pending enrollments")
