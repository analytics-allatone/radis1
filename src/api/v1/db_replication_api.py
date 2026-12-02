"""Primary / DR monitoring API (v9.1) — console (JWT):

    GET    /db/replication/pairs          every DR pair with its current state (roles, lag, gap, health, last role change)
    POST   /db/replication/pairs          create a pair (analyst/admin, audited)
    PUT    /db/replication/pairs/{id}     edit a pair (thresholds, sides, enabled)
    DELETE /db/replication/pairs/{id}
    GET    /db/replication/pairs/{id}/history   lag / health series per side for the chart
    GET    /db/replication/candidates     monitored instances that reported a replication role (for the pair form)
    GET    /db/replication/instance       the latest replication sample of one instance (DbHealth → Replication)
    GET    /db/replication/summary        counts for the Agents overview badge
"""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from apm import replication as R
from auth.jwt_auth import verify_analyst_token
from db.db import get_async_db
from models.db_replication_model import DbReplicationPairs as P
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit

db_replication_router = APIRouter(prefix="/db/replication")


def ok(data, message="ok"):
    return standard_success_response(data=data, message=message)


class PairIn(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    engine: str = Field(pattern="^(oracle|postgresql|mysql|mariadb)$")
    primary_agent: str = Field(max_length=255)
    primary_service: str = Field(max_length=255)
    standby_agent: str = Field(max_length=255)
    standby_service: str = Field(max_length=255)
    lag_warn_s: float = Field(60.0, ge=0, le=86400 * 7)
    lag_crit_s: float = Field(300.0, ge=0, le=86400 * 7)
    enabled: bool = True
    notes: Optional[str] = Field(None, max_length=2000)


def _check(b: PairIn):
    if (b.primary_agent, b.primary_service) == (b.standby_agent, b.standby_service):
        raise HTTPException(400, "primary and standby must be two different monitored instances")
    if b.lag_crit_s < b.lag_warn_s:
        raise HTTPException(400, "lag_crit_s must be at least lag_warn_s")


@db_replication_router.get("/pairs")
async def pairs(engine: Optional[str] = None, db: AsyncSession = Depends(get_async_db)):
    """Lists every DR pair with its current state: the latest replication sample of the
    primary and the standby (role, health, apply / transport lag, gap, apply and transport
    state, errors), which instance is primary now, the role changes seen in the last 30 days,
    the last switchover status, and a verdict (ok / warn / crit / unknown / disabled) with its
    reasons against the pair's lag thresholds. `engine` narrows the list."""
    return ok({"pairs": await R.list_pairs(db, engine or None)}, "replication pairs")


@db_replication_router.post("/pairs", status_code=201)
async def create_pair(body: PairIn, request: Request, db: AsyncSession = Depends(get_async_db),
                      user: dict = Depends(verify_analyst_token)):
    """Creates a DR pair (two monitored instances of the same engine with lag thresholds in
    seconds) and returns its state; audited. Raises 400 when both sides are the same instance
    or lag_crit_s < lag_warn_s, 409 when the name exists."""
    _check(body)
    if (await db.execute(select(P).where(P.name == body.name))).scalars().first():
        raise HTTPException(409, "a pair with this name exists")
    p = P(**body.model_dump(), created_by=user.get("email"))
    db.add(p)
    await db.commit()
    await db.refresh(p)
    await audit(db, request, action="db.replication.pair.create", actor=user, target_type="db_replication_pair",
                target_id=p.id, detail=body.model_dump())
    return ok(await R.pair_status(db, p), "pair created")


@db_replication_router.put("/pairs/{pid}")
async def update_pair(pid: int, body: PairIn, request: Request, db: AsyncSession = Depends(get_async_db),
                      user: dict = Depends(verify_analyst_token)):
    """Replaces every field of a DR pair and returns its state; audited. Raises 404 for an
    unknown pair and 400 for an invalid definition."""
    _check(body)
    p = await db.get(P, pid)
    if p is None:
        raise HTTPException(404, "pair not found")
    for k, v in body.model_dump().items():
        setattr(p, k, v)
    await db.commit()
    await db.refresh(p)
    await audit(db, request, action="db.replication.pair.update", actor=user, target_type="db_replication_pair",
                target_id=pid, detail=body.model_dump())
    return ok(await R.pair_status(db, p), "pair updated")


@db_replication_router.delete("/pairs/{pid}")
async def delete_pair(pid: int, request: Request, db: AsyncSession = Depends(get_async_db),
                      user: dict = Depends(verify_analyst_token)):
    """Deletes a DR pair (its samples stay, they belong to the instances); audited. Raises 404."""
    p = await db.get(P, pid)
    if p is None:
        raise HTTPException(404, "pair not found")
    await db.delete(p)
    await db.commit()
    await audit(db, request, action="db.replication.pair.delete", actor=user, target_type="db_replication_pair", target_id=pid)
    return ok({"id": pid}, "pair deleted")


@db_replication_router.get("/pairs/{pid}/history")
async def pair_history(pid: int, hours: float = Query(24, gt=0, le=720), db: AsyncSession = Depends(get_async_db)):
    """Returns the apply / transport lag, lag bytes, health, role and gap flag of both sides of
    a DR pair over the last `hours` in 5-minute buckets (the Replication page's chart).
    Raises 404 for an unknown pair."""
    p = await db.get(P, pid)
    if p is None:
        raise HTTPException(404, "pair not found")
    return ok(await R.history(db, p, hours), "replication history")


@db_replication_router.get("/candidates")
async def candidates(db: AsyncSession = Depends(get_async_db)):
    """Lists every monitored database instance that reported a replication role in the last 7
    days (agent, service, engine, role, health, lag, peers) — what the Add DR pair form offers."""
    return ok({"instances": await R.candidates(db)}, "replication candidates")


@db_replication_router.get("/instance")
async def instance(agent_name: str = Query(..., max_length=255), service_name: str = Query(..., max_length=255),
                   hours: float = Query(24, gt=0, le=720), db: AsyncSession = Depends(get_async_db)):
    """Returns the latest replication sample of one instance (role, health, lag, gap, errors,
    peers, mode), the DR pairs it belongs to with their state, and its role changes in the
    last `hours` — the Replication view of the DbHealth page."""
    s = await R.latest(db, agent_name, service_name)
    side = R.side_dict(s, agent_name, service_name)
    from sqlalchemy import or_, and_
    prs = (await db.execute(select(P).where(or_(and_(P.primary_agent == agent_name, P.primary_service == service_name),
                                                and_(P.standby_agent == agent_name, P.standby_service == service_name))))).scalars().all()
    from datetime import timedelta
    return ok({"instance": side, "pairs": [await R.pair_status(db, p) for p in prs],
               "role_changes": await R.role_changes(db, agent_name, service_name, R.now() - timedelta(hours=hours))},
              "replication instance")


@db_replication_router.get("/summary")
async def summary(db: AsyncSession = Depends(get_async_db)):
    """Returns the number of DR pairs per state (ok / warn / crit / unknown / disabled) and the
    worst state — the badge on the Agents overview."""
    return ok(await R.summary(db), "replication summary")
