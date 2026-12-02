"""
api/v1/sample_data_api.py — find / remove demo rows left by the seeders of earlier versions.

GET  /admin/sample-data          what would be removed, per category (super admin)
POST /admin/sample-data/purge    remove the chosen categories (super admin, audited)
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from auth.jwt_auth import verify_superadmin_token
from db.db import get_async_db
from schemas.v1.standard_schema import standard_success_response
from utils import sample_data
from utils.audit import audit

sample_data_router = APIRouter(prefix="/admin/sample-data")


@sample_data_router.get("")
async def find_sample_data(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_superadmin_token)):
    """Lists, per category, the demo rows that earlier versions' seeders left in this database (sample
    firewalls and their events, sample network devices, the two demo agents with all their component
    rows, sample compliance assets/deviations/schedules) and the demo WAF sites, which are reported
    only. Matches exact seeder identifiers, never patterns that could catch real data. Changes nothing."""
    cats = await sample_data.scan(db)
    return standard_success_response(data={"categories": cats, "total": sum(c["count"] for c in cats if not c.get("report_only"))},
                                     message="sample data found")


class PurgeIn(BaseModel):
    categories: list[str] = Field(..., min_length=1, description="syslog | netmon | agents | compliance")


@sample_data_router.post("/purge")
async def purge_sample_data(req: PurgeIn, request: Request, db: AsyncSession = Depends(get_async_db),
                            user: dict = Depends(verify_superadmin_token)):
    """Deletes the demo rows of the chosen categories (super admin only) in one transaction and writes an
    audit entry with what was removed. The demo WAF sites are never removed here (delete them in
    WAF → Sites). 400 for an unknown category."""
    bad = [c for c in req.categories if c not in sample_data.FINDERS or c == "waf"]
    if bad:
        raise HTTPException(400, f"unknown or report-only categories: {', '.join(bad)}")
    done = await sample_data.purge(db, req.categories)
    await audit(db, request, action="sample_data.purge", actor=user, target_type="database", target_id="sample-data",
                detail={c["key"]: c["count"] for c in done})
    return standard_success_response(data={"removed": done}, message="sample data removed")
