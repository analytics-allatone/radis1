"""
utils/audit.py — append-only audit trail for administrative actions.

    await audit(db, request, actor=user_claims, action="user.create",
                target_type="user", target_id=new_user.email)

Never raises: an audit write failure is logged and must not fail the request.
"""
from __future__ import annotations

from typing import Any, Optional

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession

from models.audit_log_model import AuditLogs
from utils.rate_limit import client_ip


async def audit(db: AsyncSession, request: Optional[Request], *, action: str,
                actor: Optional[dict] = None, target_type: Optional[str] = None,
                target_id: Optional[Any] = None, outcome: str = "success",
                detail: Optional[dict] = None, commit: bool = True) -> None:
    try:
        org_id = await _org_of(db, actor)   # v9.3: the organization the entry belongs to
        row = AuditLogs(
            org_id=org_id,
            actor_id=(actor or {}).get("id"),
            actor_email=(actor or {}).get("email"),
            actor_role=(actor or {}).get("role"),
            action=action,
            target_type=target_type,
            target_id=str(target_id) if target_id is not None else None,
            outcome=outcome,
            source_ip=client_ip(request) if request else None,
            user_agent=(request.headers.get("user-agent") if request else None),
            detail=detail,
        )
        db.add(row)
        if request is not None:      # the WAF change middleware (api/v1/waf_audit.py) skips audited requests
            request.scope.setdefault("state", {})["audited"] = True
        if commit:
            await db.commit()
    except Exception as e:  # noqa: BLE001
        print(f"[audit] failed to record {action}: {e!r}")
        try:
            await db.rollback()
        except Exception:
            pass


async def _org_of(db: AsyncSession, actor: Optional[dict]) -> Optional[int]:
    """v9.3: organization of the request being audited — the principal's working organization
    (auth/rbac.py), else the acting user's own; None (= Default) when neither is known."""
    try:
        from auth.rbac import current_principal
        p = current_principal()
        if p is not None:
            return p.org_id or p.home_org_id
        if actor and actor.get("id"):
            from sqlalchemy import select
            from models.user_model import Users
            with db.no_autoflush:
                return (await db.execute(select(Users.org_id).where(Users.id == actor["id"]))).scalar()
    except Exception:  # noqa: BLE001
        return None
    return None

