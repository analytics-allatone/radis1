"""Email security API.

Read (any signed-in role):
  GET  /email/overview                KPIs, verdict trend, top attacked users / bad senders, health
  GET  /email/messages                filterable list (verdict, direction, sender, recipient, connector, time, q)
  GET  /email/messages/{id}           full record: score reasons, headers, auth, URLs, attachments, text body
  GET  /email/quarantine              messages currently quarantined (held)
  GET  /email/top                     top senders / sender domains / targeted users / bad senders
  GET  /email/policy                  thresholds → actions, org domains, options
  GET  /email/lists                   allow / block entries
  GET  /email/connectors              connectors + health (secrets never returned)
  GET  /email/setup                   setup instructions (Azure, Google, Postfix main.cf, syslog)
  GET  /email/status                  poller / policy server / log sink counters

Write (admin or analyst; every write is audited):
  POST /email/messages/{id}/action    quarantine | release | delete | junk | release_allow
  POST /email/quarantine/bulk         {ids, action}
  PUT  /email/policy
  POST /email/lists                   paste many addresses / domains / IPs at once
  PATCH /email/lists/{id}, DELETE /email/lists/{id}, POST /email/lists/delete
  POST /email/connectors/{id}/test, POST /email/connectors/{id}/poll, POST /email/connectors/test
Admin only (credentials):
  POST /email/connectors, PUT /email/connectors/{id}, DELETE /email/connectors/{id}
"""
from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import and_, case, delete, func, or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from auth.jwt_auth import verify_admin_token, verify_analyst_token, verify_token
from core.settings import settings
from db.db import get_async_db
from email_security import connectors as C
from email_security import lists as L
from email_security import pipeline
from email_security.scoring import ACTIONS, DEFAULT_OPTIONS, DEFAULT_RULES, VERDICTS
from models.email_model import EmailConnectors, EmailListEntries, EmailMessages, EmailPolicy
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit

email_router = APIRouter(prefix="/email")
M = EmailMessages
BAD_VERDICTS = ("phish", "malware", "spam", "suspicious")


def _iso(v):
    return v.isoformat() if isinstance(v, datetime) else v


def _ok(data, message="ok"):
    return standard_success_response(data=data, message=message)


def _now():
    return datetime.now(timezone.utc)


# ── serialisers ─────────────────────────────────────────────────────────
def _msg_row(m: EmailMessages) -> dict:
    reasons = m.reasons or []
    return {"id": m.id, "received_at": _iso(m.received_at), "connector_id": m.connector_id,
            "connector_kind": m.connector_kind, "source": m.source, "mailbox": m.mailbox,
            "direction": m.direction, "sender": m.sender, "sender_name": m.sender_name,
            "sender_domain": m.sender_domain, "recipients": (m.recipients or [])[:5],
            "recipient_count": m.recipient_count or len(m.recipients or []), "subject": m.subject,
            "verdict": m.verdict, "score": m.score, "action": m.action, "action_status": m.action_status,
            "quarantine_state": m.quarantine_state, "status": m.status, "folder": m.folder,
            "client_ip": m.client_ip, "attachments": len(m.attachments or []), "urls": len(m.urls or []),
            "flags": m.flags or {}, "top_reason": reasons[0]["label"] if reasons else None,
            "queue_id": m.queue_id}


def _msg_detail(m: EmailMessages, connector: Optional[EmailConnectors]) -> dict:
    d = _msg_row(m)
    d.update({"recipients": m.recipients or [], "internet_message_id": m.internet_message_id,
              "provider_id": m.provider_id, "reply_to": m.reply_to, "return_path": m.return_path,
              "snippet": m.snippet, "body_text": m.body_text, "headers": m.headers or [], "auth": m.auth or {},
              "urls": m.urls or [], "attachments": m.attachments or [], "reasons": m.reasons or [],
              "client_hostname": m.client_hostname, "helo": m.helo, "size_bytes": m.size_bytes,
              "delay_seconds": m.delay_seconds, "status_detail": m.status_detail, "action_detail": m.action_detail,
              "handled_by": m.handled_by, "handled_at": _iso(m.handled_at), "alerts": m.alerts or [],
              "ingested_at": _iso(m.ingested_at),
              "connector": {"id": connector.id, "name": connector.name, "kind": connector.kind} if connector else None})
    return d


def _secret_flags(c: EmailConnectors) -> dict:
    try:
        sec = pipeline.unseal(c.secret_enc)
    except Exception:  # noqa: BLE001 — wrong CRED_ENC_KEY: say so, never leak
        return {"_unreadable": True}
    out = {k: bool(sec.get(k)) for k in C.SECRET_KEYS.get(c.kind, ())}
    if c.kind == "gmail" and isinstance(sec.get("service_account"), (str, dict)):
        import json
        sa = sec["service_account"]
        try:
            sa = json.loads(sa) if isinstance(sa, str) else sa
            out["service_account_email"] = sa.get("client_email")     # public identifier, not a secret
        except ValueError:
            pass
    return out


def _conn_row(c: EmailConnectors) -> dict:
    cfg = dict(c.config or {})
    return {"id": c.id, "name": c.name, "kind": c.kind, "enabled": c.enabled, "config": cfg,
            "secrets": _secret_flags(c), "poll_seconds": c.poll_seconds, "status": c.status if c.enabled else "disabled",
            "last_poll_at": _iso(c.last_poll_at), "last_success_at": _iso(c.last_success_at),
            "last_error": c.last_error, "last_error_at": _iso(c.last_error_at),
            "messages_seen": int(c.messages_seen or 0), "mailboxes": int(c.mailboxes or 0),
            "created_by": c.created_by, "created_at": _iso(c.created_at), "updated_at": _iso(c.updated_at)}


# ── filters ─────────────────────────────────────────────────────────────
def _window(hours: Optional[int], since: Optional[datetime], until: Optional[datetime]):
    conds = []
    if since:
        conds.append(M.received_at >= since)
    elif hours:
        conds.append(M.received_at >= _now() - timedelta(hours=hours))
    if until:
        conds.append(M.received_at <= until)
    return conds


def _like(v: str) -> str:
    return "%" + v.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_").lower() + "%"


def _filters(verdict, direction, sender, recipient, connector_id, q, quarantine_state, source, action_status):
    conds = []
    if verdict:
        vs = [v for v in verdict.split(",") if v in VERDICTS]
        if vs:
            conds.append(M.verdict.in_(vs))
    if direction:
        conds.append(M.direction == direction)
    if sender:
        conds.append(or_(func.lower(M.sender).like(_like(sender)), func.lower(M.sender_name).like(_like(sender))))
    if recipient:
        conds.append(text("EXISTS (SELECT 1 FROM jsonb_array_elements_text(coalesce(email_messages.recipients, "
                          "'[]'::jsonb)) r WHERE lower(r) LIKE :rcpt)").bindparams(rcpt=_like(recipient)))
    if connector_id:
        conds.append(M.connector_id == connector_id)
    if quarantine_state:
        conds.append(M.quarantine_state == quarantine_state)
    if source:
        conds.append(M.source == source)
    if action_status:
        conds.append(M.action_status == action_status)
    if q:
        pat = _like(q)
        conds.append(or_(func.lower(M.subject).like(pat), func.lower(M.sender).like(pat),
                         func.lower(M.internet_message_id).like(pat), func.lower(M.client_ip).like(pat),
                         func.lower(M.queue_id).like(pat)))
    return conds


# ── overview ────────────────────────────────────────────────────────────
@email_router.get("/overview")
async def overview(hours: int = Query(24, ge=1, le=24 * 90), db: AsyncSession = Depends(get_async_db)):
    """Returns email security KPIs for the last `hours` (counts by verdict, action and direction,
    quarantined/released/rejected), a verdict trend bucketed per hour (or per day beyond 72 h),
    the top 10 targeted recipients and bad senders, every connector's health and policy-server state."""
    since = _now() - timedelta(hours=hours)
    base = M.received_at >= since
    by_verdict = dict((await db.execute(select(M.verdict, func.count()).where(base).group_by(M.verdict))).all())
    total = sum(by_verdict.values())
    by_action = dict((await db.execute(select(M.action, func.count()).where(base, M.action_status.in_(("applied", "manual")))
                                       .group_by(M.action))).all())
    by_direction = dict((await db.execute(select(M.direction, func.count()).where(base).group_by(M.direction))).all())
    quarantined_now = (await db.execute(select(func.count()).select_from(M).where(M.quarantine_state == "quarantined"))).scalar() or 0
    released = (await db.execute(select(func.count()).select_from(M).where(base, M.quarantine_state == "released"))).scalar() or 0
    rejected = (await db.execute(select(func.count()).select_from(M).where(base, M.status == "rejected"))).scalar() or 0
    bucket = "hour" if hours <= 72 else "day"
    tb = func.date_trunc(bucket, M.received_at).label("b")
    trend_rows = (await db.execute(select(tb, M.verdict, func.count()).where(base).group_by(tb, M.verdict).order_by(tb))).all()
    trend: dict[str, dict] = {}
    for b, v, n in trend_rows:
        key = _iso(b)
        trend.setdefault(key, {"t": key, **{x: 0 for x in VERDICTS}})[v] = int(n)
    targeted = [{"recipient": r, "count": int(n), "phish": int(p), "malware": int(mw)} for r, n, p, mw in (await db.execute(text("""
        SELECT lower(r) AS rcpt, count(*) AS n,
               count(*) FILTER (WHERE verdict = 'phish'), count(*) FILTER (WHERE verdict = 'malware')
        FROM email_messages, jsonb_array_elements_text(coalesce(recipients, '[]'::jsonb)) r
        WHERE received_at >= :since AND verdict IN ('phish', 'malware', 'spam', 'suspicious')
          AND direction IS DISTINCT FROM 'outbound'
        GROUP BY 1 ORDER BY 2 DESC LIMIT 10"""), {"since": since})).all()]
    bad_senders = [{"sender": s, "domain": d, "count": int(n), "max_score": int(ms), "verdicts": v}
                   for s, d, n, ms, v in (await db.execute(
                       select(M.sender, func.max(M.sender_domain), func.count(), func.max(M.score),
                              func.array_agg(func.distinct(M.verdict)))
                       .where(base, M.verdict.in_(("phish", "malware", "spam")), M.sender.isnot(None))
                       .group_by(M.sender).order_by(func.count().desc()).limit(10))).all()]
    conns = (await db.execute(select(EmailConnectors).order_by(EmailConnectors.id))).scalars().all()
    pol = await pipeline.get_policy(db)
    await db.commit()
    from email_security.policy_server import policy_server
    return _ok({
        "window_hours": hours, "bucket": bucket,
        "kpis": {"total": total, **{v: int(by_verdict.get(v, 0)) for v in VERDICTS},
                 "threats": int(sum(by_verdict.get(v, 0) for v in ("phish", "malware"))),
                 "quarantined_now": int(quarantined_now), "released": int(released), "rejected": int(rejected),
                 "junked": int(by_action.get("junk", 0)), "deleted": int(by_action.get("delete", 0)),
                 "inbound": int(by_direction.get("inbound", 0)), "outbound": int(by_direction.get("outbound", 0)),
                 "internal": int(by_direction.get("internal", 0))},
        "trend": list(trend.values()), "top_targeted": targeted, "top_bad_senders": bad_senders,
        "connectors": [_conn_row(c) for c in conns],
        "setup": {"connectors": len(conns), "org_domains": list(pol.org_domains or []),
                  "policy_server": policy_server.running},
    }, "email overview")


@email_router.get("/top")
async def top(dim: str = Query("senders", pattern="^(senders|domains|targets|bad_senders)$"),
              hours: int = Query(24 * 7, ge=1, le=24 * 90), limit: int = Query(20, ge=1, le=100),
              db: AsyncSession = Depends(get_async_db)):
    """Returns a ranked list for one dimension over the last `hours`: `senders`, sender `domains`,
    `targets` (recipients, ordered by bad-verdict count) or `bad_senders` (phish/malware/spam only),
    each with its message count, bad count and max score, capped at `limit`."""
    since = _now() - timedelta(hours=hours)
    if dim == "targets":
        rows = (await db.execute(text("""
            SELECT lower(r), count(*), count(*) FILTER (WHERE verdict IN ('phish','malware','spam','suspicious'))
            FROM email_messages, jsonb_array_elements_text(coalesce(recipients, '[]'::jsonb)) r
            WHERE received_at >= :since GROUP BY 1 ORDER BY 3 DESC, 2 DESC LIMIT :lim"""),
            {"since": since, "lim": limit})).all()
        return _ok([{"key": k, "count": int(n), "bad": int(b)} for k, n, b in rows], "top targeted users")
    col = M.sender_domain if dim == "domains" else M.sender
    conds = [M.received_at >= since, col.isnot(None)]
    if dim == "bad_senders":
        conds.append(M.verdict.in_(("phish", "malware", "spam")))
    bad = func.count().filter(M.verdict.in_(("phish", "malware", "spam", "suspicious")))
    rows = (await db.execute(select(col, func.count(), bad, func.max(M.score)).where(*conds).group_by(col)
                             .order_by(func.count().desc()).limit(limit))).all()
    return _ok([{"key": k, "count": int(n), "bad": int(b), "max_score": int(s or 0)} for k, n, b, s in rows], f"top {dim}")


# ── messages ────────────────────────────────────────────────────────────
@email_router.get("/messages")
async def list_messages(verdict: Optional[str] = None, direction: Optional[str] = None, sender: Optional[str] = None,
                        recipient: Optional[str] = None, connector_id: Optional[int] = None, q: Optional[str] = None,
                        quarantine_state: Optional[str] = None, source: Optional[str] = None,
                        action_status: Optional[str] = None,
                        hours: Optional[int] = Query(None, ge=1, le=24 * 365), since: Optional[datetime] = None,
                        until: Optional[datetime] = None, page: int = Query(1, ge=1),
                        page_size: int = Query(25, ge=1, le=200), db: AsyncSession = Depends(get_async_db)):
    """Lists email message records newest first, paged, filtered by verdict (comma-separated), direction,
    sender (address or display name), recipient, connector, quarantine state, source, action status,
    a time window (`hours`, or `since`/`until`) and free text `q` over subject, sender, message-id, client IP and queue id."""
    conds = _window(hours, since, until) + _filters(verdict, direction, sender, recipient, connector_id, q,
                                                    quarantine_state, source, action_status)
    where = and_(*conds) if conds else text("TRUE")
    total = (await db.execute(select(func.count()).select_from(M).where(where))).scalar() or 0
    rows = (await db.execute(select(M).where(where).order_by(M.received_at.desc(), M.id.desc())
                             .offset((page - 1) * page_size).limit(page_size))).scalars().all()
    return _ok({"total": int(total), "page": page, "page_size": page_size, "items": [_msg_row(r) for r in rows]},
               "email messages")


async def _get_msg(db, mid: int) -> EmailMessages:
    m = (await db.execute(select(M).where(M.id == mid).limit(1))).scalars().first()
    if not m:
        raise HTTPException(404, "message not found")
    return m


@email_router.get("/messages/{mid}")
async def get_message(mid: int, db: AsyncSession = Depends(get_async_db)):
    """Returns one message's full record (headers, auth results, URLs, attachments, score reasons, text
    body, handling history) plus its connector and a verdict histogram of every message from the same
    sender domain; 404 if the message does not exist."""
    m = await _get_msg(db, mid)
    conn = None
    if m.connector_id:
        conn = (await db.execute(select(EmailConnectors).where(EmailConnectors.id == m.connector_id))).scalars().first()
    d = _msg_detail(m, conn)
    if m.sender_domain:
        d["sender_history"] = {v: int(n) for v, n in (await db.execute(
            select(M.verdict, func.count()).where(M.sender_domain == m.sender_domain).group_by(M.verdict))).all()}
    return _ok(d, "email message")


MSG_ACTIONS = ("quarantine", "release", "delete", "junk", "release_allow")


class ActionIn(BaseModel):
    action: str
    note: Optional[str] = Field(None, max_length=500)


class BulkIn(BaseModel):
    ids: list[int] = Field(..., min_length=1, max_length=500)
    action: str
    note: Optional[str] = Field(None, max_length=500)


async def _allow_sender(db, m: EmailMessages, actor: str, note: Optional[str]) -> Optional[str]:
    if not m.sender:
        return None
    exists = (await db.execute(select(EmailListEntries).where(
        EmailListEntries.list_type == "allow", EmailListEntries.kind == "address",
        EmailListEntries.value == m.sender.lower()))).scalars().first()
    if not exists:
        db.add(EmailListEntries(list_type="allow", kind="address", value=m.sender.lower(), created_by=actor,
                                note=note or f"released from quarantine (message #{m.id})"))
    pipeline.invalidate()
    return m.sender.lower()


async def _act(db, request, user, m: EmailMessages, action: str, note: Optional[str]) -> dict:
    if action not in MSG_ACTIONS:
        raise HTTPException(422, f"action must be one of {', '.join(MSG_ACTIONS)}")
    actor = user.get("email") or "user"
    real = "release" if action == "release_allow" else action
    res = await pipeline.apply_action(db, m, real, actor=actor)
    allowed = None
    if action == "release_allow" and res["ok"]:
        allowed = await _allow_sender(db, m, actor, note)
    if res["ok"] and real in ("release", "delete", "quarantine", "junk"):
        m.action = real
    await db.commit()
    await audit(db, request, actor=user, action=f"email.message.{action}", target_type="email_message",
                target_id=m.id, outcome="success" if res["ok"] else "failure",
                detail={"sender": m.sender, "subject": (m.subject or "")[:120], "result": res["status"],
                        "detail": res["detail"][:300], "allowed_sender": allowed, "note": note})
    return {"id": m.id, **res, "quarantine_state": m.quarantine_state, "folder": m.folder, "allowed_sender": allowed}


@email_router.post("/messages/{mid}/action")
async def message_action(mid: int, req: ActionIn, request: Request, db: AsyncSession = Depends(get_async_db),
                         user: dict = Depends(verify_analyst_token)):
    """Applies quarantine, release, delete, junk or release_allow to one message through the connector
    that holds it (M365/Gmail API call, or the mail server by queue id), records the outcome on the row
    and writes an audit entry; release_allow also allow-lists the sender. 404 if unknown, 422 for a bad action."""
    m = await _get_msg(db, mid)
    out = await _act(db, request, user, m, req.action, req.note)
    return _ok(out, "action applied" if out["ok"] else "action failed")


@email_router.get("/quarantine")
async def quarantine(q: Optional[str] = None, verdict: Optional[str] = None, connector_id: Optional[int] = None,
                     page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=200),
                     db: AsyncSession = Depends(get_async_db)):
    """Lists messages currently held in quarantine, newest first and paged, optionally narrowed by
    verdict, connector and free text `q`."""
    conds = [M.quarantine_state == "quarantined"] + _filters(verdict, None, None, None, connector_id, q, None, None, None)
    total = (await db.execute(select(func.count()).select_from(M).where(*conds))).scalar() or 0
    rows = (await db.execute(select(M).where(*conds).order_by(M.received_at.desc())
                             .offset((page - 1) * page_size).limit(page_size))).scalars().all()
    return _ok({"total": int(total), "page": page, "page_size": page_size, "items": [_msg_row(r) for r in rows]},
               "quarantine")


@email_router.post("/quarantine/bulk")
async def quarantine_bulk(req: BulkIn, request: Request, db: AsyncSession = Depends(get_async_db),
                          user: dict = Depends(verify_analyst_token)):
    """Applies one action (quarantine, release, delete, junk, release_allow) to up to 500 messages by id,
    running each through its connector and auditing each one, and returns per-message results with
    ok/failed counts; ids that do not exist are skipped. 422 for an unknown action."""
    if req.action not in MSG_ACTIONS:
        raise HTTPException(422, f"action must be one of {', '.join(MSG_ACTIONS)}")
    rows = (await db.execute(select(M).where(M.id.in_(req.ids)))).scalars().all()
    results = [await _act(db, request, user, m, req.action, req.note) for m in rows]
    ok = sum(1 for r in results if r["ok"])
    return _ok({"requested": len(req.ids), "found": len(rows), "ok": ok, "failed": len(rows) - ok, "results": results},
               f"{ok} of {len(rows)} message(s): {req.action}")


# ── policy ──────────────────────────────────────────────────────────────
def _policy(p: EmailPolicy) -> dict:
    return {"rules": {**DEFAULT_RULES, **(p.rules or {})}, "org_domains": list(p.org_domains or []),
            "options": {k: (p.options or {}).get(k, v) for k, v in DEFAULT_OPTIONS.items()}, "updated_by": p.updated_by,
            "updated_at": _iso(p.updated_at), "verdicts": list(VERDICTS), "actions": list(ACTIONS)}


@email_router.get("/policy")
async def get_policy(db: AsyncSession = Depends(get_async_db)):
    """Returns the email policy: per-verdict score thresholds and actions (merged over the defaults),
    the organisation's own domains, options, who last updated it, and the allowed verdict and action names."""
    p = await pipeline.get_policy(db)
    await db.commit()
    return _ok(_policy(p), "email policy")


class RuleIn(BaseModel):
    min_score: int = Field(0, ge=0, le=100)
    action: str


class PolicyIn(BaseModel):
    rules: Optional[dict[str, RuleIn]] = None
    org_domains: Optional[list[str]] = None
    options: Optional[dict[str, Any]] = None


@email_router.put("/policy")
async def put_policy(req: PolicyIn, request: Request, db: AsyncSession = Depends(get_async_db),
                     user: dict = Depends(verify_analyst_token)):
    """Updates the email policy: any of the per-verdict rules (min_score + action), the org domain list
    and the options given are validated and saved, the scoring cache is invalidated and a before/after
    audit entry is written. 422 for an unknown verdict, action, option, non-domain or out-of-range value."""
    p = await pipeline.get_policy(db)
    before = _policy(p)
    if req.rules is not None:
        rules = {}
        for v, r in req.rules.items():
            if v not in VERDICTS:
                raise HTTPException(422, f"unknown verdict {v}")
            if r.action not in ACTIONS:
                raise HTTPException(422, f"action must be one of {', '.join(ACTIONS)}")
            rules[v] = {"min_score": r.min_score, "action": r.action}
        p.rules = {**(p.rules or {}), **rules}
    if req.org_domains is not None:
        doms, bad = [], []
        for d in req.org_domains:
            c = L.classify(d)
            if c and c[0] == "domain":
                doms.append(c[1])
            elif str(d).strip():
                bad.append(str(d))
        if bad:
            raise HTTPException(422, f"not a domain: {', '.join(bad[:5])}")
        p.org_domains = sorted(set(doms))
    if req.options is not None:
        opts = dict(p.options or {})
        for k, v in req.options.items():
            if k not in DEFAULT_OPTIONS:
                raise HTTPException(422, f"unknown option {k}")
            if k == "block_action":
                if v not in ACTIONS:
                    raise HTTPException(422, "block_action must be an action")
                opts[k] = v
            else:
                try:
                    iv = int(v)
                except (TypeError, ValueError):
                    raise HTTPException(422, f"{k} must be a number")
                if not 0 <= iv <= 3650:
                    raise HTTPException(422, f"{k} out of range")
                opts[k] = iv
        p.options = opts
    p.updated_by = user.get("email")
    await db.commit()
    await db.refresh(p)
    pipeline.invalidate()
    after = _policy(p)
    await audit(db, request, actor=user, action="email.policy.update", target_type="email_policy", target_id=1,
                detail={"before": {k: before[k] for k in ("rules", "org_domains", "options")},
                        "after": {k: after[k] for k in ("rules", "org_domains", "options")}})
    return _ok(after, "policy saved")


# ── allow / block lists ─────────────────────────────────────────────────
def _entry(e: EmailListEntries) -> dict:
    return {"id": e.id, "list_type": e.list_type, "kind": e.kind, "value": e.value, "note": e.note,
            "expires_at": _iso(e.expires_at), "expired": bool(e.expires_at and e.expires_at <= _now()),
            "hits": int(e.hits or 0), "last_hit_at": _iso(e.last_hit_at), "created_by": e.created_by,
            "created_at": _iso(e.created_at)}


@email_router.get("/lists")
async def get_lists(list_type: Optional[str] = Query(None, pattern="^(allow|block)$"),
                    kind: Optional[str] = Query(None, pattern="^(address|domain|ip)$"), q: Optional[str] = None,
                    db: AsyncSession = Depends(get_async_db)):
    """Lists allow/block list entries (addresses, domains, IPs) with hit counts and expiry, ordered by
    list, kind and value; optionally filtered by `list_type`, `kind` and a substring `q` of the value."""
    conds = []
    if list_type:
        conds.append(EmailListEntries.list_type == list_type)
    if kind:
        conds.append(EmailListEntries.kind == kind)
    if q:
        conds.append(func.lower(EmailListEntries.value).like(_like(q)))
    rows = (await db.execute(select(EmailListEntries).where(*conds)
                             .order_by(EmailListEntries.list_type, EmailListEntries.kind, EmailListEntries.value))).scalars().all()
    return _ok([_entry(e) for e in rows], "lists")


class ListAddIn(BaseModel):
    list_type: str = Field(..., pattern="^(allow|block)$")
    entries: Any                       # pasted text or a list of strings
    note: Optional[str] = Field(None, max_length=500)
    expires_at: Optional[datetime] = None
    expires_days: Optional[int] = Field(None, ge=1, le=3650)


@email_router.post("/lists")
async def add_entries(req: ListAddIn, request: Request, db: AsyncSession = Depends(get_async_db),
                      user: dict = Depends(verify_analyst_token)):
    """Adds many addresses, domains or IPs (pasted text or a list, up to 1000) to the allow or block list
    with an optional note and expiry, skipping duplicates and flagging values already on the other list,
    then invalidates the scoring cache and audits the additions. 422 when nothing parseable is given."""
    raw = req.entries if isinstance(req.entries, str) else "\n".join(str(x) for x in (req.entries or []))
    parsed, invalid = L.parse_bulk(raw)
    if not parsed and not invalid:
        raise HTTPException(422, "nothing to add")
    exp = req.expires_at or (_now() + timedelta(days=req.expires_days) if req.expires_days else None)
    if exp and exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    have = {(e.kind, e.value) for e in (await db.execute(select(EmailListEntries).where(
        EmailListEntries.list_type == req.list_type))).scalars().all()}
    other = {(e.kind, e.value) for e in (await db.execute(select(EmailListEntries).where(
        EmailListEntries.list_type != req.list_type))).scalars().all()}
    added, dup, conflicts = [], [], []
    for kind, value in parsed[:1000]:
        if (kind, value) in have:
            dup.append(value)
            continue
        if (kind, value) in other:
            conflicts.append(value)
        e = EmailListEntries(list_type=req.list_type, kind=kind, value=value, note=req.note, expires_at=exp,
                             created_by=user.get("email"))
        db.add(e)
        added.append(e)
    await db.commit()
    for e in added:
        await db.refresh(e)
    pipeline.invalidate()
    if added:
        await audit(db, request, actor=user, action=f"email.list.{req.list_type}.add", target_type="email_list",
                    target_id=",".join(e.value for e in added)[:250],
                    detail={"count": len(added), "values": [e.value for e in added][:200], "note": req.note,
                            "expires_at": _iso(exp)})
    return _ok({"added": [_entry(e) for e in added], "duplicates": dup, "invalid": invalid,
                "on_other_list": conflicts}, f"{len(added)} entr{'y' if len(added) == 1 else 'ies'} added")


class ListPatchIn(BaseModel):
    note: Optional[str] = Field(None, max_length=500)
    expires_at: Optional[datetime] = None
    clear_expiry: bool = False


@email_router.patch("/lists/{eid}")
async def patch_entry(eid: int, req: ListPatchIn, request: Request, db: AsyncSession = Depends(get_async_db),
                      user: dict = Depends(verify_analyst_token)):
    """Edits one list entry's note and expiry (`clear_expiry` removes the expiry), invalidates the
    scoring cache and writes an audit entry; 404 if the entry does not exist."""
    e = (await db.execute(select(EmailListEntries).where(EmailListEntries.id == eid))).scalars().first()
    if not e:
        raise HTTPException(404, "entry not found")
    if req.note is not None:
        e.note = req.note
    if req.clear_expiry:
        e.expires_at = None
    elif req.expires_at is not None:
        e.expires_at = req.expires_at if req.expires_at.tzinfo else req.expires_at.replace(tzinfo=timezone.utc)
    await db.commit()
    await db.refresh(e)
    pipeline.invalidate()
    await audit(db, request, actor=user, action=f"email.list.{e.list_type}.update", target_type="email_list",
                target_id=e.value, detail={"note": e.note, "expires_at": _iso(e.expires_at)})
    return _ok(_entry(e), "entry updated")


class ListDeleteIn(BaseModel):
    ids: list[int] = Field(..., min_length=1, max_length=1000)


async def _delete_entries(db, request, user, ids: list[int]) -> int:
    rows = (await db.execute(select(EmailListEntries).where(EmailListEntries.id.in_(ids)))).scalars().all()
    for e in rows:
        await db.delete(e)
    await db.commit()
    pipeline.invalidate()
    if rows:
        await audit(db, request, actor=user, action="email.list.remove", target_type="email_list",
                    target_id=",".join(e.value for e in rows)[:250],
                    detail={"entries": [{"list": e.list_type, "kind": e.kind, "value": e.value} for e in rows][:200]})
    return len(rows)


@email_router.delete("/lists/{eid}")
async def delete_entry(eid: int, request: Request, db: AsyncSession = Depends(get_async_db),
                       user: dict = Depends(verify_analyst_token)):
    """Removes one allow/block list entry, invalidates the scoring cache and writes an audit entry;
    404 if the entry does not exist."""
    n = await _delete_entries(db, request, user, [eid])
    if not n:
        raise HTTPException(404, "entry not found")
    return _ok({"deleted": n}, "entry removed")


@email_router.post("/lists/delete")
async def delete_entries(req: ListDeleteIn, request: Request, db: AsyncSession = Depends(get_async_db),
                         user: dict = Depends(verify_analyst_token)):
    """Removes up to 1000 allow/block list entries by id in one call, invalidates the scoring cache and
    writes a single audit entry listing them; ids that do not exist are ignored and the deleted count is returned."""
    n = await _delete_entries(db, request, user, req.ids)
    return _ok({"deleted": n}, f"{n} entr{'y' if n == 1 else 'ies'} removed")


# ── connectors ──────────────────────────────────────────────────────────
class ConnectorIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    kind: str
    enabled: bool = True
    poll_seconds: int = Field(120, ge=30, le=86400)
    config: dict = Field(default_factory=dict)
    secrets: dict = Field(default_factory=dict)


class ConnectorPatch(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=128)
    enabled: Optional[bool] = None
    poll_seconds: Optional[int] = Field(None, ge=30, le=86400)
    config: Optional[dict] = None
    secrets: Optional[dict] = None


def _split_list(v) -> list[str]:
    if v is None:
        return []
    if isinstance(v, str):
        import re
        v = re.split(r"[\s,;]+", v)
    return [str(x).strip() for x in v if str(x).strip()]


def _clean_config(kind: str, cfg: dict) -> dict:
    out = {k: v for k, v in (cfg or {}).items() if k in C.CONFIG_KEYS[kind]}
    if "mailboxes" in out:
        boxes = _split_list(out["mailboxes"])
        bad = [b for b in boxes if (L.classify(b) or ("",))[0] != "address"]
        if bad:
            raise HTTPException(422, f"not a mailbox address: {', '.join(bad[:5])}")
        out["mailboxes"] = [b.lower() for b in boxes]
    if "server_ips" in out:
        ips = _split_list(out["server_ips"])
        for ip in ips:
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                raise HTTPException(422, f"not an IP address: {ip}")
        out["server_ips"] = ips
    for k in ("all_users", "use_sudo", "apply_actions", "policy_enabled"):
        if k in out:
            out[k] = bool(out[k])
    for k in ("max_mailboxes", "initial_lookback_hours", "ssh_port"):
        if k in out and out[k] not in (None, ""):
            try:
                out[k] = int(out[k])
            except (TypeError, ValueError):
                raise HTTPException(422, f"{k} must be a number")
    if kind == "mailserver" and out.get("flavor") and out["flavor"] not in ("postfix", "zimbra", "sendmail", "exchange"):
        raise HTTPException(422, "flavor must be postfix, zimbra, sendmail or exchange")
    return out


def _clean_secrets(kind: str, sec: dict) -> dict:
    out = {k: v for k, v in (sec or {}).items() if k in C.SECRET_KEYS[kind] and v not in (None, "")}
    if kind == "gmail" and out.get("service_account"):
        import json
        sa = out["service_account"]
        try:
            sa = json.loads(sa) if isinstance(sa, str) else sa
        except ValueError:
            raise HTTPException(422, "service account key must be the JSON file Google gave you")
        if not isinstance(sa, dict) or not sa.get("client_email") or not sa.get("private_key"):
            raise HTTPException(422, "service account JSON must contain client_email and private_key")
        out["service_account"] = sa
    return out


def _require_complete(kind: str, cfg: dict, sec: dict):
    need = {"m365": [("tenant_id", cfg), ("client_id", cfg), ("client_secret", sec)],
            "gmail": [("service_account", sec)], "mailserver": []}[kind]
    missing = [k for k, src in need if not src.get(k)]
    if kind in ("m365", "gmail") and not cfg.get("mailboxes") and not cfg.get("all_users"):
        missing.append("mailboxes (or all users)")
    if kind == "gmail" and cfg.get("all_users") and not cfg.get("admin_email"):
        missing.append("admin_email")
    if missing:
        raise HTTPException(422, f"missing: {', '.join(missing)}")


@email_router.get("/connectors")
async def list_connectors(db: AsyncSession = Depends(get_async_db)):
    """Lists every email connector (M365, Gmail, mail server) with its config, poll interval, status, last
    poll/success/error times and message counts; secrets are reported only as set/unset flags, never returned."""
    rows = (await db.execute(select(EmailConnectors).order_by(EmailConnectors.id))).scalars().all()
    return _ok([_conn_row(c) for c in rows], "email connectors")


@email_router.post("/connectors")
async def create_connector(req: ConnectorIn, request: Request, db: AsyncSession = Depends(get_async_db),
                           user: dict = Depends(verify_admin_token)):
    """Creates an email connector (admin only): validates the kind, config (mailboxes, server IPs, numeric
    fields, flavor) and secrets, checks the required fields are present, stores the secrets encrypted and
    writes an audit entry naming which secret keys were set. 422 on any invalid or missing value."""
    if req.kind not in C.KINDS:
        raise HTTPException(422, f"kind must be one of {', '.join(C.KINDS)}")
    cfg = _clean_config(req.kind, req.config)
    sec = _clean_secrets(req.kind, req.secrets)
    _require_complete(req.kind, cfg, sec)
    c = EmailConnectors(name=req.name.strip(), kind=req.kind, enabled=req.enabled, poll_seconds=req.poll_seconds,
                        config=cfg, secret_enc=pipeline.seal(sec), state={}, status="never",
                        created_by=user.get("email"), messages_seen=0, mailboxes=0)
    db.add(c)
    await db.commit()
    await db.refresh(c)
    await audit(db, request, actor=user, action="email.connector.create", target_type="email_connector",
                target_id=c.id, detail={"name": c.name, "kind": c.kind, "config": cfg, "secrets": sorted(sec)})
    return _ok(_conn_row(c), "connector added")


async def _get_conn(db, cid: int) -> EmailConnectors:
    c = (await db.execute(select(EmailConnectors).where(EmailConnectors.id == cid))).scalars().first()
    if not c:
        raise HTTPException(404, "connector not found")
    return c


@email_router.put("/connectors/{cid}")
async def update_connector(cid: int, req: ConnectorPatch, request: Request, db: AsyncSession = Depends(get_async_db),
                           user: dict = Depends(verify_admin_token)):
    """Updates a connector's name, enabled flag, poll interval, config and/or secrets (admin only); blank
    secrets keep the stored ones, re-enabling resets a disabled status, and the merged result must still be
    complete. Writes an audit entry listing the changed fields. 404 if unknown, 422 if invalid."""
    c = await _get_conn(db, cid)
    changed = []
    if req.name is not None:
        c.name = req.name.strip(); changed.append("name")
    if req.enabled is not None:
        c.enabled = req.enabled; changed.append("enabled")
        if req.enabled and c.status == "disabled":
            c.status = "never"
    if req.poll_seconds is not None:
        c.poll_seconds = req.poll_seconds; changed.append("poll_seconds")
    cfg = dict(c.config or {})
    if req.config is not None:
        new = _clean_config(c.kind, req.config)
        # mailbox scope changed → forget delta/history for mailboxes no longer in scope
        cfg = {**cfg, **new}
        changed.append("config")
    sec = pipeline.unseal(c.secret_enc)
    if req.secrets:
        upd = _clean_secrets(c.kind, req.secrets)
        if upd:
            sec = {**sec, **upd}
            changed.append("secrets:" + ",".join(sorted(upd)))
    _require_complete(c.kind, cfg, sec)
    c.config = cfg
    c.secret_enc = pipeline.seal(sec)
    await db.commit()
    await db.refresh(c)
    await audit(db, request, actor=user, action="email.connector.update", target_type="email_connector",
                target_id=c.id, detail={"name": c.name, "changed": changed, "config": cfg})
    return _ok(_conn_row(c), "connector saved")


@email_router.delete("/connectors/{cid}")
async def delete_connector(cid: int, request: Request, db: AsyncSession = Depends(get_async_db),
                           user: dict = Depends(verify_admin_token)):
    """Deletes a connector (admin only) and writes an audit entry; the message records it ingested are
    kept. 404 if the connector does not exist."""
    c = await _get_conn(db, cid)
    name, kind = c.name, c.kind
    await db.delete(c)
    await db.commit()
    await audit(db, request, actor=user, action="email.connector.delete", target_type="email_connector",
                target_id=cid, detail={"name": name, "kind": kind})
    return _ok({"deleted": cid}, "connector removed (its message records are kept)")


async def _test(kind: str, cfg: dict, sec: dict, db, cid: Optional[int] = None) -> dict:
    from email_security.policy_server import policy_server
    try:
        if kind == "mailserver":
            res = await C.build(kind, cfg, sec, {}).test()
            ips = cfg.get("server_ips") or []
            since = _now() - timedelta(hours=24)
            conds = [M.received_at >= since, M.connector_kind == "mailserver"]
            if cid:
                conds.append(M.connector_id == cid)
            seen = dict((await db.execute(select(M.source, func.count()).where(*conds).group_by(M.source))).all())
            parts = [res["detail"],
                     f"policy server {'listening on :' + str(policy_server.port) if policy_server.running else 'not running (set EMAIL_POLICY_PORT)'}",
                     f"last 24 h: {seen.get('syslog', 0)} message(s) from mail logs, {seen.get('policy', 0)} policy decision(s)"]
            if not ips:
                parts.append("tip: list the mail server's IP so its logs are attributed to this connector")
            return {"ok": True, "detail": "; ".join(parts), "policy_server": policy_server.running,
                    "syslog_messages_24h": int(seen.get("syslog", 0)), "policy_decisions_24h": int(seen.get("policy", 0))}
        async with C.http_client() as client:
            return await C.build(kind, cfg, sec, {}, client).test()
    except C.ConnectorError as e:
        return {"ok": False, "detail": str(e)}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "detail": f"{e.__class__.__name__}: {e}"[:500]}


@email_router.post("/connectors/{cid}/test")
async def test_connector(cid: int, request: Request, db: AsyncSession = Depends(get_async_db),
                         user: dict = Depends(verify_analyst_token)):
    """Tests a saved connector's connection with its stored credentials (an external API call for
    M365/Gmail; for a mail server also reports policy-server state and the last 24 h of log/policy
    records), records an error status on failure, and writes an audit entry. 404 if unknown."""
    c = await _get_conn(db, cid)
    res = await _test(c.kind, c.config or {}, pipeline.unseal(c.secret_enc), db, cid)
    if not res["ok"]:
        c.status, c.last_error, c.last_error_at = "error", res["detail"][:1000], _now()
    elif c.status in ("never", "error") and c.kind == "mailserver":
        c.status, c.last_error = "ok", None
    await db.commit()
    await audit(db, request, actor=user, action="email.connector.test", target_type="email_connector",
                target_id=cid, outcome="success" if res["ok"] else "failure", detail={"detail": res["detail"][:300]})
    return _ok(res, "connection OK" if res["ok"] else "connection failed")


class TestIn(BaseModel):
    kind: str
    config: dict = Field(default_factory=dict)
    secrets: dict = Field(default_factory=dict)
    connector_id: Optional[int] = None      # editing: blank secrets fall back to the stored ones


@email_router.post("/connectors/test")
async def test_unsaved(req: TestIn, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_analyst_token)):
    """Tests a connector configuration before it is saved, using the kind, config and secrets in the body;
    when `connector_id` is given, blank fields fall back to that connector's stored config and secrets.
    Nothing is written. 422 for an unknown kind or invalid config, 404 for an unknown connector_id."""
    if req.kind not in C.KINDS:
        raise HTTPException(422, f"kind must be one of {', '.join(C.KINDS)}")
    cfg = _clean_config(req.kind, req.config)
    sec = _clean_secrets(req.kind, req.secrets)
    if req.connector_id:
        c = await _get_conn(db, req.connector_id)
        sec = {**pipeline.unseal(c.secret_enc), **sec}
        cfg = {**(c.config or {}), **cfg}
    return _ok(await _test(req.kind, cfg, sec, db, req.connector_id), "test result")


@email_router.post("/connectors/{cid}/poll")
async def poll_now(cid: int, request: Request, db: AsyncSession = Depends(get_async_db),
                   user: dict = Depends(verify_analyst_token)):
    """Runs one poll of an M365 or Gmail connector immediately: new mail is fetched through the provider's
    API, scored, and policy actions applied unless the connector is in monitor mode; the result is audited
    and returned with the refreshed connector. 404 if unknown; 422 for mail-server connectors (fed by syslog)."""
    c = await _get_conn(db, cid)
    if c.kind not in ("m365", "gmail"):
        raise HTTPException(422, "mail-server connectors are fed by syslog and the policy server — nothing to poll")
    from email_security.service import poll_connector
    res = await poll_connector(cid)
    await audit(db, request, actor=user, action="email.connector.poll", target_type="email_connector", target_id=cid,
                outcome="success" if res.get("ok") else "failure", detail=res)
    await db.refresh(c)
    return _ok({**res, "connector": _conn_row(c)}, "poll finished" if res.get("ok") else "poll failed")


# ── setup + status ──────────────────────────────────────────────────────
def _host(request: Request) -> str:
    if settings.public_base_url:
        return settings.public_base_url.split("://", 1)[-1].split("/")[0].split(":")[0]
    h = request.headers.get("x-forwarded-host") or request.headers.get("host") or "GUARDLYNX_HOST"
    return h.split(",")[0].strip().rsplit(":", 1)[0] if not h.startswith("[") else h.split("]")[0] + "]"


@email_router.get("/setup")
async def setup(request: Request):
    """Returns copy-paste setup instructions for each connector kind — Entra app registration steps and
    permissions for M365, service-account and delegation steps for Gmail, and Postfix/Zimbra/rsyslog/Exchange
    snippets for mail servers — filled in with this server's host, policy port and syslog ports."""
    from email_security.policy_server import policy_server
    import os
    host = _host(request)
    port = policy_server.port or int(os.getenv("EMAIL_POLICY_PORT", "0") or 0) or 10040
    udp, tcp = settings.syslog_udp_port, settings.syslog_tcp_port
    return _ok({
        "host": host, "policy_port": port, "policy_running": policy_server.running,
        "syslog_udp_port": udp, "syslog_tcp_port": tcp, "syslog_enabled": settings.syslog_enabled,
        "m365": {
            "steps": [
                "Entra admin center → Identity → Applications → App registrations → New registration "
                "(name: RADIS Email Security, single tenant, no redirect URI).",
                "Copy the Application (client) ID and the Directory (tenant) ID from the Overview page.",
                "Certificates & secrets → New client secret → copy its Value (shown once).",
                "API permissions → Add a permission → Microsoft Graph → Application permissions → "
                "Mail.ReadWrite and User.Read.All → Grant admin consent.",
                "Optional, to limit the app to some mailboxes: New-ApplicationAccessPolicy -AppId <client id> "
                "-PolicyScopeGroupId <mail-enabled security group> -AccessRight RestrictAccess (Exchange Online PowerShell).",
                "Add the connector here with the tenant ID, client ID and secret; list the mailboxes or tick "
                "'all users'. Test connection, then Poll now.",
            ],
            "permissions": ["Mail.ReadWrite (Application)", "User.Read.All (Application)"],
        },
        "gmail": {
            "steps": [
                "Google Cloud console → create (or pick) a project → enable the Gmail API and the Admin SDK API.",
                "IAM & Admin → Service accounts → Create service account → Keys → Add key → JSON; keep the file.",
                "Copy the service account's numeric Client ID (Unique ID).",
                "Workspace Admin console → Security → Access and data control → API controls → Domain-wide "
                "delegation → Add new: that Client ID with the two scopes below.",
                "Add the connector here: paste the JSON key, the admin's address (used only to list users), "
                "and the mailboxes or 'all users'. Test connection, then Poll now.",
            ],
            "scopes": ["https://www.googleapis.com/auth/gmail.modify",
                       "https://www.googleapis.com/auth/admin.directory.user.readonly"],
        },
        "mailserver": {
            "postfix_main_cf": (
                "# /etc/postfix/main.cf  (Postfix 3.0+), then: postfix reload\n"
                "smtpd_recipient_restrictions =\n"
                "    permit_mynetworks,\n"
                "    permit_sasl_authenticated,\n"
                "    reject_unauth_destination,\n"
                f"    check_policy_service {{ inet:{host}:{port}, timeout=10s, default_action=DUNNO }}\n"
                "# records the queue id + size of each message (lets RADIS release/delete held mail):\n"
                "smtpd_end_of_data_restrictions =\n"
                f"    check_policy_service {{ inet:{host}:{port}, timeout=10s, default_action=DUNNO }}\n"
                "\n# Postfix 2.x:\n"
                f"#   check_policy_service inet:{host}:{port}\n"
                "#   smtpd_policy_service_default_action = DUNNO\n"
                "\n# quarantined (HOLD) mail waits in the hold queue: mailq / postqueue -p\n"
                "# release: postsuper -H <queue id>     delete: postsuper -d <queue id> hold"),
            "zimbra": (
                "# Zimbra 8.8+/9/10 (as zimbra):\n"
                "zmprov mcf +zimbraMtaRestriction \"check_policy_service inet:" + f"{host}:{port}\"\n"
                "zmmtactl reload"),
            "rsyslog": (
                "# /etc/rsyslog.d/60-guardlynx-mail.conf  on the mail server, then: systemctl restart rsyslog\n"
                f"mail.*  @@{host}:{tcp}     # TCP (preferred)\n"
                f"# mail.* @{host}:{udp}    # UDP\n"
                "# Zimbra: also forward /opt/zimbra/log/mailbox.log (imfile) for LMTP delivery lines"),
            "exchange": (
                "# Exchange on-premises: forward the message tracking logs\n"
                "#   (%ExchangeInstallPath%TransportRoles\\Logs\\MessageTracking\\MSGTRK*.LOG) with NXLog CE:\n"
                "<Input msgtrk>\n  Module im_file\n"
                "  File 'C:\\Program Files\\Microsoft\\Exchange Server\\V15\\TransportRoles\\Logs\\MessageTracking\\MSGTRK*.LOG'\n"
                "  Exec if $raw_event =~ /^#/ drop();\n</Input>\n"
                f"<Output guardlynx>\n  Module om_tcp\n  Host {host}\n  Port {tcp}\n"
                "  Exec $raw_event = 'MSGTRK: ' + $raw_event;\n</Output>\n"
                "<Route r>\n  Path msgtrk => guardlynx\n</Route>"),
            "notes": [
                "Logs from any registered or unknown syslog sender are recognised automatically "
                "(Postfix, Zimbra/amavis, Sendmail, Exchange tracking) and stored as email records, not firewall events.",
                "List the mail server's IP on its connector so records are attributed to it.",
                "Optional SSH credentials let RADIS run postsuper to release/delete held mail; without them the "
                "exact command is shown.",
            ],
        },
    }, "email setup")


@email_router.get("/status")
async def status():
    """Returns live counters for the email pipeline: poller statistics, policy-server status and the
    mail-log sink's open transactions, queued lines and dropped count."""
    from email_security.policy_server import policy_server
    from email_security.service import STATS, mail_sink
    return _ok({"poller": dict(STATS), "policy_server": policy_server.status(),
                "mail_sink": {"open_transactions": len(mail_sink.corr.open), "queued": mail_sink.queue.qsize(),
                              "dropped": mail_sink.dropped}}, "email status")
