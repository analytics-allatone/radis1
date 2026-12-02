"""score → policy → persist → sender reputation → SOC alerts → connector action.

Used by the poller (Microsoft 365 / Gmail), the syslog mail sink and the
Postfix policy server, so every source gets the same lists, policy and alerts.
"""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert

from email_security import lists as L
from email_security import mailparse as mp
from email_security.scoring import DEFAULT_OPTIONS, DEFAULT_RULES, decide_action, score_message
from models.email_model import (EmailConnectors, EmailListEntries, EmailMessages, EmailPolicy, EmailSenders)
from utils.crypto import decrypt, encrypt

BAD = ("phish", "malware", "spam")
_CTX: dict = {"at": 0.0, "ctx": None}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


# ── secrets ─────────────────────────────────────────────────────────────
def seal(secrets: dict) -> Optional[str]:
    clean = {k: v for k, v in (secrets or {}).items() if v not in (None, "")}
    return encrypt(json.dumps(clean)) if clean else None


def unseal(blob: Optional[str]) -> dict:
    if not blob:
        return {}
    return json.loads(decrypt(blob) or "{}")


# ── policy + lists (cached 15 s; invalidated by the API on change) ──────
async def get_policy(db) -> EmailPolicy:
    p = (await db.execute(select(EmailPolicy).where(EmailPolicy.id == 1))).scalars().first()
    if p is None:
        p = EmailPolicy(id=1, rules=dict(DEFAULT_RULES), org_domains=[], options=dict(DEFAULT_OPTIONS))
        db.add(p)
        await db.flush()
    return p


async def load_context(db, force: bool = False) -> dict:
    if not force and _CTX["ctx"] is not None and time.monotonic() - _CTX["at"] < 15:
        return _CTX["ctx"]
    p = await get_policy(db)
    now = utcnow()
    rows = (await db.execute(select(EmailListEntries))).scalars().all()
    entries = [{"id": r.id, "list_type": r.list_type, "kind": r.kind, "value": r.value, "expires_at": r.expires_at}
               for r in rows if not r.expires_at or r.expires_at > now]
    ctx = {"rules": {**DEFAULT_RULES, **(p.rules or {})}, "options": {**DEFAULT_OPTIONS, **(p.options or {})},
           "org_domains": list(p.org_domains or []), "entries": entries}
    _CTX.update(at=time.monotonic(), ctx=ctx)
    return ctx


def invalidate():
    _CTX["at"] = 0.0


async def sender_reputation(db, domain: str) -> tuple[Optional[bool], int]:
    if not domain:
        return None, 0
    r = (await db.execute(select(EmailSenders).where(EmailSenders.entity == f"domain:{domain}"))).scalars().first()
    if r is None:
        return False, 0
    return True, int(r.bad or 0)


async def bump_senders(db, sender: str, domain: str, ip: Optional[str], bad: bool):
    now = utcnow()
    ents = [e for e in (f"domain:{domain}" if domain else None, f"address:{sender}" if sender else None,
                        f"ip:{ip}" if ip and not mp.is_private_ip(ip) else None) if e]
    for e in ents:
        stmt = pg_insert(EmailSenders).values(entity=e[:340], first_seen=now, last_seen=now, total=1, bad=1 if bad else 0)
        stmt = stmt.on_conflict_do_update(index_elements=[EmailSenders.entity], set_={
            "last_seen": now, "total": EmailSenders.total + 1, "bad": EmailSenders.bad + (1 if bad else 0)})
        await db.execute(stmt)


async def note_list_hit(db, entry_id: Optional[int]):
    if entry_id:
        await db.execute(update(EmailListEntries).where(EmailListEntries.id == entry_id)
                         .values(hits=EmailListEntries.hits + 1, last_hit_at=utcnow()))


# ── SOC alerts ──────────────────────────────────────────────────────────
async def raise_alerts(db, row: EmailMessages, result: dict, options: dict) -> list[str]:
    """EMAIL-PHISH / EMAIL-MALWARE / EMAIL-SPOOF / EMAIL-BEC through detections.engine.raise_alert
    (same de-duplication, notification and SOC queue as every other detection)."""
    from detections import engine
    want = []
    if row.verdict == "malware":
        want.append("EMAIL-MALWARE")
    if row.verdict == "phish" and not result["flags"].get("bec"):
        want.append("EMAIL-PHISH")
    if result["flags"].get("bec"):
        want.append("EMAIL-BEC")
    if result["flags"].get("spoof") and row.verdict in ("phish", "malware", "suspicious", "spam"):
        want.append("EMAIL-SPOOF")
    if not want or row.score < int(options.get("alert_min_score", 50)) and row.verdict != "malware":
        return []
    rules = await engine.load_rules(db)
    raised = []
    top = "; ".join(r["label"] for r in (result.get("reasons") or [])[:3])
    rcpt = ", ".join((row.recipients or [])[:3]) + (f" +{len(row.recipients) - 3}" if len(row.recipients or []) > 3 else "")
    for rid in want:
        rule = rules.get(rid)
        if not rule or not rule.get("enabled"):
            continue
        entity = row.sender_domain or row.sender or row.client_ip or "unknown"
        detail = (f"{row.verdict} (score {row.score}) from {row.sender or 'unknown'} to {rcpt or 'unknown'} — "
                  f"“{(row.subject or '')[:90]}” — {top}. Action: {row.action}. email message #{row.id}")
        await engine.raise_alert(db, rid, rule, f"email/{row.connector_kind}", entity, detail,
                                 category="email", phase="Initial Access")
        raised.append(rid)
    return raised


# ── main entry ──────────────────────────────────────────────────────────
async def already_seen(db, connector_id: Optional[int], provider_id: Optional[str]) -> bool:
    if not connector_id or not provider_id:
        return False
    return (await db.execute(select(EmailMessages.id).where(
        EmailMessages.connector_id == connector_id, EmailMessages.provider_id == provider_id).limit(1))).scalar() is not None


async def process(db, msg: dict, connector: Optional[EmailConnectors], ctx: Optional[dict] = None,
                  kind: Optional[str] = None, scored: Optional[tuple[dict, str, Optional[dict]]] = None
                  ) -> tuple[EmailMessages, dict, str]:
    """Scores and stores one message (flush, no commit). Returns (row, result, action).
    `scored` = (result, action, list_match) when the caller already decided (policy server)."""
    ctx = ctx or await load_context(db)
    name, sender = mp.split_addr(msg.get("sender"))
    domain = mp.domain_of(sender)
    if scored:
        result, action, lm = scored
    else:
        known, bad = await sender_reputation(db, domain)
        lm = L.match(ctx["entries"], sender, msg.get("client_ip"))
        result = score_message(msg, {"org_domains": ctx["org_domains"], "sender_known": known, "sender_bad": bad,
                                     "list_match": lm})
        action = decide_action(result, ctx["rules"], ctx["options"])
    body_text = (msg.get("body_text") or (mp.html_to_text(msg.get("body_html")) if msg.get("body_html") else ""))
    row = EmailMessages(
        received_at=msg.get("received_at") or utcnow(), ingested_at=utcnow(),
        connector_id=connector.id if connector else None,
        connector_kind=(connector.kind if connector else kind) or "mailserver",
        source=msg.get("source") or "syslog", mailbox=msg.get("mailbox"),
        provider_id=msg.get("provider_id"), internet_message_id=(msg.get("internet_message_id") or None),
        queue_id=msg.get("queue_id"), direction=result["direction"], sender=sender or None,
        sender_name=(msg.get("sender_name") or name or None), sender_domain=domain or None,
        reply_to=mp.split_addr(msg.get("reply_to"))[1] or None if msg.get("reply_to") else None,
        return_path=msg.get("return_path"), recipients=list(dict.fromkeys(msg.get("recipients") or []))[:500],
        recipient_count=len(msg.get("recipients") or []), subject=(msg.get("subject") or None),
        snippet=(msg.get("snippet") or body_text[:255] or None), body_text=body_text[:20000] or None,
        headers=[list(h) for h in mp.header_list(msg.get("headers"))][:300] or None,
        auth={k: v for k, v in result["auth"].items() if v} or None,
        urls=result["urls"] or None, attachments=result["attachments"] or None,
        client_ip=msg.get("client_ip"), client_hostname=msg.get("client_hostname"), helo=msg.get("helo"),
        size_bytes=msg.get("size_bytes"), delay_seconds=msg.get("delay_seconds"),
        status=msg.get("status") or "received", status_detail=msg.get("status_detail"),
        verdict=result["verdict"], score=result["score"], reasons=result["reasons"], flags=result["flags"],
        action=action, action_status="pending" if action not in ("deliver",) else "n/a",
        folder=msg.get("folder"), quarantine_state="none")
    if row.internet_message_id and len(row.internet_message_id) > 990:
        row.internet_message_id = row.internet_message_id[:990]
    db.add(row)
    await db.flush()
    await bump_senders(db, sender, domain, msg.get("client_ip"), result["verdict"] in BAD)
    if lm:
        await note_list_hit(db, lm.get("id"))
    try:
        row.alerts = await raise_alerts(db, row, result, ctx["options"]) or None
    except Exception as e:  # noqa: BLE001 — alerting must never lose the message
        print(f"[email] alert raise failed: {e!r}")
    return row, result, action


# ── actions on a stored message ─────────────────────────────────────────
STATE_AFTER = {"quarantine": "quarantined", "delete": "deleted", "release": "released"}


async def apply_action(db, row: EmailMessages, action: str, actor: Optional[str] = None,
                       client=None, connector: Optional[EmailConnectors] = None, conn=None) -> dict:
    """Runs `action` against the mail system that holds the message and records
    the outcome on the row. Returns {"ok", "status", "detail"}. Never raises."""
    from email_security import connectors as C
    if connector is None and row.connector_id:
        connector = (await db.execute(select(EmailConnectors).where(EmailConnectors.id == row.connector_id))).scalars().first()
    now = utcnow()
    try:
        if row.connector_kind in ("m365", "gmail"):
            if conn is not None:          # the poller's live connector (shares its state)
                res = await conn.apply(action, row.mailbox, row.provider_id, row.verdict)
            else:
                if connector is None:
                    raise C.ConnectorError("the connector for this message was removed")
                own = client is None
                client = client or C.http_client()
                try:
                    state = dict(connector.state or {})
                    live = C.build(connector.kind, connector.config or {}, unseal(connector.secret_enc), state, client)
                    res = await live.apply(action, row.mailbox, row.provider_id, row.verdict)
                finally:
                    if own:
                        await client.aclose()
                connector.state = state
            row.provider_id = res.get("provider_id") or row.provider_id
            if res.get("folder"):
                row.folder = res["folder"]
            status, detail = "applied", f"{action} → {res.get('folder') or 'done'}"
        else:
            conn = C.build("mailserver", (connector.config if connector else {}) or {},
                           unseal(connector.secret_enc) if connector else {}, {})
            res = await conn.apply(action, row.queue_id)
            status = res["status"]
            if status == "manual" and not res.get("command"):
                # nothing could be done or even suggested: leave the message where it is
                raise C.ConnectorError(f"cannot {action} automatically — {res.get('output')}")
            detail = (f"run on the mail server: {res['command']}" if status == "manual"
                      else res.get("output") or res.get("command") or "")
        if action in STATE_AFTER and status in ("applied", "manual"):
            row.quarantine_state = STATE_AFTER[action]
        row.action_status = status
        row.action_detail = detail[:1000]
        if actor:
            row.handled_by, row.handled_at = actor, now
        return {"ok": True, "status": status, "detail": detail}
    except Exception as e:  # noqa: BLE001
        row.action_status = "failed"
        row.action_detail = str(e)[:1000]
        return {"ok": False, "status": "failed", "detail": str(e)[:500]}
