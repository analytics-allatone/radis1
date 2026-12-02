"""Background work for email security, started from main.py's lifespan:

  poller      every 15 s, polls each enabled Microsoft 365 / Gmail connector whose
              poll interval has elapsed; scores, stores, applies policy actions and
              records connector health. One failing connector never stops the rest.
  mail sink   receives parsed mail-server log lines from syslog_ingest.server,
              correlates them per queue id and stores one record per message.
  policy      the Postfix policy-delegation server (EMAIL_POLICY_PORT, 0 = off).

Env:
  EMAIL_POLL_ENABLED=true        turn the API poller off without removing connectors
  EMAIL_POLICY_PORT=10040        Postfix check_policy_service port (0 disables)
  EMAIL_POLICY_BIND=0.0.0.0
  EMAIL_POLICY_ALLOW=127.0.0.1/32,10.0.0.0/8,…   clients allowed to query it
"""
from __future__ import annotations

import asyncio
import os
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import select, or_, and_

from db.db import get_async_session
from email_security import connectors as C
from email_security import pipeline
from email_security.maillog import MailCorrelator
from models.email_model import EmailConnectors, EmailMessages

TICK = 15
_locks: dict[int, asyncio.Lock] = {}
STATS = {"polls": 0, "poll_errors": 0, "messages": 0, "sink_records": 0, "sink_lines": 0,
         "last_tick": None, "running": False}


def _bool(name: str, default: bool) -> bool:
    v = os.getenv(name)
    return default if v is None else v.strip().lower() in ("1", "true", "yes", "on")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


# ── API connectors ───────────────────────────────────────────────────────
async def poll_connector(connector_id: int, client=None, max_messages: int = 300) -> dict:
    """Polls one connector now. Returns {"ok", "messages", "actions", "error"}. Never raises."""
    lock = _locks.setdefault(connector_id, asyncio.Lock())
    if lock.locked():
        return {"ok": False, "error": "a poll is already running for this connector", "messages": 0}
    async with lock:
        async with get_async_session() as db:
            row = (await db.execute(select(EmailConnectors).where(EmailConnectors.id == connector_id))).scalars().first()
            if row is None:
                return {"ok": False, "error": "connector not found", "messages": 0}
            if row.kind not in ("m365", "gmail"):
                return {"ok": True, "messages": 0, "detail": "mail-server connectors receive logs and policy "
                                                             "requests; nothing to poll"}
            own = client is None
            http = client or C.http_client()
            state = dict(row.state or {})
            n = acted = 0
            failures: list[str] = []
            try:
                conn = C.build(row.kind, row.config or {}, pipeline.unseal(row.secret_enc), state, http)
                msgs = await conn.poll(max_messages=max_messages)
                ctx = await pipeline.load_context(db)
                enforce = (row.config or {}).get("apply_actions", True) is not False
                for m in msgs:
                    if await pipeline.already_seen(db, row.id, m.get("provider_id")):
                        continue
                    msg_row, result, action = await pipeline.process(db, m, row, ctx)
                    n += 1
                    if action != "deliver":
                        if enforce:
                            res = await pipeline.apply_action(db, msg_row, action, connector=row, conn=conn)
                            acted += 1 if res["ok"] else 0
                            if not res["ok"]:
                                failures.append(res["detail"])
                        else:
                            msg_row.action_status = "monitor"
                            msg_row.action_detail = "monitor mode — the policy action was not applied"
                    await db.commit()          # one message at a time: a later failure keeps earlier work
                row.state = dict(state)
                row.status = "ok" if not failures else "error"
                row.last_error = None if not failures else f"{len(failures)} action(s) failed: {failures[0]}"[:1000]
                row.last_error_at = None if not failures else utcnow()
                row.last_success_at = utcnow()
                row.messages_seen = int(row.messages_seen or 0) + n
                row.mailboxes = int(state.get("mailbox_count") or 0)
                STATS["messages"] += n
                return {"ok": True, "messages": n, "actions": acted, "error": row.last_error}
            except Exception as e:  # noqa: BLE001
                await db.rollback()
                row = (await db.execute(select(EmailConnectors).where(EmailConnectors.id == connector_id))).scalars().first()
                row.status = "error"
                row.last_error = str(e)[:1000] or e.__class__.__name__
                row.last_error_at = utcnow()
                row.state = state          # keep folder/label ids learned before the failure
                STATS["poll_errors"] += 1
                return {"ok": False, "messages": n, "error": row.last_error}
            finally:
                row.last_poll_at = utcnow()
                STATS["polls"] += 1
                await db.commit()
                if own:
                    await http.aclose()


async def poller_loop():
    STATS["running"] = True
    print("[email] connector poller started")
    while True:
        try:
            STATS["last_tick"] = utcnow().isoformat()
            async with get_async_session() as db:
                rows = (await db.execute(select(EmailConnectors.id, EmailConnectors.poll_seconds,
                                                EmailConnectors.last_poll_at).where(
                    EmailConnectors.enabled.is_(True), EmailConnectors.kind.in_(("m365", "gmail"))))).all()
            now = utcnow()
            due = [cid for cid, every, last in rows
                   if last is None or (now - last).total_seconds() >= max(30, int(every or 120))]
            for cid in due:
                await asyncio.wait_for(poll_connector(cid), timeout=600)
            await mail_sink.flush_idle()
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001
            print(f"[email] poller tick skipped: {e!r}")
        await asyncio.sleep(TICK)


# ── mail-server logs (from syslog_ingest) ────────────────────────────────
class MailSink:
    def __init__(self):
        self.corr = MailCorrelator()
        self.queue: asyncio.Queue = asyncio.Queue(maxsize=20000)
        self.dropped = 0
        self._server_map: dict[str, int] = {}
        self._map_at = datetime.min.replace(tzinfo=timezone.utc)

    def feed(self, ev: dict, sender_ip: str, received_at: Optional[datetime] = None):
        """Called synchronously from the syslog writer for every mail log line."""
        STATS["sink_lines"] += 1
        try:
            for rec in self.corr.feed(ev, sender_ip, ev.get("device_name"), ev.get("timestamp") or received_at):
                self.queue.put_nowait(rec)
        except asyncio.QueueFull:
            self.dropped += 1
        except Exception as e:  # noqa: BLE001
            print(f"[email] mail log line skipped: {e!r}")

    async def flush_idle(self, force: bool = False):
        for rec in self.corr.flush(force=force):
            try:
                self.queue.put_nowait(rec)
            except asyncio.QueueFull:
                self.dropped += 1

    async def _connector_for(self, db, server_ip: str) -> Optional[EmailConnectors]:
        rows = (await db.execute(select(EmailConnectors).where(EmailConnectors.kind == "mailserver",
                                                              EmailConnectors.enabled.is_(True))
                                 .order_by(EmailConnectors.id))).scalars().all()
        for r in rows:
            ips = [str(x).strip() for x in ((r.config or {}).get("server_ips") or [])]
            if server_ip in ips:
                return r
        return rows[0] if rows else None

    async def store(self, rec: dict):
        async with get_async_session() as db:
            conn = await self._connector_for(db, rec.get("server_ip") or "")
            # the policy server may already have logged this transaction: merge instead of duplicating
            existing = None
            if rec.get("queue_id"):
                existing = (await db.execute(select(EmailMessages).where(
                    EmailMessages.queue_id == rec["queue_id"], EmailMessages.source == "policy",
                    EmailMessages.received_at >= utcnow() - timedelta(days=2)).limit(1))).scalars().first()
            if existing is None and rec.get("client_ip") and rec.get("sender") is not None:
                win = (rec.get("received_at") or utcnow())
                existing = (await db.execute(select(EmailMessages).where(
                    EmailMessages.source == "policy", EmailMessages.queue_id.is_(None),
                    EmailMessages.client_ip == rec["client_ip"], EmailMessages.sender == (rec["sender"] or None),
                    EmailMessages.received_at.between(win - timedelta(minutes=5), win + timedelta(minutes=5)))
                    .order_by(EmailMessages.received_at.desc()).limit(1))).scalars().first()
            if existing is not None:
                existing.queue_id = existing.queue_id or rec.get("queue_id")
                existing.status, existing.status_detail = rec.get("status"), rec.get("status_detail")
                existing.size_bytes = existing.size_bytes or rec.get("size_bytes")
                existing.delay_seconds = rec.get("delay_seconds")
                existing.subject = existing.subject or rec.get("subject")
                existing.internet_message_id = existing.internet_message_id or rec.get("internet_message_id")
                existing.recipients = list(dict.fromkeys((existing.recipients or []) + (rec.get("recipients") or [])))
                existing.recipient_count = len(existing.recipients)
                await db.commit()
                return
            msg = {**rec, "source": "syslog", "mailbox": None}
            row, result, action = await pipeline.process(db, msg, conn, kind="mailserver")
            if rec.get("status") == "held":
                row.quarantine_state = "quarantined"
                row.action_status = "applied"
                row.action_detail = "on hold in the Postfix hold queue"
            elif action != "deliver":
                row.action_status = "monitor"
                row.action_detail = ("logged from the mail server's logs — the message had already been "
                                     f"{rec.get('status') or 'processed'}; enforce with the policy server")
            await db.commit()
            STATS["sink_records"] += 1

    async def run(self):
        print("[email] mail-server log sink started")
        while True:
            rec = await self.queue.get()
            try:
                await self.store(rec)
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001
                print(f"[email] mail record skipped: {e!r}")


mail_sink = MailSink()


async def cleanup_lists():
    """Expired allow/block entries are kept (for audit) but ignored; nothing to do
    beyond refreshing the cache so expiry takes effect promptly."""
    pipeline.invalidate()


async def start() -> list[asyncio.Task]:
    tasks: list[asyncio.Task] = []
    if _bool("EMAIL_POLL_ENABLED", True):
        tasks.append(asyncio.create_task(poller_loop(), name="email-poller"))
    tasks.append(asyncio.create_task(mail_sink.run(), name="email-mail-sink"))
    if _bool("EMAIL_AUTH_ENABLED", True):       # v9.25.0: reports mailbox hourly, SPF / DKIM / DMARC re-check daily
        from email_security import authservice
        tasks.append(asyncio.create_task(authservice.run(), name="email-auth"))
    from email_security.policy_server import policy_server
    port = int(os.getenv("EMAIL_POLICY_PORT", "0") or 0)
    if port:
        try:
            await policy_server.start(os.getenv("EMAIL_POLICY_BIND", "0.0.0.0"), port)
        except OSError as e:
            print(f"[email] policy server could not bind :{port} ({e}); disabled")
    return tasks


async def stop():
    from email_security.policy_server import policy_server
    await policy_server.stop()
