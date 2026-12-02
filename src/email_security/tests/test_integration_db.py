"""End-to-end against PostgreSQL (skipped unless EMAIL_IT_DB=1 and DB_* point at a
scratch database): the poller with a mocked Graph API stores scored messages,
quarantines the phish in the mailbox, release moves it back; mail-server log
lines arriving through the syslog parser become one correlated record.

    EMAIL_IT_DB=1 DB_NAME=sentinel_email ... python -m pytest email_security/tests/test_integration_db.py
"""
import asyncio
import os
import sys

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

pytestmark = pytest.mark.skipif(os.getenv("EMAIL_IT_DB") != "1", reason="needs a scratch PostgreSQL (EMAIL_IT_DB=1)")


def test_poll_quarantine_release_and_syslog_records():
    from sqlalchemy import delete, select
    from db.db import async_engine, get_async_session, create_db_and_tables
    from email_security import pipeline, service
    from email_security.tests.test_connectors import FakeGraph
    from email_security.tests.test_maillog import POSTFIX_WITH_AMAVIS
    from models.email_model import EmailConnectors, EmailMessages
    from syslog_ingest.parsers import parse

    g = FakeGraph()

    async def go():
        await create_db_and_tables()
        client = httpx.AsyncClient(transport=httpx.MockTransport(g.handler))
        async with get_async_session() as db:
            p = await pipeline.get_policy(db)
            p.org_domains = ["guardlynx.in"]
            m365 = EmailConnectors(name="it-m365", kind="m365", enabled=False, poll_seconds=120,
                                   config={"tenant_id": "tenant-123", "client_id": "app-1", "all_users": True},
                                   secret_enc=pipeline.seal({"client_secret": "s3cret"}), state={}, status="never",
                                   messages_seen=0, mailboxes=0)
            mx = EmailConnectors(name="it-mx", kind="mailserver", enabled=True, poll_seconds=120,
                                 config={"flavor": "postfix", "server_ips": ["10.99.0.25"]}, state={}, status="never",
                                 messages_seen=0, mailboxes=0)
            db.add_all([m365, mx])
            await db.commit()
            ids = (m365.id, mx.id)
        pipeline.invalidate()
        try:
            res = await service.poll_connector(ids[0], client=client)
            assert res["ok"], res
            assert res["messages"] == 2 and res["actions"] == 1
            async with get_async_session() as db:
                rows = (await db.execute(select(EmailMessages).where(EmailMessages.connector_id == ids[0])
                                         .order_by(EmailMessages.id))).scalars().all()
                phish, ok = rows
                assert phish.verdict == "phish" and phish.action == "quarantine"
                assert phish.action_status == "applied" and phish.quarantine_state == "quarantined"
                assert phish.folder == "RADIS Quarantine" and g.loc["AAMkMsg1"] == "AAMkQuarantine"
                assert ok.verdict == "clean" and ok.action == "deliver" and g.loc["AAMkMsg2"] == "AAMkInbox"
                conn = (await db.execute(select(EmailConnectors).where(EmailConnectors.id == ids[0]))).scalars().first()
                assert conn.status == "ok" and conn.messages_seen == 2 and conn.mailboxes == 1
                assert conn.state["folders"]["rahul@guardlynx.in"] == "AAMkQuarantine"
                assert "delta" in conn.state

                out = await pipeline.apply_action(db, phish, "release", actor="it@guardlynx.in", client=client)
                await db.commit()
                assert out["ok"] and phish.quarantine_state == "released" and phish.folder == "Inbox"
                assert g.loc["AAMkMsg1"] == "AAMkInbox" and phish.handled_by == "it@guardlynx.in"

            # a second poll is incremental (delta link) and stores nothing twice
            res = await service.poll_connector(ids[0], client=client)
            assert res["ok"] and res["messages"] == 0

            # mail-server logs through the real syslog parser → sink → one record
            for line in POSTFIX_WITH_AMAVIS:
                ev = parse(line, "10.99.0.25", "generic")
                if ev["event_type"] == "mail":
                    service.mail_sink.feed(ev, "10.99.0.25")
            while not service.mail_sink.queue.empty():
                await service.mail_sink.store(service.mail_sink.queue.get_nowait())
            async with get_async_session() as db:
                recs = (await db.execute(select(EmailMessages).where(EmailMessages.connector_id == ids[1]))).scalars().all()
                assert len(recs) == 1
                r = recs[0]
                assert r.source == "syslog" and r.queue_id == "4F2A81C0123" and r.sender == "billing.dept@gmail.com"
                assert r.recipients == ["finance@guardlynx.in"] and r.client_ip == "209.85.218.54"
                assert r.direction == "inbound" and r.subject == "Invoice INV-20931 overdue"
        finally:
            await client.aclose()
            async with get_async_session() as db:
                await db.execute(delete(EmailMessages).where(EmailMessages.connector_id.in_(ids)))
                await db.execute(delete(EmailConnectors).where(EmailConnectors.id.in_(ids)))
                await db.commit()
            await async_engine.dispose()

    asyncio.run(go())
