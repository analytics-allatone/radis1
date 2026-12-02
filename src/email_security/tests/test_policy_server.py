"""Talks to the Postfix policy server over a real TCP socket with the
SMTPD_POLICY_README protocol (name=value lines, empty line, action=… reply)."""
import asyncio
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from email_security.policy_server import PolicyServer, evaluate  # noqa: E402
from email_security.scoring import DEFAULT_OPTIONS, DEFAULT_RULES  # noqa: E402


class MemBackend:
    def __init__(self):
        self.ctx = {"rules": dict(DEFAULT_RULES), "options": dict(DEFAULT_OPTIONS),
                    "org_domains": ["guardlynx.in"],
                    "entries": [{"id": 1, "list_type": "block", "kind": "domain", "value": "promo-deals.top", "expires_at": None},
                                {"id": 2, "list_type": "allow", "kind": "ip", "value": "203.0.113.0/24", "expires_at": None},
                                {"id": 3, "list_type": "block", "kind": "address", "value": "bad@partner.com", "expires_at": None}]}
        self.records = []
        self.extra = []

    async def context(self):
        return self.ctx

    async def reputation(self, domain):
        return (domain in ("infosys.com", "partner.com")), 0

    async def record(self, decision, attrs):
        self.records.append((decision["postfix"], decision["result"]["verdict"], attrs.get("recipient")))
        return len(self.records)

    async def add_recipient(self, row_id, rcpt):
        self.extra.append((row_id, rcpt))


def req(**kw):
    base = {"request": "smtpd_access_policy", "protocol_state": "RCPT", "protocol_name": "ESMTP",
            "client_address": "209.85.218.54", "client_name": "mail-ej1-f54.google.com",
            "reverse_client_name": "mail-ej1-f54.google.com", "helo_name": "mail-ej1-f54.google.com",
            "sender": "priya@infosys.com", "recipient": "rahul@guardlynx.in", "recipient_count": "0",
            "queue_id": "", "instance": "a1b2.6721e0f1.3c4d5.0", "size": "0", "etrn_domain": "",
            "stress": "", "sasl_method": "", "sasl_username": "", "sasl_sender": "", "ccert_subject": "",
            "ccert_issuer": "", "ccert_fingerprint": "", "encryption_protocol": "TLSv1.3",
            "encryption_cipher": "TLS_AES_256_GCM_SHA384", "encryption_keysize": "256"}
    base.update(kw)
    return "".join(f"{k}={v}\n" for k, v in base.items()) + "\n"


async def _exchange(port, payloads):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    answers = []
    for p in payloads:
        writer.write(p.encode())
        await writer.drain()
        line = await reader.readline()
        blank = await reader.readline()
        assert blank == b"\n", "every answer ends with an empty line"
        answers.append(line.decode().rstrip("\n"))
    writer.close()
    return answers


def test_policy_server_protocol_over_socket():
    async def go():
        backend = MemBackend()
        srv = PolicyServer(backend=backend)
        port = await srv.start("127.0.0.1", 0)
        try:
            answers = await _exchange(port, [
                # 1 known partner, authenticated, rDNS ok → deliver
                req(instance="i1"),
                # 2 second recipient of the same transaction → same answer, no new record
                req(instance="i1", recipient="meera@guardlynx.in"),
                # 3 block-listed domain → REJECT
                req(instance="i2", sender="info@promo-deals.top", client_address="185.234.219.12",
                    client_name="unknown", reverse_client_name="unknown", helo_name="ylmf-pc"),
                # 4 our own domain from an external server with a HELO claiming to be us → HOLD (quarantine)
                req(instance="i3", sender="ceo@guardlynx.in", client_address="185.244.25.13",
                    client_name="unknown", reverse_client_name="unknown", helo_name="guardlynx.in"),
                # 5 lookalike sender of a new domain → HOLD or PREPEND/REJECT, never DUNNO
                req(instance="i4", sender="it-support@guardlynz.in", client_address="45.88.67.10",
                    client_name="unknown", helo_name="mail.guardlynz.in"),
                # 6 allow-listed IP range wins over everything
                req(instance="i5", sender="ceo@guardlynx.in", client_address="203.0.113.9",
                    client_name="unknown", helo_name="guardlynx.in"),
                # 7 non-policy request → DUNNO
                "request=junk\n\n",
                # 8 block-listed address
                req(instance="i6", sender="bad@partner.com"),
            ])
            await asyncio.sleep(0.05)
        finally:
            await srv.stop()
        assert answers[0] == "action=DUNNO"
        assert answers[1] == "action=DUNNO"
        assert answers[2] == "action=REJECT 5.7.1 Sender blocked by policy"
        assert answers[3].startswith("action=HOLD RADIS quarantine (phish") or answers[3].startswith("action=REJECT"), answers[3]
        assert answers[4] != "action=DUNNO", answers[4]
        assert answers[5] == "action=DUNNO"
        assert answers[6] == "action=DUNNO"
        assert answers[7] == "action=REJECT 5.7.1 Sender blocked by policy"
        # one record per transaction; the 2nd recipient was appended, not recorded twice
        assert len(backend.records) == 6
        assert backend.extra == [(1, "meera@guardlynx.in")]
        assert srv.stats["requests"] == 8 and srv.stats["reject"] >= 2
    asyncio.run(go())


def test_policy_server_refuses_unlisted_clients_and_prepends():
    async def go():
        srv = PolicyServer(backend=MemBackend())
        srv.allow = srv._parse_allow("10.0.0.0/8")
        port = await srv.start("127.0.0.1", 0)
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(req().encode())
            await writer.drain()
            try:                                   # closed without an answer (EOF or reset)
                assert await reader.read() == b""
            except ConnectionResetError:
                pass
            writer.close()
        finally:
            await srv.stop()
        assert srv.stats["refused_clients"] == 1
    asyncio.run(go())

    # a mildly suspicious envelope is tagged, not blocked
    b = MemBackend()
    d = evaluate({"request": "smtpd_access_policy", "protocol_state": "RCPT", "sender": "news@unknown-shop.xyz",
                  "recipient": "rahul@guardlynx.in", "client_address": "198.51.100.77", "client_name": "unknown",
                  "helo_name": "198.51.100.77"}, b.ctx, known=False, bad=0)
    assert d["postfix"].startswith("PREPEND X-GuardLynx-Score: "), d["postfix"]
    assert "verdict=suspicious" in d["postfix"]
