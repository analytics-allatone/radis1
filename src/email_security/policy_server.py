"""Postfix SMTP access policy delegation server (Postfix SMTPD_POLICY_README).

Postfix connects over TCP and sends one request per SMTP stage as `name=value`
lines ended by an empty line; we answer `action=<...>` and an empty line, and the
connection is reused for further requests.

Add to /etc/postfix/main.cf on the mail server (Postfix ≥ 3.0 syntax):

    smtpd_recipient_restrictions =
        permit_mynetworks,
        permit_sasl_authenticated,
        reject_unauth_destination,
        check_policy_service { inet:<guardlynx-host>:10040, timeout=10s, default_action=DUNNO }
    # optional, records the queue id + size (needed to release/delete held mail via postsuper)
    smtpd_end_of_data_restrictions =
        check_policy_service { inet:<guardlynx-host>:10040, timeout=10s, default_action=DUNNO }

(older Postfix: `check_policy_service inet:<guardlynx-host>:10040` and set
`smtpd_policy_service_default_action = DUNNO` so mail flows if we are unreachable),
then `postfix reload`.

Answers, from the allow/block lists, sender reputation, the envelope checks of
the scoring engine (spoofed own domain, lookalike sender, no reverse DNS, bogus
HELO…) and the email policy:
    action=DUNNO                                   deliver / allow-listed
    action=PREPEND X-GuardLynx-Score: <n>; verdict=<v>   tag / junk (sieve or rules file it)
    action=HOLD RADIS quarantine (<verdict> <n>)       quarantine → Postfix hold queue
    action=REJECT 5.7.1 <reason>                   block-listed / delete / score ≥ reject threshold
Each decision is stored as an email message record (source "policy").
Fails open: any internal error answers DUNNO.
"""
from __future__ import annotations

import asyncio
import ipaddress
import os
import time
from collections import OrderedDict
from typing import Optional

from email_security import lists as L
from email_security import mailparse as mp
from email_security.scoring import _reason, decide_action, lookalike_of, score_message

MAX_REQUEST = 64 * 1024
IDLE_TIMEOUT = 300
DEFAULT_ALLOW = "127.0.0.1/32,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"


def envelope_checks(attrs: dict, org: list) -> list[dict]:
    """Checks only the SMTP envelope allows (no headers/body at RCPT time)."""
    r = []
    ip = attrs.get("client_address") or ""
    name = (attrs.get("client_name") or "").lower()
    helo = (attrs.get("helo_name") or "").strip().lower().strip("[]")
    external = ip and not mp.is_private_ip(ip) and not attrs.get("sasl_username")
    if external and name in ("unknown", ""):
        r.append(_reason("no_rdns", "Sending server has no reverse DNS", 10, "reputation", ip))
    if external and helo:
        if mp.is_ip(helo) or "." not in helo:
            r.append(_reason("bad_helo", "HELO is not a fully-qualified host name", 10, "reputation", helo))
        elif org and mp.in_domains(helo, org):
            r.append(_reason("helo_spoof", "External server introduces itself with our own domain", 25, "spoof", helo))
        elif org and lookalike_of(helo, org):
            r.append(_reason("helo_lookalike", "HELO name looks like our domain", 20, "spoof", helo))
    return r


def evaluate(attrs: dict, ctx: dict, known: Optional[bool] = None, bad: int = 0) -> dict:
    """Pure decision for one policy request. Returns {"action", "postfix", "result", "msg"}."""
    sender = (attrs.get("sender") or "").strip().lower()
    rcpt = (attrs.get("recipient") or "").strip().lower()
    ip = (attrs.get("client_address") or "").strip()
    msg = {"sender": sender, "recipients": [rcpt] if rcpt else [], "client_ip": ip or None,
           "client_hostname": (attrs.get("reverse_client_name") or attrs.get("client_name") or None),
           "helo": attrs.get("helo_name") or None, "authenticated": bool(attrs.get("sasl_username")),
           "headers": [], "body_text": "", "urls": [], "queue_id": attrs.get("queue_id") or None,
           "size_bytes": int(attrs["size"]) if str(attrs.get("size") or "").isdigit() and int(attrs["size"]) > 0 else None,
           "source": "policy"}
    lm = L.match(ctx.get("entries") or [], sender, ip)
    result = score_message(msg, {"org_domains": ctx.get("org_domains") or [], "sender_known": known,
                                 "sender_bad": bad, "list_match": lm})
    extra = envelope_checks(attrs, ctx.get("org_domains") or [])
    if extra and not result["flags"].get("allow_listed"):
        result["reasons"] = sorted(result["reasons"] + extra, key=lambda x: -abs(x["weight"]))
        result["score"] = max(0, min(100, result["score"] + sum(x["weight"] for x in extra)))
        if any(x["category"] == "spoof" for x in extra):
            result["flags"]["spoof"] = True
        if result["verdict"] == "clean" and result["score"] >= 30:
            result["verdict"] = "suspicious"
        if result["verdict"] in ("clean", "suspicious") and result["flags"]["spoof"] and result["score"] >= 50:
            result["verdict"] = "phish"
    opts = ctx.get("options") or {}
    action = decide_action(result, ctx.get("rules"), opts)
    score, verdict = result["score"], result["verdict"]
    reject_at = int(opts.get("policy_reject_score", 90) or 0)
    if result["flags"].get("allow_listed"):
        action, pf = "deliver", "DUNNO"
    elif result["flags"].get("block_listed") and verdict != "malware":
        # at SMTP time a block-listed sender is refused outright (the point of an MTA policy)
        action, pf = "delete", "REJECT 5.7.1 Sender blocked by policy"
    elif action == "delete" or (reject_at and score >= reject_at and verdict in ("phish", "malware", "spam")):
        action = "delete"
        pf = f"REJECT 5.7.1 Message rejected by RADIS policy ({verdict})"
    elif action == "quarantine":
        pf = f"HOLD RADIS quarantine ({verdict} {score})"
    elif action in ("junk", "tag"):
        pf = f"PREPEND X-GuardLynx-Score: {score}; verdict={verdict}"
    else:
        pf = "DUNNO"
    return {"action": action, "postfix": pf, "result": result, "msg": msg, "list_match": lm}


class DbBackend:
    """Default backend: the email policy / lists / reputation in PostgreSQL."""

    async def context(self) -> dict:
        from db.db import get_async_session
        from email_security import pipeline
        async with get_async_session() as db:
            ctx = await pipeline.load_context(db)
            await db.commit()
            return ctx

    async def reputation(self, domain: str) -> tuple[Optional[bool], int]:
        from db.db import get_async_session
        from email_security import pipeline
        async with get_async_session() as db:
            return await pipeline.sender_reputation(db, domain)

    async def record(self, decision: dict, attrs: dict) -> Optional[int]:
        from db.db import get_async_session
        from email_security import pipeline
        from email_security.service import mail_sink
        async with get_async_session() as db:
            ip = decision["msg"].get("client_ip")
            # attribute to the mail-server connector whose server_ips include the querying MTA
            conn = await mail_sink._connector_for(db, attrs.get("_peer") or "")
            row, _, _ = await pipeline.process(db, decision["msg"], conn, kind="mailserver",
                                               scored=(decision["result"], decision["action"], decision.get("list_match")))
            pf = decision["postfix"]
            row.action = decision["action"]
            row.status = "rejected" if pf.startswith("REJECT") else "held" if pf.startswith("HOLD") else "received"
            row.status_detail = f"policy: {pf}"
            row.action_status = "applied" if pf != "DUNNO" else "n/a"
            row.action_detail = f"answered Postfix: action={pf}"
            if pf.startswith("HOLD"):
                row.quarantine_state = "quarantined"
            row.helo = attrs.get("helo_name") or None
            row.client_ip = ip
            await db.commit()
            return row.id

    async def update_meta(self, row_id: int, queue_id: Optional[str], size: Optional[int]):
        """END-OF-MESSAGE (or a later RCPT) carries the queue id and size: needed for postsuper."""
        from sqlalchemy import select
        from db.db import get_async_session
        from models.email_model import EmailMessages
        async with get_async_session() as db:
            row = (await db.execute(select(EmailMessages).where(EmailMessages.id == row_id))).scalars().first()
            if row:
                row.queue_id = row.queue_id or queue_id
                row.size_bytes = row.size_bytes or size
                await db.commit()

    async def add_recipient(self, row_id: int, rcpt: str):
        from sqlalchemy import select
        from db.db import get_async_session
        from models.email_model import EmailMessages
        async with get_async_session() as db:
            row = (await db.execute(select(EmailMessages).where(EmailMessages.id == row_id))).scalars().first()
            if row and rcpt and rcpt not in (row.recipients or []):
                row.recipients = (row.recipients or []) + [rcpt]
                row.recipient_count = len(row.recipients)
                await db.commit()


class PolicyServer:
    def __init__(self, backend=None):
        self.backend = backend or DbBackend()
        self.server: Optional[asyncio.base_events.Server] = None
        self.port = 0
        self.bind = ""
        self.allow = self._parse_allow(os.getenv("EMAIL_POLICY_ALLOW", DEFAULT_ALLOW))
        self.instances: "OrderedDict[str, dict]" = OrderedDict()
        self.stats = {"requests": 0, "dunno": 0, "prepend": 0, "hold": 0, "reject": 0, "errors": 0,
                      "refused_clients": 0, "last_request": None, "started_at": None}
        self._pending: set[asyncio.Task] = set()

    @staticmethod
    def _parse_allow(text: str) -> list:
        nets = []
        for part in (text or "").split(","):
            part = part.strip()
            if not part:
                continue
            try:
                nets.append(ipaddress.ip_network(part, strict=False))
            except ValueError:
                print(f"[email] EMAIL_POLICY_ALLOW: ignoring {part!r}")
        return nets

    def _allowed(self, ip: str) -> bool:
        if not self.allow:
            return True
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if a.version == 6 and a.ipv4_mapped:
            a = a.ipv4_mapped
        return any(a in n for n in self.allow if n.version == a.version)

    @property
    def running(self) -> bool:
        return self.server is not None and self.server.is_serving()

    async def start(self, bind: str, port: int):
        self.server = await asyncio.start_server(self._client, bind, port, limit=MAX_REQUEST)
        self.port = self.server.sockets[0].getsockname()[1]
        self.bind = bind
        self.stats["started_at"] = time.time()
        print(f"[email] Postfix policy server listening on {bind}:{self.port}")
        return self.port

    async def stop(self):
        if self.server:
            self.server.close()
            try:
                await asyncio.wait_for(self.server.wait_closed(), timeout=2)
            except asyncio.TimeoutError:
                pass
            self.server = None
        for t in list(self._pending):
            t.cancel()

    async def _client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        peer = (writer.get_extra_info("peername") or ("", 0))[0]
        if not self._allowed(peer):
            self.stats["refused_clients"] += 1
            writer.close()
            return
        try:
            while True:
                attrs: dict = {}
                size = 0
                while True:
                    line = await asyncio.wait_for(reader.readline(), timeout=IDLE_TIMEOUT)
                    if not line:
                        return
                    size += len(line)
                    if size > MAX_REQUEST:
                        return
                    text = line.decode("utf-8", errors="replace").rstrip("\r\n")
                    if text == "":
                        break
                    k, sep, v = text.partition("=")
                    if sep:
                        attrs[k.strip()] = v
                if not attrs:
                    continue
                attrs["_peer"] = peer
                answer = await self.handle(attrs)
                writer.write(f"action={answer}\n\n".encode())
                await writer.drain()
        except (asyncio.TimeoutError, ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            try:
                writer.close()
            except Exception:  # noqa: BLE001
                pass

    async def handle(self, attrs: dict) -> str:
        self.stats["requests"] += 1
        self.stats["last_request"] = time.time()
        try:
            if attrs.get("request") != "smtpd_access_policy":
                return "DUNNO"
            state = (attrs.get("protocol_state") or "").upper()
            if state in ("VRFY", "ETRN", "CONNECT", "EHLO", "HELO", "DATA") and not attrs.get("sender"):
                return self._count("DUNNO")
            inst = attrs.get("instance") or ""
            rcpt = (attrs.get("recipient") or "").lower()
            prev = self.instances.get(inst) if inst else None
            if prev is not None:
                # same SMTP transaction (another RCPT, or END-OF-MESSAGE): same answer, one record, prepend once
                if rcpt and prev.get("row_id"):
                    self._spawn(self.backend.add_recipient(prev["row_id"], rcpt))
                elif rcpt:
                    prev.setdefault("extra_rcpts", []).append(rcpt)
                qid = attrs.get("queue_id") or None
                size = int(attrs["size"]) if str(attrs.get("size") or "").isdigit() and int(attrs["size"]) > 0 else None
                if (qid or size) and prev.get("row_id") and hasattr(self.backend, "update_meta"):
                    self._spawn(self.backend.update_meta(prev["row_id"], qid, size))
                pf = prev["postfix"]
                return self._count("DUNNO" if pf.startswith("PREPEND") else pf)
            ctx = await self.backend.context()
            domain = mp.domain_of(attrs.get("sender") or "")
            known, bad = await self.backend.reputation(domain) if domain else (None, 0)
            decision = evaluate(attrs, ctx, known, bad)
            entry = {"postfix": decision["postfix"], "row_id": None}
            if inst:
                self.instances[inst] = entry
                while len(self.instances) > 5000:
                    self.instances.popitem(last=False)
            self._spawn(self._record(decision, attrs, entry))
            return self._count(decision["postfix"])
        except Exception as e:  # noqa: BLE001 — fail open
            self.stats["errors"] += 1
            print(f"[email] policy request failed open: {e!r}")
            return "DUNNO"

    async def _record(self, decision, attrs, entry):
        try:
            entry["row_id"] = await self.backend.record(decision, attrs)
            for r in entry.pop("extra_rcpts", []):
                await self.backend.add_recipient(entry["row_id"], r)
        except Exception as e:  # noqa: BLE001
            print(f"[email] policy decision not recorded: {e!r}")

    def _spawn(self, coro):
        t = asyncio.create_task(coro)
        self._pending.add(t)
        t.add_done_callback(self._pending.discard)

    def _count(self, pf: str) -> str:
        key = pf.split(" ", 1)[0].lower()
        if key in self.stats:
            self.stats[key] += 1
        return pf

    def status(self) -> dict:
        return {"running": self.running, "bind": self.bind, "port": self.port,
                "allow": [str(n) for n in self.allow], **self.stats}


policy_server = PolicyServer()
