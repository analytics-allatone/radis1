"""
syslog_ingest/server.py — asyncio syslog receiver (UDP + TCP, RFC3164/5424,
octet-counted or newline framed TCP).

Lines are parsed with syslog_ingest.parsers, batched, and bulk-inserted into
firewall_events. Senders are matched against syslog_sources: known+enabled
devices get their vendor hint; unknown senders are auto-registered as
`pending` (still ingested, flagged in the UI) unless SYSLOG_REQUIRE_REGISTERED.

Run inside the API process (lifespan) — see main.py — or standalone:
    python -m syslog_ingest.server
"""
from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import BigInteger, Integer, String, case, insert, select, update

from core.settings import settings
from db.db import get_async_session
from models.syslog_model import SyslogSources, FirewallEvents
from syslog_ingest.parsers import parse, VENDORS

BATCH = 200
FLUSH_SECONDS = 1.0
MAX_LINE = 16 * 1024


class _Sources:
    """Cache of syslog_sources keyed by sender IP, refreshed every 30 s."""

    def __init__(self):
        self.by_ip: dict[str, dict] = {}
        self.loaded = 0.0
        self.counts: dict[str, int] = {}
        self.errors: dict[str, int] = {}
        self.seen: dict[str, datetime] = {}
        self.rejected: dict[str, int] = {}

    async def refresh(self, force=False):
        if not force and time.monotonic() - self.loaded < 30:
            return
        async with get_async_session() as db:
            rows = (await db.execute(select(SyslogSources))).scalars().all()
            self.by_ip = {r.ip: {"id": r.id, "vendor": r.vendor, "enabled": r.enabled, "status": r.status,
                                 "timezone": r.timezone} for r in rows}
        self.loaded = time.monotonic()

    async def register_unknown(self, ip: str):
        async with get_async_session() as db:
            exists = (await db.execute(select(SyslogSources.id).where(SyslogSources.ip == ip))).scalar()
            if exists:
                return
            db.add(SyslogSources(name=f"unknown-{ip}", vendor="generic", ip=ip, enabled=not settings.syslog_require_registered,
                                 status="pending", notes="auto-registered: first syslog received from this address"))
            await db.commit()
        await self.refresh(force=True)

    async def flush_stats(self):
        if not self.counts and not self.errors and not self.rejected:
            return
        counts, errors, seen, rejected = self.counts, self.errors, self.seen, self.rejected
        self.counts, self.errors, self.seen, self.rejected = {}, {}, {}, {}
        async with get_async_session() as db:
            for ip, n in counts.items():
                # an auto-registered sender stays "pending" until someone approves it;
                # a registered device that had gone "silent" becomes "active" again
                await db.execute(update(SyslogSources).where(SyslogSources.ip == ip)
                                 .values(events_total=SyslogSources.events_total + n, last_seen=seen.get(ip),
                                         status=case((SyslogSources.status == "pending", "pending"), else_="active")))
            for ip, n in errors.items():
                await db.execute(update(SyslogSources).where(SyslogSources.ip == ip)
                                 .values(parse_errors=SyslogSources.parse_errors + n))
            for ip, n in rejected.items():
                await db.execute(update(SyslogSources).where(SyslogSources.ip == ip)
                                 .values(rejected=SyslogSources.rejected + n))
            await db.commit()


class SyslogIngest:
    def __init__(self):
        self.sources = _Sources()
        self.queue: asyncio.Queue = asyncio.Queue(maxsize=50_000)
        self.dropped = 0
        self.received = 0
        self.stored = 0
        self._servers = []
        self._tasks: list[asyncio.Task] = []
        self.last_rejection: Optional[dict] = None
        self.rejected_total = 0

    # ── receive ──────────────────────────────────────────────────────────
    def _enqueue(self, line: str, ip: str):
        self.received += 1
        try:
            self.queue.put_nowait((line, ip, datetime.now(timezone.utc)))
        except asyncio.QueueFull:
            self.dropped += 1

    class _UDP(asyncio.DatagramProtocol):
        def __init__(self, outer):
            self.outer = outer

        def datagram_received(self, data, addr):
            try:
                text = data.decode("utf-8", errors="replace")
            except Exception:  # noqa: BLE001
                return
            for line in text.splitlines():
                if line.strip():
                    self.outer._enqueue(line[:MAX_LINE], addr[0])

    async def _tcp_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        ip = writer.get_extra_info("peername")[0]
        buf = b""
        try:
            while True:
                chunk = await reader.read(65536)
                if not chunk:
                    break
                buf += chunk
                while buf:
                    # RFC6587 octet counting: "123 <34>..." — else newline framing
                    sp = buf.find(b" ", 0, 8)
                    if sp > 0 and buf[:sp].isdigit():
                        n = int(buf[:sp])
                        if len(buf) < sp + 1 + n:
                            break
                        frame, buf = buf[sp + 1: sp + 1 + n], buf[sp + 1 + n:]
                    else:
                        nl = buf.find(b"\n")
                        if nl < 0:
                            if len(buf) > MAX_LINE:
                                frame, buf = buf[:MAX_LINE], b""
                            else:
                                break
                        else:
                            frame, buf = buf[:nl], buf[nl + 1:]
                    line = frame.decode("utf-8", errors="replace").strip("\r\n\x00 ")
                    if line:
                        self._enqueue(line[:MAX_LINE], ip)
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()

    # ── process ──────────────────────────────────────────────────────────
    async def _writer(self):
        pending: list[dict] = []
        last = time.monotonic()
        while True:
            try:
                try:
                    line, ip, received = await asyncio.wait_for(self.queue.get(), timeout=FLUSH_SECONDS)
                    await self.sources.refresh()
                    src = self.sources.by_ip.get(ip)
                    if src is None:
                        await self.sources.register_unknown(ip)
                        src = self.sources.by_ip.get(ip) or {"vendor": "generic", "enabled": True}
                    if not src.get("enabled", True):
                        continue
                    ev = parse(line, ip, src.get("vendor"), received=received, tz=src.get("timezone"))
                    ev["received_at"] = received
                    if ev["event_type"] == "raw":
                        self.sources.errors[ip] = self.sources.errors.get(ip, 0) + 1
                    self.sources.counts[ip] = self.sources.counts.get(ip, 0) + 1
                    self.sources.seen[ip] = received
                    if ev["event_type"] == "mail":          # mail-server logs → email security
                        from email_security.service import mail_sink
                        mail_sink.feed(ev, ip, received)
                        continue
                    pending.append(ev)
                except asyncio.TimeoutError:
                    pass
                if pending and (len(pending) >= BATCH or time.monotonic() - last >= FLUSH_SECONDS):
                    await self._store(pending)
                    pending = []
                    last = time.monotonic()
                    await self.sources.flush_stats()
            except asyncio.CancelledError:
                if pending:
                    await self._store(pending)
                await self.sources.flush_stats()
                raise
            except Exception as e:  # noqa: BLE001
                print(f"[syslog] writer error: {e!r}")
                pending = []
                await asyncio.sleep(1)

    @staticmethod
    def _fit(rows: list[dict]) -> list[dict]:
        """Make every value fit its column: strip NUL/control characters from text (also
        inside the JSON `fields`), cut strings to the column length, drop integers outside
        the column's range. One bad value used to make PostgreSQL refuse the whole batch."""
        from syslog_ingest.parsers import clean_text
        cols = FirewallEvents.__table__.columns
        out = []
        for r in rows:
            row = {}
            for k, v in r.items():
                if k not in cols:
                    continue
                t = cols[k].type
                if isinstance(v, str):
                    v = clean_text(v)
                    if isinstance(t, String) and t.length:
                        v = v[: t.length]
                elif isinstance(v, bool) or v is None:
                    pass
                elif isinstance(v, int):
                    lim = 2 ** 63 - 1 if isinstance(t, BigInteger) else 2 ** 31 - 1 if isinstance(t, Integer) else None
                    if lim is not None and not (-lim - 1 <= v <= lim):
                        v = None
                    if k in ("src_port", "dst_port") and v is not None and not 0 <= v <= 65535:
                        v = None
                elif isinstance(v, dict):
                    v = {clean_text(str(a))[:64]: (clean_text(b)[:1024] if isinstance(b, str) else b)
                         for a, b in list(v.items())[:60]}
                row[k] = v
            out.append(row)
        return out

    async def _store(self, rows: list[dict]):
        cleaned = self._fit(rows)
        try:
            async with get_async_session() as db:
                await db.execute(insert(FirewallEvents), cleaned)
                await db.commit()
            self.stored += len(cleaned)
            return
        except Exception as e:  # noqa: BLE001 — find the bad rows instead of losing the batch
            first_error = e
        ok = 0
        async with get_async_session() as db:
            for row in cleaned:
                try:
                    async with db.begin_nested():
                        await db.execute(insert(FirewallEvents), [row])
                    ok += 1
                except Exception as e:  # noqa: BLE001
                    ip = row.get("source_ip") or "?"
                    self.sources.rejected[ip] = self.sources.rejected.get(ip, 0) + 1
                    self.rejected_total += 1
                    self.last_rejection = {"at": datetime.now(timezone.utc).isoformat(), "source_ip": ip,
                                           "error": str(getattr(e, "orig", e))[:300], "raw": (row.get("raw") or "")[:300]}
            await db.commit()
        self.stored += ok
        print(f"[syslog] batch insert failed ({str(getattr(first_error, 'orig', first_error))[:160]}); "
              f"stored {ok}/{len(cleaned)} row by row")

    # ── lifecycle ────────────────────────────────────────────────────────
    async def start(self):
        loop = asyncio.get_running_loop()
        bind = settings.syslog_bind
        try:
            transport, _ = await loop.create_datagram_endpoint(lambda: self._UDP(self), local_addr=(bind, settings.syslog_udp_port))
            self._servers.append(transport)
            tcp = await asyncio.start_server(self._tcp_client, bind, settings.syslog_tcp_port)
            self._servers.append(tcp)
            print(f"[syslog] listening udp/{settings.syslog_udp_port} tcp/{settings.syslog_tcp_port} on {bind}")
        except OSError as e:
            print(f"[syslog] could not bind ({e}); syslog ingest disabled")
            return
        self._tasks.append(asyncio.create_task(self._writer(), name="syslog-writer"))
        self._tasks.append(asyncio.create_task(self._repair_once(), name="syslog-repair"))

    async def _repair_once(self):
        """Re-date rows stored by earlier versions with a wrong year (see syslog_ingest.repair)."""
        await asyncio.sleep(20)
        try:
            from syslog_ingest.repair import repair
            r = await repair(dry_run=False)
            if r["repaired"]:
                print(f"[syslog] re-dated {r['repaired']} firewall event(s) stored with a wrong timestamp")
        except Exception as e:  # noqa: BLE001
            print(f"[syslog] timestamp repair skipped: {e!r}")

    async def stop(self):
        for t in self._tasks:
            t.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        for s in self._servers:
            s.close()

    def stats(self) -> dict:
        return {"received": self.received, "stored": self.stored, "dropped": self.dropped,
                "rejected": self.rejected_total, "last_rejection": self.last_rejection,
                "queued": self.queue.qsize(), "sources_cached": len(self.sources.by_ip),
                "udp_port": settings.syslog_udp_port, "tcp_port": settings.syslog_tcp_port}

    async def inject(self, line: str, ip: str):
        """Used by the API's test endpoint: push a line as if it arrived from `ip`."""
        self._enqueue(line, ip)


ingest = SyslogIngest()


if __name__ == "__main__":
    async def _main():
        await ingest.start()
        while True:
            await asyncio.sleep(3600)
    asyncio.run(_main())
