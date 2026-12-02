"""Background execution of scans inside the API process.

Scans are asyncio tasks bounded by a semaphore (VAPT_MAX_CONCURRENT_SCANS). Progress is
written to vapt_scans as each check starts, so any API worker / page reload sees it. A
scan that was queued or running when the process stopped is marked 'interrupted' the next
time scans are listed (reconcile)."""
from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import select, update

from db.db import get_async_session
from models.vapt_model import VaptChecks, VaptFindings, VaptScans, VaptScreenshots, VaptTargets

from . import authz
from .client import ScanClient
from .config import cfg
from .context import Ctx
from .engine import run_checks
from .checkpages import build_check_records
from .findings import counts, risk_score

ACTIVE = ("queued", "running")


class Runner:
    def __init__(self):
        self.tasks: dict[int, asyncio.Task] = {}
        self.live: dict[int, dict] = {}
        self._sem: Optional[asyncio.Semaphore] = None
        self.transport = None              # tests inject an httpx MockTransport

    @property
    def sem(self) -> asyncio.Semaphore:
        if self._sem is None:
            self._sem = asyncio.Semaphore(cfg.max_concurrent)
        return self._sem

    def is_running(self, scan_id: int) -> bool:
        t = self.tasks.get(scan_id)
        return bool(t and not t.done())

    def start(self, scan_id: int) -> None:
        t = asyncio.create_task(self._run(scan_id), name=f"vapt-scan-{scan_id}")
        self.tasks[scan_id] = t
        t.add_done_callback(lambda _t, sid=scan_id: (self.tasks.pop(sid, None), self.live.pop(sid, None)))

    def cancel(self, scan_id: int) -> bool:
        t = self.tasks.get(scan_id)
        if t and not t.done():
            t.cancel()
            return True
        return False

    async def _set(self, scan_id: int, **values):
        async with get_async_session() as s:
            await s.execute(update(VaptScans).where(VaptScans.id == scan_id).values(**values))
            await s.commit()

    async def _run(self, scan_id: int):
        self.live[scan_id] = {"requests": 0, "started": None}
        try:
            await self.sem.acquire()
        except asyncio.CancelledError:          # cancelled while waiting for a free slot
            await self._set(scan_id, status="cancelled", step="Cancelled before it started", progress=0,
                            finished_at=datetime.now(timezone.utc))
            return
        try:
            await self._run_slot(scan_id)
        finally:
            self.sem.release()

    async def _run_slot(self, scan_id: int):
        async with get_async_session() as s:
            scan = await s.get(VaptScans, scan_id)
            if not scan or scan.status != "queued":
                return
            target = await s.get(VaptTargets, scan.target_id)
            waf = await authz.waf_match(s, scan.hostname)
            gw_ips = await authz.gateway_ips(s)
        max_s = min(int((scan.options or {}).get("max_duration_s") or cfg.max_scan_seconds), cfg.max_scan_seconds)
        started = datetime.now(timezone.utc)
        await self._set(scan_id, status="running", started_at=started, progress=1, step="Starting")
        client = ScanClient(scan.base_url, rps=cfg.max_rps, max_requests=cfg.max_requests,
                            deadline=time.monotonic() + max_s, timeout=cfg.request_timeout,
                            transport=self.transport)
        ctx = Ctx(base_url=scan.base_url, client=client, options=dict(scan.options or {}),
                  waf_match=waf, gateway_ips=gw_ips, resolved_ips=list(scan.resolved_ips or []),
                  timeout=float(cfg.request_timeout))
        self.live[scan_id] = {"requests": 0, "started": time.monotonic(), "client": client}

        async def progress(pct: int, step: str):
            await self._set(scan_id, progress=max(1, min(100, pct)), step=step[:160])

        status, error, stopped = "completed", None, None
        try:
            stopped = await asyncio.wait_for(run_checks(ctx, progress), timeout=max_s + 60)
        except asyncio.CancelledError:
            status, error = "cancelled", "Cancelled by a user; findings up to that point are kept."
        except (asyncio.TimeoutError, TimeoutError):
            stopped = "scan duration cap reached"
        except Exception as e:  # noqa: BLE001
            status, error = "failed", f"{type(e).__name__}: {e}"[:500]
        finally:
            try:
                await client.aclose()
            except Exception:  # noqa: BLE001
                pass
        tid = target.id if target else scan.target_id
        for attempt in range(4):                 # the database may be briefly unreachable: do not lose the scan
            try:
                await self._finish(scan_id, tid, ctx, status, error, stopped)
                break
            except Exception as e:  # noqa: BLE001
                print(f"[vapt] scan {scan_id}: saving results failed ({type(e).__name__}: {e}); "
                      f"{'retrying' if attempt < 3 else 'giving up'}")
                if attempt == 3:
                    try:
                        await self._set(scan_id, status="failed", finished_at=datetime.now(timezone.utc),
                                        error=f"Results could not be saved: {type(e).__name__}: {e}"[:500])
                    except Exception:  # noqa: BLE001
                        pass
                    raise
                await asyncio.sleep(3 * (attempt + 1))

    async def _finish(self, scan_id: int, target_id: int, ctx: Ctx, status: str, error: Optional[str],
                      stopped: Optional[str]):
        now = datetime.now(timezone.utc)
        ctx.summary["requests"] = ctx.client.count
        async with get_async_session() as s:
            prev = (await s.execute(
                select(VaptScans.id).where(VaptScans.target_id == target_id, VaptScans.status == "completed",
                                           VaptScans.id < scan_id).order_by(VaptScans.id.desc()).limit(1)
            )).scalar_one_or_none()
            prev_keys: set[str] = set()
            if prev:
                prev_keys = set((await s.execute(select(VaptFindings.fkey).where(VaptFindings.scan_id == prev)))
                                .scalars().all())
            for f in ctx.findings:
                d = f.to_dict()
                s.add(VaptFindings(scan_id=scan_id, target_id=target_id, fkey=d["key"], check_id=f.check,
                                   title=f.title[:300], severity=f.severity, owasp=f.owasp, confidence=f.confidence,
                                   location=(f.location or "")[:1024], evidence=f.evidence, impact=f.impact,
                                   remediation=f.remediation, snippets=f.snippets, references=f.references,
                                   change=("unchanged" if f.key in prev_keys else "new") if prev else None))
            for rec in build_check_records(ctx, dict(ctx.options or {})):
                s.add(VaptChecks(scan_id=scan_id, check_id=rec["check_id"], position=rec["position"],
                                 label=rec["label"], description=rec["description"], status=rec["status"],
                                 reason=rec["reason"], worst_severity=rec["worst_severity"],
                                 finding_count=rec["finding_count"], targets=rec["targets"], probes=rec["probes"],
                                 requests=rec["requests"]))
            for sh in ctx.screenshots:
                if sh.get("png"):
                    w = h = None
                    try:
                        from PIL import Image
                        import io
                        w, h = Image.open(io.BytesIO(sh["png"])).size
                    except Exception:  # noqa: BLE001
                        pass
                    s.add(VaptScreenshots(scan_id=scan_id, check_id=sh["check"], caption=sh["caption"][:300],
                                          url=sh["url"], png=sh["png"], width=w, height=h, note=sh.get("note")))
            c = counts(ctx.findings)
            score, rating = risk_score(c)
            if prev:
                fixed = len(prev_keys - {f.key for f in ctx.findings})
                ctx.summary["vs_previous"] = {"scan_id": prev, "new": sum(1 for f in ctx.findings
                                                                           if f.key not in prev_keys),
                                              "fixed": fixed}
            await s.execute(update(VaptScans).where(VaptScans.id == scan_id).values(
                status=status, partial=bool(stopped) or status == "cancelled", progress=100,
                step=("Stopped: " + stopped) if stopped else ("Cancelled" if status == "cancelled" else
                                                              "Failed" if status == "failed" else "Finished"),
                counts=c, risk_score=score, risk_rating=rating, summary=ctx.summary, error=error,
                previous_scan_id=prev, finished_at=now))
            if status == "completed":
                await s.execute(update(VaptTargets).where(VaptTargets.id == target_id).values(
                    last_scan_id=scan_id, last_scan_at=now))
            await s.commit()

    def live_requests(self, scan_id: int) -> Optional[int]:
        c = (self.live.get(scan_id) or {}).get("client")
        return c.count if c else None


runner = Runner()


async def reconcile(db) -> int:
    """Mark scans left queued/running by a previous process as interrupted."""
    rows = (await db.execute(select(VaptScans.id).where(VaptScans.status.in_(ACTIVE)))).scalars().all()
    stale = [i for i in rows if not runner.is_running(i)]
    if stale:
        await db.execute(update(VaptScans).where(VaptScans.id.in_(stale)).values(
            status="interrupted", step="Interrupted: the API restarted while the scan was running",
            finished_at=datetime.now(timezone.utc)))
        await db.commit()
    return len(stale)
