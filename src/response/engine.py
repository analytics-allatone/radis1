"""Automatic response engine.

Every minute, when the admin has enabled it, this looks at the last
`window_minutes` of bot-type evidence — WAF bot / scanner / rate-limit hits
and firewall denies — per source IP. An IP at or over the threshold is added
to the blocklist (source "auto-bot") and, if configured, raises a SOC alert.
Manual blocks and already-blocked IPs are never touched.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

from sqlalchemy import select, func

from db.db import get_async_session
from models.response_model import BlockedIps, ResponsePolicy
from models.security_alert_model import SecurityAlerts
from models.waf_model import WafEvents

CHECK_SECONDS = 60
BOT_KINDS = ("bot", "scanner", "rate_limit")


async def get_policy(db) -> ResponsePolicy:
    p = (await db.execute(select(ResponsePolicy).where(ResponsePolicy.id == 1))).scalars().first()
    if not p:
        p = ResponsePolicy(id=1)
        db.add(p)
        await db.commit()
        await db.refresh(p)
    return p


async def _sweep() -> int:
    async with get_async_session() as db:
        policy = await get_policy(db)
        if not policy.auto_block_bots:
            return 0
        since = datetime.now(timezone.utc) - timedelta(minutes=policy.window_minutes)

        rows = (await db.execute(
            select(WafEvents.src_ip, func.count())
            .where(WafEvents.timestamp >= since,
                   WafEvents.rule_kind.in_(BOT_KINDS),
                   WafEvents.src_ip.isnot(None))
            .group_by(WafEvents.src_ip)
            .having(func.count() >= policy.bot_threshold))).all()
        if not rows:
            return 0

        already = {ip for (ip,) in (await db.execute(
            select(BlockedIps.ip).where(BlockedIps.active.is_(True)))).all()}

        added = 0
        now = datetime.now(timezone.utc)
        for ip, n in rows:
            if ip in already:
                continue
            db.add(BlockedIps(
                ip=ip, source="auto-bot", created_by="response-engine",
                # bots/scanners attack inbound: the agents drop their inbound traffic (v8.8)
                direction="inbound", scope="all", scope_groups=[], scope_agents=[], blocked_at=now,
                reason=(f"{n} bot/scanner/rate-limit events in the last "
                        f"{policy.window_minutes} min (threshold {policy.bot_threshold}) "
                        f"— auto-block enabled by admin policy")))
            if policy.raise_alert:
                db.add(SecurityAlerts(
                    category="network", rule_id="AUTO-IP-BLOCK", severity=4,
                    agent_name="waf", entity=ip, event_count=n,
                    first_seen=now, last_seen=now,
                    detail=(f"Response engine blocked {ip}: {n} bot-type events "
                            f"within {policy.window_minutes} min"),
                    technique="T1595", phase="Reconnaissance", status="new"))
            added += 1
        if added:
            await db.commit()
            print(f"[response] auto-blocked {added} source(s)")
            from response import endpoint_block
            endpoint_block.schedule_push(None)          # every agent: scope "all"
            endpoint_block.av_fanout([ip for ip, _ in rows if ip not in already], "auto-blocked bot/scanner source")   # v9.1
        return added


async def run():
    print("[response] engine started (auto-block applies only when enabled in policy)")
    while True:
        try:
            await _sweep()
        except asyncio.CancelledError:
            raise
        except Exception as e:                               # noqa: BLE001
            print(f"[response] sweep skipped: {e}")
        try:
            from response.software_block import expire_sweep
            await expire_sweep()                              # v8.8: software blocks past their expiry
        except asyncio.CancelledError:
            raise
        except Exception as e:                               # noqa: BLE001
            print(f"[response] sweep skipped: {e}")
        try:
            from waf_engine.containment import expire_sweep as expire_ips
            await expire_ips()                                # v9.1: blocklist rows past their expiry
        except asyncio.CancelledError:
            raise
        except Exception as e:                               # noqa: BLE001
            print(f"[response] sweep skipped: {e}")
        await asyncio.sleep(CHECK_SECONDS)
