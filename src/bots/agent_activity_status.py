from sqlalchemy import select

from utils.mqtt_utils import mqtt_request
from db.db import get_async_session
import asyncio
from models.agent_model import Agents
from core.settings import settings
import time
from datetime import datetime, timezone

CONCURRENCY = 20



async def check_active(agent_name):
    try:
        return await mqtt_request(agent_name=agent_name, command="active_test", timeout=10.0)
    except Exception as e:
        return None


async def check_active_status():
    sem = asyncio.Semaphore(CONCURRENCY)

    async def probe(name):
        async with sem:
            return name, await check_active(name)

    while True:
        try:
            # read the agent list, then release the session before any MQTT work
            async with get_async_session() as session:
                agents = (await session.execute(select(Agents))).scalars().all()
                names = [a.agent_name for a in agents]

            from bots.mqtt_consumer import LAST_EVENT_AT
            cycle_started = time.monotonic()
            results = dict(await asyncio.gather(*(probe(n) for n in names)))
            async with get_async_session() as session:
                agents = (await session.execute(select(Agents))).scalars().all()
                for a in agents:
                    reply = results.get(a.agent_name)
                    result = reply.get("result") if isinstance(reply, dict) else None
                    if result:
                        a.is_active = True
                        a.status = result.get("status") or "active"
                        a.last_seen_at = datetime.now(timezone.utc)
                        # v9.1: agents ≥ 9.1 answer with their version and the last self-update outcome
                        if result.get("agent_version"):
                            a.agent_version = str(result["agent_version"])[:32]
                        # v9.26.0: agents >= 9.26 say how they are connected (encrypted or not)
                        if result.get("transport") in ("tls", "plain"):
                            a.mqtt_transport = result["transport"]
                        if isinstance(result.get("update"), dict):
                            a.update_report = {**result["update"], "at": a.last_seen_at.isoformat()}
                        elif a.update_report:
                            a.update_report = None
                    elif LAST_EVENT_AT.get(a.agent_name, 0) >= cycle_started:
                        # no reply to this ping, but it sent events meanwhile
                        # (e.g. it connected while the ping was in flight)
                        a.is_active = True
                        a.last_seen_at = datetime.now(timezone.utc)
                        if a.status in (None, "enrolled", "disconnected", "never_connected", "pending"):
                            a.status = "active"
                    else:
                        a.is_active = False
                        a.status = "disconnected" if a.mac_address else "never_connected"
                await session.commit()
            # v9.3: removals waiting for the machine — uninstall the ones that are online now
            try:
                from agents.decommission import process_pending
                async with get_async_session() as session:
                    for r in await process_pending(session):
                        print(f"[agents] pending removal of {r['agent_name']}: "
                              f"{'completed' if r['completed'] else 'not yet'} - {r['uninstall']['detail']}")
            except Exception as e:  # noqa: BLE001
                print(f"[agents] pending removals: {e!r}")

        except asyncio.CancelledError:
            raise
        except Exception as e:
            print(f"[activity] probe cycle failed: {e!r}")

        await asyncio.sleep(settings.agent_status_poll_seconds)