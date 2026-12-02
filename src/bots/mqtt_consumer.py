"""
bots/mqtt_consumer.py — the ingest loop.

Subscribes to agent/events/+ (and the legacy shared topic during migration),
batches events per agent, bulk-inserts them and hands each batch to the Sigma
engine in the background.

Changes vs. the original:
  • broker host/creds/TLS come from core.settings, not constants
  • per-agent topics; the topic leaf must match the payload's agent_name so a
    compromised agent cannot write events under another agent's name
  • batches flush on size OR age (INGEST_BATCH_SIZE / INGEST_FLUSH_SECONDS), so
    a quiet agent's last events are not stuck in memory forever
  • persistent session + QoS 1 so the broker queues events while the API is
    restarting
  • v9.3: the Events allowlist runs on every batch before the insert (drop: not
    stored; mute: stored, kept out of detections / threat / policies; Sigma stores
    its detections muted) — see allowlist/service.py
"""
from __future__ import annotations

import asyncio
import json
import time
from datetime import datetime, timezone

import aiomqtt
from sqlalchemy import select

from aiflows.classify import record_events as record_ai_events
from allowlist.service import filter_ingest as allowlist_filter, alerting as allowlist_alerting   # v9.3
from detections.engine import evaluate_batch as detect_batch
from core.settings import settings
from db.db import push_data_to_db, get_async_session, on_security_message
from models.agent_model import Agents
from utils.mqtt_utils import make_client, TOPIC_EVENTS, LEGACY_EVENTS_TOPIC

BATCH_SIZE = settings.ingest_batch_size

# monotonic time of the last event per agent — lets the status checker tell a
# live agent from a dead one even if its status ping raced with the connect
LAST_EVENT_AT: dict[str, float] = {}
FLUSH_SECONDS = settings.ingest_flush_seconds


async def _touch_agent(machine_info: dict) -> None:
    """Update the agent row with the latest machine facts and mark it active."""
    try:
        async with get_async_session() as db:
            row = (await db.execute(
                select(Agents).where(Agents.agent_name == machine_info.get("agent_name")))
            ).scalars().first()
            if row:
                valid_cols = set(Agents.__table__.columns.keys())
                for k, v in machine_info.items():
                    # agent_version comes from the status ping only: events replayed from the agent's
                    # retry cache after an upgrade still carry the OLD version in machine_info
                    if k not in ("agent_name", "agent_version") and k in valid_cols:
                        setattr(row, k, v)
                row.is_active = True
                row.last_seen_at = datetime.now(timezone.utc)
                # an agent that sends events is online; keep a deliberate "pause"
                if row.status in (None, "", "enrolled", "disconnected", "never_connected", "pending", "active"):
                    row.status = "active"
                await db.commit()
    except Exception as e:
        print(f"[ingest] agent update failed: {e}")


class _Batches:
    def __init__(self):
        self._data: dict[str, dict] = {}
        self._tasks: set[asyncio.Task] = set()

    def add(self, agent: str, machine_info: dict, event: dict) -> bool:
        b = self._data.get(agent)
        if b is None:
            b = self._data[agent] = {"meta_data": machine_info, "event_data": [], "since": time.monotonic()}
        b["meta_data"] = machine_info
        b["event_data"].append(event)
        return len(b["event_data"]) >= BATCH_SIZE

    async def flush(self, agent: str) -> None:
        b = self._data.pop(agent, None)
        if not b or not b["event_data"]:
            return
        # v9.3 Events allowlist: drop known-good events before the insert; muted ones are stored
        # but kept away from every alerting path below (their Sigma detections are stored muted)
        kept, _dropped, _muted = await allowlist_filter(agent, b["event_data"])
        if not kept:
            return
        payload = {"meta_data": b["meta_data"], "event_data": kept}
        alerting = allowlist_alerting(kept) if _muted else kept
        try:
            await push_data_to_db(payload)
        except Exception as e:
            print(f"[ingest] insert failed for {agent}: {e}")
            return
        t = asyncio.create_task(on_security_message(payload))
        self._tasks.add(t)
        t.add_done_callback(self._tasks.discard)
        # AI-flow classification (Aurva-style runtime observation) — best effort
        t2 = asyncio.create_task(record_ai_events(agent, payload["event_data"]))
        self._tasks.add(t2)
        t2.add_done_callback(self._tasks.discard)
        if not alerting:
            return
        # real-time stateful detections (brute force, phishing chains, …)
        t3 = asyncio.create_task(detect_batch(agent, alerting))
        self._tasks.add(t3)
        t3.add_done_callback(self._tasks.discard)
        # v9.1: threat-intelligence enrichment (IPs / domains / hashes vs the threat DB) + custom policies
        from threat.enrich import enrich_batch as _threat_enrich
        from threat.policy import evaluate_batch as _threat_policy
        t4 = asyncio.create_task(_threat_enrich(agent, alerting))
        self._tasks.add(t4); t4.add_done_callback(self._tasks.discard)
        t5 = asyncio.create_task(_threat_policy(agent, alerting))
        self._tasks.add(t5); t5.add_done_callback(self._tasks.discard)

    async def flush_stale(self) -> None:
        now = time.monotonic()
        for agent in [a for a, b in self._data.items() if now - b["since"] >= FLUSH_SECONDS]:
            await self.flush(agent)

    async def flush_all(self) -> None:
        for agent in list(self._data):
            await self.flush(agent)


async def _push_ai_policy(agent_name: str, have_version) -> None:
    """Send the workstation's effective AI policy when its version differs from
    what the agent already runs (or always, when the agent has none)."""
    try:
        from api.v1.aiflows_api import effective_policy, push_policy
        async with get_async_session() as db:
            eff = await effective_policy(db, agent_name)
            if eff["mode"] == "observe" and not eff["blocked_providers"] and have_version not in (None, 0) and have_version == eff["version"]:
                return
            if have_version == eff["version"]:
                return
            await push_policy(db, agent_name)
    except Exception as e:                                    # noqa: BLE001
        print(f"[aiflow] could not push the AI policy to {agent_name}: {e}")


def _agent_from_topic(topic: str) -> str | None:
    parts = topic.split("/")
    if len(parts) == 3 and f"{parts[0]}/{parts[1]}" == TOPIC_EVENTS:
        return parts[2]
    return None


async def mqtt_background_consumer():
    batches = _Batches()
    touched_at: dict[str, float] = {}      # last time each agent's row was refreshed
    TOUCH_EVERY = 20.0

    while True:
        try:
            async with make_client(identifier=f"{settings.mqtt_client_id}-consumer",
                                   clean_session=False) as client:
                await client.subscribe(f"{TOPIC_EVENTS}/+", qos=1)
                await client.subscribe(LEGACY_EVENTS_TOPIC, qos=1)
                print(f"[ingest] connected to {settings.mqtt_host}:{settings.mqtt_port} "
                      f"(tls={settings.mqtt_tls}); listening on {TOPIC_EVENTS}/+")

                async def _ticker():
                    while True:
                        await asyncio.sleep(FLUSH_SECONDS)
                        await batches.flush_stale()

                ticker = asyncio.create_task(_ticker())
                try:
                    async for message in client.messages:
                        try:
                            data = json.loads(message.payload.decode("utf-8"))
                        except (UnicodeDecodeError, json.JSONDecodeError):
                            continue

                        machine_info = data.get("machine_info") or {}
                        event = data.get("event") or {}
                        agent_name = machine_info.get("agent_name")
                        if not agent_name or not event.get("category"):
                            continue

                        topic_agent = _agent_from_topic(str(message.topic))
                        if topic_agent is not None and topic_agent != agent_name:
                            print(f"[ingest] dropped event: topic says {topic_agent!r}, payload says {agent_name!r}")
                            continue

                        LAST_EVENT_AT[agent_name] = time.monotonic()
                        now = time.monotonic()
                        if now - touched_at.get(agent_name, -1e9) >= TOUCH_EVERY:
                            # first event, or periodically: marks it online at once
                            # (no waiting for the next status ping) and refreshes facts
                            touched_at[agent_name] = now
                            await _touch_agent(machine_info)

                        if event.get("category") == "ai_policy_request":
                            # agent (re)connected and asks for its AI policy: push it, don't store the event
                            t = asyncio.create_task(_push_ai_policy(agent_name, event.get("version")))
                            batches._tasks.add(t); t.add_done_callback(batches._tasks.discard)
                            continue
                        if event.get("category") == "epp_policy_request":
                            # v9.20.0: the agent started and asks for its endpoint-protection policy
                            from epp.service import handle_request as _epp_request
                            t = asyncio.create_task(_epp_request(agent_name, event))
                            batches._tasks.add(t); t.add_done_callback(batches._tasks.discard)
                            continue
                        if event.get("category") == "agent_update_progress":
                            # v9.1: self-update progress → the upgrade job (not stored as an event)
                            from agent_updates.service import handle_progress as _upd_progress
                            t = asyncio.create_task(_upd_progress(agent_name, event))
                            batches._tasks.add(t); t.add_done_callback(batches._tasks.discard)
                            continue
                        if event.get("category") == "patch_job_progress":
                            # v9.3: patch job progress -> the patch job (not stored as an event)
                            from patching.service import handle_progress as _pj_progress
                            t = asyncio.create_task(_pj_progress(agent_name, event))
                            batches._tasks.add(t); t.add_done_callback(batches._tasks.discard)
                            continue
                        if event.get("category") == "ip_block_request":
                            # v8.8: agent reports the IP-block list it enforces (+ firewall state);
                            # record it and push the current list when the hash differs
                            from response.endpoint_block import handle_request as _ipb_request
                            t = asyncio.create_task(_ipb_request(agent_name, event))
                            batches._tasks.add(t); t.add_done_callback(batches._tasks.discard)
                            continue
                        if batches.add(agent_name, machine_info, event):
                            await batches.flush(agent_name)
                finally:
                    ticker.cancel()
                    await batches.flush_all()

        except aiomqtt.MqttError as error:
            print(f"[ingest] broker error: {error}. Reconnecting in 5s...")
            await asyncio.sleep(5)
        except asyncio.CancelledError:
            await batches.flush_all()
            raise
        except Exception as e:
            print(f"[ingest] unexpected error: {e!r}. Reconnecting in 5s...")
            await asyncio.sleep(5)
