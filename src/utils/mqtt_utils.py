"""
utils/mqtt_utils.py — one place that knows how to talk to the broker.

Topic layout (per-agent, so broker ACLs can isolate agents from each other):

    agent/events/{agent}      agent  → server   telemetry (QoS 1)
    agent/response/{agent}    agent  → server   command replies
    server/command/{agent}    server → agent    commands

The server subscribes with wildcards (agent/events/+, agent/response/+).
Agents are only allowed their own {agent} leaf — see utils/mqtt_dynsec.py.
"""
from __future__ import annotations

import asyncio
import json
import ssl
import uuid
from typing import Optional

import aiomqtt
from fastapi import HTTPException

from core.settings import settings

TOPIC_EVENTS = "agent/events"
TOPIC_RESPONSE = "agent/response"
TOPIC_COMMAND = "server/command"
# Legacy shared topic still accepted during the migration window so older
# agents keep reporting until they are reinstalled.
LEGACY_EVENTS_TOPIC = "agent/agent_events"


def events_topic(agent: str) -> str:
    return f"{TOPIC_EVENTS}/{agent}"


def response_topic(agent: str) -> str:
    return f"{TOPIC_RESPONSE}/{agent}"


def command_topic(agent: str) -> str:
    return f"{TOPIC_COMMAND}/{agent}"


def tls_params() -> Optional[aiomqtt.TLSParameters]:
    if not settings.mqtt_tls:
        return None
    return aiomqtt.TLSParameters(
        ca_certs=settings.mqtt_ca_file,
        cert_reqs=ssl.CERT_NONE if settings.mqtt_tls_insecure else ssl.CERT_REQUIRED,
        tls_version=ssl.PROTOCOL_TLS_CLIENT,
    )


def make_client(*, identifier: Optional[str] = None, username: Optional[str] = None,
                password: Optional[str] = None, clean_session: Optional[bool] = None,
                keepalive: int = 60) -> aiomqtt.Client:
    """Server-side broker connection using settings.* by default."""
    kwargs = dict(
        hostname=settings.mqtt_host,
        port=settings.mqtt_port,
        username=username or settings.mqtt_user,
        password=password or settings.mqtt_pass,
        tls_params=tls_params(),
        keepalive=keepalive,
    )
    if identifier:
        kwargs["identifier"] = identifier
    if clean_session is not None:
        kwargs["clean_session"] = clean_session
    return aiomqtt.Client(**kwargs)


def consume_disconnect(client: aiomqtt.Client) -> None:
    """If the broker dropped a short-lived connection after it had done its work,
    aiomqtt keeps the error in a future nobody reads and asyncio later prints
    'Future exception was never retrieved'. Read it so the log stays clean."""
    fut = getattr(client, "_disconnected", None)
    if fut is not None and fut.done() and not fut.cancelled():
        fut.exception()


async def mqtt_request(agent_name: str, command: str, args: dict | None = None,
                       timeout: float | None = None) -> dict | None:
    """Publish a command to an agent and wait for its response.
    Returns the response dict, or None if the agent doesn't answer in time
    (AGENT_COMMAND_TIMEOUT seconds unless a timeout is given — never forever)."""
    if timeout is None:
        timeout = settings.agent_command_timeout
    request_id = str(uuid.uuid4())
    payload = json.dumps({"command": command, "args": args, "request_id": request_id})

    client = make_client()
    try:
        async with client:
            # subscribe BEFORE publishing so a fast reply isn't missed
            await client.subscribe(response_topic(agent_name), qos=1)
            await client.publish(command_topic(agent_name), payload=payload, qos=1)

            async def _wait():
                async for message in client.messages:
                    try:
                        data = json.loads(message.payload.decode())
                    except json.JSONDecodeError:
                        continue
                    if data.get("request_id") == request_id:
                        return data

            return await asyncio.wait_for(_wait(), timeout=timeout)

    except asyncio.TimeoutError:
        return None
    except aiomqtt.MqttError as e:
        raise HTTPException(503, f"MQTT error: {e}")
    finally:
        consume_disconnect(client)
