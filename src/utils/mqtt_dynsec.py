"""
utils/mqtt_dynsec.py — provision per-agent broker accounts through Mosquitto's
Dynamic Security plugin, entirely over MQTT (no shared files, no SIGHUP).

Mosquitto 2.x ships the plugin; it is enabled in src/infra/mosquitto/mosquitto.conf
and bootstrapped once by `mosquitto_ctrl dynsec init` (see docker-compose).

Roles:

    sentinel-server        the API/consumer. Full read on agent/#, write on server/#.
    sentinel-agent         shared by every agent: only the legacy topic.
    sentinel-agent-<name>  one per agent, topics written out literally, so an
                           agent can ONLY:
                             publish   agent/events/<name>, agent/response/<name>
                             subscribe server/command/<name>
                           (literal, not %u: Mosquitto 2.0 has no %u in dynsec and
                           2.1 has none in subscribeLiteral — see _own_role_acls)

Each agent gets a client named after the agent with a random password, created
at enrollment (api/v1/agent_enroll_api.py) and deleted when the agent is removed.
Agents enrolled before v8.6 are migrated by bootstrap() on API start.

If MQTT_DYNSEC_ENABLED=false every function here is a no-op that returns the
static MQTT_USER/MQTT_PASS, which keeps single-tenant dev setups simple.
"""
from __future__ import annotations

import asyncio
import json
import secrets
from typing import Any, Optional

import aiomqtt

from core.settings import settings
from utils.mqtt_utils import make_client, consume_disconnect, TOPIC_EVENTS, TOPIC_RESPONSE, TOPIC_COMMAND, LEGACY_EVENTS_TOPIC

CONTROL_TOPIC = "$CONTROL/dynamic-security/v1"
RESPONSE_TOPIC = "$CONTROL/dynamic-security/v1/response"

_ALREADY_EXISTS = ("already exists",)


class DynsecError(RuntimeError):
    pass


def generate_password(nbytes: int = 24) -> str:
    return secrets.token_urlsafe(nbytes)


async def _send(commands: list[dict], timeout: float = 10.0) -> list[dict]:
    """Send a batch of dynsec commands as the admin client and return the
    per-command responses in order."""
    client = make_client(identifier=f"sentinel-dynsec-{secrets.token_hex(4)}",
                         username=settings.mqtt_admin_user,
                         password=settings.mqtt_admin_pass)
    try:
        async with client:
            await client.subscribe(RESPONSE_TOPIC, qos=1)
            await client.publish(CONTROL_TOPIC, payload=json.dumps({"commands": commands}), qos=1)

            async def _wait():
                async for msg in client.messages:
                    try:
                        data = json.loads(msg.payload.decode())
                    except json.JSONDecodeError:
                        continue
                    responses = data.get("responses")
                    if isinstance(responses, list) and len(responses) == len(commands):
                        return responses

            try:
                return await asyncio.wait_for(_wait(), timeout=timeout)
            except asyncio.TimeoutError:
                raise DynsecError("broker did not answer dynsec command (is the plugin enabled?)")
    finally:
        consume_disconnect(client)


def _ok(resp: dict, tolerate_exists: bool = False) -> None:
    err = resp.get("error")
    if not err:
        return
    if tolerate_exists and any(s in err.lower() for s in _ALREADY_EXISTS):
        return
    raise DynsecError(f"{resp.get('command')}: {err}")


def agent_role_name(agent_name: str) -> str:
    """Each agent gets its own role, e.g. 'sentinel-agent-pc01'."""
    return f"{settings.mqtt_agent_role}-{agent_name}"


def _own_role_acls(agent_name: str) -> list[dict]:
    """ACLs that confine one agent to its own topics, written out literally.

    Why not one shared role with %u? Mosquitto 2.0.x does not substitute %u in
    Dynamic Security ACLs at all, and 2.1 does not substitute it in
    subscribeLiteral/unsubscribeLiteral. With %u the broker refused the agent's
    command subscription (and on 2.0 even its events): the agent never answered
    a command, showed offline, and every dashboard action failed. Literal
    topics behave the same on every Mosquitto 2.x.
    """
    events, response, command = (f"{TOPIC_EVENTS}/{agent_name}", f"{TOPIC_RESPONSE}/{agent_name}",
                                 f"{TOPIC_COMMAND}/{agent_name}")
    return [
        {"acltype": "publishClientSend", "topic": events, "priority": 1, "allow": True},
        {"acltype": "publishClientSend", "topic": response, "priority": 1, "allow": True},
        {"acltype": "subscribeLiteral", "topic": command, "priority": 1, "allow": True},
        {"acltype": "unsubscribeLiteral", "topic": command, "priority": 1, "allow": True},
        {"acltype": "publishClientReceive", "topic": command, "priority": 1, "allow": True},
    ]


def _agent_role_acls() -> list[dict]:
    """Shared role every agent also holds. The authoritative per-agent topics
    live in each agent's own role (see _own_role_acls); the %u rules are kept
    here only as a safety net — they work on Mosquitto 2.1 and do nothing on
    2.0 — so an agent can never LOSE a permission it had before, even if the
    per-agent migration did not run."""
    return [
        {"acltype": "publishClientSend", "topic": f"{TOPIC_EVENTS}/%u", "priority": 1, "allow": True},
        {"acltype": "publishClientSend", "topic": f"{TOPIC_RESPONSE}/%u", "priority": 1, "allow": True},
        {"acltype": "subscribePattern", "topic": f"{TOPIC_COMMAND}/%u", "priority": 1, "allow": True},
        {"acltype": "unsubscribePattern", "topic": f"{TOPIC_COMMAND}/%u", "priority": 1, "allow": True},
        {"acltype": "publishClientReceive", "topic": f"{TOPIC_COMMAND}/%u", "priority": 1, "allow": True},
        # migration window: pre-dynsec agents still publish here
        {"acltype": "publishClientSend", "topic": LEGACY_EVENTS_TOPIC, "priority": 0, "allow": True},
    ]


def _server_role_acls() -> list[dict]:
    return [
        {"acltype": "subscribePattern", "topic": "agent/#", "priority": 1, "allow": True},
        {"acltype": "unsubscribePattern", "topic": "agent/#", "priority": 1, "allow": True},
        {"acltype": "publishClientReceive", "topic": "agent/#", "priority": 1, "allow": True},
        {"acltype": "publishClientSend", "topic": "server/#", "priority": 1, "allow": True},
        {"acltype": "subscribePattern", "topic": "$SYS/#", "priority": 1, "allow": True},
        {"acltype": "publishClientReceive", "topic": "$SYS/#", "priority": 1, "allow": True},
    ]


def _acl_key(acls) -> set:
    return {(a.get("acltype", "").lower(), a.get("topic"), bool(a.get("allow"))) for a in acls or []}


async def _ensure_role(rolename: str, acls: list[dict]) -> bool:
    """Create the role, or rewrite its ACLs only if they differ (changing a role
    makes the broker reconnect every client holding it). True if changed."""
    info = (await _send([{"command": "getRole", "rolename": rolename}]))[0]
    if info.get("error"):
        if "not found" not in info["error"].lower():
            raise DynsecError(f"getRole {rolename}: {info['error']}")
        _ok((await _send([{"command": "createRole", "rolename": rolename, "acls": acls}]))[0],
            tolerate_exists=True)
        return True
    current = ((info.get("data") or {}).get("role") or {}).get("acls")
    if _acl_key(current) == _acl_key(acls):
        return False
    _ok((await _send([{"command": "modifyRole", "rolename": rolename, "acls": acls}]))[0])
    return True


async def _ensure_server_account_role() -> None:
    """The account the API publishes commands with (MQTT_USER) must hold the
    sentinel-server role. When MQTT_USER is the broker admin (one account for
    both), it only has Mosquitto's built-in 'admin' role, which may READ every
    topic (so agent data arrives) but may only PUBLISH to $CONTROL — every
    command to server/command/<agent> was silently dropped by the broker and no
    agent ever answered. Grant the role if it is missing."""
    info = (await _send([{"command": "getClient", "username": settings.mqtt_user}]))[0]
    if info.get("error"):
        print(f"[dynsec] WARNING: cannot read broker account '{settings.mqtt_user}': {info['error']}")
        return
    if settings.mqtt_server_role in _client_roles(info):
        return
    try:
        # if this is the admin account itself, the broker disconnects the
        # connection sending the command right after applying it — verify below
        await _send([{"command": "addClientRole", "username": settings.mqtt_user,
                      "rolename": settings.mqtt_server_role, "priority": 1}], timeout=5.0)
    except (DynsecError, aiomqtt.MqttError):
        pass
    info = (await _send([{"command": "getClient", "username": settings.mqtt_user}]))[0]
    if settings.mqtt_server_role in _client_roles(info):
        print(f"[dynsec] gave '{settings.mqtt_user}' the '{settings.mqtt_server_role}' role — the API "
              f"can now send commands to agents")
    else:
        print(f"[dynsec] ERROR: '{settings.mqtt_user}' lacks the '{settings.mqtt_server_role}' role — "
              f"commands to agents will be dropped by the broker")


def _client_roles(get_client_resp: dict) -> set:
    client = (get_client_resp.get("data") or {}).get("client") or {}
    return {r.get("rolename") for r in client.get("roles") or []}


async def _give_agent_its_roles(agent_name: str, have: set) -> list[dict]:
    await _ensure_role(agent_role_name(agent_name), _own_role_acls(agent_name))
    # adding a role the client already has fails with "Internal error" on
    # Mosquitto 2.0.x, so only add the missing ones
    return [{"command": "addClientRole", "username": agent_name, "rolename": rn, "priority": 1}
            for rn in (settings.mqtt_agent_role, agent_role_name(agent_name)) if rn not in have]


async def migrate_agents() -> int:
    """Agents enrolled before v8.6 only hold the shared role, whose %u rules the
    broker may ignore. Give each one its own role; the broker then reconnects
    it and its command subscription succeeds — no reinstall needed."""
    resp = (await _send([{"command": "listClients", "verbose": True, "count": -1}]))[0]
    _ok(resp)
    fixed = 0
    for c in (resp.get("data") or {}).get("clients") or []:
        name = c.get("username")
        have = {r.get("rolename") for r in c.get("roles") or []}
        if not name or settings.mqtt_agent_role not in have:
            continue                     # not an agent (server/admin accounts)
        cmds = await _give_agent_its_roles(name, have)
        if cmds:
            for r in await _send(cmds):
                _ok(r, tolerate_exists=True)
            fixed += 1
    return fixed


async def bootstrap() -> None:
    """Idempotent: creates the two roles and the server client. Called once
    at API startup. Logs and continues if the broker is not reachable yet —
    the consumer's reconnect loop will retry independently."""
    if not settings.mqtt_dynsec_enabled:
        print("[dynsec] disabled — using static MQTT_USER/MQTT_PASS for all agents")
        return
    # MQTT_USER may be the broker admin account itself (older .env files used one
    # account for both). Re-setting that account's password makes the broker kick
    # the admin connection that is sending the command, so leave it alone then.
    same_account = settings.mqtt_user == settings.mqtt_admin_user
    try:
        # Roles are only (re)written when their ACLs actually differ: the broker
        # disconnects every client holding a role whenever it is modified, so an
        # unconditional rewrite would kick all agents on every API start.
        await _ensure_role(settings.mqtt_server_role, _server_role_acls())
        if not same_account:
            r = (await _send([{"command": "createClient", "username": settings.mqtt_user,
                               "password": settings.mqtt_pass, "textname": "Sentinel API/consumer",
                               "roles": [{"rolename": settings.mqtt_server_role, "priority": 1}]}]))[0]
            if r.get("error") and any(x in r["error"].lower() for x in _ALREADY_EXISTS):
                # keep the server account's password in sync with .env (rotations);
                # this only reconnects the API's own consumer, never an agent
                _ok((await _send([{"command": "setClientPassword", "username": settings.mqtt_user,
                                   "password": settings.mqtt_pass}]))[0])
            else:
                _ok(r)
        await _ensure_server_account_role()
        await _ensure_role(settings.mqtt_agent_role, _agent_role_acls())
        fixed = await migrate_agents()
        if fixed:
            print(f"[dynsec] gave {fixed} existing agent(s) their own broker role — they reconnect "
                  f"and receive commands again (no reinstall needed)")
        if same_account:
            print(f"[dynsec] roles '{settings.mqtt_agent_role}', '{settings.mqtt_server_role}' ready; "
                  f"MQTT_USER is the broker admin '{settings.mqtt_user}' — works, but for least privilege "
                  f"set MQTT_USER=sentinel-server and a new MQTT_PASS in .env (created automatically)")
        else:
            print(f"[dynsec] roles '{settings.mqtt_agent_role}', '{settings.mqtt_server_role}' and "
                  f"client '{settings.mqtt_user}' ready")
    except (aiomqtt.MqttError, DynsecError, OSError) as e:
        print(f"[dynsec] bootstrap skipped: {e}")


async def provision_agent(agent_name: str, password: Optional[str] = None) -> dict[str, Any]:
    """Create (or reset the password of) the broker account for one agent.
    Returns what the installer must write into the agent's .env."""
    if not settings.mqtt_dynsec_enabled:
        return {"mqtt_user": settings.mqtt_user, "mqtt_pass": settings.mqtt_pass}

    password = password or generate_password()
    await _ensure_role(agent_role_name(agent_name), _own_role_acls(agent_name))
    resps = await _send([
        {"command": "createClient", "username": agent_name, "password": password,
         "textname": f"agent {agent_name}",
         "roles": [{"rolename": settings.mqtt_agent_role, "priority": 1},
                   {"rolename": agent_role_name(agent_name), "priority": 1}]},
    ])
    err = (resps[0].get("error") or "").lower()
    if err and any(s in err for s in _ALREADY_EXISTS):
        # Re-enrollment (reinstall) — rotate the password instead.
        info = await _send([{"command": "getClient", "username": agent_name}])
        _ok(info[0])
        cmds = [
            {"command": "setClientPassword", "username": agent_name, "password": password},
            {"command": "enableClient", "username": agent_name},
        ] + await _give_agent_its_roles(agent_name, _client_roles(info[0]))
        for r in await _send(cmds):
            _ok(r, tolerate_exists=True)
    else:
        _ok(resps[0])
    return {"mqtt_user": agent_name, "mqtt_pass": password}


async def disable_agent(agent_name: str) -> None:
    """Lock the account without deleting it (agent deactivated)."""
    if not settings.mqtt_dynsec_enabled:
        return
    resps = await _send([{"command": "disableClient", "username": agent_name}])
    _ok(resps[0])


async def delete_agent(agent_name: str) -> None:
    if not settings.mqtt_dynsec_enabled:
        return
    resps = await _send([{"command": "deleteClient", "username": agent_name},
                         {"command": "deleteRole", "rolename": agent_role_name(agent_name)}])
    err = (resps[0].get("error") or "").lower()
    if err and "not found" not in err:
        raise DynsecError(err)
