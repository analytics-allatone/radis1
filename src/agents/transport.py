"""v9.26.0 - encrypted connections between the agents and the broker.

What is already there without this module: no anonymous access, one broker account per agent, each agent
confined to its own topics. What this module adds is the encryption of that connection and the way to it:

  * `bash agent-tls.sh enable <address>` (on the RADIS server) creates a private CA and the broker's certificate,
    switches the broker's TLS listener on (port MQTT_TLS_PORT, 8883) and sets AGENT_MQTT_TLS=true;
  * from then on enrolment tells a new agent to use that port and hands it the CA certificate, so the agent
    checks that it really talks to this server (advertised());
  * agents installed before are moved over from the console with the command `transport_set`: each agent first
    opens a trial connection with the new settings and changes nothing when that fails (switch());
  * overview() says how every agent is connected, from its own status ping.

The server's own connection to the bundled broker never leaves the docker network and stays as it is.
"""
from __future__ import annotations

import asyncio
import os
from typing import Any, Dict, Iterable, List, Optional

from core.settings import settings

MIN_AGENT = (9, 26, 0)                 # the first agent that knows `transport_set`
CONCURRENCY = 10
COMMAND_TIMEOUT = 45.0                 # the agent's trial connection may take 15 s


def _ca_candidates() -> List[str]:
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return [p for p in (settings.agent_mqtt_ca_file, "/app/hostcfg/certs/ca.crt",
                        os.path.join(here, "infra", "certs", "ca.crt")) if p]


def ca_pem() -> Optional[str]:
    """The CA certificate agents verify the broker with (PEM text), or None when there is none."""
    for path in _ca_candidates():
        try:
            with open(path, "r", encoding="ascii") as fh:
                pem = fh.read().strip()
        except (OSError, UnicodeError):
            continue
        if "-----BEGIN CERTIFICATE-----" in pem and "PRIVATE KEY" not in pem:
            return pem + "\n"
    return None


def advertised() -> Dict[str, Any]:
    """What a new agent is told: {tls, port, ca, plain_port, problem}. TLS is only handed out together with
    the CA certificate - an agent that cannot verify the server would either fail or have to trust anyone."""
    plain_port = int(settings.advertised_mqtt_port)
    if settings.agent_mqtt_tls:
        ca = ca_pem()
        if ca:
            return {"tls": True, "port": int(settings.mqtt_tls_port), "ca": ca, "plain_port": plain_port, "problem": None}
        return {"tls": False, "port": plain_port, "ca": None, "plain_port": plain_port,
                "problem": "AGENT_MQTT_TLS is on but the CA certificate (src/infra/certs/ca.crt) cannot be read: "
                           "new agents are installed without encryption. Run: bash agent-tls.sh enable <address>"}
    if settings.mqtt_tls:              # the manual setup from before 9.26: the same port and TLS for server and agents
        return {"tls": True, "port": plain_port, "ca": ca_pem(), "plain_port": plain_port, "problem": None}
    return {"tls": False, "port": plain_port, "ca": None, "plain_port": plain_port, "problem": None}


def version_tuple(v: Optional[str]) -> tuple:
    out = []
    for part in str(v or "").strip().lstrip("vV").split(".")[:3]:
        digits = ""
        for ch in part:                      # leading digits only: "1-rc1" is 1
            if not ch.isdigit():
                break
            digits += ch
        out.append(int(digits) if digits else 0)
    return tuple(out + [0] * (3 - len(out)))


def can_switch(agent_version: Optional[str]) -> bool:
    return bool(agent_version) and version_tuple(agent_version) >= MIN_AGENT


def _row(a) -> Dict[str, Any]:
    online = bool(a.is_active) and (a.status or "") not in ("disconnected", "never_connected")
    transport = a.mqtt_transport if a.mqtt_transport in ("tls", "plain") else None
    return {"agent_name": a.agent_name, "host_name": a.host_name, "os": a.os, "agent_version": a.agent_version,
            "online": online, "transport": transport, "can_switch": can_switch(a.agent_version),
            "last_seen_at": a.last_seen_at.isoformat() if a.last_seen_at else None}


def count(rows: Iterable[Dict[str, Any]]) -> Dict[str, int]:
    rows = list(rows)
    return {"total": len(rows),
            "encrypted": sum(1 for r in rows if r["transport"] == "tls"),
            "plain": sum(1 for r in rows if r["transport"] == "plain"),
            "unknown": sum(1 for r in rows if r["transport"] is None),
            "online_not_encrypted": sum(1 for r in rows if r["online"] and r["transport"] != "tls"),
            "need_update": sum(1 for r in rows if r["transport"] != "tls" and not r["can_switch"])}


async def _agents(db, principal=None):
    from sqlalchemy import select
    from models.agent_model import Agents
    q = select(Agents).order_by(Agents.agent_name)
    if principal is not None:
        from auth import rbac
        q = rbac.scope_query(q, principal, Agents.agent_name)
    return (await db.execute(q)).scalars().all()


async def overview(db, principal=None) -> Dict[str, Any]:
    """{enabled, port, plain_port, ca_present, problem, certificate {found, source, names, not_after, error},
    agents [...], counts {...}, min_agent_version}."""
    from agent_install import addresses as ADDR
    adv = advertised()
    cert = await ADDR.broker_cert(settings)
    names = cert.get("names") or {}
    rows = [_row(a) for a in await _agents(db, principal)]
    return {"enabled": bool(adv["tls"]), "port": adv["port"] if adv["tls"] else int(settings.mqtt_tls_port),
            "plain_port": adv["plain_port"], "ca_present": bool(ca_pem()), "problem": adv["problem"],
            "certificate": {"found": bool(cert.get("found")), "source": cert.get("source"),
                            "names": ADDR.cert_names_list(names) if cert.get("found") else [],
                            "not_after": names.get("not_after") if cert.get("found") else None,
                            "error": cert.get("error")},
            "agents": rows, "counts": count(rows), "min_agent_version": ".".join(map(str, MIN_AGENT))}


async def _switch_one(a, args: Dict[str, Any]) -> Dict[str, Any]:
    from utils.mqtt_utils import mqtt_request
    out = {"agent_name": a.agent_name, "ok": False, "changed": False, "error": None}
    if not can_switch(a.agent_version):
        out["error"] = (f"agent {a.agent_version or 'version unknown'} cannot be switched from the console: "
                        f"update it to {'.'.join(map(str, MIN_AGENT))} first (Administration > Agent updates)")
        return out
    try:
        reply = await mqtt_request(a.agent_name, "transport_set", args, timeout=COMMAND_TIMEOUT)
    except Exception as e:  # noqa: BLE001 - one agent's failure is its own row
        out["error"] = f"the command could not be sent: {getattr(e, 'detail', None) or e}"
        return out
    result = reply.get("result") if isinstance(reply, dict) else None
    if not isinstance(result, dict):
        out["error"] = "no answer from the agent (it is offline or busy) - nothing was changed"
        return out
    if result.get("success"):
        out.update(ok=True, changed=bool(result.get("changed")))
    else:
        out["error"] = str(result.get("error") or "the agent refused the change")[:500]
    return out


async def switch(db, names: Optional[List[str]] = None, *, tls: bool = True, principal=None) -> Dict[str, Any]:
    """Moves agents to the encrypted port (tls=True) or back to the plain one. `names` None = every agent that
    is not connected that way yet. Returns {results: [{agent_name, ok, changed, error}], sent, ok, failed}.
    Raises ValueError when encryption is not set up on this server."""
    adv = advertised()
    if tls:
        if not adv["tls"] or not adv["ca"]:
            raise ValueError(adv["problem"] or "Encrypted agent connections are not set up on this server. "
                                               "Run on the RADIS server: bash agent-tls.sh enable <address>")
        args = {"tls": True, "port": adv["port"], "ca_pem": adv["ca"]}
        want = "tls"
    else:
        args = {"tls": False, "port": adv["plain_port"]}
        want = "plain"
    rows = await _agents(db, principal)
    if names is not None:
        wanted = set(names)
        rows = [a for a in rows if a.agent_name in wanted]
    else:
        rows = [a for a in rows if a.mqtt_transport != want]
    sem = asyncio.Semaphore(CONCURRENCY)

    async def one(a):
        async with sem:
            return await _switch_one(a, args)

    results = list(await asyncio.gather(*(one(a) for a in rows)))
    done = {r["agent_name"] for r in results if r["ok"]}
    for a in rows:
        if a.agent_name in done:
            a.mqtt_transport = want          # the next status ping confirms (or corrects) it
    if done:
        await db.commit()
    return {"results": results, "sent": len(results), "ok": len(done), "failed": len(results) - len(done), "transport": want}
