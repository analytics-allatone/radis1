"""v9.13.0 - restart a WAF gateway node from the console.

Three routes, chosen by what can reach the node:

* sync  - the node is connected: its agent gets the command `restart` with its next status report
          (10 s at most), tells the console, stops nginx and starts itself again inside the container
          (gateway/agent.py restart_self). Gateway 9.13.0 or newer.
* cloud - the node is a VM RADIS created: the VM is restarted through the cloud's API. Works when
          the gateway agent is down.
* ssh   - the console signs in to the host and restarts the container (waf_engine.node_ssh).

Nothing here runs by itself: a restart happens only through POST /waf/admin/nodes/{id}/restart with
`acknowledged: true`.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import select

from models.cloud_model import WafCloudNodes
from models.waf_gateway_model import WafGatewayGroups, WafGatewayLogs
from models.waf_model import WafGateways
from models.waf_ops_model import WafNodeAccess, WafNodeRestarts

SYNC_FROM = (9, 13)
BACK_TARGET_S = 90                                         # a reconnected node shows online within this
WAIT_S = {"sync": 240, "ssh": 240, "cloud": 900}           # after that: not back
ROUTE_LABEL = {"sync": "through the gateway's own connection", "cloud": "through the cloud, on its virtual machine",
               "ssh": "over SSH from the console"}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(t) -> Optional[str]:
    return t.isoformat() if t else None


def _parse(v) -> Optional[datetime]:
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def status_of(g: WafGateways) -> str:
    from api.v1.waf_gateway_api import _gw_out
    return _gw_out(g)["status"]


def host_commands(container: str = "sentinel-waf", action: str = "restart", hard: bool = False) -> str:
    unit = f"container-{container}.service"
    if action == "restart":
        t = " -t 0" if hard else ""
        do = [f"sudo podman restart{t} {container}     # or: sudo docker restart{t} {container}"]
    elif action == "stop":
        k = "kill" if hard else "stop"
        do = [f"sudo systemctl stop {unit} 2>/dev/null || sudo podman {k} {container}     # or: sudo docker {k} {container}"]
    else:
        do = [f"sudo systemctl start {unit} 2>/dev/null || sudo podman start {container}     # or: sudo docker start {container}"]
    return "\n".join(["# bash, on the gateway host", *do, f"sudo podman ps -a --filter name={container}", "sudo bash waf-firewall.sh status"])


async def cloud_node(db, g: WafGateways) -> Optional[WafCloudNodes]:
    """The VM RADIS created for this gateway, when there is one that still exists."""
    rows = (await db.execute(select(WafCloudNodes).where(WafCloudNodes.gateway_id == g.id).order_by(WafCloudNodes.id.desc()))).scalars().all()
    for n in rows:
        if n.mode == "automatic" and n.instance_ocid and n.state not in ("removed", "removing", "remove_failed"):
            return n
    return None


async def group_peers(db, g: WafGateways) -> tuple[Optional[WafGatewayGroups], list[WafGateways]]:
    grp = await db.get(WafGatewayGroups, g.group_id) if g.group_id else None
    q = select(WafGateways).where(WafGateways.id != g.id)
    q = q.where(WafGateways.group_id == g.group_id) if g.group_id else q.where(WafGateways.group_id.is_(None))
    return grp, [p for p in (await db.execute(q)).scalars().all() if (p.role or "waf") == (g.role or "waf")]


def _healthy(g: WafGateways) -> bool:
    return status_of(g) == "online" and not g.drain and not g.standby


HARD_FROM = (9, 14)
ACTIONS = ("restart", "stop", "start")
# what each cloud can do: (action, hard) -> (call, what it is). Absent = the cloud has no such call.
CLOUD_OPS = {
    "oci": {("restart", False): ("SOFTRESET", "Oracle Cloud soft reset: the operating system shuts down and starts again"),
            ("restart", True): ("RESET", "Oracle Cloud reset: power off and on, without telling the operating system"),
            ("stop", False): ("SOFTSTOP", "Oracle Cloud soft stop: the operating system shuts down"),
            ("stop", True): ("STOP", "Oracle Cloud stop: power off at once"),
            ("start", False): ("START", "Oracle Cloud start")},
    "aws": {("restart", False): ("reboot", "EC2 reboot: the operating system is asked to restart (EC2 forces it after 4 minutes)"),
            ("stop", False): ("stop", "EC2 stop: the operating system shuts down"),
            ("stop", True): ("stop_force", "EC2 forced stop: power off without waiting for the operating system"),
            ("start", False): ("start", "EC2 start")},
    "azure": {("restart", False): ("restart", "Azure restart of the virtual machine"),
              ("stop", False): ("poweroff", "Azure power off: the operating system shuts down; the machine stays allocated and keeps its address"),
              ("stop", True): ("poweroff_hard", "Azure power off without a clean shutdown"),
              ("start", False): ("start", "Azure start")},
    "gcp": {("restart", True): ("reset", "Compute Engine reset: power off and on, without telling the operating system"),
            ("stop", False): ("stop", "Compute Engine stop: the operating system shuts down"),
            ("start", False): ("start", "Compute Engine start")},
    "linode": {("restart", False): ("reboot", "Linode reboot: shut down and boot"),
               ("stop", False): ("shutdown", "Linode shut down"),
               ("start", False): ("boot", "Linode boot")},
}
VERB = {"restart": ("restart", "Restarting", "restarts"), "stop": ("stop", "Stopping", "is stopped"), "start": ("start", "Starting", "starts")}


def _mode(hard: bool) -> str:
    return "hard (forced)" if hard else "soft (clean shutdown)"


async def plan(db, g: WafGateways, action: str = "restart", hard: bool = False) -> dict:
    """What `action` (restart | stop | start), soft or hard, would do to this node, by which route,
    and what the person must acknowledge."""
    from api.v1.waf_gateway_api import version_tuple
    from cloud.provision import provider_of
    if action not in ACTIONS:
        action = "restart"
    hard = bool(hard) and action != "start"
    status = status_of(g)
    live = status in ("online", "error")
    v = version_tuple(g.agent_version)
    acc = (await db.execute(select(WafNodeAccess).where(WafNodeAccess.gateway_id == g.id))).scalars().first()
    cn = await cloud_node(db, g)
    grp, peers = await group_peers(db, g)
    healthy_peers = [p.name for p in peers if _healthy(p)]
    last_healthy = action != "start" and _healthy(g) and not healthy_peers
    routes = []

    # -- through the gateway's own connection
    does = None
    if action != "restart":
        why = (f"a gateway cannot {action} through its own connection: once stopped it could not be told to start again. "
               "Use SSH (the container) or the cloud (the machine)")
    elif not live:
        why = "the node is not connected to the console, so it cannot be told anything this way"
    elif v < SYNC_FROM:
        why = (f"the gateway runs {g.agent_version or 'an older version'}; this route needs 9.13.0 "
               "(on the host: sudo bash update-gateway.sh)")
    elif hard and v < HARD_FROM:
        why = (f"the gateway runs {g.agent_version}; a hard restart this way needs 9.14.0 (on the host: sudo bash update-gateway.sh). "
               "A soft restart works")
    else:
        why = None
        does = ("The gateway is told with its next report (10 seconds at most), "
                + ("stops nginx at once, cutting the requests in progress, " if hard else "lets nginx finish the requests in progress (15 seconds at most), ")
                + "and starts itself and nginx again inside its container. Usually back in 20 to 40 seconds. The container itself keeps "
                  "running; to restart the container use SSH, to restart the machine use the cloud.")
    routes.append({"route": "sync", "label": ROUTE_LABEL["sync"], "available": why is None, "why_not": why, "does": does})

    # -- the virtual machine, through the cloud
    pv, does, other = None, None, None
    if cn is None:
        why = f"this node is not a virtual machine RADIS created, so RADIS cannot {action} its machine"
    else:
        pv = provider_of(cn)
        ops = CLOUD_OPS.get(pv, {})
        if not (cn.account_id if pv == "oci" else cn.cm_account_id):
            why = "the cloud account of this node was deleted"
        elif (action, hard) not in ops:
            other = (action, not hard) in ops
            why = (f"{pv.upper() if len(pv) < 4 else pv.capitalize()} has no {_mode(hard).split(' ')[0]} {action} of a virtual machine"
                   + (f"; choose {_mode(not hard).split(' ')[0]}" if other else ""))
        else:
            why = None
            does = (ops[(action, hard)][1] + ". "
                    + {"restart": "The whole machine restarts: expect 1 to 3 minutes.",
                       "stop": "The machine stays off until it is started again; the cloud may still charge for its disk and address.",
                       "start": "Expect 1 to 3 minutes until the gateway reports."}[action]
                    + (" Works when the gateway does not answer." if action != "start" else ""))
    routes.append({"route": "cloud", "label": ROUTE_LABEL["cloud"], "available": cn is not None and why is None, "why_not": why,
                   "provider": pv, "does": does})

    # -- the container, over SSH
    does = None
    if acc is None:
        why = "SSH access to this host is not set up (Host logs > SSH access)"
    elif not acc.host_key or not acc.last_test_ok:
        why = "SSH access is set up but its last Test did not succeed"
    else:
        why = None
        rt = acc.runtime or "podman"
        line = {("restart", False): f"{rt} restart {acc.container}", ("restart", True): f"{rt} restart -t 0 {acc.container}",
                ("stop", False): f"{rt} stop {acc.container}", ("stop", True): f"{rt} kill {acc.container}",
                ("start", False): f"{rt} start {acc.container}"}[(action, hard)]
        does = (f"The console signs in to {acc.host} as {acc.username} and runs '{line}'"
                + (" (through its systemd unit when the container has one, so that systemd does not start it again)" if action != "restart" else "")
                + ". Needs the host to be up and reachable from the console."
                + (" The requests in progress are cut." if hard else ""))
    routes.append({"route": "ssh", "label": ROUTE_LABEL["ssh"], "available": why is None, "why_not": why, "does": does})

    by = {r["route"]: r for r in routes}
    if action == "restart":
        order = ("sync", "ssh", "cloud") if live else (("cloud", "ssh") if cn is not None else ("ssh", "cloud"))
    else:
        order = ("ssh", "cloud") if (live or action == "stop") and by["ssh"]["available"] else ("cloud", "ssh")
    chosen = next((r for r in order if by[r]["available"]), None)
    refuse = None
    if g.standby:
        refuse, chosen = "this node is a stopped standby of the warm pool: it is off on purpose and starts by itself when it is needed", None
    elif g.status == "pending":
        refuse, chosen = "this node never connected: finish its installation first", None
    elif action == "start" and live:
        refuse, chosen = "this node is running and connected: there is nothing to start", None

    who = f"the sites of group {grp.name}" if grp else "the sites this gateway serves"
    verb, ing, _ = VERB[action]
    until = "until it is back" if action == "restart" else "until someone starts it again"
    if action == "start":
        ack = None
    elif last_healthy:
        ack = (f"{g.name} is the only healthy node serving {who}. While it {'restarts' if action == 'restart' else 'is stopped'} NOTHING "
               f"serves them: every site is unreachable {until}. I want to {verb} it now.")
    elif live:
        ack = (f"{ing} {g.name} drops the connections it is serving now. {who[0].upper() + who[1:]} are served by "
               f"{', '.join(healthy_peers[:4]) or 'the other nodes'} {until}. I want to {verb} it now.")
    else:
        ack = f"{g.name} is offline and serves nothing now. I want to {verb} it."
    if ack and hard:
        ack = ack.replace(f"I want to {verb} it", f"A hard {verb} does not wait for requests in progress or for a clean shutdown. I want to {verb} it")
    return {"action": action, "hard": hard,
            "node": {"id": g.id, "name": g.name, "status": status, "agent_version": g.agent_version, "last_error": g.last_error,
                     "last_seen": _iso(g.last_seen)},
            "group": {"id": grp.id, "name": grp.name} if grp else None, "healthy_peers": healthy_peers, "last_healthy": last_healthy,
            "routes": routes, "chosen": chosen, "refuse": refuse, "acknowledge": ack,
            "host_commands": host_commands(acc.container if acc else "sentinel-waf", action, hard),
            "console_note": "These buttons work from the console. When the console itself is down, use the host commands - and note "
                            "that a gateway keeps serving its last configuration while the console is away."}


async def _cloud_action(db, cn: WafCloudNodes, action: str, hard: bool) -> dict:
    from cloud import multicloud as MC
    from cloud import oci
    from cloud.provision import Ctx, _mc, provider_of
    pv = provider_of(cn)
    op = CLOUD_OPS.get(pv, {}).get((action, hard))
    if op is None:
        raise RestartError(f"{pv} has no {_mode(hard)} {action}")
    ctx = Ctx(db)
    try:
        if pv == "oci":
            c = await ctx.client(cn.account_id)
            await c.instance_action(cn.instance_ocid, op[0], retry_token=f"guardlynx-{action}-{cn.id}-{int(_now().timestamp()) // 120}")
            return {"provider": pv, "action": op[0], "output": f"asked Oracle Cloud: {op[1]}"}
        c = await _mc(ctx, cn)
        out = await MC.power(c, pv, cn.provider_spec or {}, cn.instance_ocid, cn.provider_state or {}, op[0])
        return {"provider": pv, "action": op[0], "output": out}
    except (oci.OciError, MC.CloudError) as e:
        raise RestartError(f"the cloud refused the {action}: {str(e)[:400]}") from None
    finally:
        await ctx.close()


class RestartError(Exception):
    pass


async def execute(db, g: WafGateways, route: str, actor: str, p: dict) -> WafNodeRestarts:
    """Send the plan's action by `route` (must be available in plan p). Adds the WafNodeRestarts row
    and a WAF log line; the caller audits and commits. Raises RestartError with a sentence."""
    from waf_engine import node_ssh as SSH
    action, hard = p.get("action", "restart"), bool(p.get("hard"))
    row = WafNodeRestarts(gateway_id=g.id, gateway_name=g.name, route=route, state="sent", actor=actor, acknowledged=True,
                          action=action, hard=hard,
                          last_healthy=bool(p["last_healthy"]), status_before=p["node"]["status"], error_before=g.last_error,
                          requested_at=_now(), detail={})
    if route == "sync":
        from api.v1.waf_admin_api import queue_command
        c = queue_command(g, "restart", reason=f"console: {actor}"[:120], **({"hard": True} if hard else {}))
        row.detail = {"command_id": c["id"]}
    elif route == "cloud":
        row.detail = await _cloud_action(db, await cloud_node(db, g), action, hard)
    elif route == "ssh":
        from utils.crypto import decrypt
        acc = (await db.execute(select(WafNodeAccess).where(WafNodeAccess.gateway_id == g.id))).scalars().first()
        ident = await SSH.identity_for(db, acc) if acc else None
        if not acc or not ident:
            raise RestartError(SSH.no_key_reason(acc) if acc else "SSH access to this host is not set up")
        try:
            r = await SSH.run(acc, decrypt(ident.private_enc), SSH.build(action, acc, hard=hard), timeout=90)
        except SSH.SshError as e:
            raise RestartError(str(e)) from None
        fail = SSH.command_failure(action, acc, r)
        if fail:
            raise RestartError(fail)
        row.detail = {"host": acc.host, "runtime": acc.runtime, "container": acc.container, "output": SSH.redact(r["out"])[-500:]}
    else:
        raise RestartError("unknown route")
    row.detail = {**(row.detail or {}), "started_before": (g.node or {}).get("started_at")}
    db.add(row)
    what = ("hard " if hard else "") + action
    db.add(WafGatewayLogs(gateway_id=g.id, gateway_name=g.name, kind="agent", level="notice",
                          message=f"{what} asked from the console by {actor} {ROUTE_LABEL[route]}"
                                  + (" (it was the last healthy node of its group)" if row.last_healthy else ""),
                          detail={"route": route, "action": action, "hard": hard, "status_before": row.status_before,
                                  "error_before": (g.last_error or "")[:500] or None}))
    return row


def resolve(row: WafNodeRestarts, g: Optional[WafGateways]) -> bool:
    """Decide how a sent restart ended, from what the node reported since. True when the row changed."""
    if row.state != "sent" or g is None:
        return False
    now, asked = _now(), row.requested_at
    if route_failed := _sync_failed(row, g):
        row.state, row.error = "failed", route_failed
        return True
    started = (g.node or {}).get("started_at")
    before = (row.detail or {}).get("started_before")
    live = status_of(g) in ("online", "error")
    if (row.action or "restart") == "stop":
        # stopped = the node no longer reports (its last report is older than the request, or it went silent)
        quiet = not g.last_seen or (now - g.last_seen).total_seconds() > 45
        if not live or (quiet and (now - asked).total_seconds() > 45):
            row.state, row.back_at = "stopped", now
            return True
        if (now - asked).total_seconds() > WAIT_S.get(row.route, 240):
            row.state, row.error = "not_stopped", "the node still reports to the console: it was not stopped"
            return True
        return False
    # "back" = the node reports again and its agent has a start time it did not have before the restart
    # (compared as text, so a clock that differs between node and console does not matter)
    if live and g.last_seen and g.last_seen > asked and started and started != before:
        row.state, row.back_at = "back", g.last_seen
        return True
    if (now - asked).total_seconds() > WAIT_S.get(row.route, 240):
        row.state = "not_back"
        row.error = ("the node did not report a new start within "
                     f"{WAIT_S.get(row.route, 240) // 60} minutes" + (f"; its last error: {g.last_error[:300]}" if g.last_error else ""))
        return True
    return False


def _sync_failed(row: WafNodeRestarts, g: WafGateways) -> Optional[str]:
    cid = (row.detail or {}).get("command_id")
    if row.route != "sync" or not cid:
        return None
    for r in g.command_results or []:
        if r.get("id") == cid and r.get("ok") is False:
            return f"the gateway refused: {r.get('output') or 'no reason given'}"
    return None


def restart_out(row: WafNodeRestarts) -> dict:
    action = row.action or "restart"
    took = round((row.back_at - row.requested_at).total_seconds()) if row.back_at and row.requested_at else None
    if row.state == "back":
        outcome = (f"back after {took} s" + ("" if took is None or took <= BACK_TARGET_S else f" (longer than the usual {BACK_TARGET_S} s)"))
    elif row.state == "stopped":
        outcome = "stopped"
    elif row.state == "sent":
        outcome = "waiting for the node to stop reporting" if action == "stop" else "waiting for the node to report its new start"
    elif row.state == "not_back":
        outcome = "NOT back"
    elif row.state == "not_stopped":
        outcome = "NOT stopped"
    elif row.state == "superseded":
        outcome = "replaced by a later action"
    else:
        outcome = "failed"
    d = row.detail or {}
    return {"id": row.id, "gateway_id": row.gateway_id, "gateway_name": row.gateway_name, "route": row.route,
            "action": action, "hard": bool(row.hard), "what": ("hard " if row.hard else "") + action,
            "route_label": ROUTE_LABEL.get(row.route, row.route), "state": row.state, "outcome": outcome, "took_s": took,
            "actor": row.actor, "last_healthy": row.last_healthy, "status_before": row.status_before,
            "error_before": row.error_before, "error": row.error, "requested_at": _iso(row.requested_at), "back_at": _iso(row.back_at),
            "provider": d.get("provider"), "provider_said": d.get("output")}
