"""
api/v1/xdr_drill_api.py — v9.3 XDR drill-downs: port, subnet, desktops; trace export.

GET  /xdr/port/{port}?ip=&hours=                    listeners, who connects, timeline, alerts, block options
GET  /xdr/subnet?cidr=10.0.1.0/24&hours=            hosts (agents + unknown), traffic, talkers, ports, alerts, geo, block preview
GET  /xdr/desktops?hours=&q=&online=&os=&group=&risk=&format=json|csv
GET  /xdr/desktop/{agent}?hours=                    overview, users, logins, alerts, processes, connections, software
GET  /xdr/desktop/{agent}/live                      live process list + logged-on users from the agent (process_list)
POST /xdr/desktop/{agent}/software/refresh          installed software from the agent (software_list), stored
GET  /response/traces/{trace_id}/export?format=pdf|csv|json|html

The logic lives in xdr/drill.py and response/trace_export.py; agent commands in
agent/collectors/desktop_inventory.py.
"""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from sqlalchemy.ext.asyncio import AsyncSession

from auth.jwt_auth import verify_token
from auth import rbac   # v9.3 organization / agent scope
from db.db import get_async_db
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit
from xdr import drill

xdr_drill_router = APIRouter(prefix="/xdr")
trace_export_router = APIRouter(prefix="/response")

LIVE_TIMEOUT = 25.0
SOFTWARE_TIMEOUT = 120.0
RESPONDERS = ("super_admin", "admin", "analyst")


def _who(user: dict) -> str:
    return user.get("email") or user.get("sub") or "console"


def _unwrap(reply):
    from response.actions import _unwrap as u
    return u(reply)


def _agent_error(res: Optional[dict], err: Optional[str], command: str) -> Optional[str]:
    """Why an agent command gave nothing usable, in words, or None when it worked."""
    if err:
        return err
    if res is None:
        return "the agent did not answer (offline, paused, or the MQTT broker is unreachable)"
    if res.get("success") is False:
        e = str(res.get("error") or "the agent refused the command")
        if "unsupported" in e.lower() or "unknown command" in e.lower():
            return f"the agent is older than 9.3 and does not know '{command}' — upgrade it (Agents → Upgrade)"
        return e
    return None


# ── port ─────────────────────────────────────────────────────────────────
@xdr_drill_router.get("/port/{port}")
async def port_drilldown(port: int, ip: Optional[str] = Query(None, max_length=64, description="narrow to this host's port"),
                         hours: int = Query(24, ge=1, le=24 * 30),
                         db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Port drill-down over the last `hours` (optionally one host: `ip`, e.g. 10.0.1.237 for 10.0.1.237:7001).
    `listeners`: the agents whose network collector saw the port in LISTEN state (process, executable, user, pid,
    local address) — agents that accepted connections on it without a LISTEN row are listed with `inferred: true`.
    `connections`: who connects to it, one row per source / destination / process / observer (endpoint agent or
    firewall syslog) with connections, bytes, denied counts and first / last seen; agents on either end carry their
    machine name. `timeline` (connections / denied per bucket), `alerts` that name the port (":7001", "port 7001"),
    the well-known `service` name and `block`: endpoint port blocking is NOT supported by the agents' enforcer
    (`endpoint_port_block.supported` false with the reason), so the block options are the source addresses
    (`source_ips`, for an inbound address block on the listeners), the listening agents (for a software block of the
    listener) and host firewall `commands` per OS with the shell they run in. 400 for a bad port or address."""
    try:
        port = drill.norm_port(port)
        ip = drill.norm_ip(ip) if ip else None
    except ValueError as e:
        raise HTTPException(400, str(e))
    data = await drill.port_drill(db, port, ip, hours)
    return standard_success_response(data=data, message=f"port {port}" + (f" on {ip}" if ip else ""))


# ── subnet ───────────────────────────────────────────────────────────────
@xdr_drill_router.get("/subnet")
async def subnet_drilldown(cidr: str = Query(..., max_length=64, description="e.g. 10.0.1.0/24 (host bits are cleared)"),
                           hours: int = Query(24, ge=1, le=24 * 30),
                           db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Subnet drill-down over the last `hours`: every host seen inside it (enrolled agents with machine name and
    online state — also agents without traffic — and unknown hosts), traffic in / out / internal with bytes and
    denied counts, top talkers, outside peers (with country / city for public addresses), top ports with service
    names, a timeline, alerts on agents inside it or naming an address inside it, geolocation of public ranges,
    the active blocklist entries that cover it or sit inside it, and `block_preview` for "Block subnet": agents
    inside, hosts seen, address count, RADIS server addresses inside (protected on the agents) and warnings.
    Merges endpoint network events and firewall syslog. IPv4 /8 or narrower, IPv6 /32 or narrower; 400 otherwise."""
    try:
        net = drill.norm_cidr(cidr)
    except ValueError as e:
        raise HTTPException(400, str(e))
    data = await drill.subnet_drill(db, net, hours)
    return standard_success_response(data=data, message=f"subnet {net}")


# ── desktops ─────────────────────────────────────────────────────────────
@xdr_drill_router.get("/desktops")
async def desktop_list(hours: int = Query(24, ge=1, le=24 * 30, description="window for logged-on users and alerts"),
                       q: Optional[str] = Query(None, max_length=200, description="agent, machine, IP, OS, group or user"),
                       online: Optional[str] = Query(None, description="online | offline"),
                       os: Optional[str] = Query(None, max_length=32, description="windows | linux (substring of the OS)"),
                       group: Optional[str] = Query(None, max_length=255),
                       risk: Optional[str] = Query(None, description="none | low | medium | high | critical"),
                       format: str = Query("json", description="json | csv"),
                       db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                       p: rbac.Principal = Depends(rbac.require("xdr-map"))):
    """The XDR Desktops list: every enrolled agent with machine name, the users who logged on interactively or over
    SSH in the window (successful logons from the auth collector; machine and service accounts left out), OS and
    release, IP addresses, online state, agent version, alerts in the window and the risk derived from them (level
    from the highest alert severity: 5 critical, 4 high, 3 medium, 1-2 low, none without alerts), last seen and
    agent group. Filters `q`, `online`, `os`, `group`, `risk`; `summary` counts the whole fleet and the filter
    choices (`groups`, `os_families`). `format=csv` downloads the filtered list (columns agent_name, host_name,
    users, os, ips, online, status, agent_version, alerts_24h, risk, last_seen, group). v9.3: only the agents of the
    caller's organization and scope."""
    if online not in (None, "", "online", "offline"):
        raise HTTPException(400, "online must be online or offline")
    if risk not in (None, "", "none", "low", "medium", "high", "critical"):
        raise HTTPException(400, "risk must be none, low, medium, high or critical")
    rows = [r for r in await drill.desktops(db, hours) if rbac.can_see_agent(p, r["agent_name"])]   # v9.3 scope
    shown = drill.filter_desktops(rows, q, online or None, (os or "").lower() or None, group or None, risk or None)
    if format == "csv":
        return Response(content=drill.desktops_csv(shown).encode("utf-8-sig"), media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": 'attachment; filename="xdr-desktops.csv"'})
    if format != "json":
        raise HTTPException(400, "format must be json or csv")
    summary = {"total": len(rows), "online": sum(1 for r in rows if r["online"]), "with_alerts": sum(1 for r in rows if r["alerts_24h"]),
               "groups": sorted({r["group"] for r in rows if r["group"]}),
               "os_families": sorted({f for r in rows for f in ("windows", "linux") if f in (r["os"] or "").lower()}),
               "by_risk": {lvl: sum(1 for r in rows if r["risk"]["level"] == lvl) for lvl in ("critical", "high", "medium", "low", "none")}}
    return standard_success_response(data={"hours": hours, "desktops": shown, "summary": summary},
                                     message=f"{len(shown)} of {len(rows)} desktop(s)")


@xdr_drill_router.get("/desktop/{agent_name}")
async def desktop_drilldown(agent_name: str, hours: int = Query(24, ge=1, le=24 * 30),
                            db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """One desktop (agent) for the drill-down: the agent's facts (machine name, addresses and their subnets, OS,
    version, group, online, last seen), risk and alerts, logged-on users and the login history (auth events), the
    process history telemetry saw (Kill / Trace / Block targets, as GET /response/processes), listening ports and
    network connections (remote address and port, process, bytes, denied, the remote agent when it is one), the
    installed software stored from the agent's last `software_list` answer (with the executables, their sha256 when
    telemetry saw it, and the software blocks that already cover them) — or, until then, the installed packages /
    updates the patch collector reported (`patch_packages`) — the patch summary and the software blocks in this
    agent's scope. Live processes and a software refresh are separate calls. 404 for an unknown agent."""
    data = await drill.desktop_detail(db, agent_name, hours)
    if data is None:
        raise HTTPException(404, "agent not found")
    return standard_success_response(data=data, message=f"desktop {agent_name}")


@xdr_drill_router.get("/desktop/{agent_name}/live")
async def desktop_live(agent_name: str, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Asks the agent for its live process list (`process_list` over MQTT, agents 9.3+): pid, parent, name,
    executable, user, start time (create_time for a safe Kill), CPU %, memory, status, command line, listening
    ports and open connection count per process, and the users logged on to the machine right now. Never an HTTP
    error for an agent that cannot answer: `live_error` says why (offline, older than 9.3, MQTT down) and the
    console falls back to the process history. 404 for an unknown agent."""
    from response.actions import agent_row
    if not await agent_row(db, agent_name):
        raise HTTPException(404, "agent not found")
    from utils.mqtt_utils import mqtt_request
    err, res = None, None
    try:
        res = _unwrap(await mqtt_request(agent_name, "process_list", {}, timeout=LIVE_TIMEOUT))
    except Exception as e:                                                  # noqa: BLE001 — MQTT down
        err = f"MQTT error: {e}"
    why = _agent_error(res, err, "process_list")
    if why:
        return standard_success_response(data={"agent_name": agent_name, "live": False, "live_error": why, "processes": [], "users": []},
                                         message=why)
    procs = res.get("processes") or []
    return standard_success_response(data={"agent_name": agent_name, "live": True, "live_error": None, "os": res.get("os"),
                                           "collected_at": res.get("collected_at"), "processes": procs,
                                           "users": res.get("users") or [], "errors": res.get("errors") or {},
                                           "truncated": bool(res.get("truncated"))},
                                     message=f"{len(procs)} running process(es) on {agent_name}")


@xdr_drill_router.post("/desktop/{agent_name}/software/refresh")
async def desktop_software_refresh(agent_name: str, request: Request, db: AsyncSession = Depends(get_async_db),
                                   user: dict = Depends(verify_token)):
    """Asks the agent for its installed software (`software_list` over MQTT, agents 9.3+): Windows programs from the
    Uninstall registry keys (64-bit, 32-bit and every loaded user hive — name, version, publisher, install folder and
    date, the program files it ships), Linux packages from rpm or dpkg (with the executables in bin / sbin folders).
    The answer replaces the stored inventory of that agent (`desktop_software`) and the refresh is audited
    (`xdr.desktop.software_refresh`). An agent that cannot answer keeps its previous inventory and the reason is
    stored and returned (`error`, HTTP 200). Admin or analyst; 404 for an unknown agent."""
    if user.get("role") not in RESPONDERS:
        raise HTTPException(403, "only an admin or analyst can ask an agent for its software inventory")
    from response.actions import agent_row
    if not await agent_row(db, agent_name):
        raise HTTPException(404, "agent not found")
    from utils.mqtt_utils import mqtt_request
    err, res = None, None
    try:
        res = _unwrap(await mqtt_request(agent_name, "software_list", {}, timeout=SOFTWARE_TIMEOUT))
    except Exception as e:                                                  # noqa: BLE001
        err = f"MQTT error: {e}"
    why = _agent_error(res, err, "software_list")
    if why:
        await drill.software_error(db, agent_name, why, _who(user))
        await audit(db, request, action="xdr.desktop.software_refresh", actor=user, target_type="agent", target_id=agent_name,
                    outcome="failure", detail={"error": why}, commit=False)
        await db.commit()
        return standard_success_response(data={"agent_name": agent_name, "ok": False, "error": why, "count": None}, message=why)
    n = await drill.store_software(db, agent_name, res, _who(user))
    await audit(db, request, action="xdr.desktop.software_refresh", actor=user, target_type="agent", target_id=agent_name,
                detail={"count": n, "os": res.get("os"), "errors": res.get("errors") or {}}, commit=False)
    await db.commit()
    return standard_success_response(data={"agent_name": agent_name, "ok": True, "error": None, "count": n,
                                           "errors": res.get("errors") or {}},
                                     message=f"{n} installed program(s) / package(s) on {agent_name}")


# ── trace export ─────────────────────────────────────────────────────────
@trace_export_router.get("/traces/{trace_id}/export")
async def trace_export(trace_id: int, request: Request, format: str = Query("pdf", description="pdf | csv | json | html"),
                       db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Downloads a saved trace (POST /response/trace saves every trace) in one format: `pdf` (landscape A4: title,
    entity, agent, who traced it and when, live or why not, summary, process tree, network, files, the processes for
    an address trace, and the timeline — at most 1 500 timeline rows, the PDF says when it cut), `csv` (a ZIP of
    one CSV per section: summary, tree, network, files, processes for an address trace, timeline — each with its own
    columns, UTF-8 with BOM for Excel), `json` (the trace exactly as stored) or `html` (one self-contained page with
    the same tables). Every export is audited (`response.trace.export`). 400 for an unknown format, 404 for an
    unknown trace."""
    from models.response_model import ResponseTraces
    from response import actions as ra
    from response import trace_export as te
    fmt = (format or "").lower()
    if fmt not in te.FORMATS:
        raise HTTPException(400, f"format must be one of {', '.join(te.FORMATS)}")
    t = await db.get(ResponseTraces, trace_id)
    if not t:
        raise HTTPException(404, "trace not found")
    content, media, fname = te.render(ra.trace_json(t), fmt)
    await audit(db, request, action="response.trace.export", actor=user, target_type="trace", target_id=str(trace_id),
                detail={"format": fmt, "bytes": len(content), "kind": t.kind, "agent_name": t.agent_name,
                        "process_name": t.process_name, "ip": t.ip})
    return Response(content=content, media_type=media, headers={"Content-Disposition": f'attachment; filename="{fname}"'})
