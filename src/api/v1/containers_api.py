"""
api/v1/containers_api.py — v9.4 Containers: Docker / Podman / containerd / CRI-O on agents, Kubernetes node agent.

GET  /containers?agent=&runtime=&state=&image=&namespace=&pod=&k8s_cluster=&q=&include_gone=   list (data.containers)
GET  /containers/hosts                                       agents with a container runtime / node agents
GET  /containers/flow-map?agent=&k8s_cluster=&namespace=&at=&window=&group_by=
GET  /containers/agent/{agent}/{cid}?hours=                  drill-down: overview, events, alerts, process history, stats
GET  /containers/agent/{agent}/{cid}/stats?hours=            CPU / memory / network series
GET  /containers/agent/{agent}/{cid}/network?hours=          listening sockets, connections with resolved peers
GET  /containers/agent/{agent}/{cid}/inspect                 live (container_inspect)
GET  /containers/agent/{agent}/{cid}/processes               live (container_processes), host PIDs
GET  /containers/agent/{agent}/{cid}/logs?tail=&since=&q=&format=json|text   live (container_logs), audited
POST /containers/agent/{agent}/{cid}/action                  stop | start | restart | kill | pause | unpause | remove
POST /containers/agent/{agent}/{cid}/kill-process            kill one process inside the container
POST /containers/agent/{agent}/refresh                       ask the agent for its inventory now
GET  /containers/k8s/daemonset.yaml?cluster=&server=&image=&runtime=&privileged=&group=   (admin)
GET  /containers/k8s/clusters                                clusters with node agents / enrollment tokens (never the token)
POST /containers/k8s/clusters/{cluster}/rotate | /revoke     (admin)
POST /containers/k8s/enroll                                  node agent enrollment (no login; the cluster token)

Agent commands: agent/collectors/containers/commands.py. Data: containers/ingest.py, containers/queries.py.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from auth import rbac
from auth.jwt_auth import verify_token
from auth.rbac import Principal, require
from containers import daemonset as DS
from containers import queries as Q
from db.db import get_async_db
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit

containers_router = APIRouter(prefix="/containers")
containers_public_router = APIRouter(prefix="/containers")

# custom roles saved before 9.4 have no "containers" level: the XDR Desktops level applies (as rbac.ROUTES does)
CMOD = ("containers", "xdr-desktops")
RESPONDERS = ("super_admin", "admin", "analyst")
ADMINS = ("super_admin", "admin")
LIVE_TIMEOUT = 25.0
LOG_TIMEOUT = 40.0
ACTION_TIMEOUT = 150.0
ACTIONS = ("stop", "start", "restart", "kill", "pause", "unpause", "remove")


def _who(user: dict) -> str:
    return user.get("email") or user.get("sub") or "console"


def _unwrap(reply):
    from response.actions import _unwrap as u
    return u(reply)


def _why(res: Optional[dict], err: Optional[str], command: str) -> Optional[str]:
    if err:
        return err
    if res is None:
        return "the agent did not answer (offline, paused, or the MQTT broker is unreachable)"
    if res.get("success") is False:
        e = str(res.get("error") or "the agent refused the command")
        if "unsupported" in e.lower() or "unknown command" in e.lower():
            return f"the agent is older than 9.4 and does not know '{command}' - upgrade it (Administration -> Agent updates)"
        return e
    return None


async def _ask(agent: str, command: str, args: dict, timeout: float) -> tuple[Optional[dict], Optional[str]]:
    from utils.mqtt_utils import mqtt_request
    err, res = None, None
    try:
        res = _unwrap(await mqtt_request(agent, command, args, timeout=timeout))
    except HTTPException as e:
        err = str(e.detail)
    except Exception as e:  # noqa: BLE001 — MQTT down
        err = f"MQTT error: {e}"
    return res, _why(res, err, command)


async def _container(db, p: Principal, agent: str, cid: str):
    rbac.ensure_agent(p, agent)
    c = await Q.get_container(db, agent, cid)
    if c is None:
        raise HTTPException(404, "container not found (it was never reported by this agent)")
    return c


def _need(user: dict, roles=RESPONDERS, what: str = "act on containers"):
    if user.get("role") not in roles:
        raise HTTPException(403, f"only an {'admin' if roles == ADMINS else 'admin or analyst'} can {what}")


# ── list / hosts / flow map ────────────────────────────────────────────────
@containers_router.get("")
async def list_containers(agent: Optional[str] = Query(None, max_length=255), runtime: Optional[str] = Query(None, max_length=32),
                          state: Optional[str] = Query(None, max_length=32, description="running | exited | paused | created | gone ..."),
                          image: Optional[str] = Query(None, max_length=200), namespace: Optional[str] = Query(None, max_length=255),
                          pod: Optional[str] = Query(None, max_length=255), k8s_cluster: Optional[str] = Query(None, max_length=128),
                          q: Optional[str] = Query(None, max_length=200), include_gone: bool = Query(False),
                          limit: int = Query(2000, ge=1, le=5000),
                          db: AsyncSession = Depends(get_async_db), p: Principal = Depends(require(CMOD))):
    """Containers the agents reported (Docker, Podman, containerd, CRI-O), newest inventory per agent: runtime, name,
    image and digest, state, restart count, privileged, ports, mounts (paths), Kubernetes cluster / namespace / pod /
    container / owner workload, last CPU %, memory and network rates. Filters: agent, runtime, state (`gone` = removed
    containers), image (substring), namespace, pod, k8s_cluster, q (name / image / id prefix / pod / namespace / agent),
    include_gone. Containers of agents outside the caller's organization / scope are never returned. `stale` marks
    containers whose agent has not sent an inventory for 20 minutes. Response: data.containers (list), data.summary
    (by state / runtime, privileged, restarting, stale hosts), data.options (values for the filter menus).
    The Kubernetes page links here with ?k8s_cluster=&namespace=&pod= (contract with the k8s area)."""
    data = await Q.list_containers(db, p=p, agent=agent, runtime=runtime, state=state, image=image, namespace=namespace, pod=pod,
                                   k8s_cluster=k8s_cluster, q=q, include_gone=include_gone, limit=limit)
    return standard_success_response(data=data, message=f"{data['total']} container(s)")


@containers_router.get("/hosts")
async def list_hosts(db: AsyncSession = Depends(get_async_db), p: Principal = Depends(require(CMOD))):
    """Agents that report a container runtime (or run as a Kubernetes node agent): machine name, OS, online, the
    runtimes found (Docker / Podman / containerd / CRI-O with version and endpoint, or why one did not answer), the
    candidates that are absent and why, Kubernetes cluster / node (kubelet version, Ready), containers total / running,
    last inventory and stats times, `stale` after 20 minutes without an inventory. Limited to the caller's agents."""
    rows = [h for h in (await Q.hosts_index(db)).values() if rbac.can_see_agent(p, h["agent_name"])]
    rows.sort(key=lambda h: (h.get("k8s_cluster") or "", h["agent_name"]))
    return standard_success_response(data={"hosts": rows}, message=f"{len(rows)} host(s) with containers")


@containers_router.get("/flow-map")
async def flow_map(agent: Optional[str] = Query(None, max_length=255), k8s_cluster: Optional[str] = Query(None, max_length=128),
                   namespace: Optional[str] = Query(None, max_length=255),
                   at: Optional[str] = Query(None, max_length=40, description="end of the window (ISO time); default now"),
                   window: int = Query(15, ge=1, le=1440, description="minutes"),
                   group_by: str = Query("container", pattern="^(container|pod|workload)$"),
                   db: AsyncSession = Depends(get_async_db), p: Principal = Depends(require(CMOD))):
    """Who talked to whom in [at - window, at]: nodes are containers (or pods / workloads with group_by), hosts with an
    agent and outside addresses; edges carry connection counts, service ports and transport. Built from the network
    events agents attributed to containers (connections inside container network namespaces and host-network
    containers). A connection seen from both ends counts once. `at` follows the console clock (?at=)."""
    end = None
    if at:
        try:
            end = datetime.fromisoformat(at.replace("Z", "+00:00"))
            end = end if end.tzinfo else end.replace(tzinfo=timezone.utc)
        except ValueError:
            raise HTTPException(400, "at: an ISO time such as 2026-11-07T10:00:00Z") from None
    if agent:
        rbac.ensure_agent(p, agent)
    data = await Q.flow_map(db, p=p, agent=agent, k8s_cluster=k8s_cluster, namespace=namespace, at=end, window=window, group_by=group_by)
    return standard_success_response(data=data, message=f"{len(data['nodes'])} node(s), {len(data['edges'])} flow(s)")


# ── one container ──────────────────────────────────────────────────────────
@containers_router.get("/agent/{agent_name}/{cid}")
async def container_detail(agent_name: str, cid: str, hours: int = Query(24, ge=1, le=24 * 30),
                           db: AsyncSession = Depends(get_async_db), p: Principal = Depends(require(CMOD))):
    """One container (id or unique prefix) on one agent: the stored record and its host, lifecycle events (seen,
    started, stopped with exit code, restarted, OOM, privileged, gone, console actions), its CONTAINER-* alerts, the
    process starts / stops telemetry attributed to it in `hours`, and CPU / memory / network samples (at most 48 h).
    404 when the agent never reported it; 403 for an agent outside the caller's scope."""
    c = await _container(db, p, agent_name, cid)
    return standard_success_response(data=await Q.container_detail(db, c, hours), message=f"container {c.name or c.container_id[:12]}")


@containers_router.get("/agent/{agent_name}/{cid}/stats")
async def container_stats(agent_name: str, cid: str, hours: int = Query(6, ge=1, le=24 * 30),
                          db: AsyncSession = Depends(get_async_db), p: Principal = Depends(require(CMOD))):
    """CPU (% of one core), memory in use and limit, network receive / transmit bytes per second and PIDs of one
    container over `hours`, averaged into 1 / 5 / 30 minute buckets."""
    c = await _container(db, p, agent_name, cid)
    rows = await Q.stats_series(db, c.agent_name, c.container_id, hours)
    return standard_success_response(data={"series": rows, "hours": hours}, message=f"{len(rows)} sample(s)")


@containers_router.get("/agent/{agent_name}/{cid}/network")
async def container_network(agent_name: str, cid: str, hours: int = Query(24, ge=1, le=24 * 30),
                            db: AsyncSession = Depends(get_async_db), p: Principal = Depends(require(CMOD))):
    """Listening sockets and connections of one container in `hours` (inbound / outbound, peer address and port,
    process, count, first / last seen) with each peer resolved to another container (any agent the caller sees),
    a host with an agent, or an outside address."""
    c = await _container(db, p, agent_name, cid)
    data = await Q.container_network(db, c, hours, p)
    return standard_success_response(data=data, message=f"{len(data['connections'])} peer group(s)")


@containers_router.get("/agent/{agent_name}/{cid}/inspect")
async def container_inspect(agent_name: str, cid: str, db: AsyncSession = Depends(get_async_db),
                            p: Principal = Depends(require(CMOD))):
    """Live inspect from the agent (`container_inspect`, agents 9.4+): the current record plus user, working directory,
    entrypoint / command, restart policy, added / dropped capabilities, health, addresses and the NAMES of the
    environment variables (never their values). An agent that cannot answer gives `live_error` (HTTP 200)."""
    c = await _container(db, p, agent_name, cid)
    res, why = await _ask(agent_name, "container_inspect", {"container_id": c.container_id}, LIVE_TIMEOUT)
    if why:
        return standard_success_response(data={"live": False, "live_error": why}, message=why)
    return standard_success_response(data={"live": True, "live_error": None, "container": res.get("container"),
                                           "inspect": res.get("inspect") or {}, "runtime": res.get("runtime")}, message="inspect")


@containers_router.get("/agent/{agent_name}/{cid}/processes")
async def container_processes(agent_name: str, cid: str, db: AsyncSession = Depends(get_async_db),
                              p: Principal = Depends(require(CMOD))):
    """Processes running in the container right now (`container_processes`, agents 9.4+), with HOST PIDs and
    create_time (what Kill and Trace use), parent, user, command line, CPU %, memory, threads and the PID inside the
    container. Linux reads /proc/<pid>/cgroup; elsewhere the runtime's `top`. `live_error` (HTTP 200) when the agent
    cannot answer."""
    c = await _container(db, p, agent_name, cid)
    res, why = await _ask(agent_name, "container_processes", {"container_id": c.container_id}, LIVE_TIMEOUT)
    if why:
        return standard_success_response(data={"live": False, "live_error": why, "processes": []}, message=why)
    procs = res.get("processes") or []
    return standard_success_response(data={"live": True, "live_error": None, "processes": procs, "source": res.get("source"),
                                           "host_pids": res.get("host_pids"), "truncated": bool(res.get("truncated")),
                                           "note": res.get("note")},
                                     message=f"{len(procs)} process(es) in {c.name or c.container_id[:12]}")


@containers_router.get("/agent/{agent_name}/{cid}/logs")
async def container_logs(agent_name: str, cid: str, request: Request, tail: int = Query(200, ge=1, le=5000),
                         since: Optional[str] = Query(None, max_length=40, description="epoch seconds, ISO time, or 15m / 2h / 1d"),
                         q: Optional[str] = Query(None, max_length=200, description="keep lines containing this (case-insensitive)"),
                         timestamps: bool = Query(True), format: str = Query("json", pattern="^(json|text)$"),
                         db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                         p: Principal = Depends(require(CMOD))):
    """The container's stdout / stderr from the runtime (`container_logs`, agents 9.4+): the last `tail` lines (at most
    5000), optionally `since` and filtered by `q`; at most 512 KB per answer (`truncated`). ANSI colours and control
    characters are removed. format=text downloads the lines as a .log file. Every read is audited
    (`containers.logs`) because logs can contain personal or secret data. `live_error` (HTTP 200) when the agent cannot
    answer."""
    c = await _container(db, p, agent_name, cid)
    args = {"container_id": c.container_id, "tail": tail, "since": since, "q": q, "timestamps": timestamps}
    res, why = await _ask(agent_name, "container_logs", args, LOG_TIMEOUT)
    await audit(db, request, action="containers.logs", actor=user, target_type="container", target_id=f"{agent_name}/{c.container_id[:12]}",
                outcome="failure" if why else "success", detail={"name": c.name, "tail": tail, "since": since, "q": q, "format": format,
                                                                 "error": why})
    if why:
        if format == "text":
            raise HTTPException(502, why)
        return standard_success_response(data={"live": False, "live_error": why, "lines": []}, message=why)
    lines = res.get("lines") or []
    if format == "text":
        body = "\n".join(f"{ln.get('ts') or ''} {ln.get('stream') or ''} {ln.get('text') or ''}".strip() for ln in lines) + "\n"
        fname = f"{(c.name or c.container_id[:12]).replace('/', '_')}-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.log"
        return PlainTextResponse(body, headers={"Content-Disposition": f'attachment; filename="{fname}"'})
    return standard_success_response(data={"live": True, "live_error": None, "lines": lines, "truncated": bool(res.get("truncated")),
                                           "matched": res.get("matched"), "tail": tail, "since": res.get("since"),
                                           "collected_at": res.get("collected_at")},
                                     message=f"{len(lines)} line(s)")


class ActionIn(BaseModel):
    action: str = Field(..., description="stop | start | restart | kill | pause | unpause (Docker / Podman); stop | kill | remove (CRI)")
    timeout: int = Field(10, ge=1, le=120, description="grace period for stop / restart (seconds)")
    reason: Optional[str] = Field(None, max_length=500)


@containers_router.post("/agent/{agent_name}/{cid}/action")
async def container_action(agent_name: str, cid: str, body: ActionIn, request: Request, db: AsyncSession = Depends(get_async_db),
                           user: dict = Depends(verify_token), p: Principal = Depends(require(CMOD, "write"))):
    """Runs a lifecycle action on the container through its runtime (`container_action`, agents 9.4+): Docker / Podman
    stop, start, restart, kill, pause, unpause; CRI (containerd / CRI-O) stop, kill (stop without grace) and remove -
    the kubelet starts a pod's containers again, so the answer carries that note. The agent refuses its own container.
    Admin or analyst with write on Containers; the console asks for confirmation first. Recorded as a container event
    and audited (`containers.action`) with the state before and after. 400 for an action the runtime does not offer."""
    _need(user)
    c = await _container(db, p, agent_name, cid)
    action = body.action.strip().lower()
    if action not in ACTIONS:
        raise HTTPException(400, f"action: one of {', '.join(ACTIONS)}")
    if c.actions and action not in c.actions:
        raise HTTPException(400, f"{c.runtime} offers {', '.join(c.actions)} for this container, not {action}")
    res, why = await _ask(agent_name, "container_action", {"container_id": c.container_id, "action": action, "timeout": body.timeout},
                          ACTION_TIMEOUT)
    from models.container_model import ContainerEvents
    detail = {"action": action, "reason": body.reason, "ok": not why, "error": why,
              "before": (res or {}).get("before") or c.state, "after": (res or {}).get("after"), "note": (res or {}).get("note")}
    db.add(ContainerEvents(ts=datetime.now(timezone.utc), agent_name=agent_name, container_id=c.container_id, name=c.name,
                           kind="action", detail=detail, actor=_who(user)))
    if not why and detail["after"] and detail["after"] != "removed":
        c.state = detail["after"]
    await audit(db, request, action="containers.action", actor=user, target_type="container",
                target_id=f"{agent_name}/{c.container_id[:12]}", outcome="failure" if why else "success",
                detail={**detail, "name": c.name, "runtime": c.runtime, "k8s": {"namespace": c.k8s_namespace, "pod": c.k8s_pod}},
                commit=False)
    await db.commit()
    msg = why or f"{action} {c.name or c.container_id[:12]}: {detail['before']} -> {detail['after'] or '?'}" + (f" ({detail['note']})" if detail["note"] else "")
    return standard_success_response(data={"ok": not why, **detail}, message=msg)


class KillIn(BaseModel):
    pid: int = Field(..., ge=2, description="host PID (from the Processes tab)")
    create_time: Optional[float] = Field(None, description="the process's create_time (refused when the PID was reused)")
    tree: bool = False
    reason: Optional[str] = Field(None, max_length=500)


@containers_router.post("/agent/{agent_name}/{cid}/kill-process")
async def container_kill_process(agent_name: str, cid: str, body: KillIn, request: Request, db: AsyncSession = Depends(get_async_db),
                                 user: dict = Depends(verify_token), p: Principal = Depends(require(CMOD, "write"))):
    """Terminates one process inside the container (`container_kill_process`, agents 9.4+): the agent first checks the
    host PID is in THAT container (/proc/<pid>/cgroup) and, with create_time, that it is still the same process, then
    uses the Response kill (SIGTERM, SIGKILL after 3 s; never the agent itself or a system-critical program - those
    come back under `refused`). Admin or analyst with write on Containers and on Response actions. Recorded in the
    response action history (kind kill, shown in Blocking / Response history) and audited (`containers.kill_process`)."""
    _need(user)
    if not p.can("response", "write"):
        raise HTTPException(403, "Kill needs write access to Response actions too")
    c = await _container(db, p, agent_name, cid)
    from response import actions as ra
    args = {"container_id": c.container_id, "pid": body.pid, "create_time": body.create_time, "tree": body.tree, "reason": body.reason}
    res, why = await _ask(agent_name, "container_kill_process", args, ra.KILL_TIMEOUT + 10)
    target = {"pid": body.pid, "create_time": body.create_time, "tree": body.tree, "container_id": c.container_id,
              "container_name": c.name, "k8s_namespace": c.k8s_namespace, "k8s_pod": c.k8s_pod}
    if res and (res.get("killed") or res.get("refused") or res.get("failed")):
        state, text = ra.kill_summary(res)
        hit = next(iter((res.get("killed") or []) + (res.get("refused") or []) + (res.get("failed") or [])), {})
        target["process_name"] = hit.get("name")
        target["path"] = hit.get("path")
    else:
        state, text = ("offline" if res is None else "failed"), why or "nothing matched"
    row = await ra.record(db, kind="kill", agent_name=agent_name, actor=_who(user), target=target, reason=body.reason, result=state,
                          summary=f"in container {c.name or c.container_id[:12]}: {text}", detail=res or {})
    from models.container_model import ContainerEvents
    db.add(ContainerEvents(ts=datetime.now(timezone.utc), agent_name=agent_name, container_id=c.container_id, name=c.name, kind="action",
                           detail={"action": "kill_process", "pid": body.pid, "result": state, "summary": text, "reason": body.reason},
                           actor=_who(user)))
    await audit(db, request, action="containers.kill_process", actor=user, target_type="container",
                target_id=f"{agent_name}/{c.container_id[:12]}",
                outcome="success" if state in ("ok", "partial") else "failure",
                detail={"agent_name": agent_name, "container_id": c.container_id, "name": c.name, "pid": body.pid, "process": row.target_label, "result": state,
                        "summary": text, "killed": [k.get("pid") for k in (res or {}).get("killed") or []]}, commit=False)
    await db.commit()
    await db.refresh(row)
    return standard_success_response(data={"action": ra.action_json(row), "agent_reply": res or {}, "error": why if state in ("offline", "failed") else None},
                                     message=f"{agent_name}: {row.summary}")


@containers_router.post("/agent/{agent_name}/refresh")
async def refresh_agent(agent_name: str, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                        p: Principal = Depends(require(CMOD, "write"))):
    """Asks the agent for its container inventory now (`container_list`, agents 9.4+) instead of waiting for the next
    change, and stores it exactly like a reported inventory (new / gone containers, events, rules). Admin or analyst;
    audited (`containers.refresh`). `error` (HTTP 200) when the agent cannot answer."""
    _need(user, what="ask an agent for its containers")
    rbac.ensure_agent(p, agent_name)
    from response.actions import agent_row
    a = await agent_row(db, agent_name)
    if not a:
        raise HTTPException(404, "agent not found")
    res, why = await _ask(agent_name, "container_list", {}, 60.0)
    if not why:
        from containers.ingest import ingest_inventory
        ev = {"timestamp": res.get("collected_at") or datetime.now(timezone.utc).isoformat(), "runtimes": res.get("runtimes") or [],
              "absent": res.get("absent") or {}, "containers": res.get("containers") or [], "k8s": res.get("k8s"),
              "agent_container": res.get("agent_container")}
        n = await ingest_inventory(db, agent_name, {"agent_name": agent_name, "k8s_cluster": a.k8s_cluster, "k8s_node": a.k8s_node}, ev)
    else:
        n = None
    await audit(db, request, action="containers.refresh", actor=user, target_type="agent", target_id=agent_name,
                outcome="failure" if why else "success", detail={"count": n, "error": why}, commit=False)
    await db.commit()
    return standard_success_response(data={"ok": not why, "error": why, "count": n,
                                           "runtimes": (res or {}).get("runtimes") or [], "absent": (res or {}).get("absent") or {}},
                                     message=why or f"{n} container(s) on {agent_name}")


# ── Kubernetes node agent ──────────────────────────────────────────────────
@containers_router.get("/k8s/daemonset.yaml")
async def daemonset_yaml(request: Request, cluster: str = Query(..., max_length=40),
                         server: Optional[str] = Query(None, max_length=300, description="RADIS address the nodes reach (host, IP or URL)"),
                         image: Optional[str] = Query(None, max_length=255, description="the node-agent image you built and pushed"),
                         runtime: str = Query("containerd", pattern="^(containerd|cri-o|k3s|docker)$"),
                         privileged: bool = Query(False), group: Optional[str] = Query(None, max_length=255),
                         format: str = Query("yaml", pattern="^(yaml|json)$"),
                         db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                         p: Principal = Depends(require(CMOD, "write"))):
    """The Kubernetes manifest for the RADIS node agent (admin): Namespace guardlynx, ServiceAccount, a ClusterRole
    that may only get nodes and get / list pods, its binding, a Secret with this cluster's enrollment token and the
    server URL, and the DaemonSet (hostPID, hostNetwork, read-only mounts of /proc, /sys/fs/cgroup, /var/log/pods,
    /var/log/containers and the `runtime` socket - containerd, cri-o, k3s or docker -, capabilities SYS_PTRACE /
    DAC_READ_SEARCH / KILL or `privileged`, tolerations for every taint). v9.4.1: every call puts a NEW enrollment
    token in the manifest - it is not stored (sha256 only) and cannot be shown again; tokens issued earlier for the
    cluster keep working until Rotate / Revoke. `server` is the address nodes use to reach
    RADIS (same rules as the Installation page; default PUBLIC_BASE_URL or the browser's address). `image` defaults
    to CONTAINERS_NODE_AGENT_IMAGE, else a placeholder the comment tells you to replace. format=json returns
    {yaml, cluster, server_url, created, apply_command}. Audited (`containers.k8s.daemonset`); the token is never logged."""
    _need(user, ADMINS, "create the Kubernetes node-agent manifest")
    try:
        cname = DS.valid_cluster(cluster)
    except ValueError as e:
        raise HTTPException(422, str(e)) from None
    from agent_install import commands as CMD
    from agent_install.addresses import split_host
    from core.settings import settings
    chosen = (server or "").strip() or None
    try:
        base = CMD.base_url_for(chosen, public_base_url=settings.public_base_url, browser_origin=CMD.origin_of(request))
    except ValueError as e:
        raise HTTPException(422, f"server: {e}") from None
    mqtt_host = split_host(chosen) if chosen else None
    if group is not None and group.strip() and not CMD.SAFE_VALUE.match(group.strip()):
        raise HTTPException(422, "group may contain letters, digits, '.', '-' and '_' only")
    import os
    img = image or os.getenv("CONTAINERS_NODE_AGENT_IMAGE") or None
    from auth.rbac import current_principal
    cp = current_principal()
    from models.container_model import K8sNodeEnrollments
    other = (await db.execute(select(K8sNodeEnrollments).where(K8sNodeEnrollments.cluster == cname))).scalars().first()
    if other is not None and p.org_id is not None and (other.org_id or p.default_org_id) != p.org_id:
        raise HTTPException(409, f"the cluster name {cname} is used by another organization; choose another name")
    row, raw, created = await DS.ensure_enrollment(db, cluster=cname, created_by=_who(user),
                                                   org_id=(cp.org_id or cp.home_org_id) if cp else None, server_url=base,
                                                   mqtt_host=mqtt_host, group_name=(group or "").strip() if group is not None else None)
    try:
        text = DS.render(cluster=cname, server_url=base, token=raw, image=img, runtime=runtime, privileged=privileged)
    except ValueError as e:
        await db.rollback()
        raise HTTPException(422, str(e)) from None
    await audit(db, request, action="containers.k8s.daemonset", actor=user, target_type="k8s_cluster", target_id=cname,
                detail={"server_url": base, "runtime": runtime, "privileged": privileged, "image": img or DS.DEFAULT_IMAGE,
                        "token_created": created, "group": row.group_name}, commit=False)
    await db.commit()
    apply = {"shell": "Linux - bash (a machine with kubectl access to the cluster)", "command": "kubectl apply -f guardlynx-node-agent.yaml"}
    if format == "json":
        return standard_success_response(data={"yaml": text, "cluster": cname, "server_url": base, "created": created,
                                               "image": img or DS.DEFAULT_IMAGE, "image_is_placeholder": not img, "apply": apply,
                                               "agent_prefix": f"{cname}-"},
                                         message="DaemonSet manifest with a new enrollment token - it is not stored and cannot be shown again")
    return Response(content=text, media_type="application/yaml",
                    headers={"Content-Disposition": f'attachment; filename="guardlynx-node-agent-{cname}.yaml"'})


@containers_router.get("/k8s/clusters")
async def k8s_clusters(db: AsyncSession = Depends(get_async_db), p: Principal = Depends(require(CMOD))):
    """Kubernetes clusters known to the Containers page: every cluster with a node-agent enrollment token (created by,
    when, rotated, revoked, enrollments used, nodes enrolled) and every cluster name node agents report, with their
    agents (online / last seen) and container counts. The token itself is never returned."""
    from models.container_model import K8sNodeEnrollments, Containers
    from sqlalchemy import func
    hosts = [h for h in (await Q.hosts_index(db)).values() if rbac.can_see_agent(p, h["agent_name"]) and h.get("k8s_cluster")]
    out: dict[str, dict] = {}
    for e in (await db.execute(select(K8sNodeEnrollments))).scalars().all():
        if p.org_id is not None and (e.org_id or p.default_org_id) != p.org_id and not p.is_super:
            continue
        out[e.cluster] = {"cluster": e.cluster, "token": {"created_by": e.created_by, "created_at": Q._iso(e.created_at),
                                                           "rotated_at": Q._iso(e.rotated_at), "revoked": e.revoked, "uses": e.uses,
                                                           "last_used_at": Q._iso(e.last_used_at), "server_url": e.server_url,
                                                           "group": e.group_name, "nodes_enrolled": len(e.nodes or {}),
                                                           "valid_tokens": 0 if e.revoked else len(DS.valid_hashes(e))},
                          "nodes": [], "containers": 0, "running": 0}
    for h in hosts:
        c = out.setdefault(h["k8s_cluster"], {"cluster": h["k8s_cluster"], "token": None, "nodes": [], "containers": 0, "running": 0})
        c["nodes"].append({"agent_name": h["agent_name"], "node": h.get("k8s_node"), "online": h.get("online"), "stale": h.get("stale"),
                           "inventory_at": h.get("inventory_at"), "kubelet": ((h.get("k8s") or {}).get("node_info") or {}).get("kubelet_version"),
                           "ready": ((h.get("k8s") or {}).get("node_info") or {}).get("ready")})
        c["containers"] += h.get("containers_total") or 0
        c["running"] += h.get("containers_running") or 0
    rows = sorted(out.values(), key=lambda x: x["cluster"])
    return standard_success_response(data={"clusters": rows}, message=f"{len(rows)} cluster(s)")


async def _enrollment(db, cluster: str, p: Principal):
    from models.container_model import K8sNodeEnrollments
    try:
        cname = DS.valid_cluster(cluster)
    except ValueError as e:
        raise HTTPException(422, str(e)) from None
    row = (await db.execute(select(K8sNodeEnrollments).where(K8sNodeEnrollments.cluster == cname))).scalars().first()
    if row is None or (p.org_id is not None and (row.org_id or p.default_org_id) != p.org_id):
        raise HTTPException(404, "no node-agent token for this cluster")
    return row


@containers_router.post("/k8s/clusters/{cluster}/rotate")
async def rotate_token(cluster: str, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                       p: Principal = Depends(require(CMOD, "write"))):
    """Invalidates every enrollment token issued for the cluster (admin). Running agents keep their broker account;
    a node pod that restarts needs a new Secret - download the manifest again (it carries a new token) and
    `kubectl apply` it. No token is returned. Audited (`containers.k8s.rotate`)."""
    _need(user, ADMINS, "rotate a cluster token")
    row = await _enrollment(db, cluster, p)
    row.token_hash = DS.token_hash(DS.new_token())   # placeholder nobody holds (the column is NOT NULL / unique)
    row.token_hashes, row.token_enc = [], None
    row.rotated_at, row.revoked = datetime.now(timezone.utc), False
    await audit(db, request, action="containers.k8s.rotate", actor=user, target_type="k8s_cluster", target_id=row.cluster, commit=False)
    await db.commit()
    return standard_success_response(data={"cluster": row.cluster, "rotated_at": Q._iso(row.rotated_at)},
                                     message=f"all enrollment tokens of {row.cluster} invalidated - download the manifest again (new token) and apply it")


@containers_router.post("/k8s/clusters/{cluster}/revoke")
async def revoke_token(cluster: str, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token),
                       p: Principal = Depends(require(CMOD, "write"))):
    """Revokes the cluster's enrollment token (admin): no node can enroll with it any more (running agents keep their
    broker account until they are removed on the Agents page). Audited (`containers.k8s.revoke`)."""
    _need(user, ADMINS, "revoke a cluster token")
    row = await _enrollment(db, cluster, p)
    row.revoked = True
    await audit(db, request, action="containers.k8s.revoke", actor=user, target_type="k8s_cluster", target_id=row.cluster, commit=False)
    await db.commit()
    return standard_success_response(data={"cluster": row.cluster, "revoked": True}, message=f"token of {row.cluster} revoked")


# ── node agent enrollment (no login) ───────────────────────────────────────
class K8sEnrollIn(BaseModel):
    token: str = Field(..., min_length=20, max_length=200)
    cluster: str = Field(..., max_length=40)
    node: str = Field(..., min_length=1, max_length=253)
    host_facts: Optional[dict] = None


def _env_text(d: dict) -> str:
    keys = ("AGENT_NAME", "SERVER_IP", "SERVER_URL", "MQTT_PORT", "MQTT_USER", "MQTT_PASS", "MQTT_TLS", "GUARDLYNX_K8S_CLUSTER")
    return "".join(f"{k}={d[k]}\n" for k in keys if d.get(k) is not None)


_limiter = None


@containers_public_router.post("/k8s/enroll")
async def k8s_enroll(body: K8sEnrollIn, request: Request, format: str = Query("json", pattern="^(json|env)$"),
                     db: AsyncSession = Depends(get_async_db)):
    """Called by the node-agent container at start (no login; rate-limited per IP) with the cluster's enrollment token,
    the cluster name and its node name (downward API). Creates or updates the agent `<cluster>-<nodeName>` in the
    token's organization and group, records the node on the token, provisions (or resets) the agent's broker account
    and returns the MQTT host / port / TLS / credentials and topics; format=env answers the agent's .env as text. 401
    for a bad / revoked token or another cluster's token; 409 when that agent name belongs to a machine that is not a
    node of this cluster; 503 when the broker account cannot be created. Audited (`containers.k8s.enroll`)."""
    global _limiter
    from utils.rate_limit import SlidingWindowLimiter, client_ip, enforce
    if _limiter is None:
        _limiter = SlidingWindowLimiter(60, 300)
    ip = client_ip(request)
    enforce(_limiter, ip)
    from models.container_model import K8sNodeEnrollments
    from models.agent_model import Agents, AgentGroups
    try:
        cname = DS.valid_cluster(body.cluster)
        agent_name = DS.node_agent_name(cname, body.node)
    except ValueError as e:
        raise HTTPException(422, str(e)) from None
    th = DS.token_hash(body.token)
    row = (await db.execute(select(K8sNodeEnrollments).where(K8sNodeEnrollments.cluster == cname))).scalars().first()
    if row is not None and th not in DS.valid_hashes(row):
        row = None
    if row is None or row.revoked or row.cluster != cname:
        _limiter.hit(ip)
        await audit(db, request, action="containers.k8s.enroll", outcome="failure", target_type="agent", target_id=agent_name,
                    detail={"cluster": cname, "node": body.node, "reason": "bad, revoked or other cluster's token"})
        raise HTTPException(401, "Invalid or revoked node-agent token for this cluster")
    agent = (await db.execute(select(Agents).where(Agents.agent_name == agent_name))).scalars().first()
    if agent is not None and agent.k8s_cluster != cname:
        # a node agent re-enrolls under its own name at every pod start; any other machine's name is never taken over
        raise HTTPException(409, f"agent name {agent_name} is already used by a machine that is not a node of {cname}")
    group_id = None
    if row.group_name:
        g = (await db.execute(select(AgentGroups).where(AgentGroups.group_name == row.group_name))).scalars().first()
        if not g:
            g = AgentGroups(group_name=row.group_name, org_id=row.org_id)
            db.add(g)
            await db.flush()
        if row.org_id is None or (g.org_id or row.org_id) == row.org_id:
            group_id = g.id
    if agent is None:
        agent = Agents(agent_name=agent_name, org_id=row.org_id)
        db.add(agent)
    if group_id:
        agent.group_id = group_id
    agent.status = "enrolled"
    agent.k8s_cluster, agent.k8s_node = cname, body.node[:255]
    valid = set(Agents.__table__.columns.keys())
    for k, v in (body.host_facts or {}).items():
        if k in valid and k not in ("id", "agent_name", "group_id", "org_id", "site_id", "status", "k8s_cluster", "k8s_node", "decommission"):
            setattr(agent, k, v)
    from utils import mqtt_dynsec
    try:
        creds = await mqtt_dynsec.provision_agent(agent_name)
    except Exception as e:  # noqa: BLE001
        await db.rollback()
        raise HTTPException(503, f"Could not provision broker account: {e}") from None
    now = datetime.now(timezone.utc)
    nodes = dict(row.nodes or {})
    nodes[body.node[:253]] = {"agent_name": agent_name, "enrolled_at": now.isoformat(), "ip": ip}
    row.nodes, row.uses, row.last_used_at, row.last_node = nodes, (row.uses or 0) + 1, now, body.node[:255]
    await db.commit()
    rbac.invalidate()
    await audit(db, request, action="containers.k8s.enroll", target_type="agent", target_id=agent_name,
                detail={"cluster": cname, "node": body.node, "group": row.group_name})
    from core.settings import settings
    from utils.mqtt_utils import command_topic, events_topic, response_topic
    data = {"agent_name": agent_name, "mqtt_host": row.mqtt_host or settings.advertised_mqtt_host, "mqtt_port": settings.advertised_mqtt_port,
            "mqtt_tls": settings.mqtt_tls, "mqtt_user": creds["mqtt_user"], "mqtt_pass": creds["mqtt_pass"],
            "events_topic": events_topic(agent_name), "command_topic": command_topic(agent_name), "response_topic": response_topic(agent_name)}
    if format == "env":
        return PlainTextResponse(_env_text({"AGENT_NAME": agent_name, "SERVER_IP": data["mqtt_host"], "SERVER_URL": row.server_url,
                                            "MQTT_PORT": data["mqtt_port"], "MQTT_USER": data["mqtt_user"], "MQTT_PASS": data["mqtt_pass"],
                                            "MQTT_TLS": "true" if data["mqtt_tls"] else "false", "GUARDLYNX_K8S_CLUSTER": cname}))
    return standard_success_response(data=data, message="Node agent enrolled")
