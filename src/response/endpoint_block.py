"""
response/endpoint_block.py — the blocklist enforced ON the endpoints (v8.8).

Before v8.8 a block reached the WAF gateways and the copy-paste firewall
snippets only, so a workstation could still open connections to a blocked
address and XDR kept showing them. Now every blocklist row also says

    direction   inbound | outbound | both     what the agent's firewall drops
    scope       all | groups | agents | none  which agents enforce it
                                              (none = perimeter only)

and each agent receives its *effective list* — the active rows whose scope
includes it — as the MQTT command `ip_block`:

    {"entries": [{"ip": "203.0.113.7", "direction": "both"}, …],
     "hash": "<16 hex>", "protect": ["<server address>", …]}

The agent (agent/collectors/ip_block.py) installs the rules in a separate
Windows Firewall rule group / nftables table / iptables chains, answers with
what it enforced (backend, rule count, per-entry directions, errors such as a
firewall that is turned off) and reports dropped attempts as `ip_block_hit`
events. On start, and every few minutes, it sends `ip_block_request` with the
hash it enforces; the ingest bot answers with the current list when the hash
differs, so an agent that was offline during a change catches up by itself.
"""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
from datetime import datetime, timedelta, timezone
from typing import Iterable, Optional
from urllib.parse import urlparse

from sqlalchemy import select, func

from models.agent_model import Agents, AgentGroups
from models.response_model import BlockedIps, IpBlockAgentState, IpBlockEvents

DIRECTIONS = ("inbound", "outbound", "both")
SCOPES = ("all", "groups", "agents", "none")
PUSH_TIMEOUT = 15.0
ONLINE_STATUSES = ("active",)

_ALIASES = {"in": "inbound", "incoming": "inbound", "ingress": "inbound",
            "out": "outbound", "outgoing": "outbound", "egress": "outbound",
            "all": "both", "any": "both", "inout": "both"}


# ── validation ───────────────────────────────────────────────────────────
def norm_direction(value: Optional[str], default: str = "both") -> str:
    """inbound / outbound / both (also in, out, incoming, outgoing). Raises ValueError."""
    if value in (None, ""):
        return default
    v = str(value).strip().lower()
    v = _ALIASES.get(v, v)
    if v not in DIRECTIONS:
        raise ValueError(f"direction must be inbound, outbound or both (got '{value}')")
    return v


def norm_scope(scope: Optional[str], groups: Optional[Iterable] = None,
               agents: Optional[Iterable] = None) -> tuple[str, list[str], list[str]]:
    """Validate scope and its targets. Raises ValueError."""
    s = (str(scope).strip().lower() if scope not in (None, "") else "all")
    if s in ("group",):
        s = "groups"
    if s in ("agent", "specific"):
        s = "agents"
    if s not in SCOPES:
        raise ValueError(f"scope must be all, groups, agents or none (got '{scope}')")
    g = sorted({str(x).strip() for x in (groups or []) if str(x).strip()})
    a = sorted({str(x).strip() for x in (agents or []) if str(x).strip()})
    if s == "groups" and not g:
        raise ValueError("scope 'groups' needs at least one agent group")
    if s == "agents" and not a:
        raise ValueError("scope 'agents' needs at least one agent")
    return s, (g if s == "groups" else []), (a if s == "agents" else [])


def directions_of(direction: Optional[str]) -> set[str]:
    d = direction or "both"
    return {"inbound", "outbound"} if d == "both" else {d}


def row_direction(row) -> str:
    return getattr(row, "direction", None) or "both"


def row_scope(row) -> str:
    return getattr(row, "scope", None) or "all"


def row_applies(row, agent_name: str, group_name: Optional[str]) -> bool:
    """Does this blocklist row reach this agent?"""
    s = row_scope(row)
    if s == "all":
        return True
    if s == "groups":
        return bool(group_name) and group_name in (row.scope_groups or [])
    if s == "agents":
        return agent_name in (row.scope_agents or [])
    return False


def scope_label(row) -> str:
    s = row_scope(row)
    if s == "all":
        return "all agents"
    if s == "groups":
        g = row.scope_groups or []
        return ("group " if len(g) == 1 else "groups ") + ", ".join(g)
    if s == "agents":
        a = row.scope_agents or []
        return (a[0] if len(a) == 1 else f"{len(a)} agents")
    return "perimeter only"


def list_hash(entries: list[dict], software: Optional[list[dict]] = None, domains: Optional[list[dict]] = None,
              patterns: Optional[list[dict]] = None) -> str:
    """Identifies one agent's policy: the IP entries, (v8.8) the software rules and (v9.28.0) the domains of
    the traffic lists. Without domains the value is what it was before 9.28.0."""
    blob = json.dumps(sorted((e["ip"], e["direction"]) for e in entries), separators=(",", ":"))
    if software:
        blob += json.dumps(sorted(software, key=lambda r: r["id"]), sort_keys=True, separators=(",", ":"))
    if domains:
        blob += json.dumps(sorted((d["domain"], d["direction"]) for d in domains), separators=(",", ":"))
    if patterns:                                       # v9.29.0 wildcard hosts
        blob += json.dumps(sorted((d["pattern"], d["direction"]) for d in patterns), separators=(",", ":"))
    return hashlib.sha256(blob.encode()).hexdigest()[:16]


# ── address matching (CIDR aware) ────────────────────────────────────────
class Matcher:
    """Find the blocklist row covering an address; most specific wins."""

    def __init__(self, rows: Iterable):
        self._rows = []
        for r in rows:
            try:
                self._rows.append((ipaddress.ip_network(r.ip, strict=False), r))
            except ValueError:
                continue
        self._rows.sort(key=lambda t: -t[0].prefixlen)
        self._cache: dict[str, object] = {}

    def __bool__(self):
        return bool(self._rows)

    def match(self, ip: Optional[str]):
        if not ip or not self._rows:
            return None
        if ip in self._cache:
            return self._cache[ip]
        hit = None
        try:
            a = ipaddress.ip_address(str(ip).strip())
            for net, r in self._rows:
                if net.version == a.version and a in net:
                    hit = r
                    break
        except ValueError:
            hit = None
        self._cache[ip] = hit
        return hit


async def active_rows(db) -> list:
    return (await db.execute(select(BlockedIps).where(BlockedIps.active.is_(True)))).scalars().all()


# ── who is who ───────────────────────────────────────────────────────────
async def agent_index(db) -> list[dict]:
    """Every enrolled agent with its group and online state."""
    groups = {g.id: g.group_name for g in (await db.execute(select(AgentGroups))).scalars().all()}
    out = []
    for a in (await db.execute(select(Agents).order_by(Agents.agent_name))).scalars().all():
        out.append({"agent_name": a.agent_name, "host_name": a.host_name, "os": a.os,
                    "version": a.version, "group": groups.get(a.group_id), "status": a.status,
                    "online": bool(a.is_active) and (a.status or "") in ONLINE_STATUSES})
    return out


async def group_names(db) -> list[str]:
    return sorted(g.group_name for g in (await db.execute(select(AgentGroups))).scalars().all())


def agents_for_row(row, agents: list[dict]) -> list[str]:
    if not row.active:
        return []
    return [a["agent_name"] for a in agents if row_applies(row, a["agent_name"], a["group"])]


def agents_for_scope(scope: str, groups: list[str], names: list[str], agents: list[dict]) -> set[str]:
    class _R:
        active = True
    r = _R()
    r.scope, r.scope_groups, r.scope_agents = scope, groups, names
    return set(agents_for_row(r, agents))


# ── the list one agent receives ──────────────────────────────────────────
def _protect_hosts() -> list[str]:
    """Server addresses the agent must never block (its own way home)."""
    from core.settings import settings
    hosts = set()
    for h in (getattr(settings, "mqtt_public_host", None), getattr(settings, "mqtt_host", None)):
        if h and h not in ("localhost", "sentinelmqtt"):
            hosts.add(str(h).strip())
    base = getattr(settings, "public_base_url", None)
    if base:
        try:
            host = urlparse(base).hostname
            if host:
                hosts.add(host)
        except ValueError:
            pass
    return sorted(hosts)


async def effective_list(db, agent_name: str, rows: Optional[list] = None,
                         agents: Optional[list[dict]] = None, software: Optional[list] = None,
                         lists: Optional[list] = None) -> dict:
    """The policy one agent receives: IP entries + software rules in its scope."""
    from response import software_block as sb
    agents = agents if agents is not None else await agent_index(db)
    me = next((a for a in agents if a["agent_name"] == agent_name), None)
    group = me["group"] if me else None
    rows = rows if rows is not None else await active_rows(db)
    software = software if software is not None else await sb.live_rules(db)
    entries = sorted(({"ip": r.ip, "direction": row_direction(r)} for r in rows
                      if row_applies(r, agent_name, group)), key=lambda e: e["ip"])
    sw = [sb.payload(r) for r in sorted(software, key=lambda r: r.id) if row_applies(r, agent_name, group)]
    # v9.28.0: the URL / address lists (Access control -> Traffic lists) add addresses and host names, and their
    # allow lists take entries out. Agents older than 9.28.0 enforce the addresses and ignore "domains".
    domains: list[dict] = []
    patterns: list[dict] = []
    if lists is None:
        from response import traffic_lists as tl
        lists = await tl.live_rows(db)
    if lists:
        from response import traffic_lists as tl
        comp = tl.compile_for_agent(lists, agent_name, group, entries)
        entries, domains, patterns = comp["entries"], comp["domains"], comp["patterns"]
    out = {"agent_name": agent_name, "entries": entries, "software": sw, "hash": list_hash(entries, sw, domains, patterns),
           "protect": _protect_hosts(), "generated_at": datetime.now(timezone.utc).isoformat()}
    if domains:
        out["domains"] = domains
    if patterns:
        out["patterns"] = patterns
    return out


# ── agent state ──────────────────────────────────────────────────────────
async def _state_row(db, agent_name: str) -> IpBlockAgentState:
    st = (await db.execute(select(IpBlockAgentState).where(
        IpBlockAgentState.agent_name == agent_name))).scalars().first()
    if not st:
        st = IpBlockAgentState(agent_name=agent_name, warnings=[], detail={}, skipped=[], software={})
        db.add(st)
    return st


def _apply_report(st: IpBlockAgentState, rep: dict) -> None:
    now = datetime.now(timezone.utc)
    st.reported_at = now
    if "hash" in rep:
        if rep.get("hash") != st.applied_hash or not st.applied_at:
            st.applied_at = now
        st.applied_hash = rep.get("hash")
    for k in ("backend", "rules", "error"):
        if k in rep:
            setattr(st, k, rep.get(k))
    if "enforced" in rep:
        st.enforced = bool(rep.get("enforced"))
    if "warnings" in rep:
        st.warnings = list(rep.get("warnings") or [])[:20]
    if isinstance(rep.get("detail"), dict):
        st.detail = rep["detail"]
    if "skipped" in rep:
        st.skipped = list(rep.get("skipped") or [])[:100]
    if isinstance(rep.get("software"), dict):
        st.software = rep["software"]
    if isinstance(rep.get("domains"), dict):                 # v9.28.0: {domain: {"addresses": [...], "error"}}
        st.domains = {str(k)[:255]: v for k, v in list(rep["domains"].items())[:3000]}


async def record_report(agent_name: str, rep: dict) -> Optional[str]:
    """Store what an agent says it enforces (from `ip_block_request` or a reply).
    Returns the agent's applied hash."""
    from db.db import get_async_session
    async with get_async_session() as db:
        st = await _state_row(db, agent_name)
        _apply_report(st, rep)
        await db.commit()
        return st.applied_hash


async def push_agent(agent_name: str) -> dict:
    """Send one agent its effective list and record its answer."""
    return (await push_many([agent_name]))[0]


async def push_many(names: Optional[Iterable[str]] = None, timeout: float = PUSH_TIMEOUT) -> list[dict]:
    """Send every named agent (None = every enrolled agent) its effective list as
    the `ip_block` command over ONE broker connection, wait up to `timeout`
    seconds for the replies and record what each agent says it enforces."""
    import uuid
    from db.db import get_async_session
    from utils.mqtt_utils import make_client, command_topic, consume_disconnect, TOPIC_RESPONSE

    from response import software_block as sb
    async with get_async_session() as db:
        agents = await agent_index(db)
        rows = await active_rows(db)
        software = await sb.live_rules(db)
        if names is None:
            names = [a["agent_name"] for a in agents]
        names = sorted(set(names))
        pending: dict[str, tuple[str, dict]] = {}
        now = datetime.now(timezone.utc)
        for n in names:
            eff = await effective_list(db, n, rows=rows, agents=agents, software=software)
            pending[str(uuid.uuid4())] = (n, eff)
            st = await _state_row(db, n)
            st.list_hash = eff["hash"]
            st.pushed_at = now
        await db.commit()
    if not pending:
        return []

    replies: dict[str, dict] = {}
    error = None
    client = make_client()
    try:
        async with client:
            await client.subscribe(f"{TOPIC_RESPONSE}/+", qos=1)       # before publishing: no reply is missed
            for rid, (n, eff) in pending.items():
                await client.publish(command_topic(n), qos=1, payload=json.dumps(
                    {"command": "ip_block", "args": eff, "request_id": rid}))

            async def _collect():
                async for m in client.messages:
                    try:
                        data = json.loads(m.payload.decode())
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        continue
                    rid = data.get("request_id") if isinstance(data, dict) else None
                    if rid in pending and rid not in replies:
                        replies[rid] = data
                        if len(replies) == len(pending):
                            return
            try:
                await asyncio.wait_for(_collect(), timeout=timeout)
            except asyncio.TimeoutError:
                pass
    except Exception as e:                                            # noqa: BLE001  broker unreachable
        error = f"MQTT broker not reachable: {e}"
    finally:
        consume_disconnect(client)

    out = []
    for rid, (n, eff) in pending.items():
        res = (replies.get(rid) or {}).get("result")
        if isinstance(res, dict):
            if "unsupported command" in str(res.get("error") or ""):
                # a pre-8.8 agent answered: it has no ip_block / software_block enforcer
                res = {**res, "error": "this agent is older than v8.8 and cannot block — rebuild the agent "
                                       "(build-and-install.ps1 / build-linux.sh) and redeploy it, then Re-send"}
            await record_report(n, res)
            out.append({"agent_name": n, "delivered": True, "entries": len(eff["entries"]), "result": res})
        else:
            out.append({"agent_name": n, "delivered": False, "entries": len(eff["entries"]),
                        "error": error or "no answer (offline, or the agent is older than v8.8)"})
    return out


_tasks: set[asyncio.Task] = set()


def av_fanout(ips: Iterable[str], note: str = "", remove: bool = False) -> int:
    """v9.1: push (or remove) blocked addresses at the antivirus connectors in the background
    (av/service.py — every enabled connector with push_blocks on that can block an IP; each
    connector's result lands in av_push_results and on the Blocking dashboard). Returns how
    many addresses were scheduled."""
    from av import service as av
    n = 0
    for ip in ips or []:
        if ip and av.schedule("ip", str(ip), note or "RADIS blocklist", remove=remove):
            n += 1
    return n


def schedule_push(names: Optional[Iterable[str]] = None) -> None:
    """Fire-and-forget push after a blocklist change (the API answers at once;
    the console shows per-agent enforcement as the replies come in)."""
    names = None if names is None else sorted(set(names))
    if names is not None and not names:
        return

    async def _run():
        try:
            res = await push_many(names)
            ok = sum(1 for r in res if r.get("delivered"))
            print(f"[ip-block] pushed the endpoint blocklist to {ok}/{len(res)} agent(s)")
        except Exception as e:                                        # noqa: BLE001
            print(f"[ip-block] push failed: {e}")
    try:
        t = asyncio.get_running_loop().create_task(_run())
    except RuntimeError:
        return
    _tasks.add(t)
    t.add_done_callback(_tasks.discard)


async def handle_request(agent_name: str, event: dict) -> None:
    """Ingest bot: the agent (re)connected or checks in with the hash it enforces
    plus its firewall state; send the list when it is out of date."""
    from db.db import get_async_session
    try:
        rep = {k: event.get(k) for k in ("hash", "backend", "enforced", "rules", "error", "warnings",
                                         "detail", "skipped", "software", "domains") if k in event}
        await record_report(agent_name, rep)
        async with get_async_session() as db:
            eff = await effective_list(db, agent_name)
        if event.get("hash") != eff["hash"]:
            await push_agent(agent_name)
    except Exception as e:                                            # noqa: BLE001
        print(f"[ip-block] could not answer {agent_name}: {e}")


# ── enforcement + attempts for the console ───────────────────────────────
async def states(db) -> dict[str, IpBlockAgentState]:
    return {s.agent_name: s for s in (await db.execute(select(IpBlockAgentState))).scalars().all()}


def agent_status_for(agent: dict, st: Optional[IpBlockAgentState], current_hash: str,
                     entry: Optional[str] = None, direction: Optional[str] = None) -> dict:
    """One agent's enforcement of the current list (or of one entry)."""
    base = {"agent_name": agent["agent_name"], "host_name": agent.get("host_name"), "os": agent.get("os"),
            "group": agent.get("group"), "online": agent.get("online"),
            "backend": st.backend if st else None, "error": st.error if st else None,
            "applied_at": st.applied_at.isoformat() if st and st.applied_at else None,
            "reported_at": st.reported_at.isoformat() if st and st.reported_at else None,
            "rules": st.rules if st else None, "warnings": (st.warnings or []) if st else []}
    if entry is not None:
        skipped = next((s for s in ((st.skipped or []) if st else []) if s.get("ip") == entry), None)
        if skipped:
            return {**base, "status": "skipped", "note": skipped.get("reason")}
    if not st or not st.reported_at:
        return {**base, "status": "pending" if agent.get("online") else "offline",
                "note": ("no enforcement report yet — the agent needs v8.8 (rebuild and redeploy)"
                         if agent.get("online") else "applies when the agent reconnects")}
    in_sync = st.applied_hash == current_hash
    if st.error:
        return {**base, "status": "error", "note": st.error, "in_sync": in_sync}
    if not in_sync:
        return {**base, "status": "pending" if agent.get("online") else "offline", "in_sync": False,
                "note": "the agent has not confirmed the latest list yet" if agent.get("online")
                        else "applies when the agent reconnects"}
    out = {**base, "status": "enforced" if st.enforced is not False else "error", "in_sync": True}
    if entry is not None:
        d = (st.detail or {}).get(entry) or {}
        want = directions_of(direction)
        got = {k for k in ("inbound", "outbound") if d.get(k)}
        out["inbound"] = bool(d.get("inbound"))
        out["outbound"] = bool(d.get("outbound"))
        if d and not want <= got:
            out.update(status="partial", note="rule missing for " + ", ".join(sorted(want - got)))
        elif not d and out["status"] == "enforced":
            out.update(status="pending", note="the agent's report does not list this entry yet")
    if out["status"] == "error" and not out.get("note"):
        out["note"] = "the agent reported its firewall is not enforcing"
    return out


async def enforcement_for_row(db, row, agents: Optional[list[dict]] = None,
                              st_map: Optional[dict] = None, rows: Optional[list] = None) -> list[dict]:
    """Per-agent enforcement of one blocklist row (only agents in its scope)."""
    from response import software_block as sb
    agents = agents if agents is not None else await agent_index(db)
    st_map = st_map if st_map is not None else await states(db)
    rows = rows if rows is not None else await active_rows(db)
    software = await sb.live_rules(db)
    out = []
    for a in agents:
        if not row_applies(row, a["agent_name"], a["group"]):
            continue
        eff = await effective_list(db, a["agent_name"], rows=rows, agents=agents, software=software)
        out.append(agent_status_for(a, st_map.get(a["agent_name"]), eff["hash"], row.ip, row_direction(row)))
    return out


def summarize(enf: list[dict]) -> dict:
    s = {"targeted": len(enf), "enforced": 0, "pending": 0, "offline": 0, "error": 0, "partial": 0, "skipped": 0}
    for e in enf:
        s[e["status"]] = s.get(e["status"], 0) + 1
    return s


async def attempts(db, entry: str, since: datetime, agent_name: Optional[str] = None,
                   bucket_minutes: Optional[int] = None) -> dict:
    """Dropped attempts the agents reported for one blocklist entry: timeline per
    direction, by agent, by agent → process, and the latest rows."""
    span = datetime.now(timezone.utc) - since
    if bucket_minutes is None:
        bucket_minutes = 5 if span <= timedelta(hours=6) else 60 if span <= timedelta(days=3) else 360
    cond = [IpBlockEvents.block_ip == entry, IpBlockEvents.timestamp >= since]
    if agent_name:
        cond.append(IpBlockEvents.agent_name == agent_name)
    rows = (await db.execute(select(IpBlockEvents).where(*cond)
                             .order_by(IpBlockEvents.timestamp.desc()).limit(5000))).scalars().all()
    timeline: dict[str, dict] = {}
    by_agent: dict[str, dict] = {}
    by_proc: dict[tuple, dict] = {}
    step = bucket_minutes * 60
    for r in rows:
        ts = r.timestamp
        if ts is None:
            continue
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        b = datetime.fromtimestamp(int(ts.timestamp()) // step * step, timezone.utc).isoformat()
        t = timeline.setdefault(b, {"t": b, "inbound": 0, "outbound": 0})
        d = r.direction if r.direction in ("inbound", "outbound") else "outbound"
        n = int(r.attempts or 1)
        t[d] += n
        a = by_agent.setdefault(r.agent_name, {"agent_name": r.agent_name, "inbound": 0, "outbound": 0,
                                               "last": None})
        a[d] += n
        a["last"] = max(a["last"] or ts.isoformat(), ts.isoformat())
        key = (r.agent_name, r.process_name or "", d)
        p = by_proc.setdefault(key, {"agent_name": r.agent_name, "process_name": r.process_name or None,
                                     "process_executable": r.process_executable, "user_name": r.user_name,
                                     "direction": d, "attempts": 0, "ports": set(), "remote_ips": set(),
                                     "last": None})
        p["attempts"] += n
        if (r.remote_port if d == "outbound" else r.local_port):
            p["ports"].add(int(r.remote_port if d == "outbound" else r.local_port))
        if r.remote_ip:
            p["remote_ips"].add(r.remote_ip)
        p["last"] = max(p["last"] or ts.isoformat(), ts.isoformat())
    procs = sorted(by_proc.values(), key=lambda x: -x["attempts"])
    for p in procs:
        p["ports"] = sorted(p["ports"])[:10]
        p["remote_ips"] = sorted(p["remote_ips"])[:10]
    return {
        "bucket_minutes": bucket_minutes,
        "total": {"inbound": sum(t["inbound"] for t in timeline.values()),
                  "outbound": sum(t["outbound"] for t in timeline.values())},
        "timeline": sorted(timeline.values(), key=lambda t: t["t"]),
        "by_agent": sorted(by_agent.values(), key=lambda x: -(x["inbound"] + x["outbound"])),
        "by_process": procs[:50],
        "recent": [{"timestamp": r.timestamp.isoformat() if r.timestamp else None, "agent_name": r.agent_name,
                    "direction": r.direction, "remote_ip": r.remote_ip, "remote_port": r.remote_port,
                    "local_port": r.local_port, "protocol": r.protocol, "attempts": r.attempts,
                    "process_name": r.process_name, "process_executable": r.process_executable,
                    "process_pid": r.process_pid, "user_name": r.user_name} for r in rows[:30]],
    }


async def attempts_count(db, since: datetime) -> dict[str, int]:
    """{blocklist entry: dropped attempts since} for the blocklist table."""
    rows = (await db.execute(select(IpBlockEvents.block_ip, func.coalesce(func.sum(IpBlockEvents.attempts), 0))
                             .where(IpBlockEvents.timestamp >= since)
                             .group_by(IpBlockEvents.block_ip))).all()
    return {ip: int(n) for ip, n in rows if ip}
