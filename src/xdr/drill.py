"""
xdr/drill.py — v9.3 drill-downs on a port, a subnet and a desktop (agent).

Everything here reads stored telemetry only — endpoint `network_events`, firewall
`firewall_events`, `auth_events`, `process_events`, `security_alerts`, the agents
table — plus, for a desktop, what the agent answers live (`process_list`,
`software_list`, agent/collectors/desktop_inventory.py). Nothing is estimated: a
field the telemetry does not carry is left out and the console says which collector
to enable.

Port semantics (the network collector reports `src` = the agent's own end):
  * a row with src_port == P and status LISTEN (or no remote end) → the agent listens on P;
  * src_port == P otherwise → the agent is the server, the remote end (dst) is a client;
  * dst_port == P → the agent is a client connecting to P on dst;
  * firewall rows with dst_port == P → src connected to dst:P (allow / deny verdicts).
"""
from __future__ import annotations

import csv
import io
import ipaddress
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import and_, func, or_, select

from models.agent_model import AgentGroups, Agents
from models.event_model import AuthEvents, NetworkEvents, ProcessEvents
from models.security_alert_model import SecurityAlerts
from models.syslog_model import FirewallEvents
from response import endpoint_block as eb

MAX_ROWS = 20000
DENIED_ACTIONS = {"denied", "blocked", "drop", "deny", "reset"}
DENIED_OUTCOMES = {"denied", "blocked"}
INTERACTIVE_SESSIONS = {None, "", "interactive", "remote_interactive", "cached_interactive", "unlock", "2", "10", "11", "7"}
LOGIN_ACTIONS = ("login", "ssh_accepted")
SERVICE_ACCOUNTS = {"system", "local service", "network service", "anonymous logon", "font driver host", "window manager"}

WELL_KNOWN = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 67: "dhcp", 69: "tftp", 80: "http",
    88: "kerberos", 110: "pop3", 123: "ntp", 135: "msrpc", 137: "netbios-ns", 138: "netbios-dgm", 139: "netbios-ssn",
    143: "imap", 161: "snmp", 389: "ldap", 443: "https", 445: "smb", 465: "smtps", 514: "syslog", 587: "submission",
    636: "ldaps", 993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle", 1883: "mqtt", 2049: "nfs", 3268: "ldap-gc",
    3306: "mysql", 3389: "rdp", 4444: "metasploit (suspicious)", 5432: "postgresql", 5900: "vnc", 5985: "winrm",
    5986: "winrm-https", 6379: "redis", 7001: "weblogic", 7002: "weblogic-ssl", 8080: "http-alt", 8443: "https-alt",
    8883: "mqtt-tls", 9200: "elasticsearch", 11211: "memcached", 27017: "mongodb",
}


def service_name(port: Optional[int]) -> Optional[str]:
    return WELL_KNOWN.get(int(port)) if port else None


def _iso(ts) -> Optional[str]:
    return ts.isoformat() if ts else None


def _since(hours: int) -> datetime:
    return datetime.now(timezone.utc) - timedelta(hours=hours)


def _step(hours: int) -> int:
    """Timeline bucket in seconds for a window."""
    return 300 if hours <= 6 else 900 if hours <= 24 else 3600 if hours <= 168 else 6 * 3600


def _bucket(timeline: dict, step: int, ts, **inc) -> None:
    if not ts:
        return
    k = int(ts.timestamp()) // step * step
    t = timeline.setdefault(k, {"t": datetime.fromtimestamp(k, timezone.utc).isoformat(), "connections": 0, "denied": 0})
    for key, n in inc.items():
        t[key] = t.get(key, 0) + n


def _denied(action: Optional[str], outcome: Optional[str] = None) -> bool:
    return (action or "").lower() in DENIED_ACTIONS or (outcome or "").lower() in DENIED_OUTCOMES


def _addr(v: Optional[str]):
    try:
        return ipaddress.ip_address(str(v).strip()) if v else None
    except ValueError:
        return None


def _valid_ip(v: Optional[str]) -> bool:
    return _addr(v) is not None


def norm_ip(value: str) -> str:
    """One address (IPv4 / IPv6). Raises ValueError."""
    a = _addr(value)
    if a is None:
        raise ValueError(f"'{value}' is not an IP address")
    return str(a)


def norm_port(value) -> int:
    try:
        p = int(str(value).strip())
    except (TypeError, ValueError):
        raise ValueError(f"'{value}' is not a port number")
    if not 1 <= p <= 65535:
        raise ValueError("a port is 1-65535")
    return p


def norm_cidr(value: str) -> ipaddress._BaseNetwork:
    """A subnet such as 10.0.1.0/24 (host bits are cleared). IPv4 /8 or narrower, IPv6 /32 or narrower."""
    v = str(value or "").strip()
    if "/" not in v:
        raise ValueError("give a subnet in CIDR form, e.g. 10.0.1.0/24")
    try:
        net = ipaddress.ip_network(v, strict=False)
    except ValueError:
        raise ValueError(f"'{value}' is not a subnet (CIDR such as 10.0.1.0/24)")
    if net.version == 4 and net.prefixlen < 8:
        raise ValueError("an IPv4 subnet drill-down must be /8 or narrower")
    if net.version == 6 and net.prefixlen < 32:
        raise ValueError("an IPv6 subnet drill-down must be /32 or narrower")
    return net


def subnet_of(ip: str, prefix: int = 24) -> Optional[str]:
    """The /24 (IPv4) or /64 (IPv6) an address lives in — the 'in subnet' link."""
    a = _addr(ip)
    if a is None:
        return None
    p = prefix if a.version == 4 else 64
    return str(ipaddress.ip_network(f"{a}/{p}", strict=False))


# ── who is who ───────────────────────────────────────────────────────────
async def agent_table(db) -> list[dict]:
    """Every agent with its addresses, group and online state."""
    groups = {g.id: g.group_name for g in (await db.execute(select(AgentGroups))).scalars().all()}
    out = []
    for a in (await db.execute(select(Agents).order_by(Agents.agent_name))).scalars().all():
        ips = sorted({i for i in ([a.main_ip] + list(a.all_ips or [])) if i and _valid_ip(i)
                      and not _addr(i).is_loopback and not _addr(i).is_link_local})
        out.append({"agent_name": a.agent_name, "host_name": a.host_name, "main_ip": a.main_ip, "ips": ips,
                    "os": a.os, "release": a.release, "os_version": a.version, "arch": a.machine_architecture,
                    "status": a.status, "online": bool(a.is_active) and (a.status or "") in eb.ONLINE_STATUSES,
                    "agent_version": a.agent_version, "group": groups.get(a.group_id), "group_id": a.group_id,
                    "last_seen": _iso(a.last_seen_at), "created_at": _iso(a.created_at),
                    "mac_address": a.mac_address, "decommission": a.decommission})
    return out


def ip_index(agents: list[dict]) -> dict[str, dict]:
    """address → the agent that owns it (first by name when two report the same private IP)."""
    idx: dict[str, dict] = {}
    for a in agents:
        for ip in a["ips"]:
            idx.setdefault(ip, a)
    return idx


def _who(a: Optional[dict]) -> Optional[dict]:
    return {"agent_name": a["agent_name"], "host_name": a["host_name"], "online": a["online"]} if a else None


async def agents_at_ip(db, ip: str) -> list[dict]:
    """The agents whose main / reported addresses include `ip` (machine name for an IP drill-down)."""
    return [{k: a[k] for k in ("agent_name", "host_name", "os", "release", "status", "online", "group", "main_ip", "last_seen")}
            for a in await agent_table(db) if ip in a["ips"]]


# ── alerts that mention something ────────────────────────────────────────
async def _alerts(db, since, *, agents: Optional[set] = None, like: Optional[list[str]] = None, limit: int = 2000):
    cond = [SecurityAlerts.last_seen >= since]
    ors = []
    if agents:
        ors.append(SecurityAlerts.agent_name.in_(sorted(agents)))
    for s in like or []:
        ors += [SecurityAlerts.entity.ilike(f"%{s}%"), SecurityAlerts.detail.ilike(f"%{s}%")]
    if ors:
        cond.append(or_(*ors))
    return (await db.execute(select(SecurityAlerts).where(*cond).order_by(SecurityAlerts.last_seen.desc()).limit(limit))).scalars().all()


def alert_json(a) -> dict:
    return {"id": a.id, "rule_id": a.rule_id, "category": a.category, "severity": a.severity, "agent_name": a.agent_name,
            "agent_ip": a.agent_ip, "entity": a.entity, "detail": a.detail, "event_count": a.event_count,
            "status": a.status, "technique": a.technique, "first_seen": _iso(a.first_seen), "last_seen": _iso(a.last_seen)}


# ═══════════════════════════════════════════════════════════════════════════
# Port
# ═══════════════════════════════════════════════════════════════════════════
def port_commands(port: int, transports: set[str], ip: Optional[str] = None) -> list[dict]:
    """Copy-paste host firewall commands for a port (for agents whose enforcer has no port rules).
    ASCII only; each block names the shell it runs in."""
    protos = sorted(t for t in (transports or {"tcp"}) if t in ("tcp", "udp")) or ["tcp"]
    win_in, win_out, win_undo, lin_in, lin_out, lin_undo = [], [], [], [], [], []
    for p in protos:
        P = p.upper()
        name_in, name_out = f"RADIS block {P} {port} in", f"RADIS block {P} {port} out"
        win_in.append(f'New-NetFirewallRule -DisplayName "{name_in}" -Direction Inbound -Protocol {P} -LocalPort {port} -Action Block')
        remote = f" -RemoteAddress {ip}" if ip else ""
        win_out.append(f'New-NetFirewallRule -DisplayName "{name_out}" -Direction Outbound -Protocol {P} -RemotePort {port}{remote} -Action Block')
        win_undo.append(f'Remove-NetFirewallRule -DisplayName "{name_in}","{name_out}" -ErrorAction SilentlyContinue')
        fam = "ip6tables" if ip and ":" in ip else "iptables"
        dst = f" -d {ip}" if ip else ""
        lin_in.append(f"{fam} -I INPUT -p {p} --dport {port} -j DROP")
        lin_out.append(f"{fam} -I OUTPUT -p {p}{dst} --dport {port} -j DROP")
        lin_undo.append(f"{fam} -D INPUT -p {p} --dport {port} -j DROP; {fam} -D OUTPUT -p {p}{dst} --dport {port} -j DROP")
    return [
        {"os": "windows", "shell": "Windows - PowerShell (Run as Administrator)", "inbound": "\n".join(win_in),
         "outbound": "\n".join(win_out), "undo": "\n".join(win_undo),
         "note": "Windows Firewall must be on for these rules to apply."},
        {"os": "linux", "shell": "Linux - bash as root", "inbound": "\n".join(lin_in), "outbound": "\n".join(lin_out),
         "undo": "\n".join(lin_undo),
         "note": "Takes effect at once and is lost at reboot; to keep it, save with 'service iptables save' (RHEL 6/7 iptables-services) "
                 "or add the same rule to firewalld / nftables."},
        {"os": "macos", "shell": "macOS", "inbound": "", "outbound": "", "undo": "", "note": "macOS is not supported by RADIS-Agents."},
    ]


PORT_BLOCK_UNSUPPORTED = ("Endpoint port blocking is not supported: the agents' firewall enforcer (ip_block) installs rules for "
                          "addresses only, not ports. Supported instead: block the source addresses that connect to this port "
                          "(inbound on the listening agents), block the listening program as software (network and/or running), "
                          "or apply the host firewall commands below on the machine.")


async def port_drill(db, port: int, ip: Optional[str], hours: int) -> dict:
    """See the module docstring for the semantics; `ip` narrows to one host's port."""
    since = _since(hours)
    agents = await agent_table(db)
    by_ip = ip_index(agents)
    by_name = {a["agent_name"]: a for a in agents}
    host_agents = sorted({a["agent_name"] for a in agents if ip and ip in a["ips"]})

    NE = NetworkEvents
    if ip:
        ors = [and_(NE.network_dst_ip == ip, NE.network_dst_port == port),
               and_(NE.network_src_ip == ip, NE.network_src_port == port)]
        if host_agents:
            ors.append(and_(NE.agent_name.in_(host_agents), NE.network_src_port == port))
        pcond = or_(*ors)
    else:
        pcond = or_(NE.network_dst_port == port, NE.network_src_port == port)
    rows = (await db.execute(
        select(NE.agent_name, NE.network_src_ip, NE.network_src_port, NE.network_dst_ip, NE.network_dst_port,
               NE.network_connection_status, NE.network_transport, NE.process_name, NE.process_executable,
               NE.process_user, NE.process_pid, NE.network_bytes_sent, NE.network_bytes_recv, NE.action, NE.outcome,
               NE.timestamp)
        .where(NE.timestamp >= since, pcond).order_by(NE.timestamp.desc()).limit(MAX_ROWS))).all()

    fcond = [FirewallEvents.timestamp >= since, FirewallEvents.dst_port == port]
    if ip:
        fcond.append(FirewallEvents.dst_ip == ip)
    fw = (await db.execute(
        select(FirewallEvents.src_ip, FirewallEvents.dst_ip, FirewallEvents.action, FirewallEvents.protocol,
               FirewallEvents.bytes_sent, FirewallEvents.bytes_recv, FirewallEvents.device_name, FirewallEvents.source_ip,
               FirewallEvents.timestamp, FirewallEvents.rule)
        .where(*fcond).order_by(FirewallEvents.timestamp.desc()).limit(MAX_ROWS))).all()

    step = _step(hours)
    timeline: dict[int, dict] = {}
    listeners: dict[tuple, dict] = {}
    conns: dict[tuple, dict] = {}
    transports: set[str] = set()
    server_agents: dict[str, dict] = {}
    pending_dest: dict[tuple, str] = {}           # client-side conn key → the server process seen by the other end
    tot = {"connections": 0, "denied": 0, "bytes": 0}

    def conn(key, base):
        c = conns.get(key)
        if c is None:
            c = conns[key] = {**base, "connections": 0, "denied": 0, "bytes": 0, "first_seen": None, "last_seen": None}
        return c

    def touch(c, ts, n_bytes, denied):
        c["connections"] += 1
        c["bytes"] += n_bytes
        c["denied"] += 1 if denied else 0
        if ts and (c["last_seen"] is None or ts > c["last_seen"]):
            c["last_seen"] = ts
        if ts and (c["first_seen"] is None or ts < c["first_seen"]):
            c["first_seen"] = ts

    # one TCP connection between two agents is reported by both ends: count it once, from the client
    # side (it knows the client process), and take the server's process from the other end's row
    client_side = {(r[1], r[2], r[3]): (r[0], r[7], r[1]) for r in rows
                   if r[4] == port and r[2] != port and r[1] and r[2]}
    for (agent, src, sport, dst, dport, status, transport, pname, pexe, puser, ppid, bs, br, action, outcome, ts) in rows:
        if transport:
            transports.add(transport.lower())
        st = (status or "").upper()
        no_remote = (not dst) or dst in ("0.0.0.0", "::", "*") or not dport
        if sport == port and (st == "LISTEN" or (no_remote and st in ("", "NONE"))):
            k = (agent, pname, pexe, puser, src, (transport or "").lower())
            l = listeners.get(k)
            if l is None:
                a = by_name.get(agent)
                l = listeners[k] = {"agent_name": agent, "host_name": a["host_name"] if a else None,
                                    "online": a["online"] if a else None, "process_name": pname, "process_executable": pexe,
                                    "user": puser, "pid": ppid, "local_ip": src, "transport": (transport or "").lower() or None,
                                    "events": 0, "first_seen": ts, "last_seen": ts, "inferred": False}
            l["events"] += 1
            if ts and ts > l["last_seen"]:
                l["last_seen"], l["pid"] = ts, ppid or l["pid"]
            if ts and ts < l["first_seen"]:
                l["first_seen"] = ts
            continue
        n_bytes = int(bs or 0) + int(br or 0)
        denied = _denied(action, outcome)
        if sport == port:
            # this agent accepted a connection on its port: the remote end is the client
            server_agents.setdefault(agent, {"agent_name": agent, "process_name": pname, "process_executable": pexe,
                                             "user": puser, "pid": ppid, "local_ip": src, "ts": ts})
            twin = client_side.get((dst, dport, src))
            if twin:
                ck = ("agent", twin[2] or twin[0], twin[0], twin[1], src)
                if ck in conns and not conns[ck]["dest_process"]:
                    conns[ck]["dest_process"] = pname
                    conns[ck]["seen_by"] += f" and agent {agent}"
                pending_dest[ck] = pname
                continue
            client = by_ip.get(dst)
            c = conn(("agent", dst, agent, None, pname), {
                "source_ip": dst, "source_agent": _who(client), "source_process": None,
                "dest_ip": src, "dest_agent": _who(by_name.get(agent)), "dest_process": pname,
                "seen_by": f"agent {agent}", "origin": "agent", "transport": (transport or "").lower() or None})
        else:
            # this agent connected to port on dst
            c = conn(("agent", src or agent, agent, pname, dst), {
                "source_ip": src, "source_agent": _who(by_name.get(agent)), "source_process": pname,
                "source_user": puser, "dest_ip": dst, "dest_agent": _who(by_ip.get(dst)), "dest_process": None,
                "seen_by": f"agent {agent}", "origin": "agent", "transport": (transport or "").lower() or None})
        touch(c, ts, n_bytes, denied)
        tot["connections"] += 1; tot["bytes"] += n_bytes; tot["denied"] += 1 if denied else 0
        _bucket(timeline, step, ts, connections=1, denied=1 if denied else 0)

    for ck, server_proc in pending_dest.items():
        if ck in conns and not conns[ck]["dest_process"]:
            conns[ck]["dest_process"] = server_proc
            conns[ck]["seen_by"] += " and the server agent"
    for (src, dst, action, proto, bs, br, dev, dev_ip, ts, rule) in fw:
        if proto:
            transports.add(proto.lower())
        n_bytes = int(bs or 0) + int(br or 0)
        denied = (action or "").lower() in ("deny", "drop", "reset", "block")
        c = conn(("fw", src, dst, dev or dev_ip), {
            "source_ip": src, "source_agent": _who(by_ip.get(src)), "source_process": None,
            "dest_ip": dst, "dest_agent": _who(by_ip.get(dst)), "dest_process": None,
            "seen_by": f"firewall {dev or dev_ip}", "origin": "firewall", "transport": (proto or "").lower() or None})
        touch(c, ts, n_bytes, denied)
        tot["connections"] += 1; tot["bytes"] += n_bytes; tot["denied"] += 1 if denied else 0
        _bucket(timeline, step, ts, connections=1, denied=1 if denied else 0)

    out_listeners = sorted(({**l, "first_seen": _iso(l["first_seen"]), "last_seen": _iso(l["last_seen"])} for l in listeners.values()),
                           key=lambda x: x["last_seen"] or "", reverse=True)
    listening = {l["agent_name"] for l in out_listeners}
    for name, s in server_agents.items():            # accepted connections without a LISTEN row: say so
        if name not in listening:
            a = by_name.get(name)
            out_listeners.append({"agent_name": name, "host_name": a["host_name"] if a else None,
                                  "online": a["online"] if a else None, "process_name": s["process_name"],
                                  "process_executable": s["process_executable"], "user": s["user"], "pid": s["pid"],
                                  "local_ip": s["local_ip"], "transport": None, "events": 0, "first_seen": None,
                                  "last_seen": _iso(s["ts"]), "inferred": True})
    connections = sorted(({**c, "first_seen": _iso(c["first_seen"]), "last_seen": _iso(c["last_seen"])} for c in conns.values()),
                         key=lambda x: (-x["connections"], x["source_ip"] or ""))
    sources = sorted({c["source_ip"] for c in connections if c["source_ip"] and _valid_ip(c["source_ip"])})
    client_agents = sorted({c["source_agent"]["agent_name"] for c in connections if c["source_agent"]})

    # alerts that mention the port (":7001", "port 7001") — and the host when one is given
    rx = re.compile(r"(?:(?<=:)|(?<=port )|(?<=port=)|(?<=dport ))" + str(port) + r"(?!\d)", re.I)
    cand = await _alerts(db, since, like=[str(port)], limit=1000)
    alerts = [alert_json(a) for a in cand if rx.search(f"{a.entity or ''} {a.detail or ''}")
              and (not ip or ip in f"{a.entity or ''} {a.detail or ''}" or a.agent_name in host_agents)][:100]

    host = None
    if ip:
        owners = [by_name[n] for n in host_agents]
        host = {"ip": ip, "agents": [_who(a) for a in owners], "subnet": subnet_of(ip),
                "private": bool(_addr(ip) and _addr(ip).is_private)}
    return {
        "port": port, "ip": ip, "hours": hours, "service": service_name(port), "host": host,
        "transports": sorted(transports),
        "totals": {**tot, "sources": len(sources), "listeners": len(out_listeners), "client_agents": len(client_agents),
                   "events_scanned": len(rows) + len(fw)},
        "listeners": out_listeners[:200], "connections": connections[:500], "sources": sources[:500],
        "timeline": [timeline[k] for k in sorted(timeline)], "bucket_seconds": step,
        "alerts": alerts,
        "block": {"endpoint_port_block": {"supported": False, "reason": PORT_BLOCK_UNSUPPORTED},
                  "listener_agents": sorted(listening | set(server_agents)),
                  "source_ips": [s for s in sources if s not in by_ip][:500],
                  "commands": port_commands(port, transports, ip)},
    }


# ═══════════════════════════════════════════════════════════════════════════
# Subnet
# ═══════════════════════════════════════════════════════════════════════════
def _like_prefix(net) -> Optional[str]:
    """A safe LIKE prefix that every address of an IPv4 subnet starts with ('10.0.1.' for /24)."""
    if net.version != 4:
        return None
    octets = net.prefixlen // 8
    if octets == 0:
        return None
    parts = str(net.network_address).split(".")[:octets]
    return ".".join(parts) + ("." if octets < 4 else "")


async def subnet_drill(db, net, hours: int) -> dict:
    """Hosts, traffic, talkers, ports, alerts, geo and blocklist state for one subnet."""
    from xdr.geo import locate_many, is_public
    since = _since(hours)
    agents = await agent_table(db)
    by_ip = ip_index(agents)

    def inside(v) -> bool:
        a = _addr(v)
        return a is not None and a.version == net.version and a in net

    NE = NetworkEvents
    pre = _like_prefix(net)
    ncond = [NE.timestamp >= since]
    fcond = [FirewallEvents.timestamp >= since]
    if pre:
        ncond.append(or_(NE.network_src_ip.like(pre + "%"), NE.network_dst_ip.like(pre + "%")))
        fcond.append(or_(FirewallEvents.src_ip.like(pre + "%"), FirewallEvents.dst_ip.like(pre + "%")))
    inside_agents = {a["agent_name"] for a in agents if any(inside(i) for i in a["ips"])}
    if inside_agents and not pre:
        ncond.append(or_(NE.agent_name.in_(sorted(inside_agents)), NE.network_dst_ip.is_not(None)))
    rows = (await db.execute(
        select(NE.agent_name, NE.network_src_ip, NE.network_src_port, NE.network_dst_ip, NE.network_dst_port,
               NE.network_direction, NE.network_connection_status, NE.network_transport, NE.process_name,
               NE.network_bytes_sent, NE.network_bytes_recv, NE.action, NE.outcome, NE.timestamp)
        .where(*ncond).order_by(NE.timestamp.desc()).limit(MAX_ROWS * 2))).all()
    fw = (await db.execute(
        select(FirewallEvents.src_ip, FirewallEvents.src_port, FirewallEvents.dst_ip, FirewallEvents.dst_port,
               FirewallEvents.action, FirewallEvents.protocol, FirewallEvents.bytes_sent, FirewallEvents.bytes_recv,
               FirewallEvents.device_name, FirewallEvents.source_ip, FirewallEvents.timestamp)
        .where(*fcond).order_by(FirewallEvents.timestamp.desc()).limit(MAX_ROWS))).all()

    step = _step(hours)
    timeline: dict[int, dict] = {}
    hosts: dict[str, dict] = {}
    peers: dict[str, dict] = {}
    ports: dict[tuple, dict] = {}
    traffic = {"inbound": 0, "outbound": 0, "internal": 0, "denied": 0, "bytes_in": 0, "bytes_out": 0, "bytes_internal": 0}

    def host(ip_, ts):
        h = hosts.get(ip_)
        if h is None:
            h = hosts[ip_] = {"ip": ip_, "agent": _who(by_ip.get(ip_)), "connections": 0, "bytes": 0, "denied": 0,
                              "inbound": 0, "outbound": 0, "internal": 0, "ports": defaultdict(int),
                              "processes": set(), "peers": set(), "first_seen": ts, "last_seen": ts}
        if ts and (h["last_seen"] is None or ts > h["last_seen"]):
            h["last_seen"] = ts
        if ts and (h["first_seen"] is None or ts < h["first_seen"]):
            h["first_seen"] = ts
        return h

    def account(frm, to, rport, proto, n_bytes, denied, ts, process=None):
        fi, ti = inside(frm), inside(to)
        if not fi and not ti:
            return
        kind = "internal" if fi and ti else "outbound" if fi else "inbound"
        traffic[kind] += 1
        traffic["bytes_" + ("internal" if kind == "internal" else "in" if kind == "inbound" else "out")] += n_bytes
        traffic["denied"] += 1 if denied else 0
        for me, other in ((frm, to), (to, frm)):
            if not inside(me):
                continue
            h = host(me, ts)
            h["connections"] += 1; h["bytes"] += n_bytes; h["denied"] += 1 if denied else 0
            h[kind] += 1
            if other:
                h["peers"].add(other)
            if rport and me == to:
                h["ports"][int(rport)] += 1
            if process and me == frm:
                h["processes"].add(process)
        outside = to if fi and not ti else frm if ti and not fi else None
        if outside:
            p = peers.setdefault(outside, {"ip": outside, "agent": _who(by_ip.get(outside)), "connections": 0, "bytes": 0,
                                           "denied": 0, "inside_hosts": set(), "last_seen": ts})
            p["connections"] += 1; p["bytes"] += n_bytes; p["denied"] += 1 if denied else 0
            p["inside_hosts"].add(frm if fi else to)
            if ts and (p["last_seen"] is None or ts > p["last_seen"]):
                p["last_seen"] = ts
        if rport:
            pk = (int(rport), (proto or "").lower())
            pp = ports.setdefault(pk, {"port": int(rport), "transport": (proto or "").lower() or None,
                                       "service": service_name(rport), "connections": 0, "denied": 0, "hosts": set()})
            pp["connections"] += 1; pp["denied"] += 1 if denied else 0
            pp["hosts"].add(to)
        _bucket(timeline, step, ts, connections=1, denied=1 if denied else 0)

    for (agent, src, sport, dst, dport, direction, status, transport, pname, bs, br, action, outcome, ts) in rows:
        if (status or "").upper() == "LISTEN" or not dst or not dport:
            continue
        n_bytes = int(bs or 0) + int(br or 0)
        denied = _denied(action, outcome)
        if (direction or "").lower() == "inbound":
            account(dst, src, sport, transport, n_bytes, denied, ts)          # remote initiated → local service port
        else:
            account(src, dst, dport, transport, n_bytes, denied, ts, pname)
    for (src, sport, dst, dport, action, proto, bs, br, dev, dev_ip, ts) in fw:
        account(src, dst, dport, proto, int(bs or 0) + int(br or 0), (action or "").lower() in ("deny", "drop", "reset", "block"), ts)

    # every enrolled agent inside the subnet is a host, traffic or not
    for a in agents:
        for i in a["ips"]:
            if inside(i):
                host(i, None)

    out_hosts = []
    for h in hosts.values():
        out_hosts.append({**{k: v for k, v in h.items() if k not in ("ports", "processes", "peers")},
                          "ports": [p for p, _ in sorted(h["ports"].items(), key=lambda kv: -kv[1])[:8]],
                          "processes": sorted(h["processes"])[:10], "peers": len(h["peers"]),
                          "first_seen": _iso(h["first_seen"]), "last_seen": _iso(h["last_seen"])})
    out_hosts.sort(key=lambda x: (x["agent"] is None, -x["connections"], x["ip"]))
    talkers = sorted((h for h in out_hosts if h["connections"]), key=lambda x: (-x["bytes"], -x["connections"]))[:15]
    out_peers = sorted(({**p, "inside_hosts": sorted(p["inside_hosts"])[:10], "last_seen": _iso(p["last_seen"])} for p in peers.values()),
                       key=lambda x: -x["connections"])[:50]
    pub = [p["ip"] for p in out_peers if is_public(p["ip"])]
    is_pub = not net.is_private and not net.is_loopback and not net.is_link_local
    geo_ips = pub + ([h["ip"] for h in out_hosts[:50]] if is_pub else []) + ([str(net.network_address)] if is_pub else [])
    geo = await locate_many(list(dict.fromkeys(geo_ips))) if geo_ips else {}
    for p in out_peers:
        g = geo.get(p["ip"]) or {}
        p["country"], p["city"] = g.get("country"), g.get("city")
    net_geo = None
    if is_pub:
        countries: dict[str, int] = defaultdict(int)
        for h in out_hosts:
            g = geo.get(h["ip"]) or {}
            h["country"], h["city"] = g.get("country"), g.get("city")
            if g.get("country"):
                countries[g["country"]] += 1
        g0 = geo.get(str(net.network_address)) or {}
        net_geo = {"country": g0.get("country"), "city": g0.get("city"),
                   "host_countries": [{"country": c, "hosts": n} for c, n in sorted(countries.items(), key=lambda kv: -kv[1])]}

    # alerts: on agents inside, from an agent address inside, or naming an address inside
    pre_like = [pre] if pre else []
    cand = await _alerts(db, since, agents=inside_agents, like=pre_like, limit=2000)
    ipre = re.compile(r"[0-9a-fA-F:.]{3,}")
    alerts = []
    for a in cand:
        text = f"{a.entity or ''} {a.detail or ''}"
        if a.agent_name in inside_agents or inside(a.agent_ip) or any(inside(t.split(":")[0] if t.count(":") == 1 else t)
                                                                       for t in ipre.findall(text)):
            alerts.append(alert_json(a))
    alerts = alerts[:100]

    # blocklist rows that cover this subnet or sit inside it
    entries = []
    for r in await eb.active_rows(db):
        try:
            rn = ipaddress.ip_network(r.ip, strict=False)
        except ValueError:
            continue
        if rn.version != net.version or not rn.overlaps(net):
            continue
        rel = "same" if rn == net else "covers" if net.subnet_of(rn) else "inside"
        entries.append({"entry": r.ip, "relation": rel, "direction": eb.row_direction(r), "scope_label": eb.scope_label(r),
                        "reason": r.reason, "source": r.source})
    protect = [h for h in eb._protect_hosts() if inside(h)]
    inside_agent_rows = [a for a in agents if a["agent_name"] in inside_agents]
    warnings = []
    if inside_agent_rows:
        warnings.append(f"{len(inside_agent_rows)} enrolled agent(s) live in {net}: a block makes every agent in scope drop "
                        f"their traffic (file shares, RDP/SSH, updates) — scope the block or exclude them.")
    if protect:
        warnings.append(f"The RADIS server address {', '.join(protect)} is inside: agents never block it (protected), "
                        f"but the WAF gateways and site deny lists would.")
    if net.is_private:
        warnings.append("This is a private (internal) range.")
    if any(e["relation"] in ("same", "covers") for e in entries):
        warnings.append("An active blocklist entry already covers this subnet.")
    return {
        "cidr": str(net), "version": net.version, "prefix": net.prefixlen, "hours": hours,
        "private": net.is_private, "public": is_pub, "addresses": net.num_addresses,
        "network": str(net.network_address), "broadcast": str(net.broadcast_address) if net.version == 4 else None,
        "geo": net_geo,
        "totals": {**traffic, "hosts": len(out_hosts), "agents": len(inside_agent_rows),
                   "unknown_hosts": sum(1 for h in out_hosts if not h["agent"]), "events_scanned": len(rows) + len(fw)},
        "hosts": out_hosts[:500], "top_talkers": talkers, "peers": out_peers,
        "top_ports": sorted(({**p, "hosts": len(p["hosts"])} for p in ports.values()), key=lambda x: -x["connections"])[:20],
        "timeline": [timeline[k] for k in sorted(timeline)], "bucket_seconds": step,
        "alerts": alerts,
        "blocklist": entries,
        "block_preview": {"agents_inside": [_who(a) for a in inside_agent_rows], "hosts_seen": len(out_hosts),
                          "addresses": net.num_addresses, "protected_inside": protect, "existing": entries,
                          "warnings": warnings},
    }


# ═══════════════════════════════════════════════════════════════════════════
# Desktops
# ═══════════════════════════════════════════════════════════════════════════
def risk_of(max_sev: Optional[int], n: int) -> dict:
    """Risk of a desktop from its alerts in the last 24 h: the highest alert severity (1-5) decides the level."""
    s = int(max_sev or 0)
    level = "critical" if s >= 5 else "high" if s == 4 else "medium" if s == 3 else "low" if s >= 1 else "none"
    why = f"{n} alert(s) in 24 h, highest severity {s}" if n else "no alert in 24 h"
    return {"level": level, "score": s * 20, "why": why}


def _clean_user(u: Optional[str]) -> Optional[str]:
    if not u:
        return None
    u = str(u).strip()
    base = u.split("\\")[-1].lower()
    if not base or base.endswith("$") or base in SERVICE_ACCOUNTS or re.match(r"^(dwm|umfd)-\d+$", base):
        return None
    return u


async def logged_on_users(db, since, agent: Optional[str] = None) -> dict[str, list[dict]]:
    """{agent: [{user, last_logon, logons, source_ip}]} from successful interactive / SSH logons."""
    A = AuthEvents
    cond = [A.timestamp >= since, A.outcome == "success", A.action.in_(LOGIN_ACTIONS)]
    if agent:
        cond.append(A.agent_name == agent)
    rows = (await db.execute(select(A.agent_name, A.username, A.auth_session_type, func.count(), func.max(A.timestamp),
                                    func.max(A.auth_source_ip))
                             .where(*cond).group_by(A.agent_name, A.username, A.auth_session_type))).all()
    out: dict[str, dict[str, dict]] = defaultdict(dict)
    for ag, user, sess, n, last, src in rows:
        u = _clean_user(user)
        if not u or (sess or None) not in INTERACTIVE_SESSIONS:
            continue
        cur = out[ag].get(u)
        if cur is None or (last and cur["last_logon"] and last > cur["last_logon"]):
            out[ag][u] = {"user": u, "last_logon": last, "logons": int(n) + (cur["logons"] if cur else 0), "source_ip": src,
                          "session": sess}
        else:
            cur["logons"] += int(n)
    return {ag: sorted(({**v, "last_logon": _iso(v["last_logon"])} for v in us.values()),
                       key=lambda x: x["last_logon"] or "", reverse=True) for ag, us in out.items()}


async def desktops(db, hours: int = 24) -> list[dict]:
    """One row per agent: machine name, users, OS, IPs, online, version, alerts / risk, last seen, group."""
    since = _since(hours)
    agents = await agent_table(db)
    al = {a: (int(n), int(m or 0)) for a, n, m in (await db.execute(
        select(SecurityAlerts.agent_name, func.count(), func.max(SecurityAlerts.severity))
        .where(SecurityAlerts.last_seen >= since).group_by(SecurityAlerts.agent_name))).all()}
    users = await logged_on_users(db, since)
    out = []
    for a in agents:
        n, mx = al.get(a["agent_name"], (0, 0))
        out.append({**{k: a[k] for k in ("agent_name", "host_name", "main_ip", "ips", "os", "release", "os_version", "arch",
                                          "status", "online", "agent_version", "group", "last_seen", "decommission")},
                    "users": [u["user"] for u in users.get(a["agent_name"], [])][:10],
                    "alerts_24h": n, "max_severity": mx, "risk": risk_of(mx, n)})
    return out


CSV_COLUMNS = ["agent_name", "host_name", "users", "os", "ips", "online", "status", "agent_version", "alerts_24h",
               "risk", "last_seen", "group"]


def desktops_csv(rows: list[dict]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(CSV_COLUMNS)
    for r in rows:
        w.writerow([r["agent_name"], r["host_name"] or "", "; ".join(r["users"]), " ".join(x for x in (r["os"], r["release"]) if x),
                    " ".join(r["ips"]), "yes" if r["online"] else "no", r["status"] or "", r["agent_version"] or "",
                    r["alerts_24h"], r["risk"]["level"], r["last_seen"] or "", r["group"] or ""])
    return buf.getvalue()


def filter_desktops(rows: list[dict], q: Optional[str], online: Optional[str], os_family: Optional[str],
                    group: Optional[str], risk: Optional[str]) -> list[dict]:
    needle = (q or "").strip().lower()
    out = []
    for r in rows:
        if needle and not any(needle in str(x or "").lower() for x in
                              [r["agent_name"], r["host_name"], r["main_ip"], r["os"], r["group"], *r["ips"], *r["users"]]):
            continue
        if online in ("online", "offline") and r["online"] != (online == "online"):
            continue
        if os_family and os_family not in (r["os"] or "").lower():
            continue
        if group and (r["group"] or "") != group:
            continue
        if risk and r["risk"]["level"] != risk:
            continue
        out.append(r)
    return out


async def desktop_detail(db, agent_name: str, hours: int) -> Optional[dict]:
    """Everything stored about one agent for the desktop drill-down (live parts are separate calls)."""
    from response import actions as ra
    from models.desktop_model import DesktopSoftware, DesktopInventoryState
    from models.compliance_model import PatchInventory, PatchItems
    from response import software_block as sb
    since = _since(hours)
    agents = await agent_table(db)
    me = next((a for a in agents if a["agent_name"] == agent_name), None)
    if not me:
        return None
    by_ip = ip_index(agents)

    al_rows = (await db.execute(select(SecurityAlerts).where(SecurityAlerts.agent_name == agent_name, SecurityAlerts.last_seen >= since)
                                .order_by(SecurityAlerts.last_seen.desc()).limit(200))).scalars().all()
    day = _since(24)
    a24 = [a for a in al_rows if a.last_seen and a.last_seen >= day]
    risk = risk_of(max((a.severity or 0 for a in a24), default=0), len(a24))

    users = (await logged_on_users(db, since, agent_name)).get(agent_name, [])
    A = AuthEvents
    logins = (await db.execute(select(A).where(A.agent_name == agent_name, A.timestamp >= since)
                               .order_by(A.timestamp.desc()).limit(200))).scalars().all()

    processes = await ra.agent_processes(db, agent_name, hours)

    NE = NetworkEvents
    net = (await db.execute(
        select(NE.network_direction, NE.network_src_ip, NE.network_src_port, NE.network_dst_ip, NE.network_dst_port,
               NE.network_connection_status, NE.network_transport, NE.process_name, NE.process_executable, NE.process_user,
               NE.network_bytes_sent, NE.network_bytes_recv, NE.action, NE.outcome, NE.timestamp)
        .where(NE.agent_name == agent_name, NE.timestamp >= since).order_by(NE.timestamp.desc()).limit(MAX_ROWS))).all()
    listening: dict[tuple, dict] = {}
    conns: dict[tuple, dict] = {}
    for (d, src, sport, dst, dport, status, transport, pname, pexe, puser, bs, br, action, outcome, ts) in net:
        if (status or "").upper() == "LISTEN" or ((not dst or dst in ("0.0.0.0", "::")) and sport):
            k = (sport, (transport or "").lower(), pname)
            l = listening.setdefault(k, {"port": sport, "transport": (transport or "").lower() or None, "service": service_name(sport),
                                         "local_ip": src, "process_name": pname, "process_executable": pexe, "user": puser,
                                         "last_seen": ts})
            if ts and ts > l["last_seen"]:
                l["last_seen"] = ts
            continue
        k = (dst, dport, sport if (d or "").lower() == "inbound" else None, pname, (d or "outbound").lower())
        c = conns.get(k)
        if c is None:
            c = conns[k] = {"direction": (d or "outbound").lower(), "local_ip": src, "local_port": sport, "remote_ip": dst,
                            "remote_port": dport, "remote_agent": _who(by_ip.get(dst)), "transport": (transport or "").lower() or None,
                            "process_name": pname, "process_executable": pexe, "user": puser, "connections": 0, "bytes": 0,
                            "denied": 0, "last_seen": ts, "state": status, "service": service_name(dport)}
        c["connections"] += 1
        c["bytes"] += int(bs or 0) + int(br or 0)
        c["denied"] += 1 if _denied(action, outcome) else 0
        if ts and ts > c["last_seen"]:
            c["last_seen"], c["state"] = ts, status

    state = await db.get(DesktopInventoryState, agent_name)
    sw_rows = (await db.execute(select(DesktopSoftware).where(DesktopSoftware.agent_name == agent_name)
                                .order_by(func.lower(DesktopSoftware.name)))).scalars().all()
    rules = await sb.live_rules(db)
    group = me["group"]
    my_rules = [r for r in rules if eb.row_applies(r, agent_name, group)]
    # the sha256 telemetry saw for the programs' executables (lets Block use the hash)
    exe_paths = sorted({p for s in sw_rows for p in (s.executables or []) if p})[:2000]
    shas: dict[str, str] = {}
    if exe_paths:
        for pth, sha in (await db.execute(select(ProcessEvents.process_executable, func.max(ProcessEvents.process_sha256))
                                          .where(ProcessEvents.agent_name == agent_name,
                                                 ProcessEvents.process_executable.in_(exe_paths),
                                                 ProcessEvents.process_sha256.is_not(None))
                                          .group_by(ProcessEvents.process_executable))).all():
            if sha:
                shas[pth] = sha.lower()
    software = []
    for s in sw_rows:
        exes = [{"path": p, "name": sb.base_name(p), "sha256": shas.get(p)} for p in (s.executables or []) if p]
        blocked = [{"id": r.id, "summary": sb.describe(r), "scope_label": eb.scope_label(r)} for r in my_rules
                   if any(sb.rule_matches(r, e["name"], e["path"], e["sha256"]) for e in exes)]
        software.append({"id": s.id, "name": s.name, "version": s.version, "publisher": s.publisher,
                         "install_location": s.install_location, "install_date": s.install_date, "arch": s.arch,
                         "source": s.source, "executables": exes, "blocked": blocked})
    inv = None
    if state:
        inv = {"collected_at": _iso(state.software_collected_at), "count": state.software_count, "os": state.software_os,
               "error": state.software_error, "error_at": _iso(state.software_error_at), "requested_by": state.software_requested_by}
    patch = await db.get(PatchInventory, agent_name)
    packages = []
    if not sw_rows:
        # until the agent answers software_list: what the patch collector reported as installed
        for p in (await db.execute(select(PatchItems).where(PatchItems.agent_name == agent_name, PatchItems.kind == "installed")
                                   .order_by(PatchItems.date.desc().nullslast()).limit(500))).scalars().all():
            packages.append({"item_id": p.item_id, "title": p.title, "date": _iso(p.date), "source": p.source,
                             "version": (p.extra or {}).get("version")})

    return {
        "agent": me, "hours": hours, "risk": risk, "alerts_24h": len(a24),
        "subnets": sorted({subnet_of(i) for i in me["ips"] if subnet_of(i)}),
        "users": users,
        "logins": [{"ts": _iso(l.timestamp), "action": l.action, "outcome": l.outcome, "user": l.username,
                    "source_ip": l.auth_source_ip, "session": l.auth_session_type, "method": l.auth_method,
                    "reason": l.auth_failure_reason, "sudo": l.auth_sudo_command} for l in logins],
        "alerts": [alert_json(a) for a in al_rows],
        "processes": processes,
        "listening": sorted(({**l, "last_seen": _iso(l["last_seen"])} for l in listening.values()), key=lambda x: x["port"] or 0),
        "connections": sorted(({**c, "last_seen": _iso(c["last_seen"])} for c in conns.values()),
                              key=lambda x: (-x["denied"], -x["connections"]))[:500],
        "software": software, "software_inventory": inv, "patch_packages": packages,
        "patch": ({"pending_total": patch.pending_total, "pending_security": patch.pending_security,
                   "pending_critical": patch.pending_critical, "reboot_pending": patch.reboot_pending,
                   "last_install_at": _iso(patch.last_install_at), "scanned_at": _iso(patch.scanned_at),
                   "installed_count": patch.installed_count} if patch else None),
        "software_blocks": [{"id": r.id, "summary": sb.describe(r), "name": r.name, "path": r.path, "sha256": r.sha256,
                             "scope_label": eb.scope_label(r)} for r in my_rules],
    }


async def store_software(db, agent_name: str, reply: dict, actor: str) -> int:
    """Replace the agent's stored inventory with a `software_list` reply. Returns the row count."""
    from sqlalchemy import delete
    from models.desktop_model import DesktopSoftware, DesktopInventoryState
    now = datetime.now(timezone.utc)
    items = reply.get("items") or []
    await db.execute(delete(DesktopSoftware).where(DesktopSoftware.agent_name == agent_name))
    for it in items[:5000]:
        name = str(it.get("name") or "").strip()
        if not name:
            continue
        db.add(DesktopSoftware(agent_name=agent_name, name=name[:300], version=(str(it.get("version") or "")[:128] or None),
                               publisher=(str(it.get("publisher") or "")[:255] or None),
                               install_location=(str(it.get("install_location") or "")[:1024] or None),
                               install_date=(str(it.get("install_date") or "")[:32] or None),
                               arch=(str(it.get("arch") or "")[:32] or None), source=(str(it.get("source") or "")[:32] or None),
                               executables=[str(x)[:1024] for x in (it.get("executables") or [])][:10], collected_at=now))
    st = await db.get(DesktopInventoryState, agent_name)
    if not st:
        st = DesktopInventoryState(agent_name=agent_name)
        db.add(st)
    st.software_collected_at, st.software_count, st.software_os = now, len(items), reply.get("os")
    st.software_error, st.software_error_at, st.software_requested_by = None, None, actor
    return len(items)


async def software_error(db, agent_name: str, error: str, actor: str) -> None:
    from models.desktop_model import DesktopInventoryState
    st = await db.get(DesktopInventoryState, agent_name)
    if not st:
        st = DesktopInventoryState(agent_name=agent_name)
        db.add(st)
    st.software_error, st.software_error_at, st.software_requested_by = error[:2000], datetime.now(timezone.utc), actor
