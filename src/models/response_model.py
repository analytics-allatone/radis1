"""Response layer: IP blocklist + the admin's automation policy.

BlockedIps is the authoritative blocklist (manual blocks from the drill-down,
and automatic ones the response engine adds when the admin enables bot
auto-blocking). ResponsePolicy is a single-row settings table.
"""
from datetime import datetime, timezone

from sqlalchemy import (Column, Integer, BigInteger, String, Boolean, Text,
                        TIMESTAMP, func)
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base
from models.event_model import ForceDateTime


class BlockedIps(Base):
    __tablename__ = "blocked_ips"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    org_id = Column(Integer, nullable=True, index=True)   # v9.3 rbac: owning organization (NULL = Default)
    ip = Column(String(64), nullable=False, unique=True, index=True)
    reason = Column(Text)
    source = Column(String(16), nullable=False, default="manual")  # manual | auto-bot
    created_by = Column(String(255))
    active = Column(Boolean, nullable=False, default=True, index=True)
    hits = Column(BigInteger, nullable=False, default=0)   # events seen since block
    created_at = Column(TIMESTAMP(timezone=True), nullable=False,
                        default=lambda: datetime.now(timezone.utc))
    released_at = Column(TIMESTAMP(timezone=True))
    released_by = Column(String(255))
    # v8.8 endpoint enforcement — which traffic the agents drop and on which agents.
    # Rows from before v8.8 get direction=both / scope=all when the column is added.
    direction = Column(String(8), nullable=False, default="both")      # inbound | outbound | both
    scope = Column(String(8), nullable=False, default="all")           # all | groups | agents | none
    scope_groups = Column(JSONB, nullable=False, default=list)         # agent group names (scope=groups)
    scope_agents = Column(JSONB, nullable=False, default=list)         # agent names (scope=agents)
    blocked_at = Column(TIMESTAMP(timezone=True))                      # last (re)activation; attempts count from here
    # v9.1: optional expiry (bulk block "expires in …"); the response engine releases the row
    # when it passes and pushes the new lists. NULL = until unblocked.
    expires_at = Column(TIMESTAMP(timezone=True))


class ResponsePolicy(Base):
    """One row (id=1). What the platform may do on its own."""
    __tablename__ = "response_policy"

    id = Column(Integer, primary_key=True, default=1)
    auto_block_bots = Column(Boolean, nullable=False, default=False)
    bot_threshold = Column(Integer, nullable=False, default=20)   # events in window
    window_minutes = Column(Integer, nullable=False, default=60)
    raise_alert = Column(Boolean, nullable=False, default=True)
    updated_by = Column(String(255))
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(),
                        onupdate=func.now())


class IpBlockAgentState(Base):
    """What one agent last reported about endpoint IP-block enforcement (v8.8).

    `list_hash` is the hash of the list the server last sent; `applied_hash` the
    hash of the list the agent says it enforces — equal means in sync."""
    __tablename__ = "ip_block_agent_state"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    agent_name = Column(String(255), nullable=False, unique=True, index=True)
    list_hash = Column(String(64))              # last list the server pushed
    pushed_at = Column(TIMESTAMP(timezone=True))
    applied_hash = Column(String(64))           # list the agent enforces
    applied_at = Column(TIMESTAMP(timezone=True))
    reported_at = Column(TIMESTAMP(timezone=True))
    backend = Column(String(32))                # windows-firewall | nftables | iptables
    enforced = Column(Boolean)                  # rules installed and the firewall is on
    rules = Column(Integer)
    error = Column(Text)                        # e.g. "Windows Firewall is OFF for the current profile"
    warnings = Column(JSONB, nullable=False, default=list)
    detail = Column(JSONB, nullable=False, default=dict)   # {entry: {"inbound": bool, "outbound": bool}}
    skipped = Column(JSONB, nullable=False, default=list)  # [{"ip":…, "reason":…}] never enforced (protects the agent)
    software = Column(JSONB, nullable=False, default=dict)  # {rule id: {"network", "run", "error", "paths", "killed"}}
    # v9.28.0: domains from traffic lists, as this agent resolved them: {domain: {"addresses": [...], "error": str|None}}
    domains = Column(JSONB, nullable=True)


class IpBlockEvents(Base):
    """Connection attempts an agent's firewall dropped because of the blocklist (v8.8).
    One row per agent / entry / direction / process per report interval."""
    __tablename__ = "ip_block_events"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    agent_name = Column(String(255), nullable=False, index=True)
    timestamp = Column(ForceDateTime, nullable=False, server_default=func.now(), index=True)
    block_ip = Column(String(64), index=True)   # the blocklist entry (address or CIDR)
    remote_ip = Column(String(64), index=True)  # the address actually seen (may be inside the CIDR)
    direction = Column(String(8))               # inbound | outbound
    attempts = Column(Integer, nullable=False, default=1)   # packets the rule dropped in the interval
    local_port = Column(Integer)
    remote_port = Column(Integer)
    protocol = Column(String(8))
    process_name = Column(String(255))
    process_executable = Column(String(1024))
    process_pid = Column(Integer)
    user_name = Column(String(255))
    backend = Column(String(32))


class SoftwareBlocks(Base):
    """A program blocked on the endpoints (v8.8): its network access and/or running it.

    Identity is the executable's sha256 (survives renames) and/or its path; the
    agents match running processes on either. Scope works like the IP blocklist."""
    __tablename__ = "software_blocks"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    org_id = Column(Integer, nullable=True, index=True)   # v9.3 rbac: owning organization (NULL = Default)
    name = Column(String(255), nullable=False)               # chrome.exe — for people
    sha256 = Column(String(64), index=True)
    path = Column(String(1024))
    block_network = Column(Boolean, nullable=False, default=False)
    net_direction = Column(String(8), nullable=False, default="both")   # inbound | outbound | both
    net_target = Column(String(8), nullable=False, default="all")       # all | ips
    net_ips = Column(JSONB, nullable=False, default=list)               # only these addresses / ranges
    net_label = Column(String(255))                                      # e.g. "country RU (14 IPs)"
    block_run = Column(Boolean, nullable=False, default=False)
    block_by_name = Column(Boolean, nullable=False, default=True)       # Windows IFEO by image name
    # v8.9.1: agents also match running programs by FILE NAME (any folder, any version — Chrome
    # updates itself and installs per user); always on for a rule given by name only
    match_name = Column(Boolean, nullable=False, default=False, server_default="false")
    remove_exec_bit = Column(Boolean, nullable=False, default=False)    # Linux, explicit opt-in
    allow_critical = Column(Boolean, nullable=False, default=False)     # admin override of the safety list
    scope = Column(String(8), nullable=False, default="all")
    scope_groups = Column(JSONB, nullable=False, default=list)
    scope_agents = Column(JSONB, nullable=False, default=list)
    reason = Column(Text)
    active = Column(Boolean, nullable=False, default=True, index=True)
    expires_at = Column(TIMESTAMP(timezone=True))
    created_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), nullable=False,
                        default=lambda: datetime.now(timezone.utc))
    released_at = Column(TIMESTAMP(timezone=True))
    released_by = Column(String(255))


class SoftwareBlockEvents(Base):
    """What the agents did for a software block: killed, blocked_start, blocked_connection,
    exec_bit_removed … (category `software_block_hit`)."""
    __tablename__ = "software_block_events"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    agent_name = Column(String(255), nullable=False, index=True)
    timestamp = Column(ForceDateTime, nullable=False, server_default=func.now(), index=True)
    rule_id = Column(BigInteger, index=True)
    action = Column(String(32))
    process_name = Column(String(255))
    process_executable = Column(String(1024))
    process_sha256 = Column(String(64))
    process_pid = Column(Integer)
    user_name = Column(String(255))
    remote_ip = Column(String(64))
    remote_port = Column(Integer)
    direction = Column(String(8))
    attempts = Column(Integer, nullable=False, default=1)
    detail = Column(Text)


class ResponseActions(Base):
    """One response action an operator took from the console (v9.1): kill, trace,
    block … — who, on which agent, what target, and what the agent answered.
    Shown in the Blocking dashboard history and on the agent's page."""
    __tablename__ = "response_actions"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    ts = Column(TIMESTAMP(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc), index=True)
    kind = Column(String(16), nullable=False, index=True)        # kill | trace | block | deny_list
    agent_name = Column(String(255), index=True)
    actor = Column(String(255))                                   # operator email
    target = Column(JSONB, nullable=False, default=dict)          # {pid, process_name, sha256, path, tree, ip …}
    target_label = Column(String(512))                            # "chrome.exe (pid 4120)" — for lists
    reason = Column(Text)
    result = Column(String(16), nullable=False, default="pending")  # ok | partial | failed | offline | refused
    summary = Column(Text)                                        # one line: "killed 2, refused 1"
    detail = Column(JSONB, nullable=False, default=dict)          # the agent's full reply
    trace_id = Column(BigInteger)                                 # for kind=trace: the saved trace


class ResponseTraces(Base):
    """A saved trace (v9.1): the live snapshot the agent returned for a process
    merged with the stored history of that process on that agent — or, for an
    address, everything the platform saw for it — as one ordered timeline."""
    __tablename__ = "response_traces"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    created_at = Column(TIMESTAMP(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc), index=True)
    created_by = Column(String(255))
    kind = Column(String(8), nullable=False, default="process")   # process | ip
    agent_name = Column(String(255), index=True)
    process_name = Column(String(255), index=True)
    pid = Column(Integer)
    ip = Column(String(64), index=True)
    hours = Column(Integer, nullable=False, default=24)
    live = Column(Boolean, nullable=False, default=False)         # the agent answered
    live_error = Column(Text)                                     # why not (offline, refused …)
    data = Column(JSONB, nullable=False, default=dict)            # header, timeline, network, files, tree, live


class TrafficLists(Base):
    """v9.28.0 - URL lists and address lists (Access control -> Traffic lists).

    One row = one named list with one action. `kind` url: `entries` are URL patterns without the protocol
    (wildcards * and ^). `kind` address: `address_type` IP (IPv4 / IPv6 addresses and CIDR blocks) or FQDN -
    never mixed, as in an Oracle Cloud Network Firewall policy, whose limits and name rules these lists follow so
    that one list can be enforced in both places. scope / direction work as for BlockedIps: which agents enforce
    it (none = cloud only) and which way. `cloud` remembers each push to a firewall policy:
    [{account_id, account, policy_id, policy, at, by, ok, action, error, entries}]."""
    __tablename__ = "traffic_lists"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    org_id = Column(Integer, nullable=True, index=True)
    name = Column(String(28), nullable=False, unique=True, index=True)
    kind = Column(String(8), nullable=False, index=True)               # url | address
    address_type = Column(String(4))                                    # IP | FQDN (kind = address)
    action = Column(String(8), nullable=False, default="deny")          # deny | allow
    description = Column(Text)
    entries = Column(JSONB, nullable=False, default=list)               # one string per line of the list
    enabled = Column(Boolean, nullable=False, default=True, index=True)
    direction = Column(String(8), nullable=False, default="outbound")   # inbound | outbound | both (agents)
    scope = Column(String(8), nullable=False, default="all")            # all | groups | agents | none
    scope_groups = Column(JSONB, nullable=False, default=list)
    scope_agents = Column(JSONB, nullable=False, default=list)
    cloud = Column(JSONB, nullable=False, default=list)
    # v9.29.0: a URL with a path cannot be matched by a host firewall - true = agents drop the WHOLE host instead
    agent_paths = Column(Boolean, nullable=True, default=True)
    created_by = Column(String(255))
    updated_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc), server_default=func.now())
    updated_at = Column(TIMESTAMP(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc), server_default=func.now())
