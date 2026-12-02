"""AI / data-flow observability models (Aurva-style runtime observation).

AiProviders is the catalog of known AI endpoints (LLM APIs, vector DBs, local
runtimes). AiFlows is the aggregated evidence: one row per
(agent, process, provider, remote host) with hit counts and first/last seen,
so a brand-new shadow route is a NEW row — cheap to alert on and cheap to list.
"""
from datetime import datetime, timezone

from sqlalchemy import (Column, Integer, BigInteger, String, Boolean,
                        TIMESTAMP, Text, UniqueConstraint, func)
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


class AiProviders(Base):
    __tablename__ = "ai_providers"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(120), nullable=False, unique=True)   # "OpenAI API"
    vendor = Column(String(120))                              # "OpenAI"
    category = Column(String(40), nullable=False, default="llm_api")
    # llm_api | ai_assistant | vector_db | local_runtime | ml_platform
    domains = Column(JSONB, nullable=False, default=list)     # suffix match
    ip_prefixes = Column(JSONB, nullable=False, default=list) # "104.18." style
    process_hints = Column(JSONB, nullable=False, default=list)
    ports = Column(JSONB, nullable=False, default=list)       # extra ports (11434…)

    sanctioned = Column(Boolean, nullable=False, default=False)
    policy = Column(String(16), nullable=False, default="monitor")  # allow|monitor|block
    notes = Column(Text)

    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(),
                        onupdate=func.now())


class AiFlows(Base):
    __tablename__ = "ai_flows"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    agent_name = Column(String(255), nullable=False, index=True)
    process_name = Column(String(255), nullable=False, default="unknown")
    process_executable = Column(String(1024))
    user_name = Column(String(255))

    provider_name = Column(String(120), nullable=False, index=True)
    category = Column(String(40))
    remote_host = Column(String(255), nullable=False)   # dns name or ip
    remote_ip = Column(String(64))
    remote_port = Column(Integer)
    direction = Column(String(16), default="outbound")

    hits = Column(BigInteger, nullable=False, default=0)
    bytes_out = Column(BigInteger, nullable=False, default=0)
    bytes_in = Column(BigInteger, nullable=False, default=0)

    sanctioned = Column(Boolean, nullable=False, default=False)  # at last sight
    status = Column(String(16), nullable=False, default="new", index=True)
    # new | seen | acknowledged
    # v8.8: how the route was recognised — dns (hostname the agent resolved),
    # dns_correlated (connection IP matched a hostname from the agent's DNS cache),
    # ip (IP the server resolved for a catalog domain), ip_prefix, port, process
    matched_by = Column(String(16))
    match_detail = Column(String(255))

    first_seen = Column(TIMESTAMP(timezone=True), nullable=False,
                        default=lambda: datetime.now(timezone.utc))
    last_seen = Column(TIMESTAMP(timezone=True), nullable=False,
                       default=lambda: datetime.now(timezone.utc), index=True)

    __table_args__ = (
        UniqueConstraint("agent_name", "process_name", "provider_name",
                         "remote_host", name="uq_ai_flow_route"),
    )


class AiAgentPolicies(Base):
    """Per-workstation AI policy (v8.7), enforced by the agent on the machine.

    mode     observe : the agent only reports AI traffic (default)
             enforce : the agent blocks providers whose effective policy is
                       'block' with the OS firewall and reports every attempt
    overrides  {"<provider name>": "allow"|"monitor"|"block"} — beats the catalog
    allowed_processes  programs that may reach any provider even in enforce mode
                       (e.g. a sanctioned internal tool), matched on executable name
    version  bumps on every change; the agent applies a policy when its version differs
    """
    __tablename__ = "ai_agent_policies"

    agent_name = Column(String(255), primary_key=True)
    mode = Column(String(16), nullable=False, default="observe")
    overrides = Column(JSONB, nullable=False, default=dict)
    allowed_processes = Column(JSONB, nullable=False, default=list)
    notes = Column(Text)
    version = Column(Integer, nullable=False, default=1)
    applied_version = Column(Integer)                  # last version the agent confirmed
    applied_at = Column(TIMESTAMP(timezone=True))
    applied_detail = Column(JSONB)                     # {"rules": n, "backend": "windows-firewall", "error": ...}
    updated_by = Column(String(255))
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())


class AiBlockEvents(Base):
    """An attempt the agent blocked (or would have blocked in observe mode)."""
    __tablename__ = "ai_block_events"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    agent_name = Column(String(255), nullable=False, index=True)
    timestamp = Column(TIMESTAMP(timezone=True), nullable=False, server_default=func.now(), index=True)
    process_name = Column(String(255))
    process_executable = Column(String(1024))
    user_name = Column(String(255))
    provider_name = Column(String(120), index=True)
    remote_host = Column(String(255))
    remote_ip = Column(String(64))
    remote_port = Column(Integer)
    action = Column(String(16), nullable=False, default="blocked")   # blocked | observed
    policy_version = Column(Integer)


class AiProviderIps(Base):
    """v8.8 — addresses the API server resolved for each catalog domain.

    Agents report connections by IP only (psutil sees sockets, not hostnames),
    so the classifier needs the provider's current IP set. The resolver
    (aiflows/resolver.py) refreshes it every AI_IP_REFRESH_MINUTES and forgets
    an address after AI_IP_TTL_DAYS without seeing it again (CDN rotation)."""
    __tablename__ = "ai_provider_ips"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    provider_name = Column(String(120), nullable=False, index=True)
    domain = Column(String(255), nullable=False)
    ip = Column(String(64), nullable=False, index=True)
    first_seen = Column(TIMESTAMP(timezone=True), nullable=False,
                        default=lambda: datetime.now(timezone.utc))
    last_seen = Column(TIMESTAMP(timezone=True), nullable=False,
                       default=lambda: datetime.now(timezone.utc), index=True)

    __table_args__ = (UniqueConstraint("provider_name", "domain", "ip", name="uq_ai_provider_ip"),)


class DnsObservations(Base):
    """v8.8 — hostname → IP pairs an agent's machine resolved (OS DNS cache
    collector, or DNS query events). Lets the classifier and the software-flow
    view name the destination of a connection that only carries an IP."""
    __tablename__ = "dns_observations"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    agent_name = Column(String(255), nullable=False, index=True)
    hostname = Column(String(255), nullable=False)
    ip = Column(String(64), nullable=False, index=True)
    source = Column(String(16))                       # dns_cache | dns_query
    hits = Column(BigInteger, nullable=False, default=1)
    first_seen = Column(TIMESTAMP(timezone=True), nullable=False,
                        default=lambda: datetime.now(timezone.utc))
    last_seen = Column(TIMESTAMP(timezone=True), nullable=False,
                       default=lambda: datetime.now(timezone.utc), index=True)

    __table_args__ = (UniqueConstraint("agent_name", "hostname", "ip", name="uq_dns_observation"),)
