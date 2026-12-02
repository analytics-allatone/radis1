"""WAF gateway operations (v8.8): high availability groups, gateway-side logs and
per-minute traffic rollups shipped by the gateway agent.

WafGatewayGroups   — a set of gateway nodes that serve the same sites and receive the
                     same configuration bundle (active-passive behind a keepalived
                     virtual IP, or active-active behind DNS / a load balancer).
WafGatewayLogs     — what went wrong on a gateway: nginx error-log lines, config sync /
                     nginx -t / reload results, certificate problems, geo database state.
                     Time column `ts` (TimescaleDB hypertable, see db/timescale.py).
WafTrafficRollups  — ALL traffic of a site on one gateway, aggregated per minute from the
                     nginx JSON access log: requests, blocks, bots, status classes, bytes,
                     latency histograms, top paths / countries / status codes — and (v8.9)
                     the analytics dimensions in `dims` (city, ASN, client IP, cache status,
                     content type, referrer, browser / OS / device, HTTP + TLS version, method,
                     host, origin status / IP, mitigated paths / countries / IPs, cached vs
                     uncached paths / content types, bytes per path, mitigation actions and
                     products), the per-path `endpoints` table, served-by / cache / origin /
                     visitor counters. Time column `timestamp` (hypertable).
WafDnsChecks       — history of the proxy-record DNS checks (v8.9 DNS analytics): one row per
                     record and check with its status, answer, record type and TTL.
                     latency histograms, top paths / countries / status codes.
                     Time column `timestamp` (hypertable).
WafNodeMetrics     — v8.9: node load reported by the gateway agent with every status report
                     (CPU %, memory, open connections, requests/s, load average), the series
                     behind WAF → Admin's load charts and the load-based scaling thresholds.
                     Time column `ts` (hypertable).
WafBackendGroups   — v8.9: a named set of origin servers with its load-balancing method and
                     active health check, reusable by any number of hostnames (a site's pool
                     links to it with WafPools.backend_group_id).
"""
from datetime import datetime, timezone

from sqlalchemy import (Column, Integer, BigInteger, String, Float, Boolean, Text, TIMESTAMP, Index, func)
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


def _now():
    return datetime.now(timezone.utc)


class WafGatewayGroups(Base):
    __tablename__ = "waf_gateway_groups"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(120), nullable=False, unique=True)
    description = Column(Text)
    mode = Column(String(16), nullable=False, default="active_passive")   # active_passive | active_active
    virtual_ip = Column(String(64))                                       # keepalived VIP (documentation + DNS checks)
    site_ids = Column(JSONB)                                              # null = every proxied site
    # v8.9 — HA enablement + load-based scaling (WAF → Admin)
    ha_router_id = Column(Integer, nullable=False, default=51)            # VRRP router id used in the node commands
    ha_interface = Column(String(32))                                     # NIC for keepalived (empty = default route NIC)
    dns_provider_id = Column(Integer)                                     # WafDnsProviders.id: active-active "add/remove node to DNS"
    front_door = Column(String(16))                                       # v9.5: cloud_lb | lb_pair | dns | vip | none (null = from mode)
    cloud = Column(JSONB)                                                 # v9.5: {"provider", "account_id", "template"} for aws / azure / gcp nodes
    dns_failover = Column(JSONB)                                          # v9.5: {"enabled", "ttl", "fail_checks", "ok_checks"} (front door dns)
    dns_state = Column(JSONB)                                             # v9.5: failover loop state {"addresses", "bad": {gid: n}, "last_change"}
    lb_pair = Column(JSONB)                                               # v9.5: {"vip", "router_id", "pp_http", "pp_https"} (front door lb_pair)
    # {"enabled": bool, "rps": n|null, "cpu_pct": n|null, "latency_p95_ms": n|null, "error_5xx_pct": x|null,
    #  "connections": n|null, "sustain_minutes": 5} — any threshold exceeded for sustain_minutes → WAF-SCALE-UP
    scaling = Column(JSONB)
    created_by = Column(String(255))
    updated_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())


class WafGatewayLogs(Base):
    __tablename__ = "waf_gateway_logs"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    ts = Column(TIMESTAMP(timezone=True), nullable=False, default=_now)
    gateway_id = Column(Integer)
    gateway_name = Column(String(120))
    kind = Column(String(16), nullable=False, default="nginx")    # nginx | upstream | cert | sync | geo | agent | update | ha
    level = Column(String(8), nullable=False, default="error")    # emerg | alert | crit | error | warn | notice | info
    message = Column(Text, nullable=False)
    detail = Column(JSONB)                                         # nginx -t output, versions, counts …
    count = Column(Integer, nullable=False, default=1)             # identical lines folded together by the agent
    ingested_at = Column(TIMESTAMP(timezone=True), nullable=False, default=_now)

    __table_args__ = (
        Index("ix_waf_gw_logs_ts", "ts"),
        Index("ix_waf_gw_logs_gw_ts", "gateway_id", "ts"),
    )


class WafTrafficRollups(Base):
    __tablename__ = "waf_traffic_rollups"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    timestamp = Column(TIMESTAMP(timezone=True), nullable=False)   # minute start (UTC)
    gateway_id = Column(Integer)
    site_id = Column(Integer)
    hostname = Column(String(255))
    requests = Column(Integer, nullable=False, default=0)
    blocked = Column(Integer, nullable=False, default=0)           # 403 by a gateway rule / ModSecurity, 429 rate limit
    monitored = Column(Integer, nullable=False, default=0)         # would have been blocked (monitor / alert / dry run)
    rate_limited = Column(Integer, nullable=False, default=0)
    bots_good = Column(Integer, nullable=False, default=0)         # declared crawlers (Googlebot, bingbot …)
    bots_automation = Column(Integer, nullable=False, default=0)   # tooling UAs (curl, python-requests …) and empty UA
    s2xx = Column(Integer, nullable=False, default=0)
    s3xx = Column(Integer, nullable=False, default=0)
    s4xx = Column(Integer, nullable=False, default=0)
    s5xx = Column(Integer, nullable=False, default=0)
    bytes_in = Column(BigInteger, nullable=False, default=0)       # $request_length
    bytes_out = Column(BigInteger, nullable=False, default=0)      # $bytes_sent
    rt_n = Column(Integer, nullable=False, default=0)
    rt_sum = Column(Float, nullable=False, default=0.0)            # ms
    rt_max = Column(Float)
    up_n = Column(Integer, nullable=False, default=0)
    up_sum = Column(Float, nullable=False, default=0.0)            # ms, upstream response time
    up_max = Column(Float)
    hist = Column(JSONB)                                           # request time, counts per apm.analytics.HIST_BOUNDS bucket
    up_hist = Column(JSONB)                                        # upstream time, same buckets
    top_paths = Column(JSONB)                                      # {"/login": 12, …} (query strings removed)
    top_countries = Column(JSONB)                                  # {"IN": 40, …}
    top_status = Column(JSONB)                                     # {"200": 50, "404": 3}
    ingested_at = Column(TIMESTAMP(timezone=True), nullable=False, default=_now)
    # ── v8.9 analytics (all additive; NULL / 0 for rows from v8.8 gateways) ──
    served_waf = Column(Integer, nullable=False, default=0)        # answered by the gateway itself (block, redirect, respond)
    served_origin = Column(Integer, nullable=False, default=0)     # proxied to an origin
    served_cache = Column(Integer, nullable=False, default=0)      # served from the static-asset cache (Hit/Stale/Updating/Revalidated)
    cache_hit = Column(Integer, nullable=False, default=0)
    cache_miss = Column(Integer, nullable=False, default=0)
    cache_expired = Column(Integer, nullable=False, default=0)
    cache_revalidated = Column(Integer, nullable=False, default=0)
    cache_bypass = Column(Integer, nullable=False, default=0)
    cache_stale = Column(Integer, nullable=False, default=0)
    cache_dynamic = Column(Integer, nullable=False, default=0)     # proxied, not cacheable (nginx "-")
    cache_none = Column(Integer, nullable=False, default=0)        # no origin involved
    bytes_cached = Column(BigInteger, nullable=False, default=0)   # bytes sent from cache
    origin_requests = Column(Integer, nullable=False, default=0)   # requests that went to an origin
    origin_failed = Column(Integer, nullable=False, default=0)     # … where no connection was made (502/504, "-" connect time)
    origin_bytes = Column(BigInteger, nullable=False, default=0)   # $upstream_bytes_received
    uct_n = Column(Integer, nullable=False, default=0)             # origin connect time samples
    uct_sum = Column(Float, nullable=False, default=0.0)           # ms (TCP + TLS handshake)
    uht_n = Column(Integer, nullable=False, default=0)
    uht_sum = Column(Float, nullable=False, default=0.0)           # ms (time to first header byte)
    pageviews = Column(Integer, nullable=False, default=0)         # 2xx HTML answers to human user agents
    visits = Column(Integer, nullable=False, default=0)            # new sessions (IP + UA idle ≥ 30 min)
    html_2xx = Column(Integer, nullable=False, default=0)          # 2xx HTML answers, every client
    dims = Column(JSONB)                                           # {"cities": {k: n}, "asns": …} see gateway/agent.py DIMS
    endpoints = Column(JSONB)                                      # {path: [requests, origin_req, up_sum_ms, 4xx, 5xx, failed, bytes, rt_sum_ms, up_max_ms]}

    __table_args__ = (
        Index("ix_waf_traffic_ts", "timestamp"),
        Index("ix_waf_traffic_site_ts", "site_id", "timestamp"),
        Index("ix_waf_traffic_gw_site_ts", "gateway_id", "site_id", "timestamp"),
    )


class WafDnsChecks(Base):
    __tablename__ = "waf_dns_checks"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    ts = Column(TIMESTAMP(timezone=True), nullable=False, default=_now)
    host_id = Column(Integer)
    name = Column(String(255), nullable=False)
    record_type = Column(String(8))
    ttl = Column(String(12))
    proxied = Column(Integer, nullable=False, default=1)           # 1 proxied, 0 DNS only
    status = Column(String(24))                                    # ok | partial | bypass | elsewhere | unresolved | dns_only | no_gateway
    answer = Column(JSONB)                                         # resolved addresses

    __table_args__ = (
        Index("ix_waf_dns_checks_ts", "ts"),
        Index("ix_waf_dns_checks_name_ts", "name", "ts"),
    )
class WafNodeMetrics(Base):
    __tablename__ = "waf_node_metrics"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    ts = Column(TIMESTAMP(timezone=True), nullable=False, default=_now)
    gateway_id = Column(Integer, nullable=False)
    cpu_pct = Column(Float)                 # whole-container CPU over the interval (0-100 × cores normalised to 100)
    mem_pct = Column(Float)
    mem_used_mb = Column(Float)
    mem_total_mb = Column(Float)
    connections = Column(Integer)           # nginx active connections
    rps = Column(Float)                     # requests/s from nginx stub_status over the interval
    requests = Column(Integer)              # requests in the interval
    load1 = Column(Float)
    interval_s = Column(Float)

    __table_args__ = (Index("ix_waf_node_metrics_gw_ts", "gateway_id", "ts"),)


class WafBackendGroups(Base):
    """A named backend set shared by several hostnames (v8.9). Same server shape as
    WafPools.servers; the health check is an active probe the gateway agents run:
    {"enabled": true, "path": "/health", "interval_s": 10, "timeout_s": 3, "expected": "200-399",
     "rise": 2, "fall": 3, "host": null}."""
    __tablename__ = "waf_backend_groups"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(80), nullable=False, unique=True)
    description = Column(Text)
    servers = Column(JSONB, nullable=False, default=list)
    lb_method = Column(String(16), nullable=False, default="round_robin")
    host_header = Column(String(16), nullable=False, default="client")
    host_header_value = Column(String(255))
    verify_origin_cert = Column(Boolean, nullable=False, default=False)
    sni_name = Column(String(255))
    health = Column(JSONB)
    max_fails = Column(Integer, nullable=False, default=3)
    fail_timeout_s = Column(Integer, nullable=False, default=30)
    connect_timeout_s = Column(Integer, nullable=False, default=5)
    read_timeout_s = Column(Integer, nullable=False, default=60)
    created_by = Column(String(255))
    updated_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())
