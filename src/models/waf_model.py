"""WAF configuration & attack telemetry (Imperva-style).

WafSites   — the protected web applications (onboarded by hostname).
WafRules   — per-site policy: managed threat categories, rate limits,
             geo blocks, IP ACLs and custom rules, each with an action.
WafEvents  — the attack log the analytics read from (populated by the
             WAF integration/agent; demo mode seeds a realistic sample).
"""
from datetime import datetime, timezone

from sqlalchemy import (Column, Integer, BigInteger, String, Boolean, Text,
                        TIMESTAMP, UniqueConstraint, func)
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


class WafSites(Base):
    __tablename__ = "waf_sites"

    id = Column(Integer, primary_key=True, autoincrement=True)
    org_id = Column(Integer, nullable=True, index=True)   # v9.3 rbac: owning organization (NULL = Default)
    name = Column(String(120), nullable=False)
    hostname = Column(String(255), nullable=False, unique=True)   # app.bank.in
    upstream = Column(String(255))                                # origin host:port
    mode = Column(String(16), nullable=False, default="monitor")  # enforce|monitor|off
    tls = Column(Boolean, nullable=False, default=True)
    owner = Column(String(120))
    notes = Column(Text)
    # v8.9 static-asset cache on the gateways (waf_engine/cache_render.py)
    cache_enabled = Column(Boolean, nullable=False, default=False)
    cache_ttl_s = Column(Integer, nullable=False, default=3600)
    cache_extensions = Column(JSONB)                              # ["css", "js", …]; NULL = the default list
    cache_generation = Column(Integer, nullable=False, default=0) # bumped by a purge: part of the nginx cache key
    cache_purged_at = Column(TIMESTAMP(timezone=True))
    rum_enabled = Column(Boolean)                                 # v9.14.0: the gateways add the browser-timing script to HTML pages

    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(),
                        onupdate=func.now())


class WafRules(Base):
    __tablename__ = "waf_rules"

    id = Column(Integer, primary_key=True, autoincrement=True)
    site_id = Column(Integer, nullable=False, index=True)
    kind = Column(String(24), nullable=False)
    # managed  : sqli | xss | rce | lfi | protocol | bot | scanner
    # traffic  : rate_limit | geo_block | ip_acl
    # custom   : custom
    name = Column(String(160), nullable=False)
    action = Column(String(16), nullable=False, default="alert")
    # block | alert | challenge | off
    enabled = Column(Boolean, nullable=False, default=True)
    config = Column(JSONB, nullable=False, default=dict)
    # rate_limit: {"requests": 100, "per_seconds": 60, "scope": "ip", "path": "/otp/*"}
    # geo_block : {"countries": ["KP","RU"]}
    # ip_acl    : {"allow": [...], "deny": [...]}
    # custom    : {"match": "path", "pattern": "/admin/*", "condition": "..."}
    position = Column(Integer, nullable=False, default=100)

    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(),
                        onupdate=func.now())

    __table_args__ = (
        UniqueConstraint("site_id", "kind", "name", name="uq_waf_rule_site_kind_name"),
    )


class WafUrlChecks(Base):
    """History of the URL-detection tab: one row per analysed URL."""
    __tablename__ = "waf_url_checks"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    url = Column(Text, nullable=False)
    host = Column(String(255), index=True)
    method = Column(String(12))
    verdict = Column(String(16), index=True)    # clean | suspicious | malicious
    score = Column(Integer, nullable=False, default=0)
    categories = Column(JSONB, nullable=False, default=list)
    findings = Column(JSONB, nullable=False, default=list)
    matched_site = Column(String(255))          # protected site hostname, if any
    simulated_action = Column(String(16))       # what the site's policy would do
    checked_by = Column(String(255))

    timestamp = Column(TIMESTAMP(timezone=True), nullable=False,
                       default=lambda: datetime.now(timezone.utc), index=True)


class WafEvents(Base):
    __tablename__ = "waf_events"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    site_id = Column(Integer, nullable=False, index=True)
    hostname = Column(String(255))
    rule_kind = Column(String(24), index=True)      # which category fired
    rule_name = Column(String(160))
    action = Column(String(16))                     # what the WAF did
    src_ip = Column(String(64), index=True)
    src_country = Column(String(8))
    src_city = Column(String(80))                   # v8.9: from the gateway's City database
    src_asn = Column(Integer)                       # v8.9: AS number from the gateway's ASN database
    src_asn_org = Column(String(160))               # v8.9: AS organisation
    method = Column(String(12))
    path = Column(String(1024))
    user_agent = Column(String(512))
    status_code = Column(Integer)
    severity = Column(String(12), default="medium") # low|medium|high|critical
    detail = Column(Text)

    timestamp = Column(TIMESTAMP(timezone=True), nullable=False,
                       default=lambda: datetime.now(timezone.utc), index=True)


# ── TLS certificates served by the WAF gateway ──────────────────────────────
class WafCertificates(Base):
    """One certificate (leaf + chain) with its private key encrypted at rest
    (Fernet, CRED_ENC_KEY). A site uses at most one active certificate."""
    __tablename__ = "waf_certificates"

    id = Column(Integer, primary_key=True, autoincrement=True)
    site_id = Column(Integer, index=True)                         # bound site (nullable = library cert)
    name = Column(String(160), nullable=False)
    source = Column(String(16), nullable=False)                   # upload | letsencrypt | self-signed
    status = Column(String(16), nullable=False, default="pending", index=True)  # pending | active | failed | expired | awaiting_dns
    domains = Column(JSONB, nullable=False, default=list)         # SANs requested / present
    cert_pem = Column(Text)                                       # leaf
    chain_pem = Column(Text)                                      # intermediates
    key_enc = Column(Text)                                        # encrypted private key PEM
    issuer = Column(String(255))
    subject = Column(String(255))
    serial = Column(String(80))
    fingerprint_sha256 = Column(String(95))
    key_type = Column(String(24))
    not_before = Column(TIMESTAMP(timezone=True))
    not_after = Column(TIMESTAMP(timezone=True), index=True)
    auto_renew = Column(Boolean, nullable=False, default=False)
    # ACME bookkeeping
    acme_directory = Column(String(255))
    acme_email = Column(String(255))
    acme_challenge = Column(String(8))                            # http-01 | dns-01
    acme_account_key_enc = Column(Text)
    acme_account_url = Column(String(255))
    acme_order_url = Column(String(255))
    dns_records = Column(JSONB)                                   # [{name, value}] to publish for dns-01
    last_error = Column(Text)
    last_attempt_at = Column(TIMESTAMP(timezone=True))
    renewed_from_id = Column(Integer)
    created_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())


class AcmeChallenges(Base):
    """HTTP-01 key authorisations, served publicly at
    /.well-known/acme-challenge/{token} while an order is being validated."""
    __tablename__ = "acme_challenges"

    token = Column(String(255), primary_key=True)
    key_authorization = Column(Text, nullable=False)
    domain = Column(String(255))
    cert_id = Column(Integer, index=True)
    expires_at = Column(TIMESTAMP(timezone=True))


# ── traffic routing ─────────────────────────────────────────────────────────
class WafPools(Base):
    """A backend pool: the origin servers a route forwards to. Each server is
    an IP or a domain name with its own scheme and port, e.g.
      {"scheme": "https", "host": "10.20.0.21", "port": 8443, "weight": 1, "backup": false, "enabled": true}
      {"scheme": "http",  "host": "app01.bank.local", "port": 8080, ...}
    All servers of one pool share a scheme (a pool is balanced as one unit)."""
    __tablename__ = "waf_pools"

    id = Column(Integer, primary_key=True, autoincrement=True)
    site_id = Column(Integer, nullable=False, index=True)
    name = Column(String(80), nullable=False)
    servers = Column(JSONB, nullable=False, default=list)
    lb_method = Column(String(16), nullable=False, default="round_robin")  # round_robin | least_conn | ip_hash | sticky_cookie | random
    host_header = Column(String(16), nullable=False, default="client")     # client | backend | custom
    host_header_value = Column(String(255))                                # when custom
    verify_origin_cert = Column(Boolean, nullable=False, default=False)    # https backends
    sni_name = Column(String(255))                                         # https: SNI to send (default = backend host)
    health_path = Column(String(255))
    max_fails = Column(Integer, nullable=False, default=3)
    fail_timeout_s = Column(Integer, nullable=False, default=30)
    connect_timeout_s = Column(Integer, nullable=False, default=5)
    read_timeout_s = Column(Integer, nullable=False, default=60)
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    # v8.9 — active health check run by the gateway agents (see WafBackendGroups.health) and
    # an optional shared backend group whose servers / method / health this pool uses instead of its own
    health = Column(JSONB)
    backend_group_id = Column(Integer)

    __table_args__ = (UniqueConstraint("site_id", "name", name="uq_waf_pool_name"),)


class WafRoutes(Base):
    """Ordered routing rules for a site. First match wins; the site's default
    pool takes whatever no rule matched."""
    __tablename__ = "waf_routes"

    id = Column(Integer, primary_key=True, autoincrement=True)
    site_id = Column(Integer, nullable=False, index=True)
    name = Column(String(120), nullable=False)
    position = Column(Integer, nullable=False, default=100)
    enabled = Column(Boolean, nullable=False, default=True)
    # match: {"path_prefix": "/api/", "path_regex": null, "methods": ["POST"],
    #         "header": {"name": "X-Canary", "value": "1"}, "query": {"name": "v", "value": "2"},
    #         "client_cidrs": ["10.0.0.0/8"]}
    match = Column(JSONB, nullable=False, default=dict)
    # action: forward | redirect | respond | maintenance
    action = Column(String(16), nullable=False, default="forward")
    pool_id = Column(Integer)                                      # forward target
    # forward: {"strip_prefix": false, "rewrite_prefix": null, "add_headers": {...}, "canary_pool_id": n, "canary_percent": 10}
    # redirect: {"url": "https://...", "code": 301, "keep_path": true}
    # respond/maintenance: {"status": 503, "body": "..."}
    options = Column(JSONB, nullable=False, default=dict)
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())


class WafGateways(Base):
    """A WAF gateway node (nginx + ModSecurity) that pulls its configuration
    from RADIS and ships detections back. Authenticated by a token whose
    SHA-256 is stored here (the token itself is shown once)."""
    __tablename__ = "waf_gateways"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(120), nullable=False, unique=True)
    token_sha256 = Column(String(64), nullable=False, unique=True)
    token_hint = Column(String(12))                                # last chars, for recognition
    status = Column(String(16), nullable=False, default="pending")  # pending | online | error | offline
    applied_version = Column(String(32))
    served_version = Column(String(32))                            # latest bundle RADIS handed this gateway
    last_error = Column(Text)
    last_seen = Column(TIMESTAMP(timezone=True))
    remote_ip = Column(String(64))
    public_ips = Column(JSONB)                                     # v8.7: addresses DNS should point at (set in the console)
    nginx_version = Column(String(64))
    geoip = Column(Boolean, nullable=False, default=False)
    events_received = Column(BigInteger, nullable=False, default=0)
    stats = Column(JSONB)                                          # {"active_connections":..,"requests":..}
    created_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    # v8.8 — high availability + node health (models/waf_gateway_model.py holds groups/logs/rollups)
    group_id = Column(Integer, index=True)                         # WafGatewayGroups.id; null = serves every site
    agent_version = Column(String(32))                             # gateway package version the node runs
    served_at = Column(TIMESTAMP(timezone=True))                   # when served_version was handed out
    applied_at = Column(TIMESTAMP(timezone=True))                  # when applied_version went live (nginx reloaded)
    last_sync_at = Column(TIMESTAMP(timezone=True))                # last sync attempt reported by the node
    last_sync_result = Column(String(24))                          # applied | unchanged | rejected | reload_failed | fetch_failed
    sync_failures = Column(Integer, nullable=False, default=0)     # consecutive failed attempts
    last_error_at = Column(TIMESTAMP(timezone=True))
    geo = Column(JSONB)                                            # {"loaded", "file", "type", "build_date", "schema", "probe"}
    node = Column(JSONB)                                           # {"hostname", "ha_state", "vip", "started_at", ...}
    logs_received = Column(BigInteger, nullable=False, default=0)
    bundle_warnings = Column(JSONB)                                # warnings of the last bundle served to this node
    # v8.9 — WAF → Admin: load, HA control and origin health
    drain = Column(Boolean, nullable=False, default=False)         # taken out of its group gracefully (no DNS, low VRRP priority)
    standby = Column(Boolean, nullable=False, default=False)       # v9.5: a stopped warm-pool node (not an outage)
    role = Column(String(8))                                       # v9.5: waf (null) | lb — a RADIS LB pair node
    load = Column(JSONB)                                           # last {"cpu_pct", "mem_pct", "connections", "rps", ...} reported
    ha = Column(JSONB)                                             # {"configured", "state", "priority", "vip", "commands": bool, ...}
    origin_health = Column(JSONB)                                  # [{"upstream", "addr", "up", "latency_ms", "status", "error", ...}]
    origin_traffic = Column(JSONB)                                 # {"addr": {"n": requests, "e5xx": n, "urt_ms": sum}} last 5 min
    pending_commands = Column(JSONB)                               # [{"id", "cmd", ...}] handed to the agent on its next status
    command_results = Column(JSONB)                                # last results, newest first
    # v9.0 — deployment truth: which sites each node really serves
    served_manifest = Column(JSONB)                                # manifest of the last bundle built for this node: [{site_id, hostname, served, reason, https, certificate}]
    served_manifest_version = Column(String(32))                   # bundle version that manifest belongs to
    serving = Column(JSONB)                                        # [{site_id, hostname, https}] in the configuration the node is RUNNING
    serving_version = Column(String(32))                           # version of that running configuration
    serving_at = Column(TIMESTAMP(timezone=True))                  # when `serving` was last confirmed by the node
    connectivity = Column(JSONB)                                   # {"last_outage": {from, to, attempts, errors{}, diagnosis}, "outages_24h": n}


class WafHosts(Base):
    """Proxy records (v8.7) — one row per hostname, like a DNS dashboard.

    proxied=True  : the hostname is served by the WAF gateways (orange cloud);
                    point its public DNS at a gateway address. Linked to a
                    WafSites row (site_id) that holds its policy.
    proxied=False : "DNS only" — RADIS keeps the record for inventory and
                    DNS checks but the gateways do not serve the hostname
                    (traffic goes straight to `content`, unprotected).
    """
    __tablename__ = "waf_hosts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(255), nullable=False, unique=True)        # app.example.in
    record_type = Column(String(8), nullable=False, default="A")   # A | AAAA | CNAME
    content = Column(String(255), nullable=False)                  # origin IP / hostname
    origin_port = Column(Integer)                                  # 80/443 by scheme when empty
    origin_scheme = Column(String(8), nullable=False, default="http")
    proxied = Column(Boolean, nullable=False, default=True)
    ttl = Column(String(12), nullable=False, default="auto")       # auto | 60 | 300 | 3600 | 86400
    tags = Column(JSONB, nullable=False, default=list)
    comment = Column(Text)
    site_id = Column(Integer, index=True)                          # WafSites.id when proxied once
    dns_status = Column(String(24))                                # ok | bypass | unresolved | dns_only | wrong_target
    dns_answer = Column(JSONB)                                     # resolved addresses
    dns_checked_at = Column(TIMESTAMP(timezone=True))
    # v8.8: more values for the same hostname (several A / AAAA records = several
    # origins the gateway balances between): [{"type": "A", "content": "10.0.0.6"}]
    extra_values = Column(JSONB, nullable=False, default=list)
    # v8.8: certificate pinned for HTTPS (WafCertificates.id); NULL = automatic
    # (the site's active certificate, else the newest valid one covering the name)
    cert_id = Column(Integer)
    created_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())


class WafDnsProviders(Base):
    """DNS provider connections (v8.8): GoDaddy, Hostinger, Cloudflare or manual.
    Credentials are a Fernet-encrypted JSON object (CRED_ENC_KEY) and never leave
    the server; the API only shows a hint (last characters)."""
    __tablename__ = "waf_dns_providers"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(120), nullable=False, unique=True)
    kind = Column(String(16), nullable=False)                      # godaddy | hostinger | cloudflare | manual
    credentials_enc = Column(Text)                                 # Fernet(JSON) — key/secret or token
    credential_hint = Column(String(32))
    options = Column(JSONB, nullable=False, default=dict)          # {"ote": true} (GoDaddy test env) …
    zones = Column(JSONB, nullable=False, default=list)            # last zone list [{"name", "id"}]
    last_test_at = Column(TIMESTAMP(timezone=True))
    last_test_ok = Column(Boolean)
    last_error = Column(Text)
    created_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())


class WafDnsChanges(Base):
    """One "point to gateway" apply at a DNS provider, with the values it
    replaced so it can be reverted (v8.8).
    changes = [{"name": fqdn, "type": "A", "before": [...], "after": [...],
                "ttl_before": 3600, "ttl_after": 300, "ok": true, "error": null}]"""
    __tablename__ = "waf_dns_changes"

    id = Column(Integer, primary_key=True, autoincrement=True)
    provider_id = Column(Integer, nullable=False, index=True)
    zone = Column(String(255), nullable=False)
    changes = Column(JSONB, nullable=False, default=list)
    status = Column(String(16), nullable=False, default="applied")  # applied | partial | failed | reverted
    error = Column(Text)
    applied_by = Column(String(255))
    applied_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    reverted_by = Column(String(255))
    reverted_at = Column(TIMESTAMP(timezone=True))


class WafRedirects(Base):
    """Redirect rules (v8.7), Cloudflare "Single Redirects" style.

    match_type  wildcard   : request_url pattern like https://*.example.com/files/*
                expression : conditions [{field, op, value}] joined by `joiner` (and|or)
                all        : every request
    target_url may use ${1}…${9} for the wildcard captures.
    status      draft | deployed   (only deployed rules reach the gateways)
    """
    __tablename__ = "waf_redirects"

    id = Column(Integer, primary_key=True, autoincrement=True)
    site_id = Column(Integer, index=True)                          # None = every proxied host
    name = Column(String(160), nullable=False)
    match_type = Column(String(16), nullable=False, default="wildcard")
    request_url = Column(String(1024))
    conditions = Column(JSONB, nullable=False, default=list)
    joiner = Column(String(4), nullable=False, default="and")
    target_url = Column(String(2048), nullable=False)
    status_code = Column(Integer, nullable=False, default=301)
    preserve_query = Column(Boolean, nullable=False, default=False)
    status = Column(String(12), nullable=False, default="draft")
    enabled = Column(Boolean, nullable=False, default=True)
    position = Column(Integer, nullable=False, default=100)
    created_by = Column(String(255))
    updated_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())
