"""
core/settings.py — single source of truth for every environment-driven value.

Every module that previously hardcoded a host, port, password or secret now
imports `settings` from here. Values come from the process environment or a
`.env` file in the working directory (src/) — see `.env.example` at repo root.

In production (APP_ENV=production) the process refuses to start if a secret is
missing or still at its development default. In development, missing secrets
fall back to insecure-but-functional defaults and print a loud warning.
"""
from __future__ import annotations

import os
import secrets
import sys
from functools import lru_cache
from typing import List, Optional

from dotenv import load_dotenv
from pydantic import Field, PrivateAttr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Also populate os.environ so modules that still read os.getenv() directly
# (notifier.py, channel providers) see the same .env file.
load_dotenv()


# Values that must never reach production. If any of these are seen while
# APP_ENV=production, startup aborts.
_DEV_DEFAULTS = {
    "jwt_secret_key": "dev-only-change-me-ASDFGHJKLLKJHGFDSA",
    "db_password": "password",
    "mqtt_pass": "mqttpassword",
    "mqtt_admin_pass": "admin-change-me",
}


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # ── application ────────────────────────────────────────────────────────
    app_env: str = Field("development", description="development | production")
    app_name: str = "Sentinel"
    debug: bool = False
    # Public URL the UI/agents use to reach this API, e.g. https://sentinel.example.com
    # Used to build agent install commands. Falls back to request base_url.
    public_base_url: Optional[str] = None
    # Comma separated list. "*" only tolerated in development.
    cors_origins: str = "http://localhost:3000"

    # ── auth ───────────────────────────────────────────────────────────────
    jwt_secret_key: str = _DEV_DEFAULTS["jwt_secret_key"]
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 60          # 1 hour
    refresh_token_expire_minutes: int = 60 * 24 * 7  # 7 days
    two_fa_challenge_expire_minutes: int = 5
    password_min_length: int = 10
    login_rate_limit_attempts: int = 8
    login_rate_limit_window_seconds: int = 300
    # Fernet key for encrypting stored service credentials (utils/crypto.py)
    cred_enc_key: Optional[str] = None

    # ── database ───────────────────────────────────────────────────────────
    db_user: str = "developer"
    db_password: str = _DEV_DEFAULTS["db_password"]
    db_endpoint: str = "localhost"
    db_port: int = 5432
    db_name: str = "developmentdb"
    # Full override. If set, the individual DB_* values are ignored.
    database_url: Optional[str] = None
    # 0 = keep waiting for the database (with a clear reason) instead of crashing
    db_wait_seconds: int = 0
    # disable | prefer | require | verify-ca | verify-full  (managed/cloud PostgreSQL usually needs require)
    db_sslmode: Optional[str] = None
    db_pool_size: int = 10
    db_max_overflow: int = 20
    db_echo: bool = False
    # Dev convenience: create tables with metadata.create_all on startup.
    # Production should set this false and run `alembic upgrade head`.
    auto_create_tables: bool = True
    # TimescaleDB: convert event tables to hypertables and attach retention.
    timescale_enabled: bool = True
    timescale_chunk_interval: str = "1 day"
    event_retention_days: int = 90
    metrics_retention_days: int = 30
    # v9.5.3 indexes (db/indexes.py): build missing / new indexes in the background after start.
    # None = follow AUTO_CREATE_TABLES (installations that manage their schema build them with Alembic / SQL).
    db_auto_indexes: Optional[bool] = None
    db_index_build_mem: str = "256MB"          # maintenance_work_mem for the builder's own session
    db_index_build_delay_seconds: int = 20     # wait after start before the first build

    # ── MQTT (server side) ─────────────────────────────────────────────────
    mqtt_host: str = "localhost"
    mqtt_port: int = 1883
    mqtt_user: str = "sentinel-server"
    mqtt_pass: str = _DEV_DEFAULTS["mqtt_pass"]
    mqtt_tls: bool = False
    mqtt_ca_file: Optional[str] = None
    mqtt_tls_insecure: bool = False
    mqtt_client_id: str = "sentinel-server"
    # Host/port advertised to agents (what the installer writes to the agent .env).
    # Defaults to mqtt_host/mqtt_port which is wrong inside Docker — set these.
    mqtt_public_host: Optional[str] = None
    mqtt_public_port: Optional[int] = None
    # v9.3 Installation page address checks: the broker's TLS listener (its certificate's SAN/CN names
    # are compared with the address picked for agents) and, when the API cannot reach that listener,
    # a copy of the broker's server certificate (PEM) to read the names from.
    mqtt_tls_port: int = 8883
    mqtt_tls_cert_file: Optional[str] = None
    # v9.26.0 encrypted agent connections (bash agent-tls.sh enable): agents are told to connect to the TLS
    # listener (mqtt_tls_port) and receive the CA certificate at enrolment. The server's own connection to the
    # bundled broker stays inside the docker network and is not changed by this (that is MQTT_TLS above).
    agent_mqtt_tls: bool = False
    agent_mqtt_ca_file: Optional[str] = None      # default: the ca.crt agent-tls.sh wrote (src/infra/certs)
    # Mosquitto dynamic-security plugin: lets the API create one account per agent.
    mqtt_dynsec_enabled: bool = True
    mqtt_admin_user: str = "sentinel-admin"
    mqtt_admin_pass: str = _DEV_DEFAULTS["mqtt_admin_pass"]
    mqtt_agent_role: str = "sentinel-agent"
    mqtt_server_role: str = "sentinel-server"
    # Enrollment tokens embedded in install commands
    enroll_token_ttl_minutes: int = 60

    # ── ingest / detection ─────────────────────────────────────────────────
    ingest_batch_size: int = 50
    ingest_flush_seconds: float = 2.0
    sigma_rules_dir: Optional[str] = None
    agent_status_poll_seconds: int = 30   # how often each agent is pinged for online status
    agent_command_timeout: float = 30.0   # max wait for an agent's reply to a dashboard command
    # ── syslog ingest (firewalls, routers) ─────────────────────────────────
    syslog_enabled: bool = True
    syslog_bind: str = "0.0.0.0"
    syslog_udp_port: int = 5514       # map 514 -> 5514 in docker-compose
    syslog_tcp_port: int = 5514
    # port devices must send to. docker-compose publishes 514 -> 5514, so inside the
    # container the public port is 514; on a bare install it is the listener port.
    syslog_public_port: Optional[int] = None
    # True = ignore senders that an admin has not registered/enabled
    syslog_require_registered: bool = False

    # ── XDR map ───────────────────────────────────────────────────────────
    # where agents/firewalls with private addresses are drawn (HQ)
    hq_lat: float = 28.6139
    hq_lng: float = 77.2090
    hq_label: str = "HQ"
    geoip_db_path: Optional[str] = None   # GeoLite2-City.mmdb for offline lookups

    # ── network device monitoring (SNMP / SSH) ─────────────────────────────
    netmon_enabled: bool = True
    netmon_poll_seconds: int = 60
    netmon_config_backup_hours: int = 24

    # ── Grafana (optional) ─────────────────────────────────────────────────
    # Base URL of the Grafana the console's "Grafana Dashboard" page embeds,
    # e.g. http://grafana.example:3000. When set, Administration → Integrations
    # checks its /api/health. Unset = Grafana is listed as not configured.
    grafana_url: Optional[str] = None

    # ── real-time detections & alert delivery ──────────────────────────────
    detections_enabled: bool = True
    detections_sweep_seconds: int = 60          # resource-anomaly / window re-checks
    alert_notify_min_severity: int = 4          # 1..5; alerts at/above go out
    alert_email_to: Optional[str] = None        # via Gmail/Outlook creds in notifier
    alert_slack_webhook: Optional[str] = None
    alert_teams_webhook: Optional[str] = None
    alert_telegram: Optional[str] = None        # "bot_token:chat_id" (see notifier)

    # DEV ONLY: load clearly-labelled SAMPLE compliance data when those tables are
    # empty. Off by default and ignored when APP_ENV=production; while it is on the
    # evidence engine does not run, so sample rows never mix with real results.
    compliance_demo_seed: Optional[bool] = None

    # ── v8.8 AI-flow classification (server-side provider IP resolution) ──
    ai_ip_refresh_minutes: int = 30       # re-resolve every catalog domain this often
    ai_ip_ttl_days: int = 7               # forget a provider IP not seen for this long
    # ── v8.8 evidence-based compliance + scheduled reports ─────────────────
    compliance_eval_minutes: int = 60     # re-evaluate every control from live data
    compliance_posture_stale_days: int = 7   # posture older than this = coverage gap
    compliance_patch_max_age_days: int = 35  # newest OS patch older than this fails
    compliance_min_password_length: int = 8
    compliance_max_password_age_days: int = 90
    compliance_lockout_max_attempts: int = 10
    compliance_session_lock_max_seconds: int = 900
    compliance_log_retention_min_days: int = 180
    compliance_os_bench_min_score: int = 80   # v9.1: OS benchmark score every agent must reach (RBI-CSF-05-OSBENCH)
    scheduled_reports_enabled: bool = True
    scheduled_reports_poll_seconds: int = 60

    # ── v9.1 site-to-site VPN (sidecar container sentinel-vpn, docker-compose profile "vpn") ──
    # the sidecar shares the API container's network namespace, so its control endpoint is loopback
    vpn_control_url: str = "http://127.0.0.1:8470"
    vpn_control_token: Optional[str] = None        # same value in the sidecar (VPN_CONTROL_TOKEN in .env)
    vpn_poll_seconds: int = 15                     # status refresh / auto-connect retry cadence
    vpn_enabled: bool = True                       # false = no manager loop (the page still works read-only)
    # extra networks a tunnel route may never cover (comma-separated CIDRs), on top of the ones detected
    vpn_local_cidrs: Optional[str] = None
    # ── v9.1.x remote-access VPN server (RADIS as OpenVPN / WireGuard server) ──
    # the UDP port docker-compose publishes on sentinel-api (vpn/docker-compose.vpn-server.yml, written to
    # .env by `vpn/setup-vpn.sh --server`); the page warns when the configured port differs from it
    vpn_server_port: Optional[int] = None
    # ports in the API namespace that tunnel clients may reach when "full access" is off (console, syslog)
    vpn_server_allow_ports: str = "8000,5514"

    # ── v9.17.0 deployment mode: on-premises (one company) or SaaS (many customer accounts) ──
    # onprem  - this RADIS belongs to one company. No sign-up page, no trial, no accounts page. The default.
    # saas    - this RADIS is the front door: public sign-up, 30-day trial, and one RADIS of its own per customer
    #           (own database, own keys, own agent channel), started by this server and reached through it.
    # tenant  - set by the SaaS server for each customer RADIS it starts. Never set by hand.
    deploy_mode: str = "onprem"
    saas_max_accounts: int = 20                 # customer RADIS running at the same time (each needs memory)
    saas_trial_days: int = 30
    saas_confirm_day: int = 21                  # the day the customer is asked to confirm billing / send a PO
    saas_grace_days: int = 0                    # days a trial keeps running after its last day
    saas_http_port_base: int = 9100             # loopback ports of the customer RADIS: base + slot
    saas_mqtt_host: str = "radis-tenant-mqtt"   # the brokers of the customer RADIS (one per slot), as this server reaches them
    saas_mqtt_port_base: int = 21000            # agent port of a customer = base + slot (21001 ..); open the range in the firewall
    saas_mqtt_secret: Optional[str] = None      # the per-slot broker passwords are derived from it (setup writes it)
    saas_db_admin_url: Optional[str] = None     # a PostgreSQL login that may CREATE DATABASE; default: the server's own
    saas_operator_name: str = "Allatone Solutions Private Limited"
    saas_notify_email: Optional[str] = None     # where "new trial", "day 21 answer", "limit reached" go
    # tenant mode (written by the SaaS server into the environment of the RADIS it starts)
    tenant_slug: Optional[str] = None
    saas_control_url: Optional[str] = None      # v9.25.1: how a customer RADIS reaches this server on the same machine (default http://127.0.0.1:8000)
    tenant_control_url: Optional[str] = None    # set by the operator's server for a customer RADIS
    tenant_public_base: Optional[str] = None    # http://host:8000/t/<slug> - what this customer's agents and gateways call

    _startup_notes: List[str] = PrivateAttr(default_factory=list)

    @property
    def startup_notes(self) -> List[str]:
        return self._startup_notes

    # ── derived ────────────────────────────────────────────────────────────
    @property
    def is_saas(self) -> bool:
        return (self.deploy_mode or "").strip().lower() == "saas"

    @property
    def is_tenant(self) -> bool:
        return (self.deploy_mode or "").strip().lower() == "tenant"

    @property
    def is_production(self) -> bool:
        return self.app_env.lower() in ("prod", "production")

    @property
    def demo_seed_active(self) -> bool:
        """SAMPLE compliance data is loaded only on an explicit dev flag, never in production."""
        return bool(self.compliance_demo_seed) and not self.is_production

    def model_post_init(self, __context) -> None:
        if self.compliance_demo_seed is None:
            # sample data is opt-in: a fresh install starts empty and shows only real data
            self.compliance_demo_seed = False
        # Inside the Docker stack "localhost" is the API container itself, never the
        # database or broker — old .env files written for running outside Docker say
        # localhost, so map it to the bundled services instead of failing.
        self._startup_notes = []
        if os.environ.get("SENTINEL_IN_DOCKER") == "1":
            local = {"", "localhost", "127.0.0.1", "::1"}
            if not self.database_url and (self.db_endpoint or "").strip().lower() in local:
                self._startup_notes.append(f"DB_ENDPOINT={self.db_endpoint or '(empty)'} means the bundled database "
                                          "inside Docker — using 'sentinelpg'")
                self.db_endpoint, self.db_port = "sentinelpg", 5432
            elif not self.database_url and self.db_endpoint == "sentinelpg" and self.db_port != 5432:
                self._startup_notes.append(f"DB_PORT={self.db_port} is the port published on your PC; inside Docker "
                                          "the bundled database listens on 5432 — using 5432")
                self.db_port = 5432
            if (self.mqtt_host or "").strip().lower() in local:
                self._startup_notes.append(f"MQTT_HOST={self.mqtt_host or '(empty)'} means the bundled broker "
                                          "inside Docker — using 'sentinelmqtt'")
                self.mqtt_host = "sentinelmqtt"
        if self.database_url:
            self.database_url = self.database_url.strip().strip('"').strip("'") or None

    @property
    def cors_origin_list(self) -> List[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    def _url(self, driver: str) -> str:
        """Connection URL. Built from parts with proper escaping, so passwords
        containing @ # / : % work; DATABASE_URL (any postgres scheme) wins."""
        from urllib.parse import unquote
        from sqlalchemy.engine import URL, make_url
        if self.database_url:
            raw = self.database_url
            scheme, sep, rest = raw.partition("://")
            if not sep:
                raise ValueError("DATABASE_URL must look like postgresql://user:password@host:5432/dbname")
            # split user info at the LAST '@' so passwords may contain a raw '@'
            at = rest.rfind("@", 0, rest.find("/", rest.rfind("@")) if "/" in rest[rest.rfind("@"):] else len(rest))
            if at > 0:
                user, _, pw = rest[:at].partition(":")
                hostpart = make_url("postgresql://" + rest[at + 1:])
                user, pw = unquote(user), (unquote(pw) if pw else None)
            else:
                hostpart, user, pw = make_url("postgresql://" + rest), None, None
            host, port, db, query = hostpart.host, hostpart.port, hostpart.database, dict(hostpart.query)
        else:
            user, pw, host, port, db, query = (self.db_user, self.db_password, self.db_endpoint,
                                               self.db_port, self.db_name, {})
        mode = query.pop("sslmode", None) or query.pop("ssl", None) or self.db_sslmode
        if mode:
            query["ssl" if driver == "asyncpg" else "sslmode"] = mode   # asyncpg calls it "ssl"
        return URL.create(f"postgresql+{driver}", username=user, password=pw, host=host, port=port,
                          database=db, query=query).render_as_string(hide_password=False)

    @property
    def async_database_url(self) -> str:
        return self._url("asyncpg")

    @property
    def sync_database_url(self) -> str:
        """psycopg2 URL for Alembic and the standalone detection CLIs."""
        return self._url("psycopg2")

    @property
    def db_target(self) -> dict:
        """Where we connect, for messages (never includes the password)."""
        from sqlalchemy.engine import make_url
        u = make_url(self.async_database_url)
        bundled = (u.host or "") == "sentinelpg"
        return {"user": u.username, "host": u.host, "port": u.port or 5432, "database": u.database,
                "bundled": bundled, "via": "DATABASE_URL" if self.database_url else "DB_* settings"}

    @property
    def advertised_mqtt_host(self) -> str:
        return self.mqtt_public_host or self.mqtt_host

    @property
    def advertised_mqtt_port(self) -> int:
        return self.mqtt_public_port or self.mqtt_port

    # ── validation ─────────────────────────────────────────────────────────
    @field_validator("mqtt_public_port", "vpn_server_port", mode="before")
    @classmethod
    def _blank_optional_int(cls, v):
        """`MQTT_PUBLIC_PORT=` left blank in .env means "unset", not an error."""
        if isinstance(v, str) and not v.strip():
            return None
        return v

    @field_validator("app_env")
    @classmethod
    def _norm_env(cls, v: str) -> str:
        return (v or "development").strip().lower()

    def validate_for_runtime(self) -> None:
        """Fail fast in production; warn loudly in development."""
        problems = []
        for field, dev_value in _DEV_DEFAULTS.items():
            if getattr(self, field) == dev_value:
                problems.append(f"{field.upper()} is still the development default")
        if not self.cred_enc_key:
            problems.append("CRED_ENC_KEY is not set (service credentials cannot be stored)")
        if "*" in self.cors_origin_list:
            problems.append("CORS_ORIGINS contains '*'")
        if len(self.jwt_secret_key) < 32:
            problems.append("JWT_SECRET_KEY is shorter than 32 characters")

        if not problems:
            return
        if self.is_production:
            msg = "\n  - ".join(["Refusing to start in production:"] + problems)
            print(msg, file=sys.stderr)
            raise SystemExit(1)
        print("[settings] DEVELOPMENT MODE — insecure configuration:", file=sys.stderr)
        for p in problems:
            print(f"  - {p}", file=sys.stderr)


@lru_cache
def get_settings() -> Settings:
    s = Settings()
    # Dev-only: a per-process random secret is safer than a shared known one,
    # but it logs everyone out on restart. Keep the known default so sessions
    # survive restarts during development; production must set it explicitly.
    if s.is_production and s.jwt_secret_key == _DEV_DEFAULTS["jwt_secret_key"]:
        pass  # validate_for_runtime() will abort
    return s


settings: Settings = get_settings()


def generate_secret(nbytes: int = 48) -> str:
    """Helper for docs/scripts: python -c 'from core.settings import generate_secret; print(generate_secret())'"""
    return secrets.token_urlsafe(nbytes)
