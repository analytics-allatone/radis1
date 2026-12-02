"""
auth/rbac.py — v9.3 multi-organization tenancy and role based access, enforced in one place.

Concepts
  * Organization: an isolated tenant. Agents, groups, sites, users and org-owned configuration
    carry `org_id` (NULL = the Default organization, which holds everything that existed
    before 9.3).
  * Role: a permission matrix {module: none | read | write}. Module ids are the console's
    sidebar ids (frontend/src/Sidebar/navConfig.js) plus api-only modules ("response").
  * Scope: which agents of the organization a user sees — all, or only some sites / groups /
    agents.
  * Principal: the resolved caller of one request (user, effective organization, permissions,
    the agent names they may see).

Enforcement
  1. `rbac_guard` (HTTP middleware, registered in main.py) maps every /api/v1 path to a module
     (ROUTES), the method to read/write (with LEVEL_OVERRIDES for GETs that change things and
     POSTs that only read), and answers 403 with a clear message when the role lacks it. It
     also refuses, for principals limited to part of the data (another organization, or a
     site / group / agent scope), endpoints whose data is not filtered yet (COVERED lists the
     ones that are), and any request naming an agent the principal cannot see (query
     `agent_name` / `agent` / `agent_names`, `/agents/{name}`-style paths, JSON body
     `agent_name` / `agent_names` / `agents`).
  2. Endpoints that return agent data take `p: Principal = Depends(require(module))` and narrow
     their queries with `scope_query(q, p, Model.agent_name)` / `agent_clause(p, col)` /
     `visible(p, names)` / `keep_row(p, agent_name)`.

Super admins see every organization unless they pick one (header `X-Org: <id or slug>`; the
console's organization switcher sets it). Tokens keep the pre-9.3 `role` claim; the principal is
always resolved from the database, so role or scope changes apply within a few seconds.
"""
from __future__ import annotations

import contextvars
import json
import os
import re
import time
from dataclasses import dataclass, field
from typing import Iterable, Optional, Sequence, Union

from fastapi import Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy import false, or_, select

from auth.jwt_auth import bearer_scheme, decode_token

LEVELS = {"none": 0, "read": 1, "write": 2}

# ── module catalog (ids = sidebar ids) ────────────────────────────────────────
# agent_data: the module shows data that belongs to individual agents, so a principal limited to
# part of the agents must not open its unfiltered endpoints.
MODULES: list[dict] = [
    {"id": "desktop", "label": "Desktop", "section": "Overview", "agent_data": False},
    {"id": "overview", "label": "Overview", "section": "Overview", "agent_data": True},
    {"id": "dashboard", "label": "Dashboard (services, DB health, capacity)", "section": "Overview", "agent_data": True},
    {"id": "agents", "label": "Agents & installation", "section": "Overview", "agent_data": True},
    {"id": "groups", "label": "Groups", "section": "Overview", "agent_data": True},
    {"id": "soc", "label": "SOC Center", "section": "Monitoring", "agent_data": True},
    {"id": "identity", "label": "Identity (AD / PAM / Entra)", "section": "Monitoring", "agent_data": True},
    {"id": "xdr-map", "label": "XDR Map", "section": "Monitoring", "agent_data": True},
    {"id": "xdr-desktops", "label": "XDR Desktops (machines, processes, software)", "section": "Monitoring", "agent_data": True},
    {"id": "xdr-blocking", "label": "Blocking (IP / software / country)", "section": "Monitoring", "agent_data": True},
    {"id": "xdr-lists", "label": "Traffic lists (URL / address lists)", "section": "Monitoring", "agent_data": True},   # v9.28.0
    {"id": "xdr-hunt", "label": "Threat hunting (query endpoint telemetry)", "section": "Monitoring", "agent_data": True},   # v9.19.0 EDR
    {"id": "xdr-protect", "label": "Endpoint protection (policies, rules, detections, Mitigate)", "section": "Monitoring", "agent_data": True},   # v9.20.0
    {"id": "xdr-email", "label": "Email security", "section": "Monitoring", "agent_data": False},
    {"id": "awareness", "label": "Phishing simulation (security awareness)", "section": "Monitoring", "agent_data": False},   # v9.21.0
    {"id": "response", "label": "Response actions (kill, trace, deny-list)", "section": "Monitoring", "agent_data": True},
    {"id": "syslog", "label": "Firewall Logs", "section": "Monitoring", "agent_data": False},
    {"id": "network", "label": "Network Devices", "section": "Monitoring", "agent_data": False},
    {"id": "events", "label": "Events (detections)", "section": "Monitoring", "agent_data": True},
    {"id": "cloudmon", "label": "Cloud monitoring", "section": "Monitoring", "agent_data": False},
    {"id": "kubernetes", "label": "Kubernetes (clusters, pods, logs, actions)", "section": "Monitoring", "agent_data": True},   # v9.4
    {"id": "containers", "label": "Containers (Docker / Podman / Kubernetes nodes)", "section": "Monitoring", "agent_data": True},   # v9.4
    {"id": "grafana", "label": "Dashboards (builder)", "section": "Monitoring", "agent_data": True},
    {"id": "messages", "label": "Messages & channels", "section": "Monitoring", "agent_data": False},
    {"id": "activity", "label": "Activity Logs (audit trail)", "section": "Monitoring", "agent_data": False},
    {"id": "waf", "label": "WAF", "section": "Protection", "agent_data": False},
    {"id": "aiflows", "label": "AI & Data Flows", "section": "Protection", "agent_data": True},
    {"id": "apm", "label": "APM", "section": "Protection", "agent_data": True},
    {"id": "vapt", "label": "Vulnerabilities (incl. web scans)", "section": "Protection", "agent_data": True},
    {"id": "threat", "label": "Threat intelligence", "section": "Protection", "agent_data": True},
    {"id": "compliance", "label": "Compliance", "section": "Reports", "agent_data": True},
    {"id": "reports", "label": "SOC2 Reports", "section": "Reports", "agent_data": True},
    {"id": "policies", "label": "Policies", "section": "Administration", "agent_data": False},
    {"id": "integrations", "label": "Integrations & antivirus", "section": "Administration", "agent_data": True},
    {"id": "users", "label": "Users, roles & organizations", "section": "Administration", "agent_data": False},
    {"id": "settings", "label": "Settings (administration)", "section": "Administration", "agent_data": False},
    {"id": "cloud", "label": "Cloud & SSH keys", "section": "Administration", "agent_data": False},
    {"id": "vpn", "label": "VPN connections", "section": "Administration", "agent_data": False},
    {"id": "agent-updates", "label": "Agent updates", "section": "Administration", "agent_data": True},
    {"id": "backups", "label": "Backups (DB / app servers / RADIS)", "section": "Administration", "agent_data": True},
    {"id": "database", "label": "Database (indexes, table sizes, slow queries)", "section": "Administration", "agent_data": False},   # v9.5.3
]
MODULE_IDS = [m["id"] for m in MODULES]
# v9.19.0: modules added later take, in a role saved before they existed, the level of the module they grew out of
INHERIT = {"xdr-hunt": "events", "xdr-protect": "response", "xdr-lists": "xdr-blocking"}
_MODULE = {m["id"]: m for m in MODULES}


def _matrix(default: str, **over: str) -> dict:
    out = {m: default for m in MODULE_IDS}
    for k, v in over.items():
        out[k.replace("_", "-")] = v
    return out


# ── built-in roles (re-synced at every start; org_id NULL) ────────────────────
BUILTIN_ROLES: list[dict] = [
    {"key": "super_admin", "name": "Super admin", "tier": "super_admin",
     "description": "Everything, in every organization; creates organizations and switches between them.",
     "permissions": _matrix("write")},
    {"key": "org_admin", "name": "Org admin", "tier": "admin",
     "description": "Everything inside their own organization, including its users, roles and sites.",
     "permissions": _matrix("write")},
    {"key": "analyst", "name": "Security analyst", "tier": "analyst",
     "description": "Investigates and responds (kill, block, trace, acknowledge, antivirus actions); reads cloud / VPN / agent-update configuration; no user management or audit log.",
     "permissions": _matrix("write", users="none", activity="none", settings="read",
                            cloud="read", vpn="read", agent_updates="read", policies="read", backups="read",
                            database="read")},
    {"key": "operator", "name": "Operator", "tier": "analyst",
     "description": "Runs the fleet: installs and upgrades agents, groups, services, APM and network devices; reads the rest; no response actions.",
     "permissions": _matrix("read", agents="write", groups="write", dashboard="write", apm="write",
                            agent_updates="write", network="write", messages="write",
                            response="none", users="none", settings="none", activity="none", xdr_email="none",
                            backups="write", database="read")},
    {"key": "read_only", "name": "Read-only", "tier": "view_only",
     "description": "Reads every monitoring page; changes nothing; no user management or audit log.",
     "permissions": _matrix("read", users="none", settings="none", activity="none", database="none")},
    {"key": "auditor", "name": "Auditor", "tier": "view_only",
     "description": "Reads everything including users, roles and the audit trail; changes nothing.",
     "permissions": _matrix("read")},
]
_BUILTIN = {r["key"]: r for r in BUILTIN_ROLES}
# pre-9.3 role name → built-in role
LEGACY_ROLE_MAP = {"super_admin": "super_admin", "admin": "org_admin", "analyst": "analyst",
                   "view_only": "read_only", "viewer": "read_only"}
SCOPE_KINDS = ("all", "sites", "groups", "agents")


def normalize_permissions(perms: Optional[dict]) -> dict:
    """{module: level} for every known module; unknown modules dropped, bad levels → none."""
    perms = perms or {}
    out = {m: (perms.get(m) if perms.get(m) in LEVELS else "none") for m in MODULE_IDS}
    for m, parent in INHERIT.items():          # a role saved before the module existed: the level of its parent
        if m not in perms:
            out[m] = out.get(parent, "none")
    return out


def tier_for(perms: dict) -> str:
    """Pre-9.3 role name a custom role passes as: admin when it may manage users, analyst when it
    may change anything, view_only otherwise."""
    p = normalize_permissions(perms)
    if p.get("users") == "write":
        return "admin"
    if any(v == "write" for v in p.values()):
        return "analyst"
    return "view_only"


# ── path → module ─────────────────────────────────────────────────────────────
# Paths are relative to /api/v1. First match wins. A tuple means "any of these modules".
# "*" means any signed-in user (the endpoint filters by scope itself). None: no module (self-service).
ModuleSpec = Union[None, str, tuple]
ROUTES: list[tuple[re.Pattern, ModuleSpec]] = [(re.compile(p), m) for p, m in [
    (r"^/(me|me/.*|2fa/.*|login(/.*)?|signup|refresh-access-token)$", None),
    (r"^/(forgot-password|verify-code|reset-password)$", None),   # self-service password reset (public, no token)
    (r"^/rbac/(me|context)$", None),
    (r"^/rbac/", "users"),
    (r"^/(get-users|create-user|update-user|delete-user)$", "users"),
    (r"^/audit-logs$", "activity"),
    (r"^/overview/", ("overview", "desktop", "dashboard")),
    (r"^/(get-alerts|alerts-summary)$", ("events", "soc", "overview")),
    (r"^/detections/", ("soc", "events")),
    (r"^/(get-agents|existing-groups|is-valid-agent-name)$", "*"),
    (r"^/(toggle_status|running_threads|available-services|add-credential|delete-credential|pause-service"
     r"|restart-service|agent-installation-command)$", "agents"),
    (r"^/agents/install/", "agents"),
    (r"^/agents/", "agents"),
    (r"^/monitor-credentials(/|$)", ("dashboard", "agents")),   # v9.3 per-technology credentials
    (r"^/events/allowlist(/|$)", "events"),                     # v9.3 events allowlist
    (r"^/vuln/", "vapt"),                                        # v9.3 vulnerabilities
    (r"^/containers(/|$)", ("containers", "xdr-desktops")),      # v9.4 containers (custom roles saved before 9.4: Desktops level)
    (r"^/backups(/|$)", "backups"),                              # v9.3 backups
    (r"^/admin/database(/|$)", "database"),                      # v9.5.3 database indexes / sizes / slow queries
    (r"^/patching/", "compliance"),                               # v9.3 patch install / rollback / OS upgrade
    (r"^/agent-enroll/(revoke|pending)$", "agents"),
    (r"^/agent-health", "agents"),
    (r"^/agent-components", ("dashboard", "agents")),
    (r"^/capacity-monitoring/", ("dashboard", "reports")),
    (r"^/api/db/", "dashboard"),
    (r"^/db/replication/", "dashboard"),
    (r"^/soc2-report/", "reports"),
    (r"^/(channel-accounts|communication-channels|communication|teams-login|add-communication-channels"
     r"|delete-communicaiton-channel)(/|$)", "messages"),
    (r"^/syslog/", "syslog"),
    (r"^/xdr/country/[^/]+/(un)?block$", "xdr-blocking"),
    (r"^/xdr/desktops?(/|$)", ("xdr-desktops", "xdr-map")),      # v9.3 Desktops list / drill-down
    (r"^/xdr/", "xdr-map"),
    (r"^/netmon/", "network"),
    (r"^/aiflows/", "aiflows"),
    (r"^/waf/autoscale/", "waf"),                                # v9.4 HA group autoscaling (Scaling tab)
    (r"^/waf(-cloud|-gateway)?/", "waf"),
    (r"^/response/actions$", ("response", "xdr-blocking")),
    (r"^/response/(kill|trace|traces|actions|processes|deny-list|software-disable)(/|$)", "response"),
    (r"^/response/traffic-lists(/|$)", "xdr-lists"),   # v9.28.0
    (r"^/response/", "xdr-blocking"),
    (r"^/email/", "xdr-email"),
    (r"^/apm/workflow(/|$)", "apm"),                             # v9.4 APM process workflow (DB kills also check dashboard)
    (r"^/apm/", "apm"),
    (r"^/admin/", "settings"),
    (r"^/integrations/", "integrations"),
    (r"^/av/", "integrations"),
    (r"^/vapt/", "vapt"),
    (r"^/cloud/", "cloud"),
    (r"^/threat/", "threat"),
    (r"^/vpn/", "vpn"),
    (r"^/cloudmon/", "cloudmon"),
    (r"^/k8s/", "kubernetes"),                                    # v9.4 Kubernetes monitoring
    (r"^/dashboards(/|$)", "grafana"),
    (r"^/agent-(releases|updates)(/|$)", "agent-updates"),
    (r"^/identity/", "identity"),
    (r"^/compliance/(routing-rules|sources)$", ("compliance", "policies")),
    (r"^/compliance/", "compliance"),
]]

# GETs that change something (→ write) and POSTs that only read (→ read)
LEVEL_OVERRIDES: list[tuple[re.Pattern, str, str]] = [(re.compile(p), meth, lvl) for p, meth, lvl in [
    (r"^/(toggle_status|pause-service|restart-service|agent-installation-command)$", "GET", "write"),
    (r"^/vpn/server/enroll-command$", "GET", "write"),
    (r"^/dashboards/query$", "POST", "read"),
    # personal dashboards are the user's own workspace (the endpoint lets only the owner / an admin
    # change one): viewers keep creating and saving their own, as before 9.3
    (r"^/dashboards(/import)?$", "POST", "read"),
    (r"^/dashboards/\d+$", "PUT", "read"),
    (r"^/dashboards/\d+$", "DELETE", "read"),
    (r"^/dashboards/\d+/(duplicate|versions/\d+/restore)$", "POST", "read"),
    (r"^/dashboards/\d+/home$", "PUT", "read"),
    (r"^/soc2-report/fleet-pdf$", "POST", "read"),
    (r"^/response/software/preview$", "POST", "read"),
    (r"^/agent-health/profile$", "POST", "read"),
    (r"^/agent-updates/jobs/\d+/fetch-log$", "POST", "read"),
    (r"^/events/allowlist/preview$", "POST", "read"),
    (r"^/patching/(plan|schedules/preview|os-upgrade/check-plan)$", "POST", "read"),
    (r"^/containers/k8s/daemonset\.yaml$", "GET", "write"),     # v9.4: creates the cluster's enrollment token
    (r"^/waf/(url-check|hosts/dns-check|redirects/test|sites/\d+/routing/test)$", "POST", "read"),
]]

# Endpoints whose data is filtered by organization and agent scope (or that act on one named
# agent, which the guard checks). Principals limited to part of the data may use only these —
# everything else answers 403 for them until it is covered (see RBAC-COVERAGE.md).
COVERED: list[re.Pattern] = [re.compile(p) for p in [
    r"^/rbac/.*$", r"^/(get-users|create-user|update-user|delete-user)$", r"^/audit-logs$",
    r"^/overview/summary$",
    r"^/get-alerts$", r"^/alerts-summary$",
    r"^/get-agents$", r"^/existing-groups$", r"^/is-valid-agent-name$",
    r"^/(toggle_status|available-services|pause-service|restart-service|agent-installation-command)$",
    r"^/agents/[^/]+(/removal)?$", r"^/agent-health(/profile)?$", r"^/agent-enroll/pending$",
    r"^/xdr/(connections|flows|summary|process|file)$", r"^/xdr/country/[^/]+$",
    r"^/compliance/posture$", r"^/compliance/posture/[^/]+/scan$", r"^/compliance/inventory$",
    r"^/soc2-report/(file|network|process|auth|usb)$", r"^/soc2-report/[^/]+/events$",
    r"^/response/(actions|traces|processes)$", r"^/response/(kill|trace)$", r"^/response/trace/[^/]+$",
    r"^/agent-updates/agents/[^/]+$",
    r"^/xdr/desktops$", r"^/xdr/desktop/[^/]+(/live|/software/refresh)?$",   # v9.3 (desktop: agent in path, checked by the guard)
    r"^/apm/workflow(/targets|/snapshots|/diff|/settings|/kill-process|/db-kill)?$",   # v9.4 one named agent; peers filtered
    r"^/containers$", r"^/containers/(hosts|flow-map|k8s/clusters)$", r"^/containers/agent/[^/]+(/.*)?$",   # v9.4 (filtered by agent scope)
    r"^/containers/k8s/(daemonset\.yaml|clusters/[^/]+/(rotate|revoke))$",   # v9.4 (token in the caller's organization)
]]

# Paths with the agent name in them (checked by the guard like an `agent_name` parameter)
AGENT_PATHS: list[re.Pattern] = [re.compile(p) for p in [
    r"^/agents/(?!install/)([^/]+)", r"^/agent-updates/agents/([^/]+)", r"^/patching/agents/([^/]+)", r"^/xdr/desktop/([^/]+)", r"^/compliance/posture/([^/]+)/scan$",
]]
AGENT_PATHS.append(re.compile(r"^/containers/agent/([^/]+)"))   # v9.4 containers drill-down
AGENT_PARAMS = ("agent_name", "agent", "agent_names")
AGENT_BODY_KEYS = ("agent_name", "agent", "agent_names", "agents")


def module_for(path: str) -> tuple[bool, ModuleSpec]:
    """(matched, module spec) for a path relative to /api/v1."""
    for rx, mod in ROUTES:
        if rx.match(path):
            return True, mod
    return False, None


def level_for(method: str, path: str) -> str:
    for rx, meth, lvl in LEVEL_OVERRIDES:
        if meth == method and rx.match(path):
            return lvl
    return "read" if method in ("GET", "HEAD", "OPTIONS") else "write"


def is_covered(path: str) -> bool:
    return any(rx.match(path) for rx in COVERED)


def covered_modules() -> set[str]:
    """Modules with at least one covered path (their page can open for a limited principal)."""
    probe = {
        "overview": "/overview/summary", "events": "/get-alerts", "soc": "/get-alerts", "agents": "/get-agents",
        "groups": "/existing-groups", "xdr-map": "/xdr/connections", "compliance": "/compliance/posture",
        "reports": "/soc2-report/file", "response": "/response/actions", "users": "/rbac/users",
        "activity": "/audit-logs", "desktop": "/overview/summary",
        # "dashboard" is not listed: its services / DB health panels (/api/db/*) are not separated yet
    }
    return {m for m, p in probe.items() if is_covered(p)}


# ── principal ─────────────────────────────────────────────────────────────────
@dataclass
class Principal:
    user_id: int
    email: str
    name: Optional[str]
    tier: str                         # pre-9.3 role name (token `role` claim)
    role_id: Optional[int]
    role_name: str
    builtin_key: Optional[str]
    is_super: bool
    home_org_id: int
    org_id: Optional[int]             # effective organization; None = all organizations (super admin)
    default_org_id: int
    permissions: dict
    scope_kind: str = "all"
    scope_ids: list = field(default_factory=list)
    agent_mode: str = "all"           # all | in | not_in
    agent_names: frozenset = frozenset()
    others_have_agents: bool = False  # another organization owns agents (Default-org isolation)

    # levels
    def level(self, module: str) -> str:
        if self.is_super:
            return "write"
        return self.permissions.get(module, "none")

    def can(self, module: ModuleSpec, level: str = "read") -> bool:
        if module is None or module == "*":
            return True
        mods = module if isinstance(module, tuple) else (module,)
        need = LEVELS[level]
        return any(LEVELS.get(self.level(m), 0) >= need for m in mods)

    # data limits
    @property
    def all_orgs(self) -> bool:
        return self.org_id is None

    @property
    def scoped(self) -> bool:
        return self.scope_kind != "all" and not self.is_super

    @property
    def tenant(self) -> bool:
        """Works inside an organization other than Default."""
        return self.org_id is not None and self.org_id != self.default_org_id

    @property
    def limited(self) -> bool:
        """Must only use COVERED endpoints for agent data. The whole Default organization is limited too
        once another organization owns agents — unless RBAC_DEFAULT_ORG_UNSEPARATED=allow (see below)."""
        default_limited = self.org_id is not None and self.others_have_agents and not DEFAULT_ORG_SEES_UNSEPARATED
        return self.tenant or self.scoped or default_limited

    @property
    def org_level(self) -> bool:
        """Sees data that is not tied to an agent (firewall rows, alerts without an agent):
        all organizations, or the whole Default organization."""
        return self.org_id is None or (self.org_id == self.default_org_id and not self.scoped)

    def claims(self) -> dict:
        return {"id": self.user_id, "email": self.email, "role": self.tier}


# RBAC_DEFAULT_ORG_UNSEPARATED=allow: users of the Default organization with scope "all" keep opening the
# modules that are not separated per organization yet (they then see every organization's agents there, as
# before 9.3). Default "deny": those modules are refused to them once another organization owns agents.
DEFAULT_ORG_SEES_UNSEPARATED = os.getenv("RBAC_DEFAULT_ORG_UNSEPARATED", "deny").strip().lower() == "allow"

_current: contextvars.ContextVar[Optional[Principal]] = contextvars.ContextVar("rbac_principal", default=None)


def current_principal() -> Optional[Principal]:
    """The principal of the request being served (set by the guard / `require`), or None."""
    return _current.get()


# ── directory (organizations + agents), cached briefly ────────────────────────
@dataclass
class _AgentRow:
    id: int
    name: str
    org_id: int
    group_id: Optional[int]
    site_id: Optional[int]


@dataclass
class Directory:
    default_org_id: int
    orgs: dict                       # id → {"id","name","slug","is_default"}
    agents: list                     # [_AgentRow]
    group_site: dict                 # group id → site id
    group_org: dict                  # group id → org id
    loaded: float = 0.0

    def org_by_ref(self, ref: str) -> Optional[dict]:
        ref = (ref or "").strip()
        if not ref:
            return None
        if ref.isdigit():
            return self.orgs.get(int(ref))
        return next((o for o in self.orgs.values() if o["slug"] == ref.lower()), None)


_DIR: Optional[Directory] = None
_DIR_TTL = 10.0
_PCACHE: dict = {}
_PCACHE_TTL = 5.0


def invalidate() -> None:
    """Forget cached organizations / agents / principals (after a change to any of them)."""
    global _DIR
    _DIR = None
    _PCACHE.clear()


async def directory(db=None) -> Directory:
    global _DIR
    if _DIR is not None and time.monotonic() - _DIR.loaded < _DIR_TTL:
        return _DIR
    from models.agent_model import Agents, AgentGroups
    from models.rbac_model import Organizations

    async def _load(s):
        orgs = {o.id: {"id": o.id, "name": o.name, "slug": o.slug, "is_default": bool(o.is_default)}
                for o in (await s.execute(select(Organizations).order_by(Organizations.id))).scalars().all()}
        default = next((o["id"] for o in orgs.values() if o["is_default"]), None)
        if default is None:
            default = min(orgs) if orgs else 0
        groups = (await s.execute(select(AgentGroups.id, AgentGroups.org_id, AgentGroups.site_id))).all()
        agents = [_AgentRow(i, n, o or default, g, st) for i, n, o, g, st in (await s.execute(
            select(Agents.id, Agents.agent_name, Agents.org_id, Agents.group_id, Agents.site_id))).all()]
        return Directory(default, orgs, agents, {g: st for g, _o, st in groups},
                         {g: (o or default) for g, o, _st in groups}, time.monotonic())

    if db is not None:
        _DIR = await _load(db)
    else:
        from db.db import get_async_session
        async with get_async_session() as s:
            _DIR = await _load(s)
    return _DIR


def _agent_filter(d: Directory, org_id: Optional[int], kind: str, ids: Sequence) -> tuple[str, frozenset, bool]:
    others = any(a.org_id != d.default_org_id for a in d.agents)
    if org_id is None:
        return "all", frozenset(), others
    org_agents = [a for a in d.agents if a.org_id == org_id]
    if kind == "all":
        if org_id == d.default_org_id:
            outside = frozenset(a.name for a in d.agents if a.org_id != d.default_org_id)
            return ("not_in", outside, others) if outside else ("all", frozenset(), others)
        return "in", frozenset(a.name for a in org_agents), others
    wanted = {int(i) for i in ids or [] if str(i).lstrip("-").isdigit()}
    if kind == "agents":
        sel = [a for a in org_agents if a.id in wanted]
    elif kind == "groups":
        sel = [a for a in org_agents if a.group_id in wanted]
    elif kind == "sites":
        sel = [a for a in org_agents if a.site_id in wanted or d.group_site.get(a.group_id) in wanted]
    else:
        sel = []
    return "in", frozenset(a.name for a in sel), others


class OrgRefError(HTTPException):
    pass


# token `role` claim → the most a request carrying it may do (a token never grants more than the
# role it was minted with; a role lowered since then applies at once, a raised one at the next refresh)
_CLAIM_CEILING = {"super_admin": "write", "admin": "write", "analyst": "write", "view_only": "read", "viewer": "read"}


def _cap(perms: dict, claim_role: Optional[str]) -> dict:
    ceiling = _CLAIM_CEILING.get(claim_role or "", "read")
    out = {}
    for m, lvl in perms.items():
        top = ceiling
        if m == "users" and claim_role == "analyst":
            top = "read"
        out[m] = lvl if LEVELS[lvl] <= LEVELS[top] else top
    return out


async def resolve_principal(claims: dict, x_org: Optional[str] = None, db=None) -> Principal:
    """Builds the principal for a decoded access token: re-reads the user (401 when disabled), their
    role and scope, and the organization directory. The role's permissions are capped by the token's
    `role` claim. A token whose user row does not exist (service / pre-9.3 tokens, a deleted user until
    the token expires) is treated as the built-in role of its `role` claim in its `org` claim's
    organization (Default when absent). A super admin's `x_org` (organization id or slug; empty /
    "all" = every organization) selects the organization they work in; it is ignored for everyone else."""
    key = (claims.get("id"), claims.get("role"), claims.get("org"), (x_org or "").strip().lower())
    hit = _PCACHE.get(key)
    if hit and time.monotonic() - hit[0] < _PCACHE_TTL:
        return hit[1]
    from models.user_model import Users
    from models.rbac_model import Roles, UserScopes

    async def _builtin(s, bkey):
        role = (await s.execute(select(Roles).where(Roles.builtin_key == bkey))).scalars().first()
        if role is None:   # before the first bootstrap: the definition itself
            b = _BUILTIN[bkey]
            role = Roles(id=None, name=b["name"], permissions=b["permissions"], builtin_key=bkey,
                         tier=b["tier"], is_builtin=True, org_id=None)
        return role

    async def _load(s):
        u = None
        if isinstance(claims.get("id"), int):
            u = (await s.execute(select(Users).where(Users.id == claims["id"]))).scalars().first()
        if u is not None and u.is_active is False:
            raise HTTPException(status_code=401, detail="Account unavailable")
        us = role = None
        if u is not None:
            us = (await s.execute(select(UserScopes).where(UserScopes.user_id == u.id))).scalars().first()
            if us and us.role_id:
                role = (await s.execute(select(Roles).where(Roles.id == us.role_id))).scalars().first()
        if role is None:
            role = await _builtin(s, LEGACY_ROLE_MAP.get((u.role if u else claims.get("role")) or "", "read_only"))
        d = await directory(s)
        return u, us, role, d

    if db is not None:
        u, us, role, d = await _load(db)
    else:
        from db.db import get_async_session
        async with get_async_session() as s:
            u, us, role, d = await _load(s)

    claim_role = claims.get("role")
    if u is not None:
        home = u.org_id or d.default_org_id
    else:
        home = claims.get("org") or d.default_org_id
        if d.orgs and home not in d.orgs:
            raise HTTPException(status_code=401, detail="Account unavailable")
    is_super = role.builtin_key == "super_admin" and claim_role == "super_admin"
    perms = _cap(normalize_permissions(role.permissions), claim_role)
    if role.org_id is not None and role.org_id != home:
        perms = normalize_permissions({})          # a role of another organization grants nothing
    org_id: Optional[int] = home
    if is_super:
        ref = (x_org or "").strip()
        if ref and ref.lower() != "all":
            o = d.org_by_ref(ref)
            if o is None:
                raise OrgRefError(status_code=400, detail=f"Unknown organization {ref!r} (X-Org header)")
            org_id = o["id"]
        else:
            org_id = None
    kind = "all" if is_super else ((us.scope_kind if us else "all") or "all")
    ids = list((us.scope_ids if us else []) or [])
    mode, names, others = _agent_filter(d, org_id, kind, ids)
    p = Principal(user_id=u.id if u else claims.get("id"), email=u.email if u else (claims.get("email") or ""),
                  name=u.name if u else None, tier=claim_role or role.tier or "view_only",
                  role_id=role.id, role_name=role.name, builtin_key=role.builtin_key, is_super=is_super,
                  home_org_id=home, org_id=org_id, default_org_id=d.default_org_id, permissions=perms,
                  scope_kind=kind, scope_ids=ids, agent_mode=mode, agent_names=names, others_have_agents=others)
    if len(_PCACHE) > 2000:
        _PCACHE.clear()
    _PCACHE[key] = (time.monotonic(), p)
    return p


# ── checks ────────────────────────────────────────────────────────────────────
def module_label(module: ModuleSpec) -> str:
    mods = module if isinstance(module, tuple) else (module,)
    return " / ".join(_MODULE.get(m, {"label": m})["label"] for m in mods if m)


def denial(p: Principal, module: ModuleSpec, level: str, path: str) -> Optional[str]:
    """Why this principal may not do `level` on `module` at `path` (None when allowed)."""
    if module is None:
        return None
    if not p.can(module, level):
        have = max((p.level(m) for m in (module if isinstance(module, tuple) else (module,))
                    if m != "*"), key=lambda v: LEVELS[v], default="none")
        if have == "read" and level == "write":
            return (f"Read-only access: your role '{p.role_name}' can view {module_label(module)} "
                    f"but not change it.")
        return f"Your role '{p.role_name}' has no access to {module_label(module)}."
    if p.limited and not is_covered(path):
        mods = module if isinstance(module, tuple) else (module,)
        if p.tenant:
            return (f"{module_label(module)} is not separated per organization yet: it is available in the "
                    f"Default organization only"
                    + (" (or with 'All organizations' in the organization switcher)." if p.is_super else "."))
        if p.scoped and any(_MODULE.get(m, {}).get("agent_data") for m in mods):
            return (f"{module_label(module)} is not filtered by agent scope yet: users limited to some "
                    f"sites, groups or agents cannot open it.")
        if p.others_have_agents and any(_MODULE.get(m, {}).get("agent_data") for m in mods):
            return (f"{module_label(module)} is not separated per organization yet and other organizations "
                    f"own agents, so it would show their data: "
                    + ("choose 'All organizations' in the organization switcher to open it."
                       if p.is_super else "ask a super admin."))
    return None


def effective_permissions(p: Principal) -> dict:
    """{module: none|read|write} after organization / scope limits — what the console shows."""
    cov = covered_modules()
    out = {}
    for m in MODULE_IDS:
        lvl = p.level(m)
        if lvl != "none" and p.limited and m not in cov:
            meta = _MODULE[m]
            if p.tenant or meta["agent_data"]:
                lvl = "none"
        out[m] = lvl
    return out


def can_see_agent(p: Principal, name: Optional[str]) -> bool:
    if p.agent_mode == "all":
        return True
    if not name:
        return p.org_level
    if p.agent_mode == "in":
        return name in p.agent_names
    return name not in p.agent_names


def visible(p: Principal, names: Iterable[str]) -> list[str]:
    return [n for n in names if can_see_agent(p, n)]


def keep_row(p: Principal, agent_name: Optional[str], org_level_row: bool = False) -> bool:
    """For Python-side filtering: an agent row is kept when the agent is visible; a row that is
    not tied to an agent (firewall, entity alert) when the principal sees organization-level data."""
    if org_level_row:
        return p.org_level
    return can_see_agent(p, agent_name)


def agent_clause(p: Principal, column):
    """SQL condition limiting `column` (an agent name column) to the principal's agents, or None."""
    if p.agent_mode == "all":
        return None
    if p.agent_mode == "in":
        cond = column.in_(sorted(p.agent_names)) if p.agent_names else false()
        return cond
    return or_(column.is_(None), column.notin_(sorted(p.agent_names)))


def scope_query(query, p: Principal, column):
    """`query.where(agent_clause(...))` when the principal is limited, else the query unchanged."""
    c = agent_clause(p, column)
    return query.where(c) if c is not None else query


def sql_agent_filter(p: Principal, column: str = "agent_name", param: str = "rbac_agents") -> tuple[str, dict]:
    """(" AND …", params) for raw SQL text queries: limits `column` to the principal's agents
    ("" and {} when unrestricted)."""
    if p.agent_mode == "all":
        return "", {}
    names = sorted(p.agent_names)
    if p.agent_mode == "in":
        return f" AND {column} = ANY(:{param})", {param: names}
    return f" AND ({column} IS NULL OR NOT ({column} = ANY(:{param})))", {param: names}


def org_clause(p: Principal, column):
    """SQL condition limiting an `org_id` column to the principal's organization (NULL counts as
    Default), or None for all organizations."""
    if p.org_id is None:
        return None
    if p.org_id == p.default_org_id:
        return or_(column == p.org_id, column.is_(None))
    return column == p.org_id


def scope_groups(query, p: Principal):
    """Limits a select over AgentGroups to the principal's organization."""
    from models.agent_model import AgentGroups
    c = org_clause(p, AgentGroups.org_id)
    return query.where(c) if c is not None else query


def group_visible(p: Principal, group_id: Optional[int]) -> bool:
    """A scoped principal sees the groups of their scope (kind groups) or those holding one of their agents."""
    if not p.scoped:
        return True
    if p.scope_kind == "groups":
        return group_id in {int(i) for i in p.scope_ids}
    d = _DIR
    if d is None:
        return False
    return any(a.group_id == group_id and a.name in p.agent_names for a in d.agents)


def ensure_agent(p: Principal, name: Optional[str]) -> None:
    if name and not can_see_agent(p, name):
        raise HTTPException(status_code=403, detail=f"You do not have access to agent {name!r} "
                                                     f"(outside your organization or scope).")


def require(module: ModuleSpec, level: str = "read"):
    """FastAPI dependency: the caller's Principal, after checking `level` on `module` (403 with a
    clear message otherwise). Reuses the principal the guard resolved for this request."""
    async def dep(request: Request, credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme)) -> Principal:
        p = getattr(request.state, "principal", None)
        if p is None:
            claims = decode_token(credentials.credentials, expected_type="access")
            p = await resolve_principal(claims, request.headers.get("x-org"))
            request.state.principal = p
        _current.set(p)
        if not p.can(module, level):
            raise HTTPException(status_code=403, detail=denial(p, module, level, "") or "Forbidden")
        return p
    return dep


def require_super():
    async def dep(p: Principal = Depends(require("users", "read"))) -> Principal:
        if not p.is_super:
            raise HTTPException(status_code=403, detail="Only a super admin can manage organizations.")
        return p
    return dep


# ── middleware ────────────────────────────────────────────────────────────────
PREFIX = "/api/v1"


def _names_from(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [s.strip() for s in value.split(",") if s.strip()]
    if isinstance(value, list):
        return [str(v).strip() for v in value if isinstance(v, (str, int)) and str(v).strip()]
    return []


async def _named_agents(request: Request, rel: str) -> list[str]:
    names: list[str] = []
    for rx in AGENT_PATHS:
        m = rx.match(rel)
        if m:
            from urllib.parse import unquote
            names.append(unquote(m.group(1)))
    for k in AGENT_PARAMS:
        for v in request.query_params.getlist(k):
            names += _names_from(v)
    if request.method in ("POST", "PUT", "PATCH", "DELETE") and \
            "json" in (request.headers.get("content-type") or "") and \
            int(request.headers.get("content-length") or 0) <= 2_000_000:
        try:
            body = json.loads(await request.body() or b"null")
        except (ValueError, UnicodeDecodeError):
            body = None
        if isinstance(body, dict):
            for k in AGENT_BODY_KEYS:
                names += _names_from(body.get(k))
    return names


async def _audit_denied(request: Request, p: Principal, module, level: str, reason: str) -> None:
    try:
        from db.db import get_async_session
        from models.audit_log_model import AuditLogs
        from utils.rate_limit import client_ip
        async with get_async_session() as db:
            db.add(AuditLogs(actor_id=p.user_id, actor_email=p.email, actor_role=p.tier, action="rbac.denied",
                             target_type="module", target_id=module_label(module)[:200], outcome="failure",
                             source_ip=client_ip(request), user_agent=request.headers.get("user-agent"),
                             org_id=p.org_id or p.home_org_id,
                             detail={"method": request.method, "path": request.url.path, "level": level,
                                     "reason": reason}))
            await db.commit()
    except Exception as e:  # noqa: BLE001 — auditing never breaks the request
        print(f"[rbac] denial not audited: {e!r}")


async def rbac_guard(request: Request, call_next):
    """HTTP middleware: module read/write permission, organization / scope coverage and named-agent
    checks for every /api/v1 request that carries a user's bearer token. Requests without one
    (login, agents, gateways, one-time tokens) pass through to their own authentication."""
    path = request.url.path
    if not path.startswith(PREFIX + "/") or request.method == "OPTIONS":
        return await call_next(request)
    auth = request.headers.get("authorization") or ""
    if not auth.lower().startswith("bearer "):
        return await call_next(request)
    rel = path[len(PREFIX):]
    matched, module = module_for(rel)
    if not matched or module is None:
        if not (rel.startswith("/rbac/") or rel == "/me"):
            return await call_next(request)
    try:
        claims = decode_token(auth.split(" ", 1)[1].strip(), expected_type="access")
    except HTTPException:
        return await call_next(request)          # the route answers 401 itself
    try:
        p = await resolve_principal(claims, request.headers.get("x-org"))
    except HTTPException as e:
        return JSONResponse({"detail": e.detail}, status_code=e.status_code)
    request.state.principal = p
    _current.set(p)
    if not matched or module is None:
        return await call_next(request)
    level = level_for(request.method, rel)
    reason = denial(p, module, level, rel)
    if reason is None and p.agent_mode != "all":
        bad = [n for n in await _named_agents(request, rel) if not can_see_agent(p, n)]
        if bad:
            reason = f"You do not have access to agent {bad[0]!r} (outside your organization or scope)."
    if reason:
        if level == "write":
            await _audit_denied(request, p, module, level, reason)
        return JSONResponse({"detail": reason, "module": module if isinstance(module, str) else list(module),
                             "required": level}, status_code=403)
    return await call_next(request)


# ── /me payload ───────────────────────────────────────────────────────────────
async def me_payload(p: Principal) -> dict:
    """What the console needs to render menus and read-only pages for this principal."""
    d = await directory()
    orgs = [d.orgs[i] for i in sorted(d.orgs)] if p.is_super else \
        [d.orgs[p.home_org_id]] if p.home_org_id in d.orgs else []
    cur = d.orgs.get(p.org_id) if p.org_id is not None else None
    return {
        "role_id": p.role_id, "role_name": p.role_name, "role_key": p.builtin_key, "tier": p.tier,
        "is_super_admin": p.is_super,
        "organization": cur, "home_organization": d.orgs.get(p.home_org_id), "all_organizations": p.org_id is None,
        "organizations": orgs,
        "permissions": {m: p.level(m) for m in MODULE_IDS},
        "effective_permissions": effective_permissions(p),
        "scope": {"kind": p.scope_kind, "ids": p.scope_ids,
                  "agent_count": None if p.agent_mode != "in" else len(p.agent_names)},
        "limited": p.limited,
    }
