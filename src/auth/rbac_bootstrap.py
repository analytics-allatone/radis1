"""
auth/rbac_bootstrap.py — v9.3 startup migration for multi-organization tenancy / RBAC.

Idempotent; runs at every start (main.py lifespan, after the schema is in place):
  1. the Default organization exists (is_default) — every pre-9.3 row belongs to it;
  2. the built-in roles exist with their current definitions (auth/rbac.BUILTIN_ROLES);
  3. org-owned configuration rows with org_id NULL are put in the Default organization
     (and their org_id index exists);
  4. every user has a user_scopes row: pre-9.3 role mapped to a built-in role
     (super_admin → Super admin, admin → Org admin, analyst → Security analyst,
     view_only → Read-only), scope "all"; users.org_id set to Default.
Nothing is deleted or rewritten beyond filling NULLs; tokens issued before the upgrade keep
working (the principal is resolved from the user row).
"""
from __future__ import annotations

from sqlalchemy import inspect, select, text

from auth import rbac
from models.rbac_model import Organizations, Roles, UserScopes
from models.user_model import Users

# org-owned configuration tables that carry org_id (backfilled to Default). audit_logs also has
# org_id but is not backfilled (it can be large): NULL there means the Default organization.
ORG_OWNED_TABLES = [
    "users", "agents", "agent_groups", "services_credentials", "agent_enrollments", "credential_storage",
    "waf_sites", "syslog_sources", "network_devices", "cloud_accounts", "cloud_mon_accounts",
    "vpn_connections", "av_connectors", "entra_connectors", "email_connectors", "dashboards",
    "scheduled_reports", "alert_routing_rules", "blocked_ips", "software_blocks", "db_replication_pairs",
]
INDEXED_ONLY = ["audit_logs"]


def _existing(conn) -> dict:
    insp = inspect(conn)
    out = {}
    for t in ORG_OWNED_TABLES + INDEXED_ONLY:
        if insp.has_table(t):
            out[t] = {c["name"] for c in insp.get_columns(t)}
    return out


async def ensure_default_org(db) -> Organizations:
    org = (await db.execute(select(Organizations).where(Organizations.is_default.is_(True)))).scalars().first()
    if org:
        return org
    org = (await db.execute(select(Organizations).where(Organizations.slug == "default"))).scalars().first()
    if org:
        org.is_default = True
    else:
        org = Organizations(name="Default", slug="default", is_default=True, created_by="system (v9.3 upgrade)",
                            settings={"note": "Holds everything that existed before organizations were added."})
        db.add(org)
    await db.flush()
    return org


async def sync_builtin_roles(db) -> dict:
    by_key = {r.builtin_key: r for r in (await db.execute(
        select(Roles).where(Roles.builtin_key.isnot(None)))).scalars().all()}
    out = {}
    for b in rbac.BUILTIN_ROLES:
        r = by_key.get(b["key"])
        if r is None:
            r = Roles(builtin_key=b["key"], org_id=None, is_builtin=True, created_by="system")
            db.add(r)
        r.name, r.description, r.tier = b["name"], b["description"], b["tier"]
        r.permissions = rbac.normalize_permissions(b["permissions"])
        r.is_builtin, r.org_id = True, None
        out[b["key"]] = r
    await db.flush()
    return out


async def bootstrap(db) -> dict:
    """Runs the steps above in one transaction and returns what it did."""
    summary: dict = {}
    default = await ensure_default_org(db)
    roles = await sync_builtin_roles(db)

    conn = await db.connection()
    cols = await conn.run_sync(_existing)
    filled = {}
    for t, have in cols.items():
        if "org_id" not in have:
            continue
        await db.execute(text(f'CREATE INDEX IF NOT EXISTS "ix_{t}_org_id_v93" ON "{t}" (org_id)'))
        if t in ORG_OWNED_TABLES:
            n = (await db.execute(text(f'UPDATE "{t}" SET org_id = :d WHERE org_id IS NULL'),
                                  {"d": default.id})).rowcount
            if n:
                filled[t] = n
    summary["backfilled"] = filled

    have_scope = {u for (u,) in (await db.execute(select(UserScopes.user_id))).all()}
    mapped = 0
    for u in (await db.execute(select(Users))).scalars().all():
        if u.org_id is None:
            u.org_id = default.id
        if u.id in have_scope:
            continue
        key = rbac.LEGACY_ROLE_MAP.get(u.role or "", "read_only")
        db.add(UserScopes(user_id=u.id, role_id=roles[key].id, scope_kind="all", scope_ids=[],
                          updated_by="system (v9.3 upgrade)"))
        mapped += 1
    summary["users_mapped"] = mapped
    summary["default_org_id"] = default.id
    await db.commit()
    rbac.invalidate()
    return summary


async def run() -> None:
    """Startup hook (main.py)."""
    from db.db import get_async_session
    try:
        async with get_async_session() as db:
            s = await bootstrap(db)
        print(f"[rbac] organizations / roles ready: {s}")
    except Exception as e:  # noqa: BLE001 — the console must still start; requests fall back to legacy roles
        print(f"[rbac] bootstrap failed: {e!r}")
