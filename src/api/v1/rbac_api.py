"""
api/v1/rbac_api.py — v9.3 organizations, sites, roles, users and scopes (Users page).

Every route is under /rbac and needs the "users" module (read for GET, write otherwise); the
guard in auth/rbac.py checks that before the handler runs. Organization management is for super
admins only. Everyone else works inside their own organization; a super admin works in the
organization chosen with the X-Org header (or across all of them when none is chosen).
Every change writes an audit entry (rbac.*).

GET    /rbac/catalog                         modules, built-in roles, scope kinds
GET    /rbac/context                         the caller's own permissions (any signed-in user)
GET    /rbac/organizations                   organizations with user / agent / site counts
POST   /rbac/organizations                   create (super admin)
PUT    /rbac/organizations/{id}              rename / settings (super admin)
DELETE /rbac/organizations/{id}              delete an empty organization (super admin)
PUT    /rbac/organizations/{id}/agents       move agents into the organization (super admin)
GET    /rbac/sites                           sites with agent / group counts
POST   /rbac/sites   PUT/DELETE /rbac/sites/{id}
PUT    /rbac/sites/{id}/members              which agents and groups belong to the site
GET    /rbac/roles                           built-in + custom roles with user counts
POST   /rbac/roles   PUT/DELETE /rbac/roles/{id}
GET    /rbac/users                           users with role, scope and organization
POST   /rbac/users   PUT/DELETE /rbac/users/{id}
POST   /rbac/users/{id}/reset-2fa            turn off the user's 2FA (they enrol again)
POST   /rbac/users/{id}/password             set a new password
GET    /rbac/scope-options                   sites / groups / agents for the scope picker
"""
from __future__ import annotations

import re
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from auth import rbac
from auth.crypto import hash_password
from auth.rbac import Principal, require, require_super
from db.db import get_async_db
from models.agent_model import AgentGroups, Agents
from models.rbac_model import Organizations, OrgSites, Roles, UserScopes
from models.user_model import Users
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit
from utils.password_policy import validate_password

rbac_router = APIRouter(prefix="/rbac")

READ = require("users", "read")
WRITE = require("users", "write")
_SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")


def _iso(v):
    return v.isoformat() if hasattr(v, "isoformat") else v


def _target_org(p: Principal, org_id: Optional[int] = None) -> int:
    """The organization a change applies to: the caller's working organization; a super admin
    working across all organizations names it (org_id) or gets the Default organization."""
    if p.is_super:
        if org_id:
            return int(org_id)
        return p.org_id or p.default_org_id
    if org_id and int(org_id) != p.home_org_id:
        raise HTTPException(status_code=403, detail="You can only manage your own organization.")
    return p.home_org_id


def _in_org(p: Principal, row_org: Optional[int]) -> bool:
    org = row_org or p.default_org_id
    if p.is_super:
        return p.org_id is None or org == p.org_id
    return org == p.home_org_id


async def _org_or_404(db, oid: int) -> Organizations:
    o = (await db.execute(select(Organizations).where(Organizations.id == oid))).scalars().first()
    if not o:
        raise HTTPException(status_code=404, detail="Organization not found")
    return o


# ── catalog / own context ─────────────────────────────────────────────────────

@rbac_router.get("/catalog")
async def catalog(p: Principal = Depends(READ)):
    """Returns the permission catalog for the role editor: every module (id = console menu id, label, menu
    section, whether it holds per-agent data), the levels none/read/write, the built-in roles with their
    permission matrices and pre-9.3 role tier, and the scope kinds (all, sites, groups, agents)."""
    return standard_success_response(data={
        "modules": rbac.MODULES, "levels": list(rbac.LEVELS),
        "builtin_roles": [{"key": b["key"], "name": b["name"], "description": b["description"], "tier": b["tier"],
                           "permissions": rbac.normalize_permissions(b["permissions"])} for b in rbac.BUILTIN_ROLES],
        "scope_kinds": list(rbac.SCOPE_KINDS),
    }, message="RBAC catalog")


@rbac_router.get("/context")
async def context(request: Request, p: Principal = Depends(require(None))):
    """Returns the signed-in user's own access: role (id, name, built-in key, pre-9.3 tier), whether they are a
    super admin, the organization they work in (null = all organizations, super admins only), the
    organizations they can switch to, their raw and effective per-module permissions (effective = after
    organization / scope limits: modules not yet separated per organization or not filtered by agent scope
    show as none) and their scope (kind, ids, number of visible agents when limited). Same data as the
    RBAC fields of GET /me."""
    return standard_success_response(data=await rbac.me_payload(p), message="Access context")


# ── organizations (super admin) ───────────────────────────────────────────────

class OrgIn(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    slug: Optional[str] = Field(None, max_length=64)
    settings: Optional[dict] = None


def _slugify(name: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:62]
    return s or "org"


async def _org_counts(db) -> dict:
    out: dict = {}
    for model, key in ((Users, "users"), (Agents, "agents"), (OrgSites, "sites"), (AgentGroups, "groups")):
        for oid, n in (await db.execute(select(model.org_id, func.count()).group_by(model.org_id))).all():
            out.setdefault(oid, {})[key] = int(n)
    return out


@rbac_router.get("/organizations")
async def list_orgs(p: Principal = Depends(READ), db: AsyncSession = Depends(get_async_db)):
    """Returns the organizations the caller can see — every organization for a super admin, otherwise only their
    own — each with id, name, slug, is_default, settings, created_at/by and counts of users, agents, sites and
    agent groups (rows without an organization count towards the Default organization)."""
    counts = await _org_counts(db)
    rows = (await db.execute(select(Organizations).order_by(Organizations.id))).scalars().all()
    out = []
    for o in rows:
        if not p.is_super and o.id != p.home_org_id:
            continue
        c = dict(counts.get(o.id, {}))
        if o.is_default:
            for k, v in counts.get(None, {}).items():
                c[k] = c.get(k, 0) + v
        out.append({"id": o.id, "name": o.name, "slug": o.slug, "is_default": bool(o.is_default),
                    "settings": o.settings or {}, "created_at": _iso(o.created_at), "created_by": o.created_by,
                    "counts": {k: c.get(k, 0) for k in ("users", "agents", "sites", "groups")}})
    return standard_success_response(data=out, message="Organizations")


@rbac_router.post("/organizations", status_code=201)
async def create_org(req: OrgIn, request: Request, p: Principal = Depends(require_super()),
                     _w: Principal = Depends(WRITE), db: AsyncSession = Depends(get_async_db)):
    """Creates an organization (super admin only) from a name and optional slug (lowercase letters, digits and
    dashes; derived from the name when omitted) and settings, writes an rbac.org.create audit entry and returns
    it. The new organization starts empty: move agents into it, or create install commands while working in it,
    then add its users. 409 when the name or slug is taken, 422 for a bad slug."""
    slug = (req.slug or _slugify(req.name)).lower()
    if not _SLUG.match(slug):
        raise HTTPException(status_code=422, detail="slug may contain lowercase letters, digits and '-' only")
    dup = (await db.execute(select(Organizations).where(
        (func.lower(Organizations.name) == req.name.strip().lower()) | (Organizations.slug == slug)))).scalars().first()
    if dup:
        raise HTTPException(status_code=409, detail="An organization with this name or slug already exists")
    o = Organizations(name=req.name.strip(), slug=slug, settings=req.settings or {}, created_by=p.email, is_default=False)
    db.add(o)
    await db.commit()
    await db.refresh(o)
    rbac.invalidate()
    await audit(db, request, action="rbac.org.create", actor=p.claims(), target_type="organization",
                target_id=o.slug, detail={"name": o.name})
    return standard_success_response(data={"id": o.id, "name": o.name, "slug": o.slug}, message="Organization created")


@rbac_router.put("/organizations/{oid}")
async def update_org(oid: int, req: OrgIn, request: Request, p: Principal = Depends(require_super()),
                     _w: Principal = Depends(WRITE), db: AsyncSession = Depends(get_async_db)):
    """Renames an organization and/or changes its slug and settings (super admin only), writes an
    rbac.org.update audit entry and returns it. 404 when missing, 409 when the name or slug is taken."""
    o = await _org_or_404(db, oid)
    slug = (req.slug or o.slug).lower()
    if not _SLUG.match(slug):
        raise HTTPException(status_code=422, detail="slug may contain lowercase letters, digits and '-' only")
    dup = (await db.execute(select(Organizations).where(
        Organizations.id != oid,
        (func.lower(Organizations.name) == req.name.strip().lower()) | (Organizations.slug == slug)))).scalars().first()
    if dup:
        raise HTTPException(status_code=409, detail="An organization with this name or slug already exists")
    before = {"name": o.name, "slug": o.slug}
    o.name, o.slug = req.name.strip(), slug
    if req.settings is not None:
        o.settings = req.settings
    await db.commit()
    rbac.invalidate()
    await audit(db, request, action="rbac.org.update", actor=p.claims(), target_type="organization",
                target_id=o.slug, detail={"before": before, "name": o.name})
    return standard_success_response(data={"id": o.id, "name": o.name, "slug": o.slug}, message="Organization updated")


@rbac_router.delete("/organizations/{oid}")
async def delete_org(oid: int, request: Request, p: Principal = Depends(require_super()),
                     _w: Principal = Depends(WRITE), db: AsyncSession = Depends(get_async_db)):
    """Deletes an organization (super admin only) when it holds no users and no agents; its sites and custom
    roles are deleted with it. Writes an rbac.org.delete audit entry. 400 for the Default organization, 409
    while users or agents remain (move or delete them first)."""
    o = await _org_or_404(db, oid)
    if o.is_default:
        raise HTTPException(status_code=400, detail="The Default organization cannot be deleted")
    nu = (await db.execute(select(func.count()).select_from(Users).where(Users.org_id == oid))).scalar() or 0
    na = (await db.execute(select(func.count()).select_from(Agents).where(Agents.org_id == oid))).scalar() or 0
    if nu or na:
        raise HTTPException(status_code=409, detail=f"{o.name} still has {nu} user(s) and {na} agent(s): "
                                                    f"move or remove them first")
    sites = [s.id for s in (await db.execute(select(OrgSites).where(OrgSites.org_id == oid))).scalars().all()]
    await db.execute(OrgSites.__table__.delete().where(OrgSites.org_id == oid))
    await db.execute(Roles.__table__.delete().where(Roles.org_id == oid, Roles.is_builtin.is_(False)))
    if sites:
        await db.execute(update(AgentGroups).where(AgentGroups.site_id.in_(sites)).values(site_id=None))
    await db.delete(o)
    await db.commit()
    rbac.invalidate()
    await audit(db, request, action="rbac.org.delete", actor=p.claims(), target_type="organization",
                target_id=o.slug, detail={"name": o.name})
    return standard_success_response(data={"deleted": oid}, message="Organization deleted")


class MoveAgentsIn(BaseModel):
    agent_ids: list[int] = Field(..., min_length=1, max_length=5000)


@rbac_router.put("/organizations/{oid}/agents")
async def move_agents(oid: int, req: MoveAgentsIn, request: Request, p: Principal = Depends(require_super()),
                      _w: Principal = Depends(WRITE), db: AsyncSession = Depends(get_async_db)):
    """Moves agents (by id) into an organization (super admin only): their site is cleared, and their group is
    cleared when the group belongs to another organization. Users scoped to those agents elsewhere stop seeing
    them. Writes one rbac.org.agents audit entry naming the agents and their previous organizations and returns
    how many moved. 404 for an unknown organization."""
    o = await _org_or_404(db, oid)
    rows = (await db.execute(select(Agents).where(Agents.id.in_(req.agent_ids)))).scalars().all()
    groups = {g.id: (g.org_id or p.default_org_id) for g in (await db.execute(select(AgentGroups))).scalars().all()}
    moved = []
    for a in rows:
        prev = a.org_id or p.default_org_id
        if prev == o.id:
            continue
        a.org_id, a.site_id = o.id, None
        if a.group_id and groups.get(a.group_id) != o.id:
            a.group_id = None
        moved.append({"agent": a.agent_name, "from_org": prev})
    await db.commit()
    rbac.invalidate()
    await audit(db, request, action="rbac.org.agents", actor=p.claims(), target_type="organization",
                target_id=o.slug, detail={"moved": moved[:500], "count": len(moved)})
    return standard_success_response(data={"moved": len(moved)}, message=f"{len(moved)} agent(s) moved to {o.name}")


# ── sites ─────────────────────────────────────────────────────────────────────

class SiteIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    description: Optional[str] = Field(None, max_length=2000)
    org_id: Optional[int] = None


class SiteMembersIn(BaseModel):
    agent_ids: list[int] = Field(default_factory=list, max_length=5000)
    group_ids: list[int] = Field(default_factory=list, max_length=1000)


async def _site_or_404(db, p: Principal, sid: int) -> OrgSites:
    s = (await db.execute(select(OrgSites).where(OrgSites.id == sid))).scalars().first()
    if not s or not _in_org(p, s.org_id):
        raise HTTPException(status_code=404, detail="Site not found")
    return s


@rbac_router.get("/sites")
async def list_sites(p: Principal = Depends(READ), db: AsyncSession = Depends(get_async_db)):
    """Returns the sites of the caller's organization (all organizations for a super admin working across all),
    each with id, organization id, name, description, the ids of its agents and agent groups, and how many
    agents it covers (its own plus those of its groups)."""
    q = select(OrgSites).order_by(OrgSites.name)
    c = rbac.org_clause(p, OrgSites.org_id)
    if c is not None:
        q = q.where(c)
    sites = (await db.execute(q)).scalars().all()
    d = await rbac.directory(db)
    out = []
    for s in sites:
        groups = [g for g, st in d.group_site.items() if st == s.id]
        agents = [a.id for a in d.agents if a.site_id == s.id]
        covered = {a.id for a in d.agents if a.site_id == s.id or d.group_site.get(a.group_id) == s.id}
        out.append({"id": s.id, "org_id": s.org_id, "name": s.name, "description": s.description,
                    "agent_ids": agents, "group_ids": groups, "agent_count": len(covered),
                    "created_at": _iso(s.created_at)})
    return standard_success_response(data=out, message="Sites")


@rbac_router.post("/sites", status_code=201)
async def create_site(req: SiteIn, request: Request, p: Principal = Depends(WRITE), db: AsyncSession = Depends(get_async_db)):
    """Creates a site (a location inside the organization: branch, data centre) in the caller's organization —
    a super admin may name org_id — writes an rbac.site.create audit entry and returns it. 409 when the
    organization already has a site with this name."""
    org = _target_org(p, req.org_id)
    await _org_or_404(db, org)
    if (await db.execute(select(OrgSites).where(OrgSites.org_id == org, func.lower(OrgSites.name) == req.name.strip().lower()))).scalars().first():
        raise HTTPException(status_code=409, detail="This organization already has a site with this name")
    s = OrgSites(org_id=org, name=req.name.strip(), description=req.description)
    db.add(s)
    await db.commit()
    await db.refresh(s)
    rbac.invalidate()
    await audit(db, request, action="rbac.site.create", actor=p.claims(), target_type="site", target_id=s.name,
                detail={"org_id": org})
    return standard_success_response(data={"id": s.id, "name": s.name, "org_id": org}, message="Site created")


@rbac_router.put("/sites/{sid}")
async def update_site(sid: int, req: SiteIn, request: Request, p: Principal = Depends(WRITE),
                      db: AsyncSession = Depends(get_async_db)):
    """Renames a site or changes its description, writes an rbac.site.update audit entry and returns it.
    404 for a site outside the caller's organization, 409 for a duplicate name."""
    s = await _site_or_404(db, p, sid)
    if (await db.execute(select(OrgSites).where(OrgSites.org_id == s.org_id, OrgSites.id != sid,
                                                func.lower(OrgSites.name) == req.name.strip().lower()))).scalars().first():
        raise HTTPException(status_code=409, detail="This organization already has a site with this name")
    before = s.name
    s.name, s.description = req.name.strip(), req.description
    await db.commit()
    await audit(db, request, action="rbac.site.update", actor=p.claims(), target_type="site", target_id=s.name,
                detail={"before": before})
    return standard_success_response(data={"id": s.id, "name": s.name}, message="Site updated")


@rbac_router.delete("/sites/{sid}")
async def delete_site(sid: int, request: Request, p: Principal = Depends(WRITE), db: AsyncSession = Depends(get_async_db)):
    """Deletes a site: its agents and groups stay in the organization without a site, and users whose scope
    named only this site see no agents until their scope is changed (the response says how many such users
    there are). Writes an rbac.site.delete audit entry. 404 outside the caller's organization."""
    s = await _site_or_404(db, p, sid)
    await db.execute(update(Agents).where(Agents.site_id == sid).values(site_id=None))
    await db.execute(update(AgentGroups).where(AgentGroups.site_id == sid).values(site_id=None))
    affected = 0
    for us in (await db.execute(select(UserScopes).where(UserScopes.scope_kind == "sites"))).scalars().all():
        if sid in (us.scope_ids or []):
            us.scope_ids = [i for i in us.scope_ids if i != sid]
            affected += 1
    await db.delete(s)
    await db.commit()
    rbac.invalidate()
    await audit(db, request, action="rbac.site.delete", actor=p.claims(), target_type="site", target_id=s.name,
                detail={"scopes_updated": affected})
    return standard_success_response(data={"deleted": sid, "scopes_updated": affected}, message="Site deleted")


@rbac_router.put("/sites/{sid}/members")
async def set_site_members(sid: int, req: SiteMembersIn, request: Request, p: Principal = Depends(WRITE),
                           db: AsyncSession = Depends(get_async_db)):
    """Sets which agents and agent groups belong to a site (replacing the previous membership): agents and
    groups listed get the site, those previously in it and not listed lose it. Only agents and groups of the
    site's organization can be assigned (422 otherwise). Writes an rbac.site.members audit entry with what was
    added and removed."""
    s = await _site_or_404(db, p, sid)
    d = await rbac.directory(db)
    org_agents = {a.id: a for a in d.agents if a.org_id == s.org_id}
    bad = [i for i in req.agent_ids if i not in org_agents]
    if bad:
        raise HTTPException(status_code=422, detail=f"Agents {bad[:10]} are not in this site's organization")
    bad_g = [g for g in req.group_ids if d.group_org.get(g) != s.org_id]
    if bad_g:
        raise HTTPException(status_code=422, detail=f"Groups {bad_g[:10]} are not in this site's organization")
    before_a = {a.id for a in org_agents.values() if a.site_id == sid}
    before_g = {g for g, st in d.group_site.items() if st == sid}
    want_a, want_g = set(req.agent_ids), set(req.group_ids)
    if before_a - want_a:
        await db.execute(update(Agents).where(Agents.id.in_(before_a - want_a)).values(site_id=None))
    if want_a:
        await db.execute(update(Agents).where(Agents.id.in_(want_a)).values(site_id=sid))
    if before_g - want_g:
        await db.execute(update(AgentGroups).where(AgentGroups.id.in_(before_g - want_g)).values(site_id=None))
    if want_g:
        await db.execute(update(AgentGroups).where(AgentGroups.id.in_(want_g)).values(site_id=sid))
    await db.commit()
    rbac.invalidate()
    names = {a.id: a.name for a in org_agents.values()}
    await audit(db, request, action="rbac.site.members", actor=p.claims(), target_type="site", target_id=s.name,
                detail={"agents_added": [names.get(i) for i in want_a - before_a][:200],
                        "agents_removed": [names.get(i) for i in before_a - want_a][:200],
                        "groups_added": sorted(want_g - before_g), "groups_removed": sorted(before_g - want_g)})
    return standard_success_response(data={"agent_ids": sorted(want_a), "group_ids": sorted(want_g)},
                                     message="Site membership saved")


# ── roles ─────────────────────────────────────────────────────────────────────

class RoleIn(BaseModel):
    name: str = Field(..., min_length=2, max_length=80)
    description: Optional[str] = Field(None, max_length=1000)
    permissions: Optional[dict] = None
    copy_from: Optional[int] = None     # start from another role's matrix (permissions then override it)
    org_id: Optional[int] = None


def _role_dict(r: Roles, users: int = 0) -> dict:
    return {"id": r.id, "name": r.name, "description": r.description, "org_id": r.org_id,
            "is_builtin": bool(r.is_builtin), "builtin_key": r.builtin_key, "tier": r.tier,
            "permissions": rbac.normalize_permissions(r.permissions), "users": users,
            "updated_at": _iso(r.updated_at)}


async def _role_or_404(db, p: Principal, rid: int) -> Roles:
    r = (await db.execute(select(Roles).where(Roles.id == rid))).scalars().first()
    if not r or (r.org_id is not None and not _in_org(p, r.org_id)):
        raise HTTPException(status_code=404, detail="Role not found")
    return r


def _check_matrix(perms: dict) -> dict:
    unknown = [k for k in (perms or {}) if k not in rbac.MODULE_IDS]
    if unknown:
        raise HTTPException(status_code=422, detail=f"Unknown modules: {', '.join(unknown[:10])}")
    bad = [k for k, v in (perms or {}).items() if v not in rbac.LEVELS]
    if bad:
        raise HTTPException(status_code=422, detail=f"Levels must be none, read or write ({', '.join(bad[:10])})")
    return rbac.normalize_permissions(perms)


@rbac_router.get("/roles")
async def list_roles(p: Principal = Depends(READ), db: AsyncSession = Depends(get_async_db)):
    """Returns the built-in roles followed by the custom roles of the caller's organization (every organization's
    for a super admin working across all), each with its permission matrix, pre-9.3 tier, whether it is
    built-in (built-ins cannot be edited — copy them) and how many users hold it."""
    counts = dict((await db.execute(select(UserScopes.role_id, func.count()).group_by(UserScopes.role_id))).all())
    rows = (await db.execute(select(Roles).order_by(Roles.is_builtin.desc(), Roles.id))).scalars().all()
    out = [_role_dict(r, int(counts.get(r.id, 0))) for r in rows
           if r.org_id is None or _in_org(p, r.org_id)]
    return standard_success_response(data=out, message="Roles")


@rbac_router.post("/roles", status_code=201)
async def create_role(req: RoleIn, request: Request, p: Principal = Depends(WRITE), db: AsyncSession = Depends(get_async_db)):
    """Creates a custom role in the caller's organization (a super admin may name org_id) from a name, description
    and permission matrix {module: none|read|write}; copy_from starts from another role's matrix and the given
    permissions override it. Its pre-9.3 tier is derived (admin with write on users, analyst with any write,
    otherwise view_only). Writes an rbac.role.create audit entry. 409 for a duplicate name in the organization,
    422 for unknown modules or levels."""
    org = _target_org(p, req.org_id)
    base: dict = {}
    if req.copy_from:
        src = await _role_or_404(db, p, req.copy_from)
        base = rbac.normalize_permissions(src.permissions)
    perms = _check_matrix({**base, **(req.permissions or {})})
    if (await db.execute(select(Roles).where(func.lower(Roles.name) == req.name.strip().lower(),
                                             (Roles.org_id == org) | Roles.org_id.is_(None)))).scalars().first():
        raise HTTPException(status_code=409, detail="A role with this name already exists")
    r = Roles(org_id=org, name=req.name.strip(), description=req.description, permissions=perms,
              is_builtin=False, tier=rbac.tier_for(perms), created_by=p.email)
    db.add(r)
    await db.commit()
    await db.refresh(r)
    rbac.invalidate()
    await audit(db, request, action="rbac.role.create", actor=p.claims(), target_type="role", target_id=r.name,
                detail={"org_id": org, "copy_from": req.copy_from, "permissions": perms})
    return standard_success_response(data=_role_dict(r), message="Role created")


@rbac_router.put("/roles/{rid}")
async def update_role(rid: int, req: RoleIn, request: Request, p: Principal = Depends(WRITE),
                      db: AsyncSession = Depends(get_async_db)):
    """Saves a custom role's name, description and permission matrix (the full matrix; modules left out become
    none), re-derives its pre-9.3 tier and applies the tier to its users, and writes an rbac.role.update audit
    entry listing the modules whose level changed. Users holding the role get the new permissions within a few
    seconds. 400 for a built-in role, 404 outside the organization, 409 for a duplicate name."""
    r = await _role_or_404(db, p, rid)
    if r.is_builtin:
        raise HTTPException(status_code=400, detail="Built-in roles cannot be changed: copy it into a new role")
    perms = _check_matrix(req.permissions if req.permissions is not None else r.permissions)
    if (await db.execute(select(Roles).where(Roles.id != rid, func.lower(Roles.name) == req.name.strip().lower(),
                                             (Roles.org_id == r.org_id) | Roles.org_id.is_(None)))).scalars().first():
        raise HTTPException(status_code=409, detail="A role with this name already exists")
    old = rbac.normalize_permissions(r.permissions)
    changed = {m: [old[m], perms[m]] for m in rbac.MODULE_IDS if old[m] != perms[m]}
    r.name, r.description, r.permissions, r.tier = req.name.strip(), req.description, perms, rbac.tier_for(perms)
    holders = [u for (u,) in (await db.execute(select(UserScopes.user_id).where(UserScopes.role_id == rid))).all()]
    if holders:
        await db.execute(update(Users).where(Users.id.in_(holders)).values(role=r.tier))
    await db.commit()
    rbac.invalidate()
    await audit(db, request, action="rbac.role.update", actor=p.claims(), target_type="role", target_id=r.name,
                detail={"changed": changed, "users": len(holders)})
    return standard_success_response(data=_role_dict(r, len(holders)), message="Role saved")


@rbac_router.delete("/roles/{rid}")
async def delete_role(rid: int, request: Request, p: Principal = Depends(WRITE), db: AsyncSession = Depends(get_async_db)):
    """Deletes a custom role that no user holds and writes an rbac.role.delete audit entry. 400 for a built-in
    role, 409 while users hold it (give them another role first)."""
    r = await _role_or_404(db, p, rid)
    if r.is_builtin:
        raise HTTPException(status_code=400, detail="Built-in roles cannot be deleted")
    n = (await db.execute(select(func.count()).select_from(UserScopes).where(UserScopes.role_id == rid))).scalar() or 0
    if n:
        raise HTTPException(status_code=409, detail=f"{n} user(s) hold this role: give them another role first")
    await db.delete(r)
    await db.commit()
    rbac.invalidate()
    await audit(db, request, action="rbac.role.delete", actor=p.claims(), target_type="role", target_id=r.name)
    return standard_success_response(data={"deleted": rid}, message="Role deleted")


# ── users ─────────────────────────────────────────────────────────────────────

class UserCreateIn(BaseModel):
    name: Optional[str] = Field(None, max_length=128)
    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=1, max_length=256)
    role_id: int
    scope_kind: str = "all"
    scope_ids: list[int] = Field(default_factory=list, max_length=5000)
    org_id: Optional[int] = None


class UserUpdateIn(BaseModel):
    name: Optional[str] = Field(None, max_length=128)
    role_id: Optional[int] = None
    scope_kind: Optional[str] = None
    scope_ids: Optional[list[int]] = Field(None, max_length=5000)
    is_active: Optional[bool] = None
    org_id: Optional[int] = None


class PasswordIn(BaseModel):
    password: str = Field(..., min_length=1, max_length=256)


_EMAIL = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


async def _role_for(db, p: Principal, rid: int, org: int) -> Roles:
    r = (await db.execute(select(Roles).where(Roles.id == rid))).scalars().first()
    if not r or (r.org_id is not None and r.org_id != org):
        raise HTTPException(status_code=422, detail="Unknown role for this organization")
    if r.builtin_key == "super_admin" and not p.is_super:
        raise HTTPException(status_code=403, detail="Only a super admin can make someone a super admin")
    return r


async def _check_scope(db, kind: str, ids: list, org: int) -> list[int]:
    if kind not in rbac.SCOPE_KINDS:
        raise HTTPException(status_code=422, detail=f"scope_kind must be one of {', '.join(rbac.SCOPE_KINDS)}")
    if kind == "all":
        return []
    ids = sorted({int(i) for i in ids or []})
    if not ids:
        raise HTTPException(status_code=422, detail=f"Pick at least one of the {kind} for this scope (or scope: all)")
    d = await rbac.directory(db)
    if kind == "agents":
        known = {a.id for a in d.agents if a.org_id == org}
    elif kind == "groups":
        known = {g for g, o in d.group_org.items() if o == org}
    else:
        known = {s for (s,) in (await db.execute(select(OrgSites.id).where(OrgSites.org_id == org))).all()}
    bad = [i for i in ids if i not in known]
    if bad:
        raise HTTPException(status_code=422, detail=f"{kind} {bad[:10]} are not in this organization")
    return ids


async def _user_or_404(db, p: Principal, uid: int) -> Users:
    u = (await db.execute(select(Users).where(Users.id == uid))).scalars().first()
    if not u or not _in_org(p, u.org_id):
        raise HTTPException(status_code=404, detail="User not found")
    return u


async def _is_super(db, uid: int) -> bool:
    row = (await db.execute(select(Roles.builtin_key).join(UserScopes, UserScopes.role_id == Roles.id)
                            .where(UserScopes.user_id == uid))).first()
    return bool(row and row[0] == "super_admin")


async def _active_supers(db) -> int:
    return (await db.execute(select(func.count()).select_from(UserScopes)
                             .join(Roles, Roles.id == UserScopes.role_id)
                             .join(Users, Users.id == UserScopes.user_id)
                             .where(Roles.builtin_key == "super_admin", Users.is_active.isnot(False)))).scalar() or 0


@rbac_router.get("/users")
async def list_users(p: Principal = Depends(READ), db: AsyncSession = Depends(get_async_db)):
    """Returns the users of the caller's organization (every organization's for a super admin working across all):
    id, name, email, active and 2FA flags, organization, role (id, name, built-in key), scope (kind, ids and the
    names of the sites / groups / agents it names) and pre-9.3 role tier. Passwords and 2FA secrets are never
    returned."""
    q = select(Users).order_by(Users.id)
    c = rbac.org_clause(p, Users.org_id)
    if c is not None:
        q = q.where(c)
    users = (await db.execute(q)).scalars().all()
    scopes = {s.user_id: s for s in (await db.execute(select(UserScopes))).scalars().all()}
    roles = {r.id: r for r in (await db.execute(select(Roles))).scalars().all()}
    by_key = {r.builtin_key: r for r in roles.values() if r.builtin_key}
    d = await rbac.directory(db)
    sites = {s.id: s.name for s in (await db.execute(select(OrgSites))).scalars().all()}
    groups = {g.id: g.group_name for g in (await db.execute(select(AgentGroups))).scalars().all()}
    agents = {a.id: a.name for a in d.agents}
    label = {"sites": sites, "groups": groups, "agents": agents}
    out = []
    for u in users:
        s = scopes.get(u.id)
        r = roles.get(s.role_id) if s and s.role_id else by_key.get(rbac.LEGACY_ROLE_MAP.get(u.role or "", "read_only"))
        kind = (s.scope_kind if s else "all") or "all"
        ids = list((s.scope_ids if s else []) or [])
        out.append({"id": u.id, "name": u.name, "email": u.email, "is_active": u.is_active is not False,
                    "two_fa_enabled": bool(u.two_fa_enabled), "org_id": u.org_id or d.default_org_id,
                    "org_name": (d.orgs.get(u.org_id or d.default_org_id) or {}).get("name"),
                    "role_id": r.id if r else None, "role_name": r.name if r else u.role,
                    "role_key": r.builtin_key if r else None, "tier": u.role,
                    "scope": {"kind": kind, "ids": ids,
                              "labels": [label.get(kind, {}).get(i, f"#{i} (deleted)") for i in ids]}})
    return standard_success_response(data=out, message="Users")


@rbac_router.post("/users", status_code=201)
async def create_user(req: UserCreateIn, request: Request, p: Principal = Depends(WRITE),
                      db: AsyncSession = Depends(get_async_db)):
    """Creates a user in the caller's organization (a super admin may name org_id) with a name, email, initial
    password (checked against the password policy), role and scope (kind all|sites|groups|agents with the ids
    of that kind, all of the same organization), and writes an rbac.user.create audit entry. The user signs in
    with that password and can enable 2FA. 409 when the email exists, 422 for a bad email, role, scope or weak
    password, 403 when a non-super admin assigns Super admin."""
    email = req.email.strip().lower()
    if not _EMAIL.match(email):
        raise HTTPException(status_code=422, detail="Enter a valid email address")
    org = _target_org(p, req.org_id)
    await _org_or_404(db, org)
    role = await _role_for(db, p, req.role_id, org)
    ids = await _check_scope(db, req.scope_kind, req.scope_ids, org)
    validate_password(req.password, email=email)
    if (await db.execute(select(Users).where(Users.email == email))).scalars().first():
        raise HTTPException(status_code=409, detail="A user with this email already exists")
    u = Users(name=(req.name or "").strip() or email.split("@")[0], email=email, password=hash_password(req.password),
              role=role.tier, org_id=org, is_active=True)
    db.add(u)
    await db.flush()
    db.add(UserScopes(user_id=u.id, role_id=role.id, scope_kind=req.scope_kind, scope_ids=ids, updated_by=p.email))
    await db.commit()
    rbac.invalidate()
    await audit(db, request, action="rbac.user.create", actor=p.claims(), target_type="user", target_id=email,
                detail={"org_id": org, "role": role.name, "scope": {"kind": req.scope_kind, "ids": ids}})
    return standard_success_response(data={"id": u.id, "email": email}, message="User created")


@rbac_router.put("/users/{uid}")
async def update_user(uid: int, req: UserUpdateIn, request: Request, p: Principal = Depends(WRITE),
                      db: AsyncSession = Depends(get_async_db)):
    """Changes a user's name, role, scope, active flag and — super admins only — organization (moving a user to
    another organization resets their scope to all and requires a role valid there). Writes an rbac.user.update
    audit entry with the before/after values. The change applies to the user's requests within a few seconds;
    the pre-9.3 role claim in their token follows at their next token refresh. 400 when you demote, disable or
    re-scope yourself, 403 for super admins edited by a non-super admin, 409 when it would leave no active
    super admin, 404 outside your organization."""
    u = await _user_or_404(db, p, uid)
    target_super = await _is_super(db, uid)
    if target_super and not p.is_super:
        raise HTTPException(status_code=403, detail="Only a super admin can change a super admin")
    s = (await db.execute(select(UserScopes).where(UserScopes.user_id == uid))).scalars().first()
    if s is None:
        s = UserScopes(user_id=uid, role_id=None, scope_kind="all", scope_ids=[])
        db.add(s)
    before = {"name": u.name, "role_id": s.role_id, "scope": [s.scope_kind, list(s.scope_ids or [])],
              "is_active": u.is_active is not False, "org_id": u.org_id}
    org = u.org_id or p.default_org_id
    if req.org_id is not None and req.org_id != org:
        if not p.is_super:
            raise HTTPException(status_code=403, detail="Only a super admin can move a user to another organization")
        if uid == p.user_id:
            raise HTTPException(status_code=400, detail="You cannot move your own account")
        await _org_or_404(db, req.org_id)
        org = req.org_id
        u.org_id = org
        s.scope_kind, s.scope_ids = "all", []
    self_edit = uid == p.user_id
    if req.role_id is not None and req.role_id != s.role_id:
        role = await _role_for(db, p, req.role_id, org)
        if self_edit:
            raise HTTPException(status_code=400, detail="You cannot change your own role")
        if target_super and role.builtin_key != "super_admin" and await _active_supers(db) <= 1:
            raise HTTPException(status_code=409, detail="This is the last active super admin")
        s.role_id, u.role = role.id, role.tier
    elif s.role_id:
        role = (await db.execute(select(Roles).where(Roles.id == s.role_id))).scalars().first()
        if role is not None and role.org_id is not None and role.org_id != org:
            raise HTTPException(status_code=422, detail="The user's role belongs to another organization: pick a role")
    if req.scope_kind is not None:
        if self_edit and req.scope_kind != s.scope_kind:
            raise HTTPException(status_code=400, detail="You cannot change your own scope")
        s.scope_ids = await _check_scope(db, req.scope_kind, req.scope_ids or [], org)
        s.scope_kind = req.scope_kind
    if req.is_active is not None and req.is_active != (u.is_active is not False):
        if self_edit:
            raise HTTPException(status_code=400, detail="You cannot disable your own account")
        if not req.is_active and target_super and await _active_supers(db) <= 1:
            raise HTTPException(status_code=409, detail="This is the last active super admin")
        u.is_active = req.is_active
    if req.name is not None:
        u.name = req.name.strip()
    s.updated_by = p.email
    await db.commit()
    rbac.invalidate()
    after = {"name": u.name, "role_id": s.role_id, "scope": [s.scope_kind, list(s.scope_ids or [])],
             "is_active": u.is_active is not False, "org_id": u.org_id}
    await audit(db, request, action="rbac.user.update", actor=p.claims(), target_type="user", target_id=u.email,
                detail={"before": before, "after": after})
    return standard_success_response(data={"id": u.id, **after}, message="User saved")


@rbac_router.post("/users/{uid}/reset-2fa")
async def reset_two_fa(uid: int, request: Request, p: Principal = Depends(WRITE), db: AsyncSession = Depends(get_async_db)):
    """Turns off two-factor authentication for a user who lost their authenticator (the secret is cleared; they
    sign in with the password and enrol again) and writes an rbac.user.reset_2fa audit entry. 409 when 2FA is
    not enabled, 403 for a super admin reset by a non-super admin, 404 outside your organization."""
    u = await _user_or_404(db, p, uid)
    if await _is_super(db, uid) and not p.is_super:
        raise HTTPException(status_code=403, detail="Only a super admin can reset a super admin's 2FA")
    if not u.two_fa_enabled:
        raise HTTPException(status_code=409, detail="2FA is not enabled for this user")
    u.two_fa_enabled, u.two_fa_secret = False, None
    await db.commit()
    await audit(db, request, action="rbac.user.reset_2fa", actor=p.claims(), target_type="user", target_id=u.email)
    return standard_success_response(data={"two_fa_enabled": False}, message="2FA reset")


@rbac_router.post("/users/{uid}/password")
async def set_password(uid: int, req: PasswordIn, request: Request, p: Principal = Depends(WRITE),
                       db: AsyncSession = Depends(get_async_db)):
    """Sets a new password for a user (checked against the password policy, 422 when weak) and writes an
    rbac.user.password audit entry (the password is never logged). Use Settings → change password for your own
    account. 403 for a super admin's password set by a non-super admin, 404 outside your organization."""
    u = await _user_or_404(db, p, uid)
    if uid == p.user_id:
        raise HTTPException(status_code=400, detail="Change your own password in Settings (it needs the current one)")
    if await _is_super(db, uid) and not p.is_super:
        raise HTTPException(status_code=403, detail="Only a super admin can set a super admin's password")
    validate_password(req.password, email=u.email)
    u.password = hash_password(req.password)
    await db.commit()
    await audit(db, request, action="rbac.user.password", actor=p.claims(), target_type="user", target_id=u.email)
    return standard_success_response(data={"changed": True}, message="Password set")


@rbac_router.delete("/users/{uid}")
async def delete_user(uid: int, request: Request, p: Principal = Depends(WRITE), db: AsyncSession = Depends(get_async_db)):
    """Deletes a user and their scope, writes an rbac.user.delete audit entry (the audit trail keeps their past
    actions). 400 for your own account, 403 for a super admin deleted by a non-super admin, 409 for the last
    active super admin, 404 outside your organization."""
    u = await _user_or_404(db, p, uid)
    if uid == p.user_id:
        raise HTTPException(status_code=400, detail="You cannot delete your own account")
    sup = await _is_super(db, uid)
    if sup and not p.is_super:
        raise HTTPException(status_code=403, detail="Only a super admin can delete a super admin")
    if sup and u.is_active is not False and await _active_supers(db) <= 1:
        raise HTTPException(status_code=409, detail="This is the last active super admin")
    await db.execute(UserScopes.__table__.delete().where(UserScopes.user_id == uid))
    await db.delete(u)
    await db.commit()
    rbac.invalidate()
    await audit(db, request, action="rbac.user.delete", actor=p.claims(), target_type="user", target_id=u.email)
    return standard_success_response(data={"deleted": uid}, message="User deleted")


# ── scope picker ──────────────────────────────────────────────────────────────

@rbac_router.get("/scope-options")
async def scope_options(org_id: Optional[int] = Query(None), p: Principal = Depends(READ),
                        db: AsyncSession = Depends(get_async_db)):
    """Returns what a user's scope can name in an organization (the caller's; a super admin may pass org_id):
    its sites (id, name), agent groups (id, name, site id) and agents (id, name, hostname, OS, IP, group id,
    site id, status), all sorted by name — the searchable lists of the scope picker."""
    org = _target_org(p, org_id)
    sites = [{"id": s.id, "name": s.name} for s in (await db.execute(
        select(OrgSites).where(OrgSites.org_id == org).order_by(OrgSites.name))).scalars().all()]
    d = await rbac.directory(db)
    gq = select(AgentGroups).order_by(AgentGroups.group_name)
    groups = [{"id": g.id, "name": g.group_name, "site_id": g.site_id} for g in (await db.execute(gq)).scalars().all()
              if (g.org_id or d.default_org_id) == org]
    rows = (await db.execute(select(Agents).order_by(Agents.agent_name))).scalars().all()
    agents = [{"id": a.id, "name": a.agent_name, "host_name": a.host_name, "os": a.os, "main_ip": a.main_ip,
               "group_id": a.group_id, "site_id": a.site_id, "status": a.status}
              for a in rows if (a.org_id or d.default_org_id) == org]
    return standard_success_response(data={"org_id": org, "sites": sites, "groups": groups, "agents": agents},
                                     message="Scope options")


@rbac_router.get("/agents")
async def all_agents(p: Principal = Depends(require_super()), db: AsyncSession = Depends(get_async_db)):
    """Returns every agent of every organization (super admin only) with id, name, hostname, OS, IP, status and
    organization id — the list the Organizations tab moves agents from."""
    d = await rbac.directory(db)
    rows = (await db.execute(select(Agents).order_by(Agents.agent_name))).scalars().all()
    return standard_success_response(data=[{"id": a.id, "name": a.agent_name, "host_name": a.host_name, "os": a.os,
                                            "main_ip": a.main_ip, "status": a.status,
                                            "org_id": a.org_id or d.default_org_id} for a in rows], message="Agents")
