"""
models/rbac_model.py — v9.3 multi-organization tenancy and role based access.

organizations   isolated tenants: their own agents, groups, sites, users and configuration
org_sites       locations inside an organization (a branch, a data centre); agents and agent
                groups can belong to one site, and a user's scope can be "these sites"
roles           a named permission matrix {module: none|read|write}; built-in roles have
                org_id NULL and is_builtin true (re-synced at every start), custom roles belong
                to one organization
user_scopes     one row per user: the role and the agents the user may see (all of the
                organization, or only some sites / groups / agents)

Rows of the org-owned tables (agents, agent_groups, users, credentials, …) carry an
`org_id`; NULL means the Default organization (rows written by code that predates 9.3).
"""
from sqlalchemy import Boolean, Column, Integer, String, Text, TIMESTAMP, func, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


class Organizations(Base):
    __tablename__ = "organizations"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(120), nullable=False, unique=True)
    slug = Column(String(64), nullable=False, unique=True, index=True)
    # free-form per-organization settings (contact, notes); nothing secret is stored here
    settings = Column(JSONB, nullable=True)
    is_default = Column(Boolean, nullable=False, default=False)
    created_by = Column(String, nullable=True)
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())


class OrgSites(Base):
    __tablename__ = "org_sites"
    __table_args__ = (UniqueConstraint("org_id", "name", name="uq_org_sites_org_name"),)

    id = Column(Integer, primary_key=True, autoincrement=True)
    org_id = Column(Integer, nullable=False, index=True)
    name = Column(String(120), nullable=False)
    description = Column(Text, nullable=True)
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())


class Roles(Base):
    __tablename__ = "roles"

    id = Column(Integer, primary_key=True, autoincrement=True)
    org_id = Column(Integer, nullable=True, index=True)          # NULL: built-in, available in every organization
    name = Column(String(80), nullable=False)
    description = Column(Text, nullable=True)
    permissions = Column(JSONB, nullable=False, default=dict)    # {module id: "none" | "read" | "write"}
    is_builtin = Column(Boolean, nullable=False, default=False)
    builtin_key = Column(String(32), nullable=True, unique=True)  # super_admin, org_admin, analyst, operator, read_only, auditor
    # the pre-9.3 role name this role passes as in the token's `role` claim (super_admin, admin,
    # analyst, view_only): endpoints that still check the old roles keep working
    tier = Column(String(16), nullable=False, default="view_only")
    created_by = Column(String, nullable=True)
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())


class UserScopes(Base):
    __tablename__ = "user_scopes"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, nullable=False, unique=True, index=True)
    role_id = Column(Integer, nullable=True)
    scope_kind = Column(String(16), nullable=False, default="all")   # all | sites | groups | agents
    scope_ids = Column(JSONB, nullable=False, default=list)          # site / group / agent ids for the kind
    updated_by = Column(String, nullable=True)
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())
