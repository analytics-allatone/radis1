"""Patch policy (v9.16): SLA by severity, deferral and approval, blackout dates, exceptions with
expiry, patch rings and HA sets.

PatchPolicy         one row (id 1): SLA days for critical and for important updates, whether an update
                    that fixes an actively exploited CVE (CISA KEV) gets the critical SLA, and the
                    deferral: install only updates released at least `defer_days` ago (0 = off)
                    unless an admin approved the update.
PatchBlackouts      days on which no schedule patches: a name, first and last day (inclusive, in the
                    schedule's own time zone), optionally every year.
PatchExceptions     a machine, an update, or one update on one machine that is left out until a date,
                    with the reason and who approved it. Ended by its date or by "End now".
PatchApprovals      an update (KB / package) an admin released before its deferral ended.
PatchAgentSettings  per machine: its ring (test | pilot | production; no row = production) and its HA
                    set - machines with the same HA set name are never patched at the same time.
"""
from __future__ import annotations

from sqlalchemy import Column, Integer, String, Boolean, Text, Date, TIMESTAMP, func

from db.base import Base

RINGS = ("test", "pilot", "production")


class PatchPolicy(Base):
    __tablename__ = "patch_policy"

    id = Column(Integer, primary_key=True)
    sla_critical_days = Column(Integer, nullable=False, default=7)
    sla_important_days = Column(Integer, nullable=False, default=30)
    kev_as_critical = Column(Boolean, nullable=False, default=True)
    defer_days = Column(Integer, nullable=False, default=0)
    timezone = Column(String(64), nullable=False, default="UTC")   # the zone "today" is taken in for blackout days of a manual start
    updated_by = Column(String(255))
    updated_at = Column(TIMESTAMP(timezone=True))


class PatchBlackouts(Base):
    __tablename__ = "patch_blackouts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(120), nullable=False)
    start_date = Column(Date, nullable=False)
    end_date = Column(Date, nullable=False)
    yearly = Column(Boolean, nullable=False, default=False)
    note = Column(String(300))
    created_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), nullable=False, server_default=func.now())


class PatchExceptions(Base):
    __tablename__ = "patch_exceptions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    agent_name = Column(String(255), index=True)                 # empty = every machine (then item_id is set)
    item_id = Column(String(128), index=True)                    # KB / package; empty = every update of the machine
    reason = Column(Text, nullable=False)
    approver = Column(String(255), nullable=False)
    expires_on = Column(Date, nullable=False)                    # the last day it applies
    created_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), nullable=False, server_default=func.now())
    ended_at = Column(TIMESTAMP(timezone=True))                  # set by "End now", or when the expiry was recorded
    ended_by = Column(String(255))                               # an e-mail, or "expired"


class PatchApprovals(Base):
    __tablename__ = "patch_approvals"

    item_id = Column(String(128), primary_key=True)
    title = Column(String(300))
    note = Column(String(300))
    approved_by = Column(String(255), nullable=False)
    approved_at = Column(TIMESTAMP(timezone=True), nullable=False, server_default=func.now())


class PatchAgentSettings(Base):
    __tablename__ = "patch_agent_settings"

    agent_name = Column(String(255), primary_key=True)
    ring = Column(String(16), nullable=False, default="production")
    ha_set = Column(String(64))
    updated_by = Column(String(255))
    updated_at = Column(TIMESTAMP(timezone=True))
