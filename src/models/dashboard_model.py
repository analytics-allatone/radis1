"""v9.2 Dashboards ("like Grafana"): a dashboard is a grid of panels, saved per user or shared.

Dashboards          name, owner (email), shared, layout JSONB (react-grid-layout items keyed by panel id), panels JSONB
                    [{id, type, title, query {source, metric, filters, group_by, agg, limit, sql}, options {unit, decimals,
                    thresholds, legend, fill, stack, nulls, min, max, links}}], variables JSONB [{name, type, values |
                    query, current}], refresh ("off" | "10s" | "30s" | "1m" | "5m"), time_range JSONB ({last: "6h"} |
                    {from, to}), tags, starter (generated from the configured data on first visit), version
DashboardVersions   the last 10 saved versions (snapshot of the whole document) for restore
DashboardHomes      which dashboard is a user's home
"""
from sqlalchemy import Column, Integer, String, Text, Boolean, TIMESTAMP, Index, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


class Dashboards(Base):
    __tablename__ = "dashboards"

    id = Column(Integer, primary_key=True, autoincrement=True)
    org_id = Column(Integer, nullable=True, index=True)   # v9.3 rbac: owning organization (NULL = Default)
    name = Column(String(160), nullable=False)
    description = Column(Text)
    owner = Column(String(255), nullable=False)
    shared = Column(Boolean, nullable=False, default=False)
    layout = Column(JSONB)                                   # [{i, x, y, w, h}]
    panels = Column(JSONB)                                   # [{id, type, title, query, options}]
    variables = Column(JSONB)                                # [{name, label, type: account|region|agent|group|custom|query, values, query, current, multi}]
    refresh = Column(String(8), nullable=False, default="off")
    time_range = Column(JSONB)                               # {"last": "6h"} | {"from": iso, "to": iso}
    tags = Column(JSONB)
    starter = Column(String(32))                             # "cloud" | "agents" | "waf" | "db" when generated
    version = Column(Integer, nullable=False, default=1)
    created_by = Column(String(255))
    updated_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())

    __table_args__ = (Index("ix_dashboards_owner", "owner", "shared"),)


class DashboardVersions(Base):
    __tablename__ = "dashboard_versions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    dashboard_id = Column(Integer, nullable=False)
    version = Column(Integer, nullable=False)
    snapshot = Column(JSONB, nullable=False)                 # the document as saved
    message = Column(String(255))
    saved_by = Column(String(255))
    saved_at = Column(TIMESTAMP(timezone=True), server_default=func.now())

    __table_args__ = (UniqueConstraint("dashboard_id", "version", name="uq_dashboard_version"),)


class DashboardHomes(Base):
    __tablename__ = "dashboard_homes"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_email = Column(String(255), nullable=False, unique=True)
    dashboard_id = Column(Integer, nullable=False)
