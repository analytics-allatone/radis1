"""v9.1.1 — shared metric store for cloud monitoring (OCI/AWS/Azure/GCP) and the dashboard
builder. Written by `src/cloudmon/*` (cloudmon area), read by `src/dashboards/*` (dashboards
area) through the generic datasource. Hypertable on `ts` (registered in db/timescale.py by
the release step); TimescaleDB drops the id primary key — never rely on it.
"""
from sqlalchemy import Column, Integer, String, Float, TIMESTAMP, Index
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


class CloudMetrics(Base):
    __tablename__ = "cloud_metrics"
    id = Column(Integer, primary_key=True, autoincrement=True)
    ts = Column(TIMESTAMP(timezone=True), nullable=False, index=True)
    provider = Column(String(16), nullable=False)          # oci | aws | azure | gcp
    account_id = Column(Integer, nullable=False)           # cloud_accounts.id (OCI) or cloud_monitor_accounts.id
    region = Column(String(64))
    resource_type = Column(String(64), nullable=False)     # instance | volume | lb | db | bucket | function | …
    resource_id = Column(String(256), nullable=False)      # OCID / ARN / resource id
    resource_name = Column(String(256))
    metric = Column(String(96), nullable=False)            # normalised name: cpu_percent, mem_percent, net_in_bytes, …
    value = Column(Float, nullable=False)
    unit = Column(String(24))
    dims = Column(JSONB)                                   # provider-specific dimensions (az, instance_type, …)
    __table_args__ = (
        Index("ix_cloud_metrics_lookup", "provider", "account_id", "resource_type", "metric", "ts"),
        Index("ix_cloud_metrics_resource", "resource_id", "metric", "ts"),
    )
