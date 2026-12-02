"""v9.14.0 - alerts a person defines for WebLogic (APM -> WebLogic -> Alerts and daily report)."""
from sqlalchemy import Boolean, Column, Float, Integer, String, Text, TIMESTAMP
from sqlalchemy.sql import func

from db.base import Base


class ApmWlsCustomAlerts(Base):
    __tablename__ = "apm_wls_custom_alerts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(120), nullable=False)
    enabled = Column(Boolean, nullable=False, default=True)
    kind = Column(String(16), nullable=False)             # log_text | slow_request | http_errors | heap
    agent_name = Column(String(255))                      # NULL = every WebLogic machine
    match = Column(String(300))                           # log_text: text or BEA code; slow_request / http_errors: part of the path (optional)
    threshold = Column(Float, nullable=False, default=1)  # log_text: lines; slow_request: ms; http_errors: responses; heap: percent
    min_count = Column(Integer, nullable=False, default=1)   # slow_request: how many such requests
    window_minutes = Column(Integer, nullable=False, default=5)
    severity = Column(Integer, nullable=False, default=3)    # 1..5
    note = Column(Text)                                   # what to do, written by the person; goes into the alert
    created_by = Column(String(255))
    updated_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())
