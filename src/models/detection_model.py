"""Streaming detection rules — the admin-tunable config behind detections/."""
from sqlalchemy import Column, Integer, String, Boolean, Text, TIMESTAMP, func
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


class DetectionRules(Base):
    __tablename__ = "detection_rules"

    id = Column(Integer, primary_key=True, autoincrement=True)
    rule_id = Column(String(64), nullable=False, unique=True)   # AUTH-BRUTE-FORCE …
    name = Column(String(160), nullable=False)
    category = Column(String(32), nullable=False)               # auth | phishing | resource | …
    description = Column(Text)
    severity = Column(Integer, nullable=False, default=3)       # 1..5
    enabled = Column(Boolean, nullable=False, default=True)
    params = Column(JSONB, nullable=False, default=dict)         # thresholds / windows
    technique = Column(String(32))
    updated_by = Column(String(255))
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(),
                        onupdate=func.now())
