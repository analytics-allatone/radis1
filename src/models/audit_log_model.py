from sqlalchemy import Column, BigInteger, Integer, String, DateTime, func
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


class AuditLogs(Base):
    """Who did what, from where, to which object. Written by auth/user/agent
    management endpoints via utils/audit.py. Never updated or deleted by the app."""
    __tablename__ = "audit_logs"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    org_id = Column(Integer, nullable=True, index=True)   # v9.3 rbac: owning organization (NULL = Default)
    actor_id = Column(Integer, nullable=True, index=True)
    actor_email = Column(String, nullable=True, index=True)
    actor_role = Column(String, nullable=True)
    action = Column(String, nullable=False, index=True)      # e.g. user.create, agent.pause
    target_type = Column(String, nullable=True)              # user | agent | channel | credential
    target_id = Column(String, nullable=True, index=True)
    outcome = Column(String, nullable=False, default="success")  # success | failure
    source_ip = Column(String, nullable=True)
    user_agent = Column(String, nullable=True)
    detail = Column(JSONB, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), index=True)
