from sqlalchemy import Column, Integer, BigInteger, String, DateTime, Boolean, func
from db.base import Base   

class SecurityAlerts(Base):
    __tablename__ = "security_alerts"

    id          = Column(BigInteger, primary_key=True, autoincrement=True)
    category    = Column(String)
    rule_id     = Column(String)
    severity    = Column(Integer)
    agent_name  = Column(String)
    agent_ip    = Column(String)
    entity      = Column(String)
    event_count = Column(BigInteger)
    first_seen  = Column(DateTime(timezone=True))
    last_seen   = Column(DateTime(timezone=True))
    detail      = Column(String)
    technique   = Column(String)
    phase       = Column(String)
    status      = Column(String)
    created_at  = Column(DateTime(timezone=True), server_default=func.now())
    # v9.3 Events allowlist: a detection an allowlist entry muted (stored, hidden from Events unless
    # "Show muted", never notified) and the entry that muted it. db/migrate.py adds both columns.
    muted        = Column(Boolean, nullable=True, default=False)
    allowlist_id = Column(Integer, nullable=True)
