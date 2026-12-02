from sqlalchemy import Column, Integer, String, Boolean, DateTime, func

from db.base import Base


class AgentEnrollments(Base):
    """One-time enrollment tokens embedded in agent install commands.

    Flow:
      1. Admin requests an install command (UI) → token created here, hashed.
      2. Installer calls POST /api/v1/agent-enroll with the raw token.
      3. Server verifies + burns the token, creates the agent row, provisions a
         per-agent MQTT account (Mosquitto dynsec) and returns the credentials.
      4. Installer writes them to the agent's .env.

    The raw token is never stored; only its SHA-256.
    """
    __tablename__ = "agent_enrollments"

    id = Column(Integer, primary_key=True, autoincrement=True)
    org_id = Column(Integer, nullable=True, index=True)   # v9.3 rbac: owning organization (NULL = Default)
    token_hash = Column(String(64), nullable=False, unique=True, index=True)
    agent_name = Column(String, nullable=False, index=True)
    group_name = Column(String, nullable=True)
    created_by = Column(String, nullable=True)        # admin email
    expires_at = Column(DateTime(timezone=True), nullable=False)
    used_at = Column(DateTime(timezone=True), nullable=True)
    used_from_ip = Column(String, nullable=True)
    revoked = Column(Boolean, default=False, nullable=False)
    # v9.3: the server address picked on the Installation page; POST /agent-enroll returns it as
    # mqtt_host (the installer writes it to SERVER_IP). NULL = settings.advertised_mqtt_host.
    mqtt_host = Column(String(253), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
