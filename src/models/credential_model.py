from sqlalchemy import Column, Integer, String, Text, Boolean, DateTime, func,UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


class CredentialStorage(Base):
    __tablename__ = "credential_storage"

    id = Column(Integer, primary_key=True, autoincrement=True)
    org_id = Column(Integer, nullable=True, index=True)   # v9.3 rbac: owning organization (NULL = Default)
    agent_name = Column(String(255), nullable=True, index=True)
    engine = Column(String(32), nullable=False, index=True)

    host = Column(String(255), nullable=False, default="127.0.0.1")
    port = Column(Integer, nullable=True)

    user_name = Column(String(255), nullable=True)
    password_enc = Column(Text, nullable=True)          # encrypted, never plaintext

    service_name = Column(String(255), nullable=False)   # oracle
    dbname = Column(String(255), nullable=True)         # mysql / postgres / mongo

    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, server_default=func.now())
    updated_at = Column(DateTime, server_default=func.now(), onupdate=func.now())

    # v9.3 per-technology credentials (src/monitor_creds): the technology's own non-secret fields
    # (sslmode, connect_by, mode, status_url, admin_url, auth_db, tls ...), its other secrets
    # (wallet password, ...) Fernet-encrypted as one JSON object, the last Test result (no secrets)
    # and who saved it. password_enc is Fernet ciphertext for rows saved from 9.3 on (older rows
    # hold an argon2 hash the agent cannot use — the form asks for the password again).
    extra = Column(JSONB, nullable=True)
    secrets_enc = Column(Text, nullable=True)
    last_test = Column(JSONB, nullable=True)
    updated_by = Column(String(255), nullable=True)

     # one credential per agent + engine + host + service
    __table_args__ = (
        UniqueConstraint("agent_name", "engine", "host", "service_name",
                         name="uq_cred_agent_engine_host_service"),
    )

class WebInspectConfig(Base):
    
    __tablename__ = "web_inspect_config"
 
    id = Column(Integer, primary_key=True, autoincrement=True)
 
    agent_name = Column(String(255), nullable=True, index=True)
    server = Column(String(32), nullable=False, index=True)   # nginx | apache
 
    # NULL target_name = the local server of this type on that agent.
    # A value = a named (usually remote) target, e.g. "edge-nginx".
    target_name = Column(String(255), nullable=True)
 
    host = Column(String(255), nullable=False, default="127.0.0.1")
    port = Column(Integer, nullable=True)
 
    status_url = Column(String(1024), nullable=True)
    access_log = Column(String(1024), nullable=True)
    error_log = Column(String(1024), nullable=True)
    tls_hosts = Column(Text, nullable=True)            # JSON list ["host:443"]
 
    user_name = Column(String(255), nullable=True)     # basic auth on status_url
    password_enc = Column(Text, nullable=True)         # encrypted
 
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, server_default=func.now())
    updated_at = Column(DateTime, server_default=func.now(), onupdate=func.now())
 
    # one config per agent + server + host + target
    __table_args__ = (
        UniqueConstraint("agent_name", "server", "host", "target_name",
                         name="uq_web_agent_server_host_target"),
    )