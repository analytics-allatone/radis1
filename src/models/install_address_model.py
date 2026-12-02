"""install_addresses (v9.3) — server addresses an admin saved for agent installs.

The Installation page offers a dropdown of addresses the agents may use to reach RADIS
(PUBLIC_BASE_URL, MQTT_PUBLIC_HOST, the browser's host, the server's interfaces, the names on the
MQTT TLS certificate) plus the entries saved here. `is_default` marks the one preselected for every
admin; at most one row has it (enforced by the API, src/api/v1/install_addresses_api.py).
"""
from sqlalchemy import Boolean, Column, DateTime, Integer, String, func

from db.base import Base


class InstallAddresses(Base):
    __tablename__ = "install_addresses"

    id = Column(Integer, primary_key=True, autoincrement=True)
    value = Column(String(253), nullable=False, unique=True, index=True)   # host name or IP, no scheme / port
    label = Column(String(120), nullable=True)                              # e.g. "Office LAN", "Internet"
    is_default = Column(Boolean, nullable=False, default=False)
    created_by = Column(String(255), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
