"""v9.3 XDR desktops — what the console last learned from an agent on demand.

`desktop_software` holds the installed-software inventory an agent returned to the
`software_list` command (agent/collectors/desktop_inventory.py): Windows programs from
the Uninstall registry keys (HKLM 64/32-bit and every loaded user hive), Linux packages
from rpm / dpkg. It is replaced on every refresh. `desktop_inventory_state` remembers
when that happened, how many rows came back and the last error, so the console can say
"never collected" vs "collected 3 h ago, 214 programs" vs "agent older than 9.3".

Plain tables (not hypertables): one row per program per agent, bounded by the agent.
"""
from datetime import datetime, timezone

from sqlalchemy import BigInteger, Column, DateTime, Integer, String, Text
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


def _now():
    return datetime.now(timezone.utc)


class DesktopSoftware(Base):
    __tablename__ = "desktop_software"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    agent_name = Column(String(255), nullable=False, index=True)
    name = Column(String(300), nullable=False)                          # DisplayName / package name
    version = Column(String(128), nullable=True)
    publisher = Column(String(255), nullable=True)                      # Publisher / rpm vendor / deb maintainer
    install_location = Column(String(1024), nullable=True)
    install_date = Column(String(32), nullable=True)                    # ISO date when the OS gave one
    arch = Column(String(32), nullable=True)
    source = Column(String(32), nullable=True)                          # hklm | hklm-wow64 | hku | rpm | dpkg
    executables = Column(JSONB, nullable=True, default=list)            # program files the entry ships (max 10)
    collected_at = Column(DateTime(timezone=True), nullable=False, default=_now)


class DesktopInventoryState(Base):
    __tablename__ = "desktop_inventory_state"

    agent_name = Column(String(255), primary_key=True)
    software_collected_at = Column(DateTime(timezone=True), nullable=True)   # last successful refresh
    software_count = Column(Integer, nullable=True)
    software_os = Column(String(16), nullable=True)                           # windows | linux
    software_error = Column(Text, nullable=True)                              # last failed refresh, why
    software_error_at = Column(DateTime(timezone=True), nullable=True)
    software_requested_by = Column(String(255), nullable=True)
