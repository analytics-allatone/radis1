"""v9.14.0 - time spent in the visitor's browser (APM -> Browser)."""
from sqlalchemy import BigInteger, Boolean, Column, Float, Index, Integer, String, TIMESTAMP
from sqlalchemy.sql import func

from db.base import Base


class ApmRumEvents(Base):
    """One page load measured by the browser itself (Navigation Timing), sent by the page script."""
    __tablename__ = "apm_rum_events"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    timestamp = Column(TIMESTAMP(timezone=True), nullable=False)
    source = Column(String(8), nullable=False)             # gateway | snippet
    site = Column(String(255))                             # hostname
    site_id = Column(Integer)                              # WafSites.id (gateway) or ApmRumSites.id (snippet)
    path = Column(String(300))
    client_ip = Column(String(64))
    country = Column(String(8))
    browser = Column(String(16))                           # Chrome | Edge | Firefox | Safari | Opera | Internet Explorer | Other
    device = Column(String(8))                             # desktop | mobile
    redirect_ms = Column(Float)
    dns_ms = Column(Float)
    connect_ms = Column(Float)                             # TCP, including TLS
    tls_ms = Column(Float)
    wait_ms = Column(Float)                                # request sent -> first byte (server and network)
    download_ms = Column(Float)                            # first byte -> last byte
    dom_ms = Column(Float)                                 # last byte -> DOMContentLoaded finished (parse, scripts)
    load_ms = Column(Float)                                # DOMContentLoaded -> load finished (images, late scripts)
    ttfb_ms = Column(Float)                                # navigation start -> first byte
    fcp_ms = Column(Float)                                 # first contentful paint
    lcp_ms = Column(Float)                                 # largest contentful paint
    total_ms = Column(Float, nullable=False)               # navigation start -> load finished

    __table_args__ = (Index("ix_apm_rum_site_ts", "site", "timestamp"), Index("ix_apm_rum_ts", "timestamp"))


class ApmRumErrors(Base):
    """v9.15.0 - an error in the visitor's browser: a script error, a rejected promise nobody handled, or a
    file of the page (script, stylesheet, image) that did not load."""
    __tablename__ = "apm_rum_errors"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    timestamp = Column(TIMESTAMP(timezone=True), nullable=False)
    source = Column(String(8), nullable=False)             # gateway | snippet
    site = Column(String(255))
    site_id = Column(Integer)
    path = Column(String(300))
    client_ip = Column(String(64))
    country = Column(String(8))
    browser = Column(String(16))
    device = Column(String(8))
    kind = Column(String(10), nullable=False)              # script | promise | resource
    message = Column(String(300))
    src = Column(String(300))                              # the file: script URL without its query, or the file that did not load
    line = Column(Integer)
    col = Column(Integer)

    __table_args__ = (Index("ix_apm_rum_err_site_ts", "site", "timestamp"), Index("ix_apm_rum_err_ts", "timestamp"))


class ApmRumSites(Base):
    """An application not behind the WAF that sends browser timings through the page snippet."""
    __tablename__ = "apm_rum_sites"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(255), nullable=False, unique=True)   # hostname of the application
    key = Column(String(48), nullable=False, unique=True)     # public: it is in the page source; identifies the site only
    enabled = Column(Boolean, nullable=False, default=True)
    created_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
