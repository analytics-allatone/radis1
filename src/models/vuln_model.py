"""v9.3 Vulnerabilities — software inventory, findings and the source caches.

  vuln_inventory     the latest software inventory per agent (agent/collectors/vuln_inventory.py, daily and on
                     `vuln_scan`): items + vendor advisories (rpm hosts), their hash, and when it was last matched
  vuln_findings      one row per (agent, CVE, product): installed / fixed version, source (vendor | osv | msrc | nvd),
                     confidence, CVSS / EPSS / KEV, lifecycle (open | fixed | accepted with by / reason / until),
                     first / last seen, rule bookkeeping (VULN-KEV-PRESENT / VULN-CRITICAL-NEW fire once)
  vuln_cve_cache     per-CVE enrichment: CVSS and summary (NVD), EPSS (FIRST), KEV (CISA)
  vuln_source_cache  raw-ish cached answers by key: osv:<id>, osvq:<hash>, nvd:<vendor>:<product>, msrc:<yyyy-Mmm>, kev:catalog
  vuln_settings      one row: NVD API key (Fernet, CRED_ENC_KEY; never returned), MSRC months, enabled sources,
                     admin CPE mappings, source status (last ok / error / unreachable since)

Ordinary tables (no hypertables): ids are real primary keys here.
"""
from datetime import datetime, timezone

from sqlalchemy import (Boolean, Column, Date, DateTime, Float, Integer, String, Text, UniqueConstraint, Index)
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


def _now():
    return datetime.now(timezone.utc)


class VulnInventory(Base):
    __tablename__ = "vuln_inventory"

    agent_name = Column(String(255), primary_key=True)
    os_family = Column(String(16), nullable=True)                 # linux | windows
    os_id = Column(String(64), nullable=True)                     # almalinux | rhel | ol | ubuntu | debian | windows
    os_version = Column(String(64), nullable=True)                # VERSION_ID / DisplayVersion
    os_name = Column(String(255), nullable=True)
    os_build = Column(String(64), nullable=True)                  # Windows build.UBR / Linux kernel
    os_facts = Column(JSONB, nullable=True)
    pkg_format = Column(String(16), nullable=True)                # rpm | dpkg | windows
    items = Column(JSONB, nullable=True)                          # [{name, version, arch, vendor, ...}]
    advisories = Column(JSONB, nullable=True)                     # rpm: [{cve, severity, name, fixed, arch}]
    item_count = Column(Integer, nullable=True)
    items_hash = Column(String(64), nullable=True)
    matched_hash = Column(String(64), nullable=True)              # items_hash of the last successful match
    scanned_at = Column(DateTime(timezone=True), nullable=True)
    received_at = Column(DateTime(timezone=True), nullable=True)
    changed_at = Column(DateTime(timezone=True), nullable=True)   # when items_hash last changed
    matched_at = Column(DateTime(timezone=True), nullable=True)
    match_summary = Column(JSONB, nullable=True)                  # per source: queried / findings / skipped reasons
    errors = Column(JSONB, nullable=True)                         # the collector's own errors
    agent_version = Column(String(32), nullable=True)


class VulnFindings(Base):
    __tablename__ = "vuln_findings"
    __table_args__ = (UniqueConstraint("agent_name", "cve", "product", name="uq_vuln_finding"),
                      Index("ix_vuln_findings_state_sev", "state", "severity"))

    id = Column(Integer, primary_key=True, autoincrement=True)
    agent_name = Column(String(255), nullable=False, index=True)
    cve = Column(String(64), nullable=False, index=True)          # CVE id, or the advisory id when it names none
    product = Column(String(255), nullable=False, index=True)     # package (source) name / program / Windows product
    packages = Column(String(512), nullable=True)                 # binary packages of that source on the host
    installed_version = Column(String(255), nullable=True)
    fixed_version = Column(String(255), nullable=True)            # NULL = no fix published
    fix_ref = Column(String(128), nullable=True)                  # KB5041585 / RHSA-… / ALSA-… / DSA-…
    advisory = Column(String(128), nullable=True)
    source = Column(String(16), nullable=False)                   # vendor | osv | msrc | nvd
    confidence = Column(String(8), nullable=False, default="high")   # high | medium | low
    cvss = Column(Float, nullable=True)
    cvss_vector = Column(String(200), nullable=True)
    vendor_severity = Column(String(32), nullable=True)
    severity = Column(String(16), nullable=False, default="unknown", index=True)   # critical | high | medium | low | unknown
    epss = Column(Float, nullable=True)
    epss_percentile = Column(Float, nullable=True)
    kev = Column(Boolean, nullable=False, default=False, index=True)
    kev_due = Column(Date, nullable=True)
    state = Column(String(16), nullable=False, default="open", index=True)   # open | fixed | accepted
    first_seen = Column(DateTime(timezone=True), nullable=False, default=_now)
    last_seen = Column(DateTime(timezone=True), nullable=False, default=_now)
    fixed_at = Column(DateTime(timezone=True), nullable=True)
    accepted_by = Column(String(255), nullable=True)
    accepted_reason = Column(Text, nullable=True)
    accepted_until = Column(DateTime(timezone=True), nullable=True)
    accepted_at = Column(DateTime(timezone=True), nullable=True)
    kev_alerted_at = Column(DateTime(timezone=True), nullable=True)
    new_alerted_at = Column(DateTime(timezone=True), nullable=True)
    detail = Column(JSONB, nullable=True)                         # {how, sources:[…], summary, rule, …}


class VulnCveCache(Base):
    __tablename__ = "vuln_cve_cache"

    cve = Column(String(64), primary_key=True)
    summary = Column(Text, nullable=True)
    published = Column(DateTime(timezone=True), nullable=True)
    cvss = Column(Float, nullable=True)
    cvss_vector = Column(String(200), nullable=True)
    cvss_version = Column(String(8), nullable=True)
    cvss_source = Column(String(16), nullable=True)               # nvd | osv | msrc
    cwe = Column(JSONB, nullable=True)
    references = Column(JSONB, nullable=True)
    epss = Column(Float, nullable=True)
    epss_percentile = Column(Float, nullable=True)
    epss_date = Column(Date, nullable=True)
    kev = Column(Boolean, nullable=False, default=False)
    kev_added = Column(Date, nullable=True)
    kev_due = Column(Date, nullable=True)
    kev_ransomware = Column(Boolean, nullable=True)
    kev_name = Column(String(255), nullable=True)
    nvd_checked_at = Column(DateTime(timezone=True), nullable=True)
    epss_checked_at = Column(DateTime(timezone=True), nullable=True)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=_now)


class VulnSourceCache(Base):
    __tablename__ = "vuln_source_cache"

    key = Column(String(255), primary_key=True)
    data = Column(JSONB, nullable=True)
    modified = Column(String(64), nullable=True)                  # upstream modified stamp (OSV) / catalog version (KEV)
    fetched_at = Column(DateTime(timezone=True), nullable=False, default=_now)


class VulnSettings(Base):
    __tablename__ = "vuln_settings"

    id = Column(Integer, primary_key=True)                        # always 1
    nvd_api_key_enc = Column(Text, nullable=True)                 # Fernet (CRED_ENC_KEY); never returned
    nvd_api_key_hint = Column(String(16), nullable=True)          # "…ab12"
    msrc_months = Column(Integer, nullable=False, default=6)
    rematch_hours = Column(Integer, nullable=False, default=24)
    sources = Column(JSONB, nullable=True)                        # {"osv": true, "nvd": true, "msrc": true, "kev": true, "epss": true}
    custom_mappings = Column(JSONB, nullable=True)                # [{pattern, publisher?, vendor, product}]
    status = Column(JSONB, nullable=True)                         # {source: {last_ok, last_error, error, unreachable_since, calls}}
    sync_requested_at = Column(DateTime(timezone=True), nullable=True)
    updated_by = Column(String(255), nullable=True)
    updated_at = Column(DateTime(timezone=True), nullable=True)
