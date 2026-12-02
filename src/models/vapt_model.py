"""VAPT — built-in baseline web-application assessment (v8.8).

VaptTargets        — a web application (base URL) the console may assess, with its
                     current authorisation state.
VaptVerifications  — every authorisation attempt / record for a target: WAF match,
                     HTTP token file, DNS TXT record, or an admin-recorded written
                     authorisation (name, reference, date — printed on the report).
VaptScans          — one assessment run: options, progress, authorisation snapshot,
                     risk score, counts, technical summary.
VaptFindings       — the findings of a run. `fkey` is stable across runs of the same
                     target so a re-scan can be compared (new / fixed / unchanged).
ReportBranding     — the company name and logo printed on reports (single row, id=1).
"""
from datetime import datetime, timezone

from sqlalchemy import (Column, Integer, BigInteger, String, Boolean, Text, Date,
                        LargeBinary, TIMESTAMP, func)
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


def _now():
    return datetime.now(timezone.utc)


class VaptTargets(Base):
    __tablename__ = "vapt_targets"

    id = Column(Integer, primary_key=True, autoincrement=True)
    base_url = Column(String(512), nullable=False, unique=True)      # https://app.example.in/
    hostname = Column(String(255), nullable=False, index=True)
    label = Column(String(160))
    # none | waf | http_token | dns_txt | written
    auth_method = Column(String(16), nullable=False, default="none")
    authorised = Column(Boolean, nullable=False, default=False)
    authorised_at = Column(TIMESTAMP(timezone=True))
    auth_expires_at = Column(TIMESTAMP(timezone=True))               # token/DNS re-check or written validity
    verify_token = Column(String(64), nullable=False)                 # for the token file / TXT record
    waf_site_id = Column(Integer)                                     # matched WafSites.id
    waf_host_id = Column(Integer)                                     # matched WafHosts.id
    created_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
    last_scan_id = Column(BigInteger)
    last_scan_at = Column(TIMESTAMP(timezone=True))


class VaptVerifications(Base):
    __tablename__ = "vapt_verifications"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    target_id = Column(Integer, nullable=False, index=True)
    method = Column(String(16), nullable=False)                       # waf | http_token | dns_txt | written
    status = Column(String(16), nullable=False)                       # verified | failed | revoked
    detail = Column(Text)                                             # what was checked / why it failed
    # written authorisation (method=written)
    authoriser_name = Column(String(200))
    reference = Column(String(200))
    authorised_on = Column(Date)
    valid_until = Column(Date)
    scope_note = Column(Text)
    recorded_by = Column(String(255))
    created_at = Column(TIMESTAMP(timezone=True), nullable=False, default=_now)


class VaptScans(Base):
    __tablename__ = "vapt_scans"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    target_id = Column(Integer, nullable=False, index=True)
    base_url = Column(String(512), nullable=False)
    hostname = Column(String(255), nullable=False)
    # queued | running | completed | failed | cancelled | interrupted
    status = Column(String(16), nullable=False, default="queued", index=True)
    partial = Column(Boolean, nullable=False, default=False)          # duration/request cap reached
    progress = Column(Integer, nullable=False, default=0)             # 0..100
    step = Column(String(160))                                        # what is running now
    options = Column(JSONB, nullable=False, default=dict)             # {"port_scan": bool, "max_duration_s": n}
    authorisation = Column(JSONB, nullable=False, default=dict)       # snapshot printed on the report
    resolved_ips = Column(JSONB, nullable=False, default=list)
    requested_by = Column(String(255))
    requested_by_id = Column(Integer)
    previous_scan_id = Column(BigInteger)
    risk_score = Column(Integer)
    risk_rating = Column(String(16))
    counts = Column(JSONB, nullable=False, default=dict)              # {"critical": 0, ...}
    summary = Column(JSONB, nullable=False, default=dict)             # tls, headers, checks run, request count …
    error = Column(Text)
    created_at = Column(TIMESTAMP(timezone=True), nullable=False, default=_now, index=True)
    started_at = Column(TIMESTAMP(timezone=True))
    finished_at = Column(TIMESTAMP(timezone=True))


class VaptFindings(Base):
    __tablename__ = "vapt_findings"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    scan_id = Column(BigInteger, nullable=False, index=True)
    target_id = Column(Integer, nullable=False, index=True)
    fkey = Column(String(64), nullable=False, index=True)             # stable across runs
    check_id = Column(String(64), nullable=False)                     # e.g. headers.csp
    title = Column(String(300), nullable=False)
    severity = Column(String(12), nullable=False)                     # critical|high|medium|low|info
    owasp = Column(String(8), nullable=False)                         # A01..A10
    confidence = Column(String(12), nullable=False, default="confirmed")  # confirmed | tentative
    location = Column(String(1024))
    evidence = Column(JSONB, nullable=False, default=dict)            # {"request": "...", "response": "...", "note": "..."}
    impact = Column(Text)
    remediation = Column(Text)
    snippets = Column(JSONB, nullable=False, default=dict)            # {"nginx": "...", "apache": "...", "iis": "..."}
    references = Column(JSONB, nullable=False, default=list)
    change = Column(String(12))                                       # new | unchanged (vs previous_scan_id)
    created_at = Column(TIMESTAMP(timezone=True), nullable=False, default=_now)


class ReportBranding(Base):
    __tablename__ = "report_branding"

    id = Column(Integer, primary_key=True)                            # always 1
    company_name = Column(String(160), nullable=False, default="allatone")
    logo_png = Column(LargeBinary)                                    # validated PNG, ≤ 1 MB
    logo_sha256 = Column(String(64))
    logo_width = Column(Integer)
    logo_height = Column(Integer)
    updated_by = Column(String(255))
    updated_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), onupdate=func.now())


class VaptChecks(Base):
    """One row per check of a scan (v8.8 'one page per test'): what it tested, the result and the
    snapshot of the exchanges (requests sent / responses seen, TLS and DNS details) it is based on."""
    __tablename__ = "vapt_checks"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    scan_id = Column(BigInteger, nullable=False, index=True)
    check_id = Column(String(32), nullable=False)
    position = Column(Integer, nullable=False, default=0)
    label = Column(String(160), nullable=False)
    description = Column(Text)
    # pass | finding | info | not_applicable | not_run | error
    status = Column(String(16), nullable=False)
    reason = Column(Text)                                              # why not run / what the pass means
    worst_severity = Column(String(12))
    finding_count = Column(Integer, nullable=False, default=0)
    targets = Column(JSONB, nullable=False, default=list)              # URLs / host:port probed
    probes = Column(JSONB, nullable=False, default=list)               # [{request, response, note, url, status}]
    requests = Column(Integer, nullable=False, default=0)


class VaptScreenshots(Base):
    """A real headless-browser screenshot of a target page, bound to a scan and a check."""
    __tablename__ = "vapt_screenshots"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    scan_id = Column(BigInteger, nullable=False, index=True)
    check_id = Column(String(32), nullable=False)
    caption = Column(String(300))
    url = Column(Text)
    png = Column(LargeBinary, nullable=False)
    width = Column(Integer)
    height = Column(Integer)
    note = Column(Text)
    created_at = Column(TIMESTAMP(timezone=True), nullable=False, default=_now)
