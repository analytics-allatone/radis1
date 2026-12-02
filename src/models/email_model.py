"""Email security: connectors, message records, policy, allow/block lists,
sender reputation.

email_messages is a TimescaleDB hypertable on `received_at` (see
db/timescale.py), so it deliberately has no foreign keys pointing at it and
other tables reference a message by its `id` only.
"""
from datetime import datetime, timezone

from sqlalchemy import (Column, Integer, BigInteger, String, Boolean, DateTime, Text, func,
                        UniqueConstraint, Index)
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


def _now():
    return datetime.now(timezone.utc)


class EmailConnectors(Base):
    """A mail source: Microsoft 365 (Graph), Google Workspace (Gmail API) or an
    own mail server (syslog mail logs + Postfix policy delegation).

    Secrets (client secret, service-account private key, SSH password) live in
    `secret_enc` — Fernet-encrypted JSON via utils.crypto, never returned by the API.
    """
    __tablename__ = "email_connectors"

    id = Column(Integer, primary_key=True, autoincrement=True)
    org_id = Column(Integer, nullable=True, index=True)   # v9.3 rbac: owning organization (NULL = Default)
    name = Column(String(128), nullable=False)
    kind = Column(String(16), nullable=False, index=True)          # m365 | gmail | mailserver
    enabled = Column(Boolean, nullable=False, default=True)
    config = Column(JSONB, nullable=False, default=dict)            # non-secret settings
    secret_enc = Column(Text, nullable=True)                        # encrypted JSON blob
    poll_seconds = Column(Integer, nullable=False, default=120)
    # delta links / history ids / folder + label ids, per mailbox
    state = Column(JSONB, nullable=False, default=dict)
    status = Column(String(16), nullable=False, default="never")    # never | ok | error | disabled
    last_poll_at = Column(DateTime(timezone=True), nullable=True)
    last_success_at = Column(DateTime(timezone=True), nullable=True)
    last_error = Column(Text, nullable=True)
    last_error_at = Column(DateTime(timezone=True), nullable=True)
    messages_seen = Column(BigInteger, nullable=False, default=0)
    mailboxes = Column(Integer, nullable=False, default=0)          # mailboxes polled last run
    created_by = Column(String(255), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class EmailMessages(Base):
    """One scanned message (API connectors) or one mail-server transaction
    (syslog / policy-server). Quarantine state lives on the row."""
    __tablename__ = "email_messages"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    received_at = Column(DateTime(timezone=True), nullable=False, default=_now)
    ingested_at = Column(DateTime(timezone=True), nullable=False, default=_now)
    connector_id = Column(Integer, nullable=True)
    connector_kind = Column(String(16), nullable=False)             # m365 | gmail | mailserver
    source = Column(String(16), nullable=False)                     # graph | gmail | syslog | policy
    mailbox = Column(String(320), nullable=True)                    # mailbox it was found in
    provider_id = Column(String(512), nullable=True)                # Graph / Gmail message id
    internet_message_id = Column(String(998), nullable=True)
    queue_id = Column(String(64), nullable=True)                    # MTA queue id
    direction = Column(String(16), nullable=True)                   # inbound | outbound | internal | unknown
    sender = Column(String(320), nullable=True)
    sender_name = Column(String(320), nullable=True)
    sender_domain = Column(String(255), nullable=True)
    reply_to = Column(String(320), nullable=True)
    return_path = Column(String(320), nullable=True)
    recipients = Column(JSONB, nullable=True)                       # ["a@x", ...]
    recipient_count = Column(Integer, nullable=True)
    subject = Column(Text, nullable=True)
    snippet = Column(Text, nullable=True)
    body_text = Column(Text, nullable=True)                         # plain text only, truncated
    headers = Column(JSONB, nullable=True)                          # [[name, value], ...]
    auth = Column(JSONB, nullable=True)                             # {spf, dkim, dmarc, compauth, raw}
    urls = Column(JSONB, nullable=True)                             # [{url, host, text, flags}]
    attachments = Column(JSONB, nullable=True)                      # [{name, content_type, size, flags}]
    client_ip = Column(String(64), nullable=True)
    client_hostname = Column(String(255), nullable=True)
    helo = Column(String(255), nullable=True)
    size_bytes = Column(BigInteger, nullable=True)
    delay_seconds = Column(String(64), nullable=True)               # e.g. "1.2" or delays "0.1/0/0.5/0.6"
    status = Column(String(32), nullable=True)                      # delivered | sent | deferred | bounced | rejected | held | received
    status_detail = Column(Text, nullable=True)
    verdict = Column(String(16), nullable=False, default="clean")   # clean | spam | bulk | phish | malware | suspicious
    score = Column(Integer, nullable=False, default=0)
    reasons = Column(JSONB, nullable=True)                          # [{code, label, weight, category, detail}]
    flags = Column(JSONB, nullable=True)                            # {bec, spoof, allow_listed, block_listed}
    action = Column(String(16), nullable=True)                      # deliver | tag | junk | quarantine | delete | reject | hold
    action_status = Column(String(16), nullable=True)               # applied | failed | manual | n/a | pending
    action_detail = Column(Text, nullable=True)
    folder = Column(String(255), nullable=True)                     # where the message currently is
    quarantine_state = Column(String(16), nullable=False, default="none")  # none | quarantined | released | deleted
    handled_by = Column(String(255), nullable=True)
    handled_at = Column(DateTime(timezone=True), nullable=True)
    alerts = Column(JSONB, nullable=True)                           # rule ids raised for this message

    __table_args__ = (
        Index("ix_email_messages_received", "received_at"),
        Index("ix_email_messages_verdict_ts", "verdict", "received_at"),
        Index("ix_email_messages_sender_domain", "sender_domain"),
        Index("ix_email_messages_qstate", "quarantine_state"),
        Index("ix_email_messages_connector", "connector_id", "received_at"),
        Index("ix_email_messages_provider", "connector_id", "provider_id"),
        Index("ix_email_messages_queue", "queue_id"),
    )


class EmailPolicy(Base):
    """Single row (id = 1): verdict thresholds → actions, org domains, misc."""
    __tablename__ = "email_policy"

    id = Column(Integer, primary_key=True)
    rules = Column(JSONB, nullable=False, default=dict)             # {verdict: {min_score, action}}
    org_domains = Column(JSONB, nullable=False, default=list)       # ["corp.com", ...]
    options = Column(JSONB, nullable=False, default=dict)           # block_action, new_sender_days, ...
    updated_by = Column(String(255), nullable=True)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class EmailListEntries(Base):
    """Allow / block list entry: a sender address, a domain, or an IP / CIDR."""
    __tablename__ = "email_list_entries"

    id = Column(Integer, primary_key=True, autoincrement=True)
    list_type = Column(String(8), nullable=False)                   # allow | block
    kind = Column(String(8), nullable=False)                        # address | domain | ip
    value = Column(String(320), nullable=False)
    note = Column(Text, nullable=True)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    hits = Column(BigInteger, nullable=False, default=0)
    last_hit_at = Column(DateTime(timezone=True), nullable=True)
    created_by = Column(String(255), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (UniqueConstraint("list_type", "kind", "value", name="uq_email_list_entry"),)


class EmailSenders(Base):
    """Running sender reputation: `entity` is "domain:x.com", "address:a@x.com"
    or "ip:1.2.3.4". Drives "newly seen sender" and the policy server."""
    __tablename__ = "email_senders"

    entity = Column(String(340), primary_key=True)
    first_seen = Column(DateTime(timezone=True), nullable=False, default=_now)
    last_seen = Column(DateTime(timezone=True), nullable=False, default=_now)
    total = Column(BigInteger, nullable=False, default=0)
    bad = Column(BigInteger, nullable=False, default=0)             # phish | malware | spam verdicts


# ───────────────────────── v9.25.0: e-mail authentication (SPF / DKIM / DMARC) ─────────────────────────
class EmailAuthDomains(Base):
    """A sending domain whose SPF, DKIM and DMARC records RADIS checks. `result` is the last full check
    (email_security.domainauth.check_domain)."""
    __tablename__ = "email_auth_domains"

    id = Column(Integer, primary_key=True, autoincrement=True)
    domain = Column(String(255), nullable=False, unique=True)
    dkim_selectors = Column(JSONB, nullable=False, default=list)    # selector names the operator gave
    result = Column(JSONB, nullable=True)
    score = Column(Integer, nullable=True)
    grade = Column(String(2), nullable=True)
    stage = Column(Integer, nullable=True)                          # 0 no DMARC | 1 monitoring | 2 quarantine | 3 reject
    checked_at = Column(DateTime(timezone=True), nullable=True)
    changed_at = Column(DateTime(timezone=True), nullable=True)     # when the published records last differed
    created_by = Column(String(255), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class DmarcReports(Base):
    """One DMARC aggregate report from one receiver for one day (or period)."""
    __tablename__ = "dmarc_reports"

    id = Column(Integer, primary_key=True, autoincrement=True)
    domain_id = Column(Integer, nullable=False)
    domain = Column(String(255), nullable=False)                    # the policy domain in the report
    org = Column(String(255), nullable=False)                       # who sent the report: google.com, Outlook.com ...
    email = Column(String(320), nullable=True)
    report_id = Column(String(255), nullable=False)
    begin_at = Column(DateTime(timezone=True), nullable=False)
    end_at = Column(DateTime(timezone=True), nullable=False)
    policy = Column(JSONB, nullable=True)                           # the policy the receiver saw: {p, sp, pct, adkim, aspf}
    messages = Column(BigInteger, nullable=False, default=0)
    passed = Column(BigInteger, nullable=False, default=0)
    source = Column(String(16), nullable=False, default="upload")   # upload | mailbox
    created_by = Column(String(255), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (UniqueConstraint("org", "report_id", "domain", name="uq_dmarc_report"),
                      Index("ix_dmarc_reports_domain", "domain_id", "begin_at"))


class DmarcRows(Base):
    """One line of a report: mail from one address with one result. `day` is the report's start."""
    __tablename__ = "dmarc_rows"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    report_id = Column(Integer, nullable=False)
    domain_id = Column(Integer, nullable=False)
    org = Column(String(255), nullable=False)
    day = Column(DateTime(timezone=True), nullable=False)
    ip = Column(String(64), nullable=False)
    count = Column(BigInteger, nullable=False, default=0)
    disposition = Column(String(16), nullable=False, default="none")  # none (delivered) | quarantine | reject
    dkim_aligned = Column(Boolean, nullable=False, default=False)
    spf_aligned = Column(Boolean, nullable=False, default=False)
    passed = Column(Boolean, nullable=False, default=False)         # DMARC pass = SPF or DKIM aligned
    header_from = Column(String(255), nullable=True)
    envelope_from = Column(String(255), nullable=True)
    dkim = Column(JSONB, nullable=True)                             # [{domain, selector, result}]
    spf = Column(JSONB, nullable=True)                              # [{domain, result}]
    override = Column(String(120), nullable=True)                   # forwarded, mailing_list, local_policy ...

    __table_args__ = (Index("ix_dmarc_rows_domain_day", "domain_id", "day"), Index("ix_dmarc_rows_report", "report_id"))


class EmailAuthSettings(Base):
    """Single row (id=1): the mailbox DMARC reports arrive in, read through a Microsoft 365 mail connector."""
    __tablename__ = "email_auth_settings"

    id = Column(Integer, primary_key=True)
    connector_id = Column(Integer, nullable=True)
    mailbox = Column(String(320), nullable=True)
    last_check_at = Column(DateTime(timezone=True), nullable=True)
    last_ok_at = Column(DateTime(timezone=True), nullable=True)
    last_error = Column(Text, nullable=True)
    last_note = Column(Text, nullable=True)


class EmailAuthTests(Base):
    """A placement test: a person sends one mail with `code` in the subject to a monitored mailbox, and RADIS
    reports where it landed and what the receiver decided about SPF, DKIM and DMARC."""
    __tablename__ = "email_auth_tests"

    id = Column(Integer, primary_key=True, autoincrement=True)
    domain_id = Column(Integer, nullable=False)
    code = Column(String(32), nullable=False, unique=True)
    connector_id = Column(Integer, nullable=False)
    mailbox = Column(String(320), nullable=False)
    result = Column(JSONB, nullable=True)                           # {folder, placement, spf, dkim, dmarc, from, received_at, raw}
    found_at = Column(DateTime(timezone=True), nullable=True)
    last_error = Column(Text, nullable=True)
    created_by = Column(String(255), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
