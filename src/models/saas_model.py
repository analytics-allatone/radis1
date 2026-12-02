"""v9.17.0 - SaaS mode (DEPLOY_MODE=saas): the customer accounts this server looks after.

These tables live in the SaaS server's OWN database (the operator's RADIS). A customer's RADIS has a database of its
own with the normal RADIS tables; nothing of a customer's monitoring data is stored here.

Secrets: `secrets_enc` (the customer RADIS's JWT key, credential key and broker passwords) is Fernet-encrypted with
this server's CRED_ENC_KEY and is never returned by the API or logged. `password_hash` exists only between "password
chosen" and "RADIS created": it moves into the customer's own database and is cleared here. Tokens are stored as
SHA-256 only.
"""
from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, DateTime, Integer, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


def _now():
    return datetime.now(timezone.utc)


# pending_verify -> onboarding -> provisioning -> trial -> confirmed | active -> suspended -> ended ; failed
STATUSES = ("pending_verify", "onboarding", "provisioning", "failed", "trial", "confirmed", "active", "suspended", "ended")
RUNNING = ("trial", "confirmed", "active")          # a RADIS process runs for these


class SaasAccounts(Base):
    __tablename__ = "saas_accounts"
    id = Column(Integer, primary_key=True, autoincrement=True)
    slug = Column(String(48), nullable=False, unique=True, index=True)       # url- and database-safe name of the company
    company = Column(String(200), nullable=False)
    first_name = Column(String(100), nullable=False)
    last_name = Column(String(100), nullable=False)
    phone = Column(String(40), nullable=False)
    email = Column(String(255), nullable=False, unique=True, index=True)
    designation = Column(String(120), nullable=False)
    status = Column(String(20), nullable=False, default="pending_verify", index=True)
    status_note = Column(String(500), nullable=True)                         # why suspended / failed, in words
    email_verified_at = Column(DateTime(timezone=True), nullable=True)
    password_hash = Column(String(255), nullable=True)
    # payment step. v9.17.0 records what the customer entered; no gateway is connected yet (payment_state says so)
    upi_id = Column(String(120), nullable=True)
    gstin = Column(String(20), nullable=True)
    payment_state = Column(String(30), nullable=False, default="not_set")    # not_set | recorded | mandate_active (with a gateway)
    payment_at = Column(DateTime(timezone=True), nullable=True)
    # agreement
    agreement_version = Column(String(40), nullable=True)
    agreement_sha256 = Column(String(64), nullable=True)                     # of the exact text that was shown
    agreement_name = Column(String(200), nullable=True)                      # the name typed as signature
    agreement_ip = Column(String(64), nullable=True)
    agreement_at = Column(DateTime(timezone=True), nullable=True)
    # the customer's RADIS
    slot = Column(Integer, nullable=True, unique=True)                       # 1..SAAS_MAX_ACCOUNTS: http and agent ports
    db_name = Column(String(63), nullable=True, unique=True)
    secrets_enc = Column(Text, nullable=True)
    provision_step = Column(String(40), nullable=True)
    provision_error = Column(String(1000), nullable=True)
    provisioned_at = Column(DateTime(timezone=True), nullable=True)
    # trial and billing
    trial_start = Column(DateTime(timezone=True), nullable=True)
    trial_end = Column(DateTime(timezone=True), nullable=True)
    extended_days = Column(Integer, nullable=False, default=0)
    confirm_asked_at = Column(DateTime(timezone=True), nullable=True)        # the day-21 e-mail
    confirm_choice = Column(String(10), nullable=True)                       # upi | po | end
    confirm_at = Column(DateTime(timezone=True), nullable=True)
    confirm_by = Column(String(255), nullable=True)
    po_number = Column(String(80), nullable=True)
    po_email = Column(String(255), nullable=True)
    paid_until = Column(DateTime(timezone=True), nullable=True)
    suspended_at = Column(DateTime(timezone=True), nullable=True)
    signup_ip = Column(String(64), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=_now)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=_now, onupdate=_now)


class SaasTokens(Base):
    """One-time links: verify (e-mail), setpw (choose the password after verifying)."""
    __tablename__ = "saas_tokens"
    id = Column(Integer, primary_key=True, autoincrement=True)
    account_id = Column(Integer, nullable=False, index=True)
    kind = Column(String(12), nullable=False)
    token_sha256 = Column(String(64), nullable=False, unique=True)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    used_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=_now)


class SaasEvents(Base):
    """What happened to an account, for the operator: signed up, verified, agreement, created, extended, suspended..."""
    __tablename__ = "saas_events"
    id = Column(Integer, primary_key=True, autoincrement=True)
    account_id = Column(Integer, nullable=False, index=True)
    at = Column(DateTime(timezone=True), nullable=False, default=_now, index=True)
    actor = Column(String(255), nullable=True)            # the operator's e-mail, "customer", or "system"
    action = Column(String(60), nullable=False)
    detail = Column(JSONB, nullable=True)                 # never a secret, password or token


class SaasSettings(Base):
    """One row (id 1): the agreement text and the price the sign-up pages show."""
    __tablename__ = "saas_settings"
    id = Column(Integer, primary_key=True)
    agreement_version = Column(String(40), nullable=False, default="draft-1")
    agreement_text = Column(Text, nullable=False, default="")
    price_inr = Column(Integer, nullable=True)            # per month, before GST; NULL = not decided
    gst_percent = Column(Integer, nullable=False, default=18)
    signup_open = Column(Boolean, nullable=False, default=True)
    updated_by = Column(String(255), nullable=True)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=_now, onupdate=_now)
    __table_args__ = (UniqueConstraint("id"),)
