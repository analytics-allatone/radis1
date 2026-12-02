"""v9.18.0 - alert settings: who is told about which alert, with which words.

  alert_policies          delivery settings at three levels: all features ("global"), one feature ("feature", e.g. waf)
                          and one rule ("rule", e.g. APM-ERROR-RATE). A level that leaves a field empty takes it from
                          the level above. Nothing saved at any level = the pre-9.18 behaviour (ALERT_* in .env).
  alert_recipient_groups  a named list of receivers (channels of the Channels tab, and plain e-mail addresses)
  alert_templates         subject and text of the message; built-in ones per feature (read-only, can be copied) and
                          the installation's own - for one feature or for all
  alert_metric_rules      the installation's own threshold rules on a metric of a feature
  alert_deliveries        what was sent, to whom, and what failed (the History tab)

No credential lives in these tables: senders are channel_accounts rows (encrypted there), receivers are
communication_channels rows or addresses.
"""
from datetime import datetime, timezone

from sqlalchemy import BigInteger, Boolean, Column, DateTime, Float, Integer, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


def _now():
    return datetime.now(timezone.utc)


class AlertPolicies(Base):
    __tablename__ = "alert_policies"
    id = Column(Integer, primary_key=True, autoincrement=True)
    scope_kind = Column(String(10), nullable=False)             # global | feature | rule
    scope_id = Column(String(80), nullable=False, default="")   # "" | feature id | rule id
    notify = Column(Boolean, nullable=True)                     # NULL = as the level above
    min_severity = Column(Integer, nullable=True)               # 1..5; alerts below are not sent
    recipients = Column(JSONB, nullable=True)                   # [{"kind":"group","id":1},{"kind":"channel","id":3},{"kind":"email","value":"a@b"}]
    sender_account_id = Column(Integer, nullable=True)          # the e-mail account alerts are sent from; NULL = first verified one
    template_id = Column(Integer, nullable=True)
    cooldown_minutes = Column(Integer, nullable=True)           # the same alert for the same machine is not sent again within
    updated_by = Column(String(255), nullable=True)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=_now, onupdate=_now)
    __table_args__ = (UniqueConstraint("scope_kind", "scope_id", name="uq_alert_policy_scope"),)


class AlertRecipientGroups(Base):
    __tablename__ = "alert_recipient_groups"
    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(120), nullable=False, unique=True)
    description = Column(String(300), nullable=True)
    members = Column(JSONB, nullable=False, default=list)       # [{"kind":"channel","id":3},{"kind":"email","value":"a@b"}]
    created_by = Column(String(255), nullable=True)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=_now, onupdate=_now)


class AlertTemplates(Base):
    __tablename__ = "alert_templates"
    id = Column(Integer, primary_key=True, autoincrement=True)
    builtin_key = Column(String(60), nullable=True, unique=True)   # set for the built-in ones (never edited by a user)
    name = Column(String(120), nullable=False)
    feature = Column(String(30), nullable=False, default="all")    # all | a feature id
    subject = Column(String(300), nullable=False)
    body = Column(Text, nullable=False)
    created_by = Column(String(255), nullable=True)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=_now, onupdate=_now)


class AlertMetricRules(Base):
    __tablename__ = "alert_metric_rules"
    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(160), nullable=False)
    feature = Column(String(30), nullable=False, index=True)
    metric = Column(String(60), nullable=False)
    op = Column(String(2), nullable=False, default=">=")           # >= | > | <= | <
    threshold = Column(Float, nullable=False)
    for_minutes = Column(Integer, nullable=False, default=5)       # the average of this many minutes is compared
    severity = Column(Integer, nullable=False, default=3)
    scope = Column(JSONB, nullable=False, default=dict)            # {"kind":"all"} | {"kind":"agents","names":[...]}
    enabled = Column(Boolean, nullable=False, default=True)
    last_value = Column(JSONB, nullable=True)                      # {"at":..., "breaching":[{"entity","value"}], "checked":n}
    created_by = Column(String(255), nullable=True)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=_now, onupdate=_now)


class AlertDeliveries(Base):
    __tablename__ = "alert_deliveries"
    id = Column(BigInteger, primary_key=True, autoincrement=True)
    at = Column(DateTime(timezone=True), nullable=False, default=_now, index=True)
    rule_id = Column(String(80), nullable=False, index=True)
    feature = Column(String(30), nullable=True)
    agent = Column(String(255), nullable=True)
    entity = Column(String(500), nullable=True)
    severity = Column(Integer, nullable=True)
    subject = Column(String(400), nullable=True)
    test = Column(Boolean, nullable=False, default=False)
    skipped = Column(String(400), nullable=True)                   # why nothing was sent, in words
    results = Column(JSONB, nullable=True)                         # [{"to","via","ok","error"}]
