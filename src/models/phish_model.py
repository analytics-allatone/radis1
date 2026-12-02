"""v9.21.0 - Security awareness / phishing simulation.

Audiences (your own people), templates (the lure), landing pages (where a click lands),
campaigns, per-campaign targets (each with a tracking token) and events.

SAFETY NOTE, read before adding a column: there is deliberately no field anywhere in this
module to hold a credential a recipient typed on a landing page. A simulation records only that
a submission happened (a PhishEvents row of kind "submitted"); the characters typed are discarded
in the browser and never reach the server. Do not add a password / credential column here - that
is the single change that would turn this training tool into a real credential harvester.
"""
from sqlalchemy import BigInteger, Boolean, Column, DateTime, Integer, String, Text, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


class PhishAudiences(Base):
    """A reusable list of the organisation's own people. source: upload (Excel/CSV), domain (a verified
    internal domain), or group (an existing RADIS agent group / saved list)."""
    __tablename__ = "phish_audiences"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(160), nullable=False)
    source = Column(String(12), nullable=False, default="upload")   # upload | domain | group
    domain = Column(String(255))                                    # set when source = domain
    note = Column(String(400))
    created_by = Column(String(255))
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now())
    # v9.24.0 directory sync (source = entra): the audience mirrors the Microsoft 365 / Entra ID directory read
    # through an Identity > Entra ID connector; directory_filter keeps one department (empty = everyone)
    entra_connector_id = Column(Integer)
    directory_filter = Column(String(200))
    auto_sync = Column(Boolean, nullable=False, default=True)
    last_sync_at = Column(DateTime(timezone=True))
    last_sync_note = Column(String(600))
    last_sync_ok = Column(Boolean)


class PhishRecipients(Base):
    """One person inside an audience. Rows outside the verified domains are refused at import, so an
    audience can never hold an outsider."""
    __tablename__ = "phish_recipients"
    __table_args__ = (UniqueConstraint("audience_id", "email", name="uq_phish_recipient"),)

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    audience_id = Column(Integer, nullable=False, index=True)
    email = Column(String(320), nullable=False, index=True)
    first_name = Column(String(120))
    last_name = Column(String(120))
    department = Column(String(160))
    manager = Column(String(255))
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class PhishTemplates(Base):
    """The lure email. body_html carries merge fields ({{first_name}}, {{department}}, ...) and one
    {{link}} placeholder that becomes the per-recipient tracked link. category: credential | link |
    attachment. difficulty: easy | medium | hard (how convincing it looks)."""
    __tablename__ = "phish_templates"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(200), nullable=False)
    category = Column(String(16), nullable=False, default="link")
    difficulty = Column(String(8), nullable=False, default="medium")
    from_name = Column(String(200), nullable=False, default="IT Service Desk")
    from_subject = Column(String(300), nullable=False, default="Action required")
    body_html = Column(Text, nullable=False, default="")
    landing_kind = Column(String(16), nullable=False, default="login_reveal")   # suggested landing kind
    builtin = Column(Boolean, nullable=False, default=False)
    created_by = Column(String(255))
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now())


class PhishLandingPages(Base):
    """Where a click lands. kind instant = straight to the teachable page; kind login_reveal = a generic
    placeholder sign-in that measures who would submit, then the teachable page. For login_reveal the
    served page NEVER transmits the typed password - see the module docstring."""
    __tablename__ = "phish_landing_pages"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(200), nullable=False)
    kind = Column(String(16), nullable=False, default="login_reveal")   # instant | login_reveal
    brand = Column(String(120), nullable=False, default="Company SSO")  # a generic placeholder identity
    heading = Column(String(200), nullable=False, default="You clicked a simulated phishing link")
    lesson_html = Column(Text, nullable=False, default="")              # the teachable-moment content
    builtin = Column(Boolean, nullable=False, default=False)
    created_by = Column(String(255))
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now())


class PhishCampaigns(Base):
    """One simulation run against one audience with one template + landing page, sent from one channel
    account. status: draft | scheduled | running | completed | cancelled."""
    __tablename__ = "phish_campaigns"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(200), nullable=False)
    audience_id = Column(Integer, index=True)
    template_id = Column(Integer)
    landing_page_id = Column(Integer)
    account_id = Column(Integer)                 # channel_accounts.id to send from (gmail / outlook365)
    status = Column(String(12), nullable=False, default="draft")
    auto_train = Column(Boolean, nullable=False, default=True)
    spread = Column(Boolean, nullable=False, default=True)     # spread sends over business hours (advisory)
    start_at = Column(DateTime(timezone=True))                 # when a scheduled run should begin
    run_days = Column(Integer, nullable=False, default=5)
    target_count = Column(Integer, nullable=False, default=0)
    sent_count = Column(Integer, nullable=False, default=0)
    created_by = Column(String(255))
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    started_at = Column(DateTime(timezone=True))
    ended_at = Column(DateTime(timezone=True))
    # v9.23.0 scheduling: start_at (above) is when a scheduled campaign begins. The e-mails are then spread over
    # spread_minutes, counted only inside the sending window (window_start..window_end, hours 0-23 in `timezone`,
    # weekdays_only = Monday to Friday). All four are optional: 0 / NULL = send everything at once, at any hour.
    spread_minutes = Column(Integer, nullable=False, default=0)
    window_start = Column(Integer)
    window_end = Column(Integer)
    weekdays_only = Column(Boolean, nullable=False, default=False)
    timezone = Column(String(64), nullable=False, default="UTC")
    program_id = Column(Integer, index=True)                   # the recurring programme that created this campaign
    last_error = Column(String(500))                           # why a scheduled start did not happen
    # v9.24.0 approval (four eyes): none | pending | approved | rejected. Any edit after approval clears it.
    approval_status = Column(String(10), nullable=False, default="none")
    approval_requested_by = Column(String(255))
    approval_requested_at = Column(DateTime(timezone=True))
    approval_decided_by = Column(String(255))
    approval_decided_at = Column(DateTime(timezone=True))
    approval_note = Column(String(500))


class PhishTargets(Base):
    """A single recipient of a single campaign, carrying the unique tracking token that the open pixel,
    click link and report link use. A per-campaign snapshot so later audience edits don't rewrite history."""
    __tablename__ = "phish_targets"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    campaign_id = Column(Integer, nullable=False, index=True)
    token = Column(String(64), nullable=False, unique=True, index=True)
    email = Column(String(320), nullable=False)
    first_name = Column(String(120))
    last_name = Column(String(120))
    department = Column(String(160))
    status = Column(String(10), nullable=False, default="pending")   # pending | sent | failed
    sent_at = Column(DateTime(timezone=True))
    send_error = Column(String(500))
    # roll-ups so the results table reads without scanning every event
    opened = Column(Boolean, nullable=False, default=False)
    clicked = Column(Boolean, nullable=False, default=False)
    submitted = Column(Boolean, nullable=False, default=False)
    reported = Column(Boolean, nullable=False, default=False)
    first_action_at = Column(DateTime(timezone=True))
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    send_after = Column(DateTime(timezone=True), index=True)   # v9.23.0: not before this moment (NULL = as soon as possible)


class PhishEvents(Base):
    """What a target did. kind: sent | opened | clicked | submitted | reported | trained.

    "submitted" means the person would have handed a password to a real attacker. The password itself
    is not here and is not anywhere - there is no column for it, by design (see module docstring)."""
    __tablename__ = "phish_events"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    campaign_id = Column(Integer, nullable=False, index=True)
    target_id = Column(BigInteger, nullable=False, index=True)
    kind = Column(String(12), nullable=False)
    source_ip = Column(String(64))
    user_agent = Column(String(400))
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class PhishSettings(Base):
    """Module-wide guardrails. One row (id = 1). verified_domains: the only domains a recipient may be in.
    public_base_url: where recipients reach the open pixel / click / report endpoints (the server's public URL)."""
    __tablename__ = "phish_settings"

    id = Column(Integer, primary_key=True, autoincrement=True)
    verified_domains = Column(JSONB, nullable=False, default=list)
    public_base_url = Column(String(400), nullable=False, default="")
    updated_by = Column(String(255))
    updated_at = Column(DateTime(timezone=True), server_default=func.now())
    # v9.24.0
    require_approval = Column(Boolean, nullable=False, default=False)      # a second person approves before anything is sent
    training_enabled = Column(Boolean, nullable=False, default=True)       # a lesson is assigned to people who click
    training_due_days = Column(Integer, nullable=False, default=7)
    reminder_days = Column(Integer, nullable=False, default=3)             # remind every N days ...
    reminder_max = Column(Integer, nullable=False, default=2)              # ... at most this many times (0 = never)
    notify_managers = Column(Boolean, nullable=False, default=False)       # tell the manager about a repeat clicker
    report_mailbox = Column(String(320))                                   # where people forward suspicious e-mail
    report_account_id = Column(Integer)                                    # the Microsoft 365 channel account that may read it
    report_last_check = Column(DateTime(timezone=True))
    report_last_note = Column(String(500))
    report_last_ok = Column(Boolean)


class PhishPrograms(Base):
    """v9.23.0 - a recurring programme: every week / month / quarter RADIS creates and sends a campaign to the same
    audience by itself, rotating through the chosen templates so people do not see the same lure twice in a row.
    every: weekly | monthly | quarterly. next_run_at is when the next campaign starts."""
    __tablename__ = "phish_programs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(200), nullable=False)
    audience_id = Column(Integer, nullable=False)
    template_ids = Column(JSONB, nullable=False, default=list)
    landing_page_id = Column(Integer, nullable=False)
    account_id = Column(Integer, nullable=False)
    every = Column(String(12), nullable=False, default="monthly")
    next_run_at = Column(DateTime(timezone=True), nullable=False, index=True)
    spread_minutes = Column(Integer, nullable=False, default=0)
    window_start = Column(Integer)
    window_end = Column(Integer)
    weekdays_only = Column(Boolean, nullable=False, default=False)
    timezone = Column(String(64), nullable=False, default="UTC")
    enabled = Column(Boolean, nullable=False, default=True)
    runs = Column(Integer, nullable=False, default=0)
    last_campaign_id = Column(Integer)
    last_run_at = Column(DateTime(timezone=True))
    last_error = Column(String(500))
    created_by = Column(String(255))
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now())


class PhishLessons(Base):
    """v9.24.0 - a short training lesson with a quiz. questions: [{"q": text, "options": [text, ...], "answer": index
    of the right option, "why": one sentence shown after answering}]. topic matches a template category
    (credential | link | attachment | general) so a clicker gets the lesson that fits what they fell for."""
    __tablename__ = "phish_lessons"

    id = Column(Integer, primary_key=True, autoincrement=True)
    title = Column(String(200), nullable=False)
    topic = Column(String(16), nullable=False, default="general")
    summary = Column(String(400))
    body_html = Column(Text, nullable=False, default="")
    questions = Column(JSONB, nullable=False, default=list)
    minutes = Column(Integer, nullable=False, default=3)
    builtin = Column(Boolean, nullable=False, default=False)
    created_by = Column(String(255))
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now())


class PhishTraining(Base):
    """v9.24.0 - one lesson assigned to one person. token opens the lesson page without a login (like the tracked
    link). reason: clicked | submitted | repeat | manual. score is the percentage of quiz questions answered right;
    completed_at is set when the quiz is passed. Only quiz answers are ever posted - never anything typed on a
    simulated sign-in page."""
    __tablename__ = "phish_training"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    token = Column(String(64), nullable=False, unique=True, index=True)
    email = Column(String(320), nullable=False, index=True)
    name = Column(String(250))
    department = Column(String(160))
    lesson_id = Column(Integer, nullable=False)
    campaign_id = Column(Integer, index=True)
    target_id = Column(BigInteger, index=True)
    account_id = Column(Integer)                               # the e-mail account reminders are sent from
    reason = Column(String(12), nullable=False, default="clicked")
    assigned_by = Column(String(255))
    assigned_at = Column(DateTime(timezone=True), server_default=func.now())
    due_at = Column(DateTime(timezone=True))
    opened_at = Column(DateTime(timezone=True))
    completed_at = Column(DateTime(timezone=True))
    score = Column(Integer)
    attempts = Column(Integer, nullable=False, default=0)
    reminders_sent = Column(Integer, nullable=False, default=0)
    last_reminder_at = Column(DateTime(timezone=True))
    last_reminder_error = Column(String(500))


class PhishManagerNotices(Base):
    """v9.24.0 - a notice sent to a manager about a repeat clicker, kept so the same manager is not told about
    the same person more than once in NOTICE_EVERY_DAYS."""
    __tablename__ = "phish_manager_notices"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    email = Column(String(320), nullable=False, index=True)    # the person
    manager = Column(String(320), nullable=False)
    clicks = Column(Integer, nullable=False, default=0)
    campaign_id = Column(Integer)
    account_id = Column(Integer)
    status = Column(String(10), nullable=False, default="queued")   # queued | sent | failed
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    sent_at = Column(DateTime(timezone=True))
    error = Column(String(500))
